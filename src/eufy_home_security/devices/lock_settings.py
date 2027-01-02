"""The settings of a smart lock that the device list names: auto-lock and its schedule,
one-touch locking, wrong-try protection, scramble passcode, sound and notifications.

Read-only, from the cloud's copy; the lock itself is not asked. Reported by a user on a T8520;
the eufy app reads these settings from the lock and never from the list. See
docs/protocol/locks.md § Settings in the device list for what was seen of each number.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, fields
from datetime import time
from enum import StrEnum
from functools import partial
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final

from .._logging import LogThrottle, redact_serial
from ..p2p._json import json_int

if TYPE_CHECKING:
    from ..cloud.models import CloudDevice, CloudParam

_LOGGER = logging.getLogger(__name__)


class LockVolume(StrEnum):
    """How loud a lock's own sounds are."""

    OFF = "off"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True, slots=True, kw_only=True)
class LockSettings:
    """A lock's settings as the device list names them
    (:meth:`~..client.EufySecurity.lock_settings`).

    A field is None when the list does not name it or its value cannot be read. A lock without
    a setting looks the same. The schedule's times are those the eufy app shows; an end before
    the start is on the next day.
    """

    auto_lock: bool | None = None
    auto_lock_seconds: int | None = None
    """Auto-lock's timer."""
    auto_lock_schedule: bool | None = None
    """The switch of auto-lock's schedule, from :attr:`auto_lock_schedule_start` to
    :attr:`auto_lock_schedule_end`."""
    auto_lock_schedule_start: time | None = None
    auto_lock_schedule_end: time | None = None
    one_touch_locking: bool | None = None
    wrong_try_protection: bool | None = None
    """The switch of the lockdown, :attr:`wrong_try_lockdown_seconds` long, after
    :attr:`wrong_try_attempts` wrong tries."""
    wrong_try_attempts: int | None = None
    wrong_try_lockdown_seconds: int | None = None
    scramble_passcode: bool | None = None
    volume: LockVolume | None = None
    notification_locked: bool | None = None
    """The switch of the notification about locking. It can be on while the eufy app's main
    notification switch of the lock, which is not read, is off."""
    notification_unlocked: bool | None = None
    """As :attr:`notification_locked`, about unlocking."""
    observed_at: float | None = field(default=None, compare=False)
    """The newest upload time (epoch seconds) the cloud gives for the values read; None without
    one. It takes no part in equality."""


_VOLUMES: Final = (LockVolume.OFF, LockVolume.LOW, LockVolume.MEDIUM, LockVolume.HIGH)
"""By the lock's code, from 0."""
_TIME: Final = re.compile(r"[0-9a-fA-F]{4}")


def _number(raw: str, most: int) -> int | None:
    value = json_int(raw)
    return value if value is not None and 0 <= value <= most else None


def _flag(raw: str) -> bool | None:
    value = _number(raw, 1)
    return None if value is None else value == 1


def _volume(raw: str) -> LockVolume | None:
    code = _number(raw, len(_VOLUMES) - 1)
    return None if code is None else _VOLUMES[code]


def _seconds(raw: str) -> int | None:
    return _number(raw, 0xFFFF)  # two bytes in the lock's own message


def _count(raw: str) -> int | None:
    return _number(raw, 0xFF)


def _time(raw: str) -> time | None:
    """Two hex digits of hour and two of minute (``172d`` = 23:45)."""
    if _TIME.fullmatch(raw) is None:
        return None
    hour, minute = bytes.fromhex(raw)
    return time(hour, minute) if hour < 24 and minute < 60 else None


_PARAMS: Final[Mapping[int, tuple[str, Callable[[str], object]]]] = MappingProxyType(
    {
        6500: ("auto_lock", _flag),
        6501: ("auto_lock_schedule", _flag),
        6502: ("one_touch_locking", _flag),
        6503: ("wrong_try_protection", _flag),
        6504: ("scramble_passcode", _flag),
        6505: ("volume", _volume),
        6600: ("auto_lock_seconds", _seconds),
        6601: ("auto_lock_schedule_start", _time),
        6602: ("auto_lock_schedule_end", _time),
        6603: ("wrong_try_attempts", _count),
        6604: ("wrong_try_lockdown_seconds", _seconds),
        6605: ("notification_locked", _flag),
        6606: ("notification_unlocked", _flag),
    }
)
"""The :class:`LockSettings` field each parameter of the device list gives, and its reader
(None for a value that is none of that field's)."""


def read_lock_settings(
    params: Iterable[CloudParam], *, unreadable: Callable[[int], None] | None = None
) -> LockSettings | None:
    """The settings ``params``, a lock's parameters in the device list, name; None when they
    name none. ``unreadable`` is told each number whose value cannot be read."""
    values: dict[str, Any] = {}
    times: list[float] = []
    for param in sorted(params, key=lambda p: p.updated_at or 0.0):  # the newest wins
        if (known := _PARAMS.get(param.param_id)) is None:
            continue
        name, read = known
        values[name] = read(param.value.strip())
        if values[name] is None:
            if unreadable is not None:
                unreadable(param.param_id)
        elif param.updated_at:  # 0 is no time
            times.append(param.updated_at)
    return LockSettings(**values, observed_at=max(times, default=None)) if values else None


def _newest(params: Iterable[CloudParam]) -> float:
    """The newest upload time of the settings ``params`` name, readable or not; 0 without one."""
    return max((p.updated_at or 0.0 for p in params if p.param_id in _PARAMS), default=0.0)


def reported_fields(settings: LockSettings | None) -> tuple[str, ...]:
    """The names of the fields ``settings`` has a value for, without the values."""
    if settings is None:
        return ()
    names = (f.name for f in fields(settings) if f.compare)
    return tuple(name for name in names if getattr(settings, name) is not None)


class ListedLockSettings:
    """The last settings the device list named for each lock.

    A list that names none of a lock's numbers leaves its last ones: the cached list, which also
    stands in for a cloud region that did not answer, keeps the parameters of some locks only.
    So does the copy of another region than the last ones' when it is dated before them or not
    at all: with that region left out, a list names the lock by the other region's record.
    """

    def __init__(self) -> None:
        self._readings: dict[str, LockSettings] = {}
        self._origins: dict[str, tuple[str | None, float]] = {}  # region, newest upload time
        self._throttle = LogThrottle()

    def reading(self, device_sn: str) -> LockSettings | None:
        return self._readings.get(device_sn)

    def take(self, locks: Iterable[CloudDevice]) -> list[tuple[str, LockSettings]]:
        """Take the entries of a new device list for ``locks`` and forget every other lock.
        Returns the serial and settings of each whose settings are not the last ones, the first
        ones included."""
        before, self._readings = self._readings, {}
        changed = []
        for device in locks:
            serial = device.device_sn
            old = before.get(serial)
            new = read_lock_settings(device.cloud_params, unreadable=partial(self._log, serial))
            origin = device.region, _newest(device.cloud_params)
            held = self._origins.get(serial, origin)
            if old is not None and origin[0] != held[0] and origin[1] < held[1]:
                new = None
            if new is not None:
                self._origins[serial] = origin
            if (reading := new or old) is None:
                continue
            self._readings[serial] = reading
            if reading != old:
                changed.append((serial, reading))
        return changed

    def _log(self, serial: str, number: int) -> None:
        if self._throttle.should_log((serial, number)):
            _LOGGER.debug(
                "%s: lock setting %d: the listed value cannot be read",
                redact_serial(serial),
                number,
            )
