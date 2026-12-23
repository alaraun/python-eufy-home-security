"""Whether the locks a client holds no session to are online (:class:`LockOnline`).

The device list's status decides, by the eufy app's rule (:mod:`.devices.online`), with the
library's own safeguards: only a list fetched in this run counts, an offline status only once a
later fetch repeats it, and whatever the lock itself sends after a fetch was asked for outweighs
that fetch's answer. No I/O: it says when the client should fetch the list again
(:meth:`LockOnline.next_fetch`) and takes what the client fetched and heard.
"""

from __future__ import annotations

import math
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .cloud.const import (
    OFFLINE_CONFIRM_SECONDS,
    OFFLINE_PUSH_REFRESH_SECONDS,
    OFFLINE_REFRESH_SECONDS,
    OFFLINE_REFRESH_WINDOW,
)
from .devices.locks import LOCK_OFFLINE_EVENT, PUSH_STATES
from .devices.online import OnlineReading, OnlineSource, listed_online
from .events import DetectionType, DeviceOnlineChanged, EventBus, SecurityEvent
from .station.locks import LOCK_PUSH_MAX_AGE_SECONDS, LOCK_REPORT_SLACK_SECONDS

if TYPE_CHECKING:
    from .cloud.models import CloudDevice


@dataclass(slots=True)
class _Lock:
    reading: OnlineReading | None = None
    heard_at: float = -math.inf
    """The latest time the lock itself can have sent what was last heard from it."""
    repeat_from: float | None = None
    """An offline status waits for its repeat: a fetch asked from this time on."""
    asked: bool = False
    """The one fetch for that repeat was started."""
    offline_since: float | None = None
    """When the lock began to read offline."""


class LockOnline:
    """The online readings of the locks ``scope`` names (by serial), and when to fetch the
    device list for them.

    ``live`` tells whether a session with a lock is up, ``changed`` is told each serial whose
    reading changed, before the event, and ``wake`` that :meth:`next_fetch` may be earlier.
    Times are ``time.monotonic()`` seconds.
    """

    def __init__(
        self,
        bus: EventBus,
        scope: Callable[[], Mapping[str, CloudDevice]],
        *,
        live: Callable[[str], bool],
        changed: Callable[[str], None],
        wake: Callable[[], None],
    ) -> None:
        self._bus = bus
        self._scope = scope
        self._live = live
        self._changed = changed
        self._wake = wake
        self.clear()

    def clear(self) -> None:
        """Forget every reading, count and wanted fetch: the client closed."""
        self._locks: dict[str, _Lock] = {}
        self._asked_at = -math.inf
        """When the newest list taken was asked for."""
        self._last_fetch = -math.inf
        """When the list was last fetched, or tried."""
        self._push_due: float | None = None
        self._push_taken = -math.inf
        self.offline_confirmed = 0
        """How often a repeated offline status made a lock read offline."""
        self.offline_ended_by_lock = 0
        """How often a lock that read offline was heard itself (a message, a push it caused, a
        session): at most once per outage; many within a day, and the list's status is wrong."""
        self.extra_fetches = 0
        """The device-list fetches the client made for these locks beyond its interval."""

    # ── readings ─────────────────────────────────────────────────────────────

    def reading(self, device_sn: str) -> OnlineReading | None:
        """The lock's reading; None while nothing tells, and for a device out of scope."""
        return self.readings().get(device_sn)

    def readings(self) -> dict[str, OnlineReading | None]:
        """The reading of every lock in scope, by serial."""
        return {
            serial: None if (lock := self._locks.get(serial)) is None else lock.reading
            for serial in self._scope()
        }

    def apply(self, listed: Mapping[str, CloudDevice], *, asked: float) -> None:
        """Take a device list fetched whole, its records by serial, that was asked for at
        ``asked``. One asked for before the last one taken is dropped."""
        if asked < self._asked_at:
            return
        now = time.monotonic()
        self._asked_at, self._last_fetch = asked, now
        if self._push_due is not None and self._push_due <= asked:
            self._push_due = None
        scope = self._scope()
        for serial in self._locks.keys() - scope.keys():
            del self._locks[serial]
        observed_at = time.time() - (now - asked)
        for serial in scope:
            lock = self._locks.setdefault(serial, _Lock())
            if self._live(serial):
                self._hear(serial, lock, OnlineSource.SESSION, now)
            elif lock.heard_at <= asked:
                self._take(serial, lock, listed, asked=asked, now=now, observed_at=observed_at)
        self._wake()

    def _take(
        self,
        serial: str,
        lock: _Lock,
        listed: Mapping[str, CloudDevice],
        *,
        asked: float,
        now: float,
        observed_at: float,
    ) -> None:
        device = listed.get(serial)
        status = None if device is None else listed_online(device, listed)
        if status is None or status.online:
            lock.repeat_from = lock.offline_since = None
        elif lock.offline_since is None:
            if lock.repeat_from is None:
                lock.repeat_from, lock.asked = now + OFFLINE_CONFIRM_SECONDS, False
            if asked < lock.repeat_from:
                return
            lock.repeat_from, lock.offline_since = None, now
            self.offline_confirmed += 1
        reading = None
        if status is not None:
            reading = OnlineReading(
                online=status.online,
                source=OnlineSource.CLOUD,
                observed_at=observed_at,
                code=status.code,
            )
        self._set(serial, lock, reading)

    def heard(
        self, device_sn: str, source: OnlineSource, *, age: float = 0.0, slack: float = 0.0
    ) -> None:
        """The lock itself sent something ``age`` seconds ago, or up to ``slack`` seconds
        later when another clock dated it: when that can be after the last fetch's request, the
        lock reads online at once, and a pending confirmation is dropped."""
        if device_sn in self._scope():
            lock = self._locks.setdefault(device_sn, _Lock())
            self._hear(device_sn, lock, source, time.monotonic() - age, slack)

    def _hear(
        self, serial: str, lock: _Lock, source: OnlineSource, at: float, slack: float = 0.0
    ) -> None:
        now = time.monotonic()
        latest = min(now, at + slack)  # it was sent before it arrived
        lock.heard_at = max(lock.heard_at, latest)
        if latest <= self._asked_at and source is not OnlineSource.SESSION:
            return
        lock.repeat_from = lock.offline_since = None
        observed_at = time.time() - (now - at)
        held = lock.reading
        if held is not None and held.online and held.observed_at > observed_at:
            return
        if held is not None and not held.online:
            self.offline_ended_by_lock += 1
        self._set(serial, lock, OnlineReading(online=True, source=source, observed_at=observed_at))

    def on_push(self, event: SecurityEvent) -> None:
        """Take a push. One only the lock can have caused (:func:`_from_the_lock`) says it was
        online when it sent that: by the push's own time, else on arrival, which says nothing
        of a further copy (:attr:`~.events.SecurityEvent.enriches`). One that names no device
        is about its station. The push that calls the lock offline asks for a fetch."""
        now = time.time()
        at = now if event.event_time_ms is None else event.event_time_ms / 1000
        age = max(0.0, now - at)
        if _from_the_lock(event):
            serial = event.device_sn or event.station_sn
            if serial is not None and not (event.enriches and event.event_time_ms is None):
                slack = LOCK_REPORT_SLACK_SECONDS  # dated by another clock than the list's request
                self.heard(serial, OnlineSource.PUSH, age=age, slack=slack)
        elif (
            event.event_type == LOCK_OFFLINE_EVENT
            and age <= LOCK_PUSH_MAX_AGE_SECONDS
            and event.device_sn in self._scope()
        ):
            self._ask_for_push(time.monotonic())

    def _ask_for_push(self, now: float) -> None:
        if now - self._push_taken >= OFFLINE_PUSH_REFRESH_SECONDS:
            self._push_taken = self._push_due = now
            self._wake()

    def _set(self, serial: str, lock: _Lock, reading: OnlineReading | None) -> None:
        old, lock.reading = lock.reading, reading
        if _state(old) == _state(reading):
            return
        self._changed(serial)
        if reading is None:
            self._bus.emit(DeviceOnlineChanged(device_sn=serial, online=None))
            return
        self._bus.emit(
            DeviceOnlineChanged(
                device_sn=serial,
                online=reading.online,
                source=reading.source,
                observed_at=reading.observed_at,
                code=reading.code,
            )
        )

    # ── fetches ──────────────────────────────────────────────────────────────

    def begin_fetch(self) -> None:
        """A device-list fetch starts now, whatever comes of it: it is the one an offline
        status due for its repeat, or a push, waits for."""
        now = self._last_fetch = time.monotonic()
        self._push_due = None
        for lock in self._locks.values():
            if lock.repeat_from is not None and lock.repeat_from <= now:
                lock.asked = True

    def next_fetch(self) -> float | None:
        """When the list is wanted next, beyond the client's own interval; None: not at all."""
        return min(self._wanted(), default=None)

    def _wanted(self) -> Iterator[float]:
        if self._push_due is not None:
            yield self._push_due
        for serial in self._scope():
            lock = self._locks.get(serial)
            if lock is None:
                continue
            if lock.repeat_from is not None and not lock.asked:
                yield lock.repeat_from
            if lock.offline_since is not None:
                due = self._last_fetch + OFFLINE_REFRESH_SECONDS
                if due <= lock.offline_since + OFFLINE_REFRESH_WINDOW:
                    yield due


def _from_the_lock(event: SecurityEvent) -> bool:
    """Whether only the device itself can have caused ``event`` (the library's rule, the eufy app
    has none): the bolt moved or jammed, or something was detected or rang.

    An ``event_type`` the library does not name never counts, also where
    :attr:`~.events.SecurityEvent.detection` takes the kind from other fields: eufy's servers may
    have sent it, as they send :data:`LOCK_OFFLINE_EVENT`.
    """
    code = event.event_type
    if code in PUSH_STATES:
        return code != LOCK_OFFLINE_EVENT
    return event.detection is not None and (code is None or code in DetectionType)


def _state(reading: OnlineReading | None) -> tuple[bool, int | None] | None:
    return None if reading is None else (reading.online, reading.code)
