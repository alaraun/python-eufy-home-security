"""What every lock command path decides before and after it sends: refusals, the state it
asks for, and how a reading ends its wait (declared, eufy app; docs/protocol/locks.md §
Commands). No I/O beyond the bundled model data the MQTT selection reads, which the client
loads at discovery.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Final, NoReturn, Protocol

from .._logging import redact_serial
from ..devices.lock_routes import LockForm
from ..devices.locks import LockState
from ..exceptions import CommandRejectedError, GuestAccessError, UnsupportedError
from ..mqtt.selection import is_mqtt_device
from . import cm2
from .actions import LockAction, LockDataError, LockResult

if TYPE_CHECKING:
    from ..cloud.models import CloudDevice
    from ..station.locks import LockStates

LOCK_PUBLISH_TIMEOUT: Final = 15.0
"""Seconds an MQTT lock command waits for the broker to take it, as the eufy app waits; its
answer wait (:data:`LOCK_ANSWER_TIMEOUT`) starts then."""
LOCK_ANSWER_TIMEOUT: Final = 20.0
"""Seconds a command waits for the lock's answer once the station took it, as the eufy app
waits."""
LOCK_CONFIRM_TIMEOUT: Final = 30.0
"""Seconds a command waits for the lock's new state after the lock accepted it, as the eufy
app waits."""
SEQUENCE_REFUSED: Final = -151
"""The station's result for a lock command whose sequence number it refused; on the
through-data forms the eufy app keeps waiting for the lock's answer."""
GUEST_MEMBER_TYPE: Final = 0
"""``member.member_type`` of a guest."""


class LockAccount(Protocol):
    """The account a lock command is sent for (the cloud client), read per command."""

    @property
    def user_id(self) -> str | None:
        """The account's cloud user id; None before a login."""
        ...

    @property
    def display_name(self) -> str:
        """The account's name a command names as its sender."""
        ...


TARGET_STATES: Final[Mapping[LockAction, LockState]] = {
    LockAction.LOCK: LockState.LOCKED,
    LockAction.UNLOCK: LockState.UNLOCKED,
}
ALREADY_STATES: Final[Mapping[LockResult, LockState]] = {
    LockResult.ALREADY_LOCKED: LockState.LOCKED,
    LockResult.ALREADY_UNLOCKED: LockState.UNLOCKED,
}
"""The state a lock names by answering that it already is there."""
FAULT_STATES: Final = frozenset({LockState.JAMMED, LockState.INTERMEDIATE})
"""States that end a command's wait as not applied: the bolt is stuck."""
EARLY_REPORT: Final = ", before it accepted the command that waits"
"""What the debug line of a 1940 or 1911 status report adds for one that came so early."""


class LockPath(StrEnum):
    """Which channel carries a lock's commands."""

    STATION = "station"
    """The lock's station session (P2P)."""
    MQTT = "mqtt"
    """The eufy security MQTT broker."""


@dataclass(frozen=True, slots=True, kw_only=True)
class LockControl:
    """Whether and how the library can lock and unlock a lock.

    ``form`` is the lock's command form (None: the lock has no route); ``path`` the channel
    that carries it, None when the library cannot send it; ``reason`` why not, in words a UI
    can show (None when ``writable``).
    """

    form: LockForm | None
    path: LockPath | None
    reason: str | None = None
    guest: bool = False
    """The account is a guest of the lock."""

    @property
    def writable(self) -> bool:
        return self.path is not None


def is_guest(device: CloudDevice) -> bool:
    """Whether the account is a guest of ``device``: its member record names
    ``member_type`` 0, or names none, which the eufy app reads as 0. No member record: not
    a guest."""
    if device.member_type is not None:
        return device.member_type == GUEST_MEMBER_TYPE
    return device.has_member_relation


def has_member_record(device: CloudDevice) -> bool:
    """Whether ``device``'s cloud entry carries a member record for the account (any of its
    fields; a record without ``admin_user_id`` is enough), which a lock command needs, as
    the eufy app sends none without one. A record naming none of them reads as a guest's
    (:func:`is_guest`), refused before this matters."""
    return any(
        value is not None
        for value in (
            device.owner_user_id,
            device.member_type,
            device.member_user_id,
            device.short_user_id,
        )
    )


NOT_SELECTED_FOR_MQTT: Final = (
    "the lock takes its commands over MQTT, but no MQTT connection of the eufy app serves it"
)
"""The reason of an MQTT lock that neither of the app's MQTT connectors selects
(:func:`~..mqtt.selection.is_mqtt_device`): the account would serve no connection for it."""


def lock_control(form: LockForm | None, device: CloudDevice) -> LockControl:
    """The control a lock with route ``form`` offers this account, from ``device``'s cloud
    record: its member record (a guest has none) and, on the MQTT path, whether the eufy
    app's MQTT selection serves it (the account's own rule,
    :func:`~..mqtt.selection.is_mqtt_device`, so a writable MQTT lock is always one the
    account connects). Reads the model's bundled data the client loaded at discovery."""
    if form is None:
        return LockControl(form=None, path=None, reason="no lock command route for this model")
    if form is LockForm.P2P_1911 and device.station_sn in (None, "", device.device_sn):
        return LockControl(
            form=form,
            path=None,
            reason="the lock takes its commands as Bluetooth frames through its station, "
            "and the device list pairs it to no station that would pass them on",
        )
    if form is LockForm.MQTT and not is_mqtt_device(device):
        return LockControl(form=form, path=None, reason=NOT_SELECTED_FOR_MQTT)
    if is_guest(device):
        return LockControl(
            form=form,
            path=None,
            reason="the account is a guest of the lock: no lock control",
            guest=True,
        )
    return LockControl(form=form, path=LockPath.MQTT if form is LockForm.MQTT else LockPath.STATION)


def refuse(control: LockControl, device_sn: str) -> NoReturn:
    """Raise the refusal of a control that cannot send: :class:`GuestAccessError` for a
    guest, :class:`UnsupportedError` with ``control.reason`` otherwise."""
    name = redact_serial(device_sn)
    if control.guest:
        raise GuestAccessError(f"{name}: {control.reason}", device_sn=device_sn)
    raise UnsupportedError(f"{name}: {control.reason}", device_sn=device_sn)


def check_control(control: LockControl, device_sn: str, path: LockPath) -> LockForm:
    """``control``'s form when ``path`` can send it; else the typed refusal, before sending
    (:func:`refuse`, or :class:`UnsupportedError` for another path)."""
    if control.path is None or control.form is None:
        refuse(control, device_sn)
    name = redact_serial(device_sn)
    if control.path is not path:
        raise UnsupportedError(
            f"{name} takes its commands over {control.path.value}, not {path.value}",
            device_sn=device_sn,
        )
    return control.form


@contextmanager
def building(device_sn: str) -> Iterator[None]:
    """Around the building of a command: a missing or malformed value of the cloud records
    or the host clock (:class:`~.actions.LockDataError`) raises :class:`UnsupportedError`
    naming it. Every other error is a fault of the code and passes as it is."""
    try:
        yield
    except LockDataError as err:
        raise UnsupportedError(f"{redact_serial(device_sn)}: {err}", device_sn=device_sn) from err


def phase_wait(default: float, deadline: float | None, now: float) -> float:
    """The bound of one wait of a command: its own ``default`` (the app's wait), cut to
    what is left at ``now`` before the call's ``deadline`` (None: the call has none)."""
    if deadline is None:
        return default
    return max(0.0, min(default, deadline - now))


def ends_wait(reading_state: LockState, target: LockState) -> bool:
    """Whether a reading taken while a command waits ends the wait: the asked state, or a
    fault state (the command did not move the bolt)."""
    return reading_state is target or reading_state in FAULT_STATES


@dataclass(slots=True)
class StateWait:
    """A command's wait for the state of its lock. A 1940 status report that comes after the
    send and before the lock accepted the command may be from before it: it counts once the
    lock accepts."""

    device_sn: str
    state: asyncio.Future[LockState] = field(kw_only=True)
    early: int | None = field(default=None, kw_only=True)
    """The code of the last 1940 status report that came since the command last went out and
    before the lock accepted it; None without one."""

    def refuse(self, command: int, code: int) -> None:
        """End the wait by a status report whose ``code`` is not 0."""
        if not self.state.done():
            serial = self.device_sn
            self.state.set_exception(
                CommandRejectedError(
                    command, code, f"{redact_serial(serial)}: status report", device_sn=serial
                )
            )

    def on_status(self, code: int, *, accepted: bool) -> bool:
        """Take the ``code`` of a 1940 status report that came after the send; whether it
        came before the lock ``accepted`` the command."""
        if not accepted:
            self.early = code
        elif code != 0:
            self.refuse(cm2.P2P_COMMAND, code)
        return not accepted

    def on_accepted(self, states: LockStates) -> None:
        """The lock accepted the command: its early status report counts from now."""
        if self.early:
            self.refuse(cm2.P2P_COMMAND, self.early)
        elif self.early is not None:
            states.on_accepted(self.device_sn)
