"""The lock state of smart locks: one merged reading per lock (:class:`LockStates`), kept for
a station's locks by :class:`StationLocks` and for locks no station serves by
:class:`ListedLocks`."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from .._logging import LogThrottle, redact_serial
from ..cloud.models import CloudDevice
from ..devices.capabilities import Capability, profile_for_serial
from ..devices.locks import (
    PUSH_STATES,
    STATE_CODES,
    LockReading,
    LockState,
    LockStateSource,
    state_of_code,
)
from ..devices.model_settings import lock_state_read
from ..devices.support import Support
from ..events import (
    GUARD_PUSH_MAX_AGE_SECONDS,
    GUARD_REPORT_SLACK_SECONDS,
    EventBus,
    LockStateChanged,
    ParamChanged,
    SecurityEvent,
    wall_ms,
)
from ..lock_commands import control
from ..lock_commands.actions import LockAction
from ..lock_commands.control import TARGET_STATES, ends_wait
from ..models import ValueSource
from .base import ParamReport

if TYPE_CHECKING:
    from . import Station

_LOGGER = logging.getLogger(__name__)

LOCK_PUSH_MAX_AGE_SECONDS: Final = GUARD_PUSH_MAX_AGE_SECONDS
"""A lock push whose event time is older than this is a redelivery, not news."""
LOCK_REPORT_SLACK_SECONDS: Final = GUARD_REPORT_SLACK_SECONDS
"""A lock push (or a cloud copy of the lock-state parameter) older than the lock's last
report by more than this is about an earlier change and is dropped; one inside it is
taken, as it may be the newer change on another clock."""

_SOURCES: Final[Mapping[ValueSource, LockStateSource]] = {
    ValueSource.P2P: LockStateSource.P2P,
    ValueSource.NOTIFY: LockStateSource.NOTIFY,
    ValueSource.CLOUD: LockStateSource.CLOUD,
}


_DATED_BY_ARRIVAL: Final = frozenset({LockStateSource.PUSH, LockStateSource.LOCK})
"""Sources whose reading is dated by its arrival: a parameter report after it replaces it
even when it repeats the value taken before."""


_MOVING: Final[Mapping[LockAction, LockState]] = {
    LockAction.LOCK: LockState.LOCKING,
    LockAction.UNLOCK: LockState.UNLOCKING,
}


@dataclass(frozen=True, slots=True)
class _Report:
    """The lock's latest dated parameter report or own status report."""

    at: int
    """Epoch ms it dates from (its arrival, or the cloud's upload time of a copy)."""
    state: LockState
    source: LockStateSource


@dataclass(slots=True)
class _Move:
    """A command of this client the lock took."""

    reading: LockReading
    """Locking or unlocking, from :attr:`~..devices.locks.LockStateSource.COMMAND`."""
    target: LockState
    sent_ms: int
    """Epoch ms the command was sent (:meth:`LockStates.watch`)."""
    waiting: bool = True
    """The command's call still waits; False: it failed or was cancelled (held)."""


def _ms(seconds: float | None) -> int | None:
    return None if seconds is None else int(seconds * 1000)


class LockStates:
    """One merged lock state per lock, from every source, ordered by report time.

    Sources (:class:`~..devices.locks.LockStateSource`):

    * the lock-state parameter of the lock's context (a station's dump or parameter
      notify, dated by its arrival; the device list's copy, dated by the cloud's upload
      time or undated);
    * a cloud push about the lock (its ``event_type``), dated by its event time (its
      arrival when it has none);
    * the lock's own status report, over a station session or the MQTT broker, dated by
      its arrival.

    The newest report wins:

    * a parameter report is taken when its value differs from the lock's last value (the
      lock's own report writes its code there, as one value is kept per lock), and also
      when it repeats but dates from after the push or status report the state came from
      (a dump taken after a push replaces it). A changed value from the device list's copy
      is dropped when it dates from before the lock's reading by more than
      :data:`LOCK_REPORT_SLACK_SECONDS`; an undated copy never replaces a dated reading;
    * a push is dropped when more than :data:`LOCK_PUSH_MAX_AGE_SECONDS` old, older than
      the last push taken, or older than the lock's last own status report or dated
      parameter report by more than :data:`LOCK_REPORT_SLACK_SECONDS` (those are dated by
      their arrival or the cloud, a push by the lock's or the cloud's clock). A push of
      another state than that last report, dated no later than it, may be older or newer
      than it: the reading is unsettled (:meth:`unsettled`) until a report taken settles
      it; it does not end a command's wait;
    * while a command is out (from its send to the end of its wait or hold), a device list's
      copy undated or dated before the send cannot tell what the command did: it never ends
      the wait or the hold, and leaves the reading unsettled when it names another state;
    * the lock's own status report is always taken.

    No reading keeps a command from being sent: any of them can be old. What a lock that
    accepted a command and reported nothing is taken to be, see :meth:`stands`.

    A command of this client the lock took makes it read locking or unlocking
    (:meth:`begin_move`) until a report ends the command's wait, or, when its call failed
    or was cancelled, until the lock's next report taken, at most
    :data:`~..lock_commands.control.LOCK_CONFIRM_TIMEOUT` after the take (:meth:`end_move`).

    Subclasses name the locks and their parameter reports.
    """

    def __init__(self, bus: EventBus, *, now_ms: Callable[[], int] = wall_ms) -> None:
        self._bus = bus
        self._now_ms = now_ms
        self._readings: dict[str, LockReading] = {}
        self._raw: dict[str, str] = {}
        """Per lock, the lock-state value last taken (a parameter's, or the code of the
        lock's own report)."""
        self._push_ms: dict[str, int] = {}
        """Per lock, the time of the last push or own status report taken (epoch ms)."""
        self._pushed_ms: dict[str, int] = {}
        """Per lock, the event time of the last push taken (epoch ms)."""
        self._last_report: dict[str, _Report] = {}
        """Per lock, its latest dated parameter report or own status report."""
        self._unsettled: set[str] = set()
        """Locks whose reading may not be their last state: a push that may be older than the
        lock's last report, or any report from before an unconfirmed command
        (:meth:`unconfirmed`)."""
        self._unsettled_log = LogThrottle()
        self._watchers: dict[str, list[Callable[[LockReading], None]]] = {}
        self._sent_ms: dict[str, int] = {}
        """Per lock a command waits for, the epoch ms it was sent."""
        self._moving: dict[str, _Move] = {}
        """Per lock, locking or unlocking: a command of this client the lock took, while it
        waits and, after its call failed or was cancelled, until the lock's next report or
        the hold's expiry."""
        self._hold_expiry: dict[str, asyncio.TimerHandle] = {}
        """Per lock held by a failed or cancelled command, the end of the hold
        (:data:`~..lock_commands.control.LOCK_CONFIRM_TIMEOUT` after the take)."""

    # ── the locks (subclasses) ───────────────────────────────────────────────

    def _lock_devices(self) -> Iterable[CloudDevice]:
        raise NotImplementedError

    def param_of(self, device: CloudDevice) -> int | None:
        """The parameter ``device`` reports its lock state in, in its context; None for a
        device that is no graded lock."""
        raise NotImplementedError

    def _report(self, device: CloudDevice, param_id: int) -> ParamReport | None:
        raise NotImplementedError

    @property
    def _station_sn(self) -> str | None:
        return None

    # ── reading ──────────────────────────────────────────────────────────────

    def reading(self, device_sn: str) -> LockReading | None:
        """The lock's reading: locking or unlocking while a command it took is unconfirmed
        (:meth:`begin_move`), else its last report taken."""
        move = self._moving.get(device_sn)
        return move.reading if move is not None else self._readings.get(device_sn)

    def taken(self, device_sn: str) -> LockReading | None:
        """The lock's last report taken, without a command's locking or unlocking."""
        return self._readings.get(device_sn)

    def stands(self, device_sn: str, state: LockState) -> bool:
        """Whether the lock's last report taken is ``state`` and nothing puts it in doubt
        (:meth:`unsettled`). Alone it proves nothing, as it can be old: it only decides what
        a lock that accepted a command for ``state`` and then reported no other state for
        the whole state wait is taken to be."""
        reading = self.taken(device_sn)
        return reading is not None and reading.state is state and not self.unsettled(device_sn)

    def unsettled(self, device_sn: str) -> bool:
        """Whether the lock's last report taken may not be its last state: a push of another
        state than the report before it, dated no later (the order of the two is unknown),
        which does not end a command's wait either, or a report from before a command for
        another state that ended unconfirmed (:meth:`unconfirmed`). The next report taken
        settles it."""
        return device_sn in self._unsettled

    def serves(self, device_sn: str) -> bool:
        """Whether ``device_sn`` is one of the devices these states are kept for (its own
        status reports are taken whether or not its model names a lock-state parameter)."""
        return any(d.device_sn == device_sn for d in self._lock_devices())

    def _graded(self, device_sn: str) -> bool:
        """Whether ``device_sn`` is one of these devices and its model names a lock-state
        parameter (a lock whose pushes are read)."""
        return any(
            d.device_sn == device_sn and self.param_of(d) is not None for d in self._lock_devices()
        )

    def watch(self, device_sn: str, callback: Callable[[LockReading], None]) -> Callable[[], None]:
        """Call ``callback`` with every reading taken for ``device_sn`` (a repeated state
        included) until the returned unsubscribe is called. For a command sent now, one per
        lock at a time."""
        watchers = self._watchers.setdefault(device_sn, [])
        watchers.append(callback)
        self._sent_ms[device_sn] = self._now_ms()

        def unsubscribe() -> None:
            if callback in watchers:
                watchers.remove(callback)
                self._sent_ms.pop(device_sn, None)

        return unsubscribe

    # ── reports ──────────────────────────────────────────────────────────────

    def refresh(self) -> None:
        """Take each lock's state parameter where it is news (see the class docstring)."""
        for device in self._lock_devices():
            param = self.param_of(device)
            if param is None:
                continue
            report = self._report(device, param)
            if report is None:
                continue
            device_sn = device.device_sn
            at = _ms(report.at)
            if at is not None:
                source = _SOURCES.get(report.source, LockStateSource.P2P)
                self._dated(device_sn, _Report(at, state_of_code(report.value), source))
            if self._raw.get(device_sn) == report.value:
                if not self._after_push(device_sn, at):
                    continue
            elif report.source is ValueSource.CLOUD and self._older_copy(device_sn, at):
                continue
            early = report.source is ValueSource.CLOUD and self._before_command(device_sn, at)
            if early and self.stands(device_sn, state_of_code(report.value)):
                continue
            self._raw[device_sn] = report.value
            self._set(
                device_sn,
                LockReading(
                    state=state_of_code(report.value),
                    source=_SOURCES.get(report.source, LockStateSource.P2P),
                    raw=report.value,
                    observed_at=report.at,
                ),
                unsettled=early,
                early=early,
            )

    def _dated(self, device_sn: str, report: _Report) -> None:
        """Keep ``report`` as the lock's last dated report unless one dates from later."""
        last = self._last_report.get(device_sn)
        if last is None or report.at >= last.at:
            self._last_report[device_sn] = report

    def _after_push(self, device_sn: str, at: int | None) -> bool:
        """Whether a report dated ``at`` replaces the push the lock's state came from."""
        reading = self._readings.get(device_sn)
        if reading is None or reading.source not in _DATED_BY_ARRIVAL or at is None:
            return False
        return at > self._push_ms[device_sn]

    def _older_copy(self, device_sn: str, at: int | None) -> bool:
        """Whether a cloud copy dated ``at`` (None: undated) is older than the lock's
        reading: undated against a dated reading, or dated before it by more than the
        slack."""
        reading = self._readings.get(device_sn)
        held = None if reading is None else _ms(reading.observed_at)
        if reading is None or held is None:
            return False
        return at is None or at < held - LOCK_REPORT_SLACK_SECONDS * 1000

    def _before_command(self, device_sn: str, at: int | None) -> bool:
        """Whether a command is out and a cloud copy dated ``at`` (None: undated) is not
        known to date from after its send."""
        move = self._moving.get(device_sn)
        sent = self._sent_ms.get(device_sn, None if move is None else move.sent_ms)
        return sent is not None and (at is None or at < sent)

    def on_param(self, event: ParamChanged) -> None:
        if any(self.param_of(d) == event.param_id for d in self._lock_devices()):
            self.refresh()

    def on_push(self, event: SecurityEvent) -> bool:
        """Take a cloud push about one of these locks; whether it set a state."""
        device_sn, event_type = event.device_sn, event.event_type
        if device_sn is None or event_type is None or event_type not in PUSH_STATES:
            return False
        if not self._graded(device_sn):
            return False
        now = self._now_ms()
        at = now if event.event_time_ms is None else event.event_time_ms
        if (
            now - at > LOCK_PUSH_MAX_AGE_SECONDS * 1000
            or at < self._pushed_ms.get(device_sn, at)
            or at < self._report_at(device_sn, at) - LOCK_REPORT_SLACK_SECONDS * 1000
        ):
            _LOGGER.debug("%s: dropping a lock push older than its state", redact_serial(device_sn))
            return False
        state = PUSH_STATES[event_type]
        unsettled = self._predates_report(device_sn, at, state)
        self._push_ms[device_sn] = self._pushed_ms[device_sn] = at
        self._set(
            device_sn,
            LockReading(
                state=state,
                source=LockStateSource.PUSH,
                event_type=event_type,
                observed_at=at / 1000,
            ),
            unsettled=unsettled,
        )
        return True

    def _report_at(self, device_sn: str, default: int) -> int:
        last = self._last_report.get(device_sn)
        return default if last is None else last.at

    def _predates_report(self, device_sn: str, at: int, state: LockState) -> bool:
        """Whether a push of ``state`` dated ``at`` may be older than the lock's last dated
        report: another state than that report's, dated no later (on another clock)."""
        last = self._last_report.get(device_sn)
        if last is None or not (at <= last.at and state is not last.state):
            return False
        if self._unsettled_log.should_log(device_sn):
            _LOGGER.debug(
                "%s: lock push (%s) dated %d ms, last report (%s: %s) dated %d ms: order unknown",
                redact_serial(device_sn),
                state.value,
                at,
                last.source.value,
                last.state.value,
                last.at,
            )
        return True

    def on_report(self, device_sn: str, state_code: int) -> None:
        """Take the lock's own status report (a lock-state code), news from now; its code
        becomes the lock's last value, so a later parameter report of another value is
        news."""
        now = self._now_ms()
        self._push_ms[device_sn] = now
        self._dated(device_sn, _Report(now, state_of_code(state_code), LockStateSource.LOCK))
        self._raw[device_sn] = str(state_code)
        self._set(
            device_sn,
            LockReading(
                state=state_of_code(state_code),
                source=LockStateSource.LOCK,
                raw=str(state_code),
                observed_at=now / 1000,
            ),
        )

    def on_already(self, device_sn: str, state: LockState) -> None:
        """Take the lock's answer that it already is in ``state`` as its own report."""
        self.on_report(device_sn, STATE_CODES[state])

    def unconfirmed(self, device_sn: str, target: LockState) -> None:
        """A command for ``target`` was sent and its call ended without the lock's word on
        its state (a timeout, a lost connection, a cancel): the lock may have moved, so a
        last report of another state is in doubt until the next one."""
        reading = self.taken(device_sn)
        if reading is not None and reading.state is not target:
            self._unsettled.add(device_sn)

    def _set(
        self,
        device_sn: str,
        reading: LockReading,
        *,
        unsettled: bool = False,
        early: bool = False,
    ) -> None:
        old = self.reading(device_sn)
        self._readings[device_sn] = reading
        if unsettled:
            self._unsettled.add(device_sn)
        else:
            self._unsettled.discard(device_sn)
        move = self._moving.get(device_sn)
        # A command's own wait goes on past a report that does not end it (a stale dump, a
        # push that may predate the last report); a failed or cancelled command's hold ends
        # at the lock's next report. A copy from before the command ends neither.
        if (
            move is not None
            and not early
            and (not move.waiting or (not unsettled and ends_wait(reading.state, move.target)))
        ):
            del self._moving[device_sn]
            self._end_hold(device_sn)
        for watcher in list(self._watchers.get(device_sn, ())):
            watcher(reading)
        self._emit(device_sn, old)

    def _emit(self, device_sn: str, old: LockReading | None) -> None:
        reading = self.reading(device_sn)
        if reading is None:
            return
        self._bus.emit(
            LockStateChanged(
                device_sn=device_sn,
                state=reading.state,
                source=reading.source,
                station_sn=self._station_sn,
                raw=reading.raw,
                event_type=reading.event_type,
                observed_at=reading.observed_at,
                changed=old is None or old.state is not reading.state,
            )
        )

    # ── a command's move ─────────────────────────────────────────────────────

    def begin_move(self, device_sn: str, action: LockAction) -> float:
        """The lock took a lock or unlock of this client: it reads locking or unlocking
        (``source`` :attr:`~..devices.locks.LockStateSource.COMMAND`) until a report that
        ends the command's wait (:func:`~..lock_commands.control.ends_wait`). Returns the
        take's loop time for :meth:`end_move`."""
        old = self.reading(device_sn)
        self._end_hold(device_sn)  # this command's move replaces a held one
        self._moving[device_sn] = _Move(
            reading=LockReading(
                state=_MOVING[action],
                source=LockStateSource.COMMAND,
                observed_at=self._now_ms() / 1000,
            ),
            target=TARGET_STATES[action],
            sent_ms=self._sent_ms.get(device_sn, self._now_ms()),
        )
        self._emit(device_sn, old)
        return asyncio.get_running_loop().time()

    def end_move(self, device_sn: str, *, taken_at: float | None, keep: bool) -> None:
        """A command's call ended. Not taken (``taken_at`` None): an earlier command's hold
        stays as it is. Taken and ``keep`` (its wait failed or was cancelled): the lock
        reads locking or unlocking until its next report, at most
        :data:`~..lock_commands.control.LOCK_CONFIRM_TIMEOUT` after the take. Else the lock
        reads its last report again (unknown, from ``COMMAND``, with nothing reported)."""
        move = self._moving.get(device_sn)
        if taken_at is None or move is None or not move.waiting:
            return
        if keep:
            move.waiting = False
            self._hold_expiry[device_sn] = asyncio.get_running_loop().call_at(
                taken_at + control.LOCK_CONFIRM_TIMEOUT, self._expire_hold, device_sn
            )
            return
        del self._moving[device_sn]
        self._no_report(device_sn)
        self._emit(device_sn, move.reading)

    def _no_report(self, device_sn: str) -> None:
        """A move ended: a lock with nothing reported before it reads unknown, from
        :attr:`~..devices.locks.LockStateSource.COMMAND`."""
        if device_sn not in self._readings:
            self._readings[device_sn] = LockReading(
                state=LockState.UNKNOWN, source=LockStateSource.COMMAND
            )

    def _end_hold(self, device_sn: str) -> None:
        timer = self._hold_expiry.pop(device_sn, None)
        if timer is not None:
            timer.cancel()

    def _expire_hold(self, device_sn: str) -> None:
        # A loop callback: an error is logged; the lock reads its last report again.
        try:
            del self._hold_expiry[device_sn]
            move = self._moving.pop(device_sn, None)
            if move is not None:
                self._no_report(device_sn)
                self._emit(device_sn, move.reading)
        except Exception:
            _LOGGER.exception("%s: lock hold expiry failed", redact_serial(device_sn))

    def close(self) -> None:
        """Cancel every held lock's expiry."""
        for timer in self._hold_expiry.values():
            timer.cancel()
        self._hold_expiry.clear()


def is_graded_lock(device: CloudDevice) -> bool:
    """Whether ``device`` is graded :attr:`~..devices.capabilities.Capability.LOCK` for its
    product code (the file of :attr:`~..cloud.models.CloudDevice.product_code` has a
    ``lock`` block). Reads that file on its first call: off the event loop, or after the
    client loaded the device list's models."""
    profile = profile_for_serial(device.device_sn, device.product_code)
    return profile is not None and profile.support(Capability.LOCK) is not Support.UNKNOWN


class StationLocks(LockStates):
    """The lock state of every device on a station graded
    :attr:`~..devices.capabilities.Capability.LOCK` (:class:`LockStates`): the lock-state
    parameter of its context as the station last reported it (over the cloud's copy)."""

    def __init__(
        self, station: Station, bus: EventBus, *, now_ms: Callable[[], int] = wall_ms
    ) -> None:
        super().__init__(bus, now_ms=now_ms)
        self._station = station

    def _lock_devices(self) -> Iterable[CloudDevice]:
        return self._station.devices

    @property
    def _station_sn(self) -> str | None:
        return self._station.serial

    def param_of(self, device: CloudDevice) -> int | None:
        if not is_graded_lock(device):
            return None
        read = lock_state_read(device.product_code)
        if read is None:
            return None
        station = self._station
        if device is station.device and station.is_standalone:
            return read.param_for(standalone=True)
        return read.param_for(station._connect_type_of(device.device_sn))

    def _report(self, device: CloudDevice, param_id: int) -> ParamReport | None:
        return self._station._param_report(device, param_id)


class ListedLocks(LockStates):
    """The lock state of the listed locks no station of the client serves
    (:class:`LockStates`), each its own: the device list's copy of its lock-state
    parameter, pushes and its own status reports (over the MQTT broker).

    ``devices`` gives those locks' current device-list entries; events name no station.
    """

    def __init__(
        self,
        bus: EventBus,
        devices: Callable[[], Iterable[CloudDevice]],
        *,
        now_ms: Callable[[], int] = wall_ms,
    ) -> None:
        super().__init__(bus, now_ms=now_ms)
        self._devices = devices

    def _lock_devices(self) -> Iterable[CloudDevice]:
        return self._devices()

    def param_of(self, device: CloudDevice) -> int | None:
        if not is_graded_lock(device):
            return None
        read = lock_state_read(device.product_code)
        return None if read is None else read.param_for(standalone=True)

    def _report(self, device: CloudDevice, param_id: int) -> ParamReport | None:
        cloud = next((p for p in device.cloud_params if p.param_id == param_id), None)
        return (
            None if cloud is None else ParamReport(cloud.value, ValueSource.CLOUD, cloud.updated_at)
        )
