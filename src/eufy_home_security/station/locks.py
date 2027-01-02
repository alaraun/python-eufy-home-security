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
    LOCK_OFFLINE_EVENT,
    PUSH_STATES,
    STATE_CODES,
    LockBattery,
    LockReading,
    LockState,
    LockStateSource,
    state_of_code,
)
from ..devices.model_settings import BatteryRead, battery_reads, lock_state_read
from ..devices.support import Support
from ..events import (
    GUARD_PUSH_MAX_AGE_SECONDS,
    GUARD_REPORT_SLACK_SECONDS,
    EventBus,
    LockBatteryChanged,
    LockStateChanged,
    ParamChanged,
    SecurityEvent,
    wall_ms,
)
from ..lock_commands import control
from ..lock_commands.actions import LockAction
from ..lock_commands.control import TARGET_STATES, ends_wait
from ..models import PARAM_DEV_STATUS, ValueSource
from .base import ParamReport

if TYPE_CHECKING:
    from . import Station

_LOGGER = logging.getLogger(__name__)

LOCK_PUSH_MAX_AGE_SECONDS: Final = GUARD_PUSH_MAX_AGE_SECONDS
"""A lock push whose event time is older than this is a redelivery, not news."""
LOCK_REPORT_SLACK_SECONDS: Final = GUARD_REPORT_SLACK_SECONDS
"""A lock push (or a cloud copy of the lock-state parameter) older than the lock's last
report by more than this is about an earlier change and is dropped; one inside it may be
the newer change on another clock, and is taken unless it would close an open reading
(:data:`_CLOSED`)."""

_SOURCES: Final[Mapping[ValueSource, LockStateSource]] = {
    ValueSource.P2P: LockStateSource.P2P,
    ValueSource.NOTIFY: LockStateSource.NOTIFY,
    ValueSource.CLOUD: LockStateSource.CLOUD,
}


_DATED_BY_ARRIVAL: Final = frozenset({LockStateSource.PUSH, LockStateSource.LOCK})
"""Sources whose reading is dated by its arrival: a parameter report after it replaces it
even when it repeats the value taken before."""


_CLOSED: Final = frozenset({LockState.LOCKED, LockState.LOCKING, LockState.PRIVACY_MODE})
"""The states that say the door is, or is being, locked. Every other one counts as open: a
report that may be older never replaces it with one of these."""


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


_BROKER: Final = 0
"""The link of a report that came over the MQTT broker (a station's links count from 1)."""
_NO_LINK: Final = -1
"""No link: the station's is down, or a lost broker connection put the report in the past."""


@dataclass(slots=True)
class _Sent:
    """A command's send, against which the reports taken while it is out are judged."""

    ms: int
    """Epoch ms."""
    held: str | None
    """The lock-state value the lock's station had reported by then on the link up now (its
    dump or notify) and has only repeated since; None without one."""


@dataclass(slots=True)
class _Move:
    """A command of this client the lock took."""

    reading: LockReading
    """Locking or unlocking, from :attr:`~..devices.locks.LockStateSource.COMMAND`."""
    target: LockState
    sent: _Sent | None
    """The command's send (:meth:`LockStates.watch`)."""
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
      :data:`LOCK_REPORT_SLACK_SECONDS`. Inside that bound it may be the newer one, on
      another clock: it replaces a closed reading (locked, locking, privacy mode), never an
      open one, which another state then leaves unsettled. An undated copy never replaces a
      dated reading;
    * a push is dropped when more than :data:`LOCK_PUSH_MAX_AGE_SECONDS` old, older than
      the last push taken, or older than the lock's last own status report or dated
      parameter report by more than :data:`LOCK_REPORT_SLACK_SECONDS` (those are dated by
      their arrival or the cloud, a push by the lock's or the cloud's clock). A push of
      another state than that last report, dated no later than it, may be older or newer
      than it: the reading is unsettled (:meth:`unsettled`) until a report taken settles
      it. The push is taken, without ending a command's wait, unless it says locked and
      that report an open state: then the reading stays;
    * a parameter report from the lock's station that repeats a value read from the device
      list's copy is taken too: the station vouches for it. A station's value that arrived
      before the lock's own last status report is never taken after it;
    * while a command is out (from its send to the end of its wait or hold), a report from
      before the send cannot tell what the command did and never ends the wait: a push dated
      before it, a device list's copy undated or dated before it, a station's value that came
      in before it, or a dump that only repeats the value the station had reported on this
      link by then.
      The copy and the dump do not end the hold either, and leave the reading unsettled when
      they name another state than the one standing;
    * after a push that calls the lock offline, a closed state in a dump that lists the lock
      as offline too is not taken: the value may date from before. It counts as seen;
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
        lock's own report) or that of a later copy kept out (:meth:`_older_copy`)."""
        self._kept_out: set[str] = set()
        """Locks whose value in :attr:`_raw` is a copy kept out: until the next report taken, a
        station's report of it is news."""
        self._push_ms: dict[str, int] = {}
        """Per lock, the time of the last push or own status report taken (epoch ms)."""
        self._pushed_ms: dict[str, int] = {}
        """Per lock, the event time of the last push taken (epoch ms)."""
        self._last_report: dict[str, _Report] = {}
        """Per lock, its latest dated parameter report or own status report."""
        self._unsettled: set[str] = set()
        """Locks whose reading may not be their last state: a push that may be older than the
        lock's last report, an open reading kept over a push or copy of a closed state that
        may be newer, or any report from before an unconfirmed command (:meth:`unconfirmed`)
        or a movement (:meth:`on_moving`)."""
        self._unsettled_log = LogThrottle()
        self._watchers: dict[str, list[Callable[[LockReading], None]]] = {}
        self._sent: dict[str, _Sent] = {}
        """Per lock a command waits for, its send."""
        self._live: dict[str, tuple[int, int]] = {}
        """Per lock, its last report over a session or the broker: the time it dates from
        (epoch ms) and the station link it came on (:meth:`_link`)."""
        self._station_value: dict[str, tuple[int, int]] = {}
        """Per lock, the same of the last lock-state value its station reported."""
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

    def _link(self) -> int:
        """The link the lock's reports other than the broker's come on now: its station's
        (the generation), :data:`_NO_LINK` while that is down; :data:`_BROKER` for a lock
        without a station."""
        return _BROKER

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
        """Whether the lock's last report taken is ``state``, nothing puts it in doubt
        (:meth:`unsettled`), and it came in a push or from the lock's station or the lock
        itself on the link that is up now: a move could have been missed since an earlier
        link, and the device list's copy (the cached list's too) says nothing of when the
        lock was last heard. Alone it proves nothing: it only decides what a lock that
        accepted a command for ``state`` and then reported no other state for the whole
        state wait is taken to be."""
        reading = self.taken(device_sn)
        if reading is None or reading.state is not state or self.unsettled(device_sn):
            return False
        if reading.source is LockStateSource.PUSH:
            return True
        live = self._live.get(device_sn)
        return (
            reading.source is not LockStateSource.CLOUD
            and live is not None
            and live[1] != _NO_LINK
            and live[1] in (_BROKER, self._link())
        )

    def unsettled(self, device_sn: str) -> bool:
        """Whether the lock's last report taken may not be its last state: a push of another
        state than the report before it, dated no later (the order of the two is unknown),
        which does not end a command's wait either, a report kept over such a push or device
        list's copy, a report from before a command for another state that ended unconfirmed
        (:meth:`unconfirmed`), or one from before the lock said that it moves
        (:meth:`on_moving`). The next report taken settles it."""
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
        self._sent[device_sn] = _Sent(self._now_ms(), self._held(device_sn))

        def unsubscribe() -> None:
            if callback in watchers:
                watchers.remove(callback)
                self._sent.pop(device_sn, None)

        return unsubscribe

    def _held(self, device_sn: str) -> str | None:
        """The lock-state value the lock's station last reported, when that came on the link
        up now: a dump on a new link is news, also when it repeats. A value not taken yet
        (its dump has not settled) counts as this link's."""
        link = self._link()
        if link == _NO_LINK:
            return None
        device = next((d for d in self._lock_devices() if d.device_sn == device_sn), None)
        param = None if device is None else self.param_of(device)
        report = None if device is None or param is None else self._report(device, param)
        if report is None or report.source is ValueSource.CLOUD:
            return None
        read_at, read_on = self._station_value.get(device_sn, (0, _NO_LINK))
        return report.value if read_on == link or (_ms(report.at) or 0) > read_at else None

    # ── reports ──────────────────────────────────────────────────────────────

    def refresh(self) -> None:
        """Take each lock's state parameter where it is news (see the class docstring)."""
        self._read_params()

    def _read_params(self, *, partial: bool = False) -> None:
        """:meth:`refresh`; ``partial``: in the middle of a dump, whose other values can follow."""
        for device in self._lock_devices():
            param = self.param_of(device)
            if param is None:
                continue
            report = self._report(device, param)
            if report is None:
                continue
            device_sn = device.device_sn
            if self._from_before_outage(device, report, partial=partial):
                self._raw[device_sn] = report.value  # seen: no news after a later push
                continue
            at = _ms(report.at)
            if at is not None:
                source = _SOURCES.get(report.source, LockStateSource.P2P)
                self._dated(device_sn, _Report(at, state_of_code(report.value), source))
            copy = report.source is ValueSource.CLOUD
            if at is not None and not copy:
                if at > self._station_value.get(device_sn, (0, _NO_LINK))[0]:
                    self._station_value[device_sn] = (at, self._link())
                if self._before_own_report(device_sn, at):
                    continue
                self._heard(device_sn, at, self._link())
            repeats = not copy and self._repeats_held(device_sn, report)
            if (
                self._raw.get(device_sn) == report.value
                and not self._after_push(device_sn, at)
                and (copy or not (self._is_copy(device_sn) or device_sn in self._kept_out))
            ):
                continue
            if copy and self._older_copy(device_sn, at, report.value):
                continue
            early = repeats or self._before_command(device_sn, at)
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

    def _from_before_outage(
        self, device: CloudDevice, report: ParamReport, *, partial: bool
    ) -> bool:
        """Whether ``report`` is a dump's closed state of a lock that a push called offline and
        its station still lists so: it may date from before, while the bolt can have been turned
        by hand. A notify is the lock's own word, and an open state is the safe one. In a
        ``partial`` dump the lock's status can still follow: such a state waits for the end."""
        return (
            self._called_offline(device.device_sn)
            and report.source is ValueSource.P2P
            and state_of_code(report.value) in _CLOSED
            and (partial or self._listed_offline(device))
        )

    def _called_offline(self, device_sn: str) -> bool:
        """Whether the lock's reading is the push that calls it offline."""
        reading = self._readings.get(device_sn)
        return reading is not None and reading.event_type == LOCK_OFFLINE_EVENT

    def _listed_offline(self, device: CloudDevice) -> bool:
        """Whether the lock's station says it does not reach the lock."""
        return False

    def _dated(self, device_sn: str, report: _Report) -> None:
        """Keep ``report`` as the lock's last dated report unless one dates from later."""
        last = self._last_report.get(device_sn)
        if last is None or report.at >= last.at:
            self._last_report[device_sn] = report

    def _before_own_report(self, device_sn: str, at: int) -> bool:
        """Whether a station's value that arrived at ``at`` is older than the lock's own last
        status report (a held value read again). A report dated ahead of the clock (set back
        since) orders nothing."""
        last = self._last_report.get(device_sn)
        return (
            last is not None
            and last.source is LockStateSource.LOCK
            and at < last.at <= self._now_ms()
        )

    def _heard(self, device_sn: str, at: int, link: int) -> None:
        """Keep the time and link of the lock's newest report over a session or the broker
        (a held value read again keeps its own)."""
        live = self._live.get(device_sn)
        if live is None or at > live[0]:
            self._live[device_sn] = (at, link)

    def missed(self, device_sn: str) -> None:
        """The lock's broker connection went down: a report may be missed, so its last one,
        when it came over the broker, no longer stands for a silent lock (:meth:`stands`)
        until the next."""
        if (live := self._live.get(device_sn)) is not None and live[1] == _BROKER:
            self._live[device_sn] = (live[0], _NO_LINK)

    def _is_copy(self, device_sn: str) -> bool:
        """Whether the lock's reading is the device list's copy."""
        reading = self._readings.get(device_sn)
        return reading is not None and reading.source is LockStateSource.CLOUD

    def _after_push(self, device_sn: str, at: int | None) -> bool:
        """Whether a report dated ``at`` that repeats the last value may be news: after the
        push or status report the lock's reading came from, or when that value was kept out
        for the reading (:meth:`_older_copy`)."""
        reading = self._readings.get(device_sn)
        if reading is None or at is None:
            return False
        if reading.source in _DATED_BY_ARRIVAL:
            return at > self._push_ms[device_sn]
        return reading.raw != self._raw[device_sn]

    def _older_copy(self, device_sn: str, at: int | None, value: str) -> bool:
        """Whether a cloud copy of ``value`` dated ``at`` (None: undated) is dropped for the
        lock's reading: undated against a dated reading, dated before it by more than the
        slack, or dated before an open reading (or a later open report) at all. Inside the
        slack the order is unknown: a reading of another state is then unsettled, and the
        value counts as seen, so the next one is news against it."""
        reading = self._readings.get(device_sn)
        held = None if reading is None else _ms(reading.observed_at)
        if reading is None or held is None:
            return False
        if at is None or at < held - LOCK_REPORT_SLACK_SECONDS * 1000:
            return True
        # Two copies of one second are on one clock: the later list has the later state.
        before = at < held or (at == held and reading.source is not LockStateSource.CLOUD)
        last = self._last_report.get(device_sn)
        # A push about a change the lock reported too dates the reading back.
        if last is not None and last.state not in _CLOSED:
            before = before or at < last.at
        if not before or reading.state in _CLOSED:
            return False
        self._raw[device_sn] = value
        self._kept_out.add(device_sn)
        state = state_of_code(value)
        if state is not reading.state:
            self._unsettled.add(device_sn)
            kept = _Report(held, reading.state, reading.source)
            self._log_unknown_order(device_sn, "list copy", state, at, kept)
        return True

    def _before_command(self, device_sn: str, at: int | None) -> bool:
        """Whether a command is out and a report dated ``at`` (None: undated) is not known
        to date from after its send."""
        sent = self._send_of(device_sn)
        return sent is not None and (at is None or at < sent.ms)

    def _repeats_held(self, device_sn: str, report: ParamReport) -> bool:
        """Whether a command is out and the station's ``report`` is a dump that only repeats
        the value held at the send. Another value ends that: the held one is news again."""
        sent = self._send_of(device_sn)
        if sent is None or sent.held is None:
            return False
        if sent.held != report.value:
            sent.held = None
            return False
        return report.source is ValueSource.P2P

    def _send_of(self, device_sn: str) -> _Sent | None:
        """The send of the command that waits for the lock or holds its move."""
        move = self._moving.get(device_sn)
        return self._sent.get(device_sn, None if move is None else move.sent)

    def on_param(self, event: ParamChanged) -> None:
        """Take a changed lock-state parameter at once; a closed state in a dump only when the
        whole dump is in (:meth:`refresh`) while a push calls that lock offline."""
        if any(self.param_of(d) == event.param_id for d in self._lock_devices()):
            self._read_params(partial=event.source is ValueSource.P2P)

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
        early = self._before_command(device_sn, at)
        predates = self._predates_report(device_sn, at, state)
        unsettled = predates or (early and self.unsettled(device_sn))
        self._pushed_ms[device_sn] = at
        if predates and state in _CLOSED and self._last_report[device_sn].state not in _CLOSED:
            self._unsettled.add(device_sn)
            return False
        self._push_ms[device_sn] = at
        self._set(
            device_sn,
            LockReading(
                state=state,
                source=LockStateSource.PUSH,
                event_type=event_type,
                observed_at=at / 1000,
            ),
            unsettled=unsettled,
            early=early,
        )
        return True

    def _report_at(self, device_sn: str, default: int) -> int:
        last = self._last_report.get(device_sn)
        return default if last is None else last.at

    def known_before(self, device_sn: str) -> float:
        """The epoch time in seconds before which the lock's reading knows every dated report:
        just after its latest report or push. One of them may date from after the reading."""
        last = max(self._report_at(device_sn, 0), self._pushed_ms.get(device_sn, 0))
        return (last + 1) / 1000

    def _predates_report(self, device_sn: str, at: int, state: LockState) -> bool:
        """Whether a push of ``state`` dated ``at`` may be older than the lock's last dated
        report: another state than that report's, dated no later (on another clock)."""
        last = self._last_report.get(device_sn)
        if last is None or not (at <= last.at and state is not last.state):
            return False
        self._log_unknown_order(device_sn, "push", state, at, last)
        return True

    def _log_unknown_order(
        self, device_sn: str, what: str, state: LockState, at: int, last: _Report
    ) -> None:
        if self._unsettled_log.should_log((device_sn, what)):
            _LOGGER.debug(
                "%s: lock %s (%s) dated %d ms, last report (%s: %s) dated %d ms: order unknown",
                redact_serial(device_sn),
                what,
                state.value,
                at,
                last.source.value,
                last.state.value,
                last.at,
            )

    def on_report(
        self, device_sn: str, state_code: int, *, broker: bool = False, confirms: bool = True
    ) -> None:
        """Take the lock's own status report (a lock-state code; ``broker``: it came over the
        MQTT broker), news from now; its code becomes the lock's last value, so a later
        parameter report of another value is news. ``confirms`` False: it is not about the
        command that waits for the lock, whose wait goes on."""
        now = self._now_ms()
        self._push_ms[device_sn] = now
        self._dated(device_sn, _Report(now, state_of_code(state_code), LockStateSource.LOCK))
        self._heard(device_sn, now, _BROKER if broker else self._link())
        self._raw[device_sn] = str(state_code)
        self._set(
            device_sn,
            LockReading(
                state=state_of_code(state_code),
                source=LockStateSource.LOCK,
                raw=str(state_code),
                observed_at=now / 1000,
            ),
            early=not confirms,
        )

    def on_accepted(self, device_sn: str) -> None:
        """The lock accepted the command that waits, after a status report that could not end
        its wait yet (:meth:`on_report`, ``confirms`` False): the lock's last report taken
        counts for it now, unless it is in doubt."""
        reading = self.taken(device_sn)
        if reading is not None and not self.unsettled(device_sn):
            self._set(device_sn, reading)

    def on_moving(self, device_sn: str) -> None:
        """The lock reported that it moves or calibrates, in a message that gives no reading:
        its last report is in doubt (:meth:`unsettled`) until the next."""
        self._unsettled.add(device_sn)

    def on_battery(self, device_sn: str, level: int) -> None:
        """Take the battery level of the lock's own status report (0: it named none). A
        station's lock reports its level in the station's parameters; nothing is kept here."""

    def on_already(self, device_sn: str, state: LockState, *, broker: bool = False) -> None:
        """Take the lock's answer that it already is in ``state`` as its own report."""
        self.on_report(device_sn, STATE_CODES[state], broker=broker)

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
        self._kept_out.discard(device_sn)
        if unsettled:
            self._unsettled.add(device_sn)
        else:
            self._unsettled.discard(device_sn)
        move = self._moving.get(device_sn)
        # A command's own wait goes on past a report that does not end it (a stale dump, a
        # push that may predate the last report); a failed or cancelled command's hold ends
        # at the lock's next report. An early report ends no wait, and a hold only when it is a
        # push or the lock's own.
        if move is not None and (
            (not unsettled and not early and ends_wait(reading.state, move.target))
            if move.waiting
            else (not early or reading.source in _DATED_BY_ARRIVAL)
        ):
            del self._moving[device_sn]
            self._end_hold(device_sn)
        for watcher in () if early else list(self._watchers.get(device_sn, ())):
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
            sent=self._sent.get(device_sn),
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

    def _link(self) -> int:
        session = self._station.session
        return session.link_generation if session.connected else _NO_LINK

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

    def dumped_params(self) -> dict[str, tuple[int, ...]]:
        """Per paired lock, which of its online status (1131) and its lock-state parameter the
        station's dumps have carried in this session; no lock before the first dump."""
        station = self._station
        if not station.session.has_dump():
            return {}
        return {
            device.device_sn: tuple(
                p
                for p in (PARAM_DEV_STATUS, param)
                if station.session.dump_has_carried(device.channel, p)
            )
            for device in station.sub_devices
            if device.channel is not None and (param := self.param_of(device)) is not None
        }

    def _listed_offline(self, device: CloudDevice) -> bool:
        if device is self._station.device:  # its own dump shows that it is reached
            return False
        state = self._station.state
        if state is None or device.channel is None:
            return False
        block = state.devices.get(device.channel)
        return block is not None and block.online is False


class ListedLocks(LockStates):
    """The lock state of the listed locks no station of the client serves
    (:class:`LockStates`), each its own: the device list's copy of its lock-state
    parameter, pushes and its own status reports (over the MQTT broker).

    Also each lock's battery level (:meth:`battery`), from the device list's copy and the
    lock's status reports: a report is always taken, a copy unless it is undated or dated
    before the reading. A silent lock keeps its last level.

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
        self._batteries: dict[str, LockBattery] = {}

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

    def battery(self, device_sn: str) -> LockBattery | None:
        """The lock's battery level; None while it reported none."""
        return self._batteries.get(device_sn)

    def refresh(self) -> None:
        """Take each lock's battery level and state parameter where they are news."""
        for device in self._lock_devices():
            copy = listed_battery(device)
            if copy is not None and not self._older_battery(device.device_sn, copy.observed_at):
                self._set_battery(device.device_sn, copy)
        super().refresh()

    def on_battery(self, device_sn: str, level: int) -> None:
        """Take the battery level of the lock's own status report, news from now; one that is
        not above 0 is no level, as the eufy app reads it."""
        device = next((d for d in self._lock_devices() if d.device_sn == device_sn), None)
        if level <= 0 or device is None or not lock_battery_reads(device):
            return
        at = self._now_ms() / 1000
        self._set_battery(
            device_sn, LockBattery(level=level, source=LockStateSource.LOCK, observed_at=at)
        )

    def _older_battery(self, device_sn: str, at: float | None) -> bool:
        """Whether a copy dated ``at`` (None: undated) is older than the lock's level. A level
        dated ahead of the clock (set back since) orders nothing."""
        held = self._batteries.get(device_sn)
        if held is None or held.observed_at is None:
            return False
        return held.observed_at * 1000 <= self._now_ms() and (at is None or at < held.observed_at)

    def _set_battery(self, device_sn: str, battery: LockBattery) -> None:
        old = self._batteries.get(device_sn)
        self._batteries[device_sn] = battery
        if old is None or old.level != battery.level:
            self._bus.emit(
                LockBatteryChanged(
                    device_sn=device_sn,
                    level=battery.level,
                    source=battery.source,
                    station_sn=self._station_sn,
                    observed_at=battery.observed_at,
                )
            )


def lock_battery_reads(device: CloudDevice) -> tuple[BatteryRead, ...]:
    """The parameters the listed lock ``device`` reports its battery level in, first one
    first; ``()`` for a device that is no graded lock (:func:`is_graded_lock`) or whose
    model declares no level."""
    if not is_graded_lock(device):
        return ()
    alone = device.station_sn in (None, device.device_sn)
    return battery_reads(device.product_code, standalone=alone)


def kept_battery_param(device: CloudDevice) -> int | None:
    """The parameter the cached entry of the listed lock ``device`` keeps its battery level
    in: the first of :func:`lock_battery_reads` the entry reports, so a newer list replaces
    the kept level, else the last one, which a level the list names later is read before or
    replaces; None for a device it names none for."""
    reads = lock_battery_reads(device)
    values = {p.param_id: p.value for p in device.cloud_params}
    read = BatteryRead.first_reported(reads, values) or next(reversed(reads), None)
    return None if read is None else read.param


def listed_battery(device: CloudDevice) -> LockBattery | None:
    """The battery level the device-list entry ``device`` gives for a lock; None for no
    level or a device :func:`lock_battery_reads` names no parameter for."""
    params = {p.param_id: p for p in device.cloud_params}
    values = {param_id: p.value for param_id, p in params.items()}
    read = BatteryRead.first_reported(lock_battery_reads(device), values)
    level = None if read is None else read.level(values[read.param])
    if read is None or level is None:
        return None
    return LockBattery(
        level=level, source=LockStateSource.CLOUD, observed_at=params[read.param].updated_at
    )
