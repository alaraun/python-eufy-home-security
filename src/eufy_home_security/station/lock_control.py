"""Lock and unlock over a station session (:class:`StationLockControl`).

Each command goes as the lock's P2P form (:func:`~..devices.lock_routes.lock_route`) in the
station's 1350 wrapper on the lock's channel, and counts only once the lock's state says so
(declared, eufy app; docs/protocol/locks.md § Commands):

1. refusals before anything is sent (:mod:`~..lock_commands.control`), one command per lock;
2. the station's result: a non-zero code refuses the command, except the sequence refusal
   (-151) on the through-data forms, where the lock's answer is still awaited;
3. the lock's answer (1940/1930/1911 through data; 1961 rides the station's result): an answer
   to another request is skipped, "already there" is the lock's report of the asked state, a
   refusal raises :class:`CommandRejectedError`;
4. the lock's state: the asked state returns it, a fault state raises
   :class:`LockNotMovedError`; no report within the whole wait, on a connection that held,
   returns the asked state where the last report from before still stands
   (:meth:`~.locks.LockStates.stands`), else raises :class:`DeviceTimeoutError`.

A 1940 or 1911 status report from between the send and the lock's acceptance ends no wait: it
may be from before the command. That of a 1940 lock counts once the lock accepts.

A lock of the 1961 forms reports its state in a notify of its own (1955), one of the 1911 form
in a 1911 notify with ``lock_cmd`` 18. Each is taken with and without a command waiting
(:meth:`StationLockControl.on_status_notify`).

A command is sent whatever the lock's reading says, which can be old.

A lock's sequence report (1916) stores its number (for a 1961 lock: the shared counter, for a
1911 lock: the station's) and resends a pending 1940 or 1911 command with the next one, as the
app does. A command the station refused for its sequence number (-151) that gets neither answer
nor resend within the wait raises :class:`CommandRejectedError` with code -151.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from collections.abc import Awaitable, Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, Protocol

from .._logging import LogThrottle, redact_serial
from ..cloud.const import LOCK_KEY_ECC
from ..devices.lock_routes import LockForm, lock_route
from ..devices.locks import CODE_STATES, LockReading, LockState
from ..exceptions import (
    CommandRejectedError,
    CommunicationError,
    DeviceBusyError,
    DeviceTimeoutError,
    LockNotMovedError,
    LockReplyMismatchError,
    ProtocolError,
    UnsupportedError,
)
from ..lock_commands import anker, ble, cm2
from ..lock_commands.actions import LockAction, LockReply, LockResult
from ..lock_commands.control import (
    ALREADY_STATES,
    EARLY_REPORT,
    FAULT_STATES,
    LOCK_ANSWER_TIMEOUT,
    LOCK_CONFIRM_TIMEOUT,
    SEQUENCE_REFUSED,
    TARGET_STATES,
    LockAccount,
    LockControl,
    LockPath,
    StateWait,
    building,
    check_control,
    ends_wait,
    has_member_record,
    lock_control,
    phase_wait,
)
from ..lock_commands.sequence import LockSequences, SharedSequence
from ..models import STATION_CHANNEL, FrameCipher
from ..p2p._json import json_int, parse_json
from ..p2p.session import CommandOutcome

if TYPE_CHECKING:
    from ..cloud.models import CloudDevice
    from ..p2p.session.recorder import OneCommand
    from . import Station
    from .locks import StationLocks

_LOGGER = logging.getLogger(__name__)

SEQ_REPORT_COMMAND: Final = 1916
"""The station's notify of a lock's sequence number."""
PASS_ERROR_COMMAND: Final = 1918
"""The station's notify that a 1911 frame did not reach its lock (``err`` 1)."""
KEY_TYPE_ECC: Final = LOCK_KEY_ECC
"""``app/public_key/query`` type of the key a command's AES key is wrapped to."""
KEY_TYPE_ECDH: Final = 3
"""``app/public_key/query`` type of the lock's ECDH key."""
_THROUGH_DATA: Final = frozenset({cm2.P2P_COMMAND, anker.COMMAND_1930, ble.COMMAND_1911})
_COMMANDS: Final[Mapping[LockForm, int]] = {
    LockForm.P2P_1940: cm2.P2P_COMMAND,
    LockForm.P2P_1940_HKDF: cm2.P2P_COMMAND,
    LockForm.P2P_1961: anker.COMMAND_1961,
    LockForm.P2P_1961_PLAIN: anker.COMMAND_1961,
    LockForm.P2P_1930: anker.COMMAND_1930,
    LockForm.P2P_1930_ECDH: anker.COMMAND_1930,
    LockForm.P2P_1911: ble.COMMAND_1911,
}
"""The command each form is sent as."""
_STATUS_1955_FORMS: Final = frozenset({LockForm.P2P_1961, LockForm.P2P_1961_PLAIN})
"""The forms whose lock reports its state in a 1955 notify."""
_STATUS_1911_FORMS: Final = frozenset({LockForm.P2P_1911})
"""The forms whose lock reports its state in a 1911 notify."""
_MOVING_STATES: Final = frozenset({LockState.CALIBRATING, LockState.UNLOCKING, LockState.LOCKING})
"""States a 1955 or 1911 report gives no reading of: the next report names the one they end
in (on a 1955 report as the eufy app does, on a 1911 one the library's rule)."""
_OTHER_TRIGGERS: Final = frozenset(
    {anker.TRIGGER_MANUAL, anker.TRIGGER_QUERY, anker.TRIGGER_UNREADABLE}
)
"""Triggers of a 1955 report that is about no command, or not known to be."""


class LockCloud(LockAccount, Protocol):
    """What a lock command needs from the account's cloud client."""

    async def async_get_lock_public_key(self, device_sn: str, key_type: int) -> bytes: ...


class _Params(Mapping[int, object]):
    """A lock's parameter values as the station last reported them, read on demand."""

    def __init__(self, station: Station, device: CloudDevice) -> None:
        self._station, self._device = station, device

    def __getitem__(self, param_id: int) -> object:
        report = self._station._param_report(self._device, param_id)
        if report is None:
            raise KeyError(param_id)
        return report.value

    def __iter__(self) -> Iterator[int]:
        return iter(())

    def __len__(self) -> int:
        return 0

    def __bool__(self) -> bool:  # values are read on demand: never an empty mapping
        return True


@dataclass(slots=True)
class _Sent:
    """A command as built: what goes on the wire and how its answer reads."""

    command: int
    payload: Mapping[str, object] | str = field(repr=False)
    head: Mapping[str, object] | None = None
    read: Callable[[Mapping[str, Any]], LockReply] | None = None
    """The through-data answer's reader; None when the station's result is the answer."""


def _nothing() -> None:
    """No watch."""


@dataclass(slots=True)
class _Pending(StateWait):
    form: LockForm
    action: LockAction
    sent: _Sent
    answer: asyncio.Future[LockReply]
    resend: Callable[[], None] | None = None
    resends: list[asyncio.Task[Any]] = field(default_factory=list)
    refused: bool = False
    """The station refused the last send for its sequence number (-151)."""
    sent_out: bool = False
    """The command's frame went out; the station's result may still be pending."""
    reported: bool = False
    """A 1955 status report came since the frame went out."""
    going_out: Callable[[], None] = _nothing
    """Called right before the command's first frame goes out: starts the wait for the state."""
    unwatch: Callable[[], None] = _nothing

    def accepted(self) -> bool:
        """Whether the lock's answer is in and took the command."""
        if not self.answer.done() or self.answer.cancelled() or self.answer.exception():
            return False
        return self.answer.result().result is LockResult.ACCEPTED


async def _within[T](
    deadline: float | None,
    timeout: float | None,
    serial: str,
    step: Awaitable[T],
    *,
    sent: Callable[[], bool] = lambda: False,
) -> T:
    """Await ``step`` until the loop time ``deadline``, the end of the command's ``timeout``
    (None: no bound); reaching it raises :class:`DeviceTimeoutError`, naming the station's
    result when ``sent`` says the command went out."""
    bound = asyncio.timeout_at(deadline)
    try:
        async with bound:
            return await step
    except TimeoutError:
        if not bound.expired():
            raise
        missing = "no station result" if sent() else "the command was not sent"
        raise DeviceTimeoutError(
            f"{redact_serial(serial)}: {missing} within {timeout:g} s", device_sn=serial
        ) from None


def _payload(obj: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """A notify's ``payload`` object (sent as an object or as JSON text)."""
    payload = obj.get("payload")
    if isinstance(payload, str):
        try:
            payload = parse_json(payload)
        except ValueError:
            return None
    return payload if isinstance(payload, Mapping) else None


class StationLockControl:
    """Lock and unlock commands for the locks of one station."""

    def __init__(
        self,
        station: Station,
        locks: StationLocks,
        *,
        cloud: LockCloud | None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._station = station
        self._locks = locks
        self._cloud = cloud
        self._clock = clock
        self._sequences = LockSequences(clock=clock)
        self._shared = SharedSequence()
        self._busy: set[str] = set()
        self._pending: dict[str, _Pending] = {}
        self._status_log = LogThrottle()

    # ── routing ─────────────────────────────────────────────────────────────

    def form(self, device: CloudDevice) -> LockForm | None:
        """The lock form of ``device`` (None: no route, or no graded lock)."""
        if self._locks.param_of(device) is None:
            return None
        station_sn = device.station_sn
        return lock_route(
            device.device_sn,
            behind_station=bool(station_sn) and station_sn != device.device_sn,
            main_sw_version=device.main_sw_version or "",
            sec_sw_version=device.sec_sw_version or "",
            params=_Params(self._station, device),
        )

    def control(self, device_sn: str) -> LockControl:
        device = self._station.sub_device(device_sn)
        return lock_control(self.form(device), device)

    # ── inbound ─────────────────────────────────────────────────────────────

    def on_notify(self, obj: Mapping[str, Any], _cipher: FrameCipher) -> None:
        """Take a lock's sequence report, answer or status report from a notify."""
        command = json_int(obj.get("cmd"))
        if command not in (SEQ_REPORT_COMMAND, PASS_ERROR_COMMAND) and command not in _THROUGH_DATA:
            return
        payload = _payload(obj)
        if payload is not None and self._on_1911_notify(command, obj, payload):
            return
        serial = None if payload is None else payload.get("dev_sn")
        if payload is None or not isinstance(serial, str):
            return
        if command == SEQ_REPORT_COMMAND:
            self._on_sequence(serial, payload)
            return
        pending = self._pending.get(serial)
        if pending is not None and pending.sent.command == command:
            self._on_answer(pending, payload)
        if command == cm2.P2P_COMMAND:
            self._on_status(serial, payload)

    def _pending_1911(self, obj: Mapping[str, Any], payload: Mapping[str, Any]) -> _Pending | None:
        """The waiting 1911 command a notify is about: that of the paired device its
        ``dev_sn`` names, else of the Bluetooth lock on its channel, else the only one."""
        waiting = [p for p in self._pending.values() if p.form is LockForm.P2P_1911]
        paired = [d for d in self._station.devices if d.device_sn != self._station.serial]
        named = [d.device_sn for d in paired if d.device_sn == payload.get("dev_sn")]
        if not named and (channel := json_int(obj.get("mChannel"))) is not None:
            named = [
                d.device_sn
                for d in paired
                if d.channel == channel and self.form(d) is LockForm.P2P_1911
            ]
        if named:
            waiting = [p for p in waiting if p.device_sn in named]
        return waiting[0] if len(waiting) == 1 else None

    def _on_1911_notify(
        self, command: int | None, obj: Mapping[str, Any], payload: Mapping[str, Any]
    ) -> bool:
        """Take a notify of the 1911 form, whose sequence number is the station's; whether
        it was one."""
        pending = self._pending_1911(obj, payload)
        on_off = json_int(payload.get("lock_cmd")) == ble.LOCK_CMD_ON_OFF
        if pending is not None or command in (PASS_ERROR_COMMAND, ble.COMMAND_1911):
            _LOGGER.debug(
                "%s: notify %s, lock_cmd %s, err %s, seq_num %s, mChannel %s, dev_sn %s",
                redact_serial(self._station.serial),
                command,
                json_int(payload.get("lock_cmd")),
                json_int(payload.get("err")),
                json_int(payload.get("seq_num")),
                json_int(obj.get("mChannel")),
                "named" if payload.get("dev_sn") else "absent",
            )
        if command == SEQ_REPORT_COMMAND:
            seq = json_int(payload.get("seq_num"))
            if pending is None or seq is None:
                return False
            self._sequences.report(self._station.serial, seq - 1)  # the next send carries seq + 1
            if on_off and pending.resend is not None and not pending.answer.done():
                pending.resend()
            return True
        if command == PASS_ERROR_COMMAND:
            failed = json_int(payload.get("err")) == 1 and on_off
            if pending is not None and pending.sent_out and failed and not pending.answer.done():
                pending.answer.set_exception(
                    DeviceTimeoutError(
                        f"{redact_serial(pending.device_sn)}: the station got no answer from the lock",
                        device_sn=pending.device_sn,
                    )
                )
            return True
        if command == ble.COMMAND_1911:
            status = json_int(payload.get("lock_cmd")) == ble.LOCK_CMD_STATUS
            if pending is not None and not status:  # on_status_notify takes a status
                self._on_answer(pending, payload)
            return True
        return False

    def _on_sequence(self, serial: str, payload: Mapping[str, Any]) -> None:
        seq = json_int(payload.get("seq_num"))
        if seq is None:
            return
        self._sequences.report(serial, seq)
        device = next((d for d in self._station.devices if d.device_sn == serial), None)
        if device is not None and self.form(device) is LockForm.P2P_1961:
            self._shared.report(seq)
        pending = self._pending.get(serial)
        lock_cmd = json_int(payload.get("lock_cmd"))
        if (
            pending is not None
            and pending.resend is not None
            and lock_cmd == cm2.COMMAND_ON_OFF
            and not pending.answer.done()
        ):
            _LOGGER.debug("%s: sequence report; resending the command", redact_serial(serial))
            pending.resend()

    def _on_answer(self, pending: _Pending, payload: Mapping[str, Any]) -> None:
        read = pending.sent.read
        if read is None or pending.answer.done() or not pending.sent_out:
            return  # an answer from before the send is to an earlier command
        try:
            reply = read(payload)
        except LockReplyMismatchError as err:
            _LOGGER.debug(
                "%s: answer to another request: %s", redact_serial(pending.device_sn), err
            )
            return
        except Exception as err:
            pending.answer.set_exception(err)
            return
        _LOGGER.debug(
            "%s: the lock answered %s (code %d)",
            redact_serial(pending.device_sn),
            reply.result.value,
            reply.code,
        )
        pending.answer.set_result(reply)
        target = TARGET_STATES[pending.action]
        if ALREADY_STATES.get(reply.result) is target:  # its report of now: a later one wins
            self._locks.on_already(pending.device_sn, target)
        elif pending.accepted():
            pending.on_accepted(self._locks)

    def _on_status(self, serial: str, payload: Mapping[str, Any]) -> None:
        """Take a 1940 lock's status report. One that comes after the send and before the lock
        accepted the command that waits may be from before it: it sets the state, and decides
        the command only once the lock accepts it (:meth:`_on_answer`)."""
        device = next((d for d in self._station.devices if d.device_sn == serial), None)
        if device is None:
            return
        form = self.form(device)
        if form not in (LockForm.P2P_1940, LockForm.P2P_1940_HKDF):
            return
        try:
            report = cm2.parse_status_report(
                payload,
                serial=serial,
                user_id=self._key_user(device),
                hkdf=form is LockForm.P2P_1940_HKDF,
            )
        except Exception as err:
            _LOGGER.debug("%s: unreadable status report: %s", redact_serial(serial), err)
            return
        if report is None:
            return
        pending = self._pending.get(serial)
        early = (
            pending is not None
            and pending.sent_out
            and pending.on_status(report.code, accepted=pending.accepted())
        )
        _LOGGER.debug(
            "%s: the lock reported state %d (code %d)%s",
            redact_serial(serial),
            report.state_code,
            report.code,
            EARLY_REPORT if early else "",
        )
        if report.code == 0:
            self._locks.on_report(serial, report.state_code, confirms=not early)

    def on_status_notify(self, obj: Mapping[str, Any], _cipher: FrameCipher, channel: int) -> None:
        """Take a status report whose JSON names no lock, from a notify whose frame names
        ``channel``: 1955 of a 1961 lock, or 1911 with ``lock_cmd`` 18 of a Bluetooth lock. One
        that cannot be read, or names no such lock, is dropped."""
        command = json_int(obj.get("cmd"))
        if command == anker.STATUS_1955:
            device = self._status_device(channel)
            if device is not None:
                self._on_status_1955(device, _payload(obj))
        elif command == ble.COMMAND_1911:
            payload = _payload(obj)
            if payload is None or json_int(payload.get("lock_cmd")) != ble.LOCK_CMD_STATUS:
                return
            device = self._status_device_1911(channel)
            if device is not None:
                self._on_status_1911(device, payload, channel)
        else:
            return
        if device is None:
            self._drop_status(
                self._station.serial, f"channel {channel} names no lock that sends it"
            )

    def _on_status_1911(
        self, device: CloudDevice, payload: Mapping[str, Any], channel: int
    ) -> None:
        """Take a Bluetooth lock's status report: a code other than 0 refuses the command that
        waits, as on the 1940 form, and a lock still moving or calibrating gives no state. The
        report has no time: one that comes before the lock accepted the command may be from
        before it, and ends no wait."""
        serial = device.device_sn
        try:
            report = ble.parse_1911_status(
                payload,
                admin_user_id=self._key_user(device),
                station_sn=self._station.serial,
            )
        except ProtocolError as err:
            self._drop_status(serial, str(err))
            return
        pending = self._pending.get(serial)
        early = pending is not None and pending.sent_out and not pending.accepted()
        _LOGGER.debug(
            "%s: the lock reported state %d (code %d) on channel %d%s",
            redact_serial(serial),
            report.state_code,
            report.code,
            channel,
            EARLY_REPORT if early else "",
        )
        if report.code != 0:
            if pending is not None and pending.accepted():
                pending.refuse(ble.COMMAND_1911, report.code)
        elif CODE_STATES[report.state_code] in _MOVING_STATES:
            self._locks.on_moving(serial)
        else:
            self._locks.on_report(serial, report.state_code, confirms=not early)

    def _on_status_1955(self, device: CloudDevice, payload: Mapping[str, Any] | None) -> None:
        """Take a 1961 lock's status report as the eufy app does: the first one after a
        command went out is not about it when its trigger is a turn by hand or a query (or
        cannot be read), and one of a lock still moving or calibrating gives no state."""
        serial = device.device_sn
        try:
            report = anker.parse_status_1955(payload)
        except ProtocolError as err:
            self._drop_status(serial, str(err))
            return
        pending = self._pending.get(serial)
        confirms = True
        if pending is not None and pending.sent_out:
            confirms = pending.reported or report.trigger not in _OTHER_TRIGGERS
            pending.reported = True
        _LOGGER.debug(
            "%s: the lock reported state %d (trigger %s)%s",
            redact_serial(serial),
            report.state_code,
            report.trigger,
            "" if confirms else ", not about the command that waits",
        )
        if CODE_STATES[report.state_code] in _MOVING_STATES:
            self._locks.on_moving(serial)
            return
        self._locks.on_report(serial, report.state_code, confirms=confirms)

    def _status_device(self, channel: int) -> CloudDevice | None:
        """The 1961 lock a 1955 notify on ``channel`` is about: the lock that is its own
        station, on any channel, else the one listed on exactly that channel. None for every
        other: it may be a lock the device list does not name, or names without its channel,
        and would show a listed one closed while it is open."""
        for device in self._station.devices:
            if device.device_sn == self._station.serial and self.form(device) in _STATUS_1955_FORMS:
                return device
        return self._listed_on(channel, _STATUS_1955_FORMS)

    def _status_device_1911(self, channel: int) -> CloudDevice | None:
        """The Bluetooth lock a 1911 status report on ``channel`` is about: the one listed on
        exactly that channel (:meth:`_status_device` says why no other). Its key does not tell:
        an owner's locks on one station share it."""
        if channel == STATION_CHANNEL:
            return None
        return self._listed_on(channel, _STATUS_1911_FORMS)

    def _listed_on(self, channel: int, forms: frozenset[LockForm]) -> CloudDevice | None:
        """The one device listed on ``channel`` when it is a lock of ``forms``."""
        found = [d for d in self._station.devices if d.channel == channel]
        return found[0] if len(found) == 1 and self.form(found[0]) in forms else None

    def _drop_status(self, serial: str, reason: str) -> None:
        if self._status_log.should_log(serial):
            _LOGGER.debug("%s: dropping a lock status report: %s", redact_serial(serial), reason)

    # ── commands ────────────────────────────────────────────────────────────

    def _key_user(self, device: CloudDevice) -> str:
        account = (self._cloud.user_id if self._cloud is not None else None) or ""
        return device.station_user_id(account) or ""

    async def _build(self, device: CloudDevice, form: LockForm, action: LockAction) -> _Sent:
        """The command as built; :class:`UnsupportedError` when the cloud records lack or
        garble what it needs (:func:`~..lock_commands.control.building`)."""
        with building(device.device_sn):
            return await self._build_form(device, form, action)

    async def _build_form(self, device: CloudDevice, form: LockForm, action: LockAction) -> _Sent:
        serial = device.device_sn
        user_name = (
            self._station.session.user_name if self._cloud is None else self._cloud.display_name
        )
        now = self._clock()
        if form in (LockForm.P2P_1940, LockForm.P2P_1940_HKDF):
            if self._cloud is None or not self._cloud.user_id:
                raise UnsupportedError(
                    f"{redact_serial(serial)}: a lock command needs the account's cloud user id",
                    device_sn=serial,
                )
            request = cm2.build_on_off_request(
                serial,
                action,
                cm2.Cm2User(self._key_user(device), user_name, device.short_user_id),
                seq_num=self._sequences.next(serial),
                time_value=cm2.lock_time(now, secrets.randbelow(100)),
                timestamp=int(now),
                hkdf=form is LockForm.P2P_1940_HKDF,
            )
            return _Sent(
                request.command, request.payload, read=lambda a: cm2.parse_on_off_reply(a, request)
            )
        if form is LockForm.P2P_1911:
            return self._build_1911(device, action, user_name, now)
        user = anker.AnkerUser(device.owner_user_id, user_name, device.short_user_id)
        if form is LockForm.P2P_1961_PLAIN:
            plain = anker.build_1961_plain_request(action, user)
            return _Sent(plain.command, plain.payload)
        cloud = self._require_cloud(serial)
        if form is LockForm.P2P_1961:
            ecc = anker.build_1961_request(
                serial,
                action,
                user,
                seq_num=self._shared.next(),
                lock_public_key=await cloud.async_get_lock_public_key(serial, KEY_TYPE_ECC),
            )
            return _Sent(ecc.command, ecc.payload, head={"key": ecc.key})
        ecdh = form is LockForm.P2P_1930_ECDH
        key = await cloud.async_get_lock_public_key(serial, KEY_TYPE_ECDH if ecdh else KEY_TYPE_ECC)
        cm = anker.build_1930_request(
            serial,
            action,
            user,
            seq_num=self._sequences.next(serial),
            timestamp=int(now),
            lock_public_key=None if ecdh else key,
            lock_ecdh_public_key=key if ecdh else None,
        )
        return _Sent(cm.command, cm.payload, read=lambda a: anker.parse_1930_reply(a, cm))

    def _build_1911(
        self, device: CloudDevice, action: LockAction, user_name: str, now: float
    ) -> _Sent:
        """The 1911 request of a Bluetooth lock: named for the lock's member record and the
        account's nickname as on the other forms, keyed with the station's serial and counted
        on the station's sequence number (docs/protocol/locks.md § 1911)."""
        serial = device.device_sn
        station_sn = self._station.serial
        admin, short = self._key_user(device), device.short_user_id
        if not admin or not short:
            raise UnsupportedError(
                f"{redact_serial(serial)}: a 1911 command needs the owner's user id and the "
                "lock member's short user id, which the device list leaves out",
                device_sn=serial,
            )
        request = ble.build_1911_request(
            action,
            admin_user_id=admin,
            short_user_id=short,
            nickname=user_name,
            station_sn=station_sn,
            seq_num=self._sequences.next(station_sn),
            timestamp=int(now),
        )
        return _Sent(
            request.command, request.payload, read=lambda a: ble.parse_1911_reply(a, request)
        )

    def _require_cloud(self, serial: str) -> LockCloud:
        if self._cloud is None:
            raise UnsupportedError(
                f"{redact_serial(serial)}: a lock command on this route needs the cloud client",
                device_sn=serial,
            )
        return self._cloud

    async def async_command(
        self, device_sn: str, action: LockAction, *, timeout: float | None
    ) -> LockState:
        """Lock or unlock ``device_sn`` and return its confirmed state (module docstring)."""
        device = self._station.sub_device(device_sn)
        if self._locks.param_of(device) is None:
            raise UnsupportedError(f"{redact_serial(device_sn)} is no lock", device_sn=device_sn)
        form = check_control(self.control(device_sn), device_sn, LockPath.STATION)
        if device_sn in self._busy:
            raise DeviceBusyError(
                f"{redact_serial(device_sn)}: a lock command is still waiting for the lock",
                device_sn=device_sn,
            )
        if not has_member_record(device):  # as the app: no member record, no command
            raise UnsupportedError(
                f"{redact_serial(device_sn)}: the cloud record names no member for the lock",
                device_sn=device_sn,
            )
        self._busy.add(device_sn)
        try:
            with self._station.session.as_one_command(lambda: _COMMANDS[form]) as record:
                return await self._run(device, form, action, timeout=timeout, record=record)
        finally:
            self._busy.discard(device_sn)

    async def _run(
        self,
        device: CloudDevice,
        form: LockForm,
        action: LockAction,
        *,
        timeout: float | None,
        record: OneCommand,
    ) -> LockState:
        serial, target = device.device_sn, TARGET_STATES[action]
        own = serial == self._station.serial
        record.to(STATION_CHANNEL if own else device.channel)
        loop = asyncio.get_running_loop()
        deadline = None if timeout is None else loop.time() + timeout
        await _within(deadline, timeout, serial, self._station.session.async_connect())
        sent = await _within(deadline, timeout, serial, self._build(device, form, action))
        # Read here: a device list taken during the connect may have moved the lock.
        channel = self._station._command_target(serial, self._station.channel_for(serial))
        record.to(channel)
        pending = _Pending(
            serial, form, action, sent, answer=loop.create_future(), state=loop.create_future()
        )

        def on_reading(reading: LockReading) -> None:
            # A push that may predate the lock's last report does not confirm the command.
            if (
                not pending.state.done()
                and not self._locks.unsettled(serial)
                and ends_wait(reading.state, target)
            ):
                pending.state.set_result(reading.state)

        if form in (LockForm.P2P_1940, LockForm.P2P_1940_HKDF, LockForm.P2P_1911):

            def resend() -> None:
                async def again() -> None:
                    try:
                        rebuilt = await self._build(device, form, action)
                        pending.sent = rebuilt
                        with record.step():
                            await self._send(rebuilt, channel, pending)
                    except Exception as err:
                        if not pending.answer.done():
                            pending.answer.set_exception(err)

                pending.resends.append(loop.create_task(again()))

            pending.resend = resend
        self._pending[serial] = pending

        def watch() -> None:
            pending.unwatch = self._locks.watch(serial, on_reading)

        # Armed as the frame goes out, as the app's wait starts there: a reading the connect
        # or a parameter read ahead of the command brought does not end it.
        pending.going_out = watch
        taken_at: float | None = None
        keep = True  # no word on the state: a taken command holds its move
        try:
            applied = await self._send_within(deadline, timeout, sent, channel, pending)
            if sent.read is None and applied:  # the station's result is the lock's answer
                pending.answer.set_result(LockReply(0, LockResult.ACCEPTED))
            budget = phase_wait(LOCK_ANSWER_TIMEOUT, deadline, loop.time())
            try:
                done = await self._first(pending, budget, serial, "answer")
            except DeviceTimeoutError:
                if not pending.refused or pending.answer.done():
                    raise
                raise CommandRejectedError(
                    pending.sent.command,
                    SEQUENCE_REFUSED,
                    f"{redact_serial(serial)}: sequence number refused, and no answer or "
                    f"sequence report within {budget:g} s",
                    device_sn=serial,
                ) from None
            if done is pending.answer:
                self._take_answer(pending.answer.result(), sent, serial)
                if not pending.state.done():
                    taken_at = self._locks.begin_move(serial, action)
                    budget = phase_wait(LOCK_CONFIRM_TIMEOUT, deadline, loop.time())
                    await self._confirm(pending, budget, serial, target)
            state = pending.state.result()
            keep = False
            if state in FAULT_STATES:
                raise LockNotMovedError(
                    sent.command,
                    f"{redact_serial(serial)} reported {state.value} after the "
                    f"{action.name.lower()} command",
                    state=state,
                    device_sn=serial,
                )
            return state
        except CommandRejectedError:
            keep = False  # the lock refused it: it does not move
            raise
        finally:
            if keep and pending.sent_out:
                self._locks.unconfirmed(serial, target)
            self._locks.end_move(serial, taken_at=taken_at, keep=keep)
            pending.unwatch()
            self._pending.pop(serial, None)
            for task in pending.resends:
                task.cancel()
            for future in (pending.answer, pending.state):
                if future.done() and not future.cancelled():
                    future.exception()  # retrieved: another outcome decided the command

    async def _send_within(
        self,
        deadline: float | None,
        timeout: float | None,
        sent: _Sent,
        channel: int,
        pending: _Pending,
    ) -> bool:
        """:meth:`_send` by the call's ``deadline`` (:func:`_within`). A send that ends without
        the station's result (a lost connection, a wait that ran out) once the lock's state
        is in gives False: the state decides."""
        try:
            return await _within(
                deadline,
                timeout,
                pending.device_sn,
                self._send(sent, channel, pending),
                sent=lambda: pending.sent_out,
            )
        except CommunicationError:
            if not pending.state.done():
                raise
            return False

    async def _send(self, sent: _Sent, channel: int, pending: _Pending) -> bool:
        """Send ``sent``; whether the station gave a result. A non-zero result raises,
        except the sequence refusal of a through-data form (its answer is still awaited;
        ``pending.refused`` records it, ``pending.sent_out`` that the frame went out)."""

        def going_out() -> asyncio.Future[Any]:
            pending.early = None  # a status from before this frame is not about it
            if not pending.sent_out:
                pending.sent_out = True
                pending.going_out()
            return asyncio.get_running_loop().create_future()  # the station's result decides

        try:
            outcome = await self._station.session.async_send_command(
                sent.command,
                channel=channel,
                payload=sent.payload,
                head=sent.head,
                # The app sends no transaction with a lock form; the library keeps the command
                # object's until that form is checked on a lock (docs/protocol/locks.md).
                transaction_on_bean=True,
                confirm=going_out,
            )
        except CommandRejectedError as err:
            if err.code == SEQUENCE_REFUSED and sent.read is not None:
                pending.refused = True
                return False
            raise
        pending.refused = False
        return outcome is CommandOutcome.APPLIED

    @staticmethod
    def _take_answer(reply: LockReply, sent: _Sent, serial: str) -> None:
        """Raise a refusal as :class:`CommandRejectedError` ("already there" ended the wait as it
        arrived, :meth:`_on_answer`)."""
        if reply.result is not LockResult.ACCEPTED:
            raise CommandRejectedError(
                sent.command,
                reply.code,
                f"{redact_serial(serial)}: {reply.result.value}",
                device_sn=serial,
            )

    async def _confirm(
        self, pending: _Pending, budget: float, serial: str, target: LockState
    ) -> None:
        """Wait up to ``budget`` s for the state of a lock that accepted the command. The
        whole wait without a report, on a connection that held, leaves the lock where its
        last report put it; :class:`DeviceTimeoutError` when that is not ``target``, is in
        doubt, or the lock's silence says nothing (a wait the call's own timeout cut, a
        connection lost meanwhile)."""
        session = self._station.session
        link = session.link_generation
        try:
            await self._first(pending, budget, serial, f"{target.value} state", state=True)
        except DeviceTimeoutError:
            if (
                budget < LOCK_CONFIRM_TIMEOUT
                or not session.connected
                or session.link_generation != link
                or not self._locks.stands(serial, target)
            ):
                raise
            pending.state.set_result(target)

    async def _first(
        self, pending: _Pending, budget: float, serial: str, what: str, *, state: bool = False
    ) -> asyncio.Future[Any]:
        """Wait up to ``budget`` s for the state (and, unless ``state``, the answer)."""
        waits: set[asyncio.Future[Any]] = (
            {pending.state} if state else {pending.state, pending.answer}
        )
        done, _ = await asyncio.wait(waits, timeout=max(0.0, budget), return_when="FIRST_COMPLETED")
        if not done:
            raise DeviceTimeoutError(
                f"{redact_serial(serial)}: no {what} within {budget:g} s", device_sn=serial
            )
        first = pending.state if pending.state in done else next(iter(done))
        if (error := first.exception()) is not None:
            raise error
        return first
