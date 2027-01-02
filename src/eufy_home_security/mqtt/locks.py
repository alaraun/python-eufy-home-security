"""Lock and unlock over the eufy security MQTT broker (:class:`MqttLocks`; needs the ``mqtt``
extra), confirmed by the lock's state.

A Wi-Fi lock the route marks MQTT (:func:`~..devices.lock_routes.lock_route`) takes the station
path's 1940 payload object ``{apiCommand: 6018, lock_payload, seq_num, time}``, keyed and named by
the key user id (:meth:`~..cloud.models.CloudDevice.station_user_id`), as the ``trans`` of a command
message whose payload carries only ``account_id`` (that user id), ``device_sn`` and ``trans``, as
the eufy app's lock card sends it (declared, eufy app; docs/protocol/mqtt.md § Lock commands). The
publish has 15 s, the answer 20 s from the broker's acknowledgement. The lock answers in a device
message on its response topic with the frame encrypted under the key its own ``time`` names, and
reports its state and battery level in a status report the same way, which goes into the lock's
one merged reading (:class:`~..station.locks.LockStates`).
The same refusals, waits and confirmation as the station path apply
(:mod:`~..lock_commands.control`, :mod:`~..station.lock_control`).
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final

from .._logging import redact_serial
from ..devices.lock_routes import lock_route
from ..devices.locks import LockReading, LockState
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
from ..lock_commands import cm2
from ..lock_commands.actions import LockAction, LockReply, LockResult
from ..lock_commands.control import (
    ALREADY_STATES,
    EARLY_REPORT,
    FAULT_STATES,
    LOCK_ANSWER_TIMEOUT,
    LOCK_CONFIRM_TIMEOUT,
    LOCK_PUBLISH_TIMEOUT,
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
from ..lock_commands.mqtt_trans import decode_trans, encode_trans
from ..lock_commands.sequence import LockSequences
from .envelope import CMD_UPLINK_TRANS

if TYPE_CHECKING:
    from ..cloud.models import CloudDevice
    from ..station.locks import LockStates
    from .account import EufyMqttAccount
    from .envelope import MqttMessage

_LOGGER = logging.getLogger(__name__)


def mqtt_lock_control(device: CloudDevice) -> LockControl:
    """The lock control of ``device`` when no station serves it: its route as a lock not
    behind a station (or behind the one its record names)."""
    station_sn = device.station_sn
    form = lock_route(
        device.device_sn,
        behind_station=bool(station_sn) and station_sn != device.device_sn,
        main_sw_version=device.main_sw_version or "",
        sec_sw_version=device.sec_sw_version or "",
        params={p.param_id: p.value for p in device.cloud_params},
    )
    return lock_control(form, device)


SIGNS_OF_LIFE: Final = frozenset({cm2.P2P_COMMAND, 1919, 2705})
"""The commands whose device messages say that the lock is up, the ones the eufy app reads from a
lock (declared, eufy app): 1940 (its answers and status reports) and its answers to a
notification setting (1919) and a radar setting (2705)."""


def _device_data(message: MqttMessage) -> tuple[int, Mapping[str, Any]] | None:
    """The command and payload object of a lock's device message (``cmd`` 8), as the eufy app
    reads it: for the lock its ``dev_sn`` names, the topic's lock when it names none."""
    trans = message.trans
    if trans is None or message.head.cmd_code != CMD_UPLINK_TRANS:
        return None
    try:
        command, payload = decode_trans(trans)
    except ProtocolError:
        return None
    return command, {"dev_sn": message.device_sn, **payload}


def _through_data(message: MqttMessage) -> Mapping[str, Any] | None:
    """The 1940 through-data object of a lock's device message."""
    data = _device_data(message)
    return data[1] if data is not None and data[0] == cm2.P2P_COMMAND else None


@dataclass(slots=True)
class _Waiting(StateWait):
    """A published command."""

    accepted: bool = False
    """The lock's answer is in and took the command."""


class MqttLocks:
    """Lock commands of the account's MQTT locks over ``account``, and the locks' status
    reports from it.

    ``user`` gives the logged-in account's cloud user id and its display name (the sender
    a command names), read at each command and report. ``states`` gives the merged state
    of a lock (:class:`~..station.locks.LockStates`: its station's, or the client's for a
    lock no station serves; None for none) and ``devices`` its device-list entry: each
    status report goes into that state, and a command reads and waits on it. ``heard`` is
    told the serial of each device message of :data:`SIGNS_OF_LIFE` as it arrives, whatever
    it says (one the broker kept from earlier apart): the lock is up. A status report goes
    into the state first. Call :meth:`close` to stop listening.
    """

    def __init__(
        self,
        account: EufyMqttAccount,
        *,
        user: LockAccount,
        states: Callable[[str], LockStates | None],
        devices: Callable[[str], CloudDevice | None],
        heard: Callable[[str], None] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._account = account
        self._user = user
        self._states_of = states
        self._device_of = devices
        self._heard = heard
        self._clock = clock
        self._sequences = LockSequences(clock=clock)
        self._waiting: dict[str, _Waiting] = {}
        """Per lock, the command that went out and waits for it."""
        self._busy: set[str] = set()
        self._remove = account.add_listener(self._on_message)

    def close(self) -> None:
        self._remove()

    def _key_user(self, device: CloudDevice) -> str | None:
        """The user id ``device``'s frames are keyed and named by; None before a login."""
        account_user_id = self._user.user_id
        if not account_user_id:
            return None
        return device.station_user_id(account_user_id)

    def _on_message(self, message: MqttMessage) -> None:
        data = _device_data(message)
        if data is None:
            return
        command, payload = data
        serial = payload["dev_sn"]
        if not isinstance(serial, str):
            return
        try:
            if command == cm2.P2P_COMMAND:
                self._on_status_report(serial, payload)
        finally:
            if self._heard is not None and command in SIGNS_OF_LIFE and not message.retained:
                self._heard(serial)

    def _on_status_report(self, serial: str, payload: Mapping[str, Any]) -> None:
        device = self._device_of(serial)
        states = self._states_of(serial)
        owner = None if device is None else self._key_user(device)
        if owner is None or states is None:
            return
        try:
            report = cm2.parse_status_report(payload, serial=serial, user_id=owner)
        except ProtocolError as err:
            _LOGGER.debug("%s: unreadable status report: %s", redact_serial(serial), err)
            return
        if report is None:
            return
        waiting = self._waiting.get(serial)
        early = waiting is not None and waiting.on_status(report.code, accepted=waiting.accepted)
        _LOGGER.debug(
            "%s: the lock reported state %d (code %d)%s",
            redact_serial(serial),
            report.state_code,
            report.code,
            EARLY_REPORT if early else "",
        )
        if report.code == 0:
            states.on_battery(serial, report.battery)
            states.on_report(serial, report.state_code, broker=True, confirms=not early)

    async def async_command(
        self,
        device: CloudDevice,
        action: LockAction,
        *,
        control: LockControl,
        timeout: float | None,
    ) -> LockState:
        """Lock or unlock ``device`` over MQTT and return its confirmed state; raises as
        :meth:`~..station.Station.async_lock` does."""
        serial = device.device_sn
        check_control(control, serial, LockPath.MQTT)
        if not has_member_record(device):  # as the app: no member record, no command
            raise UnsupportedError(
                f"{redact_serial(serial)}: the cloud record names no member for the lock",
                device_sn=serial,
            )
        user_id = self._key_user(device)
        if user_id is None:
            raise UnsupportedError(
                f"{redact_serial(serial)}: a lock command needs the account's cloud user id",
                device_sn=serial,
            )
        states = self._states_of(serial)
        if states is None:
            raise UnsupportedError(
                f"{redact_serial(serial)} is no lock of this client", device_sn=serial
            )
        if serial in self._busy:
            raise DeviceBusyError(
                f"{redact_serial(serial)}: a lock command is still waiting for the lock",
                device_sn=serial,
            )
        if not self._account.serves(serial):
            # Selected (the control says writable), but the account runs no client for it
            # now: not started, starting, stopped or a failed start. A connection problem.
            raise CommunicationError(
                f"{redact_serial(serial)}: no MQTT connection serves the lock yet "
                "(the MQTT account is not started, starting or stopped)",
                device_sn=serial,
            )
        self._busy.add(serial)
        try:
            return await self._run(
                device,
                states=states,
                user_id=user_id,
                action=action,
                target=TARGET_STATES[action],
                timeout=timeout,
            )
        finally:
            self._busy.discard(serial)
            self._waiting.pop(serial, None)

    async def _run(
        self,
        device: CloudDevice,
        *,
        states: LockStates,
        user_id: str,
        action: LockAction,
        target: LockState,
        timeout: float | None,
    ) -> LockState:
        serial = device.device_sn
        loop = asyncio.get_running_loop()
        deadline = None if timeout is None else loop.time() + timeout
        now = self._clock()
        with building(serial):
            request = cm2.build_on_off_request(
                serial,
                action,
                cm2.Cm2User(user_id, self._user.display_name, device.short_user_id),
                seq_num=self._sequences.next(serial),
                time_value=cm2.lock_time(now, secrets.randbelow(100)),
                timestamp=int(now),
            )
        state: asyncio.Future[LockState] = loop.create_future()
        waiting = _Waiting(serial, state=state)

        def on_reading(taken: LockReading) -> None:
            # A push that may predate the lock's last report does not confirm the command.
            if not state.done() and not states.unsettled(serial) and ends_wait(taken.state, target):
                state.set_result(taken.state)

        unwatch: Callable[[], None] | None = None

        def going_out() -> None:
            nonlocal unwatch
            unwatch = states.watch(serial, on_reading)
            self._waiting[serial] = waiting

        taken_at: float | None = None
        keep = True  # no word on the state: a taken command holds its move
        try:
            replies: list[LockReply] = []

            def match(message: MqttMessage) -> bool:
                answer = _through_data(message)
                if answer is None or serial not in self._waiting:
                    return False  # one from before the send is to an earlier command
                try:
                    replies.append(cm2.parse_on_off_reply(answer, request))
                except LockReplyMismatchError:
                    return False
                except ProtocolError as err:
                    _LOGGER.debug("%s: unreadable answer: %s", redact_serial(serial), err)
                    return False
                # Taken as it comes: a status report behind it is the newer word.
                if ALREADY_STATES.get(replies[-1].result) is target:
                    states.on_already(serial, target, broker=True)  # ends the state wait
                elif replies[-1].result is LockResult.ACCEPTED:
                    waiting.accepted = True
                    waiting.on_accepted(states)
                return True

            # The app's waits, the publish then the answer from its ack, each cut to the
            # call's deadline, which also bounds both together.
            asking = loop.create_task(
                self._account.async_request(
                    serial,
                    encode_trans(cm2.P2P_COMMAND, request.payload),
                    match=match,
                    timeout=phase_wait(LOCK_ANSWER_TIMEOUT, deadline, loop.time()),
                    publish_timeout=phase_wait(LOCK_PUBLISH_TIMEOUT, deadline, loop.time()),
                    account_id=user_id,
                    extra_fields=False,
                    # The wait starts as the command goes out: a report from while it waited
                    # for the broker connection does not end it.
                    on_send=going_out,
                )
            )
            ends: set[asyncio.Future[Any]] = {asking, state}
            left = None if deadline is None else max(0.0, deadline - loop.time())
            try:
                await asyncio.wait(ends, timeout=left, return_when=asyncio.FIRST_COMPLETED)
            finally:
                if not asking.done():  # the state came first: the answer no longer counts
                    asking.cancel()
                    await asyncio.wait({asking})
                if asking.done() and not asking.cancelled():
                    asking.exception()  # retrieved: the state may decide instead
            if not state.done():  # the state decides when it is in
                if asking.cancelled():  # the call's deadline came first
                    raise DeviceTimeoutError(
                        f"{redact_serial(serial)}: no answer within {timeout:g} s",
                        device_sn=serial,
                    )
                asking.result()
                reply = replies[-1]
                if reply.result is not LockResult.ACCEPTED:
                    raise CommandRejectedError(
                        cm2.P2P_COMMAND,
                        reply.code,
                        f"{redact_serial(serial)}: {reply.result.value}",
                        device_sn=serial,
                    )
            if not state.done():
                taken_at = states.begin_move(serial, action)
                budget = phase_wait(LOCK_CONFIRM_TIMEOUT, deadline, loop.time())
                await self._confirm(state, budget, serial, states=states, target=target)
            result = state.result()
            keep = False
            if result in FAULT_STATES:
                raise LockNotMovedError(
                    cm2.P2P_COMMAND,
                    f"{redact_serial(serial)} reported {result.value} after the "
                    f"{action.name.lower()} command",
                    state=result,
                    device_sn=serial,
                )
            return result
        except CommandRejectedError:
            keep = False  # the lock refused it: it does not move
            raise
        finally:
            if keep and unwatch is not None:
                states.unconfirmed(serial, target)
            states.end_move(serial, taken_at=taken_at, keep=keep)
            if unwatch is not None:
                unwatch()

    async def _confirm(
        self,
        state: asyncio.Future[LockState],
        budget: float,
        serial: str,
        *,
        states: LockStates,
        target: LockState,
    ) -> None:
        """Wait for the state of a lock that accepted the command, as the station path does:
        silence confirms the last report only after the whole wait on a connection that
        held."""
        lost = False

        def on_connection(connected: bool, device_sns: tuple[str, ...]) -> None:
            nonlocal lost
            lost = lost or (not connected and serial in device_sns)

        unsubscribe = self._account.add_connection_listener(on_connection)
        try:
            await asyncio.wait({state}, timeout=budget)
        finally:
            unsubscribe()
        if state.done():
            return
        if budget < LOCK_CONFIRM_TIMEOUT or lost or not states.stands(serial, target):
            raise DeviceTimeoutError(
                f"{redact_serial(serial)}: no {target.value} state within {budget:g} s",
                device_sn=serial,
            )
        state.set_result(target)
