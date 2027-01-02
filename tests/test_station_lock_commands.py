"""Lock and unlock over a station session (``Station.async_lock`` / ``async_unlock``,
``Station.lock_control``) against the fake station and its fake locks."""

from __future__ import annotations

import asyncio
import dataclasses
import gc
import json
import struct
import time
from collections.abc import AsyncIterator, Callable, Mapping
from types import MappingProxyType
from typing import Any

import pytest

from eufy_home_security.client import EufySecurity
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices._lock_routes_data import LOCK_ROUTES
from eufy_home_security.devices.lock_routes import LockForm
from eufy_home_security.devices.locks import LockState, LockStateSource
from eufy_home_security.events import (
    DisconnectCause,
    Event,
    EventSource,
    LockStateChanged,
    SecurityEvent,
)
from eufy_home_security.exceptions import (
    AccountRejectedError,
    CommandRejectedError,
    DeviceBusyError,
    DeviceTimeoutError,
    GuestAccessError,
    LockNotMovedError,
    ProtocolError,
    StationUnreachableError,
    UnsupportedError,
)
from eufy_home_security.lock_commands import ble, cm2, control, frames
from eufy_home_security.lock_commands.actions import (
    LockAction,
    LockReply,
    LockResult,
    serial_iv,
)
from eufy_home_security.lock_commands.control import LockPath
from eufy_home_security.models import FrameCipher
from eufy_home_security.mqtt.locks import MqttLocks
from eufy_home_security.p2p import session as session_module
from eufy_home_security.p2p.crypto import FRAME_PLAIN
from eufy_home_security.p2p.did import static_key
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.p2p.session.recorder import CommandResult, Purpose
from eufy_home_security.p2p.xzyh import FrameType
from eufy_home_security.station import Station
from eufy_home_security.station import lock_control as lock_control_module
from eufy_home_security.testing import (
    SYNTHETIC,
    FakeCloud,
    FakeLock,
    FakeStation,
    build_eufy_security,
    warm_store,
)
from tests.json_depth import past_the_bound

STATION = CloudDevice(
    device_sn=SYNTHETIC.station_sn,
    device_type=0,
    name="Home Base",
    station_sn=SYNTHETIC.station_sn,
    p2p_did=SYNTHETIC.did,
)
NOW = 1_700_000_000.0


def _lock(serial: str, channel: int = 1, **changes: object) -> CloudDevice:
    device = CloudDevice(
        device_sn=serial,
        device_type=52,
        name="Front",
        station_sn=SYNTHETIC.station_sn,
        channel=channel,
        owner_user_id="0" * 40,
        member_type=2,
        member_user_id=SYNTHETIC.account_id,
        short_user_id="0001",
    )
    return dataclasses.replace(device, **changes)  # type: ignore[arg-type]


class _Cloud:
    """The account's user id and the locks' public keys, as the cloud client gives them."""

    def __init__(self, *locks: FakeLock) -> None:
        self.user_id: str | None = SYNTHETIC.account_id
        self.display_name = "Synthetic Nick"
        self.keys = {k: v for lock in locks for k, v in lock.public_keys().items()}
        self.asked: list[tuple[str, int]] = []

    async def async_get_lock_public_key(self, device_sn: str, key_type: int) -> bytes:
        self.asked.append((device_sn, key_type))
        return self.keys[(device_sn, key_type)]


@pytest.fixture
async def fake() -> AsyncIterator[FakeStation]:
    station = FakeStation()
    station.params[255][1224] = "63"
    await station.start()
    yield station
    station.stop()


@pytest.fixture(autouse=True)
def fixed_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """A fixed wall clock for the commands' time values and sequence numbers."""
    original = lock_control_module.StationLockControl.__init__

    def init(self: lock_control_module.StationLockControl, *args: object, **kw: object) -> None:
        kw.setdefault("clock", lambda: NOW)
        original(self, *args, **kw)  # type: ignore[arg-type]

    monkeypatch.setattr(lock_control_module.StationLockControl, "__init__", init)


def _session(fake: FakeStation) -> StationSession:
    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "Nick", fake.ecc_private_key_hex)

    return StationSession(
        SYNTHETIC.station_sn, credentials, host="127.0.0.1", port=fake.discovery_port
    )


async def _hub(
    fake: FakeStation, device: CloudDevice, lock: FakeLock, cloud: _Cloud | None = None
) -> Station:
    fake.locks[lock.channel] = lock
    fake.params.setdefault(lock.channel, {})[1912] = str(lock.state_code)
    station = Station(
        STATION,
        _session(fake),
        sub_devices=[device],
        lock_cloud=cloud if cloud is not None else _Cloud(lock),
    )
    await station.async_update()
    return station


def _events(station: Station) -> list[Event]:
    seen: list[Event] = []
    station.subscribe(seen.append)
    return seen


# ── 1940 (cm2 through data) ──────────────────────────────────────────────────

LOCK_1940 = "T8502P2000000001"


@pytest.fixture
def lock_1940() -> FakeLock:
    return FakeLock(serial=LOCK_1940, channel=1, user_id=SYNTHETIC.account_id)


@pytest.mark.parametrize("own", [True, False], ids=["its-own-station", "paired"])
async def test_a_lock_command_goes_to_the_station_itself_only_for_a_lock_that_is_one(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, own: bool
) -> None:
    """A lock that is its own station is sent its command as the station itself (255,
    which the session names by its command channel); a paired lock on its channel."""
    lock = FakeLock(serial=LOCK_1940, channel=1, user_id=SYNTHETIC.account_id)
    device = (
        _lock(LOCK_1940, station_sn=LOCK_1940, p2p_did=SYNTHETIC.did) if own else _lock(LOCK_1940)
    )
    station = Station(
        device if own else STATION,
        _session(fake),
        sub_devices=[] if own else [device],
        lock_cloud=_Cloud(lock),
    )
    channels: list[int] = []

    async def send(command: int, *, channel: int, **_: object) -> object:
        channels.append(channel)
        raise CommandRejectedError(command, -1, "stub")

    monkeypatch.setattr(station.session, "async_connect", _no_connect)
    monkeypatch.setattr(station.session, "async_send_command", send)
    try:
        with pytest.raises(CommandRejectedError, match="stub"):
            await station.async_lock(LOCK_1940)
    finally:
        await station.async_close()
    assert channels == [255 if own else 1]


async def _no_connect() -> None:
    return None


async def test_a_lock_is_confirmed_by_its_status_report(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    events = _events(station)
    try:
        assert station.lock_control(LOCK_1940).path is LockPath.STATION
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
    finally:
        await station.async_close()
    assert lock_1940.received == [(1940, LockAction.LOCK, int(NOW) + 1)]
    changes = [(e.state, e.source) for e in events if isinstance(e, LockStateChanged)]
    assert changes == [
        (LockState.LOCKING, LockStateSource.COMMAND),  # the lock took it
        (LockState.LOCKED, LockStateSource.LOCK),
    ]
    assert station.lock_state(LOCK_1940).state is LockState.LOCKED  # type: ignore[union-attr]


async def test_an_unlock_is_confirmed_by_the_unlocked_state(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    lock_1940.state_code = 4
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        assert await station.async_unlock(LOCK_1940) is LockState.UNLOCKED
    finally:
        await station.async_close()
    assert lock_1940.received == [(1940, LockAction.UNLOCK, int(NOW) + 1)]


async def _stale_locked(
    fake: FakeStation, lock: FakeLock, source: LockStateSource, cloud: _Cloud | None = None
) -> Station:
    """A station whose reading of ``lock`` is locked, from ``source``, while the lock itself
    is unlocked (opened by hand, no report of it)."""
    if source is LockStateSource.CLOUD:
        copy = {"param_type": 1912, "param_value": "4", "update_time": int(NOW)}
        fake.locks[lock.channel] = lock
        station = Station(
            STATION,
            _session(fake),
            sub_devices=[_lock(lock.serial, lock.channel, raw={"params": [copy]})],
            lock_cloud=cloud or _Cloud(lock),
        )
        await station.async_update()
    else:
        lock.state_code = 4 if source is LockStateSource.P2P else 3
        station = await _hub(fake, _lock(lock.serial, lock.channel), lock, cloud)
        if source is LockStateSource.PUSH:
            assert station.note_lock_push(_push_ms(station, 1, 262)) is True
    lock.state_code = 3
    reading = station.lock_state(lock.serial)
    assert reading is not None
    assert (reading.state, reading.source) == (LockState.LOCKED, source)
    return station


@pytest.mark.parametrize(
    "source", [LockStateSource.P2P, LockStateSource.CLOUD, LockStateSource.PUSH]
)
async def test_a_reading_of_the_asked_state_never_keeps_a_command_from_the_lock(
    fake: FakeStation, lock_1940: FakeLock, source: LockStateSource
) -> None:
    """The reading says locked, the door is open: the lock command goes out, and the lock's
    own report confirms it."""
    station = await _stale_locked(fake, lock_1940, source)
    try:
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
        assert station.lock_state(LOCK_1940).source is LockStateSource.LOCK  # type: ignore[union-attr]
    finally:
        await station.async_close()
    assert [a for _, a, _ in lock_1940.received] == [LockAction.LOCK]
    assert lock_1940.state_code == 4


async def test_a_jam_is_reported_although_the_reading_was_the_asked_state(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    lock_1940.move_to = 5
    station = await _stale_locked(fake, lock_1940, LockStateSource.P2P)
    try:
        with pytest.raises(LockNotMovedError):
            await station.async_lock(LOCK_1940)
        assert _state(station) is LockState.INTERMEDIATE
    finally:
        await station.async_close()
    assert _recorded(station) == [(1940, 1, CommandResult.NOT_APPLIED, None, "LockNotMovedError")]


async def test_two_lock_commands_in_a_row_are_both_sent(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
        lock_1940.answer_code = 49  # already locked
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
    finally:
        await station.async_close()
    assert [a for _, a, _ in lock_1940.received] == [LockAction.LOCK, LockAction.LOCK]


LOCK_1930 = "T8501P2000000001"


@pytest.mark.parametrize(
    ("serial", "action", "code", "state"),
    [
        (LOCK_1940, LockAction.LOCK, 49, LockState.LOCKED),
        (LOCK_1940, LockAction.UNLOCK, 48, LockState.UNLOCKED),
        (LOCK_1930, LockAction.LOCK, 0x51, LockState.LOCKED),
        (LOCK_1930, LockAction.UNLOCK, 0x50, LockState.UNLOCKED),
    ],
)
async def test_the_locks_already_there_answer_is_its_state(
    fake: FakeStation, serial: str, action: LockAction, code: int, state: LockState
) -> None:
    """A lock that answers it already is in the asked state confirms the command at once,
    also over a reading of the other state: the answer is the lock's own report."""
    lock = FakeLock(serial=serial, channel=1, user_id=SYNTHETIC.account_id, answer_code=code)
    lock.state_code = 3 if action is LockAction.LOCK else 4  # what the station still holds
    station = await _hub(fake, _lock(serial), lock)
    events = _events(station)
    command = station.async_lock if action is LockAction.LOCK else station.async_unlock
    try:
        async with asyncio.timeout(5):
            assert await command(serial) is state
        reading = station.lock_state(serial)
    finally:
        await station.async_close()
    assert reading is not None
    assert (reading.state, reading.source) == (state, LockStateSource.LOCK)
    changes = [(e.state, e.source) for e in events if isinstance(e, LockStateChanged)]
    assert changes == [(state, LockStateSource.LOCK)]  # it never reads moving


@pytest.mark.parametrize(
    "serial",
    [LOCK_1940, "T8520P2000000001", "T8530P2000000001", LOCK_1930],
    ids=["1940", "1961", "1961-plain", "1930"],
)
async def test_an_accepted_command_without_a_report_ends_as_the_standing_reading(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, serial: str
) -> None:
    """A locked lock that accepts a lock command and has nothing to report: after the whole
    state wait with no other state, the reading it had stands. No timeout, and the lock reads
    locking until then."""
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.4)
    lock = FakeLock(
        serial=serial, channel=1, user_id=SYNTHETIC.account_id, state_code=4, report=False
    )
    station = await _hub(fake, _lock(serial), lock)
    events = _events(station)
    loop = asyncio.get_running_loop()
    try:
        started = loop.time()
        async with asyncio.timeout(5):
            assert await station.async_lock(serial, timeout=60) is LockState.LOCKED
        assert loop.time() - started >= 0.4
    finally:
        await station.async_close()
    assert len(lock.received) == 1
    changes = [(e.state, e.source) for e in events if isinstance(e, LockStateChanged)]
    assert changes == [
        (LockState.LOCKING, LockStateSource.COMMAND),
        (LockState.LOCKED, LockStateSource.P2P),
    ]


async def test_a_lock_command_is_recorded_with_the_connect_it_needed(
    fake: FakeStation, locked_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.4)
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    try:
        station.session._teardown("idle", cause=DisconnectCause.IDLE)
        with pytest.raises(DeviceTimeoutError, match="locked state"):  # it reports none
            await station.async_lock(LOCK_1940)
        stats = station.session.stats()
    finally:
        await station.async_close()
    assert stats.last_connects[-1].trigger is Purpose.COMMAND
    assert _recorded(station) == [(1940, 1, CommandResult.DELIVERED, None, "DeviceTimeoutError")]


def _recorded(station: Station) -> list[tuple[object, ...]]:
    return [
        (c.command, c.channel, c.result, c.code, c.error)
        for c in station.session.stats().last_commands
    ]


@pytest.mark.parametrize(
    ("serial", "command"),
    [("T8502P2000000001", 1940), ("T8520P2000000001", 1961), ("T8530P2000000001", 1961)],
)
async def test_a_lock_command_that_worked_is_one_applied_entry(
    fake: FakeStation, serial: str, command: int
) -> None:
    lock = FakeLock(serial=serial, channel=1, user_id=SYNTHETIC.account_id)
    station = await _hub(fake, _lock(serial), lock)
    try:
        assert await station.async_lock(serial) is LockState.LOCKED
    finally:
        await station.async_close()
    assert _recorded(station) == [(command, 1, CommandResult.APPLIED, None, None)]


async def test_a_lock_form_the_record_has_no_number_for_is_sent_all_the_same(
    fake: FakeStation, lock_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lock_control_module, "_COMMANDS", {})
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
    finally:
        await station.async_close()
    assert [entry[0] for entry in _recorded(station)] == [1940]  # the send's own entry


async def test_a_resend_given_up_for_the_locks_state_is_no_entry_of_its_own(
    fake: FakeStation, lock_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The station refuses the sequence number, the command goes out again, and the lock's
    state arrives before any answer to that second send, which is then cancelled."""
    lock_1940.seq_report = 500
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    take = FakeLock.on_command
    pending: list[tuple[object, ...]] = []

    def second_is_silent(
        lock: FakeLock, to: FakeStation, command: int, obj: Mapping[str, Any]
    ) -> None:
        if lock.seq_report is not None:
            take(lock, to, command, obj)
            return
        pending.extend(_recorded(station))
        assert station.note_lock_push(_lock_push(262, 1)) is True

    monkeypatch.setattr(FakeLock, "on_command", second_is_silent)
    try:
        async with asyncio.timeout(5):
            assert await station.async_lock(LOCK_1940) is LockState.LOCKED
        await asyncio.sleep(0.05)  # the cancelled resend has ended
        assert not station.session._recorder._running
    finally:
        await station.async_close()
    assert pending == [(1940, 1, CommandResult.PENDING, None, None)]
    assert _recorded(station) == [(1940, 1, CommandResult.APPLIED, None, None)]


@pytest.mark.parametrize("timeout", [0.3, None], ids=["own-timeout", "answer-wait"])
async def test_a_lock_command_nothing_answered_says_what_its_caller_was_told(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, timeout: float | None
) -> None:
    monkeypatch.setattr(session_module, "COMMAND_TIMEOUT", 0.4)
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.4)
    monkeypatch.setattr(lock_control_module, "LOCK_ANSWER_TIMEOUT", 0.1)
    fake.unanswered_commands.add(1961)
    lock = FakeLock(serial="T8530P2000000001", channel=1)
    station = await _hub(fake, _lock(lock.serial), lock)
    try:
        with pytest.raises(DeviceTimeoutError):
            await station.async_lock(lock.serial, timeout=timeout)
    finally:
        await station.async_close()
    assert _recorded(station) == [(1961, 1, CommandResult.NO_ANSWER, None, "DeviceTimeoutError")]


async def test_a_lock_command_taken_before_its_own_timeout_was_delivered(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The station's receipt came, its result did not, and the call's bound ended the wait."""
    lock = FakeLock(serial="T8530P2000000001", channel=1, result=False)
    station = await _hub(fake, _lock(lock.serial), lock)
    try:
        with pytest.raises(DeviceTimeoutError):
            await station.async_lock(lock.serial, timeout=0.3)
    finally:
        await station.async_close()
    assert _recorded(station) == [(1961, 1, CommandResult.DELIVERED, None, "DeviceTimeoutError")]


@pytest.mark.parametrize("receipt", [True, False])
async def test_a_lock_that_accepted_and_reports_no_state_was_delivered(
    fake: FakeStation, lock_1940: FakeLock, monkeypatch: pytest.MonkeyPatch, receipt: bool
) -> None:
    lock_1940.report = False
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    if not receipt:  # the station's result alone
        monkeypatch.setattr(station.session, "_decode_receipt", lambda *_: None)
    try:
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await station.async_lock(LOCK_1940, timeout=0.3)
    finally:
        await station.async_close()
    assert _recorded(station) == [(1940, 1, CommandResult.DELIVERED, None, "DeviceTimeoutError")]


async def test_a_lock_command_its_caller_cancelled_is_cancelled(
    fake: FakeStation, locked_1940: FakeLock
) -> None:
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1940))
        await _until(lambda: _state(station) is LockState.LOCKING)
        locking.cancel()
        with pytest.raises(asyncio.CancelledError):
            await locking
    finally:
        await station.async_close()
    assert _recorded(station) == [(1940, 1, CommandResult.CANCELLED, None, None)]


@pytest.mark.parametrize("how", ["no-link", "no-key"])
async def test_a_lock_command_that_never_went_out_was_not_sent(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    lock = FakeLock(serial="T8520P2000000001", channel=1)
    cloud = _Cloud(lock)
    station = await _hub(fake, _lock(lock.serial), lock, cloud)
    if how == "no-link":
        monkeypatch.setattr(session_module, "DISCOVERY_ATTEMPTS", 1)
        monkeypatch.setattr(session_module, "DISCOVERY_TIMEOUT", 0.1)
        station.session._teardown("idle", cause=DisconnectCause.IDLE)
        fake.stop()
    else:
        cloud.keys.clear()
    try:
        with pytest.raises((StationUnreachableError, KeyError)) as raised:
            await station.async_lock(lock.serial)
    finally:
        await station.async_close()
    name = type(raised.value).__name__
    assert _recorded(station) == [(1961, 1, CommandResult.NOT_SENT, None, name)]


async def test_a_state_wait_the_callers_timeout_cut_confirms_nothing(
    fake: FakeStation, locked_1940: FakeLock
) -> None:
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    try:
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await station.async_lock(LOCK_1940, timeout=0.3)
    finally:
        await station.async_close()


async def test_a_lock_that_never_answers_is_a_timeout_whatever_the_reading(
    fake: FakeStation, locked_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lock_control_module, "LOCK_ANSWER_TIMEOUT", 0.2)
    locked_1940.answer = False
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    try:
        with pytest.raises(DeviceTimeoutError, match="no answer"):
            await station.async_lock(LOCK_1940)
    finally:
        await station.async_close()


@pytest.mark.parametrize("reconnects", [False, True], ids=["down", "back"])
async def test_silence_on_a_lost_connection_confirms_nothing(
    fake: FakeStation, locked_1940: FakeLock, monkeypatch: pytest.MonkeyPatch, reconnects: bool
) -> None:
    """The station closed the session while the lock's report was awaited: a report could
    not arrive, so the reading from before does not stand, nor after a reconnect."""
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 1.0)
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1940))
        await _until(lambda: _state(station) is LockState.LOCKING)
        fake.send_close()
        await _until(lambda: not station.session.connected)
        if reconnects:
            await station.session.async_connect()
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await locking
        assert station.session.connected is reconnects
    finally:
        await station.async_close()


async def test_another_state_during_the_wait_leaves_the_command_unconfirmed(
    fake: FakeStation, locked_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lock accepted, then the station reports it unlocked: the reading from before the
    command no longer stands."""
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.5)
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1940))
        await _until(lambda: _state(station) is LockState.LOCKING)
        fake.params[locked_1940.channel][1912] = "3"
        fake.send_param_dump()
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await locking
    finally:
        await station.async_close()


@pytest.mark.parametrize(("reported", "event_type"), [(4, 259), (3, 262)], ids=["taken", "kept"])
async def test_a_push_of_unknown_order_leaves_no_state_to_stand_for_a_missing_report(
    fake: FakeStation,
    lock_1940: FakeLock,
    monkeypatch: pytest.MonkeyPatch,
    reported: int,
    event_type: int,
) -> None:
    """The lock reads unlocked, by an unlock push that may be older than the locked report,
    or by its report kept over a lock push that may be newer: an unlock it takes without a
    report is not confirmed."""
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.2)
    lock_1940.state_code = reported
    lock_1940.report = False
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        taken = station.note_lock_push(_push_ms(station, -500, event_type))
        assert taken is (event_type == 259)
        assert _state(station) is LockState.UNLOCKED
        with pytest.raises(DeviceTimeoutError, match="unlocked state"):
            await station.async_unlock(LOCK_1940)
    finally:
        await station.async_close()


@pytest.mark.parametrize("answers", [True, False], ids=["taken", "unanswered"])
async def test_an_unconfirmed_unlock_leaves_the_locked_reading_in_doubt(
    fake: FakeStation, locked_1940: FakeLock, monkeypatch: pytest.MonkeyPatch, answers: bool
) -> None:
    """An unlock ended without the lock's word on its state: the locked report from before
    it does not stand for a missing report of the next lock command."""
    monkeypatch.setattr(lock_control_module, "LOCK_ANSWER_TIMEOUT", 0.2)
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.2)
    monkeypatch.setattr(control, "LOCK_CONFIRM_TIMEOUT", 0.2)
    locked_1940.answer = answers
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    try:
        with pytest.raises(DeviceTimeoutError):
            await station.async_unlock(LOCK_1940)
        await _until(lambda: _state(station) is LockState.LOCKED)  # the hold is over
        locked_1940.answer = True
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await station.async_lock(LOCK_1940)
        locked_1940.report = True
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
    finally:
        await station.async_close()


async def test_a_refused_unlock_puts_nothing_in_doubt(
    fake: FakeStation, locked_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lock refused the unlock, so it did not move: its locked report still stands."""
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.2)
    locked_1940.answer_code = 1
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    try:
        with pytest.raises(CommandRejectedError):
            await station.async_unlock(LOCK_1940)
        locked_1940.answer_code = 0
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
    finally:
        await station.async_close()


async def test_an_unconfirmed_lock_keeps_the_locked_reading_standing(
    fake: FakeStation, locked_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A lock command cut short on a lock that reads locked puts nothing in doubt."""
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.4)
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    try:
        with pytest.raises(DeviceTimeoutError):
            await station.async_lock(LOCK_1940, timeout=0.2)
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
    finally:
        await station.async_close()


def _push_ms(station: Station, offset_ms: int, event_type: int = 259) -> SecurityEvent:
    """A push about the 1940 lock (default: unlocked by code), dated ``offset_ms`` from its
    reading's report."""
    reading = station.lock_state(LOCK_1940)
    assert reading is not None
    assert reading.observed_at is not None
    return SecurityEvent(
        source=EventSource.CLOUD,
        device_sn=LOCK_1940,
        event_type=event_type,
        event_time_ms=int(reading.observed_at * 1000) + offset_ms,
    )


@pytest.mark.parametrize("offset_ms", [-500, 0], ids=["before", "same-time"])
async def test_a_push_of_another_state_dated_before_the_report_sends_either_command(
    fake: FakeStation, lock_1940: FakeLock, offset_ms: int
) -> None:
    """A push of another state dated before the report the reading holds (on another
    clock) is taken, but the order of the two is unknown: an unlock is sent although the
    reading says unlocked, and the lock's own report confirms it."""
    lock_1940.state_code = 4
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        assert station.note_lock_push(_push_ms(station, offset_ms)) is True
        assert _state(station) is LockState.UNLOCKED
        assert await station.async_unlock(LOCK_1940) is LockState.UNLOCKED
    finally:
        await station.async_close()
    assert [a for _, a, _ in lock_1940.received] == [LockAction.UNLOCK]


async def test_lock_pushes_dated_before_an_unlocked_report_do_not_lock_the_reading(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    """Two lock pushes dated before the station's unlocked report may both predate it: the
    lock stays unlocked, and a lock command is sent."""
    lock_1940.state_code = 3
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        first, second = _push_ms(station, -500, 262), _push_ms(station, -400, 262)
        assert station.note_lock_push(first) is False
        assert station.note_lock_push(second) is False
        assert _state(station) is LockState.UNLOCKED
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
    finally:
        await station.async_close()
    assert [a for _, a, _ in lock_1940.received] == [LockAction.LOCK]


@pytest.mark.parametrize(
    ("offset_ms", "ends"),
    [(-3_000, False), (1, False), (60_000, True)],
    ids=["unsettled", "before-the-send", "after-the-send"],
)
async def test_only_a_settled_push_from_after_the_send_ends_a_commands_wait(
    fake: FakeStation, lock_1940: FakeLock, offset_ms: int, ends: bool
) -> None:
    """An unlock the lock took waits for its state: a push of that state dated before the
    station's last report, or after it and before the send, does not end the wait, the next
    report does; a push dated after the send ends it."""
    lock_1940.state_code = 4
    lock_1940.report = False
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        push = _push_ms(station, offset_ms)
        await asyncio.sleep(0.01)  # the send is later than a push dated 1 ms after the report
        unlocking = asyncio.create_task(station.async_unlock(LOCK_1940, timeout=5))
        await _until(lambda: _state(station) is LockState.UNLOCKING)
        assert station.note_lock_push(push) is True
        await asyncio.sleep(0.1)
        assert unlocking.done() is ends
        if not ends:
            assert _state(station) is LockState.UNLOCKING
            fake.params[lock_1940.channel][1912] = "3"
            fake.send_param_dump()
        async with asyncio.timeout(5):
            assert await unlocking is LockState.UNLOCKED
    finally:
        await station.async_close()


async def _hub_reading(
    fake: FakeStation, lock: FakeLock, source: LockStateSource | None
) -> Station:
    """A station whose reading of ``lock`` is locked, from ``source`` (None: no reading),
    while the door is open; the lock takes a command, does not move and reports nothing."""
    lock.state_code, lock.move_to, lock.report = 3, 3, False
    params = fake.params.setdefault(lock.channel, {1101: "80"})
    raw: dict[str, object] = {}
    if source is LockStateSource.CLOUD:
        copy = {"param_type": 1912, "param_value": "4", "update_time": int(time.time()) - 600}
        raw = {"params": [copy]}
    elif source in (LockStateSource.P2P, LockStateSource.LOCK):
        params[1912] = "4"
    fake.locks[lock.channel] = lock
    device = _lock(lock.serial, lock.channel, raw=raw)
    station = Station(STATION, _session(fake), sub_devices=[device], lock_cloud=_Cloud(lock))
    await station.async_update()
    if source is LockStateSource.LOCK:
        station._locks.on_report(lock.serial, 4)
    elif source is LockStateSource.PUSH:
        assert station.note_lock_push(_lock_push(262, -5, lock.serial)) is True
    reading = station.lock_state(lock.serial)
    assert (reading and reading.source) == source
    return station


def _lock_push(event_type: int, seconds: float, serial: str = LOCK_1940) -> SecurityEvent:
    """A lock push dated ``seconds`` from now."""
    return SecurityEvent(
        source=EventSource.CLOUD,
        device_sn=serial,
        event_type=event_type,
        event_time_ms=int((time.time() + seconds) * 1000),
    )


@pytest.fixture
def short_lock_waits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lock_control_module, "LOCK_ANSWER_TIMEOUT", 0.4)
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.4)
    monkeypatch.setattr(control, "LOCK_CONFIRM_TIMEOUT", 0.4)
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 0.02)


@pytest.mark.usefixtures("short_lock_waits")
@pytest.mark.parametrize(
    ("source", "stands"),
    [
        (LockStateSource.P2P, True),
        (LockStateSource.LOCK, True),
        (LockStateSource.PUSH, True),
        (LockStateSource.CLOUD, False),
        (None, False),
    ],
)
async def test_silence_confirms_only_a_reading_heard_from_the_lock(
    fake: FakeStation, lock_1940: FakeLock, source: LockStateSource | None, stands: bool
) -> None:
    """A lock that takes the command and reports nothing: a reading from the station, the
    lock or a push stands for the report; the device list's copy does not."""
    station = await _hub_reading(fake, lock_1940, source)
    try:
        if stands:
            assert await station.async_lock(LOCK_1940) is LockState.LOCKED
        else:
            for _ in range(2):  # nor when the command is repeated
                with pytest.raises(DeviceTimeoutError, match="locked state"):
                    await station.async_lock(LOCK_1940)
    finally:
        await station.async_close()


@pytest.mark.usefixtures("short_lock_waits")
async def test_a_reading_from_an_earlier_link_does_not_stand_for_a_missing_report(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    """The lock could have moved unheard between two links. A dump on the new link makes
    the reading stand again."""
    station = await _hub_reading(fake, lock_1940, LockStateSource.P2P)
    try:
        fake.send_close()
        await _until(lambda: not station.session.connected)
        for _ in range(2):  # the second one on the link the first one opened
            with pytest.raises(DeviceTimeoutError, match="locked state"):
                await station.async_lock(LOCK_1940)
            station._locks.refresh()  # the held value read again is no new report
        fake.params[1][1912] = "4"
        await station.async_update()
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.usefixtures("short_lock_waits")
async def test_a_dump_repeating_the_list_copy_confirms_a_command(fake: FakeStation) -> None:
    """The device list's copy said locked, the door was open: the lock moves and the
    station's first dump of its state says locked too, which confirms the command."""
    lock = FakeLock(serial="T8520P2000000001", channel=1, user_id=SYNTHETIC.account_id)
    station = await _hub_reading(fake, lock, LockStateSource.CLOUD)
    lock.move_to, lock.report = None, True
    try:
        assert await station.async_lock(lock.serial) is LockState.LOCKED
        reading = station.lock_state(lock.serial)
        assert reading is not None
        assert reading.source is LockStateSource.P2P
    finally:
        await station.async_close()


@pytest.mark.usefixtures("short_lock_waits")
@pytest.mark.parametrize("action", [LockAction.LOCK, LockAction.UNLOCK])
@pytest.mark.parametrize(
    "serial",
    ["T8520P2000000001", "T8530P2000000001", LOCK_1930],
    ids=["1961", "1961-plain", "1930"],
)
async def test_a_dump_on_a_new_link_confirms_a_command_though_it_repeats_the_last_one(
    fake: FakeStation, serial: str, action: LockAction
) -> None:
    """A lock woken for each command: moved by hand between two links (a push said so), then
    back by the command. Its dump repeats the value of the earlier link, and is news."""
    lock = FakeLock(serial=serial, channel=1, user_id=SYNTHETIC.account_id)
    locking = action is LockAction.LOCK
    lock.state_code = 4 if locking else 3
    station = await _hub(fake, _lock(serial), lock)
    try:
        fake.send_close()
        await _until(lambda: not station.session.connected)
        lock.state_code = 3 if locking else 4
        await asyncio.sleep(0.01)
        assert station.note_lock_push(_lock_push(258 if locking else 262, 0, serial)) is True
        await asyncio.sleep(0.01)
        command = station.async_lock if locking else station.async_unlock
        assert await command(serial) is (LockState.LOCKED if locking else LockState.UNLOCKED)
        assert station.lock_state(serial).source is LockStateSource.P2P  # type: ignore[union-attr]
    finally:
        await station.async_close()


@pytest.mark.usefixtures("short_lock_waits")
@pytest.mark.parametrize("how", ["unsettled", "read-ahead", "reconnecting"])
async def test_a_dump_on_a_new_link_from_before_the_send_does_not_end_a_command(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    """The station still says locked on a new link, after a push said unlocked; its dump came
    in before the command went out (unsettled, or in a parameter read the command waits
    behind). It does not confirm a lock that is stuck."""
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 0.1)
    serial = "T8520P2000000001"
    lock = FakeLock(serial=serial, channel=1, user_id=SYNTHETIC.account_id, state_code=4)
    silent = _lock("T8520P2000000003", 2)  # never in a dump: each one waits for it
    fake.locks[1] = lock
    fake.params.setdefault(1, {})[1912] = "4"
    station = Station(
        STATION, _session(fake), sub_devices=[_lock(serial), silent], lock_cloud=_Cloud(lock)
    )
    reading: asyncio.Task[object] | None = None
    try:
        await station.async_update()
        fake.send_close()
        await _until(lambda: not station.session.connected)
        assert station.note_lock_push(_lock_push(258, 0, serial)) is True
        await asyncio.sleep(0.01)
        lock.state_code = lock.move_to = 3
        lock.report = False
        if how != "reconnecting":
            await station.session.async_connect()
        if how == "unsettled":
            fake.send_param_dump()
            await _until(lambda: (station.session.param_time((1, 1912)) or 0) > time.time() - 0.05)
        else:
            reading = asyncio.create_task(station.async_update())
            await asyncio.sleep(0)
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await station.async_lock(serial, timeout=0.45)
        assert len(lock.received) == 1
    finally:
        if reading is not None:
            await reading
        await station.async_close()


@pytest.mark.usefixtures("short_lock_waits")
async def test_a_dump_not_read_yet_at_the_send_is_no_news_when_it_repeats(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A push said locked, a dump that says so came in and has not settled as the command goes
    out. The next dump repeats it, and does not end the wait for a lock that is stuck."""
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 0.1)
    serial = "T8520P2000000001"
    lock = FakeLock(serial=serial, channel=1, user_id=SYNTHETIC.account_id, state_code=3)
    lock.move_to, lock.report = 3, False
    silent = _lock("T8520P2000000003", 2)  # never in a dump: each one waits for it
    fake.locks[1] = lock
    station = Station(
        STATION, _session(fake), sub_devices=[_lock(serial), silent], lock_cloud=_Cloud(lock)
    )
    try:
        await station.async_update()
        assert station.note_lock_push(_lock_push(262, 0, serial)) is True
        await asyncio.sleep(0.01)
        fake.params.setdefault(1, {})[1912] = "4"
        fake.send_param_dump()
        await _until(lambda: station.session.param_time((1, 1912)) is not None)
        locking = asyncio.create_task(station.async_lock(serial, timeout=0.39))
        await _until(lambda: bool(lock.received))
        await asyncio.sleep(0.11)
        fake.params[1][1912] = "4"  # the station has not seen the bolt
        fake.send_param_dump()
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await locking
    finally:
        await station.async_close()


@pytest.mark.usefixtures("short_lock_waits")
@pytest.mark.parametrize("end", ["link-lost", "no-result"])
async def test_a_state_reported_after_the_send_counts_though_the_send_fails(
    fake: FakeStation, end: str
) -> None:
    """The lock moved and a push says so, but the station's result never comes: the link is
    lost, or the call's bound ends the wait for it."""
    lock = FakeLock(serial="T8520P2000000001", channel=1, user_id=SYNTHETIC.account_id)
    lock.report = lock.result = False
    station = await _hub(fake, _lock(lock.serial), lock)
    try:
        locking = asyncio.create_task(station.async_lock(lock.serial, timeout=1))
        await _until(lambda: bool(lock.received))
        await asyncio.sleep(0.01)
        assert station.note_lock_push(_lock_push(262, 0, lock.serial)) is True
        if end == "link-lost":
            fake.send_close()
        assert await locking is LockState.LOCKED
    finally:
        await station.async_close()
    assert _recorded(station) == [(1961, 1, CommandResult.APPLIED, None, None)]


@pytest.mark.usefixtures("short_lock_waits")
async def test_a_command_cancelled_before_its_frame_went_out_leaves_the_reading_as_it_was(
    fake: FakeStation, lock_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 0.1)
    lock_1940.state_code = 3
    fake.locks[1] = lock_1940
    fake.params.setdefault(1, {})[1912] = "3"
    silent = _lock("T8520P2000000003", 2)  # never in a dump: each read waits for it
    station = Station(
        STATION,
        _session(fake),
        sub_devices=[_lock(LOCK_1940), silent],
        lock_cloud=_Cloud(lock_1940),
    )
    try:
        await station.async_update()
        reading = asyncio.create_task(station.async_update())
        await asyncio.sleep(0.02)
        locking = asyncio.create_task(station.async_lock(LOCK_1940))
        await asyncio.sleep(0.02)
        locking.cancel()
        with pytest.raises(asyncio.CancelledError):
            await locking
        assert not station._locks.unsettled(LOCK_1940)
        await reading
        assert lock_1940.received == []
    finally:
        await station.async_close()


@pytest.mark.usefixtures("short_lock_waits")
async def test_a_clock_set_back_after_the_locks_own_report_hides_no_station_value(
    fake: FakeStation, lock_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    now, now_ns = time.time, time.time_ns
    try:
        station._locks.on_report(LOCK_1940, 4)
        monkeypatch.setattr(time, "time", lambda: now() - 60)
        monkeypatch.setattr(time, "time_ns", lambda: now_ns() - 60 * 10**9)
        station.session._param_state.apply_notify(1, {1912: "3"})
        assert _state(station) is LockState.UNLOCKED
    finally:
        monkeypatch.setattr(time, "time", now)
        monkeypatch.setattr(time, "time_ns", now_ns)
        await station.async_close()


@pytest.mark.usefixtures("short_lock_waits")
async def test_a_held_value_older_than_the_locks_own_report_is_not_read_again(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    """The station's notify said locked, then the lock itself unlocked. A notify of another
    parameter brings no lock state: the reading stays, and no command is confirmed by it."""
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    params = station.session._param_state
    lock_1940.answer = False
    try:
        params.apply_notify(1, {1912: "4"})
        await asyncio.sleep(0.01)
        station._locks.on_report(LOCK_1940, 3)
        params.apply_notify(1, {1101: "70"})
        assert _state(station) is LockState.UNLOCKED
        locking = asyncio.create_task(station.async_lock(LOCK_1940))
        await _until(lambda: bool(lock_1940.received))
        params.apply_notify(1, {1101: "71"})
        with pytest.raises(DeviceTimeoutError, match="no answer"):
            await locking
    finally:
        await station.async_close()


@pytest.mark.usefixtures("short_lock_waits")
@pytest.mark.parametrize("answers", [True, False], ids=["taken", "unanswered"])
@pytest.mark.parametrize("report", ["push", "dump"])
async def test_a_report_from_before_the_send_does_not_end_a_command(
    fake: FakeStation, lock_1940: FakeLock, report: str, answers: bool
) -> None:
    """A lock push delivered late, or a dump repeating what the station already held, says
    nothing about the command: a lock that never answers is a timeout, one that took it is
    locked only after the whole state wait."""
    station = await _hub_reading(
        fake, lock_1940, None if report == "push" else LockStateSource.LOCK
    )
    lock_1940.answer = answers
    loop = asyncio.get_running_loop()
    try:
        started = loop.time()
        locking = asyncio.create_task(station.async_lock(LOCK_1940))
        await _until(lambda: bool(lock_1940.received))
        if report == "push":
            assert station.note_lock_push(_lock_push(262, -20)) is True
        else:
            fake.params[1][1912] = "4"
            fake.send_param_dump()
        if answers:
            assert await locking is LockState.LOCKED
            assert loop.time() - started >= 0.4
        else:
            with pytest.raises(DeviceTimeoutError, match="no answer"):
                await locking
    finally:
        await station.async_close()


@pytest.mark.usefixtures("short_lock_waits")
@pytest.mark.parametrize("changes", [False, True], ids=["repeated", "changed-between"])
async def test_a_repeated_dump_against_a_newer_push_confirms_only_after_another_value(
    fake: FakeStation, lock_1940: FakeLock, changes: bool
) -> None:
    """The station holds locked, a newer push said unlocked. A dump repeating locked leaves
    the command unconfirmed; unlocked, then locked, is the lock's move."""
    station = await _hub_reading(fake, lock_1940, LockStateSource.P2P)
    try:
        assert station.note_lock_push(_lock_push(258, 0.001)) is True
        await asyncio.sleep(0.01)
        locking = asyncio.create_task(station.async_lock(LOCK_1940))
        await _until(lambda: _state(station) is LockState.LOCKING)
        for value in ("3", "4") if changes else ("4",):
            fake.params[1][1912] = value
            fake.send_param_dump()
        if changes:
            assert await locking is LockState.LOCKED
        else:
            with pytest.raises(DeviceTimeoutError, match="locked state"):
                await locking
    finally:
        await station.async_close()


@pytest.mark.usefixtures("short_lock_waits")
async def test_an_old_push_during_a_command_leaves_an_earlier_doubt(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    """An unlock ended unconfirmed; a late push from before the next command, locked again,
    does not settle where that unlock left the lock."""
    station = await _hub_reading(fake, lock_1940, LockStateSource.PUSH)
    try:
        with pytest.raises(DeviceTimeoutError):
            await station.async_unlock(LOCK_1940)
        locking = asyncio.create_task(station.async_lock(LOCK_1940))
        await _until(lambda: _state(station) is LockState.LOCKING)
        assert station.note_lock_push(_lock_push(262, -3)) is True
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await locking
    finally:
        await station.async_close()


async def test_a_push_of_the_same_state_dated_before_the_report_leaves_the_reading_standing(
    fake: FakeStation, lock_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.2)
    lock_1940.report = False
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        assert station.note_lock_push(_push_ms(station, -500)) is True
        assert await station.async_unlock(LOCK_1940) is LockState.UNLOCKED
    finally:
        await station.async_close()
    assert [a for _, a, _ in lock_1940.received] == [LockAction.UNLOCK]


@pytest.mark.parametrize(
    ("serial", "action", "code"),
    [
        (LOCK_1940, LockAction.LOCK, 1),
        (LOCK_1940, LockAction.LOCK, 48),  # "already unlocked" to a lock command
        (LOCK_1940, LockAction.UNLOCK, 49),
        (LOCK_1930, LockAction.LOCK, 0x50),
        (LOCK_1930, LockAction.LOCK, 49),  # the 1940 form's code
        ("T8520P2000000001", LockAction.LOCK, 49),  # no such code is known on this form
        ("T8520P2000000001", LockAction.LOCK, 0x51),
    ],
)
async def test_a_refusing_answer_raises_with_the_locks_code(
    fake: FakeStation, serial: str, action: LockAction, code: int
) -> None:
    """Also on a lock whose reading already is the asked state: a refusal is no
    confirmation, and it leaves the reading as it was."""
    lock = FakeLock(serial=serial, channel=1, user_id=SYNTHETIC.account_id, answer_code=code)
    lock.state_code = 4 if action is LockAction.LOCK else 3
    station = await _hub(fake, _lock(serial), lock)
    command = station.async_lock if action is LockAction.LOCK else station.async_unlock
    before = station.lock_state(serial)
    try:
        with pytest.raises(CommandRejectedError) as raised:
            await command(serial)
        assert station.lock_state(serial) == before
    finally:
        await station.async_close()
    assert raised.value.code == code


async def test_a_station_refusal_raises_its_code(fake: FakeStation, lock_1940: FakeLock) -> None:
    lock_1940.result_code = -104
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        with pytest.raises(AccountRejectedError):
            await station.async_lock(LOCK_1940)
    finally:
        await station.async_close()


async def test_a_sequence_refusal_keeps_waiting_for_the_locks_answer(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    lock_1940.result_code = -151
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.parametrize(
    ("result_code", "error"), [(-151, CommandRejectedError), (0, DeviceTimeoutError)]
)
async def test_a_sequence_refusal_without_an_answer_raises_its_code(
    fake: FakeStation, lock_1940: FakeLock, result_code: int, error: type[Exception]
) -> None:
    """A -151 with no answer and no sequence report ends as that refusal, bounded by the
    timeout; a silent lock after an accepted send is a timeout."""
    lock_1940.result_code, lock_1940.answer = result_code, False
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        async with asyncio.timeout(5):
            with pytest.raises(error) as raised:
                await station.async_lock(LOCK_1940, timeout=0.5)
    finally:
        await station.async_close()
    [(*_, result, code, _error)] = _recorded(station)
    if result_code:
        assert raised.value.code == -151  # type: ignore[attr-defined]
        assert (result, code) == (CommandResult.REFUSED, -151)
    else:
        assert (result, code) == (CommandResult.DELIVERED, None)
        assert "no answer" in str(raised.value)


async def test_a_resend_the_station_takes_ends_as_a_timeout_when_the_lock_is_silent(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    """After a refused send and an accepted resend, a silent lock is a timeout, not -151."""
    lock_1940.seq_report, lock_1940.answer = 500, False
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        async with asyncio.timeout(5):
            with pytest.raises(DeviceTimeoutError, match="no answer"):
                await station.async_lock(LOCK_1940, timeout=0.5)
    finally:
        await station.async_close()
    assert [seq for _, _, seq in lock_1940.received] == [int(NOW) + 1, 502]


async def test_a_1961_lock_without_a_state_waits_the_answer_and_the_state_time(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The station's result to a 1961 command is the lock's answer: the state wait follows."""
    monkeypatch.setattr(lock_control_module, "LOCK_ANSWER_TIMEOUT", 0.2)
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.3)
    serial = "T8520P2000000001"
    lock = FakeLock(serial=serial, channel=1, report=False)
    station = await _hub(fake, _lock(serial), lock)
    try:
        async with asyncio.timeout(5):
            with pytest.raises(DeviceTimeoutError, match="locked state"):
                await station.async_lock(serial)
    finally:
        await station.async_close()


async def test_a_1961_command_the_station_only_acknowledges_has_no_answer(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A station that takes a 1961 command without a result gave no lock answer: the
    command times out waiting for it, not for the state."""
    monkeypatch.setattr(session_module, "COMMAND_TIMEOUT", 0.2)
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.3)
    serial = "T8530P2000000001"
    lock = FakeLock(serial=serial, channel=1, result=False)
    station = await _hub(fake, _lock(serial), lock)
    try:
        async with asyncio.timeout(5):
            with pytest.raises(DeviceTimeoutError, match="no answer"):
                await station.async_lock(serial, timeout=1.5)
    finally:
        await station.async_close()
    assert len(lock.received) == 1


async def test_the_state_wins_over_a_refusing_answer_taken_in_the_same_turn(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    """When the asked state and a refusing answer are both in when the wait ends, the
    state decides."""
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    loop = asyncio.get_running_loop()
    pending = lock_control_module._Pending(
        LOCK_1940,
        LockForm.P2P_1940,
        LockAction.LOCK,
        lock_control_module._Sent(1940, {}),
        answer=loop.create_future(),
        state=loop.create_future(),
    )
    pending.answer.set_result(LockReply(1, LockResult.REFUSED))
    pending.state.set_result(LockState.LOCKED)
    try:
        done = await station._lock_control._first(pending, 1.0, LOCK_1940, "answer")
    finally:
        await station.async_close()
    assert done is pending.state


async def test_a_sequence_report_after_the_answer_sends_no_second_command(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    """A 1916 that names the command after the lock answered it resends nothing."""
    lock_1940.seq_after_answer, lock_1940.report = 900, False
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        async with asyncio.timeout(5):
            with pytest.raises(DeviceTimeoutError, match="locked state"):
                await station.async_lock(LOCK_1940, timeout=0.5)
    finally:
        await station.async_close()
    assert len(lock_1940.received) == 1


async def test_a_sequence_report_of_another_form_leaves_the_1961_counter(
    fake: FakeStation,
) -> None:
    """A 1940 lock's sequence report does not move the counter of the 1961 locks."""
    cm2_lock = FakeLock(serial=LOCK_1940, channel=1, user_id=SYNTHETIC.account_id)
    cm2_lock.seq_report = 5000
    serial = "T8520P2000000001"
    anker_lock = FakeLock(serial=serial, channel=2)
    fake.locks[2] = anker_lock
    fake.params.setdefault(2, {})[1912] = str(anker_lock.state_code)
    devices = [_lock(LOCK_1940), _lock(serial, channel=2)]
    fake.locks[1] = cm2_lock
    fake.params.setdefault(1, {})[1912] = str(cm2_lock.state_code)
    station = Station(
        STATION, _session(fake), sub_devices=devices, lock_cloud=_Cloud(cm2_lock, anker_lock)
    )
    await station.async_update()
    try:
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
        assert await station.async_lock(serial) is LockState.LOCKED
    finally:
        await station.async_close()
    seq = anker_lock.received[-1][2]
    assert seq is not None
    assert seq < 1000


async def test_an_answer_to_another_request_is_skipped(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    lock_1940.mismatch_first = True
    lock_1940.answer_code = 1  # the real answer refuses; the stale one would accept
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        with pytest.raises(CommandRejectedError) as raised:
            await station.async_lock(LOCK_1940)
    finally:
        await station.async_close()
    assert raised.value.code == 1


async def test_a_sequence_report_resends_with_the_next_number(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    lock_1940.seq_report = 500
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
    finally:
        await station.async_close()
    assert [seq for _, _, seq in lock_1940.received] == [int(NOW) + 1, 502]


async def test_no_state_report_times_out(fake: FakeStation, lock_1940: FakeLock) -> None:
    lock_1940.report = False
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await station.async_lock(LOCK_1940, timeout=0.5)
    finally:
        await station.async_close()


@pytest.mark.parametrize(
    ("what", "constant"),
    [("answer", "LOCK_ANSWER_TIMEOUT"), ("locked state", "LOCK_CONFIRM_TIMEOUT")],
)
async def test_a_bound_longer_than_a_wait_keeps_that_wait(
    fake: FakeStation,
    lock_1940: FakeLock,
    monkeypatch: pytest.MonkeyPatch,
    what: str,
    constant: str,
) -> None:
    """``timeout`` caps the whole call, each wait keeps its own default within it: a lock
    that never answers (or never reports) ends at the app's wait, not at the bound."""
    monkeypatch.setattr(lock_control_module, constant, 0.3)
    if what == "answer":
        lock_1940.answer = False
    else:
        lock_1940.report = False
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    loop = asyncio.get_running_loop()
    try:
        started = loop.time()
        async with asyncio.timeout(5):
            with pytest.raises(DeviceTimeoutError, match=rf"no {what} within 0\.3 s"):
                await station.async_lock(LOCK_1940, timeout=75)
        assert loop.time() - started < 3
    finally:
        await station.async_close()


async def test_a_fault_state_raises_lock_not_moved(fake: FakeStation, lock_1940: FakeLock) -> None:
    lock_1940.move_to = 5
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        with pytest.raises(LockNotMovedError) as raised:
            await station.async_lock(LOCK_1940)
    finally:
        await station.async_close()
    assert raised.value.state is LockState.INTERMEDIATE


async def test_a_second_command_while_one_waits_is_busy(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    lock_1940.report = False
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        first = asyncio.create_task(station.async_lock(LOCK_1940, timeout=2))
        await asyncio.sleep(0.05)
        with pytest.raises(DeviceBusyError):
            await station.async_unlock(LOCK_1940)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
    finally:
        await station.async_close()
    assert len(lock_1940.received) == 1


# ── a command the lock took, its call cancelled or failed ─────────────────────


async def _until(predicate: Callable[[], bool]) -> None:
    async with asyncio.timeout(5):
        while not predicate():
            await asyncio.sleep(0.01)


def _state(station: Station) -> LockState | None:
    reading = station.lock_state(LOCK_1940)
    return None if reading is None else reading.state


@pytest.fixture
def locked_1940(lock_1940: FakeLock) -> FakeLock:
    """The 1940 lock, reported locked, reporting no state after a command."""
    lock_1940.state_code = 4
    lock_1940.report = False
    return lock_1940


async def test_a_cancelled_command_the_lock_took_keeps_it_moving_and_the_next_is_sent(
    fake: FakeStation, locked_1940: FakeLock
) -> None:
    """An unlock the lock took whose call is cancelled keeps the lock unlocking; a lock
    command then is sent although the last report is locked, and its report ends the
    hold."""
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    events = _events(station)
    try:
        assert _state(station) is LockState.LOCKED
        unlocking = asyncio.create_task(station.async_unlock(LOCK_1940))
        await _until(lambda: _state(station) is LockState.UNLOCKING)
        unlocking.cancel()
        with pytest.raises(asyncio.CancelledError):
            await unlocking
        held = station.lock_state(LOCK_1940)
        assert held is not None
        assert (held.state, held.source) == (LockState.UNLOCKING, LockStateSource.COMMAND)
        locked_1940.report = True
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
        assert station._locks._hold_expiry == {}
    finally:
        await station.async_close()
    assert [a for _, a, _ in locked_1940.received] == [LockAction.UNLOCK, LockAction.LOCK]
    changes = [(e.state, e.source) for e in events if isinstance(e, LockStateChanged)]
    assert changes == [
        (LockState.UNLOCKING, LockStateSource.COMMAND),
        (LockState.LOCKING, LockStateSource.COMMAND),
        (LockState.LOCKED, LockStateSource.LOCK),
    ]


async def test_a_timed_out_command_keeps_it_moving_until_the_locks_next_report(
    fake: FakeStation, locked_1940: FakeLock
) -> None:
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    try:
        with pytest.raises(DeviceTimeoutError, match="unlocked state"):
            await station.async_unlock(LOCK_1940, timeout=0.3)
        assert _state(station) is LockState.UNLOCKING
        fake.params[locked_1940.channel][1912] = "3"
        fake.send_param_dump()
        await _until(lambda: _state(station) is LockState.UNLOCKED)
        assert station.lock_state(LOCK_1940).source is LockStateSource.P2P  # type: ignore[union-attr]
        assert station._locks._hold_expiry == {}
    finally:
        await station.async_close()


async def test_a_held_move_ends_at_a_push_whose_order_is_unknown(
    fake: FakeStation, locked_1940: FakeLock
) -> None:
    """A cancelled unlock's hold ends at the lock's next report taken, a push dated before
    the last report included: the lock reads that push, and as its order is unknown the
    next unlock is still sent."""
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    try:
        push = _push_ms(station, -500)  # unlocked, dated before the locked dump
        unlocking = asyncio.create_task(station.async_unlock(LOCK_1940))
        await _until(lambda: _state(station) is LockState.UNLOCKING)
        unlocking.cancel()
        with pytest.raises(asyncio.CancelledError):
            await unlocking
        assert LOCK_1940 in station._locks._hold_expiry
        assert station.note_lock_push(push) is True
        reading = station.lock_state(LOCK_1940)
        assert reading is not None
        assert (reading.state, reading.source) == (LockState.UNLOCKED, LockStateSource.PUSH)
        assert station._locks._hold_expiry == {}
        locked_1940.report = True
        assert await station.async_unlock(LOCK_1940) is LockState.UNLOCKED
    finally:
        await station.async_close()
    assert [a for _, a, _ in locked_1940.received] == [LockAction.UNLOCK, LockAction.UNLOCK]


@pytest.mark.parametrize(
    ("event_type", "state"),
    [(262, LockState.LOCKED), (517, LockState.JAMMED)],
    ids=["opposite", "jammed"],
)
async def test_a_held_move_ends_at_any_report_not_only_the_asked_state(
    fake: FakeStation, locked_1940: FakeLock, event_type: int, state: LockState
) -> None:
    """A timed-out unlock's hold ends at the lock's next report whatever it says: the
    opposite state as well as a fault."""
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    try:
        with pytest.raises(DeviceTimeoutError, match="unlocked state"):
            await station.async_unlock(LOCK_1940, timeout=0.3)
        assert _state(station) is LockState.UNLOCKING
        push = SecurityEvent(
            source=EventSource.CLOUD,
            device_sn=LOCK_1940,
            event_type=event_type,
            event_time_ms=int(time.time() * 1000),
        )
        assert station.note_lock_push(push) is True
        reading = station.lock_state(LOCK_1940)
        assert reading is not None
        assert (reading.state, reading.source) == (state, LockStateSource.PUSH)
        assert station._locks._hold_expiry == {}
    finally:
        await station.async_close()


async def test_a_command_cancelled_before_the_lock_took_it_holds_nothing(
    fake: FakeStation, locked_1940: FakeLock
) -> None:
    locked_1940.answer = False
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    events = _events(station)
    try:
        unlocking = asyncio.create_task(station.async_unlock(LOCK_1940))
        await _until(lambda: bool(locked_1940.received))
        unlocking.cancel()
        with pytest.raises(asyncio.CancelledError):
            await unlocking
        assert station.lock_state(LOCK_1940).source is LockStateSource.P2P  # type: ignore[union-attr]
    finally:
        await station.async_close()
    assert not [e for e in events if isinstance(e, LockStateChanged)]


async def test_a_held_move_ends_at_the_confirm_wait_after_the_take(
    fake: FakeStation, locked_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A lost report cannot leave the lock moving for good: the hold ends
    ``LOCK_CONFIRM_TIMEOUT`` after the take, and the lock reads its last report again."""
    monkeypatch.setattr(control, "LOCK_CONFIRM_TIMEOUT", 0.4)
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    events = _events(station)
    try:
        unlocking = asyncio.create_task(station.async_unlock(LOCK_1940))
        await _until(lambda: _state(station) is LockState.UNLOCKING)
        taken = asyncio.get_running_loop().time()
        unlocking.cancel()
        with pytest.raises(asyncio.CancelledError):
            await unlocking
        expiry = station._locks._hold_expiry[LOCK_1940]
        assert expiry.when() == pytest.approx(taken + 0.4, abs=0.1)
        await _until(lambda: _state(station) is LockState.LOCKED)
        assert station._locks._hold_expiry == {}
    finally:
        await station.async_close()
    last = [e for e in events if isinstance(e, LockStateChanged)][-1]
    assert (last.state, last.source, last.changed) == (LockState.LOCKED, LockStateSource.P2P, True)


async def test_a_later_taken_command_outlasts_the_hold_it_replaced(
    fake: FakeStation, locked_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A held move replaced by a later command the lock took: the earlier hold's end
    does not end the later command's move while that call still waits."""
    monkeypatch.setattr(control, "LOCK_CONFIRM_TIMEOUT", 0.2)
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    locks = station._locks
    try:
        first = locks.begin_move(LOCK_1940, LockAction.UNLOCK)
        locks.end_move(LOCK_1940, taken_at=first, keep=True)  # held for 0.2 s from the take
        await asyncio.sleep(0.05)
        locks.begin_move(LOCK_1940, LockAction.LOCK)  # its call still waits
        await asyncio.sleep(0.3)  # past the first hold's end
        assert _state(station) is LockState.LOCKING
    finally:
        await station.async_close()


async def test_closing_the_station_cancels_a_held_moves_expiry(
    fake: FakeStation, locked_1940: FakeLock
) -> None:
    station = await _hub(fake, _lock(LOCK_1940), locked_1940)
    try:
        unlocking = asyncio.create_task(station.async_unlock(LOCK_1940))
        await _until(lambda: _state(station) is LockState.UNLOCKING)
        unlocking.cancel()
        with pytest.raises(asyncio.CancelledError):
            await unlocking
        expiry = station._locks._hold_expiry[LOCK_1940]
    finally:
        await station.async_close()
    assert expiry.cancelled()
    assert station._locks._hold_expiry == {}


async def test_a_refusing_status_report_ends_the_move(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    """The lock took the command, then refused it in its status report: it does not move,
    and reads its last report again."""
    lock_1940.status_code = 2
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        with pytest.raises(CommandRejectedError):
            await station.async_lock(LOCK_1940, timeout=5)
        reading = station.lock_state(LOCK_1940)
    finally:
        await station.async_close()
    assert reading is not None
    assert (reading.state, reading.source) == (LockState.UNLOCKED, LockStateSource.P2P)


async def test_a_reading_taken_while_connecting_does_not_end_the_command(
    fake: FakeStation, lock_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The connect's parameter dump repeats a fault code from before the command: only a
    reading after the send counts, as the app's wait starts at the send. The command
    connects before it is built."""
    lock_1940.state_code = 5
    fake.locks[lock_1940.channel] = lock_1940
    fake.params.setdefault(lock_1940.channel, {})[1912] = "5"
    station = Station(
        STATION, _session(fake), sub_devices=[_lock(LOCK_1940)], lock_cloud=_Cloud(lock_1940)
    )
    connect = station.session.async_connect
    dumped: list[bool] = []

    async def connect_with_dump() -> None:
        await connect()
        if not dumped:
            dumped.append(True)
            fake.send_param_dump()
            async with asyncio.timeout(5):
                while station.lock_state(LOCK_1940) is None:
                    await asyncio.sleep(0.01)

    monkeypatch.setattr(station.session, "async_connect", connect_with_dump)
    try:
        assert station.lock_state(LOCK_1940) is None
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
        assert dumped
    finally:
        await station.async_close()
    assert len(lock_1940.received) == 1


async def test_the_hkdf_variant_from_the_firmware_thresholds(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    device = _lock(LOCK_1940, main_sw_version="2.2.0.0", sec_sw_version="0.3.0.0")
    station = await _hub(fake, device, lock_1940)
    try:
        assert station.lock_control(LOCK_1940).form is LockForm.P2P_1940_HKDF
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
    finally:
        await station.async_close()
    assert len(lock_1940.received) == 1


async def test_a_status_report_with_an_error_code_fails_the_command(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    lock_1940.status_code = 2
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        async with asyncio.timeout(5):  # at the report, not after the state wait
            with pytest.raises(CommandRejectedError) as raised:
                await station.async_lock(LOCK_1940)
        reading = station.lock_state(LOCK_1940)
    finally:
        await station.async_close()
    assert raised.value.code == 2
    assert reading is not None
    assert reading.source is not LockStateSource.LOCK  # the refusing report sets no state


class _SlowCloud(_Cloud):
    """A cloud whose public-key query takes longer than any test waits."""

    async def async_get_lock_public_key(self, device_sn: str, key_type: int) -> bytes:
        await asyncio.sleep(30)
        return await super().async_get_lock_public_key(device_sn, key_type)


@pytest.mark.parametrize("slow", ["public key", "connect", "send"])
async def test_an_explicit_timeout_bounds_the_steps_before_the_send(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, slow: str
) -> None:
    serial = "T8520P2000000001"
    lock = FakeLock(serial=serial, channel=1)
    cloud = _SlowCloud(lock) if slow == "public key" else _Cloud(lock)
    station = await _hub(fake, _lock(serial), lock, cloud)
    if slow == "connect":

        async def connect() -> None:
            await asyncio.sleep(30)

        monkeypatch.setattr(station.session, "async_connect", connect)
    if slow == "send":

        async def send(*_: object, **__: object) -> None:
            await asyncio.sleep(30)

        monkeypatch.setattr(station.session, "async_send_command", send)
    try:
        async with asyncio.timeout(3):
            with pytest.raises(DeviceTimeoutError, match=r"not sent within 0\.3 s"):
                await station.async_lock(serial, timeout=0.3)
    finally:
        await station.async_close()
    assert lock.received == []


async def test_a_timeout_while_the_station_result_is_pending_names_the_result(
    fake: FakeStation,
) -> None:
    """The command went out and only the station's result was missing at the deadline."""
    serial = "T8530P2000000001"
    lock = FakeLock(serial=serial, channel=1, result=False)
    station = await _hub(fake, _lock(serial), lock)
    try:
        async with asyncio.timeout(3):
            with pytest.raises(DeviceTimeoutError, match=r"no station result within 0\.3 s"):
                await station.async_lock(serial, timeout=0.3)
    finally:
        await station.async_close()
    assert len(lock.received) == 1


async def test_a_failed_state_is_retrieved_when_the_send_raises_first(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    """A refusing status report fails the state wait before the station refuses the send:
    the command raises the station's refusal and leaves no unretrieved exception."""
    seen: list[dict[str, object]] = []
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(lambda _loop, context: seen.append(context))
    try:
        station = await _hub(fake, _lock(LOCK_1940), lock_1940)

        async def send(command: int, **_: object) -> None:
            state = station._lock_control._pending[LOCK_1940].state
            state.set_exception(CommandRejectedError(command, 2, "status report"))
            raise CommandRejectedError(command, 1, "refused by the station")

        station.session.async_send_command = send  # type: ignore[method-assign,assignment]
        try:
            with pytest.raises(CommandRejectedError) as raised:
                await station.async_lock(LOCK_1940)
        finally:
            await station.async_close()
        code = raised.value.code
        del raised
        for _ in range(3):
            await asyncio.sleep(0)
        gc.collect()
    finally:
        loop.set_exception_handler(None)
    assert code == 1
    assert seen == []


def test_the_waits_are_the_apps() -> None:
    assert (control.LOCK_ANSWER_TIMEOUT, control.LOCK_CONFIRM_TIMEOUT) == (
        20.0,
        30.0,
    )


# ── refusals before sending ──────────────────────────────────────────────────


async def test_a_guest_is_refused_before_sending(fake: FakeStation, lock_1940: FakeLock) -> None:
    station = await _hub(fake, _lock(LOCK_1940, member_type=0), lock_1940)
    try:
        assert station.lock_control(LOCK_1940).guest
        with pytest.raises(GuestAccessError):
            await station.async_lock(LOCK_1940)
    finally:
        await station.async_close()
    assert lock_1940.received == []


_NO_MEMBER = {"owner_user_id": None, "member_type": None, "member_user_id": None}


async def test_a_lock_without_a_member_record_is_refused(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    device = _lock(LOCK_1940, 1, **_NO_MEMBER, short_user_id=None)
    lock_1940.state_code = 4  # refused, not answered from the reading
    station = await _hub(fake, device, lock_1940)
    try:
        with pytest.raises(UnsupportedError, match="member"):
            await station.async_lock(LOCK_1940)
    finally:
        await station.async_close()
    assert lock_1940.received == []


@pytest.mark.parametrize(
    "changes",
    [
        {"owner_user_id": None},
        {**_NO_MEMBER, "owner_user_id": "0" * 40, "short_user_id": None},
        {**_NO_MEMBER, "member_type": 1, "short_user_id": None},
        {**_NO_MEMBER, "member_user_id": SYNTHETIC.account_id, "short_user_id": None},
        dict(_NO_MEMBER),
    ],
    ids=["no-admin-id", "only-an-admin-id", "only-a-type", "only-a-member-id", "only-a-short-id"],
)
@pytest.mark.parametrize("serial", [LOCK_1940, "T8530P2000000001"])
async def test_a_partial_member_record_still_sends(
    fake: FakeStation, serial: str, changes: dict[str, object]
) -> None:
    """As the app: only a missing member record refuses, any of its fields makes one; a
    1940 command of a record without ``admin_user_id`` is keyed by the account's own user
    id, a 1961 one names no ``userId``."""
    lock = FakeLock(serial=serial, channel=1, user_id=SYNTHETIC.account_id)
    station = await _hub(fake, _lock(serial, 1, **changes), lock)
    try:
        assert await station.async_lock(serial) is LockState.LOCKED
    finally:
        await station.async_close()
    named = SYNTHETIC.account_id if serial == LOCK_1940 else changes["owner_user_id"]
    assert lock.user_ids == [named]


@pytest.mark.parametrize(
    ("serial", "form", "words"),
    [
        ("T85D0P2000000001", LockForm.MQTT, "mqtt"),
    ],
)
async def test_a_route_this_path_cannot_send_is_refused(
    fake: FakeStation, serial: str, form: LockForm, words: str
) -> None:
    lock = FakeLock(serial=serial, channel=1)
    station = await _hub(fake, _lock(serial), lock)
    try:
        assert station.lock_control(serial).form is form
        with pytest.raises(UnsupportedError, match=words):
            await station.async_lock(serial)
    finally:
        await station.async_close()
    assert lock.received == []


# ── 1911 (a Bluetooth lock's frame, through its station) ─────────────────────

LOCK_1911 = "T8510P2000000001"
OWNER = "f" * 40


def _ble_lock(**changes: object) -> CloudDevice:
    """A Bluetooth lock paired to the station, shared by ``OWNER``."""
    record: dict[str, object] = {
        "device_type": 50,
        "owner_user_id": OWNER,
        "member_type": 1,
        "short_user_id": "000a",
        "raw": {
            "member": {
                "admin_user_id": OWNER,
                "member_type": 1,
                "member_user_id": SYNTHETIC.account_id,
            }
        },
    }
    return _lock(LOCK_1911, **(record | changes))  # type: ignore[arg-type]


def _fake_1911(**changes: Any) -> FakeLock:
    lock = FakeLock(
        serial=LOCK_1911, channel=1, station_sn=SYNTHETIC.station_sn, admin_user_id=OWNER
    )
    return dataclasses.replace(lock, **changes)


@pytest.mark.parametrize("action", [LockAction.LOCK, LockAction.UNLOCK])
async def test_a_bluetooth_lock_takes_its_1911_frame(fake: FakeStation, action: LockAction) -> None:
    """Named for the lock's member record and the account's nickname, whatever the station's
    own record says, and confirmed by the lock's state."""
    lock = _fake_1911(state_code=4 if action is LockAction.UNLOCK else 3)
    station = await _hub(fake, _ble_lock(), lock)
    station.device = dataclasses.replace(
        station.device,
        owner_user_id="e" * 40,
        short_user_id="000b",
        raw={"member": {"nick_name": "Station Nick"}},
    )
    try:
        control_ = station.lock_control(LOCK_1911)
        assert (control_.form, control_.path) == (LockForm.P2P_1911, LockPath.STATION)
        run = station.async_lock if action is LockAction.LOCK else station.async_unlock
        expected = LockState.LOCKED if action is LockAction.LOCK else LockState.UNLOCKED
        assert await run(LOCK_1911) is expected
    finally:
        await station.async_close()
    assert lock.received == [(1911, action, int(NOW) + 1)]
    assert lock.names == ["Synthetic Nick"]
    assert lock.user_ids == ["000a"]


@pytest.mark.parametrize(
    ("changes", "error", "words"),
    [
        ({"result_code": -1}, CommandRejectedError, "1911"),  # the station refuses
        ({"answer_code": 1}, CommandRejectedError, "refused"),  # the lock refuses
        (
            {"pass_error": True},
            DeviceTimeoutError,
            "the station got no answer",
        ),  # the frame did not reach the lock
        (
            {"admin_user_id": "e" * 40},
            DeviceTimeoutError,
            "no answer within",
        ),  # the lock ignores the frame
        ({"answer": False}, DeviceTimeoutError, "no answer within"),
    ],
)
async def test_a_1911_command_the_lock_did_not_take_fails_in_the_asked_state_too(
    fake: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    changes: dict[str, Any],
    error: type[Exception],
    words: str,
) -> None:
    """The station's result is no word of the lock: a lock that already reads locked does
    not turn a command it never took into a success."""
    monkeypatch.setattr(lock_control_module, "LOCK_ANSWER_TIMEOUT", 0.4)
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.4)
    station = await _hub(fake, _ble_lock(), _fake_1911(state_code=4, **changes))
    try:
        with pytest.raises(error, match=words):
            await station.async_lock(LOCK_1911)
    finally:
        await station.async_close()


async def test_a_1911_sequence_report_resends_with_the_next_number(fake: FakeStation) -> None:
    """The number is the station's: a report R puts R + 1 on the wire, then R + 2."""
    lock = _fake_1911(seq_report=5000)
    station = await _hub(fake, _ble_lock(), lock)
    try:
        assert await station.async_lock(LOCK_1911) is LockState.LOCKED
        assert await station.async_unlock(LOCK_1911) is LockState.UNLOCKED
    finally:
        await station.async_close()
    assert [seq for _, _, seq in lock.received] == [int(NOW) + 1, 5001, 5002]


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"short_user_id": None}, UnsupportedError),
        ({"short_user_id": "00000a"}, UnsupportedError),
        ({"member_type": 0}, GuestAccessError),
    ],
)
async def test_a_1911_command_without_a_usable_member_record_is_not_sent(
    fake: FakeStation, changes: dict[str, object], error: type
) -> None:
    lock = _fake_1911()
    station = await _hub(fake, _ble_lock(**changes), lock)
    try:
        with pytest.raises(error):
            await station.async_lock(LOCK_1911)
    finally:
        await station.async_close()
    assert lock.received == []


def test_a_bluetooth_lock_without_a_station_keeps_its_refusal() -> None:
    """A 1911 lock the device list pairs to no other station has no one to pass its frame."""
    device = _ble_lock(station_sn=LOCK_1911)
    refused = control.lock_control(LockForm.P2P_1911, device)
    assert refused.path is None
    assert "Bluetooth frames" in (refused.reason or "")
    assert control.lock_control(LockForm.P2P_1911, _ble_lock()).path is LockPath.STATION


LOCK_T8506 = "T8506P2000000001"


async def test_a_lock_whose_short_handshake_reply_names_no_key_takes_its_1940(
    fake: FakeStation,
) -> None:
    """A lock that is its own station and answers CONN_INIT with a short clear reply (36
    bytes: a cipher id and 32 bytes, as a T8506 sends) gets its 1940 command on the
    static-key session that follows, in clear as for any model outside the static-key
    list."""
    lock = FakeLock(serial=LOCK_T8506, channel=1, user_id=SYNTHETIC.account_id)
    fake.serial = LOCK_T8506
    fake.static_key = static_key(LOCK_T8506, fake.did)
    fake.conn_init_version = 1
    fake.static_key_session = True
    fake.cipher_id = 40
    fake.conn_init_payload = struct.pack("<I", 40) + bytes(range(32))
    fake.locks[lock.channel] = lock
    fake.params.setdefault(lock.channel, {})[1912] = str(lock.state_code)

    async def credentials(
        *, refresh: bool, cipher_id: int | None = None, **_: bool
    ) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "Nick", "", cipher_id=cipher_id or 0)

    device = _lock(LOCK_T8506, station_sn=LOCK_T8506, p2p_did=SYNTHETIC.did)
    station = Station(
        device,
        StationSession(LOCK_T8506, credentials, host="127.0.0.1", port=fake.discovery_port),
        lock_cloud=_Cloud(lock),
    )
    try:
        assert station.lock_control(LOCK_T8506).form is LockForm.P2P_1940
        assert await station.async_lock(LOCK_T8506) is LockState.LOCKED
        assert station.session.static_key_session
    finally:
        await station.async_close()
    assert lock.received == [(1940, LockAction.LOCK, int(NOW) + 1)]
    assert fake.client_encryptions == {FRAME_PLAIN}


# ── 1961 and 1930 ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("serial", "form", "keys"),
    [
        ("T8520P2000000001", LockForm.P2P_1961, [2]),
        ("T8530P2000000001", LockForm.P2P_1961_PLAIN, []),
        ("T8501P2000000001", LockForm.P2P_1930, [2]),
    ],
)
async def test_the_anker_forms_are_confirmed_by_the_state_parameter(
    fake: FakeStation, serial: str, form: LockForm, keys: list[int]
) -> None:
    lock = FakeLock(serial=serial, channel=1)
    cloud = _Cloud(lock)
    station = await _hub(fake, _lock(serial), lock, cloud)
    try:
        assert station.lock_control(serial).form is form
        assert await station.async_lock(serial) is LockState.LOCKED
    finally:
        await station.async_close()
    assert [(c, a) for c, a, _ in lock.received] == [(int(form.value[4:8]), LockAction.LOCK)]
    assert cloud.asked == [(serial, k) for k in keys]


def _bean_with_transaction(
    sent: lock_control_module._Sent, channel: int, transaction: str
) -> bytes:
    """A lock command's body: the built request on the command object, ``transaction`` its last
    member."""
    bean = {
        **(sent.head or {}),
        "account_id": SYNTHETIC.account_id,
        "cmd": sent.command,
        "mChannel": channel,
        "mValue3": 0,
        "payload": sent.payload,
        "transaction": transaction,
    }
    return json.dumps(bean, separators=(",", ":")).encode()


@pytest.mark.parametrize(
    "serial",
    [LOCK_1940, "T8520P2000000001", "T8530P2000000001", "T8501P2000000001"],
    ids=["1940", "1961", "1961-plain", "1930"],
)
async def test_a_lock_body_keeps_the_transaction_on_the_bean(
    fake: FakeStation, serial: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every P2P lock form is sent with the request's ``transaction`` as the command object's last
    member and none inside its payload, byte for byte."""
    built: list[lock_control_module._Sent] = []
    plaintexts: list[bytes] = []
    build = lock_control_module.StationLockControl._build
    send_secure = StationSession._send_secure

    async def recording_build(
        self: lock_control_module.StationLockControl, *args: Any
    ) -> lock_control_module._Sent:
        built.append(await build(self, *args))
        return built[-1]

    def recording_send(self: StationSession, plaintext: bytes, **kw: Any) -> int:
        plaintexts.append(plaintext)
        return send_secure(self, plaintext, **kw)

    monkeypatch.setattr(lock_control_module.StationLockControl, "_build", recording_build)
    monkeypatch.setattr(StationSession, "_send_secure", recording_send)
    lock = FakeLock(serial=serial, channel=1, user_id=SYNTHETIC.account_id)
    station = await _hub(fake, _lock(serial), lock)
    try:
        assert await station.async_lock(serial) is LockState.LOCKED
    finally:
        await station.async_close()
    (sent,) = built
    (body,) = [p for p in plaintexts if b'"cmd":%d,' % sent.command in p]
    transaction = json.loads(body).get("transaction")
    assert isinstance(transaction, str)
    assert abs(int(transaction) - time.time() * 1000) < 60_000
    assert body == _bean_with_transaction(sent, 1, transaction)


async def test_the_1930_ecdh_form_when_the_lock_reports_it(fake: FakeStation) -> None:
    serial = "T8501P2000000001"
    lock = FakeLock(serial=serial, channel=1, state_code=4)
    cloud = _Cloud(lock)
    fake.params[1] = {6610: "1"}
    station = await _hub(fake, _lock(serial), lock, cloud)
    try:
        assert station.lock_control(serial).form is LockForm.P2P_1930_ECDH
        assert await station.async_unlock(serial) is LockState.UNLOCKED
    finally:
        await station.async_close()
    assert cloud.asked == [(serial, 3)]
    assert [(c, a) for c, a, _ in lock.received] == [(1930, LockAction.UNLOCK)]


async def test_a_1961_sequence_refusal_fails_as_the_app_does(fake: FakeStation) -> None:
    serial = "T8530P2000000001"
    lock = FakeLock(serial=serial, channel=1, result_code=-151)
    station = await _hub(fake, _lock(serial), lock)
    try:
        async with asyncio.timeout(5):  # at once, not after the answer wait
            with pytest.raises(CommandRejectedError) as raised:
                await station.async_lock(serial)
    finally:
        await station.async_close()
    assert raised.value.code == -151


async def test_a_1961_sequence_report_moves_the_shared_counter(fake: FakeStation) -> None:
    """The lock's 1916 report after a refusal sets the next 1961 number to report + 1."""
    serial = "T8520P2000000001"
    lock = FakeLock(serial=serial, channel=1, seq_report=700)
    station = await _hub(fake, _lock(serial), lock)
    try:
        with pytest.raises(CommandRejectedError):
            await station.async_lock(serial)
        assert await station.async_lock(serial) is LockState.LOCKED
    finally:
        await station.async_close()
    assert lock.received[-1][2] == 701


@pytest.mark.parametrize(
    "serial", ["T8502P2000000001", "T8520P2000000001", "T8530P2000000001", "T8501P2000000001"]
)
async def test_a_lock_command_names_the_accounts_nickname(fake: FakeStation, serial: str) -> None:
    """Every form names the cloud's display name, not the session's e-mail name ("Nick")."""
    lock = FakeLock(serial=serial, channel=1, user_id=SYNTHETIC.account_id)
    station = await _hub(fake, _lock(serial), lock)
    try:
        assert await station.async_lock(serial) is LockState.LOCKED
    finally:
        await station.async_close()
    assert lock.names == ["Synthetic Nick"]


async def test_without_a_cloud_client_a_lock_command_names_the_sessions_user(
    fake: FakeStation,
) -> None:
    serial = "T8530P2000000001"
    lock = FakeLock(serial=serial, channel=1)
    fake.locks[1] = lock
    fake.params.setdefault(1, {})[1912] = str(lock.state_code)
    station = Station(STATION, _session(fake), sub_devices=[_lock(serial)], lock_cloud=None)
    try:
        await station.async_update()
        assert await station.async_lock(serial) is LockState.LOCKED
    finally:
        await station.async_close()
    assert lock.names == ["Nick"]


# ── the client's entry point ─────────────────────────────────────────────────


async def test_the_client_routes_a_station_lock_to_its_station(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    cloud = FakeCloud()
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=warm_store(email=SYNTHETIC.email, cloud=cloud), cloud=cloud
    )
    eufy.stations[SYNTHETIC.station_sn] = station
    try:
        assert eufy.lock_control(LOCK_1940).path is LockPath.STATION
        assert await eufy.async_lock(LOCK_1940) is LockState.LOCKED
        assert await eufy.async_unlock(LOCK_1940) is LockState.UNLOCKED
    finally:
        await station.async_close()
        await eufy.async_close()
    assert [a for _, a, _ in lock_1940.received] == [LockAction.LOCK, LockAction.UNLOCK]


async def test_the_client_routes_a_standalone_lock_to_its_own_station(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    """A lock that is its own station (its serial is the station's) takes the station path."""
    own = _lock(LOCK_1940, channel=lock_1940.channel, station_sn=LOCK_1940, p2p_did=SYNTHETIC.did)
    fake.locks[lock_1940.channel] = lock_1940
    fake.params.setdefault(lock_1940.channel, {})[1912] = str(lock_1940.state_code)
    station = Station(own, _session(fake), lock_cloud=_Cloud(lock_1940))
    await station.async_update()
    assert station.is_standalone
    cloud = FakeCloud()
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=warm_store(email=SYNTHETIC.email, cloud=cloud), cloud=cloud
    )
    eufy.stations[LOCK_1940] = station
    try:
        assert eufy.lock_control(LOCK_1940).path is LockPath.STATION
        assert await eufy.async_lock(LOCK_1940) is LockState.LOCKED
    finally:
        await station.async_close()
        await eufy.async_close()
    assert [a for _, a, _ in lock_1940.received] == [LockAction.LOCK]


def _client() -> EufySecurity:
    cloud = FakeCloud()
    return build_eufy_security(
        email=SYNTHETIC.email, store=warm_store(email=SYNTHETIC.email, cloud=cloud), cloud=cloud
    )


@pytest.mark.parametrize(
    ("serial", "path"),
    [(LOCK_1940, LockPath.STATION), ("T85D0P2000000001", LockPath.MQTT)],
)
async def test_the_client_offers_a_listed_lock_only_on_a_path_it_serves(
    serial: str, path: LockPath
) -> None:
    """A lock no station of this client serves: its station route is not writable, with the
    reason its command raises; its MQTT route stays writable."""
    eufy = _client()
    eufy.listed_devices = MappingProxyType({serial: _lock(serial, station_sn=serial)})
    try:
        control = eufy.lock_control(serial)
        if path is LockPath.MQTT:
            assert (control.writable, control.path) == (True, LockPath.MQTT)
            return
        assert (control.writable, control.path, control.form) == (False, None, LockForm.P2P_1940)
        assert control.reason == "no station session of this client serves the lock"
        with pytest.raises(UnsupportedError, match=control.reason):
            await eufy.async_lock(serial)
    finally:
        await eufy.async_close()


def _lock_serials() -> list[str]:
    """One serial per lock product and serial-character variant of the route table."""
    return [
        f"{code}P{char.split(':')[1] if char else '2'}000000001"
        for code, rows in LOCK_ROUTES.items()
        for char, *_ in rows
    ]


@pytest.mark.parametrize("guest", [False, True])
@pytest.mark.parametrize("behind", [True, False])
@pytest.mark.parametrize("served", [True, False])
async def test_lock_control_and_the_command_agree_for_every_lock(
    monkeypatch: pytest.MonkeyPatch, served: bool, behind: bool, guest: bool
) -> None:
    """For every lock product in every context, a command reaches a sender exactly when
    ``lock_control`` says writable; otherwise it raises ``UnsupportedError`` first."""
    reached: list[str] = []

    async def run(self: object, device: object, *_: object, **__: object) -> LockState:
        reached.append(getattr(device, "device_sn", device))  # type: ignore[arg-type]
        return LockState.LOCKED

    monkeypatch.setattr(lock_control_module.StationLockControl, "_run", run)
    monkeypatch.setattr(MqttLocks, "_run", run)
    eufy = _client()
    eufy._mqtt_locks = MqttLocks(
        _NoBroker(),  # type: ignore[arg-type]
        user=_Cloud(),
        states=eufy._lock_states,
        devices=eufy._listed_device,
    )
    writable = 0
    try:
        for serial in _lock_serials():
            device = _lock(
                serial,
                station_sn=SYNTHETIC.station_sn if behind else serial,
                member_type=0 if guest else 2,
            )
            eufy.stations.clear()
            eufy.listed_devices = MappingProxyType({serial: device})
            if served:
                hub = STATION if behind else dataclasses.replace(device, p2p_did=SYNTHETIC.did)
                eufy.stations[hub.device_sn] = Station(
                    hub,
                    StationSession(hub.device_sn, _no_credentials, host="127.0.0.1", port=9),
                    sub_devices=[device] if behind else [],
                    lock_cloud=_Cloud(),
                )
            control = eufy.lock_control(serial)
            reached.clear()
            if control.writable:
                await eufy.async_lock(serial)
            else:
                with pytest.raises(UnsupportedError) as raised:
                    await eufy.async_lock(serial)
                assert isinstance(raised.value, GuestAccessError) is control.guest, serial
            assert reached == ([serial] if control.writable else []), serial
            writable += control.writable
    finally:
        await eufy.async_close()
    assert (writable > 0) is not guest  # each non-guest context offers some lock


@pytest.mark.parametrize(
    ("text", "payload"),
    [('{"seq": 1}', {"seq": 1}), (past_the_bound({"seq": 1}), None)],
    ids=["object", "deep"],
)
def test_a_notify_payload_sent_as_text_is_read_within_the_depth_bound(
    text: str, payload: dict[str, int] | None
) -> None:
    assert lock_control_module._payload({"payload": text}) == payload


class _NoBroker:
    """An MQTT account stand-in that serves every lock and is never asked to publish."""

    def add_listener(self, _callback: object) -> Callable[[], None]:
        return lambda: None

    def serves(self, _device_sn: str) -> bool:
        return True


async def _no_credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
    raise AssertionError("no session is opened")


@pytest.mark.parametrize(
    ("action", "code", "state"),
    [
        (LockAction.LOCK, 0x51, LockState.LOCKED),
        (LockAction.UNLOCK, 0x50, LockState.UNLOCKED),
    ],
)
async def test_a_1911_locks_already_there_answer_is_its_state(
    fake: FakeStation, action: LockAction, code: int, state: LockState
) -> None:
    """Also over a reading of the other state: the answer is the lock's own report."""
    held = 3 if action is LockAction.LOCK else 4
    station = await _hub(fake, _ble_lock(), _fake_1911(answer_code=code, state_code=held))
    run = station.async_lock if action is LockAction.LOCK else station.async_unlock
    try:
        async with asyncio.timeout(5):
            assert await run(LOCK_1911) is state
        reading = station.lock_state(LOCK_1911)
    finally:
        await station.async_close()
    assert reading is not None
    assert (reading.state, reading.source) == (state, LockStateSource.LOCK)


async def test_a_1911_already_answer_of_the_other_state_is_a_refusal(fake: FakeStation) -> None:
    station = await _hub(fake, _ble_lock(), _fake_1911(answer_code=0x50, state_code=4))
    try:
        with pytest.raises(CommandRejectedError) as raised:
            await station.async_lock(LOCK_1911)
    finally:
        await station.async_close()
    assert raised.value.code == 0x50


SECOND_1911 = "T8510P2000000002"


async def _waiting_1911(
    fake: FakeStation, *waiting: str
) -> tuple[Station, dict[str, asyncio.Task[LockState]]]:
    """Two silent Bluetooth locks that read locked, with a lock command out to ``waiting``."""
    first, second = (
        _fake_1911(answer=False, state_code=4),
        _fake_1911(serial=SECOND_1911, channel=2, answer=False, state_code=4),
    )
    fake.locks |= {1: first, 2: second}
    fake.params |= {1: {1912: "4"}, 2: {1912: "4"}}
    station = Station(
        STATION,
        _session(fake),
        sub_devices=[_ble_lock(), _ble_lock(device_sn=SECOND_1911, channel=2)],
        lock_cloud=_Cloud(),
    )
    await station.async_update()
    tasks = {sn: asyncio.create_task(station.async_lock(sn)) for sn in waiting}
    await _until(lambda: len(first.received) + len(second.received) == len(waiting))
    return station, tasks


@pytest.mark.parametrize("both", [True, False], ids=["both-wait", "one-waits"])
@pytest.mark.parametrize("named", ["mChannel", "dev_sn"])
async def test_a_1911_notify_of_one_lock_decides_no_other_locks_command(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, named: str, both: bool
) -> None:
    """The station got no answer from the second lock: the first one's command waits on."""
    monkeypatch.setattr(lock_control_module, "LOCK_ANSWER_TIMEOUT", 0.6)
    station, tasks = await _waiting_1911(fake, LOCK_1911, *([SECOND_1911] if both else []))
    payload: dict[str, Any] = {"err": 1, "lock_cmd": 8}
    notify: dict[str, Any] = {"cmd": 1918, "payload": payload}
    (notify if named == "mChannel" else payload)[named] = 2 if named == "mChannel" else SECOND_1911
    try:
        station._lock_control.on_notify(notify, FrameCipher.GCM)
        with pytest.raises(DeviceTimeoutError, match="no answer within"):
            await tasks[LOCK_1911]
        if both:
            with pytest.raises(DeviceTimeoutError, match="the station got no answer"):
                await tasks[SECOND_1911]
    finally:
        await station.async_close()


@pytest.mark.parametrize(
    "payload",
    [
        {"seq_num": 5000, "lock_cmd": 17},  # another command's sequence report
        {"seq_num": 5000},
        {"err": 2, "lock_cmd": 8},
        {"err": 1, "lock_cmd": 17},
    ],
)
async def test_a_1911_notify_of_another_command_neither_resends_nor_fails_it(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, payload: dict[str, int]
) -> None:
    monkeypatch.setattr(lock_control_module, "LOCK_ANSWER_TIMEOUT", 0.4)
    lock = _fake_1911(answer=False)
    station = await _hub(fake, _ble_lock(), lock)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1911))
        await _until(lambda: len(lock.received) == 1)
        command = 1916 if "seq_num" in payload else 1918
        station._lock_control.on_notify({"cmd": command, "payload": payload}, FrameCipher.GCM)
        with pytest.raises(DeviceTimeoutError, match="no answer within"):
            await locking
    finally:
        await station.async_close()
    assert len(lock.received) == 1


async def test_a_1911_sequence_report_after_the_answer_sends_no_second_command(
    fake: FakeStation,
) -> None:
    lock = _fake_1911(report=False)
    station = await _hub(fake, _ble_lock(), lock)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1911))
        await _until(
            lambda: (
                (reading := station.lock_state(LOCK_1911)) is not None
                and reading.state is LockState.LOCKING
            )
        )
        notify = {"cmd": 1916, "payload": {"seq_num": 5000, "lock_cmd": 8}}
        station._lock_control.on_notify(notify, FrameCipher.GCM)
        await asyncio.sleep(0.05)
        assert len(lock.received) == 1
        fake.send_param_dump()
        assert await locking is LockState.LOCKED
    finally:
        await station.async_close()


async def test_a_waiting_1911_command_takes_no_other_forms_sequence_report(
    fake: FakeStation, lock_1940: FakeLock
) -> None:
    ble_lock = _fake_1911(answer=False, channel=2)
    lock_1940.seq_report = 70
    fake.locks |= {1: lock_1940, 2: ble_lock}
    station = Station(
        STATION,
        _session(fake),
        sub_devices=[_lock(LOCK_1940), _ble_lock(channel=2)],
        lock_cloud=_Cloud(lock_1940),
    )
    try:
        await station.async_update()
        waiting = asyncio.create_task(station.async_lock(LOCK_1911))
        await _until(lambda: len(ble_lock.received) == 1)
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
        waiting.cancel()
    finally:
        await station.async_close()
    assert [seq for _, _, seq in lock_1940.received] == [int(NOW) + 1, 72]
    assert len(ble_lock.received) == 1


async def test_a_1911_owner_seals_under_its_own_user_id(fake: FakeStation) -> None:
    """``member_type`` 2: the account's own id, whatever ``admin_user_id`` says."""
    device = _ble_lock(
        member_type=2,
        raw={
            "member": {
                "admin_user_id": OWNER,
                "member_type": 2,
                "member_user_id": SYNTHETIC.account_id,
            }
        },
    )
    lock = _fake_1911(admin_user_id=SYNTHETIC.account_id)
    station = await _hub(fake, device, lock)
    try:
        assert await station.async_lock(LOCK_1911) is LockState.LOCKED
    finally:
        await station.async_close()


async def test_a_1911_lock_out_of_reach_after_a_sequence_refusal_is_a_timeout(
    fake: FakeStation,
) -> None:
    """The station's word that the lock gave no answer wins over its earlier -151."""
    lock = _fake_1911(answer=False)
    lock.result_code = -151
    station = await _hub(fake, _ble_lock(), lock)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1911))
        commands = station._lock_control._pending
        await _until(lambda: LOCK_1911 in commands and commands[LOCK_1911].refused)
        notify = {"cmd": 1918, "payload": {"err": 1, "lock_cmd": 8}}
        station._lock_control.on_notify(notify, FrameCipher.GCM)
        with pytest.raises(DeviceTimeoutError, match="the station got no answer"):
            await locking
    finally:
        await station.async_close()


@pytest.mark.parametrize("named", ["station", "other-forms-channel"])
async def test_a_1911_notify_naming_no_bluetooth_lock_is_the_waiting_locks(
    fake: FakeStation, lock_1940: FakeLock, named: str
) -> None:
    """Its ``dev_sn`` is the station's, or its channel that of a lock of another form."""
    lock = _fake_1911(answer=False, channel=2)
    fake.locks |= {1: lock_1940, 2: lock}
    station = Station(
        STATION,
        _session(fake),
        sub_devices=[_lock(LOCK_1940), _ble_lock(channel=2)],
        lock_cloud=_Cloud(lock_1940),
    )
    payload: dict[str, Any] = {"err": 1, "lock_cmd": 8}
    notify: dict[str, Any] = {"cmd": 1918, "payload": payload}
    if named == "station":
        payload["dev_sn"] = SYNTHETIC.station_sn
    else:
        notify["mChannel"] = 1
    try:
        await station.async_update()
        locking = asyncio.create_task(station.async_lock(LOCK_1911))
        await _until(lambda: len(lock.received) == 1)
        station._lock_control.on_notify(notify, FrameCipher.GCM)
        with pytest.raises(DeviceTimeoutError, match="the station got no answer"):
            await locking
    finally:
        await station.async_close()


async def test_a_1911_answer_is_logged_by_its_code(
    fake: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    station = await _hub(fake, _ble_lock(), _fake_1911(answer_code=0x51, state_code=4))
    with caplog.at_level("DEBUG", logger=lock_control_module.__name__):
        try:
            await station.async_lock(LOCK_1911)
        finally:
            await station.async_close()
    assert "the lock answered already_locked (code 81)" in caplog.text
    assert "notify 1911, lock_cmd 8" in caplog.text
    for private in (LOCK_1911, SYNTHETIC.station_sn, OWNER):
        assert private not in caplog.text


async def test_a_1911_answer_reaches_its_lock_beside_a_device_without_a_channel(
    fake: FakeStation,
) -> None:
    """The cloud gives a paired device no channel: "already locked", which no state report
    follows, still ends the call."""
    lock = _fake_1911(answer_code=0x51, state_code=4)
    fake.locks[1] = lock
    station = Station(
        STATION,
        _session(fake),
        sub_devices=[_ble_lock(), _lock("T8160P2000000001", device_type=100, channel=None)],  # type: ignore[arg-type]
        lock_cloud=_Cloud(),
    )
    try:
        await station.async_update()
        async with asyncio.timeout(5):
            assert await station.async_lock(LOCK_1911) is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.parametrize("command", [1911, 1916, 1918])
async def test_a_1911_notifys_dev_sn_wins_over_its_channel_and_is_not_logged(
    fake: FakeStation, caplog: pytest.LogCaptureFixture, command: int
) -> None:
    """Two locks wait: a serial decides against the channel, neither named decides nothing."""
    station, tasks = await _waiting_1911(fake, LOCK_1911, SECOND_1911)
    pending = station._lock_control._pending_1911
    payload = {"err": 1, "lock_cmd": 8, "seq_num": 5000}
    try:
        first = station._lock_control._pending[LOCK_1911]
        assert pending({"cmd": command, "mChannel": 2}, payload | {"dev_sn": LOCK_1911}) is first
        assert pending({"cmd": command}, payload) is None
        with caplog.at_level("DEBUG", logger=lock_control_module.__name__):
            notify = {"cmd": command, "payload": payload | {"dev_sn": LOCK_1911}}
            station._lock_control.on_notify(notify, FrameCipher.GCM)
        assert f"notify {command}, lock_cmd 8" in caplog.text
        assert LOCK_1911 not in caplog.text
    finally:
        for task in tasks.values():
            task.cancel()
        await asyncio.gather(*tasks.values(), return_exceptions=True)
        await station.async_close()


@pytest.mark.parametrize("during", ["connect", "key"])
async def test_a_lock_moved_to_another_slot_while_its_command_waits_is_sent_there(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, during: str
) -> None:
    """A device list taken during the connect or the key fetch names the lock's new slot."""
    serial = "T8520P2000000001"
    lock = FakeLock(serial=serial, channel=1)
    cloud = _Cloud(lock)
    station = await _hub(fake, _lock(serial), lock, cloud)
    fake.locks[3] = fake.locks.pop(1)
    lock.channel = 3
    connect, get_key = station.session.async_connect, cloud.async_get_lock_public_key

    def move() -> None:
        station.update_sub_devices([_lock(serial, 3)])

    async def connected() -> None:
        await connect()
        if during == "connect":
            move()

    async def key(device_sn: str, key_type: int) -> bytes:
        if during == "key":
            move()
        return await get_key(device_sn, key_type)

    monkeypatch.setattr(station.session, "async_connect", connected)
    monkeypatch.setattr(cloud, "async_get_lock_public_key", key)
    try:
        assert await station.async_lock(serial, timeout=2.0) is LockState.LOCKED
    finally:
        await station.async_close()
    assert _recorded(station) == [(1961, 3, CommandResult.APPLIED, None, None)]


async def test_a_lock_without_a_channel_is_refused_only_once_the_station_is_reached(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    lock = FakeLock(serial="T8520P2000000001", channel=1)
    station = await _hub(fake, _lock(lock.serial), lock)
    station.update_sub_devices([_lock(lock.serial, channel=None)])  # type: ignore[arg-type]
    try:
        with pytest.raises(UnsupportedError, match="no channel"):
            await station.async_lock(lock.serial)
        monkeypatch.setattr(session_module, "DISCOVERY_ATTEMPTS", 1)
        monkeypatch.setattr(session_module, "DISCOVERY_TIMEOUT", 0.1)
        station.session._teardown("idle", cause=DisconnectCause.IDLE)
        fake.stop()
        with pytest.raises(StationUnreachableError):
            await station.async_lock(lock.serial)
    finally:
        await station.async_close()


async def test_a_resend_lost_with_the_link_is_not_taken_because_the_refused_send_was(
    fake: FakeStation, lock_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Receipt 0, then the sequence refusal; the second send gets no answer at all."""
    lock_1940.seq_report = 500
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    take = FakeLock.on_command

    def then_silent(lock: FakeLock, to: FakeStation, command: int, obj: Mapping[str, Any]) -> None:
        take(lock, to, command, obj)
        to.unanswered_commands.add(1940)

    def sends() -> int:
        return sum(obj.get("cmd") == 1940 for obj in fake.received)

    monkeypatch.setattr(FakeLock, "on_command", then_silent)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1940))
        await _until(lambda: sends() == 2)
        fake.send_close()
        with pytest.raises(StationUnreachableError):
            await locking
    finally:
        await station.async_close()
    assert _recorded(station) == [
        (1940, 1, CommandResult.LINK_LOST, None, "StationUnreachableError")
    ]


@pytest.mark.parametrize("form", LockForm)
async def test_every_form_sent_over_the_session_has_its_command_number(form: LockForm) -> None:
    offered = control.lock_control(form, _lock(LOCK_1940)).path is LockPath.STATION
    assert (form in lock_control_module._COMMANDS) is offered


async def test_each_send_of_a_lock_form_without_a_number_is_listed(
    fake: FakeStation, lock_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lock_control_module, "_COMMANDS", {})
    lock_1940.seq_report = 500
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    try:
        assert await station.async_lock(LOCK_1940) is LockState.LOCKED
        await _until(lambda: not station.session._recorder._running)
    finally:
        await station.async_close()
    assert _recorded(station) == [
        (1940, 1, CommandResult.REFUSED, -151, "CommandRejectedError"),
        (1940, 1, CommandResult.APPLIED, None, None),
    ]


async def test_a_1930_lock_command_is_listed_under_its_own_number(fake: FakeStation) -> None:
    lock = FakeLock(serial=LOCK_1930, channel=1)
    station = await _hub(fake, _lock(LOCK_1930), lock)
    try:
        assert await station.async_lock(LOCK_1930) is LockState.LOCKED
    finally:
        await station.async_close()
    assert _recorded(station) == [(1930, 1, CommandResult.APPLIED, None, None)]


async def test_a_lock_that_is_its_own_station_is_listed_as_the_station_without_a_link(
    fake: FakeStation, lock_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "DISCOVERY_ATTEMPTS", 1)
    monkeypatch.setattr(session_module, "DISCOVERY_TIMEOUT", 0.1)
    fake.stop()
    station = Station(
        _lock(LOCK_1940, station_sn=LOCK_1940, p2p_did=SYNTHETIC.did),
        _session(fake),
        sub_devices=[],
        lock_cloud=_Cloud(lock_1940),
    )
    try:
        with pytest.raises(StationUnreachableError):
            await station.async_lock(LOCK_1940)
    finally:
        await station.async_close()
    assert _recorded(station) == [
        (1940, 255, CommandResult.NOT_SENT, None, "StationUnreachableError")
    ]


@pytest.mark.parametrize(
    ("changes", "result", "code", "error"),
    [
        ({}, CommandResult.APPLIED, None, None),
        ({"seq_report": 5000}, CommandResult.APPLIED, None, None),  # sent twice, listed once
        ({"result_code": -1}, CommandResult.REFUSED, -1, "CommandRejectedError"),
        ({"answer_code": 1}, CommandResult.REFUSED, 1, "CommandRejectedError"),
        ({"pass_error": True}, CommandResult.DELIVERED, None, "DeviceTimeoutError"),
    ],
    ids=["taken", "resent", "station-refuses", "lock-refuses", "not-reached"],
)
async def test_a_1911_lock_command_is_listed_once_with_its_outcome(
    fake: FakeStation,
    changes: dict[str, Any],
    result: CommandResult,
    code: int | None,
    error: str | None,
) -> None:
    station = await _hub(fake, _ble_lock(), _fake_1911(**changes))
    try:
        if error is None:
            assert await station.async_lock(LOCK_1911) is LockState.LOCKED
        else:
            with pytest.raises((CommandRejectedError, DeviceTimeoutError)):
                await station.async_lock(LOCK_1911)
        await _until(lambda: not station.session._recorder._running)
    finally:
        await station.async_close()
    assert _recorded(station) == [(1911, 1, result, code, error)]


# ── cloud records a command cannot be built from ─────────────────────────────

LOCK_1961 = "T8520P2000000001"
_HKDF = {"main_sw_version": "2.2.0.0", "sec_sw_version": "0.3.0.0"}
_HALF_PAIR = "Nick\ud83d"  # what a lone half of an escaped pair decodes to


def _named(user_id: str) -> dict[str, Any]:
    """A member record naming this account and ``user_id`` as the owner's id."""
    member = {
        "admin_user_id": user_id,
        "member_type": 1,
        "member_user_id": SYNTHETIC.account_id,
    }
    return {"owner_user_id": user_id, "member_type": 1, "raw": {"member": member}}


@pytest.mark.parametrize(
    ("serial", "record", "cloud_values", "words"),
    [
        (LOCK_1940, {"short_user_id": "0x0a"}, {}, "short user id is not hex"),
        (LOCK_1940, {"short_user_id": "0b" * 256}, {}, "short user id is 256 bytes"),
        (LOCK_1940, _named("abcde"), {}, "12 or more characters"),
        (LOCK_1940, _named("é" * 40), {}, "a 1940 key is 16 bytes"),
        (LOCK_1940, _named("c" * 300), {}, "owner's user id is 300 bytes"),
        (LOCK_1940, _named("c" * 40 + "\ud83d"), {}, "owner's user id is not valid text"),
        (LOCK_1940, {}, {"display_name": "n" * 300}, "account's name is 300 bytes"),
        (LOCK_1940, {}, {"display_name": _HALF_PAIR}, "account's name is not valid text"),
        (LOCK_1940, _HKDF | {"short_user_id": "0x0a"}, {}, "short user id is not hex"),
        (LOCK_1940, _HKDF | _named("c" * 300), {}, "owner's user id is 300 bytes"),
        (LOCK_1940, _HKDF | _named("c\ud83d"), {}, "owner's user id is not valid text"),
        (LOCK_1930, {"short_user_id": None}, {}, "device list leaves out"),
        (LOCK_1930, {"short_user_id": ""}, {}, "device list leaves out"),
        (LOCK_1930, {"short_user_id": "0b"}, {}, "must be 2 bytes, got 1"),
        (LOCK_1930, {"short_user_id": "0x0a"}, {}, "short user id is not hex"),
        (LOCK_1930, {}, {"display_name": "n" * 300}, "account's name is 300 bytes"),
        (LOCK_1930, {}, {"display_name": _HALF_PAIR}, "account's name is not valid text"),
        (LOCK_1961, {}, {"display_name": _HALF_PAIR}, "not valid text"),
        (LOCK_1911, {"device_type": 50} | _named("abcde"), {}, "40-character admin id"),
        (LOCK_1911, _named(OWNER) | {"short_user_id": "0x0a"}, {}, "short user id is not hex"),
        (LOCK_1911, _named(OWNER), {"display_name": _HALF_PAIR}, "not valid text"),
    ],
)
async def test_a_command_the_cloud_records_give_no_data_for_is_refused_unsent(
    fake: FakeStation,
    serial: str,
    record: dict[str, Any],
    cloud_values: dict[str, str],
    words: str,
) -> None:
    """Every form names what is missing or malformed, never its value or a serial."""
    lock = FakeLock(serial=serial, channel=1, user_id=SYNTHETIC.account_id)
    cloud = _Cloud(lock)
    for name, value in cloud_values.items():
        setattr(cloud, name, value)
    station = await _hub(fake, _lock(serial, **record), lock, cloud)
    sent = len(fake.received)
    try:
        with pytest.raises(UnsupportedError, match=words) as raised:
            await station.async_lock(serial)
        reading = station.lock_state(serial)
    finally:
        await station.async_close()
    assert (lock.received, len(fake.received)) == ([], sent)
    assert reading is None or reading.source is not LockStateSource.COMMAND
    assert raised.value.device_sn == serial
    text = f"{raised.value} {raised.value.__cause__}"
    shown = [str(v) for v in (serial, *record.values(), *cloud_values.values())]
    assert [v for v in shown if len(v) > 2 and v != "None" and v in text] == []


@pytest.mark.parametrize(
    ("serial", "params"), [(LOCK_1961, {}), (LOCK_1930, {}), (LOCK_1930, {6610: "1"})]
)
@pytest.mark.parametrize("break_key", [lambda k: k[:-1], lambda k: k[:-1] + bytes([k[-1] ^ 1])])
async def test_a_command_with_a_malformed_public_key_is_refused_unsent(
    fake: FakeStation,
    serial: str,
    params: dict[int, str],
    break_key: Callable[[bytes], bytes],
) -> None:
    lock = FakeLock(serial=serial, channel=1)
    cloud = _Cloud(lock)
    cloud.keys = {k: break_key(v) for k, v in cloud.keys.items()}
    fake.params[1] = dict(params)
    station = await _hub(fake, _lock(serial), lock, cloud)
    try:
        with pytest.raises(UnsupportedError, match="public key"):
            await station.async_lock(serial)
    finally:
        await station.async_close()
    assert lock.received == []


@pytest.mark.parametrize("now", [1000.0, 4294967301.0])
async def test_a_1940_command_under_a_wrong_host_clock_is_refused_unsent(
    fake: FakeStation, lock_1940: FakeLock, now: float
) -> None:
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    station._lock_control._clock = lambda: now
    try:
        with pytest.raises(UnsupportedError, match="host clock"):
            await station.async_lock(LOCK_1940)
    finally:
        await station.async_close()
    assert lock_1940.received == []


async def test_a_fault_of_the_builder_itself_is_not_taken_for_bad_cloud_data(
    fake: FakeStation, lock_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: object, **__: object) -> bytes:
        raise ValueError("a bug")

    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    monkeypatch.setattr(cm2, "seal_body", broken)
    try:
        with pytest.raises(ValueError, match="a bug") as raised:
            await station.async_lock(LOCK_1940)
    finally:
        await station.async_close()
    assert type(raised.value) is ValueError


async def test_an_answer_whose_time_is_no_number_fails_with_a_typed_error(
    fake: FakeStation, lock_1940: FakeLock, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    read = cm2.parse_on_off_reply

    def garbled(answer: Mapping[str, object], request: Any) -> LockReply:
        return read({**answer, "time": "12 34 56"}, request)

    monkeypatch.setattr(cm2, "parse_on_off_reply", garbled)
    try:
        with pytest.raises(ProtocolError, match="8 hex digits"):
            await station.async_lock(LOCK_1940)
    finally:
        await station.async_close()


# ── the 1961 locks' own status report (1955) ─────────────────────────────────

LOCK_1961 = "T8520P2000000001"
PLAIN_1961 = "T8530P2000000001"


@pytest.fixture
def status_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    """A wait for the lock's state that a report ends long before it runs out."""
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 3.0)


def _status_lock(serial: str = LOCK_1961, channel: int = 1, **changes: Any) -> FakeLock:
    return FakeLock(serial=serial, channel=channel, status_1955=True, **changes)


def _reading(station: Station, serial: str = LOCK_1961) -> tuple[LockState, LockStateSource] | None:
    reading = station.lock_state(serial)
    return None if reading is None else (reading.state, reading.source)


def _lock_changes(events: list[Event]) -> list[tuple[LockState, LockStateSource, bool]]:
    return [(e.state, e.source, e.changed) for e in events if isinstance(e, LockStateChanged)]


async def _taken_command(
    station: Station, lock: FakeLock, action: LockAction = LockAction.LOCK
) -> asyncio.Task[LockState]:
    """A command the lock took and says nothing about yet."""
    lock.report = False
    send = station.async_lock if action is LockAction.LOCK else station.async_unlock
    task = asyncio.create_task(send(lock.serial))
    await _until(
        lambda: (_reading(station, lock.serial) or (None, None))[1] is LockStateSource.COMMAND
    )
    return task


@pytest.mark.usefixtures("status_wait")
@pytest.mark.parametrize("serial", [LOCK_1961, PLAIN_1961])
async def test_a_1961_lock_is_confirmed_by_its_own_status_report(
    fake: FakeStation, serial: str
) -> None:
    lock = _status_lock(serial)
    station = await _hub(fake, _lock(serial), lock)
    events = _events(station)
    try:
        assert await station.async_lock(serial) is LockState.LOCKED
        assert await station.async_unlock(serial) is LockState.UNLOCKED
    finally:
        await station.async_close()
    reports = [c for c in _lock_changes(events) if c[1] is not LockStateSource.COMMAND]
    assert reports == [
        (LockState.LOCKED, LockStateSource.LOCK, True),
        (LockState.UNLOCKED, LockStateSource.LOCK, True),
    ]


@pytest.mark.usefixtures("status_wait")
async def test_a_1961_lock_that_is_its_own_station_is_confirmed_on_any_channel(
    fake: FakeStation,
) -> None:
    """The lock is the station: its frame's channel is not looked at."""
    lock = _status_lock()
    fake.locks[lock.channel] = lock
    fake.params[lock.channel] = {6000: "3"}
    own = _lock(LOCK_1961, station_sn=LOCK_1961, p2p_did=SYNTHETIC.did)
    station = Station(own, _session(fake), lock_cloud=_Cloud(lock))
    await station.async_update()
    try:
        locking = await _taken_command(station, lock)
        lock.channel = 9
        lock.send_status(fake, trigger=2)
        assert await locking is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
async def test_a_status_report_before_the_stations_result_confirms_the_command(
    fake: FakeStation,
) -> None:
    lock = _status_lock(result=False)
    station = await _hub(fake, _lock(LOCK_1961), lock)
    events = _events(station)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1961))
        await _until(lambda: bool(lock.received))
        lock.state_code = 4
        lock.send_status(fake, trigger=2)
        await _until(lambda: _reading(station) == (LockState.LOCKED, LockStateSource.LOCK))
        lock._result(fake, 1961, 0)
        assert await locking is LockState.LOCKED
    finally:
        await station.async_close()
    assert _lock_changes(events) == [(LockState.LOCKED, LockStateSource.LOCK, True)]


@pytest.mark.usefixtures("short_lock_waits")
async def test_a_status_report_of_the_other_state_is_shown_and_confirms_nothing(
    fake: FakeStation,
) -> None:
    lock = _status_lock(move_to=3)
    station = await _hub(fake, _lock(LOCK_1961), lock)
    try:
        with pytest.raises(DeviceTimeoutError, match="locked state"):
            await station.async_lock(LOCK_1961)
        await _until(lambda: _reading(station) == (LockState.UNLOCKED, LockStateSource.LOCK))
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
async def test_a_status_report_of_a_stuck_bolt_fails_the_command(fake: FakeStation) -> None:
    lock = _status_lock(move_to=5)
    station = await _hub(fake, _lock(LOCK_1961), lock)
    try:
        with pytest.raises(LockNotMovedError) as raised:
            await station.async_lock(LOCK_1961)
    finally:
        await station.async_close()
    assert raised.value.state is LockState.INTERMEDIATE


@pytest.mark.usefixtures("status_wait")
@pytest.mark.parametrize("as_text", [False, True])
@pytest.mark.parametrize("trigger", [0, 1, 2, None])
async def test_a_1961_lock_moved_without_a_command_reports_its_state(
    fake: FakeStation, trigger: int | None, as_text: bool
) -> None:
    lock = _status_lock()
    station = await _hub(fake, _lock(LOCK_1961), lock)
    events = _events(station)
    lock.state_code = 4
    try:
        for _ in range(2):
            lock.send_status(fake, as_text=as_text, **{"trigger": trigger})  # type: ignore[arg-type]
        await _until(lambda: len(_lock_changes(events)) == 2)
        reading = station.lock_state(LOCK_1961)
    finally:
        await station.async_close()
    assert reading is not None
    assert (reading.state, reading.source, reading.raw) == (
        LockState.LOCKED,
        LockStateSource.LOCK,
        "4",
    )
    assert _lock_changes(events) == [
        (LockState.LOCKED, LockStateSource.LOCK, True),
        (LockState.LOCKED, LockStateSource.LOCK, False),  # the duplicate
    ]


@pytest.mark.usefixtures("status_wait")
@pytest.mark.parametrize("trigger", [0, 1])
async def test_the_first_status_report_after_a_command_is_not_about_it_when_its_trigger_is_not(
    fake: FakeStation, trigger: int
) -> None:
    """A turn by hand or a query's answer on its way at the send; the next report counts
    whatever its trigger."""
    lock = _status_lock()
    station = await _hub(fake, _lock(LOCK_1961), lock)
    try:
        locking = await _taken_command(station, lock)
        lock.send_status(fake, trigger=trigger)
        await _until(lambda: station._locks.taken(LOCK_1961).source is LockStateSource.LOCK)  # type: ignore[union-attr]
        assert _reading(station) == (LockState.LOCKING, LockStateSource.COMMAND)
        assert not locking.done()
        lock.send_status(fake, trigger=trigger)
        async with asyncio.timeout(1):  # by the report, not by the silence after it
            assert await locking is LockState.LOCKED
        # The next command starts over.
        unlocking = await _taken_command(station, lock, LockAction.UNLOCK)
        lock.send_status(fake, trigger=trigger)
        await asyncio.sleep(0.05)
        assert not unlocking.done()
        lock.send_status(fake, trigger=2)
        assert await unlocking is LockState.UNLOCKED
    finally:
        await station.async_close()


@pytest.mark.usefixtures("short_lock_waits")
async def test_a_turn_by_hand_to_the_asked_state_stands_for_a_silent_lock(
    fake: FakeStation,
) -> None:
    lock = _status_lock()
    station = await _hub(fake, _lock(LOCK_1961), lock)
    try:
        locking = await _taken_command(station, lock)
        lock.send_status(fake, trigger=0)
        assert await locking is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
@pytest.mark.parametrize("moving", [2, 6, 7])
async def test_a_status_report_of_a_moving_lock_gives_no_state(
    fake: FakeStation, moving: int
) -> None:
    lock = _status_lock()
    station = await _hub(fake, _lock(LOCK_1961), lock)
    events = _events(station)
    try:
        locking = await _taken_command(station, lock)
        lock.send_status(fake, trigger=2, slState=moving)
        lock.send_status(fake, trigger=0)  # the second report since the send
        assert await locking is LockState.LOCKED
    finally:
        await station.async_close()
    assert _lock_changes(events) == [
        (LockState.LOCKING, LockStateSource.COMMAND, True),
        (LockState.LOCKED, LockStateSource.LOCK, True),
    ]


@pytest.mark.usefixtures("short_lock_waits")
@pytest.mark.parametrize("moves", [True, False])
async def test_a_lock_that_moved_and_then_fell_silent_is_not_taken_to_be_where_it_was(
    fake: FakeStation, moves: bool
) -> None:
    lock = _status_lock(state_code=4)
    station = await _hub(fake, _lock(LOCK_1961), lock)
    try:
        locking = await _taken_command(station, lock)
        if moves:
            lock.send_status(fake, trigger=2, slState=7)
            with pytest.raises(DeviceTimeoutError, match="locked state"):
                await locking
        else:
            assert await locking is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
async def test_a_moving_lock_with_nothing_reported_before_has_no_reading(
    fake: FakeStation,
) -> None:
    lock = _status_lock()
    fake.locks[1] = lock
    fake.params[1] = {1101: "80"}
    station = Station(STATION, _session(fake), sub_devices=[_lock(LOCK_1961)])
    await station.async_update()
    try:
        lock.send_status(fake, slState=7)
        lock.send_status(fake, slState=4)
        await _until(lambda: _reading(station) is not None)
        assert _reading(station) == (LockState.LOCKED, LockStateSource.LOCK)
        lock.send_status(fake, slState=7)
        await _until(lambda: station._locks.unsettled(LOCK_1961))
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
async def test_a_status_report_confirms_only_the_lock_on_its_channel(fake: FakeStation) -> None:
    first, second = _status_lock(), _status_lock("T8520P2000000002", 2)
    fake.locks |= {1: first, 2: second}
    fake.params |= {1: {1912: "3"}, 2: {1912: "3"}}
    station = Station(
        STATION,
        _session(fake),
        sub_devices=[_lock(first.serial, 1), _lock(second.serial, 2)],
        lock_cloud=_Cloud(first, second),
    )
    await station.async_update()
    try:
        one = await _taken_command(station, first)
        two = await _taken_command(station, second)
        second.send_status(fake, trigger=2)
        assert await two is LockState.LOCKED
        assert not one.done()
        assert _reading(station, first.serial) == (LockState.LOCKING, LockStateSource.COMMAND)
        first.send_status(fake, trigger=2)
        assert await one is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
@pytest.mark.parametrize(
    ("others", "channel", "taken"),
    [
        ([], 1, True),
        ([], 255, False),  # the frame names the station: which lock is not known
        ([], 2, False),  # the lock is listed on channel 1: a device the list does not name
        ([(SYNTHETIC.camera_sn, 1)], 1, False),  # two devices on the channel
        ([("T8520P2000000002", 2)], 255, False),  # which of the two is not known
        ([(SYNTHETIC.camera_sn, 3)], 3, False),
        ([(LOCK_1940, 3)], 3, False),  # a lock of another form
    ],
    ids=["own", "station", "unlisted", "shared", "two-locks", "camera", "other-form"],
)
async def test_a_status_report_on_another_channel(
    fake: FakeStation,
    caplog: pytest.LogCaptureFixture,
    others: list[tuple[str, int]],
    channel: int,
    taken: bool,
) -> None:
    lock = _status_lock()
    fake.locks[1] = lock
    fake.params[1] = {1912: "3"}
    station = Station(
        STATION,
        _session(fake),
        sub_devices=[_lock(LOCK_1961), *(_lock(sn, ch) for sn, ch in others)],
        lock_cloud=_Cloud(lock),
    )
    await station.async_update()
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    try:
        locking = await _taken_command(station, lock)
        lock.channel = channel
        lock.send_status(fake, trigger=2)
        if not taken:
            await _until(lambda: "names no lock that sends it" in caplog.text)
            assert not locking.done()
            assert all(
                (_reading(station, sn) or (None, None))[1] is not LockStateSource.LOCK
                for sn, _ in [(LOCK_1961, 1), *others]
            )
            locking.cancel()
            return
        assert await locking is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.parametrize("own", [0, 1])
async def test_an_unlisted_neighbours_report_does_not_move_a_listed_lock(
    fake: FakeStation, caplog: pytest.LogCaptureFixture, own: int
) -> None:
    """A lock on channel 2 the device list does not name says locked: the lock listed on
    its own channel stays unlocked, and the drop is logged without a serial."""
    station = await _hub(fake, _lock(LOCK_1961, own), _status_lock(LOCK_1961, own))
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    try:
        _status_lock("T8520P2000000002", 2, state_code=4).send_status(fake)
        await _until(lambda: "channel 2 names no lock that sends it" in caplog.text)
        assert _reading(station) == (LockState.UNLOCKED, LockStateSource.P2P)
    finally:
        await station.async_close()
    assert STATION.device_sn not in caplog.text


@pytest.mark.parametrize("channel", [None, -1])
async def test_a_lock_without_a_known_channel_takes_no_report(
    fake: FakeStation, caplog: pytest.LogCaptureFixture, channel: int | None
) -> None:
    """Nothing says that the report is this lock's."""
    device = _lock(LOCK_1961, **{"channel": channel})  # type: ignore[arg-type]
    station = Station(STATION, _session(fake), sub_devices=[device])
    await station.async_update()
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    try:
        _status_lock(state_code=4).send_status(fake)
        await _until(lambda: "channel 1 names no lock that sends it" in caplog.text)
        assert _reading(station) is None
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
@pytest.mark.parametrize(
    "trigger", ["hand", True, 1.0, 2.0, [2], pytest.param(10**4000, id="huge")]
)
async def test_an_unreadable_trigger_does_not_confirm(
    fake: FakeStation, caplog: pytest.LogCaptureFixture, trigger: object
) -> None:
    """It is taken as a report that is not about the command; its state still counts."""
    lock = _status_lock()
    station = await _hub(fake, _lock(LOCK_1961), lock)
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    try:
        locking = await _taken_command(station, lock)
        lock.send_status(fake, **{"trigger": trigger})  # type: ignore[arg-type]
        await _until(lambda: station._locks.taken(LOCK_1961).source is LockStateSource.LOCK)  # type: ignore[union-attr]
        await asyncio.sleep(0.05)
        assert not locking.done()
        lock.send_status(fake, trigger=2)
        async with asyncio.timeout(1):
            assert await locking is LockState.LOCKED
    finally:
        await station.async_close()
    assert max(len(r.getMessage()) for r in caplog.records) < 200


@pytest.mark.usefixtures("status_wait")
async def test_a_push_dated_before_a_report_of_the_other_state_confirms_nothing(
    fake: FakeStation,
) -> None:
    """Locked, then turned back by hand: the late push of the first must not confirm the
    command."""
    lock = _status_lock()
    station = await _hub(fake, _lock(LOCK_1961), lock)
    try:
        locking = await _taken_command(station, lock)
        await asyncio.sleep(0.02)
        push = _lock_push(262, 0, LOCK_1961)
        await asyncio.sleep(0.02)
        lock.send_status(fake, trigger=0, slState=3)
        await _until(lambda: station._locks.taken(LOCK_1961).source is LockStateSource.LOCK)  # type: ignore[union-attr]
        assert station.note_lock_push(push) is False
        assert station._locks.taken(LOCK_1961).state is LockState.UNLOCKED  # type: ignore[union-attr]
        await asyncio.sleep(0.05)
        assert not locking.done()
        locking.cancel()
    finally:
        await station.async_close()


async def test_every_status_report_is_logged(
    fake: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """A repeated one too: a log shows what the lock said to each command."""
    lock = _status_lock()
    station = await _hub(fake, _lock(LOCK_1961), lock)
    events = _events(station)
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    try:
        for state, trigger in ((4, 0), (4, 0), (4, 2), (3, 2), (4, 0)):
            lock.send_status(fake, trigger=trigger, slState=state)
        await _until(lambda: len(_lock_changes(events)) == 5)
    finally:
        await station.async_close()
    lines = [r.getMessage() for r in caplog.records if "the lock reported" in r.getMessage()]
    assert [line.partition("reported ")[2] for line in lines] == [
        "state 4 (trigger 0)",
        "state 4 (trigger 0)",
        "state 4 (trigger 2)",
        "state 3 (trigger 2)",
        "state 4 (trigger 0)",
    ]


@pytest.mark.usefixtures("status_wait")
@pytest.mark.parametrize(
    "body",
    [
        {},
        {"payload": None},
        {"payload": "no json"},
        {"payload": "[4]"},
        {"payload": [4]},
        {"payload": {"trigger": 2}},
        {"payload": {"slState": {"x": 1}, "trigger": 2}},
        {"payload": {"slState": 77, "trigger": 2}},
        {"payload": {"slState": 10**4000, "trigger": 2}},
    ],
)
async def test_an_unreadable_status_report_changes_nothing(
    fake: FakeStation, caplog: pytest.LogCaptureFixture, body: dict[str, Any]
) -> None:
    lock = _status_lock()
    station = await _hub(fake, _lock(LOCK_1961), lock)
    events = _events(station)
    caplog.set_level("DEBUG")
    try:
        locking = await _taken_command(station, lock)
        for _ in range(3):
            fake.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 1955} | body, device_channel=1)
        lock.send_status(fake, trigger=2)
        assert await locking is LockState.LOCKED
    finally:
        await station.async_close()
    assert [state for state, *_ in _lock_changes(events)] == [LockState.LOCKING, LockState.LOCKED]
    lines = [r.getMessage() for r in caplog.records]
    dropped = [line for line in lines if "dropping a lock status report" in line]
    assert len(dropped) == 1
    assert len(dropped[0]) < 200
    assert not [r for r in caplog.records if r.levelname in ("WARNING", "ERROR")]
    assert LOCK_1961 not in caplog.text


@pytest.mark.usefixtures("status_wait")
async def test_a_status_report_after_a_reconnect_confirms_the_command(fake: FakeStation) -> None:
    lock = _status_lock()
    station = await _hub(fake, _lock(LOCK_1961), lock)
    try:
        locking = await _taken_command(station, lock)
        fake.send_close()
        await _until(lambda: not station.session.connected)
        await station.session.async_connect()
        assert not locking.done()
        lock.send_status(fake, trigger=2)
        assert await locking is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
async def test_a_status_report_is_ordered_against_pushes_and_dumps(fake: FakeStation) -> None:
    lock = _status_lock()
    station = await _hub(fake, _lock(LOCK_1961), lock)
    lock.state_code = 4
    try:
        lock.send_status(fake)
        await _until(lambda: _reading(station) == (LockState.LOCKED, LockStateSource.LOCK))
        assert station.note_lock_push(_lock_push(258, -60, LOCK_1961)) is False
        assert _reading(station) == (LockState.LOCKED, LockStateSource.LOCK)
        assert station.note_lock_push(_lock_push(258, 1, LOCK_1961)) is True
        assert _reading(station) == (LockState.UNLOCKED, LockStateSource.PUSH)
        lock.send_status(fake)
        await _until(lambda: _reading(station) == (LockState.LOCKED, LockStateSource.LOCK))
        fake.params[1][1912] = "3"
        fake.send_param_dump()
        await _until(lambda: _reading(station) == (LockState.UNLOCKED, LockStateSource.P2P))
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
async def test_a_lock_of_another_form_takes_no_1955_status(
    fake: FakeStation, lock_1940: FakeLock, caplog: pytest.LogCaptureFixture
) -> None:
    station = await _hub(fake, _lock(LOCK_1940), lock_1940)
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    try:
        lock_1940.send_status(fake, slState=4)
        await _until(lambda: "names no lock that sends it" in caplog.text)
        assert _reading(station, LOCK_1940) == (LockState.UNLOCKED, LockStateSource.P2P)
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
async def test_a_status_report_before_the_send_is_not_the_first_one_after_it(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The command is built and waits to go out while the lock reports a turn by hand."""
    lock = _status_lock(report=False)
    station = await _hub(fake, _lock(LOCK_1961), lock)
    send = station.session.async_send_command
    waiting, go = asyncio.Event(), asyncio.Event()

    async def held(*args: Any, **kw: Any) -> Any:
        waiting.set()
        await go.wait()
        return await send(*args, **kw)

    monkeypatch.setattr(station.session, "async_send_command", held)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1961))
        await waiting.wait()
        lock.send_status(fake, trigger=0)
        await _until(lambda: _reading(station) == (LockState.UNLOCKED, LockStateSource.LOCK))
        go.set()
        await _until(lambda: _reading(station) == (LockState.LOCKING, LockStateSource.COMMAND))
        for trigger, done in ((0, False), (2, True)):
            seen = station._locks.taken(LOCK_1961)
            lock.send_status(fake, trigger=trigger)
            await _until(lambda seen=seen: station._locks.taken(LOCK_1961) is not seen)  # type: ignore[misc]
            await asyncio.sleep(0.05)
            assert locking.done() is done
        assert await locking is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
async def test_only_the_1955_notify_is_read_as_a_status_report(fake: FakeStation) -> None:
    """Another command's notify with the same members says nothing about the lock."""
    lock = _status_lock()
    station = await _hub(fake, _lock(LOCK_1961), lock)
    notified: list[object] = []
    station.session.add_notify_listener(lambda obj, _cipher: notified.append(obj["cmd"]))
    try:
        locking = await _taken_command(station, lock)
        body = {"cmd": 1972, "payload": {"slState": 4, "trigger": 2}}
        fake.send_json(FrameType.NOTIFY_PAYLOAD, body, device_channel=1)
        await _until(lambda: 1972 in notified)
        await asyncio.sleep(0.05)
        assert not locking.done()
        assert _reading(station) == (LockState.LOCKING, LockStateSource.COMMAND)
        lock.send_status(fake, trigger=2)
        assert await locking is LockState.LOCKED
    finally:
        await station.async_close()


# ── the 1911 locks' own status report (lock_cmd 18) ──────────────────────────


def _status_1911(**changes: Any) -> FakeLock:
    return _fake_1911(status_1911=True, **changes)


async def _by_report(command: asyncio.Task[LockState]) -> LockState:
    """The command's state, given by a report: long before the wait for one runs out."""
    async with asyncio.timeout(1.5):
        return await command


def _status_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    lines = [r.getMessage() for r in caplog.records]
    return [line.partition(": ")[2] for line in lines if "the lock reported state" in line]


@pytest.mark.usefixtures("status_wait")
async def test_a_1911_lock_is_confirmed_by_its_own_status_report(
    fake: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """No push and no parameter report: the lock's word alone."""
    station = await _hub(fake, _ble_lock(), _status_1911())
    events = _events(station)
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1911))
        assert await _by_report(locking) is LockState.LOCKED
        unlocking = asyncio.create_task(station.async_unlock(LOCK_1911))
        assert await _by_report(unlocking) is LockState.UNLOCKED
    finally:
        await station.async_close()
    reports = [c for c in _lock_changes(events) if c[1] is not LockStateSource.COMMAND]
    assert reports == [
        (LockState.LOCKED, LockStateSource.LOCK, True),
        (LockState.UNLOCKED, LockStateSource.LOCK, True),
    ]
    assert "answer to another request" not in caplog.text


@pytest.mark.parametrize(("code", "state"), [(4, LockState.LOCKED), (3, LockState.UNLOCKED)])
async def test_a_1911_lock_moved_without_a_command_reports_its_state(
    fake: FakeStation, caplog: pytest.LogCaptureFixture, code: int, state: LockState
) -> None:
    """Every report is taken and logged, a repeated one too."""
    lock = _status_1911(state_code=7 - code)
    station = await _hub(fake, _ble_lock(), lock)
    events = _events(station)
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    lock.state_code = code
    try:
        for _ in range(2):
            lock.send_status_1911(fake)
        await _until(lambda: len(_lock_changes(events)) == 2)
        reading = station.lock_state(LOCK_1911)
    finally:
        await station.async_close()
    assert reading is not None
    assert (reading.state, reading.source, reading.raw) == (state, LockStateSource.LOCK, str(code))
    assert _lock_changes(events) == [
        (state, LockStateSource.LOCK, True),
        (state, LockStateSource.LOCK, False),
    ]
    assert _status_lines(caplog) == [f"the lock reported state {code} (code 0) on channel 1"] * 2
    for private in (LOCK_1911, SYNTHETIC.station_sn, OWNER):
        assert private not in caplog.text


@pytest.mark.usefixtures("status_wait")
@pytest.mark.parametrize("status_code", [0, 1], ids=["state", "refusal"])
async def test_a_1911_status_before_the_locks_answer_decides_no_command(
    fake: FakeStation, caplog: pytest.LogCaptureFixture, status_code: int
) -> None:
    """It can be a late one, from before the command: the lock then reports it is unlocked,
    answers, and only its next report confirms."""
    lock = _status_1911(answer=False, status_code=status_code)
    station = await _hub(fake, _ble_lock(), lock)
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1911))
        await _until(lambda: bool(lock.received))
        for lock.state_code in (4, 3):
            lock.send_status_1911(fake)
        await _until(lambda: len(_status_lines(caplog)) == 2)
        assert not locking.done()
        answer = lock.status_1911_payload(b"\0") | {"lock_cmd": ble.LOCK_CMD_ON_OFF}
        fake.send_json(
            FrameType.NOTIFY_PAYLOAD,
            {"cmd": ble.COMMAND_1911, "payload": answer},
            device_channel=lock.channel,
        )
        await _until(lambda: "the lock answered" in caplog.text)
        assert not locking.done()
        lock.status_code, lock.state_code = 0, 4
        lock.send_status_1911(fake)
        assert await _by_report(locking) is LockState.LOCKED
    finally:
        await station.async_close()
    early = ", before it accepted the command that waits"
    assert [line.endswith(early) for line in _status_lines(caplog)] == [True, True, False]


@pytest.mark.usefixtures("status_wait")
@pytest.mark.parametrize("status_code", [0, 1], ids=["state", "refusal"])
async def test_a_1911_status_that_comes_in_before_the_send_decides_no_command(
    fake: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    status_code: int,
) -> None:
    lock = _status_1911(status_code=status_code)
    station = await _hub(fake, _ble_lock(), lock)
    lock.report, lock.state_code = False, 4
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    send = station.session.async_send_command
    waiting, go, seen = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def held(*args: Any, **kw: Any) -> Any:
        waiting.set()
        await go.wait()
        return await send(*args, **kw)

    monkeypatch.setattr(station.session, "async_send_command", held)
    station.session.add_notify_listener(lambda _obj, _cipher: seen.set())
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1911))
        await waiting.wait()
        seen.clear()
        lock.send_status_1911(fake)
        await seen.wait()
        line = f"the lock reported state 4 (code {status_code}) on channel 1"
        assert _status_lines(caplog) == [line]
        go.set()
        await _until(
            lambda: _reading(station, LOCK_1911) == (LockState.LOCKING, LockStateSource.COMMAND)
        )
        assert not locking.done()
        lock.status_code = 0
        lock.send_status_1911(fake)
        assert await _by_report(locking) is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
async def test_a_1911_status_of_the_other_state_keeps_the_command_waiting(
    fake: FakeStation,
) -> None:
    lock = _status_1911()
    station = await _hub(fake, _ble_lock(), lock)
    try:
        locking = await _taken_command(station, lock)
        lock.state_code = 3
        lock.send_status_1911(fake)
        await _until(lambda: station._locks.taken(LOCK_1911).source is LockStateSource.LOCK)  # type: ignore[union-attr]
        assert station._locks.taken(LOCK_1911).state is LockState.UNLOCKED  # type: ignore[union-attr]
        assert not locking.done()
        lock.state_code = 4
        lock.send_status_1911(fake)
        assert await _by_report(locking) is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
async def test_a_1911_status_with_a_code_refuses_the_command(
    fake: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """Whatever state it names, which is not taken; a second one changes nothing more."""
    lock = _status_1911()
    station = await _hub(fake, _ble_lock(), lock)
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    try:
        locking = await _taken_command(station, lock)
        lock.status_code = 9
        for _ in range(2):
            lock.send_status_1911(fake)
        with pytest.raises(CommandRejectedError, match="status report") as raised:
            await locking
        await _until(lambda: len(_status_lines(caplog)) == 2)
        assert (raised.value.command, raised.value.code) == (1911, 9)
        assert raised.value.device_sn == LOCK_1911
        assert _reading(station, LOCK_1911) == (LockState.UNLOCKED, LockStateSource.P2P)
        lock.send_status_1911(fake)  # no command waits
        await _until(lambda: len(_status_lines(caplog)) == 3)
        assert _reading(station, LOCK_1911) == (LockState.UNLOCKED, LockStateSource.P2P)
    finally:
        await station.async_close()
    assert _status_lines(caplog) == ["the lock reported state 4 (code 9) on channel 1"] * 3
    assert not [r for r in caplog.records if r.levelname in ("WARNING", "ERROR")]


@pytest.mark.usefixtures("status_wait")
@pytest.mark.parametrize("moving", [2, 6, 7])
async def test_a_1911_status_of_a_moving_lock_gives_no_state(
    fake: FakeStation, moving: int
) -> None:
    lock = _status_1911()
    station = await _hub(fake, _ble_lock(), lock)
    events = _events(station)
    try:
        locking = await _taken_command(station, lock)
        lock.state_code = moving
        lock.send_status_1911(fake)
        await _until(lambda: station._locks.unsettled(LOCK_1911))
        assert not locking.done()
        lock.state_code = 4
        lock.send_status_1911(fake)
        assert await _by_report(locking) is LockState.LOCKED
    finally:
        await station.async_close()
    assert _lock_changes(events) == [
        (LockState.LOCKING, LockStateSource.COMMAND, True),
        (LockState.LOCKED, LockStateSource.LOCK, True),
    ]


@pytest.mark.usefixtures("status_wait")
async def test_a_1911_status_of_a_stuck_bolt_fails_the_command(fake: FakeStation) -> None:
    station = await _hub(fake, _ble_lock(), _status_1911(move_to=5))
    try:
        with pytest.raises(LockNotMovedError) as raised:
            await station.async_lock(LOCK_1911)
    finally:
        await station.async_close()
    assert raised.value.state is LockState.INTERMEDIATE


@pytest.mark.usefixtures("status_wait")
@pytest.mark.parametrize(
    ("changes", "body"),
    [
        ({"admin_user_id": "e" * 40}, None),
        ({"station_sn": "T8021P2000000009"}, None),
        ({}, "00a1015aa201"),
        ({}, "00a1015aa2010400"),
        ({}, "00a2015aa10104"),
        ({"state_code": 77}, None),
    ],
    ids=["owner", "station", "short", "long", "tags", "unknown-state"],
)
async def test_an_unreadable_1911_status_settles_nothing(
    fake: FakeStation,
    caplog: pytest.LogCaptureFixture,
    changes: dict[str, Any],
    body: str | None,
) -> None:
    lock = _status_1911()
    station = await _hub(fake, _ble_lock(), lock)
    events = _events(station)
    caplog.set_level("DEBUG")
    fields: dict[str, Any] = {"state_code": 4} | changes
    other = dataclasses.replace(lock, **fields)
    try:
        locking = await _taken_command(station, lock)
        for _ in range(3):
            other.send_status_1911(fake, body=None if body is None else bytes.fromhex(body))
        await _until(lambda: caplog.text.count("notify 1911, lock_cmd 18") == 3)
        assert not locking.done()
        assert station._locks.taken(LOCK_1911).source is LockStateSource.P2P  # type: ignore[union-attr]
        lock.send_status_1911(fake)
        assert await _by_report(locking) is LockState.LOCKED
    finally:
        await station.async_close()
    assert [state for state, *_ in _lock_changes(events)] == [LockState.LOCKING, LockState.LOCKED]
    assert caplog.text.count("dropping a lock status report") == 1
    assert len(_status_lines(caplog)) == 1
    assert not [r for r in caplog.records if r.levelname in ("WARNING", "ERROR")]
    assert LOCK_1911 not in caplog.text


@pytest.mark.usefixtures("status_wait")
async def test_a_1911_status_moves_only_the_lock_on_its_channel(fake: FakeStation) -> None:
    """Two locks of one owner share the key; the command of the other one waits on."""
    first = _status_1911()
    second = _status_1911(serial=SECOND_1911, channel=2)
    fake.locks |= {1: first, 2: second}
    fake.params |= {1: {1912: "3"}, 2: {1912: "3"}}
    station = Station(
        STATION,
        _session(fake),
        sub_devices=[_ble_lock(), _ble_lock(device_sn=SECOND_1911, channel=2)],
        lock_cloud=_Cloud(),
    )
    await station.async_update()
    try:
        one = await _taken_command(station, first)
        second.state_code = 4
        second.send_status_1911(fake)
        await _until(
            lambda: _reading(station, SECOND_1911) == (LockState.LOCKED, LockStateSource.LOCK)
        )
        assert not one.done()
        assert station._locks.taken(LOCK_1911).state is LockState.UNLOCKED  # type: ignore[union-attr]
        first.send_status_1911(fake)
        assert await _by_report(one) is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
@pytest.mark.parametrize(
    ("listed", "others", "channel"),
    [
        (1, [], 2),
        (0, [], 2),
        (1, [], 0),
        (1, [], 255),
        (255, [], 255),
        (None, [], 1),
        (-1, [], 255),
        (1, [(SYNTHETIC.camera_sn, 1)], 1),
        (1, [(SECOND_1911, 1)], 1),
        (1, [(SECOND_1911, 2)], 3),
        (1, [(SYNTHETIC.camera_sn, 3)], 3),
        (1, [(LOCK_1940, 3)], 3),
        (1, [(LOCK_1961, 3)], 3),
    ],
    ids=[
        "unlisted-neighbour",
        "unlisted-neighbour-of-channel-0",
        "unlisted-channel-0",
        "station",
        "listed-on-the-stations",
        "no-channel",
        "bad-channel",
        "shared-with-a-camera",
        "shared-by-two-locks",
        "two-locks-neither",
        "camera",
        "1940-lock",
        "1961-lock",
    ],
)
async def test_a_1911_status_on_a_channel_that_names_no_such_lock_is_dropped(
    fake: FakeStation,
    caplog: pytest.LogCaptureFixture,
    listed: int | None,
    others: list[tuple[str, int]],
    channel: int,
) -> None:
    """It opens under the same key and says locked: no listed lock may read locked by it, and
    the only command waiting does not take it."""
    devices = [_ble_lock(channel=listed), *(_lock(sn, ch) for sn, ch in others)]
    station = Station(STATION, _session(fake), sub_devices=devices, lock_cloud=_Cloud())
    await station.async_update()
    loop = asyncio.get_running_loop()
    sent = lock_control_module._Sent(1911, {}, read=lambda _answer: pytest.fail("read as answer"))
    pending = lock_control_module._Pending(
        LOCK_1911,
        LockForm.P2P_1911,
        LockAction.LOCK,
        sent,
        answer=loop.create_future(),
        state=loop.create_future(),
        sent_out=True,
    )
    station._lock_control._pending[LOCK_1911] = pending
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    sender = _status_1911(channel=channel, state_code=4)
    try:
        for status_code in (0, 1):
            sender.status_code = status_code
            sender.send_status_1911(fake)
        await _until(lambda: caplog.text.count("notify 1911, lock_cmd 18") == 2)
        readings = [_reading(station, d.device_sn) for d in devices]
    finally:
        await station.async_close()
    assert all(r is None or r[1] is not LockStateSource.LOCK for r in readings)
    assert not pending.state.done()
    assert not pending.answer.done()
    assert caplog.text.count(f"channel {channel} names no lock that sends it") == 1
    assert _status_lines(caplog) == []
    assert SYNTHETIC.station_sn not in caplog.text


@pytest.mark.parametrize("serial", ["T8500P2000000001", LOCK_1911])
async def test_a_1911_status_is_taken_on_channel_0_too(fake: FakeStation, serial: str) -> None:
    lock = _status_1911(serial=serial, channel=0)
    station = await _hub(fake, _ble_lock(device_sn=serial, channel=0), lock)
    lock.state_code = 4
    try:
        lock.send_status_1911(fake)
        await _until(lambda: _reading(station, serial) == (LockState.LOCKED, LockStateSource.LOCK))
    finally:
        await station.async_close()


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"payload": None},
        {"payload": "no json"},
        {"payload": [18]},
        {"payload": {}},
        {"payload": {"lock_cmd": 17}},
        {"payload": {"lock_cmd": 8}},
        {"payload": {"lock_cmd": 18}},
        {"payload": {"lock_cmd": 18, "lock_payload": 4}},
        {"payload": {"lock_cmd": 18, "lock_payload": "ä"}},
    ],
)
async def test_a_1911_notify_without_a_status_gives_no_state(
    fake: FakeStation, caplog: pytest.LogCaptureFixture, body: dict[str, Any]
) -> None:
    """One of another ``lock_cmd`` is no status report, also with a status in it."""
    station = await _hub(fake, _ble_lock(), _status_1911())
    seen: list[object] = []
    station.session.add_notify_listener(lambda obj, _cipher: seen.append(obj))
    caplog.set_level("DEBUG")
    payload = body.get("payload")
    if isinstance(payload, dict) and payload.get("lock_cmd") != 18:
        body = {"payload": _status_1911(state_code=4).status_1911_payload() | payload}
        if "lock_cmd" not in payload:
            del body["payload"]["lock_cmd"]
    try:
        seen.clear()
        fake.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 1911} | body, device_channel=1)
        await _until(lambda: bool(seen))
        assert _reading(station, LOCK_1911) == (LockState.UNLOCKED, LockStateSource.P2P)
    finally:
        await station.async_close()
    dropped = isinstance(payload, dict) and payload.get("lock_cmd") == 18
    assert ("dropping a lock status report" in caplog.text) is dropped
    assert not [r for r in caplog.records if r.levelname in ("WARNING", "ERROR")]


async def test_a_1911_status_is_taken_from_json_text(fake: FakeStation) -> None:
    """As every other notify's payload, and with its ``lock_cmd`` as text."""
    station = await _hub(fake, _ble_lock(), _status_1911())
    status = _status_1911(state_code=4).status_1911_payload()
    text = json.dumps(status | {"lock_cmd": "18"})
    try:
        fake.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 1911, "payload": text}, device_channel=1)
        await _until(
            lambda: _reading(station, LOCK_1911) == (LockState.LOCKED, LockStateSource.LOCK)
        )
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
@pytest.mark.parametrize(
    ("command", "code", "error", "match"),
    [
        (1911, 1, CommandRejectedError, "refused"),
        (1911, 0x50, CommandRejectedError, "already_unlocked"),
        (1918, 0, DeviceTimeoutError, "no answer from the lock"),
    ],
    ids=["refused", "already-unlocked", "not-reached"],
)
@pytest.mark.parametrize("status_code", [0, 9], ids=["state", "refusal"])
async def test_a_1911_status_after_an_answer_that_took_no_command_does_not_decide_it(
    fake: FakeStation,
    caplog: pytest.LogCaptureFixture,
    *,
    command: int,
    code: int,
    error: type[Exception],
    match: str,
    status_code: int,
) -> None:
    """The lock refused, or was not reached; a late status says locked right behind it."""
    lock = _status_1911(answer=False)
    station = await _hub(fake, _ble_lock(), lock)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1911))
        await _until(lambda: bool(lock.received))
        answer = lock.status_1911_payload(bytes([code])) | {"lock_cmd": ble.LOCK_CMD_ON_OFF}
        fake.send_json(
            FrameType.NOTIFY_PAYLOAD,
            {"cmd": command, "payload": answer | {"err": 1}},
            device_channel=lock.channel,
        )
        lock.state_code, lock.status_code = 4, status_code
        lock.send_status_1911(fake)
        with pytest.raises(error, match=match):
            await locking
    finally:
        await station.async_close()
    assert not [r for r in caplog.records if r.levelname in ("WARNING", "ERROR")]


@pytest.mark.usefixtures("status_wait")
async def test_a_1911_lock_that_moved_before_its_answer_and_then_is_silent_is_in_doubt(
    fake: FakeStation,
) -> None:
    """Read as locked, it reports that it unlocks; its silence after the answer is no lock."""
    lock = _status_1911(answer=False, state_code=4)
    station = await _hub(fake, _ble_lock(), lock)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1911))
        await _until(lambda: bool(lock.received))
        lock.state_code = 6
        lock.send_status_1911(fake)
        answer = lock.status_1911_payload(b"\0") | {"lock_cmd": ble.LOCK_CMD_ON_OFF}
        fake.send_json(
            FrameType.NOTIFY_PAYLOAD,
            {"cmd": ble.COMMAND_1911, "payload": answer},
            device_channel=lock.channel,
        )
        with pytest.raises(DeviceTimeoutError, match="no locked state"):
            await locking
    finally:
        await station.async_close()


# ── 1940 status reports around the lock's answer ─────────────────────────────


class _Lock1940:
    """A 1940 lock behind ``station`` whose words the test sends: a command is only recorded."""

    def __init__(self, station: FakeStation, monkeypatch: pytest.MonkeyPatch) -> None:
        self.lock = FakeLock(serial=LOCK_1940, channel=1, user_id=SYNTHETIC.account_id)
        self._station = station
        self.asked: list[Mapping[str, Any]] = []
        monkeypatch.setattr(
            FakeLock, "_on_1940", lambda _l, _s, payload: self.asked.append(payload)
        )

    def result(self, code: int = 0) -> None:
        self._station.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 1940, "code": code})

    def _say(self, command: int, plain: bytes, time_value: int) -> None:
        body = cm2.seal_body(
            plain, cm2.time_key(self.lock.user_id, time_value), serial_iv(LOCK_1940)
        )
        frame = frames.cm2_frame(
            body,
            command=command,
            function_type=cm2.FUNCTION_TYPE,
            version=cm2.FRAME_VERSION,
            encrypted=True,
        )
        payload = {
            "dev_sn": LOCK_1940,
            "lock_payload": frame.hex(),
            "time": f"{time_value:08x}",
        }
        self._station.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 1940, "payload": payload})

    def status(self, state: int, code: int = 0) -> None:
        self._say(cm2.STATUS_COMMAND, bytes([code, 0xA1, 1, 90, 0xA2, 1, state]), int(NOW))

    def answer(self, code: int = 0) -> None:
        """Its answer to the last command sent."""
        self._say(cm2.COMMAND_ON_OFF, bytes([code, 0]), self.asked[-1]["time"])


@pytest.fixture
def told(fake: FakeStation, monkeypatch: pytest.MonkeyPatch, status_wait: None) -> _Lock1940:
    return _Lock1940(fake, monkeypatch)


async def _sent(
    station: Station, told: _Lock1940, action: LockAction = LockAction.LOCK
) -> asyncio.Task[LockState]:
    """A command that went out to the lock, which said nothing about it yet."""
    told.asked.clear()
    send = station.async_lock if action is LockAction.LOCK else station.async_unlock
    task = asyncio.create_task(send(LOCK_1940))
    await _until(lambda: bool(told.asked))
    return task


def _taken(station: Station) -> LockState | None:
    reading = station._locks.taken(LOCK_1940)
    return None if reading is None else reading.state


@pytest.mark.parametrize("result", [True, False], ids=["result-in", "result-lost"])
@pytest.mark.parametrize("first", ["status", "answer"])
@pytest.mark.parametrize(
    ("answer", "match"), [(1, "refused"), (48, "already_unlocked")], ids=["refused", "already"]
)
@pytest.mark.parametrize("status_code", [0, 9], ids=["state", "refusal"])
async def test_a_command_a_1940_lock_did_not_accept_is_refused_whatever_its_status_says(
    fake: FakeStation,
    told: _Lock1940,
    *,
    status_code: int,
    answer: int,
    match: str,
    first: str,
    result: bool,
) -> None:
    """The door is open and a late status says locked, or names a code: the lock's own answer
    is the command's error, in either order and also without the station's result."""
    station = await _hub(fake, _lock(LOCK_1940), told.lock)
    try:
        locking = await _sent(station, told)
        if result:
            told.result()
        if first == "status":
            told.status(4, status_code)
            told.answer(answer)
        else:
            told.answer(answer)
            told.status(4, status_code)
        with pytest.raises(CommandRejectedError, match=match) as raised:
            await _by_report(locking)
    finally:
        await station.async_close()
    assert raised.value.code == answer


@pytest.mark.parametrize("result", [True, False], ids=["result-in", "result-lost"])
async def test_a_1940_status_before_the_answer_confirms_once_the_lock_accepts(
    fake: FakeStation, told: _Lock1940, caplog: pytest.LogCaptureFixture, result: bool
) -> None:
    """The lock reports that it locked and then accepts the command: confirmed at the answer,
    with no further report, also when the station gives no result."""
    station = await _hub(fake, _lock(LOCK_1940), told.lock)
    events = _events(station)
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1940, timeout=1.2))
        await _until(lambda: bool(told.asked))
        if result:
            told.result()
        told.status(4)
        await _until(lambda: _state(station) is LockState.LOCKED)
        await asyncio.sleep(0.05)
        assert not locking.done()
        told.answer()
        assert await _by_report(locking) is LockState.LOCKED
        told.status(3)
        await _until(lambda: _state(station) is LockState.UNLOCKED)
    finally:
        await station.async_close()
    assert _lock_changes(events) == [
        (LockState.LOCKED, LockStateSource.LOCK, True),
        (LockState.LOCKED, LockStateSource.LOCK, False),
        (LockState.UNLOCKED, LockStateSource.LOCK, True),
    ]
    assert _status_lines(caplog) == [
        "the lock reported state 4 (code 0), before it accepted the command that waits",
        "the lock reported state 3 (code 0)",
    ]


@pytest.mark.parametrize(
    ("statuses", "error"),
    [
        ([(4, 9)], CommandRejectedError),
        ([(4, 0), (4, 9)], CommandRejectedError),
        ([(4, 9), (4, 0)], None),
        ([(5, 0)], LockNotMovedError),
    ],
    ids=["refusal", "state-then-refusal", "refusal-then-state", "stuck"],
)
async def test_the_last_1940_status_before_the_answer_counts_when_the_lock_accepts(
    fake: FakeStation,
    told: _Lock1940,
    statuses: list[tuple[int, int]],
    error: type[Exception] | None,
) -> None:
    station = await _hub(fake, _lock(LOCK_1940), told.lock)
    try:
        locking = await _sent(station, told)
        told.result()
        for state, code in statuses:
            told.status(state, code)
        await asyncio.sleep(0.1)
        assert not locking.done()
        told.answer()
        if error is None:
            assert await _by_report(locking) is LockState.LOCKED
        else:
            with pytest.raises(error) as raised:
                await _by_report(locking)
            assert error is not CommandRejectedError or raised.value.code == 9  # type: ignore[attr-defined]
    finally:
        await station.async_close()


@pytest.mark.parametrize("then", ["status", "push", "older-push"])
async def test_a_1940_status_the_lock_has_since_contradicted_confirms_nothing(
    fake: FakeStation, told: _Lock1940, then: str
) -> None:
    """Locked, then open again (or a push that may say so) before the answer: the accepted
    command waits for the next report."""
    station = await _hub(fake, _lock(LOCK_1940), told.lock)
    try:
        locking = await _sent(station, told)
        told.result()
        told.status(4)
        await _until(lambda: _state(station) is LockState.LOCKED)
        if then == "status":
            told.status(3)
        else:
            assert station.note_lock_push(_push_ms(station, 1 if then == "push" else -1)) is True
        await _until(lambda: _state(station) is LockState.UNLOCKED)
        told.answer()
        await _until(lambda: _state(station) is LockState.LOCKING)
        await asyncio.sleep(0.05)
        assert not locking.done()
        told.status(4)
        assert await _by_report(locking) is LockState.LOCKED
    finally:
        await station.async_close()


async def test_a_reading_in_doubt_when_the_1940_lock_accepts_confirms_nothing(
    fake: FakeStation, told: _Lock1940
) -> None:
    """The lock reports that it is locked; an unlock push dated before that is shown, and may
    be older: the accepted unlock waits for the next report."""
    told.lock.state_code = 4
    station = await _hub(fake, _lock(LOCK_1940), told.lock)
    try:
        unlocking = await _sent(station, told, LockAction.UNLOCK)
        told.result()
        told.status(4)
        await _until(
            lambda: _reading(station, LOCK_1940) == (LockState.LOCKED, LockStateSource.LOCK)
        )
        assert station.note_lock_push(_push_ms(station, 0)) is True
        assert _state(station) is LockState.UNLOCKED
        told.answer()
        await _until(lambda: _state(station) is LockState.UNLOCKING)
        await asyncio.sleep(0.05)
        assert not unlocking.done()
        told.status(3)
        assert await _by_report(unlocking) is LockState.UNLOCKED
    finally:
        await station.async_close()


@pytest.mark.parametrize("early", [None, (4, 9)], ids=["answer-first", "code-before"])
async def test_a_1940_lock_opened_right_after_its_already_locked_answer_reads_open(
    fake: FakeStation, told: _Lock1940, early: tuple[int, int] | None
) -> None:
    """The answer confirms the command; the status right behind it is the newer word."""
    station = await _hub(fake, _lock(LOCK_1940), told.lock)
    try:
        locking = await _sent(station, told)
        if early is not None:
            told.status(*early)
        told.answer(49)
        told.status(3)
        told.result()
        assert await _by_report(locking) is LockState.LOCKED
        await _until(lambda: _state(station) is LockState.UNLOCKED)
        await asyncio.sleep(0.05)
        assert _reading(station, LOCK_1940) == (LockState.UNLOCKED, LockStateSource.LOCK)
    finally:
        await station.async_close()


async def test_a_1940_status_and_no_answer_is_a_timeout(
    fake: FakeStation, told: _Lock1940, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lock_control_module, "LOCK_ANSWER_TIMEOUT", 0.3)
    station = await _hub(fake, _lock(LOCK_1940), told.lock)
    try:
        locking = await _sent(station, told)
        told.result()
        told.status(4)
        with pytest.raises(DeviceTimeoutError, match="no answer"):
            await _by_report(locking)
    finally:
        await station.async_close()


@pytest.mark.parametrize("status_code", [0, 9], ids=["state", "refusal"])
async def test_a_1940_status_before_a_frame_sent_again_is_not_about_it(
    fake: FakeStation, told: _Lock1940, status_code: int
) -> None:
    """The station refused the first frame for its sequence number: what the lock said until
    the second one goes out is from before the command it accepts."""
    station = await _hub(fake, _lock(LOCK_1940), told.lock)
    try:
        locking = await _sent(station, told)
        told.result(-151)
        told.status(4, status_code)
        report = {"dev_sn": LOCK_1940, "seq_num": 50, "bus_type": 2, "lock_cmd": cm2.COMMAND_ON_OFF}
        fake.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 1916, "payload": report})
        await _until(lambda: len(told.asked) == 2)
        told.result()
        told.answer()
        await _until(lambda: _state(station) is LockState.LOCKING)
        await asyncio.sleep(0.05)
        assert not locking.done()
        told.status(4)
        assert await _by_report(locking) is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.parametrize("status_code", [0, 9], ids=["state", "refusal"])
async def test_a_1940_status_before_the_send_decides_no_command(
    fake: FakeStation,
    told: _Lock1940,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    status_code: int,
) -> None:
    station = await _hub(fake, _lock(LOCK_1940), told.lock)
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    send = station.session.async_send_command
    waiting, go, seen = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def held(*args: Any, **kw: Any) -> Any:
        waiting.set()
        await go.wait()
        return await send(*args, **kw)

    monkeypatch.setattr(station.session, "async_send_command", held)
    station.session.add_notify_listener(lambda _obj, _cipher: seen.set())
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1940))
        await waiting.wait()
        seen.clear()
        told.status(4, status_code)
        await seen.wait()
        assert _status_lines(caplog) == [f"the lock reported state 4 (code {status_code})"]
        go.set()
        await _until(lambda: bool(told.asked))
        told.result()
        told.answer()
        await _until(lambda: _state(station) is LockState.LOCKING)
        await asyncio.sleep(0.05)
        assert not locking.done()
        told.status(4)
        assert await _by_report(locking) is LockState.LOCKED
    finally:
        await station.async_close()


@pytest.mark.parametrize("answer", [0, 1], ids=["accepted", "refused"])
async def test_a_1940_status_before_the_answer_ends_an_earlier_commands_hold(
    fake: FakeStation, told: _Lock1940, answer: int
) -> None:
    """A cancelled lock command still reads locking; the lock says it is open while the next
    command waits for its answer: it reads open at once, and stays so."""
    station = await _hub(fake, _lock(LOCK_1940), told.lock)
    try:
        first = await _sent(station, told)
        told.result()
        told.answer()
        await _until(lambda: _state(station) is LockState.LOCKING)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        assert _state(station) is LockState.LOCKING
        unlocking = await _sent(station, told, LockAction.UNLOCK)
        told.result()
        told.status(3)
        await _until(lambda: _state(station) is LockState.UNLOCKED)
        assert station._locks._hold_expiry == {}
        told.answer(answer)
        if answer == 0:
            assert await _by_report(unlocking) is LockState.UNLOCKED
        else:
            with pytest.raises(CommandRejectedError):
                await _by_report(unlocking)
        assert _state(station) is _taken(station) is LockState.UNLOCKED
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
async def test_a_1911_lock_opened_right_after_its_already_locked_answer_reads_open(
    fake: FakeStation,
) -> None:
    """The answer counts as it arrives, before the station's result: the status is newer."""
    lock = _status_1911(answer=False, state_code=4)
    station = await _hub(fake, _ble_lock(), lock)
    send = station.session.async_send_command
    go = asyncio.Event()

    async def held(*args: Any, **kw: Any) -> Any:
        outcome = await send(*args, **kw)
        await go.wait()
        return outcome

    station.session.async_send_command = held  # type: ignore[method-assign]
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1911))
        await _until(lambda: bool(lock.received))
        answer = lock.status_1911_payload(b"\x51") | {"lock_cmd": ble.LOCK_CMD_ON_OFF}
        fake.send_json(
            FrameType.NOTIFY_PAYLOAD,
            {"cmd": ble.COMMAND_1911, "payload": answer},
            device_channel=lock.channel,
        )
        lock.state_code = 3
        lock.send_status_1911(fake)
        await _until(
            lambda: _reading(station, LOCK_1911) == (LockState.UNLOCKED, LockStateSource.LOCK)
        )
        go.set()
        assert await _by_report(locking) is LockState.LOCKED
        assert _reading(station, LOCK_1911) == (LockState.UNLOCKED, LockStateSource.LOCK)
    finally:
        await station.async_close()


async def test_a_1940_status_refusal_before_the_answer_names_its_command(
    fake: FakeStation, told: _Lock1940
) -> None:
    station = await _hub(fake, _lock(LOCK_1940), told.lock)
    try:
        locking = await _sent(station, told)
        told.result()
        told.status(4, 9)
        told.answer()
        with pytest.raises(CommandRejectedError) as raised:
            await _by_report(locking)
        assert (raised.value.command, raised.value.code) == (cm2.P2P_COMMAND, 9)
    finally:
        await station.async_close()


@pytest.mark.usefixtures("status_wait")
async def test_a_failed_pass_from_before_the_send_ends_no_1911_command(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The station's 1918 about an earlier frame: the command goes out and is confirmed."""
    caplog.set_level("DEBUG", logger=lock_control_module.__name__)
    station = await _hub(fake, _ble_lock(), _fake_1911())
    send = station.session.async_send_command

    async def after_1918(*args: Any, **kw: Any) -> Any:
        notify = {"cmd": 1918, "payload": {"err": 1, "lock_cmd": ble.LOCK_CMD_ON_OFF}}
        fake.send_json(FrameType.NOTIFY_PAYLOAD, notify, device_channel=1)
        await _until(lambda: "notify 1918" in caplog.text)
        return await send(*args, **kw)

    monkeypatch.setattr(station.session, "async_send_command", after_1918)
    try:
        assert await station.async_lock(LOCK_1911) is LockState.LOCKED
    finally:
        await station.async_close()


async def test_an_answer_from_before_the_send_decides_no_command(
    fake: FakeStation, told: _Lock1940, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A late "already locked" to an earlier command, the lock opens, the frame goes out."""
    station = await _hub(fake, _lock(LOCK_1940), told.lock)
    send = station.session.async_send_command
    waiting, go = asyncio.Event(), asyncio.Event()

    async def held(*args: Any, **kw: Any) -> Any:
        waiting.set()
        await go.wait()
        return await send(*args, **kw)

    monkeypatch.setattr(station.session, "async_send_command", held)
    try:
        locking = asyncio.create_task(station.async_lock(LOCK_1940))
        await waiting.wait()
        pending = station._lock_control._pending[LOCK_1940]
        # An answer on the HKDF form names no request.
        pending.sent.read = lambda _a: LockReply(49, LockResult.ALREADY_LOCKED)
        told._say(cm2.COMMAND_ON_OFF, bytes([49, 0]), int(NOW))
        told.status(3)
        opened = (LockState.UNLOCKED, LockStateSource.LOCK)
        await _until(lambda: _reading(station, LOCK_1940) == opened)
        go.set()
        await _until(lambda: bool(told.asked))
        told.result()
        await asyncio.sleep(0.2)
        assert _state(station) is LockState.UNLOCKED
        assert not locking.done()
        locking.cancel()
    finally:
        await station.async_close()


async def test_an_answer_to_the_first_frame_counts_while_the_second_waits_to_go_out(
    fake: FakeStation, told: _Lock1940, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lock's "already locked" to the first frame is its only word."""
    monkeypatch.setattr(cm2, "lock_time", lambda _now, _noise: int(NOW))
    station = await _hub(fake, _lock(LOCK_1940), told.lock)
    send = station.session.async_send_command
    again = asyncio.Event()

    async def second_held(*args: Any, **kw: Any) -> Any:
        if told.asked:
            again.set()
            await asyncio.Event().wait()
        return await send(*args, **kw)

    monkeypatch.setattr(station.session, "async_send_command", second_held)
    try:
        locking = await _sent(station, told)
        told.result()
        report = {"dev_sn": LOCK_1940, "seq_num": 50, "bus_type": 2, "lock_cmd": cm2.COMMAND_ON_OFF}
        fake.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 1916, "payload": report})
        async with asyncio.timeout(1):
            await again.wait()
        told.answer(49)
        assert await _by_report(locking) is LockState.LOCKED
    finally:
        await station.async_close()
