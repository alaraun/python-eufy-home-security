"""The managed accessory alarm (Station.async_start_managed_alarm) against the fake station."""

from __future__ import annotations

import asyncio
import dataclasses
import gc
import logging
import math
import time
from collections.abc import AsyncIterator, Callable, Coroutine
from typing import Any

import pytest

from eufy_home_security import station as station_module
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices.device_alarm import DeviceAlarm
from eufy_home_security.events import (
    ConnectionChanged,
    DeviceAlarmChanged,
    DisconnectCause,
    Event,
    EventBus,
    ManagedAlarmChanged,
    ManagedAlarmEnd,
)
from eufy_home_security.exceptions import (
    CommandNotAppliedError,
    CommandRejectedError,
    DeviceTimeoutError,
    EufySecurityError,
    ManagedAlarmActiveError,
    ManagedAlarmEndedError,
    StationUnreachableError,
    UnsupportedError,
)
from eufy_home_security.p2p import session as session_module
from eufy_home_security.p2p.session import CommandOutcome, P2PCredentials, StationSession
from eufy_home_security.rtc._tasks import run_to_end
from eufy_home_security.station import ManagedAlarm, Station
from eufy_home_security.station.managed_alarm import ManagedAlarms
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import FakeStation
from tests.awaited_close import WAYS, Close

HUB = CloudDevice(
    device_sn=SYNTHETIC.station_sn,
    device_type=18,
    name="Home Base",
    p2p_did=SYNTHETIC.did,
    main_sw_version="3.8.7.4",
)
CHANNEL = 3
SIREN = CloudDevice(
    device_sn=SYNTHETIC.camera_sn,
    device_type=19,
    name="Siren",
    station_sn=SYNTHETIC.station_sn,
    channel=CHANNEL,
    raw={"device_new_pn": "T8970"},
)
SN = SIREN.device_sn
OTHER_SN = SN[:-1] + "1"
MIN_INTERVAL_S = station_module.MANAGED_ALARM_MIN_INTERVAL_S
INTERVAL = 0.1
"""The spacing the tests run at (:func:`short_bounds` lowers the minimum)."""
# One start, then the final stop: a duration under the interval, wide enough that the first
# start's round trip on a loaded worker still lands inside it.
ONE_START_DURATION, ONE_START_INTERVAL = 3 * INTERVAL, 4 * INTERVAL
# The spacing of the run tests that count starts: each start's round trip on a loaded
# worker must land before the next slot.
SLOT = 4 * INTERVAL


@pytest.fixture(autouse=True)
def short_bounds(monkeypatch: pytest.MonkeyPatch) -> None:
    """Spacing down to 0.01 s, so a run takes a fraction of a second."""
    monkeypatch.setattr(station_module, "MANAGED_ALARM_MIN_INTERVAL_S", 0.01)
    for name in ("COMMAND_RESULT_TIMEOUT", "COMMAND_TIMEOUT", "TONE_CONFIRM_TIMEOUT"):
        monkeypatch.setattr(session_module, name, 0.3)


@pytest.fixture
async def fake() -> AsyncIterator[FakeStation]:
    station = FakeStation()
    station.alarm_test_end = 0.06  # the test ends before the next start, as on the T8970
    await station.start()
    yield station
    station.stop()


def _station(fake: FakeStation, device: CloudDevice = SIREN) -> Station:
    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(HUB.device_sn, credentials, host="127.0.0.1", port=fake.discovery_port)
    return Station(HUB, session, sub_devices=[device])


@pytest.fixture
async def siren(fake: FakeStation) -> AsyncIterator[Station]:
    st = _station(fake)
    yield st
    await st.async_close()
    assert st._managed.task is None


def _cmds(fake: FakeStation) -> list[int]:
    return [obj["cmd"] for obj in fake.received]


def _managed(events: list[Event]) -> list[tuple[bool, ManagedAlarmEnd | None]]:
    return [(e.on, e.reason) for e in events if isinstance(e, ManagedAlarmChanged)]


def _changes(station: Station) -> list[Event]:
    events: list[Event] = []
    station.subscribe(events.append)
    return events


async def _until(predicate: Callable[[], bool], within: float = 3.0) -> None:
    async with asyncio.timeout(within):
        while not predicate():
            await asyncio.sleep(0.01)


async def _ended(station: Station) -> None:
    await _until(lambda: station.managed_alarm is None and station._managed.task is None)


# ── bounds ────────────────────────────────────────────────────────────────────


def test_the_bounds_keep_the_spacing_inside_one_alarm_test() -> None:
    """Default 3 s, minimum 1.5 s, at most the alarm test's own expiry; a run lasts at most
    three minutes."""
    assert station_module.MANAGED_ALARM_INTERVAL_S == 3.0
    assert MIN_INTERVAL_S == 1.5
    assert (
        MIN_INTERVAL_S
        < station_module.MANAGED_ALARM_INTERVAL_S
        < station_module.MANAGED_ALARM_MAX_INTERVAL_S
        <= station_module.ALARM_TEST_EXPIRY_S
    )
    assert station_module.MANAGED_ALARM_MAX_DURATION_S == 180.0


@pytest.mark.parametrize("duration", [0, -1.0, math.nan, math.inf, 180.01, True, "5"], ids=repr)
async def test_a_duration_out_of_bounds_is_refused_before_sending(
    siren: Station, fake: FakeStation, duration: Any
) -> None:
    with pytest.raises(ValueError, match="duration"):
        await siren.async_start_managed_alarm(SN, duration)
    assert fake.received == []
    assert siren.managed_alarm is None


@pytest.mark.parametrize("interval", [0.009, 10.01, math.nan, True], ids=repr)
async def test_a_spacing_out_of_bounds_is_refused_before_sending(
    siren: Station, fake: FakeStation, interval: Any
) -> None:
    with pytest.raises(ValueError, match="interval"):
        await siren.async_start_managed_alarm(SN, 1.0, interval=interval)
    assert fake.received == []


async def test_the_bounds_themselves_are_accepted(siren: Station, fake: FakeStation) -> None:
    """The longest duration with the shortest spacing, and the longest spacing."""
    for interval in (0.01, station_module.MANAGED_ALARM_MAX_INTERVAL_S):
        await siren.async_start_managed_alarm(
            SN, station_module.MANAGED_ALARM_MAX_DURATION_S, interval=interval
        )
        assert await siren.async_stop_managed_alarm(SN) is CommandOutcome.DELIVERED
    assert _cmds(fake) == [1826, 1871, 1826, 1871]


async def test_the_default_spacing_is_three_seconds(siren: Station) -> None:
    state = await siren.async_start_managed_alarm(SN, 10)
    assert state.interval == 3.0
    await siren.async_stop_managed_alarm(SN)


# ── which devices ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("pn", ["T8160", "T8113"])
async def test_a_device_without_an_alarm_test_is_refused(fake: FakeStation, pn: str) -> None:
    """A camera's own alarm is no alarm test: refused before anything is sent."""
    st = _station(fake, dataclasses.replace(SIREN, raw={"device_new_pn": pn}))
    try:
        assert not st.device_alarm_test(SN)
        with pytest.raises(UnsupportedError, match="alarm test"):
            await st.async_start_managed_alarm(SN, 1.0)
    finally:
        await st.async_close()
    assert fake.received == []


async def test_a_device_not_paired_here_is_refused(siren: Station, fake: FakeStation) -> None:
    with pytest.raises(UnsupportedError):
        await siren.async_start_managed_alarm(OTHER_SN, 1.0)
    assert fake.received == []


async def test_a_sensor_with_its_own_stop_command_takes_it(fake: FakeStation) -> None:
    """A T90G0 (alarm test 1826, stop 61017): offered by the same data rule, stopped with
    its own command."""
    st = _station(fake, dataclasses.replace(SIREN, raw={"device_new_pn": "T90G0"}))
    try:
        await st.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
        assert await st.async_stop_managed_alarm(SN) is CommandOutcome.DELIVERED
    finally:
        await st.async_close()
    assert _cmds(fake) == [1826, 61017]


# ── a run ─────────────────────────────────────────────────────────────────────


async def test_the_alarm_test_repeats_at_its_spacing_and_ends_with_one_stop(
    siren: Station, fake: FakeStation
) -> None:
    """Starts at 0, 1 and 2 spacings of a 2.5-spacing run, then exactly one stop at its
    end; the app's bodies on the siren's channel and no other command (no mode change).
    The managed state stays on while each test ends on its own, which the device's alarm
    state reports test by test."""
    events = _changes(siren)
    loop = asyncio.get_running_loop()
    begun = loop.time()
    state = await siren.async_start_managed_alarm(SN, 2.5 * SLOT, interval=SLOT)
    assert state == siren.managed_alarm
    assert (state.device_sn, state.duration, state.interval) == (SN, 2.5 * SLOT, SLOT)
    assert (state.ends_at - state.started_at).total_seconds() == pytest.approx(2.5 * SLOT)
    await _until(lambda: CHANNEL in fake.alarm_test_ended)
    assert siren.managed_alarm == state
    await _ended(siren)
    assert loop.time() - begun >= 2.5 * SLOT  # the stop waits for the end
    assert _cmds(fake) == [1826, 1826, 1826, 1871]
    assert {obj["mChannel"] for obj in fake.received} == {CHANNEL}
    assert set(fake.received_header_channels) == {CHANNEL}
    assert _managed(events) == [(True, None), (False, ManagedAlarmEnd.DURATION)]
    native = [e.on for e in events if isinstance(e, DeviceAlarmChanged)]
    assert native.count(True) == 3
    off = next(e for e in events if isinstance(e, ManagedAlarmChanged) and not e.on)
    assert (off.station_sn, off.device_sn, off.error) == (HUB.device_sn, SN, None)


async def test_the_starts_follow_the_clock_not_the_receipts(
    siren: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each start takes 0.4 spacings to complete: still one start per spacing from the
    first, none moved later by the wait before."""
    trigger = siren._alarms.trigger_device_alarm

    async def slow(*args: Any, **kwargs: Any) -> CommandOutcome:
        outcome = await trigger(*args, **kwargs)
        await asyncio.sleep(0.4 * SLOT)
        return outcome

    monkeypatch.setattr(siren._alarms, "trigger_device_alarm", slow)
    await siren.async_start_managed_alarm(SN, 3.5 * SLOT, interval=SLOT)
    await _ended(siren)
    assert _cmds(fake) == [1826, 1826, 1826, 1826, 1871]


async def test_no_start_is_due_at_the_end(siren: Station, fake: FakeStation) -> None:
    """A duration of exactly two spacings: starts at 0 and 1 spacing, the stop at 2."""
    exact = 0.5  # a binary fraction: begin + 2 * spacing equals the end exactly
    await siren.async_start_managed_alarm(SN, 2 * exact, interval=exact)
    await _ended(siren)
    assert _cmds(fake) == [1826, 1826, 1871]


async def test_a_second_managed_alarm_on_the_station_is_refused(
    fake: FakeStation,
) -> None:
    """One managed alarm per station: a second start, for the same or another device,
    raises and sends nothing; the first runs on."""
    other = dataclasses.replace(SIREN, device_sn=OTHER_SN, channel=CHANNEL + 1)
    st = _station(fake)
    st.update_sub_devices([SIREN, other])
    try:
        first = await st.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
        for device_sn in (SN, other.device_sn):
            with pytest.raises(ManagedAlarmActiveError) as err:
                await st.async_start_managed_alarm(device_sn, 1.0, interval=INTERVAL)
            assert err.value.device_sn == SN
        assert st.managed_alarm == first
        assert _cmds(fake) == [1826]
        assert await st.async_stop_managed_alarm(other.device_sn) is None
        assert st.managed_alarm == first
        assert await st.async_stop_device_alarm(other.device_sn) is CommandOutcome.DELIVERED
        assert st.managed_alarm == first
        assert [o["mChannel"] for o in fake.received if o["cmd"] == 1871] == [CHANNEL + 1]
    finally:
        await st.async_close()


# ── stopping ──────────────────────────────────────────────────────────────────


async def test_a_stop_ends_the_run_with_exactly_one_stop(siren: Station, fake: FakeStation) -> None:
    events = _changes(siren)
    await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    assert await siren.async_stop_managed_alarm(SN) is CommandOutcome.DELIVERED
    assert siren.managed_alarm is None
    assert siren._managed.task is None
    await asyncio.sleep(3 * INTERVAL)
    assert _cmds(fake) == [1826, 1871]
    assert _managed(events) == [(True, None), (False, ManagedAlarmEnd.STOPPED)]


async def test_a_stop_without_a_run_sends_nothing(siren: Station, fake: FakeStation) -> None:
    assert await siren.async_stop_managed_alarm(SN) is None
    assert fake.received == []


async def test_a_stop_during_a_start_abandons_it_and_sends_one_stop(
    siren: Station, fake: FakeStation
) -> None:
    """A start waiting for its receipt is given up; the stop is the only command after it."""
    fake.alarm_test_end = None  # no off frame racing the stop's receipt
    events = _changes(siren)
    await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    fake.unanswered_commands = {1826}
    await _until(lambda: _cmds(fake) == [1826, 1826])
    assert await siren.async_stop_managed_alarm(SN) is CommandOutcome.DELIVERED
    assert _cmds(fake) == [1826, 1826, 1871]
    assert _managed(events)[-1] == (False, ManagedAlarmEnd.STOPPED)


@pytest.mark.parametrize("alarm", [None, DeviceAlarm.SOUND])
async def test_the_devices_own_stop_ends_the_run_too(
    siren: Station, fake: FakeStation, alarm: DeviceAlarm | None
) -> None:
    """The native stop on the device of a run, with its choice, ends the run first: one
    stop, no restart."""
    events = _changes(siren)
    await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    assert await siren.async_stop_device_alarm(SN, alarm) is CommandOutcome.DELIVERED
    assert siren.managed_alarm is None
    await asyncio.sleep(3 * INTERVAL)
    assert _cmds(fake) == [1826, 1871]
    assert _managed(events)[-1] == (False, ManagedAlarmEnd.STOPPED)


async def test_a_failing_stop_still_ends_the_run(siren: Station, fake: FakeStation) -> None:
    """The stop is refused: the call raises its error, the run has ended all the same."""
    events = _changes(siren)
    await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    fake.refused_commands[1871] = -1
    with pytest.raises(CommandRejectedError):
        await siren.async_stop_managed_alarm(SN)
    assert siren.managed_alarm is None
    await asyncio.sleep(2 * INTERVAL)
    assert _cmds(fake) == [1826, 1871]
    (off,) = [e for e in events if isinstance(e, ManagedAlarmChanged) and not e.on]
    assert off.reason is ManagedAlarmEnd.STOPPED
    assert isinstance(off.error, CommandRejectedError)


async def test_a_cancelled_stop_call_still_sends_its_stop(
    siren: Station, fake: FakeStation
) -> None:
    await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    call = asyncio.create_task(siren.async_stop_managed_alarm(SN))
    await asyncio.sleep(0)
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call
    await _ended(siren)
    assert _cmds(fake) == [1826, 1871]


async def test_a_stop_during_the_final_stop_waits_for_it(siren: Station, fake: FakeStation) -> None:
    """The run's duration ended and its stop waits for a receipt: a stop call sends no
    second stop, gives that stop's result, and the end stays the duration's."""
    events = _changes(siren)
    fake.alarm_test_end = None  # no off frame to confirm the stop
    fake.unanswered_commands = {1871}
    await siren.async_start_managed_alarm(SN, ONE_START_DURATION, interval=ONE_START_INTERVAL)
    await _until(lambda: 1871 in _cmds(fake))
    with pytest.raises(CommandNotAppliedError):
        await siren.async_stop_managed_alarm(SN)
    assert _cmds(fake) == [1826, 1871]
    assert _managed(events)[-1] == (False, ManagedAlarmEnd.DURATION)


async def test_closing_during_the_final_stop_gives_it_up(siren: Station, fake: FakeStation) -> None:
    fake.alarm_test_end = None
    fake.unanswered_commands = {1871}
    await siren.async_start_managed_alarm(SN, ONE_START_DURATION, interval=ONE_START_INTERVAL)
    await _until(lambda: 1871 in _cmds(fake))
    async with asyncio.timeout(0.2):  # the stop's own wait is 0.3 s
        await siren.async_close()
    assert siren.managed_alarm is None


# ── failures ──────────────────────────────────────────────────────────────────


async def test_a_lost_connection_during_the_first_start_raises(
    siren: Station, fake: FakeStation
) -> None:
    fake.unanswered_commands = {1826}
    call = asyncio.create_task(siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL))
    await _until(lambda: _cmds(fake) == [1826])
    siren.session._bus.emit(
        ConnectionChanged(
            station_sn=HUB.device_sn, connected=False, cause=DisconnectCause.UNREACHABLE
        )
    )
    with pytest.raises(StationUnreachableError):
        await call
    assert _cmds(fake) == [1826, 1871]
    assert siren.managed_alarm is None


async def test_an_unexpected_error_of_the_first_start_is_raised(
    siren: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def boom(*_: Any, **__: Any) -> CommandOutcome:
        raise RuntimeError("boom")

    events = _changes(siren)
    monkeypatch.setattr(siren._alarms, "trigger_device_alarm", boom)
    with pytest.raises(RuntimeError, match="boom"):
        await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    assert _cmds(fake) == [1871]
    assert siren.managed_alarm is None
    assert _managed(events) == []


async def test_a_refused_first_start_raises_and_tries_one_stop(
    siren: Station, fake: FakeStation
) -> None:
    """No run starts: the error is raised, one stop is tried, no managed event, and a
    later start is possible."""
    events = _changes(siren)
    fake.refused_commands[1826] = -1
    with pytest.raises(CommandRejectedError):
        await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    assert siren.managed_alarm is None
    assert siren._managed.task is None
    await asyncio.sleep(2 * INTERVAL)
    assert _cmds(fake) == [1826, 1871]
    assert _managed(events) == []
    del fake.refused_commands[1826]
    await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    await siren.async_stop_managed_alarm(SN)


@pytest.mark.parametrize("stop", ["taken", "refused"])
@pytest.mark.parametrize("cause", ["refused", "no receipt"])
async def test_a_failed_start_ends_the_run(
    siren: Station, fake: FakeStation, caplog: pytest.LogCaptureFixture, cause: str, stop: str
) -> None:
    """The second start fails: no further start, one stop tried, the run off as FAILED
    with the start's error, also when that stop fails too (its error only logged)."""
    fake.alarm_test_end = None  # no off frame confirming the stop before its refusal
    events = _changes(siren)
    if stop == "refused":
        fake.refused_commands[1871] = -2
    await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    if cause == "refused":
        fake.refused_commands[1826] = -1
    else:
        fake.unanswered_commands = {1826}
    await _ended(siren)
    await asyncio.sleep(2 * INTERVAL)
    assert _cmds(fake) == [1826, 1826, 1871]
    (off,) = [e for e in events if isinstance(e, ManagedAlarmChanged) and not e.on]
    assert off.reason is ManagedAlarmEnd.FAILED
    error = CommandRejectedError if cause == "refused" else CommandNotAppliedError
    assert isinstance(off.error, error)
    assert isinstance(off.error, CommandRejectedError | CommandNotAppliedError)
    assert off.error.command == 1826
    failed = [
        r
        for r in caplog.records
        if r.name == "eufy_home_security.station.managed_alarm" and "stop for" in r.getMessage()
    ]
    assert len(failed) == (stop == "refused")


async def test_a_lost_connection_ends_the_run_and_nothing_resumes(
    siren: Station, fake: FakeStation
) -> None:
    """The session reports itself down: the run ends at once as FAILED, one stop is
    tried, and no start follows, also once the session is back."""
    events = _changes(siren)
    await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    siren.session._bus.emit(
        ConnectionChanged(
            station_sn=HUB.device_sn, connected=False, cause=DisconnectCause.UNREACHABLE
        )
    )
    await _ended(siren)
    await asyncio.sleep(3 * INTERVAL)
    assert _cmds(fake) == [1826, 1871]
    (off,) = [e for e in events if isinstance(e, ManagedAlarmChanged) and not e.on]
    assert off.reason is ManagedAlarmEnd.FAILED
    assert isinstance(off.error, StationUnreachableError)


@pytest.mark.parametrize("stop", ["taken", "refused"])
async def test_a_lost_connection_reports_the_sessions_error(
    siren: Station, fake: FakeStation, stop: str
) -> None:
    """The off event carries the session's error, also when the final stop fails."""
    events = _changes(siren)
    if stop == "refused":
        fake.refused_commands[1871] = -2
    await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    error = DeviceTimeoutError("down")
    siren.session._bus.emit(
        ConnectionChanged(
            station_sn=HUB.device_sn,
            connected=False,
            cause=DisconnectCause.STATION_CLOSED,
            error=error,
        )
    )
    await _ended(siren)
    (off,) = [e for e in events if isinstance(e, ManagedAlarmChanged) and not e.on]
    assert off.error is error


async def test_a_connection_report_without_a_run_changes_nothing(siren: Station) -> None:
    siren.session._bus.emit(ConnectionChanged(station_sn=HUB.device_sn, connected=True))
    siren.session._bus.emit(
        ConnectionChanged(
            station_sn=HUB.device_sn, connected=False, cause=DisconnectCause.UNREACHABLE
        )
    )
    assert siren.managed_alarm is None


async def test_a_connected_report_leaves_the_run(siren: Station, fake: FakeStation) -> None:
    await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    siren.session._bus.emit(ConnectionChanged(station_sn=HUB.device_sn, connected=True))
    await _until(lambda: _cmds(fake).count(1826) == 2)
    assert siren.managed_alarm is not None
    await siren.async_stop_managed_alarm(SN)


# ── ended before the first start was taken ────────────────────────────────────


@pytest.mark.parametrize("how", ["lost", "stop", "close"])
async def test_an_end_queued_before_the_runs_first_step_answers_the_start_call(
    siren: Station, fake: FakeStation, how: str
) -> None:
    """A loss report, a stop or the station's close already queued when the start call
    begins: the call raises at once, nothing stays registered, no event comes, and the
    one stop goes out (none on close)."""
    events = _changes(siren)
    loop = asyncio.get_running_loop()
    calls: list[asyncio.Task[Any]] = []

    def end() -> None:
        if how == "lost":
            siren.session._bus.emit(
                ConnectionChanged(
                    station_sn=HUB.device_sn, connected=False, cause=DisconnectCause.UNREACHABLE
                )
            )
            return
        call = siren.async_stop_managed_alarm(SN) if how == "stop" else siren.async_close()
        calls.append(asyncio.Task(call, loop=loop, eager_start=True))

    loop.call_soon(end)
    error = StationUnreachableError if how == "lost" else ManagedAlarmEndedError
    async with asyncio.timeout(3):
        with pytest.raises(error) as err:
            await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
        results = await asyncio.gather(*calls)
    assert siren.managed_alarm is None
    assert siren._managed.task is None
    assert _managed(events) == []
    assert _cmds(fake) == ([] if how == "close" else [1871])
    if how == "stop":
        assert results == [CommandOutcome.DELIVERED]
    if isinstance(err.value, ManagedAlarmEndedError):
        reason = ManagedAlarmEnd.STOPPED if how == "stop" else ManagedAlarmEnd.CLOSED
        assert (err.value.reason, err.value.device_sn) == (reason, SN)


@pytest.mark.parametrize("how", ["stop", "close"])
async def test_a_stop_or_close_during_the_first_start_fails_the_start_call(
    siren: Station, fake: FakeStation, how: str
) -> None:
    """The first start waits for its receipt when a stop or the station's close ends the
    run: the start call raises with the reason, no event comes, and the stop goes out
    only for the stop."""
    events = _changes(siren)
    fake.unanswered_commands = {1826}
    call = asyncio.create_task(siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL))
    await _until(lambda: _cmds(fake) == [1826])
    if how == "stop":
        assert await siren.async_stop_managed_alarm(SN) is CommandOutcome.DELIVERED
    else:
        await siren.async_close()
    with pytest.raises(ManagedAlarmEndedError) as err:
        await call
    reason = ManagedAlarmEnd.STOPPED if how == "stop" else ManagedAlarmEnd.CLOSED
    assert (err.value.reason, err.value.device_sn) == (reason, SN)
    assert _cmds(fake) == ([1826, 1871] if how == "stop" else [1826])
    assert siren.managed_alarm is None
    assert _managed(events) == []


async def test_the_end_during_the_first_start_fails_the_start_call(
    siren: Station, fake: FakeStation
) -> None:
    """The duration ends while the first start waits for its receipt: that wait is given
    up at the end, the stop follows, and the start call raises with the reason."""
    events = _changes(siren)
    fake.unanswered_commands = {1826}
    loop = asyncio.get_running_loop()
    begun = loop.time()
    with pytest.raises(ManagedAlarmEndedError) as err:
        await siren.async_start_managed_alarm(SN, INTERVAL, interval=INTERVAL)
    assert loop.time() - begun < 0.25  # the receipt wait is 0.3 s
    assert err.value.reason is ManagedAlarmEnd.DURATION
    assert _cmds(fake) == [1826, 1871]
    assert _managed(events) == []


async def test_closing_during_the_devices_own_stop_sends_no_second_stop(
    siren: Station, fake: FakeStation
) -> None:
    """The device's own stop ends a run and its stop waits for a receipt when the station
    closes: the call raises that the station closed, no second stop is sent, and the off
    event carries that error."""
    events = _changes(siren)
    fake.alarm_test_end = None
    await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    fake.unanswered_commands = {1871}
    call = asyncio.create_task(siren.async_stop_device_alarm(SN))
    await _until(lambda: 1871 in _cmds(fake))
    await siren.async_close()
    with pytest.raises(StationUnreachableError, match="managed alarm") as err:
        await call
    assert err.value.device_sn == SN
    assert _cmds(fake) == [1826, 1871]
    (off,) = [e for e in events if isinstance(e, ManagedAlarmChanged) and not e.on]
    assert off.reason is ManagedAlarmEnd.STOPPED
    assert off.error is err.value


# ── lifetime ──────────────────────────────────────────────────────────────────


async def test_closing_the_station_ends_the_run_without_a_command(fake: FakeStation) -> None:
    st = _station(fake)
    events = _changes(st)
    await st.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    task = st._managed.task
    assert task is not None
    await st.async_close()
    assert task.done()
    assert st._managed.task is None
    assert st.managed_alarm is None
    await asyncio.sleep(2 * INTERVAL)
    assert _cmds(fake) == [1826]
    assert _managed(events) == [(True, None), (False, ManagedAlarmEnd.CLOSED)]


async def test_a_run_cancelled_from_outside_ends_without_a_command(
    siren: Station, fake: FakeStation
) -> None:
    """The task itself cancelled (not through the station): it ends cancelled, as closed."""
    events = _changes(siren)
    await siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)
    task = siren._managed.task
    assert task is not None
    task.cancel()
    await asyncio.wait({task})
    assert task.cancelled()
    assert siren.managed_alarm is None
    assert _cmds(fake) == [1826]
    assert _managed(events)[-1] == (False, ManagedAlarmEnd.CLOSED)


async def test_a_cancelled_start_call_ends_the_run(
    siren: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The caller gives up before the first start's result: the run ends, with one stop,
    no further start and no managed event, though that start is taken."""
    events = _changes(siren)
    trigger = siren._alarms.trigger_device_alarm
    held = asyncio.Event()

    async def slow(*args: Any, **kwargs: Any) -> CommandOutcome:
        outcome = await trigger(*args, **kwargs)
        held.set()
        await asyncio.sleep(INTERVAL)
        return outcome

    monkeypatch.setattr(siren._alarms, "trigger_device_alarm", slow)
    loop = asyncio.get_running_loop()
    unhandled: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _loop, context: unhandled.append(context))
    try:
        call = asyncio.create_task(siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL))
        async with asyncio.timeout(3):
            await held.wait()
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call
        await _ended(siren)
        await asyncio.sleep(2 * INTERVAL)
        gc.collect()
    finally:
        loop.set_exception_handler(None)
    assert _cmds(fake) == [1826, 1871]
    assert _managed(events) == []
    assert unhandled == []  # the start call's answer is not left unretrieved


async def test_a_start_call_cancelled_after_the_on_event_ends_the_run_as_stopped(
    siren: Station, fake: FakeStation
) -> None:
    """The caller gives up between the on event and its own return: the run ends with
    one stop and is announced off as stopped."""
    events = _changes(siren)
    calls: list[asyncio.Task[ManagedAlarm]] = []

    def give_up(event: Event) -> None:
        if isinstance(event, ManagedAlarmChanged) and event.on:
            calls[0].cancel()

    siren.subscribe(give_up)
    calls.append(asyncio.create_task(siren.async_start_managed_alarm(SN, 1.0, interval=INTERVAL)))
    with pytest.raises(asyncio.CancelledError):
        await calls[0]
    await _ended(siren)
    assert _cmds(fake) == [1826, 1871]
    assert _managed(events) == [(True, None), (False, ManagedAlarmEnd.STOPPED)]


async def test_the_state_snapshot_is_frozen() -> None:
    assert dataclasses.is_dataclass(ManagedAlarm)
    assert ManagedAlarm.__dataclass_params__.frozen  # type: ignore[attr-defined]


# ── the schedule and races, against scripted requests ─────────────────────────


class _Owner:
    """The station members a :class:`ManagedAlarms` reads."""

    def __init__(self) -> None:
        self._bus = EventBus()
        self._log_name = "station"
        self.events: list[Event] = []
        self._bus.subscribe(self.events.append)

    @property
    def serial(self) -> str:
        return HUB.device_sn


class _Requests:
    """Scripted alarm test requests: start ``n`` takes ``start_takes[n]`` seconds (none
    once they run out), then calls ``during_starts[n]`` and raises ``start_errors[n]``
    when set; each request's send time on the loop's clock, the requests answered, and
    the most requests in flight at once."""

    def __init__(self, *start_takes: float) -> None:
        self.start_takes = list(start_takes)
        self.start_errors: list[EufySecurityError | None] = []
        self.during_starts: list[Callable[[], None] | None] = []
        self.stop_hold: asyncio.Event | None = None
        self.sent: list[tuple[str, float]] = []
        self.answered: list[str] = []
        self.in_flight = 0
        self.most_in_flight = 0

    async def _request(self, kind: str, take: float, hold: asyncio.Event | None) -> None:
        self.sent.append((kind, asyncio.get_running_loop().time()))
        self.in_flight += 1
        self.most_in_flight = max(self.most_in_flight, self.in_flight)
        try:
            await asyncio.sleep(take)
            if hold is not None:
                await hold.wait()
        finally:
            self.in_flight -= 1
        self.answered.append(kind)

    async def trigger_device_alarm(self, device_sn: str) -> CommandOutcome:
        take = self.start_takes.pop(0) if self.start_takes else 0.0
        error = self.start_errors.pop(0) if self.start_errors else None
        during = self.during_starts.pop(0) if self.during_starts else None
        await self._request("start", take, None)
        if during is not None:
            during()
        if error is not None:
            raise error
        return CommandOutcome.DELIVERED

    async def stop_device_alarm(self, device_sn: str) -> CommandOutcome:
        await self._request("stop", 0.0, self.stop_hold)
        return CommandOutcome.DELIVERED

    def times(self, kind: str, since: float) -> list[float]:
        return [at - since for sent, at in self.sent if sent == kind]


def _hold_the_loop(seconds: float) -> None:
    """Block the event loop (a busy host)."""
    time.sleep(seconds)


SPACING = 0.25
"""The spacing of the schedule tests (a binary fraction: due times add up exactly)."""


def _slots(times: list[float]) -> list[int]:
    """The :data:`SPACING` slot of each send time. A request never goes out before its
    time, and one late on a loaded worker by less than a spacing stays in its slot."""
    return [math.floor((at + 0.001) / SPACING) for at in times]


async def _run_out(managed: ManagedAlarms) -> None:
    if managed.task is not None:
        async with asyncio.timeout(5):
            await asyncio.wait({managed.task})


async def test_a_start_in_flight_at_the_end_is_given_up_and_the_stop_follows() -> None:
    """2.5 spacings long, the second start takes 4 spacings: no start after the end, and
    the stop goes out at the end (within a spacing), not after that start's result."""
    owner, requests = _Owner(), _Requests(0.0, 4 * SPACING)
    managed = ManagedAlarms(owner, requests)
    begun = asyncio.get_running_loop().time()
    await managed.start(SN, 2.5 * SPACING, SPACING)
    await _run_out(managed)
    starts = requests.times("start", begun)
    assert _slots(starts) == [0, 1]
    (stop,) = requests.times("stop", begun)
    assert 2.5 * SPACING <= stop < 3.5 * SPACING
    assert _managed(owner.events) == [(True, None), (False, ManagedAlarmEnd.DURATION)]


async def test_a_time_a_slow_start_ran_past_is_skipped() -> None:
    """5 spacings long, the second start takes 1.1 spacings: the start due at 2 spacings
    is skipped, not sent late or bunched; the next ones keep the schedule."""
    owner, requests = _Owner(), _Requests(0.0, 1.1 * SPACING)
    managed = ManagedAlarms(owner, requests)
    begun = asyncio.get_running_loop().time()
    await managed.start(SN, 5 * SPACING, SPACING)
    await _run_out(managed)
    assert _slots(requests.times("start", begun)) == [0, 1, 3, 4]
    assert _slots(requests.times("stop", begun)) == [5]


async def test_a_start_slower_than_several_spacings_brings_no_burst() -> None:
    """A start taking 3.1 spacings: the next start comes at the next time still ahead,
    never several back to back."""
    owner, requests = _Owner(), _Requests(0.0, 3.1 * SPACING)
    managed = ManagedAlarms(owner, requests)
    begun = asyncio.get_running_loop().time()
    await managed.start(SN, 5.75 * SPACING, SPACING)
    await _run_out(managed)
    assert _slots(requests.times("start", begun)) == [0, 1, 5]
    assert requests.answered == ["start", "start", "start", "stop"]


async def test_a_start_timing_out_ends_the_run_as_failed() -> None:
    """A start raising the library's own timeout error ends the run as failed with that
    error, not as the end of its duration."""
    owner, requests = _Owner(), _Requests()
    timeout = DeviceTimeoutError("no answer")
    requests.start_errors = [None, timeout]
    managed = ManagedAlarms(owner, requests)
    await managed.start(SN, 1.0, 0.2)
    await _run_out(managed)
    assert [sent for sent, _ in requests.sent] == ["start", "start", "stop"]
    (off,) = [e for e in owner.events if isinstance(e, ManagedAlarmChanged) and not e.on]
    assert (off.reason, off.error) == (ManagedAlarmEnd.FAILED, timeout)


@pytest.mark.parametrize("start", ["taken", "refused"])
async def test_a_loss_reported_inside_a_start_still_sends_the_stop(start: str) -> None:
    """The session reports itself down from inside a start (while it connects for it):
    no further start, the stop is still sent and answered, and the run ends as failed
    with the session's error, the first end."""
    owner, requests = _Owner(), _Requests()
    managed = ManagedAlarms(owner, requests)
    lost = StationUnreachableError("down")
    requests.during_starts = [None, lambda: managed.on_connection_lost(lost)]
    if start == "refused":
        requests.start_errors = [None, CommandRejectedError(1826, -1)]
    await managed.start(SN, 1.0, 0.2)
    await _run_out(managed)
    assert [sent for sent, _ in requests.sent] == ["start", "start", "stop"]
    assert requests.answered[-1] == "stop"
    (off,) = [e for e in owner.events if isinstance(e, ManagedAlarmChanged) and not e.on]
    assert (off.reason, off.error) == (ManagedAlarmEnd.FAILED, lost)


@pytest.mark.parametrize("start", ["taken", "refused"])
async def test_a_loss_reported_inside_the_first_start_raises_the_starts_own_error(
    start: str,
) -> None:
    """The session reports itself down from inside the first start: the start call
    raises that start's own error when it failed, else the session's; the stop is still
    sent and no event comes."""
    owner, requests = _Owner(), _Requests()
    managed = ManagedAlarms(owner, requests)
    lost = StationUnreachableError("down")
    refused = CommandRejectedError(1826, -1)
    requests.during_starts = [lambda: managed.on_connection_lost(lost)]
    if start == "refused":
        requests.start_errors = [refused]
    async with asyncio.timeout(3):
        with pytest.raises(EufySecurityError) as err:
            await managed.start(SN, 1.0, 0.2)
    assert err.value is (refused if start == "refused" else lost)
    assert [sent for sent, _ in requests.sent] == ["start", "stop"]
    assert managed.state is None
    assert _managed(owner.events) == []


async def test_an_end_inside_the_on_events_delivery_sends_no_further_start() -> None:
    """A subscriber of the on event reports the session down while that event is
    delivered (inside the run's own task): no further start, the stop follows at once."""
    owner, requests = _Owner(), _Requests()
    managed = ManagedAlarms(owner, requests)
    lost = StationUnreachableError("down")

    def lose(event: Event) -> None:
        if isinstance(event, ManagedAlarmChanged) and event.on:
            managed.on_connection_lost(lost)

    owner._bus.subscribe(lose)
    await managed.start(SN, 1.0, 0.2)
    await _run_out(managed)
    assert [sent for sent, _ in requests.sent] == ["start", "stop"]
    (off,) = [e for e in owner.events if isinstance(e, ManagedAlarmChanged) and not e.on]
    assert (off.reason, off.error) == (ManagedAlarmEnd.FAILED, lost)


async def test_a_late_wake_up_sends_no_start_after_the_end() -> None:
    """The event loop is held past the end while the run waits for its next start: the
    stop follows, no start."""
    owner, requests = _Owner(), _Requests()
    managed = ManagedAlarms(owner, requests)
    begun = asyncio.get_running_loop().time()
    await managed.start(SN, 1.5 * SPACING, SPACING)
    _hold_the_loop(2 * SPACING)
    await _run_out(managed)
    assert _slots(requests.times("start", begun)) == [0]
    (stop,) = requests.times("stop", begun)
    assert stop >= 1.5 * SPACING


async def test_the_requests_go_out_one_at_a_time() -> None:
    """Slow starts and a stop while one waits for its result: never two requests of the
    run in flight at once."""
    owner, requests = _Owner(), _Requests(0.6 * SPACING, 0.6 * SPACING, 8 * SPACING)
    managed = ManagedAlarms(owner, requests)
    await managed.start(SN, 8 * SPACING, SPACING)
    await _until(lambda: len(requests.sent) == 3)
    assert requests.in_flight == 1
    assert await managed.stop(SN) is CommandOutcome.DELIVERED
    assert [sent for sent, _ in requests.sent] == ["start", "start", "start", "stop"]
    assert requests.most_in_flight == 1


async def test_a_cancelled_start_call_ends_only_its_own_run() -> None:
    """A start call cancelled after its run failed, while a second run has started,
    leaves the second run running."""
    owner, requests = _Owner(), _Requests()
    requests.start_errors = [CommandRejectedError(1826, -1)]
    managed = ManagedAlarms(owner, requests)
    loop = asyncio.get_running_loop()
    first = asyncio.create_task(managed.start(SN, 1.0, 0.2))
    await asyncio.sleep(0)
    run = managed._run
    assert run is not None
    second: list[asyncio.Task[ManagedAlarm]] = []

    def start_another(_: asyncio.Future[None]) -> None:
        # the first call is answered but has not resumed yet
        second.append(asyncio.Task(managed.start(SN, 1.0, 0.2), loop=loop, eager_start=True))
        first.cancel()

    run.started.add_done_callback(start_another)
    with pytest.raises(asyncio.CancelledError):
        await first
    async with asyncio.timeout(3):
        state = await second[0]
    assert managed.state is state
    assert await managed.stop(SN) is CommandOutcome.DELIVERED
    assert [sent for sent, _ in requests.sent] == ["start", "stop", "start", "stop"]
    assert _managed(owner.events) == [(True, None), (False, ManagedAlarmEnd.STOPPED)]


async def test_a_stop_during_a_close_raises_and_sends_nothing() -> None:
    """A stop call while the station's close ends the run: it raises that the station
    closed, and no stop goes out."""
    owner, requests = _Owner(), _Requests()
    managed = ManagedAlarms(owner, requests)
    await managed.start(SN, 1.0, 0.2)
    closing = asyncio.create_task(managed.close())
    stopping = asyncio.create_task(managed.stop(SN))
    with pytest.raises(StationUnreachableError, match="closed"):
        await stopping
    await closing
    assert [sent for sent, _ in requests.sent] == ["start"]
    assert _managed(owner.events) == [(True, None), (False, ManagedAlarmEnd.CLOSED)]


async def test_a_close_waits_until_the_run_has_ended(monkeypatch: pytest.MonkeyPatch) -> None:
    """A request that takes a while to end after its cancel."""
    requests = _Requests()
    began, ended = asyncio.Event(), False

    async def start(_device_sn: str) -> CommandOutcome:
        nonlocal ended
        began.set()
        try:
            await asyncio.sleep(5)
        finally:
            await asyncio.sleep(0.02)
            ended = True
        return CommandOutcome.DELIVERED

    monkeypatch.setattr(requests, "trigger_device_alarm", start)
    managed = ManagedAlarms(_Owner(), requests)
    starting = asyncio.create_task(managed.start(SN, 5.0, 0.2))
    async with asyncio.timeout(2):
        await began.wait()
        await run_to_end(managed.close(), logging.getLogger(__name__), "closing")
        assert ended
        with pytest.raises(ManagedAlarmEndedError, match="closed"):
            await starting


@pytest.mark.parametrize("how", ["stop", "lost"])
async def test_a_close_in_the_same_step_as_a_stop_or_loss_sends_no_stop(how: str) -> None:
    """A stop call or a loss report and the station's close, both before the run's task
    steps: the close wins, no stop goes out and the close does not wait for one; the stop
    call raises that the station closed."""
    owner, requests = _Owner(), _Requests()
    requests.stop_hold = asyncio.Event()  # a stop sent would hold the close
    managed = ManagedAlarms(owner, requests)
    await managed.start(SN, 5.0, 0.2)
    loop = asyncio.get_running_loop()
    lost = StationUnreachableError("down")
    stopping: asyncio.Task[CommandOutcome | None] | None = None
    if how == "stop":
        stopping = asyncio.Task(managed.stop(SN), loop=loop, eager_start=True)
    else:
        managed.on_connection_lost(lost)
    close = run_to_end(managed.close(), logging.getLogger(__name__), "closing")
    closing = asyncio.Task(close, loop=loop, eager_start=True)
    async with asyncio.timeout(1):
        await closing
    assert [sent for sent, _ in requests.sent] == ["start"]
    assert managed.state is None
    (off,) = [e for e in owner.events if isinstance(e, ManagedAlarmChanged) and not e.on]
    if stopping is None:
        assert (off.reason, off.error) == (ManagedAlarmEnd.FAILED, lost)
        return
    with pytest.raises(StationUnreachableError, match="closed") as err:
        await stopping
    assert (off.reason, off.error) == (ManagedAlarmEnd.STOPPED, err.value)


@pytest.mark.parametrize("through", WAYS)
async def test_a_station_close_awaited_in_its_managed_alarm_closes_the_station(
    fake: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    through: Callable[[Close], Coroutine[Any, Any, None]],
) -> None:
    """As a credential provider does that the alarm's request asks."""
    station = _station(fake)
    events = _changes(station)
    sent: list[str] = []

    async def start(device_sn: str) -> None:
        sent.append(device_sn)
        if len(sent) == 2:
            await through(station.async_close)
            raise AssertionError("the alarm ran on")

    monkeypatch.setattr(station._managed._alarms, "trigger_device_alarm", start)
    await station.async_start_managed_alarm(SN, duration=5, interval=INTERVAL)
    task = station._managed.task
    assert task is not None
    done, _ = await asyncio.wait({task}, timeout=3)
    assert done
    assert station.session._closed
    assert sent == [SN, SN]
    assert _managed(events) == [(True, None), (False, ManagedAlarmEnd.CLOSED)]
    assert _cmds(fake) == []  # no final stop
