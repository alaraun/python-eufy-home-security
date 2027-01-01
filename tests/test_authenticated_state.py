"""``authenticated`` on the alarm, alarm-delay and guard-mode changes: by the frame or push
behind them, and what a repeat under another encryption does to it."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import replace

import pytest

from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.events import (
    AlarmChanged,
    AlarmDelayChanged,
    AlarmTracker,
    Event,
    EventSource,
    GuardModeChanged,
    PushMessageType,
    SecurityEvent,
)
from eufy_home_security.models import FrameCipher, GuardMode
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.p2p.xzyh import FrameType
from eufy_home_security.station import Station
from eufy_home_security.testing import (
    SYNTHETIC,
    FakeCloud,
    build_eufy_security,
    warm_store,
)
from eufy_home_security.testing.station import FakeStation

GCM, ECB = FrameCipher.GCM, FrameCipher.ECB
TONE, DELAY = FrameType.ALARM_TONE_NOTIFY, FrameType.ALARM_DELAY_NOTIFY
STATION = CloudDevice(
    device_sn=SYNTHETIC.station_sn,
    device_type=0,
    name="Home Base",
    station_sn=SYNTHETIC.station_sn,
    p2p_did=SYNTHETIC.did,
)


@pytest.fixture
async def fake() -> AsyncIterator[FakeStation]:
    station = FakeStation()
    station.params[255][1224] = "0"
    await station.start()
    yield station
    station.stop()


def _session(fake: FakeStation) -> StationSession:
    async def credentials(
        *, refresh: bool, cipher_id: int | None = None, **_: bool
    ) -> P2PCredentials:
        return P2PCredentials(
            SYNTHETIC.account_id,
            "Nick",
            fake.ecc_private_key_hex,
            cipher_id=fake.cipher_id if cipher_id is None else cipher_id,
            rsa_private_key=fake.rsa_private_key_pem,
        )

    return StationSession(
        SYNTHETIC.station_sn, credentials, host="127.0.0.1", port=fake.discovery_port
    )


async def _until(predicate: Callable[[], bool]) -> None:
    async with asyncio.timeout(5):
        while not predicate():
            await asyncio.sleep(0.01)


def _flags(
    events: list[Event],
    kind: type[AlarmChanged | AlarmDelayChanged | GuardModeChanged],
    state: str,
) -> list[tuple[object, bool]]:
    return [(getattr(e, state), e.authenticated) for e in events if isinstance(e, kind)]


# ── a station's frames ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("kind", "cipher", "proven", "binary"),
    [
        ("gcm", GCM, True, True),
        ("gcm", ECB, False, False),
        ("rsa", GCM, True, False),  # sealed under the RSA session's own key, without a tag
        ("rsa", ECB, False, False),
        ("static-rsa", GCM, False, False),  # the session's key is the static key
    ],
)
async def test_alarm_delay_and_guard_mode_carry_what_their_frame_proves(
    fake: FakeStation, kind: str, cipher: FrameCipher, proven: bool, binary: bool
) -> None:
    """``binary``: the flag of the alarm, delay and mode-report frames, whose body is no JSON."""
    if kind != "gcm":
        fake.conn_init_version = 1
        fake.static_key_session = kind == "static-rsa"
    session = _session(fake)
    events: list[Event] = []
    try:
        await session.async_connect()
        session.subscribe(events.append)
        fake.send_alarm_frame(DELAY, 6, 30, channel=255, cipher=cipher)
        fake.send_alarm_frame(DELAY, 0, 0, channel=255, cipher=cipher)
        fake.send_alarm_frame(TONE, 3, 30, channel=1, cipher=cipher)
        fake.send_alarm_frame(TONE, 16, 0, channel=255, cipher=cipher)
        fake.send_alarm_mode(GuardMode.HOME, cipher=cipher)
        await _until(lambda: session.guard_mode == GuardMode.HOME)
        fake.params[255][1224] = "63"
        fake.send_param_dump(cipher=cipher)
        await _until(lambda: session.guard_mode == GuardMode.DISARMED)
        away = {"cmd": 1224, "payload": {"type": "updateCameraInfo", "value": "0"}}
        fake.send_json(FrameType.NOTIFY_PAYLOAD, away, cipher=cipher)
        await _until(lambda: session.guard_mode == GuardMode.AWAY)
        assert session.stats().state_authenticated is proven
    finally:
        await session.async_close()
    assert _flags(events, AlarmDelayChanged, "delaying") == [(True, binary), (False, binary)]
    assert _flags(events, AlarmChanged, "alarming") == [(True, binary), (False, binary)]
    assert _flags(events, GuardModeChanged, "mode") == [
        (GuardMode.HOME, binary),  # the mode report
        (GuardMode.DISARMED, proven),  # the dump
        (GuardMode.AWAY, proven),  # the parameter notify
    ]


async def test_a_static_key_stop_on_an_authenticated_session_says_so(fake: FakeStation) -> None:
    """The stop is taken; the session's own flag cannot tell it, the event's can. The
    authenticated repeat of it is no transition and emits nothing."""
    session = _session(fake)
    events: list[Event] = []
    try:
        await session.async_get_params()
        session.subscribe(events.append)
        fake.send_alarm_frame(TONE, 3, 30, channel=1)
        fake.send_alarm_frame(TONE, 16, 0, channel=255, cipher=ECB)
        fake.send_alarm_frame(TONE, 0, 0, channel=2)
        await _until(lambda: (2, 1201) in session.params)
        assert session.stats().state_authenticated is True
    finally:
        await session.async_close()
    assert _flags(events, AlarmChanged, "alarming") == [(True, True), (False, False)]


async def test_a_body_no_key_made_proves_nothing_on_an_rsa_session(fake: FakeStation) -> None:
    """ECB has no tag: any block under encryption type 2 decrypts to some alarm type or mode."""
    fake.conn_init_version = 1
    session, events = _session(fake), list[Event]()
    try:
        await session.async_connect()
        session.subscribe(events.append)
        for ftype in (DELAY, TONE, FrameType.ALARM_MODE_NOTIFY):
            subheader = bytes([ECB, 0, 255, 2, 0, 0])
            fake.send_frame(ftype, b"\xa5" * 16, cipher=ECB, channel=2, subheader=subheader)
        await _until(lambda: any(isinstance(e, GuardModeChanged) for e in events))
    finally:
        await session.async_close()
    flags = [
        e.authenticated
        for e in events
        if isinstance(e, AlarmChanged | AlarmDelayChanged | GuardModeChanged)
    ]
    assert flags == [False, False, False]


async def test_a_schedules_slot_report_carries_its_frames_flag(fake: FakeStation) -> None:
    fake.params[255] |= {1224: "2", 1151: "0"}
    session = _session(fake)
    events: list[Event] = []
    try:
        await session.async_get_params()
        session.subscribe(events.append)
        for mode, cipher in ((GuardMode.HOME, GCM), (GuardMode.DISARMED, ECB)):
            fake.send_alarm_mode(mode, cipher=cipher)
            await _until(lambda mode=mode: session.active_mode == mode)  # type: ignore[misc]
    finally:
        await session.async_close()
    assert _flags(events, GuardModeChanged, "active_mode") == [
        (GuardMode.HOME, True),
        (GuardMode.DISARMED, False),
    ]


@pytest.mark.parametrize(
    ("mode", "reports", "proven"),
    [
        (GuardMode.DISARMED, True, True),  # the station's report comes before the result
        (GuardMode.DISARMED, False, False),  # the result alone
        (GuardMode.SCHEDULE, True, True),  # the slot's mode, reported during the arm
    ],
)
async def test_this_clients_own_arm_is_authenticated_by_the_stations_report_only(
    fake: FakeStation, mode: GuardMode, reports: bool, proven: bool
) -> None:
    fake.mode_reports, fake.schedule_mode = reports, int(GuardMode.HOME)
    session = _session(fake)
    events: list[Event] = []
    try:
        await session.async_get_params()
        session.subscribe(events.append)
        assert await session.async_set_guard_mode(mode) is mode
    finally:
        await session.async_close()
    assert _flags(events, GuardModeChanged, "mode") == [(mode, proven)]


async def test_an_arm_settled_by_an_earlier_report_proves_nothing_anew(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No result comes, and another frame moves the mode right behind the station's report:
    the arm settles on the mode reported before."""
    fake.arm_result_delay = 30
    report = fake.send_alarm_mode
    disarmed = {"cmd": 1224, "payload": {"type": "updateCameraInfo", "value": "63"}}

    def report_then_move(mode: int, *, cipher: int = GCM) -> None:
        report(mode, cipher=cipher)
        fake.send_json(FrameType.NOTIFY_PAYLOAD, disarmed, cipher=ECB)

    monkeypatch.setattr(fake, "send_alarm_mode", report_then_move)
    session = _session(fake)
    events: list[Event] = []
    try:
        await session.async_get_params()
        session.subscribe(events.append)
        assert await session.async_set_guard_mode(GuardMode.HOME, timeout=1.0) is GuardMode.HOME
    finally:
        await session.async_close()
    assert _flags(events, GuardModeChanged, "mode") == [
        (GuardMode.HOME, True),
        (GuardMode.DISARMED, False),
        (GuardMode.HOME, False),
    ]


def test_the_clouds_copy_of_the_guard_mode_is_authenticated_and_a_local_write_is_not(
    fake: FakeStation,
) -> None:
    session = _session(fake)
    events: list[Event] = []
    session.subscribe(events.append)
    session.ingest_cloud_params(255, [(1224, "63", 10.0)])
    session.ingest_cloud_params(255, [(1224, "2", 11.0), (1151, "1", 11.0)])
    session.apply_local_params(255, {1224: "63"})
    assert _flags(events, GuardModeChanged, "active_mode") == [
        (GuardMode.DISARMED, True),
        (GuardMode.HOME, True),  # SCHEDULE and the mode in force together
        (GuardMode.DISARMED, False),
    ]


# ── the alarm's state ────────────────────────────────────────────────────────


def _alarm(alarming: bool, authenticated: bool) -> AlarmChanged:
    return AlarmChanged(
        station_sn=SYNTHETIC.station_sn,
        alarming=alarming,
        source=EventSource.P2P,
        authenticated=authenticated,
    )


def test_a_cloud_push_and_a_disarm_carry_their_origins_flag() -> None:
    alarms = AlarmTracker()
    push = SecurityEvent(
        source=EventSource.CLOUD,
        station_sn=SYNTHETIC.station_sn,
        msg_type=PushMessageType.ALARM,
        alarm_type=3,
    )
    for authenticated in (True, False):
        started = alarms.push(push)
        assert started is not None
        assert started.authenticated
        ended = alarms.disarmed(SYNTHETIC.station_sn, EventSource.P2P, authenticated=authenticated)
        assert ended is not None
        assert ended.authenticated is authenticated


@pytest.mark.parametrize("first", [True, False])
def test_a_repeated_alarm_state_keeps_the_flag_it_was_set_with(
    fake: FakeStation, first: bool
) -> None:
    alarms, station = AlarmTracker(), Station(STATION, _session(fake))
    for alarming in (True, False):
        for flag, news in ((first, True), (not first, False)):
            assert alarms.report(_alarm(alarming, flag)) is news
            station.note_alarm(_alarm(alarming, flag))
            assert station.last_alarm is not None
            assert station.last_alarm.authenticated is first
    station.note_alarm(_alarm(True, not first))  # a transition brings its own
    assert station.last_alarm is not None
    assert station.last_alarm.authenticated is not first


async def test_a_mode_change_that_ends_an_alarm_gives_it_its_flag() -> None:
    """The station's own report and an arming push alike."""
    events: list[Event] = []
    cloud = FakeCloud()
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    eufy = build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)
    try:
        await eufy.async_discover()
        eufy.subscribe(events.append)
        bus = eufy.stations[SYNTHETIC.station_sn].session._bus
        for proven in (True, False):
            bus.emit(_alarm(True, True))
            bus.emit(
                GuardModeChanged(
                    station_sn=SYNTHETIC.station_sn,
                    mode=GuardMode.DISARMED if proven else GuardMode.SCHEDULE,
                    active_mode=GuardMode.DISARMED,
                    source=EventSource.P2P,
                    authenticated=proven,
                )
            )
        bus.emit(_alarm(True, True))
        push = SecurityEvent(
            source=EventSource.CLOUD,
            station_sn=SYNTHETIC.station_sn,
            msg_type=PushMessageType.ARMING,
            guard_mode=GuardMode.DISARMED,
            event_time_ms=int(time.time() * 1000),
        )
        eufy._deliver(push)
        eufy._deliver(replace(push, guard_mode=GuardMode.SCHEDULE, mode=GuardMode.HOME))
        eufy._deliver(replace(push, source=EventSource.P2P, frame_cipher=ECB))
    finally:
        await eufy.async_close()
    ends = [e for e in events if isinstance(e, AlarmChanged) and not e.alarming]
    assert [e.authenticated for e in ends] == [True, False, True]
    assert [e.authenticated for e in events if isinstance(e, GuardModeChanged)] == [
        True,
        False,
        True,
        True,  # SCHEDULE, with the mode in force named
        False,  # a push under the static key
    ]


@pytest.mark.parametrize("via", ["notify", "cloud", "push", "dump"])
async def test_schedule_alone_does_not_prove_the_mode_an_unproven_frame_put_in_force(
    fake: FakeStation, via: str
) -> None:
    """The alarm's end follows the mode in force, which the authenticated origin did not name."""
    session, events = _session(fake), list[Event]()
    cloud = FakeCloud()
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    eufy = build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)
    try:
        await eufy.async_discover()
        await session.async_get_params()
        eufy.subscribe(events.append)
        session.subscribe(eufy._on_station_event)
        disarmed = {"cmd": 1151, "payload": {"type": "updateCameraInfo", "value": "63"}}
        fake.send_json(FrameType.NOTIFY_PAYLOAD, disarmed, cipher=ECB)
        await _until(lambda: session.active_mode == GuardMode.DISARMED)
        fake.send_alarm_frame(TONE, 3, 30, channel=1)
        await _until(lambda: any(isinstance(e, AlarmChanged) for e in events))
        if via == "notify":
            schedule = {"cmd": 1224, "payload": {"type": "updateCameraInfo", "value": "2"}}
            fake.send_json(FrameType.NOTIFY_PAYLOAD, schedule)
            await _until(lambda: session.guard_mode == GuardMode.SCHEDULE)
        elif via == "dump":  # its mode in force is unreadable
            fake.params[255] |= {1224: "2", 1151: "?"}
            fake.send_param_dump()
            await _until(lambda: session.guard_mode == GuardMode.SCHEDULE)
        elif via == "cloud":
            session.ingest_cloud_params(255, [(1224, "2", time.time() + 1)])
        else:
            eufy._deliver(
                SecurityEvent(
                    source=EventSource.CLOUD,
                    station_sn=SYNTHETIC.station_sn,
                    msg_type=PushMessageType.ARMING,
                    guard_mode=GuardMode.SCHEDULE,
                    event_time_ms=int(time.time() * 1000),
                )
            )
    finally:
        await session.async_close()
        await eufy.async_close()
    assert _flags(events, AlarmChanged, "alarming") == [(True, True), (False, False)]


# ── the field itself ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "built",
    [
        AlarmChanged(station_sn="s", alarming=True, source=EventSource.P2P),
        AlarmDelayChanged(station_sn="s", delaying=True),
        GuardModeChanged(station_sn="s", mode=GuardMode.HOME, source=EventSource.P2P),
    ],
    ids=lambda built: type(built).__name__,
)
def test_the_flag_is_false_unless_given_and_no_part_of_equality(
    built: AlarmChanged | AlarmDelayChanged | GuardModeChanged,
) -> None:
    assert built.authenticated is False
    proven = replace(built, authenticated=True)
    assert proven.authenticated
    assert proven == built
    assert hash(proven) == hash(built)
