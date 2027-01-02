"""Lock state and garage doors on a station (``Station.lock_state``,
``Station.garage_doors``, ``Station.async_open_garage_door`` / ``async_close_garage_door``)
against the fake station, with model files that carry ``lock`` and ``garage`` blocks."""

from __future__ import annotations

import asyncio
import dataclasses
import time
from collections.abc import AsyncIterator
from typing import Any, Final

import pytest

from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices.garage import GarageDoor, GarageDoorSource, GarageDoorState
from eufy_home_security.devices.locks import LockReading, LockState, LockStateSource
from eufy_home_security.events import (
    DisconnectCause,
    Event,
    EventSource,
    GarageDoorChanged,
    LockStateChanged,
    SecurityEvent,
)
from eufy_home_security.exceptions import (
    CommandRejectedError,
    CommunicationError,
    DeviceBusyError,
    DeviceTimeoutError,
    DoorNotMovedError,
    DoorStateReadError,
    DoorStateUnknownError,
    EufySecurityError,
    KeyRejectedError,
    SignalingError,
    StationUnreachableError,
    UnsupportedError,
)
from eufy_home_security.models import GuardMode
from eufy_home_security.p2p import session as session_module
from eufy_home_security.p2p.did import static_key
from eufy_home_security.p2p.param_notify import UPDATE_CAMERA_INFO
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.p2p.session.param_state import ParamOrigin
from eufy_home_security.p2p.session.recorder import Purpose
from eufy_home_security.p2p.xzyh import FrameType
from eufy_home_security.station import Station
from eufy_home_security.station import garage as garage_module
from eufy_home_security.station import locks as locks_module
from eufy_home_security.station.locks import (
    LOCK_PUSH_MAX_AGE_SECONDS,
    LOCK_REPORT_SLACK_SECONDS,
    is_graded_lock,
)
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import FakeStation

pytestmark = pytest.mark.usefixtures("door_models")

LOCK_SN = "T8502P2000000001"
GARAGE_SN = "T8453P2000000001"
STATION = CloudDevice(
    device_sn=SYNTHETIC.station_sn,
    device_type=0,
    name="Home Base",
    station_sn=SYNTHETIC.station_sn,
    p2p_did=SYNTHETIC.did,
)
LOCK = CloudDevice(
    device_sn=LOCK_SN, device_type=52, name="Front", station_sn=SYNTHETIC.station_sn, channel=1
)
CLOSED_BOTH = "10"  # door 1 closed (2), door 2 closed (8)
PAIRED_GARAGE = CloudDevice(
    device_sn="T8453P2000000002",
    device_type=133,
    name="Garage",
    station_sn=SYNTHETIC.station_sn,
    channel=2,
)


@pytest.fixture
async def fake() -> AsyncIterator[FakeStation]:
    station = FakeStation()
    station.params[255][1224] = "63"
    await station.start()
    yield station
    station.stop()


def _session(fake: FakeStation, serial: str) -> StationSession:
    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "Nick", fake.ecc_private_key_hex)

    return StationSession(serial, credentials, host="127.0.0.1", port=fake.discovery_port)


def _events(station: Station) -> list[Event]:
    seen: list[Event] = []
    station.subscribe(seen.append)
    return seen


def _locks(events: list[Event]) -> list[tuple[LockState, LockStateSource, str | None]]:
    return [(e.state, e.source, e.raw) for e in events if isinstance(e, LockStateChanged)]


def _doors(events: list[Event]) -> list[tuple[int, GarageDoorState, GarageDoorSource]]:
    return [(e.door, e.state, e.source) for e in events if isinstance(e, GarageDoorChanged)]


# ── locks ────────────────────────────────────────────────────────────────────


@pytest.fixture
async def hub(fake: FakeStation) -> AsyncIterator[Station]:
    """A HomeBase with the lock on channel 1 reporting 1912 locked."""
    fake.params[1] = {1912: "4"}
    station = Station(STATION, _session(fake, SYNTHETIC.station_sn), sub_devices=[LOCK])
    yield station
    await station.async_close()


async def test_a_lock_behind_a_station_reads_its_1912(hub: Station, fake: FakeStation) -> None:
    events = _events(hub)
    assert hub.lock_state(LOCK_SN) is None
    await hub.async_update()
    assert hub.lock_state(LOCK_SN) == LockReading(
        state=LockState.LOCKED, source=LockStateSource.P2P, raw="4"
    )
    fake.params[1][1912] = "3"
    await hub.async_update()
    fake.params[1][1912] = " 3 "  # another value of the same state: taken, not a change
    await hub.async_update()
    taken_at = hub.session.param_time((1, 1912))
    await hub.async_update()  # the same value again: not taken, no event
    assert _locks(events) == [
        (LockState.LOCKED, LockStateSource.P2P, "4"),
        (LockState.UNLOCKED, LockStateSource.P2P, "3"),
        (LockState.UNLOCKED, LockStateSource.P2P, " 3 "),
    ]
    changes = [e for e in events if isinstance(e, LockStateChanged)]
    assert [e.changed for e in changes] == [True, True, False]
    assert changes[-1].observed_at == taken_at
    first = next(e for e in events if isinstance(e, LockStateChanged))
    assert (first.device_sn, first.station_sn) == (LOCK_SN, SYNTHETIC.station_sn)
    assert hub.lock_state(LOCK_SN) == LockReading(
        state=LockState.UNLOCKED, source=LockStateSource.P2P, raw=" 3 "
    )
    assert hub.lock_state(SYNTHETIC.station_sn) is None  # no lock
    with pytest.raises(UnsupportedError, match="not paired"):
        hub.lock_state("T8502P2000099999")


async def test_a_lock_serial_listed_as_another_product_reads_no_lock_state(
    fake: FakeStation,
) -> None:
    """A lock serial the cloud lists as a camera is graded as that camera: no lock state."""
    as_camera = dataclasses.replace(LOCK, raw={"device_new_pn": "T8160"})
    assert is_graded_lock(LOCK)
    assert not is_graded_lock(as_camera)
    assert is_graded_lock(dataclasses.replace(as_camera, raw={"device_new_pn": "t8502"}))
    fake.params[1] = {1912: "4"}
    station = Station(STATION, _session(fake, SYNTHETIC.station_sn), sub_devices=[as_camera])
    try:
        await station.async_update()
        assert station.state is not None
        assert station.state.devices[1].params[1912] == "4"  # reported, not read
        assert station.lock_state(LOCK_SN) is None
    finally:
        await station.async_close()


def _push(event_type: int, at: int, device_sn: str = LOCK_SN) -> SecurityEvent:
    return SecurityEvent(
        source=EventSource.CLOUD, device_sn=device_sn, event_type=event_type, event_time_ms=at
    )


def _now_ms() -> int:
    return int(time.time() * 1000)


def _reported_ms(station: Station) -> int:
    """When the held lock-state value of the lock on channel 1 arrived (epoch ms)."""
    at = station.session.param_time((1, 1912))
    assert at is not None
    return int(at * 1000)


async def test_lock_pushes_set_the_state_in_event_time_order(
    hub: Station, fake: FakeStation
) -> None:
    events = _events(hub)
    await hub.async_update()
    now = _now_ms()
    assert hub.note_lock_push(_push(259, now)) is True  # unlocked by code
    assert hub.note_lock_push(_push(262, now - 1)) is False  # older than the last push
    assert hub.note_lock_push(_push(262, now)) is True  # as old as the last push: taken
    assert hub.note_lock_push(_push(513, now)) is False  # low battery: no state
    assert hub.note_lock_push(_push(262, now, "T8502P2000099999")) is False
    undated = SecurityEvent(source=EventSource.CLOUD, device_sn=LOCK_SN, event_type=259)
    assert hub.note_lock_push(undated) is True  # dated on arrival
    assert hub.note_lock_push(_push(516, now - 1)) is False  # older than that arrival
    assert hub.note_lock_push(_push(516, _now_ms() + 1)) is True  # offline
    assert hub.lock_state(LOCK_SN) == LockReading(
        state=LockState.UNKNOWN, source=LockStateSource.PUSH, event_type=516
    )
    assert _locks(events) == [
        (LockState.LOCKED, LockStateSource.P2P, "4"),
        (LockState.UNLOCKED, LockStateSource.PUSH, None),
        (LockState.LOCKED, LockStateSource.PUSH, None),
        (LockState.UNLOCKED, LockStateSource.PUSH, None),
        (LockState.UNKNOWN, LockStateSource.PUSH, None),
    ]
    pushed = [e for e in events if isinstance(e, LockStateChanged) and e.event_type]
    assert [e.event_type for e in pushed] == [259, 262, 259, 516]


def _state(station: Station) -> LockState | None:
    reading = station.lock_state(LOCK_SN)
    return None if reading is None else reading.state


async def _offline(hub: Station, fake: FakeStation, status: str | None) -> None:
    """Locked, then called offline by a push; its station's next dumps give ``status`` (1131)."""
    await hub.async_update()
    assert _state(hub) is LockState.LOCKED
    assert hub.note_lock_push(_push(516, _reported_ms(hub) + 1)) is True
    if status is not None:
        fake.params[1][1131] = status
    await asyncio.sleep(0.005)


@pytest.mark.parametrize("status", ["0", "3"], ids=["offline", "with-a-reason"])
@pytest.mark.parametrize("value", ["4", "9"], ids=["repeated", "another-closed-one"])
async def test_a_dump_that_lists_the_lock_offline_does_not_lock_it_again(
    hub: Station, fake: FakeStation, status: str, value: str
) -> None:
    """The bolt can have been turned by hand since, and the station cannot know: the lock
    reads unknown in every such dump, and as reported once its station reaches it again."""
    await _offline(hub, fake, status)
    events = _events(hub)
    fake.params[1][1912] = value
    for _ in range(2):
        await hub.async_update()
        assert _state(hub) is LockState.UNKNOWN
    assert _locks(events) == []
    fake.params[1][1131] = "1"
    await hub.async_update()
    assert hub.lock_state(LOCK_SN) == LockReading(
        state=LockState.PRIVACY_MODE if value == "9" else LockState.LOCKED,
        source=LockStateSource.P2P,
        raw=value,
    )


@pytest.mark.parametrize(
    ("status", "value", "state"),
    [
        ("1", "4", LockState.LOCKED),
        (None, "4", LockState.LOCKED),
        ("", "4", LockState.LOCKED),
        ("0", "3", LockState.UNLOCKED),
        ("0", "8", LockState.PASSAGE_MODE),
    ],
    ids=["online", "no-status", "unreadable-status", "unlocked", "passage-mode"],
)
async def test_a_dump_after_an_offline_push_is_taken_otherwise(
    hub: Station, fake: FakeStation, status: str | None, value: str, state: LockState
) -> None:
    await _offline(hub, fake, status)
    fake.params[1][1912] = value
    await hub.async_update()
    assert _state(hub) is state


async def test_a_dump_that_lists_the_lock_offline_counts_without_an_offline_push(
    hub: Station, fake: FakeStation
) -> None:
    """Without the push the status alone changes no reading, after another push either."""
    fake.params[1][1131] = "0"
    await hub.async_update()
    assert _state(hub) is LockState.LOCKED
    assert hub.note_lock_push(_push(517, _reported_ms(hub) + 1)) is True
    await asyncio.sleep(0.005)
    await hub.async_update()
    assert _state(hub) is LockState.LOCKED


async def test_an_offline_status_of_the_device_list_does_not_hold_back_a_dump(
    fake: FakeStation,
) -> None:
    """Only the station's own word on the lock counts: the list's can be from before."""
    fake.params[1] = {1912: "4"}
    listed = dataclasses.replace(LOCK, raw={"params": [{"param_type": 1131, "param_value": "0"}]})
    hub = Station(STATION, _session(fake, SYNTHETIC.station_sn), sub_devices=[listed])
    try:
        await _offline(hub, fake, None)
        await hub.async_update()
        assert _state(hub) is LockState.LOCKED
    finally:
        await hub.async_close()


@pytest.mark.parametrize(
    ("block", "carried"),
    [
        ({1912: "4", 1131: "1"}, (1131, 1912)),
        ({1912: "4"}, (1912,)),
        ({1131: "0"}, (1131,)),
        ({1101: "80"}, ()),
    ],
    ids=["both", "state", "online", "neither"],
)
async def test_a_station_says_which_lock_parameters_its_dump_carries(
    fake: FakeStation, block: dict[int, str], carried: tuple[int, ...]
) -> None:
    """Of its locks only, and not what just the device list names."""
    fake.params[1] = dict(block)
    fake.params[2] = {7500: CLOSED_BOTH, 1131: "1"}
    listed = dataclasses.replace(
        LOCK, raw={"params": [{"param_type": p, "param_value": "1"} for p in (1131, 1912)]}
    )
    hub = Station(
        STATION, _session(fake, SYNTHETIC.station_sn), sub_devices=[listed, PAIRED_GARAGE]
    )
    try:
        assert hub._locks.dumped_params() == {}
        await hub.async_update()
        assert hub._locks.dumped_params() == {LOCK_SN: carried}
    finally:
        await hub.async_close()


@pytest.mark.parametrize("on_demand", [False, True], ids=["notify", "push"])
async def test_a_station_state_without_a_dump_says_nothing_about_its_lock(
    fake: FakeStation, on_demand: bool
) -> None:
    """A notify or a pushed mode gives the station a state before any dump came."""
    session = _session(fake, SYNTHETIC.station_sn)
    session.on_demand = on_demand
    hub = Station(STATION, session, sub_devices=[LOCK])
    try:
        if on_demand:
            session.note_guard_mode(GuardMode.HOME)
        else:
            session._param_state.apply_notify(255, {1224: "1"})
        assert hub.state is not None
        assert hub._locks.dumped_params() == {}
    finally:
        await hub.async_close()


async def test_the_own_dump_of_a_lock_counts_whatever_its_offline_status(
    fake: FakeStation,
) -> None:
    """A lock that is its own station answers the dump itself, so it is reached."""
    fake.serial = LOCK_SN
    fake.static_key = static_key(LOCK_SN, fake.did)
    for block in (fake.params[0], fake.params[255]):
        block |= {6000: "4", 1131: "0"}
    own = dataclasses.replace(LOCK, station_sn=LOCK_SN, channel=0, p2p_did=SYNTHETIC.did)
    station = Station(own, _session(fake, LOCK_SN))
    try:
        await station.async_update()
        assert _state(station) is LockState.LOCKED
        assert station.note_lock_push(_push(516, _now_ms() + 1)) is True
        assert _state(station) is LockState.UNKNOWN
        await asyncio.sleep(0.005)
        await station.async_update()
        assert _state(station) is LockState.LOCKED
    finally:
        await station.async_close()


async def test_a_notify_locks_a_lock_its_station_lists_offline(
    hub: Station, fake: FakeStation
) -> None:
    """A change the station passes on comes from the lock, whatever its status says yet."""
    await _offline(hub, fake, "0")
    await hub.async_update()
    assert _state(hub) is LockState.UNKNOWN
    fake.send_json(
        FrameType.NOTIFY_PAYLOAD,
        {"cmd": 1912, "payload": {"type": UPDATE_CAMERA_INFO, "value": "4"}},
        device_channel=1,
    )
    async with asyncio.timeout(2):
        while _state(hub) is not LockState.LOCKED:
            await asyncio.sleep(0.005)


async def test_a_refused_dump_does_not_outdate_a_late_push(
    hub: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unlock push from before such a dump is still taken: the dump is no word of the lock."""
    monkeypatch.setattr(locks_module, "LOCK_REPORT_SLACK_SECONDS", 0)
    await _offline(hub, fake, "0")
    unlocked_at = _now_ms()
    await asyncio.sleep(0.005)
    await hub.async_update()
    assert _reported_ms(hub) > unlocked_at
    assert hub.note_lock_push(_push(258, unlocked_at)) is True
    assert _state(hub) is LockState.UNLOCKED
    assert not hub._locks.unsettled(LOCK_SN)


async def test_an_offline_lock_does_not_hold_back_another_lock_of_its_station(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read cut short after the other lock's block: its unlock counts at once."""
    other = dataclasses.replace(LOCK, device_sn="T8502P2000000002", channel=2)
    fake.params[1] = {1912: "4", 1131: "0"}
    fake.params[2] = {1912: "4", 1131: "1"}
    hub = Station(STATION, _session(fake, SYNTHETIC.station_sn), sub_devices=[LOCK, other])
    try:
        await _offline(hub, fake, "0")
        row = {"dev_type": 2, "param_type": 1912, "param_value": "3"}
        monkeypatch.setattr(
            fake,
            "send_param_dump",
            lambda **_: fake.send_json(FrameType.PARAM_NOTIFY, {"params": [row]}),
        )
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.2):
                await hub.async_update()
        reading = hub.lock_state(other.device_sn)
        assert reading is not None
        assert reading.state is LockState.UNLOCKED
        assert _state(hub) is LockState.UNKNOWN
    finally:
        await hub.async_close()


async def test_a_refused_dump_is_no_news_after_a_later_unlock_push(
    hub: Station, fake: FakeStation
) -> None:
    """Its value differs from the last one taken, but dates from before the push."""
    fake.params[1][1912] = "3"
    await hub.async_update()
    await asyncio.sleep(0.005)
    assert hub.note_lock_push(_push(262, _now_ms())) is True
    await asyncio.sleep(0.005)
    assert hub.note_lock_push(_push(516, _now_ms())) is True
    await asyncio.sleep(0.005)
    fake.params[1] |= {1912: "4", 1131: "0"}
    await hub.async_update()
    assert _state(hub) is LockState.UNKNOWN
    await asyncio.sleep(0.005)
    assert hub.note_lock_push(_push(258, _now_ms())) is True
    hub.update_sub_devices([LOCK])  # reads the held values again
    assert _state(hub) is LockState.UNLOCKED


async def test_a_lock_push_older_than_the_last_report_is_dropped(
    hub: Station, fake: FakeStation
) -> None:
    """A push about an earlier change (a redelivery, a late one) cannot move the state the
    station reported since; an unlock up to the slack before the report still can."""
    await hub.async_update()
    assert hub.note_lock_push(_push(259, _now_ms() - 3_600_000)) is False  # an hour old
    slack = LOCK_REPORT_SLACK_SECONDS * 1000
    assert hub.note_lock_push(_push(259, _reported_ms(hub) - slack - 1)) is False
    await hub.async_update()  # the station still reports locked
    assert hub.lock_state(LOCK_SN) == LockReading(
        state=LockState.LOCKED, source=LockStateSource.P2P, raw="4"
    )
    assert hub.note_lock_push(_push(259, _reported_ms(hub) - slack)) is True
    assert hub.lock_state(LOCK_SN).state is LockState.UNLOCKED  # type: ignore[union-attr]


async def test_a_lock_push_up_to_the_slack_before_the_locks_own_report_is_taken(
    hub: Station,
) -> None:
    """The lock's own report is dated by its arrival, a push by the lock's or the cloud's
    clock: a push up to the slack before the report may be the newer change and is taken;
    one dated earlier is about an earlier change and is dropped."""
    now = _now_ms()
    hub._locks._now_ms = lambda: now
    hub._locks.on_report(LOCK_SN, 4)
    slack = LOCK_REPORT_SLACK_SECONDS * 1000
    assert hub.note_lock_push(_push(259, now - slack - 1)) is False
    assert hub.lock_state(LOCK_SN).source is LockStateSource.LOCK  # type: ignore[union-attr]
    assert hub.note_lock_push(_push(259, now - slack)) is True
    assert hub.lock_state(LOCK_SN).state is LockState.UNLOCKED  # type: ignore[union-attr]
    assert hub.note_lock_push(_push(262, now - slack - 1)) is False  # older than that push


async def test_a_lock_push_older_than_the_bound_is_dropped(hub: Station) -> None:
    now = _now_ms()
    hub._locks._now_ms = lambda: now
    bound = LOCK_PUSH_MAX_AGE_SECONDS * 1000
    assert hub.note_lock_push(_push(262, now - bound - 1)) is False
    assert hub.lock_state(LOCK_SN) is None
    assert hub.note_lock_push(_push(262, now - bound)) is True


async def test_a_report_after_a_push_replaces_it_when_its_value_repeats(
    hub: Station, fake: FakeStation
) -> None:
    """A push-only state (jammed) lasts until the station's next report: a dump taken after
    the push gives the lock-state code again, though it did not move."""
    events = _events(hub)
    await hub.async_update()
    assert hub.note_lock_push(_push(517, _now_ms() - 1_000)) is True  # mechanical fault
    assert hub.lock_state(LOCK_SN).state is LockState.JAMMED  # type: ignore[union-attr]
    await hub.async_update()  # still "4"
    assert hub.lock_state(LOCK_SN) == LockReading(
        state=LockState.LOCKED, source=LockStateSource.P2P, raw="4"
    )
    assert _locks(events) == [
        (LockState.LOCKED, LockStateSource.P2P, "4"),
        (LockState.JAMMED, LockStateSource.PUSH, None),
        (LockState.LOCKED, LockStateSource.P2P, "4"),
    ]


def _listed(device: CloudDevice, param: int, updated_ms: int | None) -> CloudDevice:
    entry: dict[str, object] = {"param_type": param, "param_value": "4"}
    if updated_ms is not None:
        entry["update_time"] = updated_ms // 1000
    return dataclasses.replace(device, raw={**device.raw, "params": [entry]})


async def test_a_cloud_copy_replaces_a_push_only_when_dated_after_it(fake: FakeStation) -> None:
    station = Station(STATION, _session(fake, SYNTHETIC.station_sn))
    pushed = (_now_ms() // 1000 - 60) * 1000  # cloud times are whole seconds
    station.update_sub_devices([_listed(LOCK, 1912, pushed - 10_000)])
    assert station.note_lock_push(_push(259, pushed)) is True
    for updated in (pushed - 10_000, pushed, None):  # older, as old, undated
        station.update_sub_devices([_listed(LOCK, 1912, updated)])
        assert station.lock_state(LOCK_SN).state is LockState.UNLOCKED  # type: ignore[union-attr]
    station.update_sub_devices([_listed(LOCK, 1912, pushed + 60_000)])
    assert station.lock_state(LOCK_SN) == LockReading(
        state=LockState.LOCKED, source=LockStateSource.CLOUD, raw="4"
    )
    station.update_sub_devices([_listed(LOCK, 1912, pushed - 100_000)])  # an older copy
    slack = LOCK_REPORT_SLACK_SECONDS * 1000
    assert station.note_lock_push(_push(259, pushed + 60_000 - slack - 1)) is False


def _copy(device: CloudDevice, param: int, value: str, updated_ms: int | None) -> CloudDevice:
    entry: dict[str, object] = {"param_type": param, "param_value": value}
    if updated_ms is not None:
        entry["update_time"] = updated_ms // 1000
    return dataclasses.replace(device, raw={**device.raw, "params": [entry]})


async def test_a_changed_cloud_copy_older_than_the_locks_reading_is_dropped(
    fake: FakeStation,
) -> None:
    """The newest report wins: a cloud copy of another value dated before the lock's own
    report by more than the slack is about an earlier state; an unlocked one inside the
    slack is taken over a locked report."""
    station = Station(STATION, _session(fake, SYNTHETIC.station_sn), sub_devices=[LOCK])
    station._locks.on_report(LOCK_SN, 4)  # the lock reports locked (its arrival: now)
    reading = station.lock_state(LOCK_SN)
    assert reading is not None
    assert reading.observed_at is not None
    held = -(-int(reading.observed_at * 1000) // 1000) * 1000  # whole seconds, rounded up
    slack = LOCK_REPORT_SLACK_SECONDS * 1000
    station.update_sub_devices([_copy(LOCK, 1912, "3", held - slack - 1000)])
    assert station.lock_state(LOCK_SN) == reading
    station.update_sub_devices([_copy(LOCK, 1912, "3", held - slack)])
    assert station.lock_state(LOCK_SN) == LockReading(
        state=LockState.UNLOCKED, source=LockStateSource.CLOUD, raw="3"
    )


async def test_an_undated_cloud_copy_never_replaces_a_dated_reading(fake: FakeStation) -> None:
    station = Station(STATION, _session(fake, SYNTHETIC.station_sn))
    station.update_sub_devices([_copy(LOCK, 1912, "4", None)])
    undated = station.lock_state(LOCK_SN)
    assert undated == LockReading(state=LockState.LOCKED, source=LockStateSource.CLOUD, raw="4")
    assert undated.observed_at is None
    station.update_sub_devices([_copy(LOCK, 1912, "3", None)])  # undated over undated
    assert station.lock_state(LOCK_SN).state is LockState.UNLOCKED  # type: ignore[union-attr]
    assert station.note_lock_push(_push(264, _now_ms()))  # locked from the app
    station.update_sub_devices([_copy(LOCK, 1912, "7", None)])
    assert station.lock_state(LOCK_SN).state is LockState.LOCKED  # type: ignore[union-attr]


async def test_the_locks_own_report_makes_the_stations_older_value_news(
    hub: Station, fake: FakeStation
) -> None:
    """The lock's own report (over the station or MQTT) becomes the lock's last value, as
    one value is kept per lock: a dump that still holds the value from before it is taken
    again."""
    fake.params[1][1912] = "3"
    await hub.async_update()
    hub._locks.on_report(LOCK_SN, 4)
    assert hub.lock_state(LOCK_SN).source is LockStateSource.LOCK  # type: ignore[union-attr]
    await hub.async_update()  # the station still holds "3"
    assert hub.lock_state(LOCK_SN) == LockReading(
        state=LockState.UNLOCKED, source=LockStateSource.P2P, raw="3"
    )


async def test_a_lock_without_a_dump_reads_the_cloud_copy(fake: FakeStation) -> None:
    station = Station(STATION, _session(fake, SYNTHETIC.station_sn))
    events = _events(station)
    listed = dataclasses.replace(LOCK, raw={"params": [{"param_type": 1912, "param_value": "7"}]})
    station.update_sub_devices([listed])
    assert station.lock_state(LOCK_SN) == LockReading(
        state=LockState.LOCKING, source=LockStateSource.CLOUD, raw="7"
    )
    station.update_sub_devices([listed])
    assert len(_locks(events)) == 1


async def test_a_parameter_notify_names_its_source(hub: Station, fake: FakeStation) -> None:
    events = _events(hub)
    await hub.async_update()
    hub.session._param_state._param_origin[(1, 1912)] = ParamOrigin.NOTIFY
    hub.session._param_state._params[(1, 1912)] = "6"
    hub._refresh_doors()
    assert _locks(events)[-1] == (LockState.UNLOCKING, LockStateSource.NOTIFY, "6")


async def test_a_lock_that_is_its_own_station_reads_6000(fake: FakeStation) -> None:
    fake.serial = "T8502P2000000002"
    fake.static_key = static_key(fake.serial, fake.did)
    device = CloudDevice(
        device_sn="T8502P2000000002",
        device_type=52,
        name="Back",
        p2p_did=SYNTHETIC.did,
        station_sn="T8502P2000000002",
    )
    station = Station(device, _session(fake, device.device_sn))
    fake.params[0] |= {1912: "3", 6000: "4"}
    fake.params[255] |= {1912: "3", 6000: "4"}
    try:
        await station.async_update()
        reading = station.lock_state(device.device_sn)
        assert station.note_lock_push(_push(259, _now_ms() - 1_000, device.device_sn))
        await station.async_update()  # a dump after the push, the same value
        again = station.lock_state(device.device_sn)
    finally:
        await station.async_close()
    assert reading is not None
    assert (reading.state, reading.raw) == (LockState.LOCKED, "4")
    assert again == reading


async def test_a_lock_that_is_its_own_station_dates_its_cloud_copy(fake: FakeStation) -> None:
    fake.serial = "T8502P2000000002"
    fake.static_key = static_key(fake.serial, fake.did)
    device = CloudDevice(
        device_sn="T8502P2000000002",
        device_type=52,
        name="Back",
        p2p_did=SYNTHETIC.did,
        station_sn="T8502P2000000002",
    )
    station = Station(device, _session(fake, device.device_sn))
    pushed = (_now_ms() // 1000 - 60) * 1000
    try:
        await station.async_update()  # no 6000 in the dump: the cloud's copy
        station.apply_cloud_device(_listed(device, 6000, pushed - 10_000))
        assert station.note_lock_push(_push(259, pushed, device.device_sn))
        station.apply_cloud_device(_listed(device, 6000, pushed - 10_000))
        unchanged = station.lock_state(device.device_sn)
        station.apply_cloud_device(_listed(device, 6000, pushed + 10_000))
        replaced = station.lock_state(device.device_sn)
    finally:
        await station.async_close()
    assert unchanged is not None
    assert unchanged.state is LockState.UNLOCKED
    assert replaced == LockReading(state=LockState.LOCKED, source=LockStateSource.CLOUD, raw="4")


# ── garage doors ─────────────────────────────────────────────────────────────


@pytest.fixture
async def garage(fake: FakeStation) -> AsyncIterator[Station]:
    """The standalone unit of :func:`_own_garage`, updated."""
    station = _own_garage(fake)
    await station.async_update()
    yield station
    await station.async_close()


def _own_garage(fake: FakeStation) -> Station:
    """A standalone T8453 with both doors bound and closed, door commands moving them."""
    fake.serial = GARAGE_SN
    fake.static_key = static_key(GARAGE_SN, fake.did)
    fake.garage_moves = True
    for block in (fake.params[0], fake.params[255]):
        block |= {7500: CLOSED_BOTH, 7501: "3", 7502: "15"}
    device = CloudDevice(
        device_sn=GARAGE_SN,
        device_type=133,
        name="Garage",
        p2p_did=SYNTHETIC.did,
        station_sn=GARAGE_SN,
    )
    return Station(device, _session(fake, GARAGE_SN))


def _paired_garage(fake: FakeStation) -> Station:
    """A HomeBase with a garage camera on channel 2, both doors bound and closed."""
    fake.params[2] = {7500: CLOSED_BOTH, 7501: "3", 7502: "15"}
    return Station(STATION, _session(fake, SYNTHETIC.station_sn), sub_devices=[PAIRED_GARAGE])


def _door(door: int, state: GarageDoorState, *, motor: bool = True) -> GarageDoor:
    return GarageDoor(
        device_sn=GARAGE_SN,
        door=door,
        motor_bound=motor,
        sensor_bound=True,
        sensor_calibrated=True,
        state=state,
    )


async def test_the_doors_a_unit_reports_and_their_state(garage: Station) -> None:
    closed = GarageDoorState.CLOSED
    assert garage.garage_doors() == (_door(1, closed), _door(2, closed))
    assert garage.garage_doors(GARAGE_SN) == garage.garage_doors()


async def test_open_sends_the_apps_body_and_waits_for_the_door(
    garage: Station, fake: FakeStation
) -> None:
    fake.garage_report_delay = 0.2
    events = _events(garage)
    assert await garage.async_open_garage_door(GARAGE_SN, 2) is GarageDoorState.OPEN
    assert fake.doorbell_payloads[-1] == {
        "commandType": 7500,
        "data": {"type": 3, "user_name": "Nick", "source": 0, "disable_push": 0, "cmdType": 0},
    }
    assert _doors(events) == [
        (2, GarageDoorState.OPENING, GarageDoorSource.COMMAND),
        (2, GarageDoorState.OPEN, GarageDoorSource.NOTIFY),
    ]
    assert garage.garage_doors()[1].state is GarageDoorState.OPEN
    assert await garage.async_close_garage_door(GARAGE_SN, 2) is GarageDoorState.CLOSED
    assert fake.doorbell_payloads[-1]["data"]["type"] == 2


@pytest.mark.parametrize("own", [True, False], ids=["its-own-station", "paired"])
async def test_a_door_command_goes_to_the_station_itself_only_for_a_unit_that_is_one(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, own: bool
) -> None:
    """A unit that is its own station gets its door command as its station-level queries
    do: the cloud gives it no channel here, so byte 2 holds 255 (-1). A garage camera
    paired to a hub gets it on its own channel."""
    station = _own_garage(fake) if own else _paired_garage(fake)
    serial = GARAGE_SN if own else PAIRED_GARAGE.device_sn
    monkeypatch.setattr(fake, "doorbell_receipt_code", lambda: -1)
    try:
        await station.async_update()
        with pytest.raises(CommandRejectedError):
            await station.async_open_garage_door(serial, 2)
    finally:
        await station.async_close()
    assert [subheader[2] for subheader in fake.doorbell_subheaders] == [0xFF if own else 2]


async def test_a_door_in_the_asked_state_sends_nothing(garage: Station, fake: FakeStation) -> None:
    assert await garage.async_close_garage_door(GARAGE_SN, 1) is GarageDoorState.CLOSED
    assert fake.doorbell_payloads == []


def _report(fake: FakeStation, value: str) -> None:
    """The unit's door-state parameter reads ``value`` from now on; nothing is notified."""
    fake.params[0][7500] = fake.params[255][7500] = value


async def test_a_door_that_moved_unreported_is_read_before_a_command(
    garage: Station, fake: FakeStation
) -> None:
    """Held closed, open in fact: the close is sent."""
    _report(fake, "9")
    assert garage.garage_doors()[0].state is GarageDoorState.CLOSED
    assert await garage.async_close_garage_door(GARAGE_SN, 1) is GarageDoorState.CLOSED
    assert [p["data"]["type"] for p in fake.doorbell_payloads] == [0]


async def test_a_door_that_reached_the_asked_state_unreported_gets_no_command(
    garage: Station, fake: FakeStation
) -> None:
    """Held closed, open in fact: an open sends nothing."""
    _report(fake, "9")
    assert await garage.async_open_garage_door(GARAGE_SN, 1) is GarageDoorState.OPEN
    assert fake.doorbell_payloads == []


async def test_a_door_known_only_from_the_cloud_is_read_before_a_command(
    fake: FakeStation,
) -> None:
    """The first command after a start, before any dump: the cloud's copy says closed."""
    station = _own_garage(fake)
    _report(fake, "9")
    listed = {7500: CLOSED_BOTH, 7501: "3", 7502: "15"}
    raw = {"params": [{"param_type": k, "param_value": v} for k, v in listed.items()]}
    station = Station(dataclasses.replace(station.device, raw=raw), _session(fake, GARAGE_SN))
    station.update_sub_devices([])
    try:
        assert station.garage_doors()[0].state is GarageDoorState.CLOSED
        assert await station.async_close_garage_door(GARAGE_SN, 1) is GarageDoorState.CLOSED
    finally:
        await station.async_close()
    assert [p["data"]["type"] for p in fake.doorbell_payloads] == [0]


async def test_a_paired_unit_is_read_on_its_own_channel(fake: FakeStation) -> None:
    station = _paired_garage(fake)
    try:
        await station.async_update()
        fake.params[2][7500] = "9"
        serial = PAIRED_GARAGE.device_sn
        assert await station.async_open_garage_door(serial, 1) is GarageDoorState.OPEN
    finally:
        await station.async_close()
    assert fake.doorbell_payloads == []


async def test_a_door_that_cannot_be_read_gets_no_command(
    garage: Station, fake: FakeStation
) -> None:
    """The read is bounded by the call's ``timeout``, and the unit is free afterwards."""
    fake.answer_params = False
    async with asyncio.timeout(3):
        with pytest.raises(DoorStateReadError, match="no command was sent: no reply") as err:
            await garage.async_open_garage_door(GARAGE_SN, 1, timeout=0.3)
    assert isinstance(err.value, DeviceTimeoutError)
    assert err.value.device_sn == GARAGE_SN
    assert GARAGE_SN not in str(err.value)
    assert fake.doorbell_payloads == []
    fake.answer_params = True
    assert await garage.async_open_garage_door(GARAGE_SN, 1) is GarageDoorState.OPEN


async def test_a_link_lost_during_the_read_sends_no_command(
    garage: Station, fake: FakeStation
) -> None:
    fake.answer_params = False
    task = asyncio.create_task(garage.async_open_garage_door(GARAGE_SN, 1))
    await asyncio.sleep(0.05)
    garage.session._teardown("lost", cause=DisconnectCause.LINK_SILENT)
    async with asyncio.timeout(3):
        with pytest.raises(DoorStateReadError) as err:
            await task
    assert isinstance(err.value.__cause__, StationUnreachableError)
    assert fake.doorbell_payloads == []


@pytest.mark.parametrize("failure", [KeyRejectedError("refused"), SignalingError("refused")])
async def test_another_connect_failure_of_the_read_keeps_its_type(
    garage: Station,
    fake: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    failure: EufySecurityError,
) -> None:
    async def refuse(**_kwargs: object) -> None:
        raise failure

    monkeypatch.setattr(garage.session, "async_get_params", refuse)
    with pytest.raises(type(failure)) as err:
        await garage.async_open_garage_door(GARAGE_SN, 1)
    assert err.value is failure
    assert fake.doorbell_payloads == []


@pytest.mark.parametrize("error", [DeviceTimeoutError, StationUnreachableError])
async def test_an_error_of_the_command_itself_is_not_a_read_error(
    garage: Station, monkeypatch: pytest.MonkeyPatch, error: type[CommunicationError]
) -> None:
    """The command may have gone out, so the error must not say that none was sent."""
    failure = error("no answer to the command")

    async def fail(*_args: object, **_kwargs: object) -> None:
        raise failure

    monkeypatch.setattr(garage.session, "async_run_recipe", fail)
    with pytest.raises(error) as err:
        await garage.async_open_garage_door(GARAGE_SN, 1)
    assert err.value is failure


async def test_the_read_has_its_own_bound(
    garage: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A camera that answers no read fails the call long before the door's own wait ends."""
    monkeypatch.setattr(garage_module, "PARAM_QUERY_TIMEOUT", 0.2)
    fake.answer_params = False
    async with asyncio.timeout(3):
        with pytest.raises(DoorStateReadError, match="no reply from the station"):
            await garage.async_open_garage_door(GARAGE_SN, 1)


async def test_a_second_command_during_the_read_is_busy(garage: Station, fake: FakeStation) -> None:
    fake.answer_params = False
    first = asyncio.create_task(garage.async_open_garage_door(GARAGE_SN, 1))
    await asyncio.sleep(0.05)
    with pytest.raises(DeviceBusyError):
        await garage.async_open_garage_door(GARAGE_SN, 1)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    assert fake.doorbell_payloads == []
    assert garage.garage_doors()[0].state is GarageDoorState.CLOSED


async def test_a_unit_whose_dump_lacks_the_door_state_keeps_the_last_known_one(
    garage: Station, fake: FakeStation
) -> None:
    del fake.params[0][7500], fake.params[255][7500]
    assert await garage.async_close_garage_door(GARAGE_SN, 1) is GarageDoorState.CLOSED
    assert fake.doorbell_payloads == []


async def test_an_unknown_door_needs_operate(garage: Station, fake: FakeStation) -> None:
    fake.params[0][7500] = fake.params[255][7500] = "16"  # door 1 unknown
    await garage.async_update()
    with pytest.raises(DoorStateUnknownError, match="operate=True"):
        await garage.async_open_garage_door(GARAGE_SN, 1)
    assert fake.doorbell_payloads == []
    assert await garage.async_open_garage_door(GARAGE_SN, 1, operate=True) is (GarageDoorState.OPEN)
    assert fake.doorbell_payloads[-1]["data"]["type"] == 4


async def test_operate_waits_past_an_unknown_report_for_a_known_state(
    garage: Station, fake: FakeStation
) -> None:
    fake.params[0][7500] = fake.params[255][7500] = "16"  # door 1 unknown
    await garage.async_update()
    fake.garage_moves = False
    task = asyncio.create_task(garage.async_open_garage_door(GARAGE_SN, 1, operate=True))
    async with asyncio.timeout(3):
        while not fake.doorbell_payloads:
            await asyncio.sleep(0.01)
    fake.send_json(0x0547, {"cmd": 7500, "payload": {"door_id": 1, "type": 16 | 8}})
    await asyncio.sleep(0.2)
    assert not task.done()
    fake.send_json(0x0547, {"cmd": 7500, "payload": {"door_id": 1, "type": 2 | 8}})
    assert await task is GarageDoorState.CLOSED


async def test_only_doors_with_a_motor_or_sensor_are_listed(
    garage: Station, fake: FakeStation
) -> None:
    fake.params[0][7501] = fake.params[255][7501] = "1"
    fake.params[0][7502] = fake.params[255][7502] = "1"
    await garage.async_update()
    assert [d.door for d in garage.garage_doors()] == [1]


async def test_a_door_without_a_motor_or_another_number_is_refused(
    garage: Station, fake: FakeStation
) -> None:
    fake.params[0][7501] = fake.params[255][7501] = "1"
    await garage.async_update()
    assert garage.garage_doors()[1] == _door(2, GarageDoorState.CLOSED, motor=False)
    with pytest.raises(UnsupportedError, match="no motor bound to door 2"):
        await garage.async_open_garage_door(GARAGE_SN, 2)
    with pytest.raises(ValueError, match="door 3"):
        await garage.async_open_garage_door(GARAGE_SN, 3)
    assert fake.doorbell_payloads == []


async def test_a_second_command_while_one_waits_is_busy(garage: Station, fake: FakeStation) -> None:
    fake.garage_report_delay = 0.5
    first = asyncio.create_task(garage.async_open_garage_door(GARAGE_SN, 1))
    async with asyncio.timeout(3):
        while not fake.doorbell_payloads:
            await asyncio.sleep(0.01)
    with pytest.raises(DeviceBusyError):
        await garage.async_open_garage_door(GARAGE_SN, 2)
    assert await first is GarageDoorState.OPEN
    assert len(fake.doorbell_payloads) == 1


async def test_no_report_times_out_and_restores_the_state(
    garage: Station, fake: FakeStation
) -> None:
    fake.garage_moves = False
    events = _events(garage)
    with pytest.raises(DeviceTimeoutError, match="door 1 reported no open") as err:
        await garage.async_open_garage_door(GARAGE_SN, 1, timeout=0.3)
    assert not isinstance(err.value, DoorStateReadError)  # the command went out
    assert _doors(events) == [
        (1, GarageDoorState.OPENING, GarageDoorSource.COMMAND),
        (1, GarageDoorState.CLOSED, GarageDoorSource.P2P),
    ]
    assert garage.garage_doors()[0].state is GarageDoorState.CLOSED


async def test_a_refused_command_leaves_the_door_as_reported(
    garage: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fake, "doorbell_receipt_code", lambda: -1)
    events = _events(garage)
    with pytest.raises(CommandRejectedError):
        await garage.async_open_garage_door(GARAGE_SN, 1)
    assert _doors(events) == []


async def test_an_unsolicited_notify_moves_the_door(garage: Station, fake: FakeStation) -> None:
    events = _events(garage)
    fake.send_json(0x0547, {"cmd": 7500, "payload": {"door_id": 1, "type": 9}})
    async with asyncio.timeout(3):
        while not _doors(events):
            await asyncio.sleep(0.01)
    assert _doors(events) == [(1, GarageDoorState.OPEN, GarageDoorSource.NOTIFY)]


async def _notified(events: list[Event], count: int) -> None:
    async with asyncio.timeout(3):
        while len(_doors(events)) < count:
            await asyncio.sleep(0.01)


@pytest.mark.parametrize(
    "case",
    [
        (CLOSED_BOTH, 9, GarageDoorState.CLOSED, GarageDoorState.OPEN),
        ("9", 10, GarageDoorState.OPEN, GarageDoorState.CLOSED),
    ],
)
async def test_a_dump_after_a_door_notify_restores_the_value_the_notify_replaced(
    garage: Station,
    fake: FakeStation,
    case: tuple[str, int, GarageDoorState, GarageDoorState],
) -> None:
    """The notify's bits become the held door-state parameter, so a later dump that still
    carries the value from before the notify (a later notify missed) is news again."""
    dumped, notified, before, after = case
    fake.params[0][7500] = fake.params[255][7500] = dumped
    await garage.async_update()
    assert garage.garage_doors()[0].state is before
    events = _events(garage)
    fake.send_json(0x0547, {"cmd": 7500, "payload": {"door_id": 1, "type": notified}})
    await _notified(events, 1)
    assert garage.garage_doors()[0].state is after
    assert garage.state is not None
    assert garage.state.setting_params[7500] == str(notified)
    garage.update_sub_devices([])  # a device-list refresh re-reads the held value
    assert garage.garage_doors()[0].state is after
    await garage.async_update()  # the station still reports ``dumped``
    assert garage.garage_doors()[0].state is before
    assert _doors(events) == [
        (1, after, GarageDoorSource.NOTIFY),
        (1, before, GarageDoorSource.P2P),
    ]


async def _sent(fake: FakeStation) -> None:
    async with asyncio.timeout(3):
        while not fake.doorbell_payloads:
            await asyncio.sleep(0.01)


@pytest.mark.parametrize("door_id", [{"door_id": 1}, {}])
async def test_a_report_of_another_state_ends_the_wait_at_once(
    garage: Station, fake: FakeStation, door_id: dict[str, int]
) -> None:
    """The door's report ends a command's wait whatever it says, as the app ends its wait:
    the reported state is shown at once and the call raises. A report of the other door
    (``door_id`` 2) is shown and the wait goes on; one without ``door_id`` names both."""
    fake.garage_moves = False
    events = _events(garage)
    task = asyncio.create_task(garage.async_open_garage_door(GARAGE_SN, 1))
    await _sent(fake)
    await _notified(events, 1)  # the receipt is processed: the door reads opening
    fake.send_json(0x0547, {"cmd": 7500, "payload": {"door_id": 2, "type": 2 | 4}})
    await _notified(events, 2)
    assert [d.state for d in garage.garage_doors()] == [
        GarageDoorState.OPENING,
        GarageDoorState.OPEN,
    ]
    assert not task.done()
    fake.send_json(0x0547, {"cmd": 7500, "payload": {**door_id, "type": 2 | 8}})
    async with asyncio.timeout(1):
        with pytest.raises(DoorNotMovedError, match="door 1 reported closed") as err:
            await task
    assert (err.value.door, err.value.state, err.value.device_sn) == (
        1,
        GarageDoorState.CLOSED,
        GARAGE_SN,
    )
    assert _doors(events) == [
        (1, GarageDoorState.OPENING, GarageDoorSource.COMMAND),
        (2, GarageDoorState.OPEN, GarageDoorSource.NOTIFY),
        (1, GarageDoorState.CLOSED, GarageDoorSource.NOTIFY),
        (2, GarageDoorState.CLOSED, GarageDoorSource.NOTIFY),
    ]
    fake.garage_moves = True  # the camera takes the next command
    assert await garage.async_open_garage_door(GARAGE_SN, 1) is GarageDoorState.OPEN


async def test_an_unknown_report_ends_an_open_or_close(garage: Station, fake: FakeStation) -> None:
    fake.params[0][7500] = fake.params[255][7500] = "6"  # door 1 closed, door 2 open
    await garage.async_update()
    fake.garage_moves = False
    events = _events(garage)
    task = asyncio.create_task(garage.async_close_garage_door(GARAGE_SN, 2))
    await _sent(fake)
    await _notified(events, 1)  # the receipt is processed: the door reads closing
    fake.send_json(0x0547, {"cmd": 7500, "payload": {"door_id": 2, "type": 2 | 32}})
    async with asyncio.timeout(1):
        with pytest.raises(DoorNotMovedError, match="door 2 reported unknown"):
            await task
    assert garage.garage_doors()[1].state is GarageDoorState.UNKNOWN
    assert _doors(events) == [
        (2, GarageDoorState.CLOSING, GarageDoorSource.COMMAND),
        (2, GarageDoorState.UNKNOWN, GarageDoorSource.NOTIFY),
    ]


async def test_a_report_before_the_receipt_shows_no_movement(
    garage: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A door that reports the asked state before the command's receipt is handled reads
    that state, never opening after it."""
    fake.garage_moves = False
    events = _events(garage)
    run = garage.session.async_run_recipe

    async def run_then_report(*args: Any, **kwargs: Any) -> Any:
        result = await run(*args, **kwargs)
        fake.send_json(0x0547, {"cmd": 7500, "payload": {"door_id": 1, "type": 1 | 8}})
        await _notified(events, 1)
        return result

    monkeypatch.setattr(garage.session, "async_run_recipe", run_then_report)
    assert await garage.async_open_garage_door(GARAGE_SN, 1) is GarageDoorState.OPEN
    assert _doors(events) == [(1, GarageDoorState.OPEN, GarageDoorSource.NOTIFY)]


async def _cancelled_while_moving(garage: Station, fake: FakeStation, door: int = 1) -> None:
    """Open ``door`` against a camera that only takes the command, then cancel the call
    once the command is taken (the door reads opening)."""
    fake.garage_moves = False
    task = asyncio.create_task(garage.async_open_garage_door(GARAGE_SN, door))
    async with asyncio.timeout(3):
        while garage.garage_doors()[door - 1].state is not GarageDoorState.OPENING:
            await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_a_cancelled_open_keeps_the_door_opening_and_a_close_is_sent(
    garage: Station, fake: FakeStation
) -> None:
    """A taken command whose call is cancelled leaves the door moving until its report, and
    the next close of the door (last reported closed) is sent, not answered at once."""
    events = _events(garage)
    await _cancelled_while_moving(garage, fake)
    assert garage.garage_doors()[0].state is GarageDoorState.OPENING
    fake.garage_moves = True
    fake.garage_report_delay = 0.1
    closing = asyncio.create_task(garage.async_close_garage_door(GARAGE_SN, 1))
    async with asyncio.timeout(3):
        while len(fake.doorbell_payloads) < 2:
            await asyncio.sleep(0.01)
    assert await closing is GarageDoorState.CLOSED
    assert [p["data"]["type"] for p in fake.doorbell_payloads] == [1, 0]
    assert _doors(events) == [
        (1, GarageDoorState.OPENING, GarageDoorSource.COMMAND),
        (1, GarageDoorState.CLOSING, GarageDoorSource.COMMAND),
        (1, GarageDoorState.CLOSED, GarageDoorSource.NOTIFY),
    ]


async def test_a_moving_door_that_would_read_unknown_can_be_reversed(
    garage: Station, fake: FakeStation
) -> None:
    await _cancelled_while_moving(garage, fake)
    _report(fake, "16")  # door 1 unknown between its sensors
    fake.garage_moves = True
    assert await garage.async_close_garage_door(GARAGE_SN, 1) is GarageDoorState.CLOSED
    assert [p["data"]["type"] for p in fake.doorbell_payloads] == [1, 0]


def _hold_expiry(garage: Station, door: int = 1) -> asyncio.TimerHandle:
    return garage._garage._hold_expiry[(GARAGE_SN, door)]


def _takes(garage: Station) -> list[float]:
    """Loop times of the door's moving events (the device took a command)."""
    loop = asyncio.get_running_loop()
    seen: list[float] = []

    def record(event: Event) -> None:
        if isinstance(event, GarageDoorChanged) and event.source is GarageDoorSource.COMMAND:
            seen.append(loop.time())

    garage.subscribe(record)
    return seen


async def test_a_cancelled_doors_moving_state_expires_the_confirm_bound_after_the_take(
    garage: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no report, the hold ends ``GARAGE_CONFIRM_TIMEOUT`` after the take, as the app's
    wait does: the door reads its last report again, with an event, and a close of the
    closed door returns at once."""
    monkeypatch.setattr(garage_module, "GARAGE_CONFIRM_TIMEOUT", 0.6)
    loop = asyncio.get_running_loop()
    takes = _takes(garage)
    events = _events(garage)
    fake.garage_moves = False
    task = asyncio.create_task(garage.async_open_garage_door(GARAGE_SN, 1, timeout=10))
    await _notified(events, 1)
    await asyncio.sleep(0.3)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert _hold_expiry(garage).when() == pytest.approx(takes[0] + 0.6, abs=0.02)
    assert garage.garage_doors()[0].state is GarageDoorState.OPENING
    await _notified(events, 2)
    assert loop.time() >= takes[0] + 0.6
    assert garage.garage_doors()[0].state is GarageDoorState.CLOSED
    assert _doors(events) == [
        (1, GarageDoorState.OPENING, GarageDoorSource.COMMAND),
        (1, GarageDoorState.CLOSED, GarageDoorSource.P2P),
    ]
    assert not garage._garage._hold_expiry
    assert await garage.async_close_garage_door(GARAGE_SN, 1) is GarageDoorState.CLOSED
    assert len(fake.doorbell_payloads) == 1


async def test_a_command_taken_on_a_held_door_ends_its_expiry_and_its_cancel_restarts_it(
    garage: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The next taken command replaces the hold and its bound; cancelled in turn, it holds
    the door until ``GARAGE_CONFIRM_TIMEOUT`` after its own take."""
    monkeypatch.setattr(garage_module, "GARAGE_CONFIRM_TIMEOUT", 0.6)
    loop = asyncio.get_running_loop()
    takes = _takes(garage)
    await _cancelled_while_moving(garage, fake)
    first = _hold_expiry(garage)
    events = _events(garage)
    await asyncio.sleep(0.3)
    task = asyncio.create_task(garage.async_close_garage_door(GARAGE_SN, 1, timeout=10))
    await _notified(events, 1)  # closing: taken
    assert first.cancelled()
    assert not garage._garage._hold_expiry
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert _hold_expiry(garage).when() == pytest.approx(takes[1] + 0.6, abs=0.02)
    await asyncio.sleep(takes[0] + 0.7 - loop.time())
    assert garage.garage_doors()[0].state is GarageDoorState.CLOSING
    await _notified(events, 2)
    assert loop.time() >= takes[1] + 0.6
    assert _doors(events) == [
        (1, GarageDoorState.CLOSING, GarageDoorSource.COMMAND),
        (1, GarageDoorState.CLOSED, GarageDoorSource.P2P),
    ]


async def test_closing_the_station_cancels_a_held_doors_expiry(
    garage: Station, fake: FakeStation
) -> None:
    await _cancelled_while_moving(garage, fake)
    timer = _hold_expiry(garage)
    await garage.async_close()
    assert timer.cancelled()
    assert not garage._garage._hold_expiry


def _door_param(value: str) -> dict[str, Any]:
    return {"params": [{"dev_type": 255, "param_type": 7500, "param_value": value}]}


# (report, door 1 after it): a report of door 1, or one that changes door 1, ends the hold
_HOLD_REPORTS: Final = (
    ((0x0547, {"cmd": 7500, "payload": {"door_id": 1, "type": 1 | 8}}), GarageDoorState.OPEN),
    ((0x0547, {"cmd": 7500, "payload": {"door_id": 1, "type": 2 | 8}}), GarageDoorState.CLOSED),
    ((0x0547, {"cmd": 7500, "payload": {"door_id": 2, "type": 1 | 4}}), GarageDoorState.OPEN),
    ((0x0547, {"cmd": 7500, "payload": {"door_id": 2, "type": 2 | 4}}), GarageDoorState.OPENING),
    (
        (FrameType.PARAM_NOTIFY, _door_param("5")),
        GarageDoorState.OPEN,
    ),
    (
        (FrameType.PARAM_NOTIFY, _door_param("6")),
        GarageDoorState.OPENING,
    ),
)


@pytest.mark.parametrize(
    ("report", "after"),
    _HOLD_REPORTS,
    ids=[
        "door-notify-open",
        "door-notify-closed",
        "other-notify-door-changed",
        "other-notify-door-unchanged",
        "param-door-changed",
        "param-door-unchanged",
    ],
)
async def test_a_cancelled_doors_moving_state_lasts_until_its_report(
    garage: Station,
    fake: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    report: tuple[int, dict[str, Any]],
    after: GarageDoorState,
) -> None:
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 30.0)
    await _cancelled_while_moving(garage, fake)
    timer = _hold_expiry(garage)
    events = _events(garage)
    fake.send_json(*report)
    await _notified(events, 1)  # door 1 changes, else door 2 opens
    assert garage.garage_doors()[0].state is after
    held = after is GarageDoorState.OPENING
    assert timer.cancelled() is not held
    assert ((GARAGE_SN, 1) in garage._garage._hold_expiry) is held
    assert (1, after, GarageDoorSource.COMMAND) not in _doors(events)
    if after is GarageDoorState.OPENING:
        assert [e[0] for e in _doors(events)] == [2]
    else:
        assert _doors(events)[0][:2] == (1, after)


async def test_a_cancel_before_the_command_is_taken_leaves_the_reported_state(
    garage: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cancelled before the receipt: the door reads its report and a close of the closed
    door sends nothing."""
    events = _events(garage)
    entered = asyncio.Event()

    async def never_taken(*args: Any, **kwargs: Any) -> Any:
        entered.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(garage.session, "async_run_recipe", never_taken)
    task = asyncio.create_task(garage.async_open_garage_door(GARAGE_SN, 1))
    async with asyncio.timeout(3):
        await entered.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert garage.garage_doors()[0].state is GarageDoorState.CLOSED
    assert await garage.async_close_garage_door(GARAGE_SN, 1) is GarageDoorState.CLOSED
    assert _doors(events) == []


async def test_a_later_command_that_is_not_taken_keeps_the_earlier_moving_state(
    garage: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refused close after a cancelled open: the open is still unconfirmed, so the door
    reads opening."""
    await _cancelled_while_moving(garage, fake)
    timer = _hold_expiry(garage)
    events = _events(garage)
    monkeypatch.setattr(fake, "doorbell_receipt_code", lambda: -1)
    with pytest.raises(CommandRejectedError):
        await garage.async_close_garage_door(GARAGE_SN, 1)
    assert garage.garage_doors()[0].state is GarageDoorState.OPENING
    assert _doors(events) == []
    assert _hold_expiry(garage) is timer
    assert not timer.cancelled()


async def test_a_new_state_while_a_later_command_is_sent_ends_the_earlier_moving_state(
    garage: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A report that changes the door before the next command is taken ends the cancelled
    command's moving state, though it does not end the new command's wait."""
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 30.0)
    await _cancelled_while_moving(garage, fake)
    events = _events(garage)
    entered = asyncio.Event()

    async def never_taken(*args: Any, **kwargs: Any) -> Any:
        entered.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(garage.session, "async_run_recipe", never_taken)
    task = asyncio.create_task(garage.async_close_garage_door(GARAGE_SN, 1))
    async with asyncio.timeout(3):
        await entered.wait()
    fake.send_json(FrameType.PARAM_NOTIFY, _door_param("24"))  # door 1 unknown
    await _notified(events, 1)
    assert not task.done()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert garage.garage_doors()[0].state is GarageDoorState.UNKNOWN
    assert _doors(events) == [(1, GarageDoorState.UNKNOWN, GarageDoorSource.P2P)]


async def test_a_new_state_that_does_not_end_a_taken_commands_wait_keeps_it_moving(
    garage: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 30.0)
    fake.garage_moves = False
    events = _events(garage)
    task = asyncio.create_task(garage.async_open_garage_door(GARAGE_SN, 1))
    await _notified(events, 1)  # opening: taken
    fake.send_json(FrameType.PARAM_NOTIFY, _door_param("20"))  # door 1 unknown, door 2 open
    await _notified(events, 2)
    assert garage.garage_doors()[0].state is GarageDoorState.OPENING
    assert not task.done()
    fake.send_json(0x0547, {"cmd": 7500, "payload": {"door_id": 1, "type": 1 | 4}})
    async with asyncio.timeout(3):
        assert await task is GarageDoorState.OPEN


async def test_a_timeout_after_a_cancelled_command_falls_back_to_the_report(
    garage: Station, fake: FakeStation
) -> None:
    await _cancelled_while_moving(garage, fake)
    events = _events(garage)
    with pytest.raises(DeviceTimeoutError):
        await garage.async_close_garage_door(GARAGE_SN, 1, timeout=0.2)
    assert garage.garage_doors()[0].state is GarageDoorState.CLOSED
    assert _doors(events) == [
        (1, GarageDoorState.CLOSING, GarageDoorSource.COMMAND),
        (1, GarageDoorState.CLOSED, GarageDoorSource.P2P),
    ]


async def test_a_cancelled_operate_leaves_the_reported_state(
    garage: Station, fake: FakeStation
) -> None:
    """An operate command shows no movement, so its cancel leaves the door unknown and the
    next operate is sent."""
    fake.params[0][7500] = fake.params[255][7500] = "16"  # door 1 unknown
    await garage.async_update()
    fake.garage_moves = False
    task = asyncio.create_task(garage.async_open_garage_door(GARAGE_SN, 1, operate=True))
    await _sent(fake)
    await asyncio.sleep(0.1)  # the receipt is in: the command is taken
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert garage.garage_doors()[0].state is GarageDoorState.UNKNOWN
    fake.garage_moves = True
    assert await garage.async_open_garage_door(GARAGE_SN, 1, operate=True) is (GarageDoorState.OPEN)
    assert [p["data"]["type"] for p in fake.doorbell_payloads] == [4, 4]


async def test_a_pushed_dump_block_moves_the_lock_before_the_dump_completes(
    hub: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A parameter change is taken when it arrives, not when the dump it rides settles."""
    await hub.async_update()
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 30.0)
    events = _events(hub)
    block = {"params": [{"dev_type": 1, "param_type": 1912, "param_value": "3"}]}
    fake.send_json(FrameType.PARAM_NOTIFY, block)
    async with asyncio.timeout(3):
        while not _locks(events):
            await asyncio.sleep(0.01)
    assert _locks(events) == [(LockState.UNLOCKED, LockStateSource.P2P, "3")]


async def test_a_pushed_dump_block_moves_the_door_before_the_dump_completes(
    garage: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 30.0)
    events = _events(garage)
    block = {"params": [{"dev_type": 255, "param_type": 7500, "param_value": "9"}]}
    fake.send_json(FrameType.PARAM_NOTIFY, block)
    await _notified(events, 1)
    assert _doors(events) == [(1, GarageDoorState.OPEN, GarageDoorSource.P2P)]


async def test_a_garage_camera_behind_a_station_takes_the_notify_on_its_channel(
    fake: FakeStation,
) -> None:
    station = _paired_garage(fake)
    try:
        await station.async_update()
        assert station.state is not None
        own = station.state.setting_params.get(7500)
        events = _events(station)
        for other in ({"mChannel": 3}, {}):  # another channel, none on a HomeBase
            fake.send_json(0x0547, {"cmd": 7500, **other, "payload": {"door_id": 1, "type": 9}})
        fake.send_json(0x0547, {"cmd": 7500, "mChannel": 2, "payload": {"door_id": 2, "type": 6}})
        await _notified(events, 1)
        held = station.session.params.get((2, 7500))
        assert station.state is not None
        own_after = station.state.setting_params.get(7500)
        station.update_sub_devices([PAIRED_GARAGE])
        states = [d.state for d in station.garage_doors(PAIRED_GARAGE.device_sn)]
    finally:
        await station.async_close()
    assert _doors(events) == [(2, GarageDoorState.OPEN, GarageDoorSource.NOTIFY)]
    assert states == [GarageDoorState.CLOSED, GarageDoorState.OPEN]
    assert held == "6"  # filed on the camera's channel
    assert own_after == own  # the station's own parameter is untouched


def _paired_with_cloud_copy(fake: FakeStation, held: str, copy: str) -> Station:
    """A HomeBase whose garage camera reports ``held`` while the device list says ``copy``."""
    fake.params[2] = {7500: held, 7501: "3", 7502: "15"}
    listed = {7500: copy, 7501: "3", 7502: "15"}
    raw = {"params": [{"param_type": k, "param_value": v} for k, v in listed.items()]}
    station = Station(STATION, _session(fake, SYNTHETIC.station_sn))
    station.update_sub_devices([dataclasses.replace(PAIRED_GARAGE, raw=raw)])
    return station


@pytest.mark.parametrize(
    ("held", "copy", "sent"), [("9", CLOSED_BOTH, [0]), (CLOSED_BOTH, "9", [])]
)
async def test_a_read_without_the_cameras_block_keeps_its_last_report_over_the_clouds_copy(
    fake: FakeStation, held: str, copy: str, sent: list[int]
) -> None:
    """A HomeBase's answer that lacks the camera drops its held parameters; the door keeps
    the camera's own last report, so a close goes to the open door and never to a closed one."""
    station = _paired_with_cloud_copy(fake, held, copy)
    serial = PAIRED_GARAGE.device_sn
    try:
        await station.async_update()
        block = fake.params.pop(2)
        fake.garage_moves = True
        closing = asyncio.create_task(station.async_close_garage_door(serial, 1, timeout=5))
        if sent:
            async with asyncio.timeout(4):
                while not fake.doorbell_payloads:
                    await asyncio.sleep(0.01)
            notify = {"cmd": 7500, "mChannel": 2, "payload": {"door_id": 1, "type": 10}}
            fake.send_json(0x0547, notify)
        assert await closing is GarageDoorState.CLOSED
    finally:
        await station.async_close()
    assert block[7500] == held
    assert [p["data"]["type"] for p in fake.doorbell_payloads] == sent


async def test_the_first_dump_after_a_door_notify_is_taken_where_it_repeats_the_clouds_copy(
    fake: FakeStation,
) -> None:
    station = _paired_with_cloud_copy(fake, CLOSED_BOTH, CLOSED_BOTH)
    serial = PAIRED_GARAGE.device_sn
    events = _events(station)
    try:
        await station.session.async_connect()
        fake.send_json(0x0547, {"cmd": 7500, "mChannel": 2, "payload": {"door_id": 1, "type": 9}})
        await _notified(events, 1)
        assert station.garage_doors(serial)[0].state is GarageDoorState.OPEN
        assert await station.async_close_garage_door(serial, 1, timeout=3) is (
            GarageDoorState.CLOSED
        )
    finally:
        await station.async_close()
    assert fake.doorbell_payloads == []


@pytest.mark.parametrize(("read", "sent"), [("9", []), (CLOSED_BOTH, [1])])
async def test_an_operate_call_goes_by_the_state_the_read_gives(
    garage: Station, fake: FakeStation, read: str, sent: list[int]
) -> None:
    """Held unknown, known in fact: an open door gets no command, a closed one the open
    command, never the operate command."""
    _report(fake, "24")  # door 1 unknown
    await garage.async_update()
    _report(fake, read)
    assert await garage.async_open_garage_door(GARAGE_SN, 1, operate=True) is GarageDoorState.OPEN
    assert [p["data"]["type"] for p in fake.doorbell_payloads] == sent


async def test_a_link_lost_after_the_state_read_is_renewed_for_the_door_command(
    garage: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    _report(fake, CLOSED_BOTH)
    await garage.async_update()
    session = garage.session
    known = len(session.stats().last_connects)

    async def read_then_lost(*_: object) -> None:
        session._teardown("idle", cause=DisconnectCause.IDLE)

    monkeypatch.setattr(garage._garage, "_read_state", read_then_lost)
    await garage.async_open_garage_door(GARAGE_SN, 1)
    assert [c.trigger for c in session.stats().last_connects[known:]] == [Purpose.COMMAND]


async def test_a_command_reads_while_the_other_door_is_held_moving(
    garage: Station, fake: FakeStation
) -> None:
    await _cancelled_while_moving(garage, fake)
    _report(fake, "6")  # door 2 open in fact
    fake.garage_moves = True
    assert await garage.async_close_garage_door(GARAGE_SN, 2) is GarageDoorState.CLOSED
    assert [p["data"]["type"] for p in fake.doorbell_payloads] == [1, 2]


@pytest.mark.real_param_settle
async def test_the_read_counts_against_the_calls_timeout(
    garage: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.garage_moves = False
    dump, loop = fake.send_param_dump, asyncio.get_running_loop()
    monkeypatch.setattr(
        fake, "send_param_dump", lambda **kw: loop.call_later(0.6, lambda: dump(**kw))
    )
    started = loop.time()
    with pytest.raises(DeviceTimeoutError, match="door 1 reported no open"):
        await garage.async_open_garage_door(GARAGE_SN, 1, timeout=1.0)
    assert loop.time() - started < 1.4


@pytest.mark.parametrize(
    ("dated", "state"),
    [
        (-60, GarageDoorState.OPEN),
        (None, GarageDoorState.OPEN),
        (60, GarageDoorState.CLOSED),
    ],
    ids=["older", "undated", "newer"],
)
async def test_a_cloud_copy_replaces_the_cameras_own_report_only_when_dated_after_it(
    fake: FakeStation, dated: int | None, state: GarageDoorState
) -> None:
    """The camera reported open, then the hub's dump lacks it; the device list says closed."""
    station = _paired_garage(fake)
    fake.params[2][7500] = "9"
    try:
        await station.async_update()
        del fake.params[2]
        await station.async_update()
        updated = None if dated is None else _now_ms() + dated * 1000
        station.update_sub_devices([_copy(PAIRED_GARAGE, 7500, CLOSED_BOTH, updated)])
        assert station._garage.state(PAIRED_GARAGE.device_sn, 1) is state
    finally:
        await station.async_close()


async def test_a_repeated_report_renews_the_date_a_cloud_copy_is_held_against(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each dump dates the camera's report anew, also with the same value; a device list
    read while the report is held does not."""
    now = time.time()
    at = now - 1000
    monkeypatch.setattr(time, "time", lambda: at)
    station = _paired_garage(fake)
    fake.params[2][7500] = "9"
    states = []
    try:
        await station.async_update()
        at = now - 500
        await station.async_update()
        at = now
        station.update_sub_devices([PAIRED_GARAGE])
        del fake.params[2]
        await station.async_update()
        for dated in (now - 700, now - 200):
            copy = _copy(PAIRED_GARAGE, 7500, CLOSED_BOTH, int(dated * 1000))
            station.update_sub_devices([copy])
            states.append(station._garage.state(PAIRED_GARAGE.device_sn, 1))
    finally:
        await station.async_close()
    assert states == [GarageDoorState.OPEN, GarageDoorState.CLOSED]


async def test_a_garage_camera_without_a_dump_reads_the_cloud_copy(fake: FakeStation) -> None:
    listed = {7500: "9", 7501: "3", 7502: "15"}
    device = CloudDevice(
        device_sn=GARAGE_SN,
        device_type=133,
        name="Garage",
        p2p_did=SYNTHETIC.did,
        station_sn=GARAGE_SN,
        raw={"params": [{"param_type": k, "param_value": v} for k, v in listed.items()]},
    )
    station = Station(device, _session(fake, GARAGE_SN))
    events = _events(station)
    station.update_sub_devices([])
    assert _doors(events) == [
        (1, GarageDoorState.OPEN, GarageDoorSource.CLOUD),
        (2, GarageDoorState.CLOSED, GarageDoorSource.CLOUD),
    ]


@pytest.mark.parametrize("product", ["T8502", "T8453"])
async def test_a_device_is_graded_by_its_listed_product_code(
    fake: FakeStation, product: str
) -> None:
    """The product code the cloud lists decides, not the serial's model: a camera serial
    listed as a lock reads its lock state, one listed as a garage camera its doors."""
    device = CloudDevice(
        device_sn=SYNTHETIC.camera_sn,
        device_type=52,
        name="Odd",
        station_sn=SYNTHETIC.station_sn,
        channel=3,
        raw={"device_new_pn": product},
    )
    fake.params[3] = {1912: "4", 7500: CLOSED_BOTH, 7501: "3", 7502: "15"}
    station = Station(STATION, _session(fake, SYNTHETIC.station_sn), sub_devices=[device])
    try:
        await station.async_update()
        lock = station.lock_state(device.device_sn)
        doors = station.garage_doors(device.device_sn)
        if product == "T8502":
            assert lock is not None
            assert lock.state is LockState.LOCKED
            assert doors == ()
        else:
            assert lock is None
            assert [d.door for d in doors] == [1, 2]
    finally:
        await station.async_close()


async def test_a_device_without_doors_is_refused(hub: Station) -> None:
    await hub.async_update()
    assert hub.garage_doors(LOCK_SN) == ()
    with pytest.raises(UnsupportedError, match="no garage doors"):
        await hub.async_open_garage_door(LOCK_SN, 1)
