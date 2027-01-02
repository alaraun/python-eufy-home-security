"""Counter activity tests, including a real station session with a loopback fake."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import UTC
from time import time

import pytest

from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices.support import Evidence, Support
from eufy_home_security.devices.types import model_for_serial
from eufy_home_security.events import (
    ConnectionChanged,
    DetectedEventsCounted,
    DisconnectCause,
    Event,
    MotionActivity,
    RecordedEventsCounted,
    StationStateChanged,
)
from eufy_home_security.models import PARAM_DETECTED_EVENTS, PARAM_RECORDED_EVENTS
from eufy_home_security.p2p import session as session_module
from eufy_home_security.p2p.messages import STANDALONE_RECEIPT_LEN
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.p2p.session.param_state import ParamOrigin
from eufy_home_security.p2p.xzyh import FrameType
from eufy_home_security.station import Station, StationState, SubDeviceState
from eufy_home_security.station.activity import StationActivity, motion_activity_support
from eufy_home_security.testing import SYNTHETIC, FakeStation

CAMERA = SYNTHETIC.camera_sn
STATION = SYNTHETIC.homebase2_station_sn


class FakeActivityStation:
    serial = STATION

    def motion_activity_support(self, device_sn: str) -> Evidence:
        model = model_for_serial(device_sn)
        return motion_activity_support(None if model is None else model.model)


def counter_observer(
    emitted: list[DetectedEventsCounted | RecordedEventsCounted],
) -> StationActivity:
    def emit(event: DetectedEventsCounted | RecordedEventsCounted | MotionActivity) -> None:
        if isinstance(event, MotionActivity):
            pytest.fail("unexpected motion activity in counter test")
        else:
            emitted.append(event)

    return StationActivity(FakeActivityStation(), emit)


def state(
    detected: int | None,
    recorded: int | None,
    *,
    online: bool | None = True,
    serial: str | None = CAMERA,
) -> StationState:
    return StationState(
        serial=STATION,
        guard_mode=None,
        firmware=None,
        params={},
        devices={
            0: SubDeviceState(
                channel=0,
                serial=serial,
                name=None,
                battery=None,
                firmware=None,
                params={},
                online=online,
                detected_events=detected,
                recorded_events=recorded,
            )
        },
    )


def test_both_counters_emit_one_aggregate_event_each() -> None:
    emitted: list[DetectedEventsCounted | RecordedEventsCounted] = []
    activity = counter_observer(emitted)
    activity.observe(state(100, 50))
    activity.observe(state(103, 52))
    activity.observe(state(103, 52))
    assert [type(event) for event in emitted] == [DetectedEventsCounted, RecordedEventsCounted]
    assert [event.count for event in emitted] == [3, 2]
    assert [event.device_sn for event in emitted] == [CAMERA, CAMERA]
    assert all(event.observed_at.tzinfo is UTC for event in emitted)


def test_two_cameras_on_the_same_station_keep_independent_counter_deltas() -> None:
    """Only the camera whose own counter changed produces the corresponding event."""
    camera = "T8113" + CAMERA[5:]  # synthetic eufyCam 2C, as tested on HomeBase 2
    doorbell = "T8210" + CAMERA[5:]  # synthetic battery video doorbell

    def both(
        cam_detected: int,
        cam_recorded: int,
        bell_detected: int,
        bell_recorded: int,
    ) -> StationState:
        cam = state(cam_detected, cam_recorded, serial=camera)
        bell = state(bell_detected, bell_recorded, serial=doorbell)
        return replace(
            cam,
            devices={0: cam.devices[0], 1: replace(bell.devices[0], channel=1)},
        )

    emitted: list[DetectedEventsCounted | RecordedEventsCounted] = []
    activity = counter_observer(emitted)
    activity.observe(both(10, 5, 20, 7))  # both baselines
    assert emitted == []

    activity.observe(both(12, 5, 20, 10))
    activity.observe(both(12, 8, 24, 10))
    activity.observe(both(12, 8, 24, 10))  # unchanged, never emit twice
    assert {e.station_sn for e in emitted} == {STATION}
    assert [(type(e), e.device_sn, e.count) for e in emitted] == [
        (DetectedEventsCounted, camera, 2),
        (RecordedEventsCounted, doorbell, 3),
        (RecordedEventsCounted, camera, 3),
        (DetectedEventsCounted, doorbell, 4),
    ]


def test_single_counter_change_does_not_trigger_other_event() -> None:
    emitted: list[DetectedEventsCounted | RecordedEventsCounted] = []
    activity = counter_observer(emitted)
    activity.observe(state(1, 1))
    activity.observe(state(2, 1))
    assert [type(event) for event in emitted] == [DetectedEventsCounted]
    activity.observe(state(2, 2))
    assert [type(event) for event in emitted] == [DetectedEventsCounted, RecordedEventsCounted]


def test_resets_offline_missing_and_startup_do_not_fire() -> None:
    emitted: list[DetectedEventsCounted | RecordedEventsCounted] = []
    activity = counter_observer(emitted)
    activity.observe(state(10, 10))
    activity.observe(state(1, 1))  # counter reset; rebaseline
    activity.observe(state(None, None))
    activity.observe(state(2, 2))  # first numeric after missing; rebaseline
    activity.observe(state(99, 99, online=False))
    activity.observe(state(3, 3))  # first good value after offline; rebaseline
    activity.observe(state(3, 3))
    assert emitted == []
    activity.observe(state(4, 3))
    assert len(emitted) == 1


def test_disappearing_and_unidentified_devices_do_not_create_events() -> None:
    emitted: list[DetectedEventsCounted | RecordedEventsCounted] = []
    activity = counter_observer(emitted)
    activity.observe(state(10, 10))
    activity.observe(state(11, 11, serial=None))
    activity.observe(state(20, 20))  # missing device first reappears; baseline
    assert emitted == []


@pytest.mark.parametrize(
    ("prefix", "camera_capable"),
    [("T8160", True), ("T8113", True), ("T8210", True), ("T6310", True), ("T8910", False)],
)
def test_only_camera_capable_devices_produce_counted_activity(
    prefix: str, camera_capable: bool
) -> None:
    """Existing model categories include video doorbells, but exclude PIR sensors."""
    serial = prefix + CAMERA[5:]  # use a synthetic serial's fictitious suffix
    emitted: list[DetectedEventsCounted | RecordedEventsCounted] = []
    activity = counter_observer(emitted)

    activity.observe(state(10, 5, serial=serial))
    activity.observe(state(11, 6, serial=serial))
    expected = [DetectedEventsCounted, RecordedEventsCounted] if camera_capable else []
    assert [type(event) for event in emitted] == expected
    assert all(event.device_sn == serial for event in emitted)


def test_uncatalogued_device_reporting_camera_counters_is_observed() -> None:
    """A new camera model need not be in the bundled catalogue first."""
    serial = "T9ZZZ" + CAMERA[5:]
    assert model_for_serial(serial) is None

    emitted: list[DetectedEventsCounted | RecordedEventsCounted] = []
    activity = counter_observer(emitted)

    activity.observe(state(10, None, serial=serial))
    activity.observe(state(13, None, serial=serial))

    assert [(type(e), e.station_sn, e.device_sn, e.count) for e in emitted] == [
        (DetectedEventsCounted, STATION, serial, 3),
    ]


def test_unknown_online_status_is_eligible_but_explicit_offline_is_not() -> None:
    """No parameter 1131 is not the same as a reported-offline camera."""
    emitted: list[DetectedEventsCounted | RecordedEventsCounted] = []
    activity = counter_observer(emitted)
    activity.observe(state(10, 2, online=None))
    activity.observe(state(12, 3, online=None))
    assert [(type(e), e.count) for e in emitted] == [
        (DetectedEventsCounted, 2),
        (RecordedEventsCounted, 1),
    ]

    activity.observe(state(99, 99, online=False))
    activity.observe(state(100, 100, online=None))  # baseline after explicit offline
    assert len(emitted) == 2
    activity.observe(state(101, 100, online=None))
    assert [(type(e), e.count) for e in emitted] == [
        (DetectedEventsCounted, 2),
        (RecordedEventsCounted, 1),
        (DetectedEventsCounted, 1),
    ]


async def test_a_closed_observer_ignores_counters_until_reopened() -> None:
    """Closing disables counter observation; reopening establishes a new baseline."""
    emitted: list[DetectedEventsCounted | RecordedEventsCounted] = []
    activity = counter_observer(emitted)

    activity.observe(state(10, 10))
    await activity.close()
    activity.observe(state(12, 12))
    activity.observe(state(14, 14))  # would emit if the closed guard were removed
    assert emitted == []

    activity.reopen()
    activity.observe(state(20, 20))
    assert emitted == []
    activity.observe(state(22, 21))
    assert [(type(event), event.count) for event in emitted] == [
        (DetectedEventsCounted, 2),
        (RecordedEventsCounted, 1),
    ]


def test_synchronous_observation_needs_no_running_loop() -> None:
    emitted: list[DetectedEventsCounted | RecordedEventsCounted] = []
    activity = counter_observer(emitted)
    activity.observe(state(5, 5))  # synchronous: no running event loop needed
    activity.observe(state(6, 6))
    assert [(type(e), e.count) for e in emitted] == [
        (DetectedEventsCounted, 1),
        (RecordedEventsCounted, 1),
    ]


STATION_DEVICE = CloudDevice(
    device_sn=SYNTHETIC.station_sn,
    device_type=18,
    name="Synthetic HomeBase",
    p2p_did=SYNTHETIC.did,
    main_sw_version="3.8.7.4",
)
CAMERA_DEVICE = CloudDevice(
    device_sn=SYNTHETIC.camera_sn,
    device_type=19,
    name="Synthetic camera",
    station_sn=SYNTHETIC.station_sn,
    channel=0,
)


@pytest.fixture
async def station_and_fake() -> AsyncIterator[tuple[Station, FakeStation]]:
    fake = FakeStation()
    await fake.start()

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn, credentials, host="127.0.0.1", port=fake.discovery_port
    )
    station = Station(STATION_DEVICE, session, sub_devices=[CAMERA_DEVICE])
    try:
        yield station, fake
    finally:
        await station.async_close()
        fake.stop()


async def test_station_start_reopens_the_activity_observer(
    station_and_fake: tuple[Station, FakeStation],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Station startup reopens an observer closed before startup."""
    station, _ = station_and_fake
    emitted: list[Event] = []
    station.subscribe(emitted.append)

    async def load_settings(self: Station) -> None:
        pass

    async def start_session(self: StationSession) -> None:
        pass

    monkeypatch.setattr(Station, "async_load_settings", load_settings)
    monkeypatch.setattr(StationSession, "async_start", start_session)

    await station._activity.close()
    await station.async_start()
    station._activity.observe(state(10, 5))
    station._activity.observe(state(12, 6))

    counted = [e for e in emitted if isinstance(e, (DetectedEventsCounted, RecordedEventsCounted))]
    assert [(type(e), e.station_sn, e.device_sn, e.count) for e in counted] == [
        (DetectedEventsCounted, station.serial, CAMERA, 2),
        (RecordedEventsCounted, station.serial, CAMERA, 1),
    ]


async def test_station_close_disables_further_activity_observations(
    station_and_fake: tuple[Station, FakeStation],
) -> None:
    """Station shutdown closes the observer, even if a later snapshot is processed."""
    station, _ = station_and_fake
    emitted: list[Event] = []
    station.subscribe(emitted.append)

    station._activity.observe(state(10, 5))
    await station.async_close()
    station._activity.observe(state(12, 6))
    station._activity.observe(state(14, 7))

    assert not any(isinstance(e, (DetectedEventsCounted, RecordedEventsCounted)) for e in emitted)


async def test_station_reconnect_rebaselines_counters_even_after_an_unchanged_dump(
    station_and_fake: tuple[Station, FakeStation],
) -> None:
    """A dropped link loses the baseline, including when the next state is identical."""
    station, fake = station_and_fake
    fake.params[0][PARAM_DETECTED_EVENTS] = "10"
    fake.params[0][PARAM_RECORDED_EVENTS] = "5"
    events: list[Event] = []
    station.subscribe(events.append)

    def detected_counts() -> list[int]:
        return [event.count for event in events if isinstance(event, DetectedEventsCounted)]

    def recorded_counts() -> list[int]:
        return [event.count for event in events if isinstance(event, RecordedEventsCounted)]

    async def wait_for_disconnect(count: int) -> None:
        async with asyncio.timeout(8):
            while (
                sum(
                    isinstance(event, ConnectionChanged) and not event.connected for event in events
                )
                < count
            ):
                await asyncio.sleep(0.02)

    await station.async_update()
    fake.params[0][PARAM_DETECTED_EVENTS] = "11"
    fake.params[0][PARAM_RECORDED_EVENTS] = "7"
    await station.async_update()
    assert detected_counts() == [1]
    assert recorded_counts() == [2]

    fake.send_close()
    await wait_for_disconnect(1)
    fake.params[0][PARAM_DETECTED_EVENTS] = "50"
    fake.params[0][PARAM_RECORDED_EVENTS] = "40"
    await station.async_update()  # first post-outage values are baselines
    assert detected_counts() == [1]
    assert recorded_counts() == [2]

    fake.params[0][PARAM_DETECTED_EVENTS] = "52"
    fake.params[0][PARAM_RECORDED_EVENTS] = "43"
    await station.async_update()
    assert detected_counts() == [1, 2]
    assert recorded_counts() == [2, 3]

    fake.send_close()
    await wait_for_disconnect(2)
    await station.async_update()  # identical to the last StationStateChanged
    assert detected_counts() == [1, 2]
    assert recorded_counts() == [2, 3]
    fake.params[0][PARAM_DETECTED_EVENTS] = "53"
    fake.params[0][PARAM_RECORDED_EVENTS] = "44"
    await station.async_update()
    assert detected_counts() == [1, 2, 1]
    assert recorded_counts() == [2, 3, 1]
    assert fake.history_queries == []  # counter observations never read history


async def test_counter_activity_uses_existing_parameter_read_not_cloud(
    station_and_fake: tuple[Station, FakeStation],
) -> None:
    station, fake = station_and_fake
    fake.params[0][PARAM_DETECTED_EVENTS] = "100"
    fake.params[0][PARAM_RECORDED_EVENTS] = "50"
    events: list[Event] = []
    station.subscribe(events.append)

    await station.async_update()  # first reading is a baseline
    assert not any(isinstance(e, (DetectedEventsCounted, RecordedEventsCounted)) for e in events)

    fake.params[0][PARAM_DETECTED_EVENTS] = "103"
    await station.async_update()
    motions = [e for e in events if isinstance(e, DetectedEventsCounted)]
    assert len(motions) == 1
    assert motions[0].count == 3
    assert not any(isinstance(e, RecordedEventsCounted) for e in events)

    fake.params[0][PARAM_RECORDED_EVENTS] = "52"
    await station.async_update()
    recordings = [e for e in events if isinstance(e, RecordedEventsCounted)]
    assert len(recordings) == 1
    assert recordings[0].count == 2
    assert any(isinstance(e, StationStateChanged) for e in events)

    await station.async_update()
    assert len([e for e in events if isinstance(e, DetectedEventsCounted)]) == 1
    assert len([e for e in events if isinstance(e, RecordedEventsCounted)]) == 1
    assert fake.history_queries == []  # no 10011/10017 history requests


SOLO = "T8170" + CAMERA[5:]


def solo_snapshot(detected: int, updated_at: float) -> CloudDevice:
    """Cloud snapshot of a standalone camera with a detected-events counter."""
    return CloudDevice(
        device_sn=SOLO,
        device_type=48,
        name="Synthetic solo camera",
        p2p_did=SYNTHETIC.did,
        station_sn=SOLO,
        channel=0,
        raw={
            "params": [
                {
                    "param_type": PARAM_DETECTED_EVENTS,
                    "param_value": str(detected),
                    "update_time": updated_at,
                }
            ]
        },
    )


async def test_an_idle_close_of_an_on_demand_link_keeps_the_baselines(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An on-demand link closing while idle must preserve the counter baseline."""
    monkeypatch.setattr(session_module, "_IDLE_CHECK_EVERY", 0.05)
    fake = FakeStation(
        serial=SOLO,
        guard_mode=1,
        receipt_len=STANDALONE_RECEIPT_LEN,
        params={48: {1224: "1"}},
    )
    await fake.start()

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(
        SOLO,
        credentials,
        host="127.0.0.1",
        port=fake.discovery_port,
        on_demand=True,
        idle_close=0.1,
        block_aliases={48: (255, 0)},
    )
    station = Station(solo_snapshot(0, 1.0), session, sub_devices=[])
    events: list[Event] = []
    station.subscribe(events.append)
    try:
        await station.async_start()
        station.apply_cloud_device(solo_snapshot(10, 1_600_000_000.0))
        await station.async_update(wake=True)

        async with asyncio.timeout(5):
            while not any(
                isinstance(e, ConnectionChanged) and e.cause is DisconnectCause.IDLE for e in events
            ):
                await asyncio.sleep(0.02)

        station.apply_cloud_device(solo_snapshot(13, 1_600_000_100.0))
        counted = [e for e in events if isinstance(e, DetectedEventsCounted)]
        assert [(e.station_sn, e.device_sn, e.count) for e in counted] == [(SOLO, SOLO, 3)]
    finally:
        await station.async_close()
        fake.stop()


def test_zero_counters_do_not_establish_baselines() -> None:
    emitted: list[DetectedEventsCounted | RecordedEventsCounted] = []
    activity = counter_observer(emitted)
    activity.observe(state(0, 0))
    activity.observe(state(0, 0))
    activity.observe(state(100, 50))
    assert emitted == []
    activity.observe(state(103, 52))
    assert [event.count for event in emitted] == [3, 2]
    emitted.clear()
    activity.observe(state(0, 53))
    activity.observe(state(103, 0))
    activity.observe(state(104, 53))
    activity.observe(state(104, 54))
    assert [(type(event), event.count) for event in emitted] == [
        (RecordedEventsCounted, 1),
        (DetectedEventsCounted, 1),
        (RecordedEventsCounted, 1),
    ]


@pytest.mark.parametrize(
    ("readings", "expected"),
    [
        ([(100, 50), (0, 0), (100, 50)], []),
        ([(100, 50), (0, 0), (103, 52)], [3, 2]),
        ([(100, 50), (0, 0), (0, 0), (103, 52)], [3, 2]),
        ([(100, 50), (0, 0), (1, 1)], [1, 1]),
    ],
)
def test_zero_dip_preserves_activity(readings: list[tuple[int, int]], expected: list[int]) -> None:
    emitted: list[DetectedEventsCounted | RecordedEventsCounted] = []
    activity = counter_observer(emitted)
    for detected, recorded in readings:
        activity.observe(state(detected, recorded))
    assert [event.count for event in emitted] == expected


def test_reconnect_with_repeated_zeros_rebaselines() -> None:
    emitted: list[DetectedEventsCounted | RecordedEventsCounted] = []
    activity = counter_observer(emitted)
    activity.observe(state(100, 50))
    activity.reopen()
    activity.observe(state(0, 0))
    activity.observe(state(0, 0))
    activity.observe(state(103, 52))
    assert emitted == []
    activity.observe(state(104, 53))
    assert [event.count for event in emitted] == [1, 1]


PIR_SENSOR = "T8910" + CAMERA[5:]
PIR_BASELINE = 1_780_000_000_000


def pir_state(
    timestamp: int | None,
    *,
    online: bool | None = True,
    serial: str = PIR_SENSOR,
) -> StationState:
    snapshot = state(None, None, online=online, serial=serial)
    return replace(
        snapshot,
        devices={0: replace(snapshot.devices[0], pir_event_ms=timestamp)},
    )


def observe_pir(activity: StationActivity, snapshot: StationState) -> None:
    activity.observe(snapshot, pir_report_times={0: time()})


@pytest.mark.parametrize(
    ("code", "support"),
    [
        ("T8910", Support.DECLARED),
        ("T90M0", Support.DECLARED),
        ("T8113", Support.UNKNOWN),
        (None, Support.UNKNOWN),
    ],
)
def test_motion_activity_support_follows_the_generated_property(
    code: str | None, support: Support
) -> None:
    assert motion_activity_support(code).support is support


def test_motion_activity_emits_only_for_advancing_timestamp() -> None:
    emitted: list[Event] = []
    activity = StationActivity(FakeActivityStation(), emitted.append)

    observe_pir(activity, pir_state(PIR_BASELINE))
    assert emitted == []

    observe_pir(activity, pir_state(PIR_BASELINE + 5000))
    observe_pir(activity, pir_state(PIR_BASELINE + 5000))

    assert len(emitted) == 1
    event = emitted[0]
    assert isinstance(event, MotionActivity)
    assert event.station_sn == STATION
    assert event.device_sn == PIR_SENSOR
    assert event.event_time_ms == PIR_BASELINE + 5000
    assert event.observed_at.tzinfo is UTC


def test_motion_activity_preserves_baseline_on_invalid_or_backward_values() -> None:
    emitted: list[Event] = []
    activity = StationActivity(FakeActivityStation(), emitted.append)

    for invalid in (0, None):
        observe_pir(activity, pir_state(invalid))
    observe_pir(activity, pir_state(PIR_BASELINE + 5000))
    assert emitted == []
    for invalid in (PIR_BASELINE, 0, None):
        observe_pir(activity, pir_state(invalid))
        observe_pir(activity, pir_state(PIR_BASELINE + 5000))
        assert emitted == []
    activity.observe(pir_state(PIR_BASELINE + 10000))  # no fresh report
    observe_pir(activity, pir_state(PIR_BASELINE + 10000))
    assert [e.event_time_ms for e in emitted if isinstance(e, MotionActivity)] == [
        PIR_BASELINE + 10000
    ]


def test_motion_activity_rebaselines_after_offline_or_missing_device() -> None:
    emitted: list[Event] = []
    activity = StationActivity(FakeActivityStation(), emitted.append)
    observe_pir(activity, pir_state(PIR_BASELINE))
    observe_pir(activity, pir_state(PIR_BASELINE + 5000, online=False))
    observe_pir(activity, pir_state(PIR_BASELINE + 10000))
    assert emitted == []
    activity.observe(replace(pir_state(None), devices={}))
    observe_pir(activity, pir_state(PIR_BASELINE + 15000))
    assert emitted == []
    observe_pir(activity, pir_state(PIR_BASELINE + 20000))
    assert [e.event_time_ms for e in emitted if isinstance(e, MotionActivity)] == [
        PIR_BASELINE + 20000
    ]


def test_motion_activity_reconnect_ignores_old_cached_reports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    emitted: list[Event] = []
    clock = 100.0
    monkeypatch.setattr("eufy_home_security.station.activity.time", lambda: clock)
    activity = StationActivity(FakeActivityStation(), emitted.append)
    activity.observe(pir_state(PIR_BASELINE), pir_report_times={0: 101.0})
    clock = 110.0
    activity.reopen()
    # A cached report from after construction but before reconnect must not
    # become the new baseline. An advance on the first fresh report is silent.
    activity.observe(pir_state(PIR_BASELINE), pir_report_times={0: 105.0})
    activity.observe(pir_state(PIR_BASELINE + 5000), pir_report_times={0: 111.0})
    assert emitted == []
    activity.observe(pir_state(PIR_BASELINE + 10000), pir_report_times={0: 112.0})
    assert [e.event_time_ms for e in emitted if isinstance(e, MotionActivity)] == [
        PIR_BASELINE + 10000
    ]


def test_motion_activity_reconnect_clears_previous_baseline() -> None:
    emitted: list[Event] = []
    activity = StationActivity(FakeActivityStation(), emitted.append)
    observe_pir(activity, pir_state(PIR_BASELINE))
    activity.reopen()
    observe_pir(activity, pir_state(PIR_BASELINE + 5000))
    assert emitted == []
    observe_pir(activity, pir_state(PIR_BASELINE + 10000))
    assert [e.event_time_ms for e in emitted if isinstance(e, MotionActivity)] == [
        PIR_BASELINE + 10000
    ]


def test_motion_activity_excludes_unsupported_models() -> None:
    emitted: list[Event] = []
    activity = StationActivity(FakeActivityStation(), emitted.append)

    observe_pir(activity, pir_state(PIR_BASELINE, serial=CAMERA))
    observe_pir(activity, pir_state(PIR_BASELINE + 5000, serial=CAMERA))

    assert emitted == []


def test_motion_activity_keeps_independent_sensor_baselines() -> None:
    emitted: list[Event] = []
    activity = StationActivity(FakeActivityStation(), emitted.append)
    second = "T8910" + SYNTHETIC.station_sn[5:]

    def both(first: int, other: int) -> StationState:
        snapshot = pir_state(first)
        return replace(
            snapshot,
            devices={
                0: snapshot.devices[0],
                1: replace(
                    pir_state(other, serial=second).devices[0],
                    channel=1,
                ),
            },
        )

    activity.observe(
        both(PIR_BASELINE, PIR_BASELINE),
        pir_report_times={0: time(), 1: time()},
    )
    activity.observe(
        both(PIR_BASELINE + 5000, PIR_BASELINE),
        pir_report_times={0: time(), 1: time()},
    )
    activity.observe(
        both(PIR_BASELINE + 5000, PIR_BASELINE + 10000),
        pir_report_times={0: time(), 1: time()},
    )

    assert [(e.device_sn, e.event_time_ms) for e in emitted if isinstance(e, MotionActivity)] == [
        (PIR_SENSOR, PIR_BASELINE + 5000),
        (second, PIR_BASELINE + 10000),
    ]


async def test_motion_activity_uses_existing_parameter_reads() -> None:
    fake = FakeStation(
        serial=STATION,
        params={
            255: {1216: "Synthetic HomeBase"},
            35: {1131: "1"},
        },
    )
    await fake.start()

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(STATION, credentials, host="127.0.0.1", port=fake.discovery_port)

    station = Station(
        CloudDevice(
            device_sn=STATION,
            device_type=0,
            name="Synthetic HomeBase 2",
            p2p_did=SYNTHETIC.did,
        ),
        session,
        sub_devices=[
            CloudDevice(
                device_sn=PIR_SENSOR,
                device_type=10,
                name="Synthetic motion sensor",
                station_sn=STATION,
                channel=35,
            )
        ],
    )

    emitted: list[Event] = []
    station.subscribe(emitted.append)

    try:
        assert station.motion_activity_support(PIR_SENSOR).support is Support.DECLARED

        await station.async_update()
        assert not any(isinstance(e, MotionActivity) for e in emitted)
        # The first usable value may arrive via the cloud device list.
        assert session.ingest_cloud_params(35, [(1605, str(PIR_BASELINE), None)]) == 1
        assert not any(isinstance(e, MotionActivity) for e in emitted)

        fake.params[35][1605] = str(PIR_BASELINE + 5000)

        await station.async_update()
        await station.async_update()

        events = [e for e in emitted if isinstance(e, MotionActivity)]
        assert len(events) == 1
        assert events[0].device_sn == PIR_SENSOR
        assert events[0].event_time_ms == PIR_BASELINE + 5000

        async def notify(timestamp: int, *, status_list: bool) -> None:
            key = (35, 1605)
            before = session.param_time(key)
            if status_list:
                fake.send_json(
                    FrameType.NOTIFY_PAYLOAD,
                    {
                        "cmd": 1829,
                        "payload": {"params": [{"param_type": 1605, "param_value": timestamp}]},
                    },
                    device_channel=35,
                )
            else:
                fake.send_json(
                    FrameType.NOTIFY_PAYLOAD,
                    {"cmd": 1605, "payload": {"type": "updateCameraInfo", "value": timestamp}},
                    device_channel=35,
                )
            async with asyncio.timeout(5):
                while (
                    session.param_time(key) == before
                    or session.param_origins.get(key) is not ParamOrigin.NOTIFY
                    or session.params.get(key) != str(timestamp)
                ):
                    await asyncio.sleep(0.01)

        # Same advance through an actual parameter notify and cloud refresh: no duplicate.
        await notify(PIR_BASELINE + 5000, status_list=True)
        assert session.ingest_cloud_params(35, [(1605, str(PIR_BASELINE + 5000), time())]) == 1
        assert len([e for e in emitted if isinstance(e, MotionActivity)]) == 1

        # A later cloud reading and then a later notify each emit once.
        assert session.ingest_cloud_params(35, [(1605, str(PIR_BASELINE + 10000), time())]) == 1
        await notify(PIR_BASELINE + 15000, status_list=False)
        assert [e.event_time_ms for e in emitted if isinstance(e, MotionActivity)] == [
            PIR_BASELINE + 5000,
            PIR_BASELINE + 10000,
            PIR_BASELINE + 15000,
        ]
        fake.params[35][1605] = str(PIR_BASELINE + 15000)
        await station.async_update()
        assert [e.event_time_ms for e in emitted if isinstance(e, MotionActivity)] == [
            PIR_BASELINE + 5000,
            PIR_BASELINE + 10000,
            PIR_BASELINE + 15000,
        ]
        assert fake.history_queries == []

    finally:
        await station.async_close()
        fake.stop()
