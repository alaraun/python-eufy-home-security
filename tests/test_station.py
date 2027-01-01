from __future__ import annotations

import asyncio
import base64
import contextlib
import copy
import dataclasses
import functools
import json
import logging
import math
import pickle
import re
import threading
import time
from collections.abc import AsyncIterator, Callable, Coroutine, Iterable, Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import pytest

import eufy_home_security.devices.ptz as devices_ptz
import eufy_home_security.p2p.session as session_mod
import eufy_home_security.station as station_mod
import eufy_home_security.station.base as station_base
import eufy_home_security.station.ptz as station_ptz
from eufy_home_security import DeviceEventSummary, MediumState, ZoomRefusal, ZoomRefusedError
from eufy_home_security._logging import LogThrottle, redact_serial
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices import live_open as live_open_module
from eufy_home_security.devices import model_settings
from eufy_home_security.devices._live_open_data import LIVE_OPEN
from eufy_home_security.devices._ptz_data import PTZ, ZOOM_VIEW_GATES
from eufy_home_security.devices._webrtc_routing_data import ROUTE_PROPERTIES
from eufy_home_security.devices.capabilities import (
    PTZ_ACTION_NEEDS,
    PTZ_ACTIONS,
    Capability,
    DeviceProfile,
    profile_for_serial,
)
from eufy_home_security.devices.live_open import (
    NVR_OPENS,
    LiveOpen,
    LiveRoute,
    LiveStop,
    has_live_open,
    live_open,
)
from eufy_home_security.devices.live_view import (
    LENS_LIST_PARAM,
    Lens,
    LensReport,
    LensSource,
    LensView,
)
from eufy_home_security.devices.model_settings import (
    PARENTLESS_ONLY,
    SdStatusGroups,
    SettingMeaning,
    battery_reads,
    bundled_codes,
    mode_table_settings,
    settings_of,
    sort_settings,
)
from eufy_home_security.devices.ptz import ptz_form
from eufy_home_security.devices.radar_zones import encode_rows
from eufy_home_security.devices.recipes import (
    BARE_OPEN_KEY_LEN,
    MAX_PRESET_SLOTS,
    MAX_ZOOM,
    PARENT_CONNECT_TYPES,
    ConnectType,
    PanTilt,
    PresetPosition,
    PtzAction,
    Recipe,
    connect_type,
    pan_tilt,
    set_picture_zoom,
)
from eufy_home_security.devices.sections import MODES_SECTION
from eufy_home_security.devices.settings import Scope
from eufy_home_security.devices.station_config_support import StationFeature
from eufy_home_security.devices.support import Evidence, Support
from eufy_home_security.devices.timezones import encode_zone, zone_ids
from eufy_home_security.devices.types import MODELS, DeviceKind
from eufy_home_security.events import (
    CameraBusyChanged,
    DevicesChanged,
    Event,
    EventSource,
    ParamChanged,
    PresetsChanged,
    SecurityEvent,
    StationStateChanged,
    ZoomChanged,
)
from eufy_home_security.exceptions import (
    AccountRejectedError,
    CameraWakeError,
    CommandNotAppliedError,
    CommandRejectedError,
    CommandUnsupportedError,
    CommunicationError,
    ConfigChangedError,
    CurrentValueUnknownError,
    DeviceBusyError,
    DeviceChannelError,
    DeviceTimeoutError,
    LiveStreamLimitError,
    PinProtectedKeyError,
    PresetSlotsFullError,
    PtzActionUnsupportedError,
    RecordNotFoundError,
    StationUnreachableError,
    StillNotWrittenError,
    UnsupportedError,
    VideoEncryptedPictureError,
)
from eufy_home_security.images import HEVC_CONTENT_TYPE, JPEG_CONTENT_TYPE, CameraImage, ImageSource
from eufy_home_security.models import STATION_CHANNEL, GuardMode, ValueSource
from eufy_home_security.network import HostSource
from eufy_home_security.p2p import session as session_module
from eufy_home_security.p2p.did import static_key
from eufy_home_security.p2p.media import (
    MediaFrame,
    MediaKeyType,
    MediaKind,
    StillFormat,
    VideoCodec,
)
from eufy_home_security.p2p.messages import (
    DB_QUERY_LOCAL_EVENTS,
    HISTORY_RECORD_COUNTER,
    LIVE_OPEN_SUBHEADER_FLAG,
    STANDALONE_RECEIPT_LEN,
    history_query_verb,
)
from eufy_home_security.p2p.params import ParamDump
from eufy_home_security.p2p.session import (
    CommandOutcome,
    P2PCredentials,
    RecipeReply,
    StationSession,
)
from eufy_home_security.p2p.session.history import HISTORY_LOCAL_PAGE_SIZE
from eufy_home_security.p2p.session.media_stream import MediaStream
from eufy_home_security.p2p.session.recorder import Purpose
from eufy_home_security.p2p.xzyh import FrameType
from eufy_home_security.station import (
    Station,
    StationState,
    _still_time,
    station_block_aliases,
    station_channels,
)
from eufy_home_security.station.base import MISSING_CHANNEL, command_channel
from eufy_home_security.station_config import build_station_config
from eufy_home_security.storage import MemoryStore, SessionCache
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import (
    MEDIA_GOP,
    MEDIA_KEYFRAME,
    MEDIA_RECORDING_PFRAME,
    FakeStation,
    request_params,
    synthetic_hub_storage,
    v1_still,
)
from tests.loop_io import model_data_on_loop
from tests.test_station_config import _cloud_entry, mode_list

STATION = CloudDevice(
    device_sn=SYNTHETIC.station_sn,
    device_type=18,
    name="Home Base",
    p2p_did=SYNTHETIC.did,
    main_sw_version="3.8.7.4",
)
CAMERA = CloudDevice(
    device_sn=SYNTHETIC.camera_sn,
    device_type=19,
    name="Front",
    station_sn=SYNTHETIC.station_sn,
    channel=0,
)


@pytest.fixture
async def fake() -> AsyncIterator[FakeStation]:
    station = FakeStation()
    station.params[255][1224] = "63"
    await station.start()
    yield station
    station.stop()


@pytest.fixture
async def station(fake: FakeStation) -> AsyncIterator[Station]:
    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn, credentials, host="127.0.0.1", port=fake.discovery_port
    )
    st = Station(STATION, session, sub_devices=[CAMERA])
    yield st
    await st.async_close()


async def test_station_event_summaries(station: Station, fake: FakeStation) -> None:
    fake.event_summaries = {
        SYNTHETIC.station_sn: {"event_count": 4},
        SYNTHETIC.camera_sn: {"event_count": 11, "crop_hb3_path": "/zx/synthetic_snapshot.jpg"},
    }
    assert await station.async_event_summaries(timeout=2.0) == (
        DeviceEventSummary(SYNTHETIC.station_sn, None, 4, None),
        DeviceEventSummary(SYNTHETIC.camera_sn, None, 11, "/zx/synthetic_snapshot.jpg"),
    )
    assert fake.event_count_queries == 1


async def test_station_event_summaries_review_forwards_timeout(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.event_count_ignored = 100
    monkeypatch.setattr(session_module, "EVENT_COUNT_RESEND", 0.2)
    monkeypatch.setattr(session_module, "HISTORY_QUERY_TIMEOUT", 1.0)
    with pytest.raises(DeviceTimeoutError, match=r"^no event count answer within 0\.5s$"):
        await station.async_event_summaries(timeout=0.5)


async def test_station_list_history_dates(station: Station, fake: FakeStation) -> None:
    fake.history_date_items = [{"days": "20260916", "count": 1}]
    assert await station.async_list_history_dates(
        date(2026, 9, 14), date(2026, 9, 18), timeout=2.0
    ) == [date(2026, 9, 16)]
    assert len(fake.history_date_queries) == 1


async def test_station_list_history_dates_passes_the_timeout_on(
    station: Station, fake: FakeStation
) -> None:
    fake.history_dates_answer = False
    with pytest.raises(DeviceTimeoutError, match=r"^no history dates answer within 0\.5s$"):
        await station.async_list_history_dates(date(2026, 9, 14), date(2026, 9, 18), timeout=0.5)


async def test_update_builds_a_snapshot(station: Station, monkeypatch: pytest.MonkeyPatch) -> None:
    assert station.channels == {0}
    await station.session.async_connect()
    # Returns once the camera's channel reported, not after the settle time.
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 30.0)
    async with asyncio.timeout(10.0):
        state = await station.async_update()
    assert state.guard_mode is GuardMode.DISARMED
    assert state.firmware == "3.8.7.4"
    camera = state.devices[0]
    assert (camera.serial, camera.name, camera.battery, camera.rssi) == (
        SYNTHETIC.camera_sn,
        "Front",
        87,
        -52,
    )
    assert station.model is not None
    assert station.model.name.startswith("HomeBase 3")


async def test_state_carries_the_selected_and_the_effective_mode(
    station: Station, fake: FakeStation
) -> None:
    fake.params[255][1224] = "1"
    assert (await station.async_update()).active_mode is GuardMode.HOME  # no 1151: the same
    fake.params[255] |= {1224: "2", 1151: "63"}
    state = await station.async_update()
    assert (state.guard_mode, state.active_mode) == (GuardMode.SCHEDULE, GuardMode.DISARMED)


async def test_reported_off_is_a_disarm(station: Station, fake: FakeStation) -> None:
    fake.params[255][1224] = "6"
    state = await station.async_update()
    assert state.guard_mode is GuardMode.OFF
    assert state.guard_mode.is_disarmed


async def test_connected_follows_the_connection_events(station: Station) -> None:
    before = station.connected
    await station.async_update()
    up = station.connected
    error = station.last_error
    await station.async_close()
    assert (before, up, station.connected) == (False, True, False)
    assert error is None


async def test_stats_are_json_safe_and_carry_no_identifier(
    station: Station, fake: FakeStation
) -> None:
    await station.async_update()
    fake.push_camera_event()
    async with asyncio.timeout(3):
        while not station.stats().events_by_type:
            await asyncio.sleep(0.02)
    text = json.dumps(dataclasses.asdict(station.stats()))
    for identifier in (
        SYNTHETIC.station_sn,
        SYNTHETIC.camera_sn,
        SYNTHETIC.did,
        SYNTHETIC.account_id,
        SYNTHETIC.station_ip,
        "127.0.0.1",
    ):
        assert identifier not in text


async def test_guard_mode_accepts_names(station: Station, fake: FakeStation) -> None:
    assert await station.async_set_guard_mode("home") is GuardMode.HOME
    assert fake.guard_mode == GuardMode.HOME
    # The HomeBase's own form: its paired camera's model (a bare-1224 handler) is no input.
    assert fake.received[-1]["payload"]["mode_type"] == GuardMode.HOME
    assert fake.ecb_received == []


# ── settings: writes ──────────────────────────────────────────────────────────────

CAMERA_CH1 = dataclasses.replace(CAMERA, channel=1)


async def _child_station(fake: FakeStation, camera: CloudDevice, *, update: bool = True) -> Station:
    """A T8030 with ``camera`` paired on channel 1 (the fake's camera block moved
    there); settings writes answered. ``update=False``: the model data loaded, not yet
    connected."""
    fake.params[1] = fake.params.pop(0)
    fake.reply_to_settings = True

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn, credentials, host="127.0.0.1", port=fake.discovery_port
    )
    st = Station(STATION, session, sub_devices=[camera])
    if update:
        await st.async_update()
    else:
        await st.async_load_settings()
    return st


@pytest.fixture
async def child(fake: FakeStation) -> AsyncIterator[Station]:
    """A T8030 with the synthetic T8160 paired on channel 1; settings writes answered."""
    st = await _child_station(fake, CAMERA_CH1)
    yield st
    await st.async_close()


@pytest.fixture
async def paired_t8170(fake: FakeStation) -> AsyncIterator[Station]:
    """A T8030 with a T8170 paired on channel 1; settings writes answered."""
    st = await _child_station(fake, dataclasses.replace(CAMERA_CH1, device_sn=_T8170_SN))
    yield st
    await st.async_close()


async def test_a_write_takes_the_view_mode_the_device_reports(
    paired_t8170: Station, fake: FakeStation
) -> None:
    """The T8170's 2731 write carries ``mode`` = the camera's 6243, as the app sends it."""
    fake.params[1][6243] = "12"
    await paired_t8170.async_update()
    await paired_t8170.async_set_setting("record_resolution", 1, device_sn=_T8170_SN)
    last = fake.received[-1]
    assert (last["cmd"], last["mChannel"]) == (2731, 1)
    assert request_params(last) == {"quality": 3, "mode": 12, "primary_view": 0}


_T8213_SN = "T8213P0000000000"


@pytest.fixture
async def paired_t8213(fake: FakeStation) -> AsyncIterator[Station]:
    """A T8030 with a T8213 paired on channel 1; settings writes answered."""
    st = await _child_station(fake, dataclasses.replace(CAMERA_CH1, device_sn=_T8213_SN))
    yield st
    await st.async_close()


@pytest.mark.parametrize(
    ("stored", "sent"),
    [
        ('{"block_list":[65535,65535,65535,65535,65535],"model":1}', (0, 0, 0, 0, 0, 0, 0, 0)),
        (None, (3, 3, 3, 3, 3, 3, 3, 3)),  # unreported: the default zone
    ],
    ids=["stored", "default"],
)
async def test_a_radar_distance_write_merges_into_the_zone_the_device_reports_now(
    paired_t8213: Station, fake: FakeStation, stored: str | None, sent: tuple[int, ...]
) -> None:
    """An angle's distance is the zone the device reports at the write, that angle
    changed: read fresh, so a zone the session holds from before does not count."""
    fake.apply_settings = False  # only the library's own cache update can show the value
    fake.params[1][2705] = '{"block_list":[0,0,0,0,0],"model":0}'
    await paired_t8213.async_update()
    if stored is None:
        fake.params[1].pop(2705)
    else:
        fake.params[1][2705] = stored
    key = "detection_radar_sensitivity_advanced_angle_c"
    await paired_t8213.async_set_setting(key, 2, device_sn=_T8213_SN)
    last = fake.received[-1]
    assert (last["cmd"], last["mChannel"]) == (2705, 1)
    distances = list(sent)
    distances[2] = 2
    mode = 0 if stored is None else 1
    assert request_params(last) == {"block_list": list(encode_rows(distances)), "model": mode}
    setting = paired_t8213.setting(key, device_sn=_T8213_SN)
    assert setting.decode(_cached(paired_t8213, 1, 2705)) == 2


async def test_a_radar_distance_write_is_refused_when_the_fresh_read_lacks_the_device(
    paired_t8213: Station, fake: FakeStation
) -> None:
    """A zone write merges into what the device holds: when the fresh read does not
    report the device's channel at all, nothing is sent (no write from the default
    zone over a stored one)."""
    fake.apply_settings = False
    fake.params[1][2705] = '{"block_list":[65535,65535,65535,65535,65535],"model":1}'
    await paired_t8213.async_update()
    del fake.params[1]
    sent_before = len(fake.received)
    with pytest.raises(CurrentValueUnknownError, match="channel 1") as err:
        await paired_t8213.async_set_setting(
            "detection_radar_sensitivity_advanced_angle_c", 2, device_sn=_T8213_SN
        )
    assert err.value.command == 2705
    assert [r for r in fake.received[sent_before:] if r.get("cmd") == 2705] == []


async def test_concurrent_radar_distance_writes_on_one_device_both_land(
    paired_t8213: Station, fake: FakeStation
) -> None:
    """Two angle writes in flight at once: each merges into the zone the other one
    wrote, so the device ends with both angles set."""
    fake.object_params.add(2705)
    fake.params[1][2705] = '{"block_list":[0,0,0,65535,65535],"model":1}'
    await paired_t8213.async_update()
    wanted = {
        "detection_radar_sensitivity_advanced_angle_a": 1,
        "detection_radar_sensitivity_advanced_angle_c": 5,
    }
    keys = tuple(wanted)
    async with asyncio.timeout(5):
        await asyncio.gather(
            *(paired_t8213.async_set_setting(k, v, device_sn=_T8213_SN) for k, v in wanted.items())
        )
    settings = [paired_t8213.setting(k, device_sn=_T8213_SN) for k in keys]
    assert [s.decode(fake.params[1][2705]) for s in settings] == [1, 5]
    assert len([r for r in fake.received if r.get("cmd") == 2705]) == 2


async def test_a_radar_mode_write_waits_for_a_distance_write_in_flight(
    paired_t8213: Station, fake: FakeStation
) -> None:
    """A mode switch sent while a distance write merges into the zone lands after it,
    so the distance write cannot put the old mode back."""
    fake.object_params.add(2705)
    fake.params[1][2705] = '{"block_list":[0,0,0,65535,65535],"model":1}'
    await paired_t8213.async_update()
    async with asyncio.timeout(5):
        await asyncio.gather(
            paired_t8213.async_set_setting(
                "detection_radar_sensitivity_advanced_angle_c", 5, device_sn=_T8213_SN
            ),
            paired_t8213.async_set_setting("detection_radar_mode", 0, device_sn=_T8213_SN),
        )
    mode = paired_t8213.setting("detection_radar_mode", device_sn=_T8213_SN)
    assert mode.decode(fake.params[1][2705]) == 0


_QUALITY = "live_streaming_resolution"
_ENCODING = "video_quality_encode_format"
_DISPLAYS = "video_quality_streaming_smart_displays"


def _ecb_1705(fake: FakeStation) -> list[tuple[int, int]]:
    """``(channel, value)`` of each write of the parameter the video settings share."""
    return [(channel, value) for cmd, channel, value in fake.ecb_received if cmd == 1705]


@pytest.mark.parametrize(
    ("key", "value", "stored", "sent"),
    [
        (_QUALITY, 9, "6", 7),  # High encoding kept
        (_QUALITY, 9, "1", 2),  # Low encoding kept
        (_ENCODING, 0, "2", 7),  # Medium quality kept
        (_ENCODING, 1, "8", 3),
        (_DISPLAYS, 1, "6", 1),
        (_QUALITY, 8, None, 1),  # nobody reported it: counts as 0
        (_ENCODING, 0, None, 5),
    ],
)
async def test_a_split_write_changes_its_own_part_of_the_value_the_device_holds_now(  # noqa: PLR0917
    paired_t8213: Station, fake: FakeStation, key: str, value: int, stored: str | None, sent: int
) -> None:
    """The other setting's part comes from a fresh read, not from what the session holds
    from before; the read-back shows every setting of the number as the device holds it."""
    if stored is not None:
        fake.params[1][1705] = "0"
        await paired_t8213.async_update()
        fake.params[1][1705] = stored
    outcome = await paired_t8213.async_set_setting(key, value, device_sn=_T8213_SN)
    assert outcome is CommandOutcome.APPLIED
    assert _ecb_1705(fake) == [(1, sent)]
    state = paired_t8213.state
    assert state is not None
    quality, high = sent % 5, sent >= 5
    assert {k: state.devices[1].setting(k) for k in (_QUALITY, _ENCODING, _DISPLAYS)} == {
        _QUALITY: (0, 8, 9, 10)[quality],
        _ENCODING: 0 if high else 1,
        _DISPLAYS: 0 if high else 1,
    }


def _cloud_1705(value: object, updated_at: float | None = None) -> dict[str, Any]:
    """A device-list entry's ``raw`` whose parameter copy holds 1705."""
    row = {"param_type": 1705, "param_value": value}
    return {"params": [row if updated_at is None else {**row, "update_time": updated_at}]}


@contextlib.asynccontextmanager
async def _own_doorbell(
    fake: FakeStation,
    params: dict[int, str],
    raw: dict[str, Any] | None = None,
    *,
    serial: str = "T8213P2000054321",
    label: int = 93,
) -> AsyncIterator[Station]:
    """A T8213 (or the camera ``serial`` of type ``label``) that is its own station, its one
    block (``params``) labelled with its device type; ``raw``: its device-list entry, applied
    after a first read."""
    device = CloudDevice(
        device_sn=serial,
        device_type=label,
        name="Bell",
        p2p_did=SYNTHETIC.did,
        station_sn=serial,
        channel=0,
        raw=raw or {},
    )
    fake.serial, fake.static_key = serial, static_key(serial, fake.did)
    fake.params = {label: {1224: "1", **params}}
    fake.apply_settings = False

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(
        serial,
        credentials,
        host="127.0.0.1",
        port=fake.discovery_port,
        block_aliases=station_block_aliases(device),
        expect_channels=station_channels(device, ()),
    )
    station = Station(device, session)
    try:
        if raw is not None:
            await station.async_update()
            station.apply_cloud_device(device)
        yield station
    finally:
        await station.async_close()


async def test_a_camera_labelling_its_dump_0_and_1000_has_a_state(fake: FakeStation) -> None:
    """A T8360 on its own sends no 255 block: its state, settings source and device entry
    all read the values of both labels, and a later value keeps them in step."""
    serial = "T8360P2000054321"
    device = CloudDevice(
        device_sn=serial,
        device_type=82,
        name="Nursery",
        p2p_did=SYNTHETIC.did,
        station_sn=serial,
        channel=0,
    )
    fake.serial, fake.static_key = serial, static_key(serial, fake.did)
    fake.params = {0: {1101: "64", 1142: "-50"}, 1000: {1101: "65", 1013: "1"}}
    fake.own_labels = (0, 1000)

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(
        serial,
        credentials,
        host="127.0.0.1",
        port=fake.discovery_port,
        block_aliases=station_block_aliases(device),
        expect_channels=station_channels(device, ()),
    )
    station = Station(device, session)
    try:
        await station.async_update()
        state = station.state
        assert state is not None
        assert set(state.devices) == {0}
        own = state.devices[0]
        assert (own.serial, own.battery, own.wifi_rssi) == (serial, 65, -50)
        assert own.params == state.params == {1101: "65", 1142: "-50", 1013: "1"}
        assert state.setting_params[1013] == "1"
        session.apply_local_params(0, {1013: "0"})
        state = station.state
        assert state is not None
        assert state.setting_params[1013] == state.devices[0].params[1013] == "0"
    finally:
        await station.async_close()


def _split_state(station: Station) -> tuple[Any, Any, Any]:
    """The settings of 1705 as the state of an own-station doorbell shows them."""
    state = station.state
    assert state is not None
    return state.setting(_QUALITY), state.setting(_ENCODING), state.setting(_DISPLAYS)


async def test_a_split_write_on_a_doorbell_that_is_its_own_station(fake: FakeStation) -> None:
    """Its one block is read under its own channel, which the write names too."""
    async with _own_doorbell(fake, {1705: "6"}) as station:
        fake.scalar_prelude = lambda _cmd, _channel: fake.params[93].update(
            {1705: str(fake.ecb_received[-1][2])}
        )
        await station.async_set_setting(_QUALITY, 10)
        assert _ecb_1705(fake) == [(0, 8)]
        assert _split_state(station) == (10, 0, 0)


@pytest.mark.usefixtures("short_param_settle")
@pytest.mark.parametrize("stored", [None, "7"])
async def test_a_split_write_waits_for_the_number_in_a_later_frame(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, stored: str | None
) -> None:
    """An own-station doorbell's dump in two frames, the number in the second, a moment
    after the first: the write and the read-back take it, not the cloud's older copy."""
    async with _own_doorbell(fake, {}, _cloud_1705("1", 1.0)) as station:
        fake.scalar_prelude = lambda _cmd, _channel: fake.params[93].update(
            {1705: str(fake.ecb_received[-1][2])}
        )
        if stored is not None:
            fake.params[93][1705] = stored

        def dump(**kwargs: Any) -> None:
            for param, delay in ((1224, 0.0), (1705, 0.05)):
                rows = [
                    {"dev_type": 93, "param_type": p, "param_value": v}
                    for p, v in fake.params[93].items()
                    if p == param
                ]
                send = functools.partial(
                    fake.send_json, FrameType.PARAM_NOTIFY, {"params": rows}, **kwargs
                )
                asyncio.get_running_loop().call_later(delay, send)

        monkeypatch.setattr(fake, "send_param_dump", dump)
        await station.async_set_setting(_QUALITY, 10)
        assert _ecb_1705(fake) == [(0, 3 if stored is None else 8)]
        assert _split_state(station)[:2] == ((10, 1) if stored is None else (10, 0))


# ── a doorbell whose dump never carries the number ──


@pytest.mark.usefixtures("short_param_settle")
@pytest.mark.parametrize("cloud", ["6", None])
async def test_a_split_write_on_a_doorbell_whose_dump_lacks_the_number(
    fake: FakeStation, cloud: str | None
) -> None:
    """It starts from the last known value, the cloud's copy, then this library's own write;
    nobody's counts as 0. The station's result confirms it and every setting follows."""
    raw = {} if cloud is None else _cloud_1705(cloud)
    async with _own_doorbell(fake, {}, raw) as station:
        high = 0 if cloud is None else 5
        assert await station.async_set_setting(_QUALITY, 9) is CommandOutcome.APPLIED
        assert _split_state(station) == (9, 0 if high else 1, 0 if high else 1)
        flipped = 1 if high else 0
        assert await station.async_set_setting(_ENCODING, flipped) is CommandOutcome.APPLIED
        assert _ecb_1705(fake) == [(0, 2 + high), (0, 7 - high)]
        assert _split_state(station) == (9, flipped, flipped)


async def test_a_split_write_on_a_paired_doorbell_starts_from_the_clouds_number(
    fake: FakeStation,
) -> None:
    """The known value may be old, so the write is sent also when it is as asked."""
    camera = dataclasses.replace(CAMERA_CH1, device_sn=_T8213_SN, raw=_cloud_1705("6"))
    station = await _child_station(fake, camera)
    try:
        fake.apply_settings = False
        await station.async_set_setting(_QUALITY, 8, device_sn=_T8213_SN)
        await station.async_set_setting(_QUALITY, 9, device_sn=_T8213_SN)
        assert _ecb_1705(fake) == [(1, 6), (1, 7)]
        assert _cached(station, 1, 1705) == "7"
    finally:
        await station.async_close()


@pytest.mark.usefixtures("short_param_settle")
@pytest.mark.parametrize(
    ("refreshed", "age", "sent"),
    [
        ("6", None, 2),  # the same undated copy again
        ("6", -60.0, 2),  # the value from before the write, dated before it
        ("8", 60.0, 3),  # changed in the eufy app after the write
    ],
)
async def test_a_split_write_after_a_device_list_refresh(
    fake: FakeStation, refreshed: str, age: float | None, sent: int
) -> None:
    """The cloud's copy replaces this library's own write only when it changed after it, as
    for every setting: the next write starts from what the state shows."""
    async with _own_doorbell(fake, {}, _cloud_1705("6")) as station:
        await station.async_set_setting(_QUALITY, 9)
        raw = _cloud_1705(refreshed, None if age is None else time.time() + age)
        station.apply_cloud_device(dataclasses.replace(station.device, raw=raw))
        assert _split_state(station)[0] == {2: 9, 3: 10}[sent]
        await station.async_set_setting(_ENCODING, 1)
        assert _ecb_1705(fake) == [(0, 7), (0, sent)]


@pytest.mark.usefixtures("short_param_settle")
async def test_a_split_write_takes_a_device_list_that_arrives_during_its_read(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _own_doorbell(fake, {}, _cloud_1705("6")) as station:
        read = station.session.async_get_params

        async def refreshed(**kwargs: Any) -> Any:
            dump = await read(**kwargs)
            station.apply_cloud_device(dataclasses.replace(station.device, raw=_cloud_1705("3")))
            return dump

        monkeypatch.setattr(station.session, "async_get_params", refreshed)
        await station.async_set_setting(_ENCODING, 0)
        assert _ecb_1705(fake) == [(0, 8)]


async def test_a_split_write_starts_from_a_notified_number(fake: FakeStation) -> None:
    """The doorbell's own report between dumps is newer than the cloud's copy."""
    camera = dataclasses.replace(CAMERA_CH1, device_sn=_T8213_SN, raw=_cloud_1705("1"))
    station = await _child_station(fake, camera)
    try:
        fake.apply_settings = False
        station.session.apply_reported_params(1, {1705: "7"})
        await station.async_set_setting(_QUALITY, 10, device_sn=_T8213_SN)
        assert _ecb_1705(fake) == [(1, 8)]
    finally:
        await station.async_close()


@pytest.mark.usefixtures("short_param_settle")
@pytest.mark.parametrize("cloud", ["4", "9", "06", "", "x", -1])
async def test_a_split_write_over_a_cloud_value_without_the_two_parts_is_refused(
    fake: FakeStation, cloud: object
) -> None:
    async with _own_doorbell(fake, {}, _cloud_1705(cloud)) as station:
        with pytest.raises(CurrentValueUnknownError, match="not a number of the two") as err:
            await station.async_set_setting(_QUALITY, 9)
        assert (err.value.command, _ecb_1705(fake)) == (1705, [])


@pytest.mark.usefixtures("short_param_settle")
async def test_a_refused_split_write_keeps_the_known_number(fake: FakeStation) -> None:
    async with _own_doorbell(fake, {}, _cloud_1705("6")) as station:
        fake.refused_scalars = {1705: -1}
        with pytest.raises(CommandRejectedError):
            await station.async_set_setting(_QUALITY, 9)
        assert _ecb_1705(fake) == [(0, 7)]
        assert _split_state(station) == (8, 0, 0)


async def test_a_split_write_of_the_part_in_effect_sends_nothing(
    paired_t8213: Station, fake: FakeStation
) -> None:
    fake.params[1][1705] = "7"
    outcome = await paired_t8213.async_set_setting(_ENCODING, 0, device_sn=_T8213_SN)
    assert (outcome, _ecb_1705(fake)) == (CommandOutcome.APPLIED, [])


@pytest.mark.parametrize("stored", ["4", "9", "10", "-1", "x", "", "eyJ9"])
async def test_a_split_write_into_a_value_without_the_two_parts_is_refused(
    paired_t8213: Station, fake: FakeStation, stored: str
) -> None:
    fake.params[1][1705] = stored
    with pytest.raises(CurrentValueUnknownError, match="1705") as err:
        await paired_t8213.async_set_setting(_QUALITY, 9, device_sn=_T8213_SN)
    assert (err.value.command, _ecb_1705(fake)) == (1705, [])


@pytest.mark.usefixtures("short_param_settle")
@pytest.mark.parametrize("held", ["device", "parameter", "notified", "reconnected", "returned"])
async def test_a_split_write_is_refused_when_the_fresh_read_is_incomplete(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, held: str
) -> None:
    """The fresh read lacks the device, or the number an earlier dump carried (also when a
    notify replaced it since, the link was lost, or the first read lacked the device):
    nothing is sent, whatever other copy there is."""
    monkeypatch.setattr(station_mod, "READBACK_DELAY", 0.05)
    camera = dataclasses.replace(CAMERA_CH1, device_sn=_T8213_SN, raw=_cloud_1705("1"))
    station = await _child_station(fake, camera)
    try:
        if held != "device":
            fake.params[1][1705] = "6"
            await station.async_update()
            del fake.params[1][1705]
        if held == "device":
            del fake.params[1]
        elif held == "notified":
            station.session.apply_reported_params(1, {1705: "7"})
        elif held == "reconnected":
            station.session._teardown("link lost")
        elif held == "returned":
            block, read = fake.params.pop(1), station.session.async_get_params

            async def back_after_one(**kwargs: Any) -> Any:
                dump = await read(**kwargs)
                fake.params[1] = block
                return dump

            monkeypatch.setattr(station.session, "async_get_params", back_after_one)
        fake.param_queries = 0
        with pytest.raises(CurrentValueUnknownError, match="does not report") as err:
            await station.async_set_setting(_QUALITY, 9, device_sn=_T8213_SN)
        assert (err.value.command, _ecb_1705(fake)) == (1705, [])
        assert fake.param_queries == station_mod.READBACK_ATTEMPTS
    finally:
        await station.async_close()


async def test_a_split_write_reads_again_when_the_first_read_is_incomplete(
    paired_t8213: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.params[1][1705] = "6"
    await paired_t8213.async_update()
    read = paired_t8213.session.async_get_params
    reads = 0

    async def partial(**kwargs: Any) -> Any:
        nonlocal reads
        reads += 1
        dump = await read(**kwargs)
        if reads == 1:
            del dump.devices[1][1705]
        return dump

    monkeypatch.setattr(paired_t8213.session, "async_get_params", partial)
    await paired_t8213.async_set_setting(_QUALITY, 9, device_sn=_T8213_SN)
    assert _ecb_1705(fake) == [(1, 7)]


async def test_a_split_write_sends_nothing_when_the_fresh_read_fails(
    paired_t8213: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "PARAM_QUERY_TIMEOUT", 0.3)
    fake.answer_params = False
    with pytest.raises(DeviceTimeoutError):
        await paired_t8213.async_set_setting(_QUALITY, 9, device_sn=_T8213_SN)
    assert _ecb_1705(fake) == []


@pytest.mark.parametrize(
    ("after", "text"),
    [
        (None, r"holds '6' \(High\), not '1' \(Low\)"),  # the write did not land
        ("0", r"holds '0' \(Low\), not '1' \(Low\)"),  # own part right, the other one moved
        ("4", r"holds '4' \(unknown\), not '1' \(Low\)"),
        ("", r"is not reported, not '1' \(Low\)"),
    ],
)
async def test_a_split_write_is_confirmed_by_the_whole_value(
    paired_t8213: Station,
    fake: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    after: str | None,
    text: str,
) -> None:
    """The error says the station accepted the change and names this setting's part of the
    value read back; the state shows what the device holds, never the unconfirmed value."""
    monkeypatch.setattr(station_mod, "SPLIT_READBACK_WINDOW", 0.2)
    monkeypatch.setattr(station_mod, "READBACK_DELAY", 0.05)
    fake.apply_settings = False
    fake.params[1][1705] = "6"
    await paired_t8213.async_update()
    send = paired_t8213.session.async_send_ecb_scalar

    async def sending(*args: Any, **kwargs: Any) -> None:
        await send(*args, **kwargs)
        if after:
            fake.params[1][1705] = after
        elif after == "":
            del fake.params[1][1705]

    monkeypatch.setattr(paired_t8213.session, "async_send_ecb_scalar", sending)
    text = "the station accepted the change, but parameter 1705 on channel 1 " + text
    with pytest.raises(CommandNotAppliedError, match=text) as err:
        await paired_t8213.async_set_setting(_ENCODING, 1, device_sn=_T8213_SN)
    assert not isinstance(err.value, CurrentValueUnknownError)  # it was sent
    assert (err.value.command, _ecb_1705(fake)) == (1705, [(1, 1)])
    assert _cached(paired_t8213, 1, 1705) == (after or "6")


async def test_a_split_write_that_takes_a_moment_is_confirmed(
    paired_t8213: Station, fake: FakeStation
) -> None:
    """The first read-back still brings the old value: read again. The value is not shown
    before the doorbell reports it, so it changes once."""
    fake.apply_settings = False
    fake.params[1][1705] = "6"
    await paired_t8213.async_update()
    shown: list[Event] = []
    paired_t8213.session.subscribe(shown.append)
    polls = 0
    read = paired_t8213.session.async_get_params

    async def late(**kwargs: Any) -> Any:
        nonlocal polls
        polls += 1
        if polls == 3:
            fake.params[1][1705] = "1"
        return await read(**kwargs)

    paired_t8213.session.async_get_params = late  # type: ignore[method-assign]
    outcome = await paired_t8213.async_set_setting(_ENCODING, 1, device_sn=_T8213_SN)
    assert (outcome, polls) == (CommandOutcome.APPLIED, 3)
    changes = [e for e in shown if isinstance(e, ParamChanged) and e.param_id == 1705]
    assert [(e.old, e.new) for e in changes] == [("6", "1")]


@pytest.mark.real_param_settle
async def test_a_split_write_that_lands_after_seconds_is_confirmed(
    paired_t8213: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """At the real waits: the doorbell shows the value 3.2 s after the station's result."""
    fake.apply_settings = False
    fake.params[1][1705] = "6"
    await paired_t8213.async_update()
    loop = asyncio.get_running_loop()
    send = paired_t8213.session.async_send_ecb_scalar

    async def sending(*args: Any, **kwargs: Any) -> None:
        await send(*args, **kwargs)
        loop.call_later(3.2, fake.params[1].update, {1705: "7"})

    monkeypatch.setattr(paired_t8213.session, "async_send_ecb_scalar", sending)
    started = loop.time()
    outcome = await paired_t8213.async_set_setting(_QUALITY, 9, device_sn=_T8213_SN)
    assert outcome is CommandOutcome.APPLIED
    assert loop.time() - started < 3.2 + 2 * station_mod.READBACK_DELAY
    assert _cached(paired_t8213, 1, 1705) == "7"


async def test_a_split_write_looks_again_after_a_read_that_outlasts_its_window(
    paired_t8213: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The last read is one that started after the window."""
    monkeypatch.setattr(station_mod, "SPLIT_READBACK_WINDOW", 0.3)
    monkeypatch.setattr(station_mod, "READBACK_DELAY", 0.05)
    fake.apply_settings = False
    fake.params[1][1705] = "6"
    read, reads = paired_t8213.session.async_get_params, 0

    async def slow(**kwargs: Any) -> Any:
        nonlocal reads
        reads += 1
        dump = await read(**kwargs)
        if reads == 2:  # the first read-back
            await asyncio.sleep(0.4)
            fake.params[1][1705] = "7"
        return dump

    monkeypatch.setattr(paired_t8213.session, "async_get_params", slow)
    outcome = await paired_t8213.async_set_setting(_QUALITY, 9, device_sn=_T8213_SN)
    assert (outcome, reads) == (CommandOutcome.APPLIED, 3)


async def test_a_split_write_stops_looking_after_its_window(
    paired_t8213: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(station_mod, "SPLIT_READBACK_WINDOW", 0.3)
    monkeypatch.setattr(station_mod, "READBACK_DELAY", 0.2)
    fake.apply_settings = False
    fake.params[1][1705] = "6"
    fake.param_queries = 0
    with pytest.raises(CommandNotAppliedError):
        await paired_t8213.async_set_setting(_QUALITY, 9, device_sn=_T8213_SN)
    # the fresh read, then at 0, 0.2 and 0.4 s (one fewer when a read is slow)
    assert 1 + 2 <= fake.param_queries <= 1 + 3


@pytest.mark.parametrize("order", [(_QUALITY, _ENCODING), (_ENCODING, _QUALITY)])
async def test_two_split_writes_of_one_device_at_once_both_land(
    paired_t8213: Station,
    fake: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    order: tuple[str, str],
) -> None:
    """Quality and encoding written together, the frames held back after the fresh read:
    the second write starts from the value the first one left."""
    fake.params[1][1705] = "1"
    wanted = {_QUALITY: 10, _ENCODING: 0}
    send = paired_t8213.session.async_send_ecb_scalar

    async def delayed(*args: Any, **kwargs: Any) -> None:
        await asyncio.sleep(0.1)
        await send(*args, **kwargs)

    monkeypatch.setattr(paired_t8213.session, "async_send_ecb_scalar", delayed)
    async with asyncio.timeout(5):
        await asyncio.gather(
            *(paired_t8213.async_set_setting(k, wanted[k], device_sn=_T8213_SN) for k in order)
        )
    first = 3 if order[0] == _QUALITY else 6
    assert _ecb_1705(fake) == [(1, first), (1, 8)]
    assert fake.params[1][1705] == "8"


_LOITERING = {
    "detection_loitering_detection_switch": 2706,
    "detection_loitering_detection_range": 2707,
    "detection_loitering_detection_length": 2708,
}


@pytest.mark.parametrize(
    ("stored", "values"),
    [
        (
            ('{"radar_wd_switch":1}', '{"radar_wd_distance":3}', '{"radar_wd_time":6}'),
            [True, 2, 5],
        ),
        (
            ('{"radar_wd_switch":0}', '{"radar_wd_distance":1}', '{"radar_wd_time":1}'),
            [False, 0, 0],
        ),
        (("1", "3", "6"), [True, 2, 5]),
        (("0", "1", "1"), [False, 0, 0]),
        # an object without the member, with one that is no number, a nested or broken one
        (("{}", '{"radar_wd_time":3}', '{"radar_wd_distance":3}'), [None] * 3),
        (
            ('{"radar_wd_switch":"x"}', '{"radar_wd_distance":"x"}', '{"radar_wd_time":null}'),
            [None] * 3,
        ),
        (
            ('{"radar_wd_switch":[1]}', '{"radar_wd_distance":{"a":3}}', '{"radar_wd_time":'),
            [None] * 3,
        ),
    ],
    ids=["objects-on", "objects-off", "plain-on", "plain-off", "no-member", "no-number", "broken"],
)
async def test_a_doorbells_loitering_settings_read_from_either_form(
    paired_t8213: Station, fake: FakeStation, stored: tuple[str, ...], values: list[object]
) -> None:
    """Each parameter holds the plain value or an object with that one value."""
    fake.params[1].update(zip(_LOITERING.values(), stored, strict=True))
    state = await paired_t8213.async_update()
    assert [state.setting(key, device_sn=_T8213_SN) for key in _LOITERING] == values


@pytest.mark.parametrize("product", ["T8214", "T8214C"])
@pytest.mark.parametrize(
    ("stored", "value"),
    [('{"enable":1}', True), ('{"enable":0}', False), ("1", True), ("0", False)],
)
async def test_a_doorbells_auto_response_switch_reads_from_either_form(
    fake: FakeStation, product: str, stored: str, value: bool
) -> None:
    station = await _standalone(
        fake, f"{product[:5]}P2000054321", raw={"device_new_pn": product}, update=False
    )
    try:
        for block in fake.params.values():
            block[6437] = stored
        state = await station.async_update()
        assert station.setting("device_response_timeout_switch").product_code == product
        assert state.setting("device_response_timeout_switch") is value
    finally:
        await station.async_close()


async def test_an_unreported_radar_zone_reads_standard_where_the_distance_applies(
    fake: FakeStation,
) -> None:
    """A radar doorbell that reports no zone shows Standard, as the app's screen does, so
    the Standard distance applies and the Advanced ones do not."""
    station = await _standalone(fake, "T8213P2000054321", update=False)
    try:
        for block in fake.params.values():
            block.pop(2705, None)
        state = await station.async_update()
        mode = state.setting("detection_radar_mode")
        assert (mode, state.setting_source("detection_radar_mode")) == (
            0,
            ValueSource.APP_DEFAULT,
        )
        standard = station.setting("detection_radar_sensitivity_standard")
        angle = station.setting("detection_radar_sensitivity_advanced_angle_a")
        assert standard.applies_when == ("detection_radar_mode", mode)
        assert angle.applies_when != ("detection_radar_mode", mode)
        assert state.setting(standard.key) == 3
    finally:
        await station.async_close()


@pytest.mark.parametrize("stored", ["", "{}", '{"block_list":"x","model":1}'])
async def test_an_empty_or_unreadable_radar_zone_reads_standard(
    paired_t8213: Station, fake: FakeStation, stored: str
) -> None:
    fake.params[1][2705] = stored
    state = await paired_t8213.async_update()
    assert state.setting("detection_radar_mode", device_sn=_T8213_SN) == 0


@pytest.mark.parametrize("product", ["T8213", "T8214", "T8214C", "T8217"])
async def test_an_unreported_watch_view_mode_reads_split_view(
    fake: FakeStation, product: str
) -> None:
    """A dual-camera doorbell that reports no live-view layout shows split view (12), as
    the app's screens do."""
    station = await _standalone(
        fake, f"{product[:5]}P2000054321", raw={"device_new_pn": product}, update=False
    )
    try:
        setting = station.setting("watch_view_mode")
        assert setting.product_code == product
        param = setting.read_param
        assert param is not None
        for block in fake.params.values():
            block.pop(param, None)
        state = await station.async_update()
        assert (state.setting("watch_view_mode"), state.setting_source("watch_view_mode")) == (
            12,
            ValueSource.APP_DEFAULT,
        )
    finally:
        await station.async_close()


async def test_a_radar_mode_write_sends_the_default_zone_and_reads_the_mode_back(
    paired_t8213: Station, fake: FakeStation
) -> None:
    """A mode switch sends the default zone with the new mode, as the app's mode dialog
    does, and the mode is read from that zone (2705), not from the loitering distance."""
    fake.apply_settings = False
    fake.params[1][2707] = "1"
    await paired_t8213.async_set_setting("detection_radar_mode", 1, device_sn=_T8213_SN)
    last = fake.received[-1]
    assert (last["cmd"], request_params(last)) == (
        2705,
        {"block_list": [0, 0, 0, 65535, 65535], "model": 1},
    )
    setting = paired_t8213.setting("detection_radar_mode", device_sn=_T8213_SN)
    assert setting.read_param == 2705
    assert setting.decode(_cached(paired_t8213, 1, 2705)) == 1


async def test_a_watch_view_write_sends_the_view_object(
    paired_t8213: Station, fake: FakeStation
) -> None:
    fake.apply_settings = False
    await paired_t8213.async_set_setting("watch_view_mode", 14, device_sn=_T8213_SN)
    last = fake.received[-1]
    assert (last["cmd"], request_params(last)) == (2700, {"video_type": 14, "restore": 1})
    assert _cached(paired_t8213, 1, 2700) == "14"


async def test_a_snooze_write_is_the_json_text_frame_on_the_device_s_channel(
    paired_t8170: Station, fake: FakeStation
) -> None:
    """1271 goes out as the eufy app sends it: a JSON-text frame of its own type, the
    device's channel in the header, the owner's account id first in the body."""
    outcome = await paired_t8170.async_set_setting("device_snooze_time", 0, device_sn=_T8170_SN)
    body = b'{"account_id":"%s","snooze_time":1800}' % fake.account_id.encode()
    assert fake.json_frames_received[-1] == (1271, 1, body)
    assert all(r["cmd"] != 1271 for r in fake.received)
    assert outcome is CommandOutcome.APPLIED


async def test_a_1350_write_whose_body_names_the_owner_fills_it_when_sent(
    fake: FakeStation,
) -> None:
    """A generated 1350 body member that takes the owner's id (a doorbell chime list's
    ``encrypt_key``) is filled when the write is sent, also as the station's first command."""
    fake.apply_settings = False
    st = await _child_station(
        fake, dataclasses.replace(CAMERA_CH1, device_sn=_T8213_SN), update=False
    )
    try:
        chime = {
            "chime_mac": "0200000000a1", "chime_sn": "T8023P0000000001", "enable": 1,
            "volume": 13, "voice_type": 3, "is_play": 1, "trigger_type": 1,
        }  # fmt: skip
        setting = st.setting(model_settings.CHIME_SETTING, device_sn=_T8213_SN)
        ctx = st._write_context(_T8213_SN, None)
        wire = model_settings.typed_write(setting, {"chimes": [chime]}, ctx)
        await st._async_send_write(setting, wire, ctx)
        last = fake.received[-1]
        assert (last["cmd"], last["mChannel"]) == (6239, 1)
        assert request_params(last) == {"chimes": [chime], "encrypt_key": fake.account_id}
        assert setting.decode(st.session.params.get((1, 6239))) == {"chimes": [chime]}
        assert [c.trigger for c in st.session.stats().last_connects] == [Purpose.COMMAND]
    finally:
        await st.async_close()


async def test_a_json_text_write_without_a_receipt_is_delivered_not_applied(
    paired_t8170: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "COMMAND_RESULT_TIMEOUT", 0.3)
    fake.unanswered_commands = {1271}
    outcome = await paired_t8170.async_set_setting("device_snooze_time", 0, device_sn=_T8170_SN)
    assert fake.json_frames_received[-1][:2] == (1271, 1)
    assert outcome is CommandOutcome.DELIVERED


async def test_a_floodlight_s_light_writes_go_out_in_its_screen_s_frames(
    fake: FakeStation,
) -> None:
    """A T8420 on channel 1: night vision as the eight-byte channel + value frame, the
    schedule as a JSON-text frame on header channel 255 with the owner id, dusk to dawn
    as a string frame whose number is the switch."""
    serial = "T8420P0000000000"
    st = await _child_station(fake, dataclasses.replace(CAMERA_CH1, device_sn=serial))
    try:
        await st.async_set_setting("nightvision_type", True, device_sn=serial)
        assert fake.ecb_received[-1] == (1013, 1, 1)
        assert fake.ecb_bodies[-1][:8] == bytes([1, 0, 0, 0, 1, 0, 0, 0])
        entry = {"cross_day": 0, "enable": 1, "end_h": 8, "end_m": 0, "start_h": 7,
                 "start_m": 0, "week": [{"day": 2}]}  # fmt: skip
        value = {"schedules": {"loop": [entry]}}
        await st.async_set_setting("ambient_light_schedule_config", value, device_sn=serial)
        ftype, header, body = fake.json_frames_received[-1]
        assert (ftype, header) == (1404, 0xFF)
        assert json.loads(body) == {
            "account_id": fake.account_id,
            "schedules": {"loop": [{**entry, "interval": 0}]},
        }
        dusk = {"enable": 1, "lat": "1.5", "lng": "2.5"}
        await st.async_set_setting(
            "ambient_light_schedule_sunset_to_sunrise", dusk, device_sn=serial
        )
        assert fake.string_commands_received[-1] == (1414, 1, '{"lat": "1.5","lng": "2.5"}')
        assert fake.string_numbers[-1] == 1
    finally:
        await st.async_close()


async def test_a_write_reads_a_view_mode_the_session_lacks(
    paired_t8170: Station, fake: FakeStation
) -> None:
    fake.params[1][6243] = "0"  # reported only after the session's last dump
    await paired_t8170.async_set_setting("record_resolution", 2, device_sn=_T8170_SN)
    assert request_params(fake.received[-1]) == {"quality": 2, "mode": 0, "primary_view": 0}


async def test_a_write_whose_view_mode_is_not_reported_sends_nothing(
    paired_t8170: Station, fake: FakeStation
) -> None:
    fake.params[1].pop(6243, None)
    sent = len(fake.received)
    with pytest.raises(CurrentValueUnknownError, match="parameter 6243"):
        await paired_t8170.async_set_setting("record_resolution", 1, device_sn=_T8170_SN)
    assert all(r["cmd"] != 2731 for r in fake.received[sent:])


def _cached(station: Station, channel: int, param: int) -> str | None:
    state = station.state
    assert state is not None
    block = state.params if channel == STATION_CHANNEL else state.devices[channel].params
    return block.get(param)


@pytest.mark.parametrize(
    ("write", "sent", "cached"),
    [
        (("power_manager_mode", 3), ((1246, 1, 2), None), (1246, "2")),
        (("speaker_volume", 2), ((1230, 1, 100), None), (1230, "100")),
        (("nightvision_type", 2), (None, (1277, {"night_sion": 2, "channel": 1})), (1277, "2")),
    ],
    ids=["ecb", "ecb-mapped", "1350"],
)
async def test_a_paired_device_write_goes_out_on_its_codecs_path(
    child: Station,
    fake: FakeStation,
    write: tuple[str, object],
    sent: tuple[tuple[int, int, int] | None, tuple[int, dict[str, int]] | None],
    cached: tuple[int, str],
) -> None:
    ecb, gcm = sent
    fake.apply_settings = False  # only the library's own cache update can show the value
    outcome = await child.async_set_setting(*write, device_sn=SYNTHETIC.camera_sn)
    assert outcome is CommandOutcome.APPLIED
    assert fake.ecb_received[-1:] == ([ecb] if ecb else [])
    commands = [(r["cmd"], request_params(r)) for r in fake.received if r["cmd"] != 1224]
    assert commands == ([gcm] if gcm else [])
    if gcm:
        assert fake.received[-1]["mChannel"] == 1
    assert _cached(child, 1, cached[0]) == cached[1]


async def test_a_lamp_reads_the_written_state_after_the_light_frame_before_the_result(
    child: Station, fake: FakeStation
) -> None:
    """A HomeBase 3 sends a light frame reading 0 before an ECB 1400 write's result: the
    lamp's read ends at the written value, the frame's 0 only in between."""
    fake.apply_settings = False  # only the library's own cache update can show the value
    fake.scalar_state_frames = True
    (light,) = child.lights_for(SYNTHETIC.camera_sn)
    seen: list[str | None] = []
    child.session.subscribe(
        lambda e: seen.append(e.new) if isinstance(e, ParamChanged) and e.param_id == 1400 else None
    )
    await child.async_set_setting(light.on_off, True, device_sn=SYNTHETIC.camera_sn)
    assert fake.ecb_received[-1] == (1400, 1, 1)
    assert seen[-2:] == ["0", "1"]
    assert _cached(child, 1, 1400) == "1"


async def test_a_shared_bit_write_keeps_the_other_bits(child: Station, fake: FakeStation) -> None:
    """notification_ignore_switch is bit 256 of 1283, whose other bits hold the
    mode-switch notifications: the write reads the mask and sends it with one bit moved."""
    fake.params[STATION_CHANNEL][1283] = "208"
    await child.async_set_setting("notification_ignore_switch", True)
    last = fake.received[-1]
    assert (last["cmd"], request_params(last)) == (1283, {"arm_push_mode": 464})
    fake.params[STATION_CHANNEL][1283] = "464"
    await child.async_set_setting("notification_ignore_switch", False)
    assert request_params(fake.received[-1]) == {"arm_push_mode": 208}


async def test_a_shared_bit_write_without_the_current_mask_sends_nothing(
    child: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(station_mod, "READBACK_DELAY", 0.0)
    fake.params[STATION_CHANNEL].pop(1283, None)
    sent = len(fake.received)
    async with asyncio.timeout(1):  # the real delay would wait 0.8 s between reads
        with pytest.raises(CurrentValueUnknownError, match="blind"):
            await child.async_set_setting("notification_ignore_switch", True)
    assert all(r["cmd"] != 1283 for r in fake.received[sent:])


async def test_a_flag_write_moves_one_member(child: Station, fake: FakeStation) -> None:
    """detection_type_set members are bits of 1298; 196623 = human, vehicle, pet plus
    the face bits no member of this key names, which stay."""
    camera: dict[str, Any] = {"device_sn": SYNTHETIC.camera_sn}
    fake.params[1][1298] = "196623"
    state = await child.async_update()
    setting = child.setting("detection_type_set", **camera)
    assert setting.decode_flags(state.devices[1].params[1298])[0] == frozenset({"1", "2", "3"})
    mask = await child.async_set_flag("detection_type_set", "3", False, **camera)
    assert mask == 196615
    assert request_params(fake.received[-1]) == {"ai_detect_type": 196615, "channel": 1}
    with pytest.raises(ValueError, match="unknown flag"):
        await child.async_set_flag("detection_type_set", "9", True, **camera)
    with pytest.raises(UnsupportedError, match="not a writable flags"):
        await child.async_set_flag("power_manager_mode", "1", True, **camera)


async def test_concurrent_flag_writes_on_one_mask_both_land(
    child: Station, fake: FakeStation
) -> None:
    """Two members of one mask turned off at once: each write reads the mask the other
    wrote, so both bits end cleared and the bits no member names stay."""
    camera: dict[str, Any] = {"device_sn": SYNTHETIC.camera_sn}
    fake.params[1][1298] = "196623"
    await child.async_update()
    async with asyncio.timeout(5):
        await asyncio.gather(
            child.async_set_flag("detection_type_set", "1", False, **camera),
            child.async_set_flag("detection_type_set", "3", False, **camera),
        )
    setting = child.setting("detection_type_set", **camera)
    assert setting.decode_flags(fake.params[1][1298])[0] == frozenset({"2"})


def _own_t8410(
    fake: FakeStation, params: dict[int, str], cloud: str | None
) -> contextlib.AbstractAsyncContextManager[Station]:
    """A T8410 that is its own station; ``cloud``: the device list's copy of its detection
    types (6045: 1 human, 2 pet, 4 all other motions)."""
    rows = [] if cloud is None else [{"param_type": 6045, "param_value": cloud}]
    return _own_doorbell(fake, params, {"params": rows}, serial="T8410P2000054321", label=31)


def _detection_types_sent(fake: FakeStation) -> list[int]:
    return [b["data"]["type"] for b in fake.doorbell_payloads if b.get("commandType") == 6045]


async def test_a_flag_write_on_an_own_station_camera_starts_from_the_clouds_mask(
    fake: FakeStation,
) -> None:
    """Its dump never carries the mask: the first write starts from the cloud's copy, the
    next one from this library's own write, so neither clears a bit it does not name."""
    async with _own_t8410(fake, {}, "5") as station:
        assert await station.async_set_flag("detection_type_set", "4", False) == 1
        assert await station.async_set_flag("detection_type_set", "3", True) == 3
        assert _detection_types_sent(fake) == [1, 3]


async def test_a_flag_write_on_an_own_station_camera_prefers_its_dump(fake: FakeStation) -> None:
    async with _own_t8410(fake, {6045: "7"}, "5") as station:
        assert await station.async_set_flag("detection_type_set", "4", False) == 3
        assert _detection_types_sent(fake) == [3]


async def test_a_flag_write_the_clouds_mask_already_shows_is_still_sent(
    fake: FakeStation,
) -> None:
    """The cloud's copy may be old: the camera can still hold the bit it shows cleared."""
    async with _own_t8410(fake, {}, "1") as station:
        assert await station.async_set_flag("detection_type_set", "4", False) == 1
        assert _detection_types_sent(fake) == [1]


async def test_a_flag_write_the_dump_already_shows_sends_nothing(fake: FakeStation) -> None:
    async with _own_t8410(fake, {6045: "1"}, "5") as station:
        assert await station.async_set_flag("detection_type_set", "4", False) == 1
        assert _detection_types_sent(fake) == []


@pytest.mark.parametrize(("cloud", "sent"), [("6", 4), ("4", 4)])
async def test_a_shared_bit_write_on_an_own_station_camera_starts_from_the_clouds_mask(
    fake: FakeStation, cloud: str, sent: int
) -> None:
    """notification_ai_person_switch is bit 2 of 6027; sent also when the cloud's copy, which
    may be old, already shows it off."""
    raw = {"params": [{"param_type": 6027, "param_value": cloud}]}
    async with _own_doorbell(fake, {}, raw, serial="T8416P2000054321", label=104) as station:
        await station.async_set_setting("notification_ai_person_switch", False)
        written = [request_params(r) for r in fake.received if r["cmd"] == 6027]
        assert written == [{"onoff": sent}]


@pytest.mark.parametrize("cloud", [None, "", "x", "-1"])
async def test_a_flag_write_on_an_own_station_camera_without_a_known_mask_sends_nothing(
    fake: FakeStation, cloud: str | None
) -> None:
    async with _own_t8410(fake, {}, cloud) as station:
        with pytest.raises(CurrentValueUnknownError, match="blind"):
            await station.async_set_flag("detection_type_set", "4", False)
        assert _detection_types_sent(fake) == []


async def test_a_flag_write_does_not_take_the_clouds_mask_for_one_the_dump_has_carried(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A dump that lacks a mask an earlier one carried is incomplete."""
    monkeypatch.setattr(station_mod, "READBACK_DELAY", 0.0)
    async with _own_t8410(fake, {6045: "7"}, "5") as station:
        del fake.params[31][6045]
        with pytest.raises(CurrentValueUnknownError, match="blind"):
            await station.async_set_flag("detection_type_set", "4", False)
        assert _detection_types_sent(fake) == []


async def test_a_flag_write_on_a_paired_device_does_not_start_from_the_last_known_mask(
    child: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(station_mod, "READBACK_DELAY", 0.0)
    camera: dict[str, Any] = {"device_sn": SYNTHETIC.camera_sn}
    fake.params[1].pop(1298, None)
    await child.async_update()
    child.session.apply_local_params(1, {1298: "7"})
    sent = len(fake.received)
    with pytest.raises(CurrentValueUnknownError, match="blind"):
        await child.async_set_flag("detection_type_set", "3", False, **camera)
    assert all(r["cmd"] != 1298 for r in fake.received[sent:])


async def test_a_shared_bit_write_on_a_hub_does_not_start_from_the_last_known_mask(
    child: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(station_mod, "READBACK_DELAY", 0.0)
    fake.params[STATION_CHANNEL].pop(1283, None)
    await child.async_update()
    child.session.apply_local_params(STATION_CHANNEL, {1283: "208"})
    sent = len(fake.received)
    with pytest.raises(CurrentValueUnknownError, match="blind"):
        await child.async_set_setting("notification_ignore_switch", True)
    assert all(r["cmd"] != 1283 for r in fake.received[sent:])


async def test_the_hubs_own_setting_goes_out_on_255(child: Station, fake: FakeStation) -> None:
    for target in ({}, {"channel": STATION_CHANNEL}, {"device_sn": SYNTHETIC.station_sn}):
        outcome = await child.async_set_setting("prompt_volume_value", 20, **target)
        assert outcome is CommandOutcome.APPLIED
        last = fake.received[-1]
        assert (last["cmd"], last["mChannel"], request_params(last)) == (1292, 255, {"value": 20})
    assert _cached(child, STATION_CHANNEL, 1292) == "20"


async def test_refused_writes_send_nothing(child: Station, fake: FakeStation) -> None:
    camera: dict[str, Any] = {"device_sn": SYNTHETIC.camera_sn}
    with pytest.raises(UnsupportedError, match="unknown setting"):
        await child.async_set_setting("party_mode", 1, **camera)
    with pytest.raises(UnsupportedError, match=r"not writable: .*cloud request"):
        await child.async_set_setting("device_name", "Porch", **camera)
    with pytest.raises(UnsupportedError, match="not writable: guard mode"):
        await child.async_set_setting("arming_selected_mode", 1)
    with pytest.raises(ValueError, match="not one of"):
        await child.async_set_setting("power_manager_mode", 2, **camera)
    with pytest.raises(ValueError, match="at most one"):
        await child.async_set_setting("power_manager_mode", 3, channel=1, **camera)
    with pytest.raises(UnsupportedError, match="not paired"):
        await child.async_set_setting("power_manager_mode", 3, device_sn="T8160P2000099999")
    with pytest.raises(UnsupportedError, match="no paired device on channel 7"):
        await child.async_set_setting("power_manager_mode", 3, channel=7)
    assert fake.ecb_received == []
    assert [r for r in fake.received if r["cmd"] != 1224] == []


async def test_a_rejected_write_raises_and_leaves_the_cache(
    child: Station, fake: FakeStation
) -> None:
    camera: dict[str, Any] = {"device_sn": SYNTHETIC.camera_sn}
    fake.unhandled_commands = {1277}
    with pytest.raises(CommandUnsupportedError):
        await child.async_set_setting("nightvision_type", 2, **camera)
    fake.account_id = "another-account"  # the ECB result code is then -104
    with pytest.raises(CommandRejectedError):
        await child.async_set_setting("power_manager_mode", 3, **camera)
    assert _cached(child, 1, 1277) is None
    assert _cached(child, 1, 1246) is None


async def test_snapshot_is_one_keyframe_live_or_recorded(
    station: Station, fake: FakeStation
) -> None:
    assert await station.async_snapshot(SYNTHETIC.camera_sn) == MEDIA_KEYFRAME
    assert await station.async_snapshot(channel=0, recording="/zx/clip.zxvideo") == MEDIA_KEYFRAME
    opens = [o for o in fake.received if o["cmd"] in (1003, 1025)]
    assert [(o["cmd"], o["mChannel"]) for o in opens] == [(1003, 0), (1025, 0)]
    assert fake.conn_inits == 2  # the recording played on a short-lived session
    assert station.stats().trigger_frame_sessions == 1


async def test_overlapping_snapshots_each_return_a_keyframe(
    station: Station, fake: FakeStation
) -> None:
    both = await asyncio.gather(
        station.async_snapshot(SYNTHETIC.camera_sn, wait=True),
        station.async_snapshot(channel=0, wait=True),
    )
    assert list(both) == [MEDIA_KEYFRAME, MEDIA_KEYFRAME]
    assert fake.opened_while_streaming == [False, False]


@pytest.mark.parametrize(
    ("camera_info", "offered"),
    [
        (None, MediaKeyType.RSA),
        ("-43", MediaKeyType.RSA),
        ("127", MediaKeyType.RSA),
        ("128", MediaKeyType.ECC),
    ],
)
async def test_the_live_open_offers_the_key_the_app_picks_from_param_1103(
    station: Station, fake: FakeStation, camera_info: str | None, offered: MediaKeyType
) -> None:
    params = [] if camera_info is None else [{"param_type": 1103, "param_value": camera_info}]
    camera = dataclasses.replace(CAMERA, raw={"params": params})
    hub = Station(station.device, station.session, sub_devices=[camera])
    assert hub.media_key_type(0) is offered
    async with await hub.async_open_live(SYNTHETIC.camera_sn) as view:
        async for frame in view:
            if frame.is_keyframe:
                assert frame.data == MEDIA_KEYFRAME
                break
    assert fake.media_keys_offered == [offered]


async def test_media_key_overrides_the_apps_pick(station: Station, fake: FakeStation) -> None:
    async with await station.async_open_live(
        SYNTHETIC.camera_sn, media_key=MediaKeyType.ECC
    ) as view:
        async for frame in view:
            if frame.is_keyframe:
                break
    assert fake.media_keys_offered == [MediaKeyType.ECC]


async def test_a_live_still_beside_a_live_view_takes_an_extra_session(
    station: Station, fake: FakeStation
) -> None:
    """On a HomeBase a live still is a live open: the view keeps the slot and streams on."""
    async with await station.async_open_live(SYNTHETIC.camera_sn) as view:
        async for frame in view:
            if frame.is_keyframe:
                break
        assert station.media_slot_camera == SYNTHETIC.camera_sn
        assert await station.async_snapshot(SYNTHETIC.camera_sn) == MEDIA_KEYFRAME
        stats = station.stats()
        assert (stats.extra_live_sessions, stats.media_slot_channel) == (1, 0)
        sent = fake.media_frames_sent
        async with asyncio.timeout(3):
            async for _frame in view:
                if fake.media_frames_sent > sent:
                    break
        assert fake.live_opens == [0, 0]


async def test_a_live_still_at_the_session_budget_raises_or_waits(
    station: Station, fake: FakeStation
) -> None:
    station.max_sessions = session_module.MIN_STATION_SESSIONS  # one live stream
    view = await station.async_open_live(SYNTHETIC.camera_sn)
    with pytest.raises(LiveStreamLimitError):
        await station.async_snapshot(SYNTHETIC.camera_sn)
    waiting = asyncio.create_task(station.async_snapshot(SYNTHETIC.camera_sn, wait=True))
    await asyncio.sleep(0.1)
    assert not waiting.done()
    await view.aclose()
    assert await asyncio.wait_for(waiting, 5) == MEDIA_KEYFRAME
    assert station.stats().extra_live_sessions == 0


async def test_a_live_camera_image_at_the_session_budget_waits_unless_told_not_to(
    station: Station, fake: FakeStation
) -> None:
    """``async_camera_image(LIVE)`` waits for a stream to end by default; with
    ``wait=False`` it raises at once and leaves the camera free."""
    station.max_sessions = session_module.MIN_STATION_SESSIONS  # one live stream
    view = await station.async_open_live(SYNTHETIC.camera_sn)
    with pytest.raises(LiveStreamLimitError):
        async with asyncio.timeout(1):  # well under the first-frame timeout
            await station.async_camera_image(SYNTHETIC.camera_sn, ImageSource.LIVE, wait=False)
    assert not station.is_capturing(SYNTHETIC.camera_sn)
    assert station.stats().extra_live_sessions == 0
    waiting = asyncio.create_task(station.async_camera_image(SYNTHETIC.camera_sn, ImageSource.LIVE))
    await asyncio.sleep(0.1)
    assert not waiting.done()
    await view.aclose()
    image = await asyncio.wait_for(waiting, 5)
    assert (image.source, image.data) == (ImageSource.LIVE, MEDIA_KEYFRAME)
    assert fake.live_opens == [0, 0]


async def test_a_preset_image_at_the_session_budget_raises_unless_told_to_wait(
    station: Station, fake: FakeStation
) -> None:
    """``async_preset_image`` raises at the budget by default, after its go-to; with
    ``wait=True`` it waits for a stream to end."""
    ptz = dataclasses.replace(CAMERA, device_sn=_T8170_SN, device_type=18)
    hub = Station(station.device, station.session, sub_devices=[ptz])
    hub.max_sessions = session_module.MIN_STATION_SESSIONS  # one live stream
    view = await hub.async_open_live(_T8170_SN)
    with pytest.raises(LiveStreamLimitError):
        async with asyncio.timeout(1):  # well under the first-frame timeout
            await hub.async_preset_image(_T8170_SN, 1, settle=0)
    assert not hub.is_capturing(_T8170_SN)
    assert hub.stats().extra_live_sessions == 0
    waiting = asyncio.create_task(hub.async_preset_image(_T8170_SN, 1, settle=0, wait=True))
    await asyncio.sleep(0.1)
    assert not waiting.done()
    await view.aclose()
    image = await asyncio.wait_for(waiting, 5)
    assert (image.preset, image.data) == (1, MEDIA_KEYFRAME)
    assert fake.preset_gotos == [1, 1]


async def test_event_trigger_frame_addresses_the_events_camera(
    station: Station, fake: FakeStation
) -> None:
    event = SecurityEvent(
        source=EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        channel=5,  # the paired serial's channel wins
        video_path="/zx/clip.zxvideo",
    )
    assert await station.async_event_trigger_frame(event) == MEDIA_KEYFRAME
    by_channel = dataclasses.replace(event, device_sn=None, channel=0)
    assert await station.async_event_trigger_frame(by_channel, trailing_frames=1) == (
        MEDIA_KEYFRAME + MEDIA_RECORDING_PFRAME
    )
    opens = [(o["cmd"], o["mChannel"]) for o in fake.received]
    for unusable, reason in (
        (dataclasses.replace(event, video_path=None), "no recording"),
        (dataclasses.replace(event, station_sn="T8030P2000099999"), "belongs to"),
        (dataclasses.replace(event, device_sn=None, channel=None), "no camera"),
    ):
        with pytest.raises(UnsupportedError, match=reason):
            await station.async_event_trigger_frame(unusable)
    assert opens == [(1025, 0), (1025, 0)]
    assert [(o["cmd"], o["mChannel"]) for o in fake.received] == opens  # nothing sent


@pytest.mark.parametrize(("number", "expected"), [(None, 1), (1, 1), (3, 3), (5, 3)])
async def test_event_trigger_frame_selects_numbered_keyframe(
    station: Station,
    fake: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    number: int | None,
    expected: int,
) -> None:
    """Select a distinct stored picture, or the last one in a shorter recording."""
    event = SecurityEvent(
        source=EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        channel=5,
        video_path="/zx/clip.zxvideo",
    )
    fake.recording_frames = MEDIA_GOP * 3
    send = fake.send_video

    def tagged(body: bytes, *, keyframe: bool, counter: int = 0, **kw: Any) -> None:
        send(
            body + bytes([counter]) if keyframe else body,
            keyframe=keyframe,
            counter=counter,
            **kw,
        )

    monkeypatch.setattr(fake, "send_video", tagged)
    if number is None:
        frame = await station.async_event_trigger_frame(event)
    else:
        frame = await station.async_event_trigger_frame(event, keyframe_number=number)
    assert frame == MEDIA_KEYFRAME + bytes([(expected - 1) * MEDIA_GOP + 1])
    assert not fake.live_opens
    assert [(o["cmd"], o["mChannel"]) for o in fake.received] == [(1025, 0)]


async def test_event_trigger_frame_rejects_zero_keyframe(
    station: Station, fake: FakeStation
) -> None:
    """A zero keyframe number is rejected without starting playback."""
    event = SecurityEvent(
        source=EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        channel=5,
        video_path="/zx/clip.zxvideo",
    )

    with pytest.raises(ValueError, match="keyframe_number must be at least 1"):
        await station.async_event_trigger_frame(event, keyframe_number=0)

    assert not fake.received
    assert not fake.live_opens


async def test_fetch_still_labels_the_format(station: Station, fake: FakeStation) -> None:
    fake.images["/zx/t.jpg"] = b"v8_eufysecurity" + b"\x00" * 8
    still = await station.async_fetch_still("/zx/t.jpg")
    assert (still.format, still.is_image) == (StillFormat.V8, False)


async def test_event_thumbnail_fetches_thumb_path_without_history_queries(
    station: Station, fake: FakeStation
) -> None:
    fake.images["/zx/push.jpg"] = b"\xff\xd8JFIF\x00\x01\x02"
    event = SecurityEvent(
        source=EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        thumb_path="/zx/push.jpg",
    )
    still = await station.async_event_thumbnail(event)
    assert (still.path, still.is_image) == ("/zx/push.jpg", True)
    assert fake.history_queries == []


async def test_event_thumbnail_fetches_thumb_path_from_history_by_record_id(
    station: Station, fake: FakeStation
) -> None:
    fake.images["/zx/hdd_data0/Camera00/20260916/snapshort.jpg"] = b"\xff\xd8JFIF..."
    fake.rows = [
        {
            "record_id": 20260916 * HISTORY_RECORD_COUNTER + 43,
            "device_sn": SYNTHETIC.camera_sn,
            "thumb_path": "/zx/hdd_data0/Camera00/20260916/other1.jpg",
        },
        {
            "record_id": 20260916 * HISTORY_RECORD_COUNTER + 42,
            "device_sn": SYNTHETIC.camera_sn,
            "thumb_path": "/zx/hdd_data0/Camera00/20260916/snapshort.jpg",
        },
        {
            "record_id": 20260916 * HISTORY_RECORD_COUNTER + 41,
            "device_sn": SYNTHETIC.camera_sn,
            "thumb_path": "/zx/hdd_data0/Camera00/20260916/other2.jpg",
        },
    ]
    event = SecurityEvent(
        source=EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        record_id=20260916 * HISTORY_RECORD_COUNTER + 42,
    )
    still = await station.async_event_thumbnail(event)
    assert (still.path, still.is_image) == ("/zx/hdd_data0/Camera00/20260916/snapshort.jpg", True)
    assert len(fake.history_queries) == 1
    q = fake.history_queries[0]
    assert (q["start_date"], q["start_id"], q["count"]) == ("20260916", event.record_id, 2)


async def test_event_thumbnail_from_a_history_row_takes_a_homebase_2_still(
    station: Station, fake: FakeStation
) -> None:
    """A history row's still under a HomeBase 2 camera directory passes the still rule
    like a ``/zx/`` one and is fetched as it is."""
    still = "/media/mmcblk0p1/Camera00/20260916120000.jpg"  # hygiene: ok
    fake.images[still] = b"\xff\xd8JFIF..."
    record_id = 20260916 * HISTORY_RECORD_COUNTER + 42
    fake.rows = [{"record_id": record_id, "device_sn": SYNTHETIC.camera_sn, "thumb_path": still}]
    event = SecurityEvent(
        source=EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        record_id=record_id,
    )
    got = await station.async_event_thumbnail(event)
    assert (got.path, got.is_image) == (still, True)
    assert fake.image_requests == [still]


async def test_event_thumbnail_rejects_unsupported_events_without_sending(
    station: Station, fake: FakeStation
) -> None:
    sent_before = len(fake.received)
    for kwargs in (
        {"station_sn": "T8030P2000099999", "thumb_path": "/zx/t.jpg"},
        {"station_sn": SYNTHETIC.station_sn, "thumb_path": None, "record_id": None},
        {"station_sn": SYNTHETIC.station_sn, "thumb_path": None, "record_id": 0},
        {"station_sn": SYNTHETIC.station_sn, "thumb_path": None, "record_id": 42},
        {"station_sn": SYNTHETIC.station_sn, "thumb_path": None, "record_id": 2026139900001},
        {"station_sn": SYNTHETIC.station_sn, "thumb_path": None, "record_id": 2026023000001},
    ):
        event = SecurityEvent(source=EventSource.P2P, **kwargs)
        with pytest.raises(UnsupportedError):
            await station.async_event_thumbnail(event)
    assert len(fake.received) == sent_before
    assert fake.history_queries == []


async def test_event_thumbnail_reports_record_not_found(
    station: Station, fake: FakeStation
) -> None:
    fake.rows = [
        {
            "record_id": 20260916 * HISTORY_RECORD_COUNTER + 42,
            "device_sn": "T8160P2000099999",
            "thumb_path": "/zx/t.jpg",
        },
        {
            "record_id": 20260916 * HISTORY_RECORD_COUNTER + 43,
            "device_sn": SYNTHETIC.camera_sn,
        },
        {
            "record_id": 20260916 * HISTORY_RECORD_COUNTER + 44,
            "device_sn": SYNTHETIC.camera_sn,
            "thumb_path": "/etc/passwd",
        },
        {
            "record_id": 20260916 * HISTORY_RECORD_COUNTER + 45,
            "device_sn": SYNTHETIC.camera_sn,
            "thumb_path": "/zx/../../t.jpg",
        },
        {
            "record_id": 20260916 * HISTORY_RECORD_COUNTER + 46,
            "device_sn": SYNTHETIC.camera_sn,
            "thumb_path": "/zx/t.mp4",
        },
    ]
    for counter, not_yet in (
        (41, True),  # missing: the row comes later
        (42, False),  # wrong device
        (43, True),  # no thumb_path: the still comes later
        (44, False),  # invalid path
        (45, False),  # path traversal
        (46, False),  # not .jpg
    ):
        event = SecurityEvent(
            source=EventSource.P2P,
            station_sn=SYNTHETIC.station_sn,
            device_sn=SYNTHETIC.camera_sn,
            record_id=20260916 * HISTORY_RECORD_COUNTER + counter,
        )
        with pytest.raises(RecordNotFoundError) as info:
            await station.async_event_thumbnail(event)
        assert isinstance(info.value, StillNotWrittenError) is not_yet, counter
    assert not [o for o in fake.received if o["cmd"] == 1308]  # no still was fetched


async def test_media_needs_exactly_one_target(station: Station) -> None:
    with pytest.raises(ValueError, match="exactly one"):
        await station.async_open_live()
    with pytest.raises(ValueError, match="exactly one"):
        await station.async_open_recording("/zx/clip.zxvideo", SYNTHETIC.camera_sn, channel=0)


async def test_media_slot_camera_names_the_camera_holding_the_slot(
    station: Station, fake: FakeStation
) -> None:
    """media_slot_camera resolves the slot channel to a camera serial; None when free."""
    await station.async_update()
    free = station.media_slot_camera  # local snapshot: asserting the property is None
    assert free is None  # would poison every later read of it (mypy)
    stream = await station.async_open_live(SYNTHETIC.camera_sn)
    try:
        async for frame in stream:
            if frame.is_keyframe:
                break
        assert station.media_slot_camera == SYNTHETIC.camera_sn
    finally:
        await stream.aclose()
    async with asyncio.timeout(3.0):
        while station.media_slot_camera is not None:
            await asyncio.sleep(0.02)


async def test_storage_is_the_sessions_record(station: Station) -> None:
    before = station.storage
    info = await station.async_get_storage(timeout=3.0)
    assert (before, station.storage) == (None, info)
    emmc = info.emmc
    assert emmc is not None
    assert emmc.wear_percent == 2


def _snapshots(events: list[Event]) -> list[StationState]:
    return [e.state for e in events if isinstance(e, StationStateChanged)]


SHORT_PARAM_SETTLE = 0.3


@pytest.fixture
def short_param_settle(monkeypatch: pytest.MonkeyPatch) -> None:
    """A pushed dump's settle window at a loopback length (the fake sends at once)."""
    monkeypatch.setattr(session_module, "PARAM_SETTLE", SHORT_PARAM_SETTLE)


# Station block first, then the sub-device block after the settle window would have
# closed on the first frame alone (two completed dumps per push): still one snapshot,
# after the second frame.
@pytest.mark.parametrize(
    ("sub_blocks_after", "dumps_per_push"),
    [
        pytest.param(None, 1, id="together"),
        pytest.param(SHORT_PARAM_SETTLE + 0.1, 2, id="sub-blocks-late"),
    ],
)
@pytest.mark.usefixtures("short_param_settle")
async def test_a_pushed_dump_emits_one_snapshot_only_when_it_changes(
    station: Station, fake: FakeStation, sub_blocks_after: float | None, dumps_per_push: int
) -> None:
    await station.async_update()
    events: list[Event] = []
    station.subscribe(events.append)
    completed: list[None] = []
    station.session.add_dump_listener(lambda: completed.append(None))

    async def settled(dumps: int) -> None:
        async with asyncio.timeout(5.0):
            while len(completed) < dumps:
                await asyncio.sleep(0.02)

    fake.sub_blocks_after = sub_blocks_after
    fake.params[0][1101] = "55"
    fake.send_param_dump()
    await asyncio.sleep(SHORT_PARAM_SETTLE / 3)
    assert _snapshots(events) == []  # the dump is still settling
    await settled(dumps_per_push)
    assert len(completed) == dumps_per_push
    assert len(_snapshots(events)) == 1
    before = len(completed)
    fake.send_param_dump()  # identical: nothing to report
    await settled(before + dumps_per_push)
    snapshots = _snapshots(events)
    assert len(snapshots) == 1
    assert snapshots[0].devices[0].battery == 55
    assert station.state == snapshots[0]


async def test_a_full_read_without_a_device_block_drops_that_device(
    station: Station, fake: FakeStation
) -> None:
    fake.params[1] = {1101: "40"}
    assert set((await station.async_update()).devices) == {0, 1}
    events: list[Event] = []
    station.subscribe(events.append)
    del fake.params[1]
    state = await station.async_update()
    assert set(state.devices) == {0}
    assert _snapshots(events) == [state]


def _unconnected_station(*, host: str | None, local_ip: str | None, local_port: int) -> Station:
    async def no_credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        raise AssertionError("not connecting")

    session = StationSession(SYNTHETIC.station_sn, no_credentials, host=host, local_port=local_port)
    device = CloudDevice(
        device_sn=SYNTHETIC.station_sn,
        device_type=18,
        name="HB",
        p2p_did=SYNTHETIC.did,
        local_ip=local_ip,
    )
    return Station(device, session)


@pytest.mark.parametrize(
    ("host", "local_ip", "source"),
    [
        ("192.168.1.20", "192.168.1.20", HostSource.CLOUD),
        ("192.168.1.21", "192.168.1.20", HostSource.CONFIGURED),
        (None, "192.88.99.9", HostSource.BROADCAST),  # a WAN local_ip is no LAN address
    ],
)
def test_lan_path_says_where_the_address_came_from(
    host: str | None, local_ip: str, source: HostSource
) -> None:
    path = _unconnected_station(host=host, local_ip=local_ip, local_port=32109).lan_path
    assert path.host_source is source
    assert path.host == host
    assert path.local_port == 32109
    assert path.observed_ip is None


# ── typed diagnostics from a synthetic dump (Station._state) ─────────────────

SENSOR_SN = "T8910P0000000001"
DAY_MS = 86_400_000
NOW_MS = 1_780_000_000_000


def _state_of(
    blocks: dict[int, dict[int, str]],
    *,
    sub_devices: tuple[CloudDevice, ...] = (),
    meta: dict[str, str] | None = None,
    cloud_sec_firmware: str | None = None,
) -> StationState:
    station = _unconnected_station(host=None, local_ip=None, local_port=0)
    device = dataclasses.replace(station.device, sec_sw_version=cloud_sec_firmware)
    return Station(device, station.session, sub_devices=sub_devices)._state(_dump_of(blocks, meta))


def _dump_of(blocks: dict[int, dict[int, str]], meta: dict[str, str] | None = None) -> ParamDump:
    dump = ParamDump()
    dump.ingest(
        {
            **(meta or {}),
            "params": [
                {"dev_type": dev, "param_type": pid, "param_value": value}
                for dev, params in blocks.items()
                for pid, value in params.items()
            ],
        }
    )
    return dump


def _sub_device_blocks() -> dict[int, dict[int, str]]:
    return {
        0: {1142: "-58", 1141: "0", 1400: "0"},
        16: {1141: "-76", 1605: str(NOW_MS - 8 * DAY_MS), 1601: "1"},
        255: {1224: "0"},
    }


CAM_A, CAM_B, CAM_C = SYNTHETIC.camera_sn, "T8160P2000067891", "T8160P2000067892"


def _camera(serial: str, channel: int) -> CloudDevice:
    return CloudDevice(
        device_sn=serial,
        device_type=19,
        name="Cam",
        station_sn=SYNTHETIC.station_sn,
        channel=channel,
    )


def _listed_blocks(listed: list[str]) -> dict[int, dict[int, str]]:
    """Three camera blocks, a sensor block, and station param 1072 = ``listed``."""
    blob = base64.b64encode(json.dumps(listed).encode()).decode()
    return {
        0: {1400: "0"},
        1: {1400: "0"},
        2: {1400: "0"},
        16: {1601: "1"},
        255: {1224: "0", 1072: blob},
    }


def test_1072_assigns_no_serial_to_a_channel_the_cloud_lacks() -> None:
    """1072 is the cross-camera tracking camera selection: serials come from the cloud only."""
    state = _state_of(
        _listed_blocks([CAM_A, CAM_B, CAM_C]), sub_devices=(_camera(CAM_A, 0), _camera(CAM_C, 2))
    )
    assert [(d.serial, d.serial_source) for d in state.devices.values()] == [
        (CAM_A, "cloud"),
        (None, None),
        (CAM_C, "cloud"),
        (None, None),
    ]


def test_two_cloud_devices_on_one_channel_leave_its_serial_unknown(
    caplog: pytest.LogCaptureFixture,
) -> None:
    base = _unconnected_station(host=None, local_ip=None, local_port=0)
    station = Station(base.device, base.session, sub_devices=[_camera(CAM_A, 0), _camera(CAM_B, 0)])
    dump = ParamDump()
    dump.ingest({"params": [{"dev_type": 0, "param_type": 1101, "param_value": "80"}]})
    with caplog.at_level("WARNING", logger="eufy_home_security.station"):
        first = station._state(dump)
        station._state(dump)
    assert (first.devices[0].serial, first.devices[0].serial_source) == (None, None)
    warnings = [r for r in caplog.records if "more than one device on channel 0" in r.getMessage()]
    assert len(warnings) == 1


def test_updating_paired_devices_reports_what_was_added_removed_or_moved() -> None:
    base = _unconnected_station(host=None, local_ip=None, local_port=0)
    station = Station(base.device, base.session, sub_devices=[_camera(CAM_A, 0), _camera(CAM_B, 1)])
    events: list[Event] = []
    station.subscribe(events.append)
    assert station.update_sub_devices([_camera(CAM_A, 0), _camera(CAM_B, 1)]) is None
    changed = station.update_sub_devices([_camera(CAM_B, 2), _camera(CAM_C, 1)])
    assert changed == DevicesChanged(
        station_sn=station.serial, added=(CAM_C,), removed=(CAM_A,), moved=(CAM_B,)
    )
    assert events == [changed]
    assert station.session.expect_channels == {1, 2}


def test_updating_paired_devices_reports_the_ones_whose_firmware_changed() -> None:
    """A paired device kept in the list with another main or second firmware is in
    ``firmware``; an added, removed or unchanged one is not; the same list again emits
    nothing."""

    def cam(serial: str, channel: int, main: str | None, sec: str | None = None) -> CloudDevice:
        return dataclasses.replace(
            _camera(serial, channel), main_sw_version=main, sec_sw_version=sec
        )

    base = _unconnected_station(host=None, local_ip=None, local_port=0)
    cam_d = "T8160P2000067893"
    station = Station(
        base.device,
        base.session,
        sub_devices=[cam(CAM_A, 0, "1.0"), cam(CAM_B, 1, "1.0", "2.0"), cam(cam_d, 3, "1.0")],
    )
    events: list[Event] = []
    station.subscribe(events.append)
    listed = [cam(CAM_A, 0, "1.1"), cam(CAM_B, 1, "1.0", "2.1"), cam(CAM_C, 2, "9.9")]
    changed = station.update_sub_devices(listed)
    assert changed == DevicesChanged(
        station_sn=station.serial, added=(CAM_C,), removed=(cam_d,), firmware=(CAM_A, CAM_B)
    )
    assert station.update_sub_devices(listed) is None
    only = station.update_sub_devices([*listed[:2], cam(CAM_C, 2, None)])  # a firmware lost
    assert only == DevicesChanged(station_sn=station.serial, firmware=(CAM_C,))
    assert events == [changed, only]


def test_a_station_record_with_another_firmware_emits_devices_changed() -> None:
    """The station's own record changing its main or second firmware emits
    ``DevicesChanged`` naming the station once, a firmware lost included, with the new
    record already applied when a subscriber reads it; the same record again, another
    field or another serial's record emits none."""
    station = _unconnected_station(host=None, local_ip=None, local_port=0)
    one = DevicesChanged(station_sn=station.serial, firmware=(station.serial,))
    seen: list[tuple[Event, str | None, str | None]] = []

    def on_event(event: Event) -> None:
        if isinstance(event, DevicesChanged):
            seen.append((event, station.device.main_sw_version, station.device.sec_sw_version))

    station.subscribe(on_event)
    station.apply_cloud_device(station.device)
    station.apply_cloud_device(dataclasses.replace(station.device, name="renamed"))
    updated = dataclasses.replace(station.device, main_sw_version="3.9.0.0")
    station.apply_cloud_device(updated)
    station.apply_cloud_device(updated)
    station.apply_cloud_device(dataclasses.replace(updated, sec_sw_version="1.2.3.4"))
    other = dataclasses.replace(updated, device_sn=CAM_A, main_sw_version="9.9.9.9")
    station.apply_cloud_device(other)
    station.apply_cloud_device(dataclasses.replace(station.device, main_sw_version=None))
    assert seen == [(one, "3.9.0.0", None), (one, "3.9.0.0", "1.2.3.4"), (one, None, "1.2.3.4")]


def test_camera_signal_is_wifi_and_kind_comes_from_markers() -> None:
    camera = _state_of(_sub_device_blocks()).devices[0]
    assert (camera.rssi, camera.wifi_rssi, camera.sub1g_rssi) == (-58, -58, None)
    assert camera.kind is DeviceKind.CAMERA
    assert camera.pir_event_ms is None
    assert not camera.pir_quiet_for(now_ms=NOW_MS, max_age_s=0)


def test_sensor_signal_is_sub1g_and_pir_time_is_opt_in() -> None:
    sensor = _state_of(_sub_device_blocks()).devices[16]
    assert (sensor.rssi, sensor.wifi_rssi, sensor.sub1g_rssi) == (-76, None, -76)
    assert sensor.kind is DeviceKind.SENSOR
    assert sensor.pir_event_ms == NOW_MS - 8 * DAY_MS
    assert sensor.pir_quiet_for(now_ms=NOW_MS, max_age_s=7 * 86400)
    assert not sensor.pir_quiet_for(now_ms=NOW_MS, max_age_s=9 * 86400)
    with pytest.raises(ValueError, match="negative"):
        sensor.pir_quiet_for(now_ms=NOW_MS, max_age_s=-1)


_LOCK_A_SN, _LOCK_B_SN = "T85V0P0000000001", "T8503P0000000001"


@pytest.mark.parametrize(
    ("block", "battery"),
    [
        ({1: {1101: "255"}, 2: {6001: "40"}}, (None, 40, None)),
        ({1: {1101: "57"}, 2: {1101: "30", 6001: "40"}}, (57, 30, None)),
        ({1: {1101: "0"}, 2: {1101: "0"}, 3: {1101: "255", 6001: "40"}}, (None, 0, 255)),
    ],
)
def test_a_sub_device_battery_reads_the_parameters_its_model_names(
    block: dict[int, dict[int, str]], battery: tuple[int | None, ...]
) -> None:
    """Channel 1 reads 0 and 255 as no level, channel 2 also reads 6001, channel 3 (a
    device the cloud does not list) reads 1101 as reported."""
    subs = (_sub(_LOCK_A_SN, 203, 1), _sub(_LOCK_B_SN, 54, 2))
    devices = _state_of({**block, 255: {1224: "0"}}, sub_devices=subs).devices
    assert tuple(devices[ch].battery if ch in devices else None for ch in (1, 2, 3)) == battery


@pytest.mark.parametrize(
    ("raw", "online", "code"),
    [("1", True, None), ("0", False, None), ("3", False, 3), ("255", False, 255)],
)
def test_param_1131_says_whether_a_sub_device_still_reports(
    raw: str, online: bool, code: int | None
) -> None:
    device = _state_of({0: {1131: raw}}).devices[0]
    assert (device.online, device.offline_code) == (online, code)


def test_a_block_without_1131_says_nothing_about_being_online() -> None:
    device = _state_of({0: {1101: "50"}}).devices[0]
    assert (device.online, device.offline_code) == (None, None)


def test_camera_power_manager_figures_come_from_the_block() -> None:
    blocks = {0: {1400: "0", 1138: "21", 1191: "1041", 1192: "39209", 1193: "20192"}}
    camera = _state_of(blocks).devices[0]
    assert camera.battery_temperature == 21
    assert (camera.working_days, camera.detected_events, camera.recorded_events) == (
        1041,
        39209,
        20192,
    )


@pytest.mark.parametrize(
    ("raw", "charging", "solar"),
    [
        ("0", False, False),
        ("1", True, False),  # USB
        ("2", False, False),
        ("3", True, False),  # AC
        ("4", True, True),  # built-in solar
        ("5", True, True),  # USB and built-in solar
        ("6", True, True),  # external panel (T8160 thing description)
        ("8", True, True),  # external panel (other models)
        ("12", True, True),  # external and built-in solar
    ],
)
def test_power_source_says_whether_and_how_a_camera_charges(
    raw: str, charging: bool, solar: bool
) -> None:
    camera = _state_of({0: {1400: "0", 2111: raw, 1309: "7"}}).devices[0]
    assert camera.power_source == int(raw)
    assert (camera.charging, camera.solar_charging) == (charging, solar)
    assert camera.solar_intensity == 7


def test_unreported_power_source_says_nothing_about_charging() -> None:
    camera = _state_of({0: {1400: "0", 2111: "x"}}).devices[0]
    assert (camera.power_source, camera.charging, camera.solar_charging) == (None, None, None)


def test_siren_actions_are_keyed_by_mode_and_keep_only_reported_modes() -> None:
    camera = _state_of({0: {1400: "0", 1509: "1", 1510: "0", 1513: "x"}}).devices[0]
    assert camera.siren_actions == {GuardMode.AWAY: 1, GuardMode.HOME: 0}


@pytest.mark.parametrize(("raw", "low"), [("0", False), ("1", True), ("2", None), ("x", None)])
def test_sensor_low_battery_flag(raw: str, low: bool | None) -> None:
    sensor = _state_of({16: {1601: raw, 1609: "8"}}).devices[16]
    assert sensor.low_battery is low
    assert sensor.pir_sensitivity_raw == 8


_SIREN_SN = "T8970P0000000005"


def test_a_model_declaring_no_battery_value_reports_no_level_but_its_low_battery_flag() -> None:
    """A siren's thing description declares no battery level, only the low-battery flag:
    its block's 1101 is no level."""
    siren = _sub(_SIREN_SN, 0, 5)
    device = _state_of({5: {1101: "49", 1601: "1"}}, sub_devices=(siren,)).devices[5]
    assert (device.serial, device.battery, device.low_battery) == (_SIREN_SN, None, True)


def test_a_siren_s_1101_reads_as_its_battery_voltage_with_the_raw_value_kept() -> None:
    """The T8970's reported conversion (2.56 V + 10 mV per unit); no level all the same."""
    siren = _sub(_SIREN_SN, 0, 5)
    device = _state_of({5: {1101: "62", 1601: "0"}}, sub_devices=(siren,)).devices[5]
    assert (device.battery_voltage, device.battery_voltage_raw) == (3.18, 62)
    assert (device.battery, device.params[1101]) == (None, "62")


def test_a_siren_s_out_of_window_1101_gives_no_voltage_but_its_raw_value() -> None:
    siren = _sub(_SIREN_SN, 0, 5)
    device = _state_of({5: {1101: "1"}}, sub_devices=(siren,)).devices[5]
    assert (device.battery_voltage, device.battery_voltage_raw) == (None, 1)


def test_a_device_without_a_reported_scale_has_no_battery_voltage() -> None:
    """A keypad's 1101 is raw too, but nobody measured it; a camera's is a level."""
    keypad = _sub("T8960P0000000006", 0, 6)
    state = _state_of({6: {1101: "62"}, 0: {1101: "62", 1400: "0"}}, sub_devices=(keypad,))
    for device in state.devices.values():
        assert (device.battery_voltage, device.battery_voltage_raw) == (None, None)


def test_battery_voltage_support_follows_the_reported_scales() -> None:
    hub = _hub_with(_sub(_SIREN_SN, 0, 5), CAMERA)
    reported = hub.battery_voltage_support(_SIREN_SN)
    assert reported.support is Support.REPORTED
    assert "#284" in reported.source
    for serial in (SYNTHETIC.camera_sn, "T8960P0000000006", SYNTHETIC.station_sn):
        evidence = hub.battery_voltage_support(serial)
        assert evidence.support is Support.UNKNOWN
        assert evidence.source


def test_log_lines_show_1101_in_percent_only_where_the_model_reads_a_level_from_it() -> None:
    """A level for a block the library reads one from; a raw siren value has no unit."""
    base = _unconnected_station(host=None, local_ip=None, local_port=0)
    hub = Station(base.device, base.session, sub_devices=(_sub(_SIREN_SN, 0, 5),))
    state = hub._state(_dump_of({0: {1101: "87"}, 5: {1101: "62"}}))
    assert (state.devices[0].battery, state.devices[5].battery) == (87, None)
    assert hub.session._param(1101, 0).describe("87") == "battery (battery level) = 87 %"
    assert hub.session._param(1101, 5).describe("62") == "battery (battery value) = 62"


def test_battery_voltage_support_is_unknown_for_a_siren_not_paired_here() -> None:
    evidence = _hub_with(CAMERA).battery_voltage_support(_SIREN_SN)
    assert evidence.support is Support.UNKNOWN
    assert "not paired" in evidence.source


@pytest.mark.parametrize(
    ("serial", "product_code", "volts", "grade"),
    [
        ("T8960P0000000006", "T8970", 3.18, Support.REPORTED),
        (_SIREN_SN, "T8960", None, Support.UNKNOWN),
    ],
)
def test_the_battery_voltage_follows_the_cloud_s_product_code_not_the_serial(
    serial: str, product_code: str, volts: float | None, grade: Support
) -> None:
    device = dataclasses.replace(_sub(serial, 0, 5), raw={"device_new_pn": product_code})
    state = _state_of({5: {1101: "62"}}, sub_devices=(device,))
    assert state.devices[5].battery_voltage == volts
    assert _hub_with(device).battery_voltage_support(serial).support is grade


@pytest.mark.parametrize(("raw", "upgrading"), [("0", False), ("1", True), ("", None)])
def test_the_upgrade_flag_of_a_device_and_of_its_station(raw: str, upgrading: bool | None) -> None:
    state = _state_of({0: {1400: "0", 1134: raw}, 255: {1133: raw}})
    assert state.devices[0].upgrading is upgrading
    assert state.upgrading is upgrading


def test_a_station_s_upgrade_flag_is_its_hub_flag_then_its_device_flag() -> None:
    """A standalone device reports its own flag on the station block."""
    assert _state_of({255: {1134: "1"}}).upgrading is True
    assert _state_of({255: {1133: "0", 1134: "1"}}).upgrading is False
    assert _state_of({255: {1224: "0"}}).upgrading is None


def test_a_station_s_upgrade_flag_falls_back_to_the_cloud_copy() -> None:
    station = _unconnected_station(host=None, local_ip=None, local_port=0)
    station.apply_cloud_device(_cloud_entry({1133: "1"}))
    assert station._state(ParamDump()).upgrading is True


def test_an_offline_sensor_keeps_serving_its_last_battery_and_signal() -> None:
    """The shape verified on hardware: the station answers for a sensor that stopped
    reporting long ago, still quoting 30 % and -76 dBm, and only 1131 separates it from
    the two cameras that are present."""
    state = _state_of(
        {
            0: {1131: "1", 1142: "-61", 1101: "90", 1400: "0"},
            1: {1131: "1", 1142: "-59", 1101: "97", 1400: "0"},
            16: {1131: "0", 1141: "-76", 1101: "30", 1601: "1"},
        }
    )
    assert [state.devices[c].online for c in (0, 1, 16)] == [True, True, False]
    sensor = state.devices[16]
    assert (sensor.battery, sensor.rssi) == (30, -76)  # the frozen last report


def test_coverage_names_a_setting_the_block_never_reported() -> None:
    """Pinned on the T8030's `time_format_set` (1253), left out of the station block."""
    state = _state_of({255: {1224: "0", 1216: "Hub", 1292: "20"}})
    station = state.coverage()[0]
    assert station.channel == STATION_CHANNEL
    assert station.has_settings
    assert "time_format_set" in station.unreported
    assert "prompt_volume_value" in station.reported
    assert not station.complete


def test_coverage_counts_a_reported_setting_and_ignores_parsed_state() -> None:
    state = _state_of(
        {0: {1131: "1", 1101: "80", 1214: "0", 9999: "x"}},
        sub_devices=(_camera(CAM_A, 0),),
    )
    camera = next(c for c in state.coverage() if c.channel == 0)
    assert "watermark_set" in camera.reported
    # 1131 and 1101 are read into the state itself, so only the unread 9999 is left.
    assert camera.unread == (9999,)
    assert camera.online is True


def test_coverage_counts_the_active_mode_as_parsed_state() -> None:
    state = _state_of({255: {1224: "2", 1151: "1", 9999: "x"}})
    station = state.coverage()[0]
    assert state.active_mode is GuardMode.HOME
    assert station.unread == (9999,)


def test_coverage_claims_nothing_for_an_unknown_model() -> None:
    state = _state_of({3: {1101: "50", 1214: "0"}})
    block = next(c for c in state.coverage() if c.channel == 3)
    assert not block.has_settings
    assert (block.reported, block.unreported) == ((), ())
    assert block.unread == (1214,)  # 1101 is parsed state; 1214 is read nowhere


def test_catalogued_serial_decides_kind_over_markers() -> None:
    sensor = CloudDevice(
        device_sn=SENSOR_SN, device_type=10, name="Path", station_sn=SYNTHETIC.station_sn, channel=0
    )
    state = _state_of(_sub_device_blocks(), sub_devices=(sensor,))
    assert state.devices[0].kind is DeviceKind.SENSOR  # the camera markers are ignored


@pytest.mark.parametrize("raw", ["1780000000", "0", "-5", "soon", "99999999999999"])
def test_implausible_pir_time_is_dropped(raw: str) -> None:
    assert _state_of({16: {1605: raw}}).devices[16].pir_event_ms is None


def test_unmarked_block_has_no_kind() -> None:
    assert _state_of({3: {1101: "50"}}).devices[3].kind is None


def test_station_diagnostics_without_a_disk() -> None:
    state = _state_of(
        {255: {1189: "0", 1190: "12", 1176: "192.0.2.10", 1216: " Home "}},
        meta={"sec_sw_version": "1.4.0.8"},
        cloud_sec_firmware="1.0.0.0",
    )
    assert state.emmc_used_percent == 12
    assert state.lan_ip == "192.0.2.10"
    assert state.name == "Home"
    assert state.sec_firmware == "1.4.0.8"


def test_station_diagnostics_fall_back_or_stay_unknown() -> None:
    state = _state_of(
        {255: {1189: "45", 1190: "0", 1176: "host.example/x"}}, cloud_sec_firmware="1.0.0.0"
    )
    assert state.emmc_used_percent == 0  # a real value, not "none"
    assert state.lan_ip is None
    assert state.name == "HB"  # the cloud name
    assert state.sec_firmware == "1.0.0.0"
    bare = _state_of({255: {1189: "250", 1176: "::"}})
    assert bare.emmc_used_percent is None
    assert bare.lan_ip is None


def _sensor(firmware: str | None) -> CloudDevice:
    return CloudDevice(
        device_sn=SENSOR_SN,
        device_type=10,
        name="Hall",
        station_sn=SYNTHETIC.station_sn,
        channel=16,
        main_sw_version=firmware,
    )


def test_a_paired_device_without_7013_shows_its_cloud_firmware() -> None:
    """A block without 7013 (a motion sensor's) takes the device's cloud record."""
    state = _state_of({16: {1601: "0"}}, sub_devices=(_sensor("2.0.1.1"),))
    assert state.devices[16].firmware == "2.0.1.1"


@pytest.mark.parametrize("reported", ["", "  "])
def test_a_blank_7013_is_no_firmware(reported: str) -> None:
    state = _state_of({16: {1601: "0", 7013: reported}}, sub_devices=(_sensor("2.0.1.1"),))
    assert state.devices[16].firmware == "2.0.1.1"


def test_a_paired_device_s_7013_wins_over_its_cloud_record_and_the_dump_field() -> None:
    """The station's live report beats a cached record; the dump's own field is the station's."""
    state = _state_of(
        {0: {1400: "0", 7013: "3.4.3.0"}},
        sub_devices=(dataclasses.replace(_camera(CAM_A, 0), main_sw_version="3.4.2.9"),),
        meta={"main_sw_version": "3.8.8.0"},
    )
    assert state.devices[0].firmware == "3.4.3.0"
    assert state.firmware == "3.8.8.0"


def test_a_device_with_no_firmware_anywhere_has_none() -> None:
    assert _state_of({16: {1601: "0"}}, sub_devices=(_sensor(None),)).devices[16].firmware is None
    assert _state_of({3: {1101: "50"}}).devices[3].firmware is None  # no cloud record


@pytest.mark.parametrize(
    ("meta", "block", "cloud", "expected"),
    [
        ({"main_sw_version": "3.3.5.5"}, {7013: "3.3.5.4"}, "3.3.5.3", "3.3.5.5"),
        ({}, {7013: "3.3.5.4"}, "3.3.5.3", "3.3.5.4"),
        ({}, {}, "3.3.5.3", "3.3.5.3"),
        ({"main_sw_version": " "}, {7013: "3.3.5.4"}, "3.3.5.3", "3.3.5.4"),
    ],
)
def test_a_standalone_device_shows_the_dump_s_own_firmware_first(
    meta: dict[str, str], block: dict[int, str], cloud: str, expected: str
) -> None:
    """The device that sent the dump shows its frame-level ``main_sw_version``, as the
    station does, then its block's 7013, then its cloud record."""
    base = _standalone_t8170()
    station = Station(dataclasses.replace(base.device, main_sw_version=cloud), base.session)
    state = station._state(_dump_of({0: {1400: "0", **block}}, meta))
    assert state.devices[0].serial == _T8170_SN
    assert state.devices[0].firmware == expected


@pytest.mark.parametrize(("raw", "ok"), [("0", True), ("25", True), ("1", False), ("x", None)])
def test_station_storage_status_and_subsystem_firmware(raw: str, ok: bool | None) -> None:
    state = _state_of({255: {1135: raw, 1102: "9752", 5006: "0.0.6.0", 5012: " ", 5010: "0.0.5.7"}})
    assert state.storage_ok is ok
    assert state.sd_info == 9752
    assert state.subsystem_firmware == {5006: "0.0.6.0", 5010: "0.0.5.7"}


@pytest.mark.parametrize(
    ("groups", "status", "ok"),
    [
        (SdStatusGroups({0: 0, 30: 1}, 1), 0, True),
        (SdStatusGroups({0: 0, 30: 1}, 1), 30, False),  # the model's table, not 0/25/30
        (SdStatusGroups({0: 0, 7: 0}, 1), 7, True),
        (SdStatusGroups({4: 2}, 0), 99, True),  # an unlisted status takes the default group
        (SdStatusGroups({0: 0, 4: 2}, 1, 1135), 4, False),
        (None, 30, True),  # no grouping: the library's table
        (None, 7, False),
    ],
)
def test_storage_ok_groups_the_status_by_the_station_model_s_table(
    groups: SdStatusGroups | None, status: int, ok: bool
) -> None:
    state = StationState(
        serial=SYNTHETIC.station_sn,
        guard_mode=None,
        firmware=None,
        devices={},
        params={},
        storage_status=status,
        storage_groups=groups,
    )
    assert state.storage_ok is ok


def _storage_state(groups: SdStatusGroups | None) -> StationState:
    return StationState(
        serial=SYNTHETIC.station_sn,
        guard_mode=None,
        firmware=None,
        devices={},
        params={},
        storage_status=30,
        storage_groups=groups,
    )


def test_states_differing_only_in_the_storage_grouping_are_unequal() -> None:
    """``storage_ok`` reads the grouping, so a state with another one is a new state."""
    grouped = _storage_state(SdStatusGroups({0: 0}, 1))
    assert grouped != _storage_state(None)
    assert grouped != _storage_state(SdStatusGroups({0: 0, 30: 0}, 1))
    assert grouped == _storage_state(SdStatusGroups({0: 0}, 1))


def test_a_state_with_a_storage_grouping_copies_pickles_and_converts() -> None:
    groups = model_settings.sd_status_groups("T8115")  # as the loader builds it
    assert groups is not None
    state = _storage_state(groups)
    for copied in (copy.deepcopy(state), pickle.loads(pickle.dumps(state))):  # noqa: S301
        assert copied == state
        assert copied.storage_ok is False
    assert dataclasses.asdict(state)["storage_groups"]["codes"] == dict(groups.codes)


def test_coverage_counts_the_power_and_storage_fields_as_parsed_state() -> None:
    state = _state_of(
        {
            0: {1400: "0", 1138: "21", 1191: "1", 1192: "2", 1193: "3", 2111: "4", 1309: "0"},
            16: {1601: "0", 1609: "8", 1509: "0", 1513: "0", 1134: "0"},
            255: {1224: "0", 1102: "1", 1135: "0", 5006: "1", 5012: "1", 1134: "0", 1133: "0"},
        }
    )
    # 1400 only marks the block as a camera; nothing reads its value.
    assert [(cov.channel, cov.unread) for cov in state.coverage()] == [
        (STATION_CHANNEL, ()),
        (0, (1400,)),
        (16, ()),
    ]


# ── settings: what applies, current values ─────────────────────────────────────

_T8170_SN = "T8170P0000000000"


def _hub_with(*devices: CloudDevice) -> Station:
    station = _unconnected_station(host=None, local_ip=None, local_port=0)
    return Station(station.device, station.session, sub_devices=devices)


def _standalone_t8170() -> Station:
    device = CloudDevice(
        device_sn=_T8170_SN,
        station_sn=_T8170_SN,
        p2p_did=SYNTHETIC.did,
        device_type=48,
        channel=0,
        name="standalone",
    )
    station = _unconnected_station(host=None, local_ip=None, local_port=0)
    return Station(device, station.session)


def test_a_paired_device_lacks_the_settings_the_app_offers_only_without_a_parent() -> None:
    """Time zone, time format, switching notification and NAS: the station and a
    standalone device keep them, a paired device's list leaves them out."""
    hub = _hub_with(CAMERA)
    t8160 = set(settings_of("T8160"))
    assert t8160 & PARENTLESS_ONLY  # the model file lists some of them
    camera = {s.key for s in hub.settings_for(SYNTHETIC.camera_sn)}
    assert not camera & PARENTLESS_ONLY
    assert t8160 - PARENTLESS_ONLY <= camera
    assert set(settings_of("T8030")) & PARENTLESS_ONLY <= {s.key for s in hub.settings_for()}
    with pytest.raises(UnsupportedError, match="unknown setting"):
        hub.setting("time_format_set", device_sn=SYNTHETIC.camera_sn)
    standalone = _standalone_t8170()
    assert set(settings_of("T8170")) & PARENTLESS_ONLY <= {s.key for s in standalone.settings_for()}


def test_settings_for_lists_the_model_then_the_mode_tables() -> None:
    sensor = CloudDevice(
        device_sn=SENSOR_SN,
        device_type=10,
        name="Path",
        station_sn=SYNTHETIC.station_sn,
        channel=16,
    )
    unknown = dataclasses.replace(sensor, device_sn="T9999P0000000002", channel=3)
    hub = _hub_with(CAMERA, sensor, unknown)
    camera = hub.settings_for(SYNTHETIC.camera_sn)
    own = {k: v for k, v in settings_of("T8160").items() if k not in PARENTLESS_ONLY}
    modes = mode_table_settings(Scope.CAMERA)
    assert camera == sort_settings((*own.values(), *modes))
    assert {s.key for s in camera} == set(own) | {s.key for s in modes}
    assert {s.section for s in modes} == {MODES_SECTION}
    assert camera[0].section == "picture"
    assert {s.key for s in hub.settings_for()} == set(settings_of("T8030"))  # no mode tables
    assert hub.settings_for(SYNTHETIC.station_sn) == hub.settings_for()
    sensor_list = hub.settings_for(SENSOR_SN)
    assert {s.key for s in mode_table_settings(Scope.SENSOR)} <= {s.key for s in sensor_list}
    assert hub.settings_for("T9999P0000000002") == ()  # no settings file
    with pytest.raises(UnsupportedError, match="not paired"):
        hub.settings_for("T8160P2000099999")
    standalone = _standalone_t8170()
    assert {s.key for s in standalone.settings_for()} == set(settings_of("T8170"))
    assert standalone.settings_for(_T8170_SN) == standalone.settings_for()


@pytest.mark.parametrize("parent", [None, SYNTHETIC.station_sn])
def test_a_paired_lock_reads_its_battery_as_its_model_does(parent: str | None) -> None:
    """A lock behind a station does not report its level in 6001, also when the station
    names itself as its own parent."""
    lock = dataclasses.replace(
        CAMERA, device_sn="T8520P2000000005", station_sn=SYNTHETIC.station_sn, channel=2
    )
    hub = _hub_with(lock)
    hub.device = dataclasses.replace(hub.device, station_sn=parent)
    assert hub.is_standalone is (parent is not None)
    assert hub._battery_reads(lock.device_sn) == battery_reads("T8520")


def test_has_battery_follows_the_models_thing_description() -> None:
    """A model declaring battery_value has a battery, whatever its kind (a camera, a
    sensor); a bundled model declaring none (floodlight, wired doorbell, siren, the
    HomeBase) has none although its block may report a level or charging; a model
    without settings answers None."""
    floodlight = CloudDevice(
        device_sn="T8425P2000000005",
        device_type=47,
        name="Drive",
        station_sn=SYNTHETIC.station_sn,
        channel=2,
    )
    doorbell = dataclasses.replace(
        floodlight, device_sn="T8200P2000000006", device_type=5, channel=4
    )
    sensor = dataclasses.replace(floodlight, device_sn=SENSOR_SN, device_type=10, channel=16)
    unknown = dataclasses.replace(floodlight, device_sn="T9999P0000000002", channel=3)
    siren = dataclasses.replace(floodlight, device_sn=_SIREN_SN, device_type=0, channel=5)
    hub = _hub_with(CAMERA, floodlight, doorbell, sensor, unknown, siren)
    assert hub.has_battery(SYNTHETIC.camera_sn) is True
    assert hub.has_battery("T8425P2000000005") is False
    assert hub.has_battery("T8200P2000000006") is False
    assert hub.has_battery(SENSOR_SN) is False
    assert hub.has_battery(_SIREN_SN) is False
    assert hub.has_battery("T9999P0000000002") is None
    assert hub.has_battery() is False
    assert hub.has_battery(SYNTHETIC.station_sn) is False
    for unpaired in ("T8160P2000099999", "T8910P2000099999"):
        with pytest.raises(UnsupportedError, match="not paired"):
            hub.has_battery(unpaired)
    assert hub.has_battery("T0000P2000099999") is None  # uncatalogued: None before pairing
    standalone = _standalone_t8170()
    assert standalone.has_battery() is True
    assert standalone.has_battery(_T8170_SN) is True


def test_per_mode_settings_follow_the_station_models_support() -> None:
    """A camera behind a pro-alarm station gets its per-mode actions but no delays (the
    eufy app offers none there); behind a HomeBase 3, both."""
    hub = _hub_with(CAMERA)
    t8024 = Station(
        dataclasses.replace(hub.device, raw={"device_new_pn": "T8024"}),
        hub.session,
        sub_devices=[CAMERA],
    )
    delays = {"alarm_delay_away", "leaving_delay_home"}
    actions = {"camera_action_away", "camera_action_custom_1"}
    on_hb3 = {s.key for s in hub.settings_for(SYNTHETIC.camera_sn)}
    on_t8024 = {s.key for s in t8024.settings_for(SYNTHETIC.camera_sn)}
    assert delays | actions <= on_hb3
    assert actions <= on_t8024
    assert not delays & on_t8024
    assert t8024.has_setting("alarm_delay_away", SYNTHETIC.camera_sn) is False


def test_has_setting_answers_from_the_device_s_own_list() -> None:
    """True for a key of the device's list (its model's file, a paired device's per-mode
    settings), False for a key the list lacks, None while the list is unknown."""
    unknown = dataclasses.replace(CAMERA, device_sn="T9999P0000000002", channel=3)
    hub = _hub_with(CAMERA, unknown)
    assert hub.has_setting("watermark_set", SYNTHETIC.camera_sn) is True
    assert hub.has_setting("alarm_delay_away", SYNTHETIC.camera_sn) is True
    assert hub.has_setting("hb_connect_nas_switch", SYNTHETIC.camera_sn) is False  # parentless
    assert hub.has_setting("detection_sensitivity_test_mode", SYNTHETIC.camera_sn) is False
    assert hub.has_setting("time_format_set") is True
    assert hub.has_setting("alarm_delay_away") is False  # the station has no mode tables
    assert hub.has_setting("watermark_set", "T9999P0000000002") is None
    with pytest.raises(UnsupportedError, match="not paired") as err:
        hub.has_setting("watermark_set", "T8160P2000099999")
    assert err.value.device_sn == "T8160P2000099999"
    listed = settings_of("T8160")["watermark_set"]
    station = _unconnected_station(host=None, local_ip=None, local_port=0)
    scanned = Station(
        station.device,
        station.session,
        sub_devices=(dataclasses.replace(unknown, raw={"device_new_pn": "T9999"}),),
        listed_settings=lambda code: (listed,) if code == "T9999" else (),
    )
    assert scanned.has_setting("watermark_set", "T9999P0000000002") is True
    assert scanned.has_setting("alarm_delay_away", "T9999P0000000002") is False


@pytest.mark.parametrize(("listed_keys", "battery"), [((), None), (("battery_value",), 49)])
def test_a_listed_model_without_a_file_reports_a_level_only_where_its_listing_declares_one(
    listed_keys: tuple[str, ...], battery: int | None
) -> None:
    """A model the release does not bundle follows its cloud listing like has_battery:
    no battery_value listed, no level from its block's 1101."""
    listed = tuple(settings_of("T8160")[key] for key in ("watermark_set", *listed_keys))
    unlisted = _sub("T7402P0000000002", 0, 3)  # catalogued, no bundled file
    station = _unconnected_station(host=None, local_ip=None, local_port=0)
    scanned = Station(
        station.device,
        station.session,
        sub_devices=(unlisted,),
        listed_settings=lambda code: listed if code == "T7402" else (),
    )
    assert scanned.has_battery("T7402P0000000002") is (battery is not None)
    device = scanned._state(_dump_of({3: {1101: "49"}})).devices[3]
    assert device.battery == battery


def test_setting_returns_the_listed_object_per_target() -> None:
    hub = _hub_with(CAMERA)
    by_channel = hub.setting("watermark_set", channel=0)
    listed = next(s for s in hub.settings_for(SYNTHETIC.camera_sn) if s.key == "watermark_set")
    assert by_channel is listed
    assert hub.setting("watermark_set", device_sn=SYNTHETIC.camera_sn) is listed
    with pytest.raises(UnsupportedError, match="unknown setting"):
        hub.setting("watermark_set")  # the station (T8030) has no such key
    with pytest.raises(UnsupportedError, match="no paired device on channel 7"):
        hub.setting("watermark_set", channel=7)
    with pytest.raises(ValueError, match="at most one"):
        hub.setting("watermark_set", device_sn=SYNTHETIC.camera_sn, channel=0)


def _settings_state() -> StationState:
    sensor = CloudDevice(
        device_sn=SENSOR_SN,
        device_type=10,
        name="Path",
        station_sn=SYNTHETIC.station_sn,
        channel=16,
    )
    return _state_of(
        {
            0: {1246: "2", 1251: "0", 1230: "90", 1400: "0"},
            16: {1166: "0", 1601: "1"},
            255: {1292: "20"},
        },
        sub_devices=(CAMERA, sensor),
    )


def test_setting_reads_the_public_value_by_channel_or_serial() -> None:
    state = _settings_state()
    assert state.setting("power_manager_mode", channel=0) == 3
    assert state.setting("power_manager_mode", device_sn=SYNTHETIC.camera_sn) == 3
    assert state.devices[0].setting("power_manager_mode") == 3
    assert state.setting("motion_stop_end_early", channel=0) is True
    assert state.setting("speaker_volume", channel=0) == 0  # 90 is the low volume
    assert state.setting("prompt_volume_value") == 20  # the station block, channel 255
    assert state.setting("prompt_volume_value", channel=255) == 20
    assert state.setting("alarm_delay_home", channel=16) == 0  # a real 0, not "absent"
    assert state.setting("alarm_delay_home", device_sn=SENSOR_SN) == 0


def test_setting_is_none_when_absent_never_a_default() -> None:
    state = _settings_state()
    assert state.setting("watermark_set", channel=0) is None
    assert state.devices[0].setting("alarm_delay_home") is None
    assert state.setting("device_name", channel=0) is None  # not readable
    absent = _state_of({255: {1224: "0"}}, sub_devices=(CAMERA,))  # no block for the camera
    assert absent.setting("watermark_set", device_sn=SYNTHETIC.camera_sn) is None
    assert absent.setting("watermark_set", channel=0) is None


@pytest.mark.parametrize("serial", ["T8900P0000000001", "T90E0P0000000001"])
@pytest.mark.parametrize(("raw", "door_open"), [("1", True), ("0", False)])
def test_an_entry_sensors_read_only_door_status_reads_its_parameter(
    serial: str, raw: str, door_open: bool
) -> None:
    """``sensor_door_status`` is a read-only bool read from parameter 1550, as the handler
    fills it: listed without a control, and decoded from the sensor's block."""
    sensor = CloudDevice(
        device_sn=serial, device_type=2, name="Door", station_sn=SYNTHETIC.station_sn, channel=17
    )
    setting = _hub_with(sensor).setting("sensor_door_status", device_sn=serial)
    assert (setting.writable, setting.readable, setting.control) == (False, True, None)
    assert setting.kind.value == "bool"
    state = _state_of({17: {1550: raw}}, sub_devices=(sensor,))
    assert state.setting("sensor_door_status", device_sn=serial) is door_open
    assert state.setting("sensor_door_status", channel=17) is door_open
    assert (
        _state_of({17: {1141: "-60"}}, sub_devices=(sensor,)).setting(
            "sensor_door_status", device_sn=serial
        )
        is None
    )  # not reported: unknown, never the default


_ENTRY_SENSOR = CloudDevice(
    device_sn="T90E0P0000000001",
    device_type=2,
    name="Door",
    station_sn=SYNTHETIC.station_sn,
    channel=16,
)


async def test_an_entry_sensors_door_status_follows_the_stations_notify(
    fake: FakeStation, station: Station
) -> None:
    """A door notify moves the sensor's read-only status at once, without a dump, and the
    station announces the new state."""
    fake.params[16] = {1550: "0", 61015: "0"}
    hub = Station(STATION, station.session, sub_devices=[CAMERA, _ENTRY_SENSOR])
    serial = _ENTRY_SENSOR.device_sn
    events: list[Event] = []
    hub.subscribe(events.append)
    try:
        state = await hub.async_update()
        assert state.setting("sensor_door_status", device_sn=serial) is False
        fake.send_json(
            FrameType.NOTIFY_PAYLOAD,
            {"cmd": 1829, "payload": {"params": [{"param_type": 61015, "param_value": 1}]}},
            device_channel=16,
        )
        fake.send_json(
            FrameType.NOTIFY_PAYLOAD, {"cmd": 1550, "payload": {"status": 1}}, device_channel=16
        )
        async with asyncio.timeout(3):
            while (now := hub.state) is None or not now.setting(
                "sensor_door_status", device_sn=serial
            ):
                await asyncio.sleep(0.02)
    finally:
        await hub.async_close()
    assert now.setting("sensor_disassemble_status", device_sn=serial) is True
    assert _snapshots(events)[-1].setting("sensor_door_status", device_sn=serial) is True


_SMOKE_SENSOR = CloudDevice(
    device_sn="T90S0P0000000001",
    device_type=2,
    name="Smoke",
    station_sn=SYNTHETIC.station_sn,
    channel=16,
)


async def test_a_smoke_sensors_status_follows_the_stations_notify(
    fake: FakeStation, station: Station
) -> None:
    """A sensor notify of the smoke status parameter moves the read-only flags status at
    once, and its smoke meaning with it."""
    fake.params[16] = {1823: "0"}
    hub = Station(STATION, station.session, sub_devices=[CAMERA, _SMOKE_SENSOR])
    serial = _SMOKE_SENSOR.device_sn
    setting = hub.setting("sensor_smoke_status", device_sn=serial)
    try:
        state = await hub.async_update()
        assert state.setting("sensor_smoke_status", device_sn=serial) == 0
        fake.send_json(
            FrameType.NOTIFY_PAYLOAD,
            {"cmd": 1829, "payload": {"params": [{"param_type": 1823, "param_value": 129}]}},
            device_channel=16,
        )
        async with asyncio.timeout(3):
            while (now := hub.state) is None or not now.setting(
                "sensor_smoke_status", device_sn=serial
            ):
                await asyncio.sleep(0.02)
    finally:
        await hub.async_close()
    value = now.setting("sensor_smoke_status", device_sn=serial)
    assert value == 129
    assert setting.meaning_on(value, SettingMeaning.SMOKE) is True
    assert setting.meaning_on(value, SettingMeaning.TESTING) is False


async def test_a_notify_emits_its_param_changes_then_one_snapshot(
    fake: FakeStation, station: Station
) -> None:
    """A notify of several values emits a ParamChanged per value, then one
    StationStateChanged that carries all of them."""
    fake.params[16] = {1550: "0", 61015: "0"}
    hub = Station(STATION, station.session, sub_devices=[CAMERA, _ENTRY_SENSOR])
    serial = _ENTRY_SENSOR.device_sn
    events: list[Event] = []
    try:
        await hub.async_update()
        hub.subscribe(events.append)
        values = [{"param_type": 61015, "param_value": 1}, {"param_type": 1550, "param_value": 1}]
        fake.send_json(
            FrameType.NOTIFY_PAYLOAD,
            {"cmd": 1829, "payload": {"params": values}},
            device_channel=16,
        )
        async with asyncio.timeout(3):
            while not _snapshots(events):
                await asyncio.sleep(0.02)
    finally:
        await hub.async_close()
    order = [type(e) for e in events if isinstance(e, (ParamChanged, StationStateChanged))]
    assert order == [ParamChanged, ParamChanged, StationStateChanged]
    (snapshot,) = _snapshots(events)
    assert snapshot.setting("sensor_door_status", device_sn=serial) is True
    assert snapshot.setting("sensor_disassemble_status", device_sn=serial) is True


async def test_a_notified_station_setting_reads_as_the_notifys(
    station: Station, fake: FakeStation
) -> None:
    fake.params[255][1235] = "20"
    await station.async_update()
    fake.send_json(
        FrameType.NOTIFY_PAYLOAD,
        {"cmd": 1235, "payload": {"type": "updateCameraInfo", "value": "26"}},
    )
    async with asyncio.timeout(3):
        while (state := station.state) is None or state.setting("alarm_volume_value") != 26:
            await asyncio.sleep(0.02)
    assert state.setting_source("alarm_volume_value") is ValueSource.NOTIFY


def test_setting_refuses_a_key_the_device_does_not_have() -> None:
    state = _settings_state()
    with pytest.raises(UnsupportedError, match="unknown setting"):
        state.setting("party_mode", channel=0)
    with pytest.raises(UnsupportedError, match="unknown setting"):
        state.setting("alarm_delay_home")  # the station carries no mode-table setting
    with pytest.raises(UnsupportedError, match="unknown setting"):
        state.setting("watermark_set", channel=16)  # a camera setting on the sensor
    with pytest.raises(UnsupportedError, match="unknown setting"):
        state.setting("watermark_set", channel=7)  # no device on that channel
    with pytest.raises(UnsupportedError, match="unknown setting"):
        state.setting("watermark_set", device_sn="T8160P2000099999")  # not paired
    with pytest.raises(UnsupportedError, match="unknown setting"):
        _state_of({3: {1101: "50"}}).devices[3].setting("watermark_set")  # unknown model
    with pytest.raises(ValueError, match="at most one"):
        state.setting("power_manager_mode", device_sn=SYNTHETIC.camera_sn, channel=0)


def _view_report(first: int, second: int) -> str:
    report = {"mode_0": {"quality": first}, "mode_1": {"quality": second}, "cur_mode": 0}
    return base64.b64encode(json.dumps(report).encode()).decode()


@pytest.mark.parametrize(
    ("view_mode", "view", "recording"), [("0", 1, 1), ("12", 0, 2)], ids=["single", "dual"]
)
def test_a_t8170_behind_a_homebase_3_reads_the_app_s_paired_forms(
    view_mode: str, view: int, recording: int
) -> None:
    """Behind a HomeBase 3 the app's handler reads sensitivity from 1276, the
    notification type from 1289, the view mode from 6243 and the recording quality
    from 2731's current view; an empty snooze is Off."""
    hub = _hub_with(dataclasses.replace(CAMERA, device_sn=_T8170_SN, channel=2))
    block = {
        1276: "7",
        6070: "4",
        1289: "1",
        6020: "3",
        1271: "",
        6243: view_mode,
        2731: _view_report(3, 2),
    }
    state = hub._state(_dump_of({2: block}))
    read = functools.partial(state.setting, device_sn=_T8170_SN)
    assert read("detection_sensitivity") == 7
    assert read("notification_type") == 0
    assert read("device_snooze_time") == -1
    assert read("view_mode") == view
    assert read("record_resolution") == recording


def test_a_standalone_device_reads_its_own_settings() -> None:
    # The session files a standalone block under 255 and its own channel alike.
    state = _standalone_t8170()._state(_dump_of({0: {6014: "1"}, 255: {6014: "1"}}))
    assert state.devices[0].setting("led_on_off") is True
    assert state.setting("led_on_off", device_sn=_T8170_SN) is True
    assert state.setting("led_on_off") is True


def test_a_standalone_devices_unreported_read_only_status_has_no_default() -> None:
    """A read-only status only the device reports (battery level, default 100) reads
    None while unreported, never its default; reported, it reads the report."""
    station = _standalone_t8170()
    battery = station.setting("battery_value")
    assert (battery.writable, battery.readable, battery.default) == (False, True, "100")
    state = station._state(_dump_of({0: {6014: "1"}, 255: {6014: "1"}}))
    assert state.setting("battery_value") is None
    assert state.setting_source("battery_value") is None
    reported = station._state(_dump_of({0: {1101: "87"}, 255: {1101: "87"}}))
    assert reported.setting("battery_value") == "87"
    assert reported.setting_source("battery_value") is ValueSource.P2P


def test_an_unreported_read_only_status_the_app_lists_keeps_its_default() -> None:
    """A read-only status the model data lists with a default (the keypad password flag,
    default False) reads that default while unreported."""
    station = _station_of("T9000" + SYNTHETIC.station_sn[5:], 0)
    flag = station.setting("hb_keypad_is_password_set")
    assert (flag.writable, flag.readable, flag.default) == (False, True, False)
    state = station._state(_dump_of({255: {6014: "1"}}))
    assert state.setting("hb_keypad_is_password_set") is False
    assert state.setting_source("hb_keypad_is_password_set") is ValueSource.APP_DEFAULT


def _mode_table_blocks(fake: FakeStation) -> None:
    """The synthetic camera (0) and a motion sensor known only by its markers (16)."""
    fake.params[0].update({1400: "0", 1239: "9", 1167: "0", 1172: "0", 1225: "1", 1166: "30"})
    fake.params[16] = {1601: "1", 1239: "8", 1167: "0", 1172: "0", 1225: "0", 1166: "30"}


async def test_mode_action_write_sends_the_whole_table(station: Station, fake: FakeStation) -> None:
    _mode_table_blocks(fake)
    mask = await station.async_set_mode_action(
        "away", "camera_siren", True, device_sn=SYNTHETIC.camera_sn
    )
    assert mask == 11
    assert fake.mode_tables_received == [
        {
            "account_id": SYNTHETIC.account_id,
            "mode_id": 0,
            "devices": [
                {"device_channel": 16, "action": 8},
                {"device_channel": 0, "action": 11},
            ],
            "count_down_alarm": {"channel_list": [], "delay_time": 0},
            "count_down_arm": {"channel_list": [], "delay_time": 0},
            "siren_sensor_action": [
                {"device_channel": 16, "action": 0},
                {"device_channel": 0, "action": 0},
            ],
        }
    ]
    assert (fake.params[0][1239], fake.params[16][1239]) == ("11", "8")
    assert fake.received == []  # no command object: the table is its own frame type
    assert await station.async_set_mode_action("away", "camera_siren", True, channel=0) == 11
    assert len(fake.mode_tables_received) == 1  # already on: nothing written


async def test_a_delay_write_moves_every_device_that_has_it_on(
    station: Station, fake: FakeStation
) -> None:
    _mode_table_blocks(fake)
    fake.params[0][1166] = "0"
    assert (
        await station.async_set_setting("alarm_delay_home", 45, channel=0) is CommandOutcome.APPLIED
    )
    table = fake.mode_tables_received[-1]
    assert (table["mode_id"], table["count_down_alarm"]) == (
        1,
        {"channel_list": [16, 0], "delay_time": 45},
    )
    assert table["devices"] == [
        {"device_channel": 16, "action": 0},
        {"device_channel": 0, "action": 1},
    ]
    assert (fake.params[0][1166], fake.params[16][1166]) == ("45", "45")


async def test_a_mode_table_is_confirmed_by_read_back_not_the_receipt(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "MODE_TABLE_READBACK_DELAY", 0.0)
    _mode_table_blocks(fake)
    fake.apply_settings = False  # a zero receipt, and nothing changes
    with pytest.raises(
        CommandNotAppliedError, match=r"channel 0 param 1239 \(camera_action_away\): wrote 11"
    ):
        await station.async_set_mode_action("away", "camera_siren", True, channel=0)
    fake.mode_table_receipt_code = -104
    with pytest.raises(AccountRejectedError, match="code -104"):
        await station.async_set_mode_action("away", "camera_siren", True, channel=0)


_EUFYCAM_2C_SN = "T8113P0000000001"


@pytest.fixture
async def lit_hb2(fake: FakeStation) -> AsyncIterator[Station]:
    """A HomeBase 2 whose second camera, a eufyCam 2C (cloud type 8, no light alarm
    action), reports its Home action 137 (record, notification, bit 128) as the signed
    byte -119."""
    hb2 = _homebase2(fake, _EUFYCAM_2C_SN, more_type=8)
    fake.params[0].update({1225: "1", 1166: "0", 1171: "0"})
    fake.params[1] = {1225: "-119", 1166: "0", 1171: "0"}
    yield hb2
    await hb2.async_close()


@pytest.mark.parametrize("signed", [True, False])
async def test_a_signed_home_action_keeps_bit_128_on_a_notification_write(
    lit_hb2: Station, fake: FakeStation, signed: bool
) -> None:
    """The write carries the unsigned mask with bit 128 kept; a read-back of the same
    byte, signed or not, confirms it."""
    fake.signed_actions = signed
    camera = _EUFYCAM_2C_SN
    assert (
        await lit_hb2.async_set_mode_action("home", "notification", False, device_sn=camera) == 129
    )
    assert fake.mode_tables_received[-1]["devices"] == [
        {"device_channel": 1, "action": 129},
        {"device_channel": 0, "action": 1},
    ]
    assert fake.params[1][1225] == ("-127" if signed else "129")
    assert (
        await lit_hb2.async_set_mode_action("home", "notification", True, device_sn=camera) == 137
    )
    assert fake.mode_tables_received[-1]["devices"][0] == {"device_channel": 1, "action": 137}
    assert fake.params[1][1225] == ("-119" if signed else "137")
    state = await lit_hb2.async_update()
    assert state.setting("camera_action_home", device_sn=camera) == 137
    assert len(fake.mode_tables_received) == 2


async def test_a_paired_camera_keeps_every_flag_name_and_its_write(
    lit_hb2: Station, fake: FakeStation
) -> None:
    """What a camera that is its own station refuses or leaves unnamed does not reach a
    camera behind a HomeBase: a reported siren trigger, its log text, an unlisted device."""
    fake.params[1].update({1225: "137", 1510: "1"})
    assert (
        await lit_hb2.async_set_mode_action("home", "camera_siren", True, device_sn=_EUFYCAM_2C_SN)
        == 139
    )
    assert lit_hb2.session._param(1225, 1).value("7") == "camera_siren, record, station_alarm"
    lit_hb2.sub_devices = ()
    dump = ParamDump()
    dump.devices = {255: {1224: "1"}, 1: {1225: "7"}}
    home = build_station_config(lit_hb2._state(dump)).mode_tables[GuardMode.HOME]
    assert home is not None
    assert home.devices[0].flags == {"record", "camera_siren", "station_alarm"}


@pytest.mark.parametrize("parent", ["", "itself"])
async def test_a_hubs_mode_table_read_and_write_ask_for_channels_only(
    lit_hb2: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch, parent: str
) -> None:
    """The checks of a camera that is its own station do not reach a hub, also one that
    names itself as its parent: a delay its dump lacks is no reason to wait, read again or
    refuse, and a missing table keeps its text."""
    rows = [{"param_type": p, "param_value": "30"} for p in (1166, 1171, 1510, 1149)]
    if parent:
        lit_hb2.device = dataclasses.replace(
            lit_hb2.device, station_sn=lit_hb2.serial, raw={"params": rows}
        )
    second = lit_hb2.sub_devices[-1]
    assert second.device_sn == _EUFYCAM_2C_SN
    lit_hb2.sub_devices = (dataclasses.replace(second, raw={"params": rows}),)
    del fake.params[0][1225], fake.params[1][1166], fake.params[1][1171]
    read, asked = lit_hb2.session.async_get_params, []

    async def recorded(**kwargs: Any) -> ParamDump:
        asked.append(kwargs)
        return await read(**kwargs)

    monkeypatch.setattr(lit_hb2.session, "async_get_params", recorded)
    await lit_hb2.async_set_mode_action("home", "notification", False, device_sn=_EUFYCAM_2C_SN)
    assert len(asked) == 2  # one read, one read-back
    assert all(kwargs.get("expect_params") is None for kwargs in asked)
    assert fake.mode_tables_received[-1]["count_down_alarm"] == {
        "channel_list": [],
        "delay_time": 0,
    }
    with pytest.raises(UnsupportedError) as err:
        await lit_hb2.async_set_mode_action("custom_2", "record", True, device_sn=_EUFYCAM_2C_SN)
    assert str(err.value) == (
        "the station stores no custom_2 mode table (no device reports param 1149)"
    )
    assert len(asked) == 3


@pytest.mark.parametrize("code", [None, "T8010X"])
async def test_a_hub_that_names_itself_as_its_parent_logs_every_flag_name(
    lit_hb2: Station, code: str | None
) -> None:
    """Its paired camera on channel 0 is no camera of its own, also behind a hub whose
    product code is not on record."""
    camera = dataclasses.replace(lit_hb2.sub_devices[0], channel=0)
    lit_hb2.sub_devices = (camera,)
    lit_hb2.device = dataclasses.replace(
        lit_hb2.device, station_sn=lit_hb2.serial, raw={"device_new_pn": code}
    )
    assert lit_hb2.is_standalone
    dump = ParamDump()
    dump.devices = {255: {1224: "1"}, 0: {1225: "7"}}
    lit_hb2._state(dump)
    assert lit_hb2.session._param(1225, 0).value("7") == "camera_siren, record, station_alarm"


async def test_a_hub_that_names_itself_as_its_parent_has_no_own_device_channel(
    lit_hb2: Station,
) -> None:
    lit_hb2.device = dataclasses.replace(lit_hb2.device, station_sn=lit_hb2.serial)
    lit_hb2.sub_devices = ()
    dump = ParamDump()
    dump.devices = {255: {1224: "1"}}
    lit_hb2._state(dump)
    assert lit_hb2.is_standalone
    assert lit_hb2.session.own_device_channel is None


async def test_a_signed_action_the_station_keeps_names_only_the_flag_not_applied(
    lit_hb2: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "MODE_TABLE_READBACK_DELAY", 0.0)
    fake.apply_settings = False  # a zero receipt, and the station keeps -119
    with pytest.raises(CommandNotAppliedError) as err:
        await lit_hb2.async_set_mode_action("home", "notification", False, device_sn=_EUFYCAM_2C_SN)
    assert str(err.value) == (
        "home mode table not confirmed (T8113***0001 notification: wrote off, station reports "
        "on): command 1255 not confirmed: channel 1 param 1225 (camera_action_home): wrote "
        "129, station reports 137"
    )
    assert err.value.device_sns == (_EUFYCAM_2C_SN,)


async def test_a_camera_without_the_light_alarm_refuses_it_and_sends_nothing(
    lit_hb2: Station, fake: FakeStation
) -> None:
    with pytest.raises(UnsupportedError, match="'light_alarm' is not a flag of camera_action_home"):
        await lit_hb2.async_set_mode_action("home", "light_alarm", False, device_sn=_EUFYCAM_2C_SN)
    assert fake.mode_tables_received == []
    assert fake.params[1][1225] == "-119"


_INDOOR_2K_SN = "T8400P0000000001"
_INDOOR_PT_4K_SN = "T8417P0000000001"


@pytest.fixture
def indoor_hb2(fake: FakeStation, request: pytest.FixtureRequest) -> Station:
    """A HomeBase 2 whose second camera, of the (serial, cloud type) ``request.param``,
    reports its Home action 137 (record, notification, bit 128)."""
    serial, device_type = request.param
    hb2 = _homebase2(fake, serial, more_type=device_type)
    fake.params[0].update({1225: "1", 1166: "0", 1171: "0"})
    fake.params[1] = {1225: "137", 1166: "0", 1171: "0"}
    return hb2


@pytest.mark.parametrize("indoor_hb2", [(_INDOOR_2K_SN, 30)], indirect=True)
async def test_a_camera_whose_serial_has_no_light_alarm_refuses_it_and_keeps_its_bit(
    indoor_hb2: Station, fake: FakeStation
) -> None:
    """An Indoor Cam 2K, whose row in the eufy app's mode editor has no light alarm."""
    try:
        with pytest.raises(UnsupportedError, match="'light_alarm' is not a flag"):
            await indoor_hb2.async_set_mode_action(
                "home", "light_alarm", False, device_sn=_INDOOR_2K_SN
            )
        assert fake.mode_tables_received == []
        assert (
            await indoor_hb2.async_set_mode_action(
                "home", "notification", False, device_sn=_INDOOR_2K_SN
            )
            == 129
        )
    finally:
        await indoor_hb2.async_close()


@pytest.mark.parametrize("indoor_hb2", [(_INDOOR_PT_4K_SN, 105)], indirect=True)
async def test_a_camera_whose_serial_has_the_light_alarm_writes_it(
    indoor_hb2: Station, fake: FakeStation
) -> None:
    try:
        assert (
            await indoor_hb2.async_set_mode_action(
                "home", "light_alarm", False, device_sn=_INDOOR_PT_4K_SN
            )
            == 9
        )
        assert fake.mode_tables_received[-1]["devices"][0] == {"device_channel": 1, "action": 9}
    finally:
        await indoor_hb2.async_close()


@pytest.mark.parametrize("indoor_hb2", [(_INDOOR_2K_SN, 30)], indirect=True)
async def test_an_unconfirmed_write_names_a_bit_the_serial_has_no_flag_for_as_the_action(
    indoor_hb2: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "MODE_TABLE_READBACK_DELAY", 0.0)
    monkeypatch.setattr(fake, "_reported", lambda param, value: str(value & ~128))
    try:
        with pytest.raises(CommandNotAppliedError) as err:
            await indoor_hb2.async_set_mode_action(
                "home", "notification", False, device_sn=_INDOOR_2K_SN
            )
        assert str(err.value).startswith(
            "home mode table not confirmed (T8400***0001 action: wrote 129, station reports 1)"
        )
    finally:
        await indoor_hb2.async_close()


async def test_a_channel_two_cloud_devices_claim_is_written_with_every_camera_flag(
    fake: FakeStation,
) -> None:
    """With two cloud devices on one channel its serial and cloud type stay unknown: a
    write by channel takes the device's kind from the station and every camera flag."""
    hb2 = _homebase2(fake, _INDOOR_2K_SN, more_type=30)
    twin = dataclasses.replace(hb2.sub_devices[1], device_sn=_INDOOR_PT_4K_SN)
    hb2.sub_devices = (*hb2.sub_devices, twin)
    fake.params[0].update({1225: "1", 1166: "0", 1171: "0"})
    fake.params[1] = {1225: "137", 1166: "0", 1171: "0", 1400: "0"}  # 1400: a camera's
    try:
        await hb2.async_update()
        assert await hb2.async_set_mode_action("home", "light_alarm", False, channel=1) == 9
        assert fake.mode_tables_received[-1]["devices"][0] == {"device_channel": 1, "action": 9}
    finally:
        await hb2.async_close()


async def test_a_written_delay_the_station_does_not_report_is_not_read_as_0(
    lit_hb2: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "MODE_TABLE_READBACK_DELAY", 0.0)
    del fake.params[1][1166]
    fake.apply_settings = False  # a zero receipt, and the camera still reports no 1166
    with pytest.raises(CommandNotAppliedError) as err:
        await lit_hb2.async_set_mode_delays(
            "home", entry_s=30, entry_devices={_EUFYCAM_2C_SN: True}
        )
    assert str(err.value) == (
        "home mode table not confirmed (T8113***0001 alarm_delay: wrote 30, station reports "
        "None): command 1255 not confirmed: channel 1 param 1166 (alarm_delay_home): wrote 30, "
        "station does not report it"
    )


async def test_signed_actions_signs_only_an_action_byte_with_bit_128(
    lit_hb2: Station, fake: FakeStation
) -> None:
    """An action byte with bit 128 is signed; a mask above a byte and a delay of 128 s or
    more are reported as written."""
    fake.signed_actions = True
    camera = _EUFYCAM_2C_SN
    fake.params[1][1225] = "136"
    assert (
        await lit_hb2.async_set_mode_action("home", "notification", False, device_sn=camera) == 128
    )
    assert fake.params[1][1225] == "-128"
    fake.params[1][1225] = "393"  # bit 256, bit 128, record, notification
    assert await lit_hb2.async_set_mode_action("home", "record", False, device_sn=camera) == 392
    assert fake.params[1][1225] == "392"
    await lit_hb2.async_set_mode_delays("home", entry_s=180, entry_devices={camera: True})
    assert fake.params[1][1166] == "180"


@pytest.mark.parametrize(("reported", "value"), [("-119", 137), ("-1", None), ("-129", None)])
async def test_the_state_reads_an_action_as_its_mask_and_no_mask_as_none(
    lit_hb2: Station, fake: FakeStation, reported: str, value: int | None
) -> None:
    """The state value of a per-mode action is its mask; -1 (no value) and anything else
    that is no mask read as None, not as the number reported."""
    fake.params[1][1225] = reported
    state = await lit_hb2.async_update()
    assert state.setting("camera_action_home", device_sn=_EUFYCAM_2C_SN) == value


async def test_a_non_motion_sensor_has_no_respond_action() -> None:
    entry = CloudDevice(
        device_sn="T8900P0000000001",
        device_type=2,
        name="Door",
        station_sn=SYNTHETIC.station_sn,
        channel=17,
    )
    hub = _hub_with(CAMERA, entry)
    with pytest.raises(UnsupportedError, match="known flags: station_alarm, notification, report"):
        await hub.async_set_mode_action("away", "motion_sensor_respond", True, channel=17)


async def test_a_doorbell_with_its_own_alarm_writes_its_siren_in_the_mode_table(
    station: Station, fake: FakeStation
) -> None:
    _mode_table_blocks(fake)
    doorbell = CloudDevice(
        device_sn="T8217P0000000001",
        device_type=312,
        name="Door",
        station_sn=SYNTHETIC.station_sn,
        channel=16,
    )
    hub = Station(STATION, station.session, sub_devices=[CAMERA, doorbell])
    keys = {s.key for s in hub.settings_for(doorbell.device_sn)}
    assert {"doorbell_action_away", "alarm_delay_away"} <= keys
    assert "camera_action_away" not in keys
    mask = await hub.async_set_mode_action(
        "away", "camera_siren", True, device_sn=doorbell.device_sn
    )
    assert mask == 10
    assert fake.mode_tables_received[-1]["devices"] == [
        {"device_channel": 16, "action": 10},
        {"device_channel": 0, "action": 9},
    ]


async def test_a_camera_write_sends_an_untouched_doorbell_row_back_unchanged(
    station: Station, fake: FakeStation
) -> None:
    _mode_table_blocks(fake)
    doorbell = CloudDevice(
        device_sn="T8200P0000000001",
        device_type=5,
        name="Door",
        station_sn=SYNTHETIC.station_sn,
        channel=16,
    )
    row = 1 | 4 | 32 | 512  # record plus bits the type-5 row does not name
    fake.params[16] = {1239: str(row), 1167: "0", 1172: "0", 1225: "0", 1166: "30"}
    hub = Station(STATION, station.session, sub_devices=[CAMERA, doorbell])
    mask = await hub.async_set_mode_action(
        "away", "camera_siren", True, device_sn=SYNTHETIC.camera_sn
    )
    assert mask == 11
    assert fake.mode_tables_received[-1]["devices"] == [
        {"device_channel": 16, "action": row},
        {"device_channel": 0, "action": 11},
    ]


async def test_a_doorbell_without_its_own_alarm_has_no_siren_action() -> None:
    entry = CloudDevice(
        device_sn="T8210P0000000001",
        device_type=7,
        name="Door",
        station_sn=SYNTHETIC.station_sn,
        channel=17,
    )
    hub = _hub_with(CAMERA, entry)
    with pytest.raises(UnsupportedError, match="known flags: record, station_alarm, notification"):
        await hub.async_set_mode_action("away", "camera_siren", True, channel=17)


async def test_a_listed_siren_accessory_blocks_a_mode_table_write(
    station: Station, fake: FakeStation
) -> None:
    _mode_table_blocks(fake)
    siren = CloudDevice(
        device_sn="T90R0P0000000001",
        device_type=0,
        name="Siren",
        station_sn=SYNTHETIC.station_sn,
        channel=3,
    )
    fake.params[3] = {1239: "1"}
    hub = Station(STATION, station.session, sub_devices=[CAMERA, siren])
    with pytest.raises(UnsupportedError, match="without catalogued actions") as err:
        await hub.async_set_mode_action("away", "camera_siren", True, channel=0)
    assert err.value.device_sns == ("T90R0P0000000001",)
    assert fake.mode_tables_received == []


async def test_mode_table_refusals_send_nothing(station: Station, fake: FakeStation) -> None:
    _mode_table_blocks(fake)
    with pytest.raises(UnsupportedError, match="no per-device actions"):
        await station.async_set_mode_action("schedule", "record", True, channel=0)
    with pytest.raises(UnsupportedError, match="known flags"):
        await station.async_set_mode_action("away", "motion_sensor_respond", True, channel=0)
    with pytest.raises(UnsupportedError, match="unknown setting"):
        await station.async_set_setting("sensor_action_away", 12, channel=0)
    fake.params[16][1172] = "60"  # the Away leaving delay differs between devices
    fake.params[0][1172] = "30"
    with pytest.raises(UnsupportedError, match="differs between devices"):
        await station.async_set_setting("camera_action_away", 3, channel=0)
    fake.params[3] = {1239: "1"}  # a block of no known kind: maybe a siren accessory
    with pytest.raises(UnsupportedError, match="without catalogued actions"):
        await station.async_set_setting("camera_action_away", 3, channel=0)
    with pytest.raises(ValueError, match="exactly one"):
        await station.async_set_mode_action("away", "record", True)
    assert fake.mode_tables_received == []


MOTION_SENSOR = CloudDevice(
    device_sn=SENSOR_SN,
    device_type=10,
    name="Hall",
    station_sn=SYNTHETIC.station_sn,
    channel=16,
)


def _matrix_hub(station: Station) -> Station:
    """The synthetic camera (0) and a motion sensor (16), both known by serial."""
    return Station(STATION, station.session, sub_devices=[CAMERA, MOTION_SENSOR])


async def test_a_matrix_edit_is_one_table_write(station: Station, fake: FakeStation) -> None:
    _mode_table_blocks(fake)
    hub = _matrix_hub(station)
    table = await hub.async_set_mode_actions(
        "away",
        {
            SYNTHETIC.camera_sn: {"camera_siren": True, "record": False},
            SENSOR_SN: {"station_alarm": True, "motion_sensor_respond": True},
        },
        entry_s=30,
        entry_devices={SYNTHETIC.camera_sn: True},
    )
    assert fake.mode_tables_received == [
        {
            "account_id": SYNTHETIC.account_id,
            "mode_id": 0,
            "devices": [
                {"device_channel": 16, "action": 12},
                {"device_channel": 0, "action": 10},
            ],
            "count_down_alarm": {"channel_list": [0], "delay_time": 30},
            "count_down_arm": {"channel_list": [], "delay_time": 0},
            "siren_sensor_action": [
                {"device_channel": 16, "action": 0},
                {"device_channel": 0, "action": 0},
            ],
        }
    ]
    assert table.actions == {0: 10, 16: 12}
    assert (fake.params[0][1239], fake.params[16][1239], fake.params[0][1167]) == ("10", "12", "30")
    # The same edit again, and an empty one: read, nothing written.
    again = await hub.async_set_mode_actions(
        "away", {SYNTHETIC.camera_sn: {"camera_siren": True}}, entry_s=30
    )
    assert again.actions == {0: 10, 16: 12}
    assert (await hub.async_set_mode_actions(GuardMode.AWAY, {})).actions == {0: 10, 16: 12}
    assert len(fake.mode_tables_received) == 1


async def test_ignoring_motion_clears_the_sensor_s_notification_and_alarm(
    station: Station, fake: FakeStation
) -> None:
    """Unticking "React to motion" sets bit 32 and, as the app does, clears notification
    and HomeBase alarm in the same table write; ticking it again restores nothing."""
    _mode_table_blocks(fake)
    fake.params[16][1239] = "76"  # notification, HomeBase alarm, monitoring center
    hub = _matrix_hub(station)
    table = await hub.async_set_mode_actions("away", {SENSOR_SN: {"motion_sensor_respond": False}})
    assert table.actions[16] == 96
    assert fake.mode_tables_received[-1]["devices"][0] == {"device_channel": 16, "action": 96}
    assert fake.params[16][1239] == "96"
    mask = await hub.async_set_mode_action(
        "away", "motion_sensor_respond", True, device_sn=SENSOR_SN
    )
    assert mask == 64
    assert len(fake.mode_tables_received) == 2


async def test_a_flag_the_ignore_bit_clears_cannot_be_turned_on_with_it(
    station: Station, fake: FakeStation
) -> None:
    _mode_table_blocks(fake)
    hub = _matrix_hub(station)
    edit = {SENSOR_SN: {"motion_sensor_respond": False, "notification": True}}
    with pytest.raises(ValueError, match="also turns notification off"):
        await hub.async_set_mode_actions("away", edit)
    assert fake.mode_tables_received == []


@pytest.mark.parametrize("bulk", [False, True])
async def test_mode_delays_alone_are_one_table_write(
    station: Station, fake: FakeStation, bulk: bool
) -> None:
    """Through ``async_set_mode_delays``, or ``async_set_mode_actions`` without flags."""
    _mode_table_blocks(fake)  # Home alarm delay 30 s on both
    hub = _matrix_hub(station)
    if bulk:
        table = await hub.async_set_mode_actions(
            "home",
            {},
            entry_s=45,
            entry_devices={SENSOR_SN: False},
            exit_s=15,
            exit_devices={SYNTHETIC.camera_sn: True},
        )
    else:
        table = await hub.async_set_mode_delays(
            "home",
            entry_s=45,
            entry_devices={SENSOR_SN: False},
            exit_s=15,
            exit_devices={SYNTHETIC.camera_sn: True},
        )
    assert fake.mode_tables_received[-1]["count_down_alarm"] == {
        "channel_list": [0],
        "delay_time": 45,
    }
    assert fake.mode_tables_received[-1]["count_down_arm"] == {
        "channel_list": [0],
        "delay_time": 15,
    }
    assert (table.alarm_delays, table.leaving_delays) == ({0: 45, 16: 0}, {0: 15, 16: 0})
    assert (fake.params[0][1166], fake.params[16][1166], fake.params[0][1171]) == ("45", "0", "15")
    assert len(fake.mode_tables_received) == 1


async def test_mode_delays_go_through_the_bulk_write_a_consumer_patches(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``async_set_mode_delays`` writes through :meth:`Station.async_set_mode_actions`, so
    a patch of it on :class:`Station` applies."""
    _mode_table_blocks(fake)
    hub = _matrix_hub(station)
    real = Station.async_set_mode_actions
    calls: list[tuple[Any, ...]] = []

    async def spy(self: Station, *args: Any, **kw: Any) -> Any:
        calls.append(args)
        return await real(self, *args, **kw)

    monkeypatch.setattr(Station, "async_set_mode_actions", spy)
    await hub.async_set_mode_delays("home", entry_s=45)
    assert calls == [("home", {})]


@pytest.mark.parametrize("seconds", [20, 301, -15, 600, True])
async def test_a_delay_the_app_does_not_offer_is_refused(
    station: Station, fake: FakeStation, seconds: int
) -> None:
    _mode_table_blocks(fake)
    hub = _matrix_hub(station)
    with pytest.raises(ValueError, match="entry_s must be one of 0, 15, 30, 45, 60, 180, 300 s"):
        await hub.async_set_mode_actions(
            "away", {SYNTHETIC.camera_sn: {"record": True}}, entry_s=seconds
        )
    with pytest.raises(ValueError, match="exit_s must be one of"):
        await hub.async_set_mode_delays("home", exit_s=seconds)
    with pytest.raises(ValueError, match="alarm_delay_home"):
        await hub.async_set_setting("alarm_delay_home", seconds, channel=0)
    assert fake.mode_tables_received == []


async def test_a_stale_revision_sends_no_table(station: Station, fake: FakeStation) -> None:
    _mode_table_blocks(fake)
    hub = _matrix_hub(station)
    revision = (await hub.async_get_config(refresh=True)).revision
    edit = {SYNTHETIC.camera_sn: {"camera_siren": True}}
    with pytest.raises(ConfigChangedError) as err:
        await hub.async_set_mode_actions("away", edit, expect_revision=revision + 1)
    assert err.value.config.revision == revision
    assert fake.mode_tables_received == []
    await hub.async_set_mode_actions("away", edit, expect_revision=revision)
    assert len(fake.mode_tables_received) == 1


async def test_the_revision_after_a_receipt_confirmed_write_is_not_stale(
    station: Station, fake: FakeStation
) -> None:
    """A table write taking the revision `config` shows right after a custom-mode write
    (confirmed by receipt, absent from the dump) goes through."""
    fake.reply_to_settings = True
    _mode_table_blocks(fake)
    hub = _matrix_hub(station)
    hub.apply_cloud_device(_cloud_entry({1256: mode_list((1, "Home", 1), (0, "Away", 0))}))
    revision = (await hub.async_get_config(refresh=True)).revision
    await hub.async_create_custom_mode("Night watch", expect_revision=revision)
    assert hub.config is not None
    await hub.async_set_mode_actions(
        "away", {SYNTHETIC.camera_sn: {"camera_siren": True}}, expect_revision=hub.config.revision
    )
    assert len(fake.mode_tables_received) == 1


async def test_bulk_mode_table_refusals_send_nothing(station: Station, fake: FakeStation) -> None:
    _mode_table_blocks(fake)
    hub = _matrix_hub(station)
    cam = SYNTHETIC.camera_sn
    with pytest.raises(UnsupportedError, match="not paired"):
        await hub.async_set_mode_actions("away", {"T8160P0000000002": {"record": True}})
    with pytest.raises(UnsupportedError, match="known flags"):
        await hub.async_set_mode_actions("away", {cam: {"motion_sensor_respond": True}})
    with pytest.raises(UnsupportedError, match="no per-device actions"):
        await hub.async_set_mode_actions("schedule", {cam: {"record": True}})
    with pytest.raises(ValueError, match="must be a bool"):
        await hub.async_set_mode_actions("away", {cam: {"record": 1}})  # type: ignore[dict-item]
    with pytest.raises(ValueError, match="give the delay in seconds"):
        await hub.async_set_mode_delays("away", entry_devices={cam: True})
    with pytest.raises(UnsupportedError, match="stores no custom_2 mode table"):
        await hub.async_set_mode_actions("custom_2", {cam: {"record": True}})
    fake.params[3] = {1239: "1"}  # a block of no known kind: maybe a siren accessory
    with pytest.raises(UnsupportedError, match="without catalogued actions"):
        await hub.async_set_mode_actions("away", {cam: {"camera_siren": True}})
    assert fake.mode_tables_received == []


async def test_a_bulk_read_back_mismatch_names_the_device_and_flag(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "MODE_TABLE_READBACK_DELAY", 0.0)
    _mode_table_blocks(fake)
    fake.apply_settings = False  # a zero receipt, and nothing changes
    hub = _matrix_hub(station)
    with pytest.raises(CommandNotAppliedError) as err:
        await hub.async_set_mode_actions(
            "away",
            {SYNTHETIC.camera_sn: {"camera_siren": True}, SENSOR_SN: {"notification": False}},
        )
    message = str(err.value)
    assert message.startswith("away mode table not confirmed (")
    assert "T8160***7890 camera_siren: wrote on, station reports off" in message
    assert "T8910***0001 notification: wrote off, station reports on" in message
    assert err.value.device_sns == (SYNTHETIC.camera_sn, SENSOR_SN)  # in channel order
    assert err.value.device_sn == SYNTHETIC.camera_sn
    assert len(fake.mode_tables_received) == 1


async def test_a_device_missing_from_the_dump_is_named_and_nothing_is_sent(
    station: Station, fake: FakeStation
) -> None:
    _mode_table_blocks(fake)
    absent = CloudDevice(
        device_sn="T8160P2000099999",
        device_type=CAMERA.device_type,
        name="Garage",
        station_sn=SYNTHETIC.station_sn,
        channel=5,
    )
    hub = Station(STATION, station.session, sub_devices=[CAMERA, MOTION_SENSOR, absent])
    with pytest.raises(CurrentValueUnknownError, match=r"channels \[5\] are missing") as err:
        await hub.async_set_mode_actions("away", {SENSOR_SN: {"notification": False}})
    assert err.value.device_sns == ("T8160P2000099999",)
    assert fake.mode_tables_received == []


async def test_a_flag_of_a_device_without_a_reported_mask_is_refused_unsent(
    station: Station, fake: FakeStation
) -> None:
    """The dump has the device but not its action for the mode, while others report theirs."""
    _mode_table_blocks(fake)
    del fake.params[16][1239]
    hub = _matrix_hub(station)
    with pytest.raises(CurrentValueUnknownError, match="current mask on channel 16"):
        await hub.async_set_mode_actions("away", {SENSOR_SN: {"notification": False}})
    assert fake.mode_tables_received == []


async def test_a_read_back_mismatch_lists_only_the_devices_that_differ(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "MODE_TABLE_READBACK_DELAY", 0.0)
    _mode_table_blocks(fake)
    fake.apply_settings = False
    hub = _matrix_hub(station)
    with pytest.raises(CommandNotAppliedError) as err:
        await hub.async_set_mode_actions("away", {SENSOR_SN: {"notification": False}})
    assert err.value.device_sns == (SENSOR_SN,)


async def test_concurrent_mode_table_writes_keep_each_others_bits(
    station: Station, fake: FakeStation
) -> None:
    _mode_table_blocks(fake)
    hub = _matrix_hub(station)
    await asyncio.gather(
        hub.async_set_mode_action("away", "camera_siren", True, channel=0),
        hub.async_set_mode_actions("away", {SENSOR_SN: {"station_alarm": True}}),
    )
    assert (fake.params[0][1239], fake.params[16][1239]) == ("11", "12")
    assert len(fake.mode_tables_received) == 2
    assert fake.mode_tables_received[-1]["devices"] == [
        {"device_channel": 16, "action": 12},
        {"device_channel": 0, "action": 11},
    ]


async def test_async_event_image_thumbnail_returns_jpeg(
    station: Station, fake: FakeStation
) -> None:
    fake.images["/zx/push.jpg"] = b"\xff\xd8JFIF\x00\x01\x02"
    event = SecurityEvent(
        source=EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        thumb_path="/zx/push.jpg",
        record_id=20260916 * HISTORY_RECORD_COUNTER + 42,
    )
    image = await station.async_event_image(event, source=ImageSource.THUMBNAIL)
    assert image.source is ImageSource.THUMBNAIL
    assert image.device_sn == SYNTHETIC.camera_sn
    assert image.data == b"\xff\xd8JFIF\x00\x01\x02"
    assert image.content_type == JPEG_CONTENT_TYPE
    assert image.record_id == 20260916 * HISTORY_RECORD_COUNTER + 42
    assert (image.recorded_at, image.started_at) == (None, None)  # the event carries the time


_V8_STILL = b"v8_eufysecurity" + bytes(64)
_UNKNOWN_STILL = b"GIF89a" + bytes(64)


def _assert_still_refusal(err: UnsupportedError, data: bytes) -> None:
    """A V8 still names Video Encryption; any other non-JPEG keeps the plain refusal."""
    if data == _V8_STILL:
        assert isinstance(err, VideoEncryptedPictureError)
        assert "protected by Video Encryption" in str(err)
    else:
        assert not isinstance(err, VideoEncryptedPictureError)
        assert "not a JPEG (unknown)" in str(err)


@pytest.mark.parametrize("data", [_V8_STILL, _UNKNOWN_STILL], ids=["v8", "unknown"])
async def test_async_event_image_thumbnail_rejects_non_jpeg_stills(
    station: Station, fake: FakeStation, data: bytes
) -> None:
    fake.images["/zx/push.jpg"] = data
    event = SecurityEvent(
        source=EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        thumb_path="/zx/push.jpg",
    )
    with pytest.raises(UnsupportedError) as info:
        await station.async_event_image(event, source=ImageSource.THUMBNAIL)
    _assert_still_refusal(info.value, data)


async def test_async_event_image_trigger_frame_returns_hevc_keyframe(
    station: Station, fake: FakeStation
) -> None:
    event = SecurityEvent(
        source=EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        device_sn=None,
        channel=0,
        video_path="/zx/clip.zxvideo",
        record_id=20260916 * HISTORY_RECORD_COUNTER + 42,
    )
    image = await station.async_event_image(event, source=ImageSource.TRIGGER_FRAME)
    assert image.source is ImageSource.TRIGGER_FRAME
    assert image.device_sn == SYNTHETIC.camera_sn
    assert image.data == MEDIA_KEYFRAME
    assert image.content_type == HEVC_CONTENT_TYPE
    assert image.record_id == 20260916 * HISTORY_RECORD_COUNTER + 42
    assert (image.recorded_at, image.started_at) == (None, None)  # the event has the time


async def test_async_event_image_live_opens_the_camera(station: Station, fake: FakeStation) -> None:
    event = SecurityEvent(
        source=EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
    )
    image = await station.async_event_image(event, source=ImageSource.LIVE)
    assert image.source is ImageSource.LIVE
    assert image.device_sn == SYNTHETIC.camera_sn
    assert image.data == MEDIA_KEYFRAME
    assert image.content_type == HEVC_CONTENT_TYPE
    assert image.record_id is None
    assert (image.recorded_at, image.started_at) == (None, None)

    opens = [o for o in fake.received if o["cmd"] == 1003]
    assert len(opens) == 1
    assert opens[0]["mChannel"] == 0


async def test_async_event_image_rejects_events_naming_no_paired_camera(
    station: Station,
) -> None:
    event = SecurityEvent(
        source=EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        device_sn=None,
        channel=5,  # Unpaired channel
    )
    with pytest.raises(UnsupportedError, match="names no camera paired"):
        await station.async_event_image(event)
    event_no_camera = SecurityEvent(
        source=EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        device_sn=None,
        channel=None,
    )
    with pytest.raises(UnsupportedError, match="names no camera paired"):
        await station.async_event_image(event_no_camera)


async def test_async_camera_image_trigger_frame_plays_newest_recording(
    station: Station, fake: FakeStation
) -> None:
    today_dt = datetime.now().astimezone().date()
    today = today_dt.strftime("%Y%m%d")
    today_int = int(today)
    fake.rows = [
        {
            "record_id": today_int * HISTORY_RECORD_COUNTER + 45,
            "device_sn": "T8160P2000099999",
            "storage_path": "/zx/other.zxvideo",
            "start_time": "2026-09-16 12:05:00",  # hygiene: ok
        },
        {
            "record_id": today_int * HISTORY_RECORD_COUNTER + 44,
            "device_sn": SYNTHETIC.camera_sn,
            "start_time": "2026-09-16 12:04:00",  # hygiene: ok
        },
        {
            "record_id": today_int * HISTORY_RECORD_COUNTER + 46,
            "device_sn": SYNTHETIC.camera_sn,
            "storage_path": "/zx/../escape.zxvideo",
        },
        {
            "record_id": today_int * HISTORY_RECORD_COUNTER + 43,
            "device_sn": SYNTHETIC.camera_sn,
            "storage_path": "/zx/wanted.zxvideo",
            "start_time": "2026-09-16 12:03:00",  # hygiene: ok
        },
        {
            "record_id": today_int * HISTORY_RECORD_COUNTER + 42,
            "device_sn": SYNTHETIC.camera_sn,
            "storage_path": "/zx/older.zxvideo",
            "start_time": "2026-09-16 12:02:00",  # hygiene: ok
        },
    ]
    image = await station.async_camera_image(SYNTHETIC.camera_sn, source=ImageSource.TRIGGER_FRAME)
    assert image.source is ImageSource.TRIGGER_FRAME
    assert image.device_sn == SYNTHETIC.camera_sn
    assert image.data == MEDIA_KEYFRAME
    assert image.content_type == HEVC_CONTENT_TYPE
    assert image.record_id == today_int * HISTORY_RECORD_COUNTER + 43
    assert image.recorded_at == "2026-09-16 12:03:00"  # hygiene: ok

    opens = [o for o in fake.received if o["cmd"] == 1025]
    assert len(opens) == 1
    assert opens[0]["mChannel"] == 0
    assert "wanted.zxvideo" in str(opens[0]["payload"])


async def test_a_trigger_frame_of_a_pin_key_recording_is_refused_before_anything_is_sent(
    station: Station, fake: FakeStation
) -> None:
    """The newest recording's history row names the user's PIN key (the app's Video
    Encryption): the trigger frame raises PinProtectedKeyError and opens nothing."""
    now = datetime.now().astimezone()
    fake.rows = [
        {
            "record_id": int(now.strftime("%Y%m%d")) * HISTORY_RECORD_COUNTER + 1,
            "device_sn": SYNTHETIC.camera_sn,
            "storage_path": "/zx/pin.zxvideo",
            "start_time": now.strftime("%Y-%m-%d %H:%M:%S"),
            "cipher_id": (4 << 24) | 10,
        }
    ]
    await station.session.async_connect()  # the history read's session
    sessions = fake.sessions
    with pytest.raises(PinProtectedKeyError, match=r"key id 10\)"):
        await station.async_camera_image(SYNTHETIC.camera_sn, source=ImageSource.TRIGGER_FRAME)
    assert [o for o in fake.received if o["cmd"] == 1025] == []
    assert fake.sessions == sessions


async def test_async_camera_image_passes_numbered_keyframe_to_station_session(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The public camera-image API forwards the number through Station to P2P."""
    today = int(datetime.now().astimezone().strftime("%Y%m%d"))
    fake.rows = [
        {
            "record_id": today * HISTORY_RECORD_COUNTER + 7,
            "device_sn": SYNTHETIC.camera_sn,
            "storage_path": "/zx/numbered.zxvideo",
            "start_time": datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S"),
        }
    ]
    fake.recording_frames = MEDIA_GOP * 4
    send = fake.send_video

    def tagged(body: bytes, *, keyframe: bool, counter: int = 0, **kw: Any) -> None:
        send(
            body + bytes([counter]) if keyframe else body,
            keyframe=keyframe,
            counter=counter,
            **kw,
        )

    monkeypatch.setattr(fake, "send_video", tagged)
    image = await station.async_camera_image(
        SYNTHETIC.camera_sn, source=ImageSource.TRIGGER_FRAME, keyframe_number=2
    )
    assert image.source is ImageSource.TRIGGER_FRAME
    assert image.data == MEDIA_KEYFRAME + bytes([MEDIA_GOP + 1])
    assert image.record_id == today * HISTORY_RECORD_COUNTER + 7
    assert not fake.live_opens  # this is playback, not a camera wake


def _homebase2(
    fake: FakeStation,
    *more_cameras: str,
    hub_sn: str = SYNTHETIC.homebase2_station_sn,
    more_type: int = CAMERA.device_type,
) -> Station:
    """A HomeBase 2 (history verb 10017; or the station ``hub_sn``) on ``fake`` with the
    synthetic camera on channel 0 and ``more_cameras`` (cloud type ``more_type``) on the
    channels after it."""
    hb2_sn = hub_sn
    fake.serial = hb2_sn
    fake.static_key = static_key(hb2_sn, fake.did)

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(hb2_sn, credentials, host="127.0.0.1", port=fake.discovery_port)
    cameras = [
        dataclasses.replace(
            CAMERA,
            device_sn=sn,
            station_sn=hb2_sn,
            channel=channel,
            device_type=more_type if channel else CAMERA.device_type,
        )
        for channel, sn in enumerate((SYNTHETIC.camera_sn, *more_cameras))
    ]
    return Station(dataclasses.replace(STATION, device_sn=hb2_sn), session, sub_devices=cameras)


async def test_homebase2_camera_image_trigger_frame_plays_native_dat_recording(
    fake: FakeStation,
) -> None:
    """The camera-image scan must accept a HomeBase 2 .dat row, not only .zxvideo."""
    hb2 = _homebase2(fake)
    recorded_at = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    native = "/media/mmcblk0p1/Camera00/20310203112233.dat"
    fake.rows = [
        {
            "record_id": 12,
            "device_sn": SYNTHETIC.camera_sn,
            "storage_path": "/media/mmcblk0p1/Camera00/invalid.dat",
            "start_time": recorded_at,
        },
        {
            "record_id": 11,
            "device_sn": SYNTHETIC.camera_sn,
            "storage_path": native,
            "start_time": recorded_at,
        },
    ]
    try:
        image = await hb2.async_camera_image(
            SYNTHETIC.camera_sn, source=ImageSource.TRIGGER_FRAME, days=1
        )
        assert image.source is ImageSource.TRIGGER_FRAME
        assert image.data == MEDIA_KEYFRAME
        assert image.record_id == 11
        assert fake.native_recording_requests == [(1025, 0, native)]
    finally:
        await hb2.async_close()


_HB2_OTHER_CAMERA = "T8160P2000099999"
_HB2_NATIVE = "/media/mmcblk0p1/Camera00/20310203112233.dat"
_HB2_THUMB = "/media/mmcblk0p1/Camera00/20310203112233.jpg"


def _homebase2_image_rows(fake: FakeStation, camera_day: date, other_day: date) -> None:
    """One recording of the synthetic camera on ``camera_day``, and on ``other_day`` more
    newer recordings of another camera than one 10017 page holds."""
    other_at = other_day.strftime("%Y-%m-%d")
    fake.images[_HB2_THUMB] = b"\xff\xd8JFIF\x00\x01\x02"
    fake.rows = [
        {
            "record_id": 100 + n,
            "device_sn": _HB2_OTHER_CAMERA,
            "storage_path": f"/media/mmcblk0p1/Camera01/203102031122{n:02d}.dat",
            "thumb_path": f"/media/mmcblk0p1/Camera01/203102031122{n:02d}.jpg",
            "start_time": f"{other_at} 12:30:{n:02d}",
        }
        for n in range(1, HISTORY_LOCAL_PAGE_SIZE + 2)
    ]
    fake.rows.append(
        {
            "record_id": 50,
            "device_sn": SYNTHETIC.camera_sn,
            "storage_path": _HB2_NATIVE,
            "thumb_path": _HB2_THUMB,
            "start_time": f"{camera_day.strftime('%Y-%m-%d')} 12:00:00",
        }
    )


def _assert_homebase2_image(fake: FakeStation, image: CameraImage, source: ImageSource) -> None:
    """``image`` is the synthetic camera's recording of :func:`_homebase2_image_rows`."""
    assert image.record_id == 50
    if source is ImageSource.THUMBNAIL:
        assert image.data == fake.images[_HB2_THUMB]
        assert fake.image_requests == [_HB2_THUMB]
    else:
        assert fake.native_recording_requests == [(1025, 0, _HB2_NATIVE)]


#: Every hub model listing its history with 10017, from the catalogue (no model named):
#: a station kind with devices behind it, not one the app connects as a single device.
_LOCAL_EVENTS_HUBS = sorted(
    code
    for code, model in MODELS.items()
    if model.kind is DeviceKind.STATION
    and history_query_verb(code) == DB_QUERY_LOCAL_EVENTS
    and connect_type(code, code) is not ConnectType.SINGLE
)
assert _LOCAL_EVENTS_HUBS


@pytest.mark.parametrize("hub", _LOCAL_EVENTS_HUBS)
@pytest.mark.parametrize("source", [ImageSource.THUMBNAIL, ImageSource.TRIGGER_FRAME])
async def test_a_10017_station_s_camera_image_uses_its_native_filter_if_supported(
    fake: FakeStation, source: ImageSource, hub: str
) -> None:
    """Only HomeBase 2 is verified to filter camera rows in its 10017 replies."""
    native = hub == "T8010"
    fake.local_events_device_query = "filter" if native else "none"
    station = _homebase2(fake, _HB2_OTHER_CAMERA, hub_sn=hub + SYNTHETIC.station_sn[5:])
    today = datetime.now().astimezone().date()
    _homebase2_image_rows(fake, camera_day=today - timedelta(days=1), other_day=today)
    try:
        image = await station.async_camera_image(SYNTHETIC.camera_sn, source=source, days=2)
    finally:
        await station.async_close()
    expected_days = [today] if native else [today, today]
    expected_days.append(today - timedelta(days=1))
    assert [q["start_date"] for q in fake.history_queries] == [
        day.strftime("%Y%m%d") for day in expected_days
    ]
    expected = [{"device_sn": SYNTHETIC.camera_sn}] if native else None
    assert all(q.get("device_info") == expected for q in fake.history_queries)
    _assert_homebase2_image(fake, image, source)


@pytest.mark.parametrize("source", [ImageSource.THUMBNAIL, ImageSource.TRIGGER_FRAME])
async def test_a_10017_hub_image_lookup_stops_at_the_page_holding_the_camera_s_usable_row(
    fake: FakeStation, source: ImageSource
) -> None:
    """Even if HomeBase 2 ignores the device filter, stop at the first usable row."""
    fake.local_events_device_query = "ignore"
    station = _homebase2(fake, _HB2_OTHER_CAMERA)
    today = datetime.now().astimezone().date()
    _homebase2_image_rows(fake, camera_day=today, other_day=today)
    at = today.strftime("%Y-%m-%d")
    for n, row in enumerate(fake.rows[:-1], start=1):  # older than the camera's recording
        row.update(record_id=n, start_time=f"{at} 11:30:{n:02d}")
    try:
        image = await station.async_camera_image(SYNTHETIC.camera_sn, source=source, days=2)
    finally:
        await station.async_close()
    assert [q["start_date"] for q in fake.history_queries] == [today.strftime("%Y%m%d")] * 2
    assert fake.history_queries[0]["device_info"] == [{"device_sn": SYNTHETIC.camera_sn}]
    assert "device_info" not in fake.history_queries[1]
    _assert_homebase2_image(fake, image, source)


async def test_async_camera_image_thumbnail_returns_newest_thumbnail(
    station: Station, fake: FakeStation
) -> None:
    today_dt = datetime.now().astimezone().date()
    today = today_dt.strftime("%Y%m%d")
    today_int = int(today)
    fake.images["/zx/wanted.jpg"] = b"\xff\xd8JFIF\x00\x01\x02"
    fake.rows = [
        {
            "record_id": today_int * HISTORY_RECORD_COUNTER + 44,
            "device_sn": SYNTHETIC.camera_sn,
        },
        {
            "record_id": today_int * HISTORY_RECORD_COUNTER + 43,
            "device_sn": SYNTHETIC.camera_sn,
            "thumb_path": "/zx/wanted.jpg",
            "start_time": "2026-09-16 12:03:00",  # hygiene: ok
        },
    ]
    image = await station.async_camera_image(SYNTHETIC.camera_sn, source=ImageSource.THUMBNAIL)
    assert image.source is ImageSource.THUMBNAIL
    assert image.data == b"\xff\xd8JFIF\x00\x01\x02"
    assert image.content_type == JPEG_CONTENT_TYPE
    assert image.record_id == today_int * HISTORY_RECORD_COUNTER + 43
    assert image.recorded_at == "2026-09-16 12:03:00"  # hygiene: ok


@pytest.mark.parametrize("data", [_V8_STILL, _UNKNOWN_STILL], ids=["v8", "unknown"])
async def test_async_camera_image_thumbnail_rejects_non_jpeg_stills(
    station: Station, fake: FakeStation, data: bytes
) -> None:
    today_int = int(datetime.now().astimezone().date().strftime("%Y%m%d"))
    fake.images["/zx/wanted.jpg"] = data
    fake.rows = [
        {
            "record_id": today_int * HISTORY_RECORD_COUNTER + 43,
            "device_sn": SYNTHETIC.camera_sn,
            "thumb_path": "/zx/wanted.jpg",
        },
    ]
    with pytest.raises(UnsupportedError) as info:
        await station.async_camera_image(SYNTHETIC.camera_sn, source=ImageSource.THUMBNAIL)
    _assert_still_refusal(info.value, data)


async def test_async_camera_image_searches_history_day_by_day(
    station: Station, fake: FakeStation
) -> None:
    today_dt = datetime.now().astimezone().date()
    two_days_ago_dt = today_dt - timedelta(days=2)
    two_days_ago = int(two_days_ago_dt.strftime("%Y%m%d"))

    fake.images["/zx/found.jpg"] = b"\xff\xd8JFIF..."
    fake.rows = [
        {
            "record_id": two_days_ago * HISTORY_RECORD_COUNTER + 42,
            "device_sn": SYNTHETIC.camera_sn,
            "thumb_path": "/zx/found.jpg",
            "start_time": "2026-09-14 12:02:00",  # hygiene: ok
        }
    ]

    image = await station.async_camera_image(
        SYNTHETIC.camera_sn, source=ImageSource.THUMBNAIL, days=5
    )
    assert image.record_id == two_days_ago * HISTORY_RECORD_COUNTER + 42

    days_queried = [q["start_date"] for q in fake.history_queries]
    assert days_queried == [
        today_dt.strftime("%Y%m%d"),
        (today_dt - timedelta(days=1)).strftime("%Y%m%d"),
        (today_dt - timedelta(days=2)).strftime("%Y%m%d"),
    ]
    # a HomeBase 3 (10011) query has no device field: every query stays station-wide
    assert all("device_info" not in q for q in fake.history_queries)


async def test_async_camera_image_raises_when_no_usable_row_in_window(
    station: Station, fake: FakeStation
) -> None:
    today_dt = datetime.now().astimezone().date()
    two_days_ago_dt = today_dt - timedelta(days=2)
    two_days_ago = int(two_days_ago_dt.strftime("%Y%m%d"))

    fake.rows = [
        {
            "record_id": two_days_ago * HISTORY_RECORD_COUNTER + 42,
            "device_sn": SYNTHETIC.camera_sn,
            "thumb_path": "/zx/found.jpg",
            "start_time": "2026-09-14 12:02:00",  # hygiene: ok
        }
    ]

    with pytest.raises(
        RecordNotFoundError, match=r"last 2 day.*\(0 record\(s\) read, 0 of the camera\)"
    ):
        await station.async_camera_image(SYNTHETIC.camera_sn, source=ImageSource.THUMBNAIL, days=2)

    assert len(fake.history_queries) == 2


def _hb2_shaped_rows(day: int, path_field: str, ext: str) -> list[dict[str, Any]]:
    """A day of rows none of which the camera-image lookup can use: the station's
    own, one naming no device, and the camera's without a path, with a ``/media/``
    path without an extension, one with a space and with an unsafe ``/zx/`` path."""
    base = day * HISTORY_RECORD_COUNTER
    cam = {
        "device_sn": SYNTHETIC.camera_sn,
        "device_type": 7,
        "start_time": "2026-09-16 12:00:00",  # hygiene: ok
        "cloud_path": "",  # blank: not a field the row carries
    }
    return [
        {"record_id": base + 6, "device_sn": SYNTHETIC.station_sn, "device_type": 0},
        {"record_id": base + 5, "device_sn": "", path_field: f"/zx/a{ext}"},
        {"record_id": base + 4, **cam},
        {"record_id": base + 3, **cam, path_field: "/media/mmcblk0p1/Camera00/20260916120000"},
        {"record_id": base + 2, **cam, path_field: f"/media/{SYNTHETIC.camera_sn}/x y{ext}"},
        {"record_id": base + 1, **cam, path_field: f"/zx/../20260916120000{ext}"},
    ]


@pytest.mark.parametrize(
    ("source", "path_field", "ext"),
    [
        (ImageSource.TRIGGER_FRAME, "storage_path", ".zxvideo"),
        (ImageSource.THUMBNAIL, "thumb_path", ".jpg"),
    ],
)
async def test_a_camera_image_lookup_that_finds_nothing_says_what_the_history_held(
    *,
    station: Station,
    fake: FakeStation,
    caplog: pytest.LogCaptureFixture,
    source: ImageSource,
    path_field: str,
    ext: str,
) -> None:
    """When no row of the camera carries the media, a DEBUG line counts the rows read,
    the camera's, the devices (redacted), device types, why each row was skipped, the
    rejected paths' shapes and the fields the rows carried; the error names the counts.
    Neither holds a full serial, a record id, a path or a time."""
    today = int(datetime.now().astimezone().date().strftime("%Y%m%d"))
    fake.rows = _hb2_shaped_rows(today, path_field, ext)
    with (
        caplog.at_level(logging.DEBUG, logger="eufy_home_security.station"),
        pytest.raises(RecordNotFoundError) as caught,
    ):
        await station.async_camera_image(SYNTHETIC.camera_sn, source=source, days=1)

    cam, sta = redact_serial(SYNTHETIC.camera_sn), redact_serial(SYNTHETIC.station_sn)
    own_fields = ("device_sn", "device_type", "record_id", "start_time")
    other_fields = ("device_sn", "device_type", "record_id")
    assert str(caught.value) == (
        f"no {source} of {cam} in the last 1 day(s) of history (6 record(s) read, "
        f"4 of the camera: {path_field} of another shape 3, no {path_field} 1)"
    )
    [line] = [r.getMessage() for r in caplog.records if "day(s) of history:" in r.getMessage()]
    assert line == (
        f"{station._log_name}: no {source} of {cam} in 1 day(s) of history: "
        f"6 record(s) read, 4 of the camera; devices {cam} 4, {sta} 1, none 1; "
        "device types 7 4, 0 1, none 1; "
        f"skipped {path_field} of another shape 3, other device 1, no device 1, "
        f"no {path_field} 1; {path_field} shapes /media/mmcblkNaN/CameraNN/N{{14}} 1, "
        f"/media/aNNNNaN{{10}}/a?a{ext} 1, /zx/../N{{14}}{ext} 1; "
        f"fields of the camera's records {', '.join(sorted({*own_fields, path_field}))}; "
        f"of other records {', '.join(sorted({*other_fields, path_field}))}"
    )
    for text in (line, str(caught.value)):
        for needle in (
            SYNTHETIC.camera_sn,
            SYNTHETIC.station_sn,
            "2026",
            "12:00",
            str(today),
        ):
            assert needle not in text


@pytest.mark.parametrize("ignores_filter", [False, True])
@pytest.mark.parametrize(
    ("source", "path_field", "ext"),
    [
        (ImageSource.TRIGGER_FRAME, "storage_path", ".zxvideo"),
        (ImageSource.THUMBNAIL, "thumb_path", ".jpg"),
    ],
)
async def test_homebase_2_image_scan_preserves_returned_row_diagnostics(
    *,
    fake: FakeStation,
    caplog: pytest.LogCaptureFixture,
    source: ImageSource,
    path_field: str,
    ext: str,
    ignores_filter: bool,
) -> None:
    """Count every returned row, but never select another device's media."""
    fake.local_events_device_query = "ignore" if ignores_filter else "filter"
    station = _homebase2(fake)
    today = int(datetime.now().astimezone().date().strftime("%Y%m%d"))
    fake.rows = _hb2_shaped_rows(today, path_field, ext)
    try:
        with (
            caplog.at_level(logging.DEBUG, logger="eufy_home_security.station"),
            pytest.raises(RecordNotFoundError) as caught,
        ):
            await station.async_camera_image(SYNTHETIC.camera_sn, source=source, days=1)
    finally:
        await station.async_close()

    expected_read = 6 if ignores_filter else 4
    counts = f"{expected_read} record(s) read, 4 of the camera"
    [line] = [r.getMessage() for r in caplog.records if "day(s) of history:" in r.getMessage()]
    assert counts in str(caught.value)
    assert counts in line
    assert f"{path_field} of another shape 3" in line
    assert f"no {path_field} 1" in line
    assert ("other device 1" in line) == ignores_filter
    assert ("no device 1" in line) == ignores_filter
    assert ("of other records none" in line) != ignores_filter
    for needle in (SYNTHETIC.camera_sn, SYNTHETIC.station_sn, str(today)):
        assert needle not in line
        assert needle not in str(caught.value)
    assert len(fake.history_queries) == (2 if ignores_filter else 1)
    assert fake.history_queries[0]["device_info"] == [{"device_sn": SYNTHETIC.camera_sn}]
    if ignores_filter:
        assert "device_info" not in fake.history_queries[1]
        assert fake.history_queries[1]["start_time"] == "0"


async def test_a_repeated_fruitless_camera_image_lookup_is_logged_again_only_when_it_differs(
    station: Station, fake: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    today = int(datetime.now().astimezone().date().strftime("%Y%m%d"))
    fake.rows = [
        {"record_id": today * HISTORY_RECORD_COUNTER + 1, "device_sn": SYNTHETIC.camera_sn}
    ]
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.station"):
        for _ in range(2):
            with pytest.raises(RecordNotFoundError, match="1 record"):
                await station.async_camera_image(SYNTHETIC.camera_sn, days=1)
        fake.rows.append(
            {"record_id": today * HISTORY_RECORD_COUNTER + 2, "device_sn": "T8160P2000099999"}
        )
        with pytest.raises(RecordNotFoundError, match="2 record"):
            await station.async_camera_image(SYNTHETIC.camera_sn, days=1)
    lines = [r.getMessage() for r in caplog.records if "day(s) of history:" in r.getMessage()]
    assert [line.split(": ", 2)[2].split(";")[0] for line in lines] == [
        "1 record(s) read, 1 of the camera",
        "2 record(s) read, 1 of the camera",
    ]


@pytest.mark.parametrize(
    ("path", "shape"),
    [
        ("/x.dat", "/….dat"),
        ("relative/x.jpg", "relative ….jpg"),
        ("/sdcard/x.jpg", "/sdcard/….jpg"),
        ("/a-long-root-name/x.jpg", "/….jpg"),
        ("/20260916/x.20260916120000", "/… no extension"),
        ("/name", "/… no extension"),
        ("/media", "/… no extension"),
        ("/zx", "/… no extension"),
    ],
)
def test_a_rejected_path_off_the_station_roots_is_shown_by_its_root_and_extension(
    path: str, shape: str
) -> None:
    assert station_mod._path_shape(path) == shape


@pytest.mark.parametrize(
    ("path", "shape"),
    [
        (
            "/media/mmcblk0p1/Camera05/event/203102/20310203/20310203112233_snapshot.jpg",
            "/media/mmcblkNaN/CameraNN/event/N{6}/N{8}/N{14}_snapshot.jpg",
        ),
        ("/media/mmcblk0p1/Camera00/x.dat", "/media/mmcblkNaN/CameraNN/a.dat"),
        (f"/media/{SYNTHETIC.camera_sn}/x.jpg", "/media/aNNNNaN{10}/a.jpg"),
        ("/zx/hdd_data0/x.jpg", "/zx/hdd_dataN/a.jpg"),
        ("/zx/../x.zxvideo", "/zx/../a.zxvideo"),
        ("/media/x.", "/media/a."),
        ("/media/snap/snaps/snapshot/snapshots/Snapshot", "/media/snap/a/snapshot/a/a"),
        ("/media/thumb/Thumb/Camera/camera/CAMERA", "/media/thumb/a/Camera/camera/a"),
        ("/media/face/cafe1/dead_beef/Fade", "/media/face/aN/a_a/a"),
        ("/media/Camera05/john.doe@example.com/x.jpg", "/media/CameraNN/a.a?a.a/a.jpg"),
        ("/media/mmcblk0p1/Grandmas_Garden/garden/x.jpg", "/media/mmcblkNaN/a_a/a/a.jpg"),
        ("/zx/Camera05/aB3xyzq9Pmnbv2/x.jpg", "/zx/CameraNN/aNaNaN/a.jpg"),
        ("/media/1/12/1234/12345", "/media/N/NN/NNNN/N{5}"),
        ("/media/a b/\u00e9\x00\\:.jpg", "/media/a?a/????.jpg"),
        ("/media/a\n/b\x1b[31m.jpg", "/media/a?/a??NNa.jpg"),
        ("/media//x.jpg", "/media//a.jpg"),
        ("/media/" + "/".join(["pic"] * 8), "/media/" + "/".join(["pic"] * 8)),
        ("/media/" + "/".join(["pic"] * 9), "/media/" + "/".join(["pic"] * 8) + "/…"),
        ("/media/" + "a1" * 56 + "a", "/media/" + "aN" * 56 + "a"),
        ("/media/" + "a1" * 57, "/media/" + ("aN" * 57)[:113] + "…"),
    ],
)
def test_a_rejected_station_path_is_shown_by_its_masked_layout(path: str, shape: str) -> None:
    """Under ``/media/`` and ``/zx/``: digit runs as ``N`` (``N{k}`` past four), letter
    runs kept only when they are a listed storage word (exact case), every other letter
    run (a label, an e-mail address's words, a token's fragments) ``a``, ``_ - .`` kept,
    anything else ``?``; at most 8 parts and 120 characters."""
    assert station_mod._path_shape(path) == shape


@pytest.mark.parametrize(
    "path",
    [
        f"/media/mmcblk0p1/{SYNTHETIC.camera_sn}/20260916120000.jpg",
        f"/zx/{SYNTHETIC.station_sn}/{SYNTHETIC.did}.jpg",
        f"/media/{SYNTHETIC.disk_label}/2026091600058_{SYNTHETIC.account_id}.dat",
        f"/media/{SYNTHETIC.disk_serial}/{SYNTHETIC.account_id.upper()} y.jpg",
        "/media/mmcblk0p1/Camera05/jane.roe@mail.example/Front_Door/x.jpg",
    ],
)
def test_a_masked_station_path_shows_no_serial_id_or_stamp(path: str) -> None:
    shape = station_mod._path_shape(path)
    assert not re.search(r"[0-9]", re.sub(r"\{[0-9]+\}", "", shape)), shape
    words = set(re.findall(r"[A-Za-z]+", shape.split("/", 2)[2].replace("N", " ")))
    assert words <= {"a", *station_mod._LAYOUT_WORDS}, shape
    for value in (
        SYNTHETIC.camera_sn,
        SYNTHETIC.station_sn,
        SYNTHETIC.did,
        SYNTHETIC.disk_serial,
        SYNTHETIC.account_id,
    ):
        for run in re.findall(r"[A-Za-z]{2,}", value):
            assert run not in shape, (run, shape)


async def test_async_camera_image_live_does_not_query_history(
    station: Station, fake: FakeStation
) -> None:
    assert station.video_codec(SYNTHETIC.camera_sn) is None
    image = await station.async_camera_image(SYNTHETIC.camera_sn, source=ImageSource.LIVE)
    assert image.source is ImageSource.LIVE
    assert image.data == MEDIA_KEYFRAME
    assert (image.codec, image.content_type) == (VideoCodec.HEVC, "video/hevc")
    assert station.video_codec(SYNTHETIC.camera_sn) is VideoCodec.HEVC
    assert not fake.history_queries


async def test_async_camera_image_rejects_unpaired_and_invalid_days(
    station: Station, fake: FakeStation
) -> None:
    sent_before = len(fake.received)
    with pytest.raises(ValueError, match="days must be at least 1"):
        await station.async_camera_image(SYNTHETIC.camera_sn, days=0)
    with pytest.raises(ValueError, match="keyframe_number must be at least 1"):
        await station.async_camera_image(SYNTHETIC.camera_sn, keyframe_number=0)
    for source in (ImageSource.THUMBNAIL, ImageSource.LIVE):
        with pytest.raises(ValueError, match="keyframe_number requires TRIGGER_FRAME"):
            await station.async_camera_image(SYNTHETIC.camera_sn, source=source, keyframe_number=2)
    with pytest.raises(UnsupportedError, match="not paired"):
        await station.async_camera_image("T8160P2000099999")
    assert len(fake.received) == sent_before


@pytest.mark.parametrize(
    ("timeout", "expected"),
    [
        (4.2, {"history query": 4.2, "image fetch": 4.2}),
        (None, {"history query": 7.0, "image fetch": 3.0}),
    ],
)
async def test_event_thumbnail_gives_each_request_the_timeout_or_its_own_default(
    station: Station,
    fake: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    timeout: float | None,
    expected: dict[str, float],
) -> None:
    monkeypatch.setattr(session_module, "HISTORY_QUERY_TIMEOUT", 7.0)
    monkeypatch.setattr(session_module, "STILL_FETCH_TIMEOUT", 3.0)
    path = "/zx/hdd_data0/Camera00/20260916/snapshort.jpg"
    fake.images[path] = b"\xff\xd8JFIF..."
    record_id = 20260916 * HISTORY_RECORD_COUNTER + 42
    fake.rows = [{"record_id": record_id, "device_sn": SYNTHETIC.camera_sn, "thumb_path": path}]
    event = SecurityEvent(
        source=EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        record_id=record_id,
    )

    await station.session.async_connect()  # only the event's own requests are timed
    timeouts: dict[str, float] = {}
    request = station.session._request

    async def spy(*args: Any, timeout: float, label: str, **kwargs: Any) -> Any:
        timeouts[label] = timeout
        return await request(*args, timeout=timeout, label=label, **kwargs)

    monkeypatch.setattr(station.session, "_request", spy)
    await station.async_event_thumbnail(event, timeout=timeout)
    assert timeouts == expected


async def test_a_standalone_station_is_its_own_device_on_its_channel() -> None:
    serial = "T8170" + SYNTHETIC.station_sn[5:]
    device = CloudDevice(
        device_sn=serial,
        station_sn=serial,
        p2p_did="TST-1234",
        device_type=48,
        channel=0,
        name="standalone",
    )
    fake = FakeStation(params={48: {1224: "1", 1101: "51"}})
    await fake.start()

    async def creds(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(
        device.device_sn,
        creds,
        host="127.0.0.1",
        port=fake.discovery_port,
        block_aliases=station_block_aliases(device),
        expect_channels=station_channels(device, ()),
    )
    station = Station(device, session)

    try:
        assert station.is_standalone is True
        assert station.channels == frozenset({0})
        assert station.channel_for(serial) == 0
        assert station.sub_device(serial) is device

        state = await station.async_update()

        assert state.devices[0].serial == serial
        assert state.guard_mode == 1
        assert state.params == state.devices[0].params

        homebase = CloudDevice(
            device_sn="T8030XYZ",
            station_sn=None,
            device_type=0,
            channel=None,
            name="homebase",
        )
        assert not homebase.is_standalone
        assert station_block_aliases(homebase) == {}
    finally:
        await station.session.async_close()
        fake.stop()


def _own_station(prefix: str, *, parent: str | None, channel: int | None) -> CloudDevice:
    """A device of ``prefix`` that is its own station: ``parent`` "own" names itself."""
    serial = prefix + SYNTHETIC.station_sn[5:]
    return CloudDevice(
        device_sn=serial,
        station_sn=serial if parent == "own" else parent,
        p2p_did=SYNTHETIC.did,
        device_type=0,
        channel=channel,
        name="station",
    )


@pytest.mark.parametrize(
    ("prefix", "parent", "channel", "expected"),
    [
        ("T8030", None, 0, STATION_CHANNEL),  # a HomeBase 3
        ("T8N00", "own", 0, STATION_CHANNEL),  # on the app's list, also naming itself
        ("T8170", "own", 0, 0),  # a standalone camera
        ("T817L", "own", 3, 3),  # its own channel, whatever it is
        ("T817L", "own", STATION_CHANNEL, STATION_CHANNEL),  # the highest one taken
        ("T8170", "own", None, MISSING_CHANNEL),  # the cloud gives no channel
        ("T8024", None, 0, 0),  # a hub kind the app does not list
    ],
)
def test_a_command_to_the_station_names_255_only_for_a_listed_model(
    prefix: str, parent: str | None, channel: int | None, expected: int
) -> None:
    assert command_channel(_own_station(prefix, parent=parent, channel=channel)) == expected


async def _no_creds(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
    raise AssertionError("nothing connects")


@pytest.mark.parametrize(
    ("prefix", "parent", "expected"), [("T8170", "own", 2), ("T8030", None, STATION_CHANNEL)]
)
def test_a_station_gives_its_session_the_command_channel_of_its_record(
    prefix: str, parent: str | None, expected: int
) -> None:
    """Built without a cloud update, the station already sets its session's channel."""
    device = _own_station(prefix, parent=parent, channel=2)
    session = StationSession(device.device_sn, _no_creds, command_channel=-1)
    Station(device, session)
    assert session.command_channel == expected


def test_a_cloud_record_sets_the_sessions_command_channel() -> None:
    device = _own_station("T8170", parent="own", channel=2)
    session = StationSession(device.device_sn, _no_creds)
    station = Station(device, session)
    assert session.command_channel == 2
    station.apply_cloud_device(dataclasses.replace(device, channel=4))
    assert session.command_channel == 4
    other = _own_station("T8171", parent="own", channel=5)
    station.apply_cloud_device(other)  # another serial's record changes nothing
    assert session.command_channel == 4


@pytest.mark.parametrize(("raw", "warned"), [("300", 1), ("-2", 1), ("256", 1), ("-1", 0)])
def test_a_cloud_channel_the_subheader_cannot_carry_names_no_channel(
    raw: str, warned: int, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A standalone device's ``device_channel`` outside -1 to 255 is taken as none (-1),
    never raised, on the station's build and on each cloud update; warned once per
    value. -1 is the app's own value for none: taken silently."""
    monkeypatch.setattr(station_base, "_THROTTLE", LogThrottle())
    serial = "T8170" + SYNTHETIC.station_sn[5:]
    record = {"device_sn": serial, "parent_sn": serial, "device_type": 48}
    good = CloudDevice.from_api({**record, "device_channel": 3})
    bad = CloudDevice.from_api({**record, "device_channel": raw})
    other = CloudDevice.from_api({**record, "device_channel": "999"})
    session = StationSession(serial, _no_creds)
    with caplog.at_level("WARNING", logger="eufy_home_security.station"):
        station = Station(bad, session)
        assert session.command_channel == MISSING_CHANNEL
        station.apply_cloud_device(good)
        assert session.command_channel == 3
        station.apply_cloud_device(bad)
        station.apply_cloud_device(bad)
        assert session.command_channel == MISSING_CHANNEL
        station.apply_cloud_device(other)  # another value is warned on its own
    assert session.command_channel == MISSING_CHANNEL
    lines = [r.getMessage() for r in caplog.records if "outside -1 to 255" in r.getMessage()]
    warned_on = [line.split("device_channel ")[1].split(",")[0] for line in lines]
    assert warned_on == [raw] * warned + ["999"]


_OWN_WRITES: dict[str, tuple[tuple[str, object], tuple[str, object]]] = {
    # model: its own 1350 write, its own 1700 write
    "T8N00": (("auto_ota_upgrade_switch", True), ("device_temperature_format_set", 1)),
    "T8170": (("alexa_snapshot_sub_device_switch", True), ("ai_tracking_status", True)),
}


@pytest.mark.parametrize(
    ("prefix", "channel", "header", "body"),
    [
        ("T8N00", 0, 0xFF, STATION_CHANNEL),  # on the app's list, naming itself as parent
        ("T8170", 3, 3, 3),  # a standalone camera: its own channel
        ("T8170", None, 0xFF, MISSING_CHANNEL),  # the cloud gives no channel
    ],
)
async def test_a_standalone_stations_own_writes_name_its_command_channel(
    fake: FakeStation, prefix: str, channel: int | None, header: int, body: int
) -> None:
    """A setting write to a station that is its own parent goes out as its station-level
    queries do: the 1350 write names the command channel in byte 2 and ``mChannel``, the
    1700 write in byte 2."""
    station = await _standalone(fake, prefix + "P2000054321", channel=channel, update=False)
    (gcm_key, gcm_value), (recipe_key, recipe_value) = _OWN_WRITES[prefix]
    fake.reply_to_settings = True
    try:
        await station.async_set_setting(gcm_key, gcm_value)
        await station.async_set_setting(recipe_key, recipe_value)
    finally:
        await station.async_close()
    assert (fake.received[-1]["mChannel"], fake.received_header_channels[-1]) == (body, header)
    assert fake.doorbell_subheaders[-1][2] == header


_OWN_PTZ_CALLS: dict[str, Callable[[Station, str], Coroutine[Any, Any, object]]] = {
    "pan/tilt": lambda st, sn: st.async_pan_tilt(sn, PanTilt.LEFT, settle=0),
    "go-to": lambda st, sn: st.async_goto_preset(sn, 1, settle=0),
    "preset query": lambda st, sn: st.async_refresh_presets(sn),
    "zoom": lambda st, sn: st.async_set_zoom(sn, 2.0),
    "store": lambda st, sn: st.async_store_preset(sn, 1),
    "delete": lambda st, sn: st.async_delete_preset(sn, 1),
    "default": lambda st, sn: st.async_set_default_preset(sn, 1),
    "picture": lambda st, sn: st.async_preset_picture(sn, 1),
    "preset image": lambda st, sn: st.async_preset_image(sn, 1, settle=0),
    "live at a preset": lambda st, sn: st.async_open_live(sn, preset=1),
}


@pytest.mark.parametrize("call", list(_OWN_PTZ_CALLS))
async def test_a_standalone_cameras_pan_tilt_recipes_go_to_the_station_itself(
    standalone_station: Station, monkeypatch: pytest.MonkeyPatch, call: str
) -> None:
    """Each pan/tilt, preset and zoom recipe to a standalone camera is sent to the station
    itself (255), which the session names by its command channel."""
    channels: list[int] = []
    run = standalone_station.session.async_run_recipe

    async def spy(recipe: Recipe, *, channel: int = 0, **kwargs: Any) -> Any:
        channels.append(channel)
        return await run(recipe, channel=channel, **kwargs)

    monkeypatch.setattr(standalone_station.session, "async_run_recipe", spy)
    result = await _OWN_PTZ_CALLS[call](standalone_station, standalone_station.serial)
    if isinstance(result, MediaStream):
        await result.aclose()
    assert channels
    assert set(channels) == {STATION_CHANNEL}


@pytest.fixture
async def on_demand_pair() -> AsyncIterator[tuple[Station, FakeStation]]:
    sn = "T8170P0000000000"
    fake = FakeStation(
        serial=sn,
        guard_mode=1,
        receipt_len=STANDALONE_RECEIPT_LEN,
        params={48: {1224: "1", 1101: "51"}},
    )
    await fake.start()

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    device = CloudDevice(
        device_sn=sn,
        device_type=48,
        name="Solo",
        p2p_did="EUPRAMA-123456-ABCDE",
        station_sn=sn,
        channel=0,
    )
    session = StationSession(
        sn,
        credentials,
        host="127.0.0.1",
        port=fake.discovery_port,
        on_demand=True,
        block_aliases={48: (255, 0)},
    )
    st = Station(device, session, sub_devices=[])
    yield st, fake
    await st.async_close()
    fake.stop()


async def test_on_demand_async_update_no_state_connects(
    on_demand_pair: tuple[Station, FakeStation],
) -> None:
    on_demand_station, fake = on_demand_pair
    assert on_demand_station.state is None
    await on_demand_station.async_update()
    assert fake.conn_inits == 1


async def test_on_demand_async_update_with_state_returns_it(
    on_demand_pair: tuple[Station, FakeStation],
) -> None:
    on_demand_station, fake = on_demand_pair
    # fake ingest
    cloud_dev = CloudDevice(
        device_sn="T8170P0000000000",
        device_type=48,
        name="Solo",
        p2p_did=SYNTHETIC.did,
        station_sn="T8170P0000000000",
        channel=0,
        raw={"params": [{"param_type": 1101, "param_value": "87", "update_time": 1600000000.0}]},
    )
    count = on_demand_station.apply_cloud_device(cloud_dev)
    assert count == 1
    assert on_demand_station.state is not None
    assert on_demand_station.state.devices[0].battery == 87

    # async_update should not connect
    await on_demand_station.async_update()
    assert fake.conn_inits == 0

    # wake=True should connect
    await on_demand_station.async_update(wake=True)
    assert fake.conn_inits == 1


def _snapshot(mode: GuardMode, updated_at: float) -> CloudDevice:
    """The cloud's device-list entry of the on-demand pair's T8170, with ``mode`` as 1224."""
    return CloudDevice(
        device_sn="T8170P0000000000",
        device_type=48,
        name="Solo",
        p2p_did=SYNTHETIC.did,
        station_sn="T8170P0000000000",
        channel=0,
        raw={
            "params": [
                {"param_type": 1224, "param_value": str(int(mode)), "update_time": updated_at}
            ]
        },
    )


async def test_on_demand_confirmed_arm_is_the_state_until_a_newer_snapshot(
    on_demand_pair: tuple[Station, FakeStation],
) -> None:
    station, fake = on_demand_pair
    station.apply_cloud_device(_snapshot(GuardMode.HOME, 1.7e9))
    assert station.state is not None
    assert station.state.guard_mode == GuardMode.HOME

    before = time.time()
    assert await station.async_set_guard_mode(GuardMode.AWAY) == GuardMode.AWAY
    assert fake.conn_inits == 1

    assert station.state is not None
    assert station.state.guard_mode == GuardMode.AWAY
    assert (await station.async_update()).guard_mode == GuardMode.AWAY
    assert fake.conn_inits == 1  # the poll did not wake it

    # A snapshot dated before the arm is older news: the confirmed mode stays.
    assert station.apply_cloud_device(_snapshot(GuardMode.HOME, before - 60)) == 0
    assert (await station.async_update()).guard_mode == GuardMode.AWAY

    # One dated after it (a change made elsewhere since) wins.
    assert station.apply_cloud_device(_snapshot(GuardMode.HOME, time.time() + 60)) == 1
    assert (await station.async_update()).guard_mode == GuardMode.HOME


async def test_fake_standalone_arm_lands_in_its_device_type_block(
    on_demand_pair: tuple[Station, FakeStation],
) -> None:
    station, fake = on_demand_pair
    await station.async_set_guard_mode(GuardMode.AWAY)

    assert fake.params[48][1224] == str(int(GuardMode.AWAY))
    assert STATION_CHANNEL not in fake.params  # a T8170 dump has no 255 block
    assert (await station.async_update(wake=True)).guard_mode == GuardMode.AWAY


def test_apply_cloud_device(on_demand_pair: tuple[Station, FakeStation]) -> None:
    on_demand_station, _ = on_demand_pair
    # Ignores device of another serial
    other = CloudDevice(
        device_sn="OTHER",
        device_type=48,
        name="Other",
        raw={"params": [{"param_type": 1101, "param_value": "87"}]},
    )
    assert on_demand_station.apply_cloud_device(other) == 0

    # Standalone device filed under its device_type
    dev = CloudDevice(
        device_sn="T8170P0000000000",
        device_type=48,
        name="Solo",
        raw={"params": [{"param_type": 1224, "param_value": "1"}]},
    )
    on_demand_station.apply_cloud_device(dev)
    # block aliases apply to the session
    assert on_demand_station.session.params[(255, 1224)] == "1"


def _station_entry(
    params: dict[int, str], *, updated_at: float | None = None, time_zone: str | None = None
) -> CloudDevice:
    """The synthetic hub's device-list entry with ``params`` (one ``update_time``)."""
    raw: dict[str, Any] = {
        "params": [
            {"param_type": pid, "param_value": value, "update_time": updated_at}
            for pid, value in params.items()
        ]
    }
    if time_zone is not None:
        raw["time_zone"] = time_zone
    return dataclasses.replace(STATION, raw=raw)


async def test_a_station_setting_reads_p2p_then_cloud_then_the_app_default(
    station: Station, fake: FakeStation
) -> None:
    """P2P wins where both carry the parameter; the cloud fills what the dump lacks; the
    setting's default stands in only where neither carries it."""
    fake.params[255][1235] = "20"
    station.apply_cloud_device(_station_entry({1235: "26", 1065: "1"}, updated_at=1.7e9))
    state = await station.async_update()

    assert state.setting("alarm_volume_value") == 20
    assert state.setting_source("alarm_volume_value") is ValueSource.P2P
    assert state.setting("device_cross_cam_tracking_swtich") is True
    assert state.setting_source("device_cross_cam_tracking_swtich") is ValueSource.CLOUD
    assert state.setting("device_cross_cam_assistance_switch") is True  # the app's default
    assert state.setting_source("device_cross_cam_assistance_switch") is ValueSource.APP_DEFAULT
    assert state.setting("time_format_set") is None  # no default: no value
    assert state.setting_source("time_format_set") is None
    # The station's own serial addresses the same values.
    assert state.setting_source("alarm_volume_value", device_sn=STATION.device_sn) is (
        ValueSource.P2P
    )
    assert state.cloud_param_ids == (1065,)
    with pytest.raises(UnsupportedError):
        state.setting_source("no_such_setting")


async def test_a_paired_devices_setting_has_no_cloud_or_default_source(
    station: Station, fake: FakeStation
) -> None:
    fake.params[0][1288] = "0"
    state = await station.async_update()
    assert state.setting("audio_recording_on_off", device_sn=CAMERA.device_sn) is not None
    assert state.setting_source("audio_recording_on_off", channel=0) is ValueSource.P2P
    # Absent from the block: no value, never the default.
    assert state.setting("detection_sensitivity", device_sn=CAMERA.device_sn) is None
    assert state.setting_source("detection_sensitivity", device_sn=CAMERA.device_sn) is None


async def test_the_time_zone_comes_from_the_station_entry_when_the_dump_lacks_it(
    station: Station, fake: FakeStation
) -> None:
    zone = zone_ids()[1]
    station.apply_cloud_device(_station_entry({}, time_zone=encode_zone(zone)))
    state = await station.async_update()
    assert state.setting("timezone_set") == zone
    assert state.setting_source("timezone_set") is ValueSource.CLOUD

    other = zone_ids()[2]
    fake.params[255][1215] = encode_zone(other)
    state = await station.async_update()
    assert (state.setting("timezone_set"), state.setting_source("timezone_set")) == (
        other,
        ValueSource.P2P,
    )


async def test_a_hubs_device_zone_is_its_cloud_entrys_before_and_after_the_first_connect(
    station: Station, fake: FakeStation
) -> None:
    station.apply_cloud_device(_station_entry({}, time_zone=encode_zone("Asia/Tokyo")))
    assert station.state is None
    assert await station.async_device_zone() == ZoneInfo("Asia/Tokyo")
    assert fake.conn_inits == 0

    await station.async_update()
    station.apply_cloud_device(_station_entry({}, time_zone=encode_zone("Europe/Berlin")))
    assert await station.async_device_zone() == ZoneInfo("Europe/Berlin")


async def test_the_device_zone_follows_a_cloud_refresh_before_the_first_connect(
    station: Station,
) -> None:
    for zone_id in ("Asia/Tokyo", "Europe/Berlin"):
        station.apply_cloud_device(_station_entry({}, time_zone=encode_zone(zone_id)))
        assert station.state is None
        assert await station.async_device_zone() == ZoneInfo(zone_id)


async def test_the_device_zone_of_a_station_reached_on_demand_wakes_nothing(
    on_demand_pair: tuple[Station, FakeStation],
) -> None:
    """Its cloud entry's zone before any connect; once it was reached, the zone it reported,
    asleep again too."""
    station, fake = on_demand_pair
    entry = dataclasses.replace(station.device, raw={"time_zone": encode_zone("Asia/Tokyo")})
    station.apply_cloud_device(entry)
    assert await station.async_device_zone() == ZoneInfo("Asia/Tokyo")
    assert fake.conn_inits == 0

    fake.params[48][1215] = encode_zone("Europe/Berlin")
    await station.async_update(wake=True)
    await station.session.async_close()
    assert await station.async_device_zone() == ZoneInfo("Europe/Berlin")
    assert fake.conn_inits == 1


async def test_the_device_zone_of_a_model_without_a_time_zone_setting_is_its_cloud_entrys(
    fake: FakeStation,
) -> None:
    raw = {"time_zone": encode_zone("Asia/Tokyo")}
    station = await _standalone(fake, "T9Z99P2000054321", raw=raw)
    try:
        assert station.state is not None
        assert "timezone_set" not in station.state.settings
        assert await station.async_device_zone() == ZoneInfo("Asia/Tokyo")
    finally:
        await station.async_close()


@pytest.mark.parametrize("raw", [None, "", "CET-1CEST", "CET-1CEST|1.99999"])
async def test_no_device_zone_where_the_station_names_none(
    station: Station, raw: str | None
) -> None:
    """No zone, a rule alone (many zones share one) and a zone number not in the table."""
    station.apply_cloud_device(_station_entry({}, time_zone=raw))
    assert await station.async_device_zone() is None
    await station.async_update()
    assert await station.async_device_zone() is None


@pytest.mark.parametrize("error", [ZoneInfoNotFoundError, ValueError])
async def test_no_device_zone_where_the_host_does_not_know_it(
    station: Station, monkeypatch: pytest.MonkeyPatch, error: type[Exception]
) -> None:
    """The zone file is looked up in a worker thread."""

    def unknown(key: str) -> ZoneInfo:
        assert threading.current_thread() is not threading.main_thread()
        raise error(key)

    station.apply_cloud_device(_station_entry({}, time_zone=encode_zone("Asia/Tokyo")))
    monkeypatch.setattr(station_mod, "ZoneInfo", unknown)
    assert await station.async_device_zone() is None


async def test_a_cloud_change_emits_the_new_state(station: Station) -> None:
    await station.async_update()
    events: list[Event] = []
    station.subscribe(events.append)

    assert station.apply_cloud_device(_station_entry({1065: "1"}, updated_at=1.7e9)) == 1
    assert station.apply_cloud_device(_station_entry({1065: "1"}, updated_at=1.7e9)) == 0
    assert station.apply_cloud_device(_station_entry({}, updated_at=1.7e9)) == 1  # dropped
    changes = [e for e in events if isinstance(e, StationStateChanged)]
    assert [e.state.setting_source("device_cross_cam_tracking_swtich") for e in changes] == [
        ValueSource.CLOUD,
        ValueSource.APP_DEFAULT,
    ]


async def test_an_own_write_shows_until_the_cloud_changes_after_it(child: Station) -> None:
    """A value written over P2P that the dump never reports wins over the cloud's older
    copy; a cloud value that changed after the write, and is not dated before it, wins."""
    key, param = "device_cross_cam_tracking_swtich", 1065
    child.apply_cloud_device(_station_entry({param: "0"}, updated_at=1.7e9))
    assert (await child.async_update()).setting(key) is False

    await child.async_set_setting(key, True)
    written_at = time.time()
    state = child.state
    assert state is not None
    assert (state.setting(key), state.setting_source(key)) == (True, ValueSource.P2P)

    # A refresh that still shows the old copy: the write stands, after a dump too.
    child.apply_cloud_device(_station_entry({param: "0"}, updated_at=1.7e9))
    state = await child.async_update()
    assert (state.setting(key), state.setting_source(key)) == (True, ValueSource.P2P)

    # A changed copy the cloud dates before the write is older news.
    child.apply_cloud_device(_station_entry({param: "0"}, updated_at=written_at - 60))
    assert child.state is not None
    assert child.state.setting(key) is True

    # One changed after the write (the app turned it off since) wins.
    child.apply_cloud_device(_station_entry({param: "0"}, updated_at=written_at + 60))
    state = child.state
    assert state is not None
    assert (state.setting(key), state.setting_source(key)) == (False, ValueSource.CLOUD)


def test_an_on_demand_stations_snapshot_values_report_the_cloud(
    on_demand_pair: tuple[Station, FakeStation],
) -> None:
    station, _ = on_demand_pair
    station.apply_cloud_device(
        dataclasses.replace(
            station.device,
            raw={"params": [{"param_type": 1224, "param_value": "1", "update_time": 1.7e9}]},
        )
    )
    state = station.state
    assert state is not None
    assert state.param_sources[1224] is ValueSource.CLOUD
    assert state.cloud_param_ids == (1224,)


def test_connects_on_demand_mirrors_session(
    on_demand_pair: tuple[Station, FakeStation], station: Station
) -> None:
    on_demand_station, _ = on_demand_pair
    assert on_demand_station.connects_on_demand is True
    assert station.connects_on_demand is False


def test_station_devices_hub_vs_standalone(
    on_demand_pair: tuple[Station, FakeStation], station: Station
) -> None:
    on_demand_station, _ = on_demand_pair
    assert station.devices == (CAMERA,)
    assert on_demand_station.devices == (on_demand_station.device,)


async def _standalone(
    fake: FakeStation,
    serial: str,
    *,
    raw: dict[str, Any] | None = None,
    firmware: str | None = None,
    update: bool = True,
    channel: int | None = 0,
) -> Station:
    """A standalone camera ``serial`` that is its own station, on ``fake`` (``raw``: its
    cloud entry's raw fields; ``firmware``: its listed main firmware; ``update``: its
    parameters read once, so it has a state; ``channel``: its cloud ``device_channel``)."""
    fake.serial = serial
    fake.static_key = static_key(serial, fake.did)

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(serial, credentials, host="127.0.0.1", port=fake.discovery_port)
    device = CloudDevice(
        device_sn=serial,
        device_type=18,
        name="PTZ",
        p2p_did=SYNTHETIC.did,
        station_sn=serial,
        channel=channel,
        raw=raw or {},
        main_sw_version=firmware,
    )
    station = Station(device, session)
    if update:
        await station.async_update()
    return station


@pytest.fixture
async def standalone_station(fake: FakeStation) -> AsyncIterator[Station]:
    station = await _standalone(fake, "T8170P2000054321")
    yield station
    await station.async_close()


_T8410_SN = "T8410P2000054321"


@pytest.fixture
async def t8410_station(fake: FakeStation) -> AsyncIterator[Station]:
    """A standalone T8410: pan/tilt without presets, its handler's own recipes."""
    station = await _standalone(fake, _T8410_SN)
    yield station
    await station.async_close()


@pytest.mark.parametrize(
    ("serial", "scalar"),
    [("T8441P2000054321", True), ("T8172P2000054321", False)],
    ids=["bare-1224", "1350"],
)
async def test_a_standalone_station_arms_in_the_form_its_model_data_names(
    fake: FakeStation, serial: str, scalar: bool
) -> None:
    """A model whose handler builds a bare 1224 is armed with the station scalar, one
    whose handler builds 1350/1224 with the payload object; neither is named in code."""
    station = await _standalone(fake, serial)
    try:
        assert await station.async_set_guard_mode(GuardMode.HOME) is GuardMode.HOME
    finally:
        await station.async_close()
    payloads = [o["payload"] for o in fake.received if o.get("cmd") == 1224]
    assert fake.ecb_received == ([(1224, STATION_CHANNEL, 1)] if scalar else [])
    assert payloads == ([] if scalar else [{"mode_type": 1, "user_name": "user"}])


def _mode_snapshot(serial: str, mode: GuardMode, updated_at: float) -> CloudDevice:
    return CloudDevice(
        device_sn=serial,
        device_type=18,
        name="PTZ",
        p2p_did=SYNTHETIC.did,
        station_sn=serial,
        raw={
            "params": [
                {"param_type": 1224, "param_value": str(int(mode)), "update_time": updated_at}
            ]
        },
    )


async def test_a_held_station_whose_dump_lacks_the_mode_reads_the_cloud_copy(
    fake: FakeStation,
) -> None:
    """The cloud copy's mode until a local value arrives (an applied arm), which a cloud
    copy dated after it replaces again."""
    serial = "T8441P2000054321"
    fake.params[STATION_CHANNEL].pop(1224)
    fake.mode_in_dump = False
    fake.mode_reports = False
    station = await _standalone(fake, serial)
    try:
        assert station.state is not None
        assert station.state.guard_mode is None
        station.apply_cloud_device(_mode_snapshot(serial, GuardMode.HOME, time.time() - 60))
        state = await station.async_update()
        assert (state.guard_mode, state.active_mode) == (GuardMode.HOME, GuardMode.HOME)
        assert state.param_sources[1224] is ValueSource.CLOUD

        assert await station.async_set_guard_mode(GuardMode.AWAY) is GuardMode.AWAY
        state = await station.async_update()
        assert (state.guard_mode, state.active_mode) == (GuardMode.AWAY, GuardMode.AWAY)

        station.apply_cloud_device(_mode_snapshot(serial, GuardMode.HOME, time.time() - 30))
        assert (await station.async_update()).guard_mode is GuardMode.AWAY  # older news

        station.apply_cloud_device(_mode_snapshot(serial, GuardMode.DISARMED, time.time() + 60))
        state = await station.async_update()
        assert (state.guard_mode, state.active_mode) == (GuardMode.DISARMED, GuardMode.DISARMED)
    finally:
        await station.async_close()


async def test_a_cloud_schedule_without_the_mode_in_force_leaves_it_unknown(
    fake: FakeStation,
) -> None:
    """A cloud copy with Schedule selected (1224 = 2) and no 1151: the mode in force is
    unknown, never Schedule itself."""
    serial = "T8441P2000054321"
    fake.params[STATION_CHANNEL].pop(1224)
    fake.mode_in_dump = False
    station = await _standalone(fake, serial)
    try:
        station.apply_cloud_device(_mode_snapshot(serial, GuardMode.SCHEDULE, time.time()))
        state = await station.async_update()
    finally:
        await station.async_close()
    assert (state.guard_mode, state.active_mode) == (GuardMode.SCHEDULE, None)


async def test_a_dump_that_carries_the_mode_wins_over_the_cloud_copy(
    station: Station, fake: FakeStation
) -> None:
    station.apply_cloud_device(
        dataclasses.replace(
            STATION,
            raw={"params": [{"param_type": 1224, "param_value": "1", "update_time": time.time()}]},
        )
    )
    assert (await station.async_update()).guard_mode is GuardMode.DISARMED  # the dump's 63


async def test_a_standalone_cameras_writes_go_to_its_own_channel(
    standalone_station: Station, fake: FakeStation
) -> None:
    # Addressed as the station itself (channel 255, no target, or its own serial), a
    # standalone camera's settings are sent on its own channel (0 here), never on 255:
    # the 1700 subheader's channel and the 1350 payload's `channel` field both name 0.
    serial = standalone_station.serial
    for target in ({"channel": STATION_CHANNEL}, {}, {"device_sn": serial}):
        fake.params.get(0, {}).pop(6014, None)
        outcome = await standalone_station.async_set_setting("led_on_off", True, **target)
        assert outcome is CommandOutcome.DELIVERED  # a bare 1700 receipt
        assert fake.params[0][6014] == "1"  # filed under the 1700 subheader's channel
        assert 6014 not in fake.params.get(STATION_CHANNEL, {})
    assert fake.doorbell_payloads[-1] == {"commandType": 6014, "data": {"value": 1}}
    await standalone_station.async_set_setting("ptz_turn_speed", 3)  # speed 3 of 5
    assert fake.doorbell_payloads[-1]["data"]["value"] == 3
    fake.reply_to_settings = True  # a result for the 1350 write, not the 6 s receipt wait
    await standalone_station.async_set_setting("nightvision_type", 2, channel=STATION_CHANNEL)
    assert fake.received[-1]["cmd"] == 1277
    assert request_params(fake.received[-1]) == {"channel": 0, "night_sion": 2}
    await standalone_station.async_set_setting("timezone_set", "Europe/Helsinki")
    helsinki = "EET-2EEST,M3.5.0/3,M10.5.0/4|1.1386"
    assert fake.string_commands_received[-1] == (1215, 0, helsinki)
    assert fake.params[0][1215] == helsinki
    state = standalone_station.state
    assert state is not None
    assert state.setting("timezone_set", channel=0) == "Europe/Helsinki"


async def test_async_preset_image_standalone(
    standalone_station: Station, fake: FakeStation
) -> None:
    events: list[Event] = []
    standalone_station.subscribe(events.append)

    assert not standalone_station.is_capturing("T8170P2000054321")
    img_task = asyncio.create_task(
        standalone_station.async_preset_image("T8170P2000054321", 1, settle=0.1)
    )
    await asyncio.sleep(0.05)

    assert standalone_station.is_capturing("T8170P2000054321")

    busy_events = [e for e in events if isinstance(e, CameraBusyChanged)]
    assert busy_events
    assert busy_events[-1].busy is True

    img = await img_task
    assert isinstance(img, CameraImage)
    assert img.source == ImageSource.LIVE
    assert img.preset == 1
    assert img.content_type == "video/hevc"
    assert not standalone_station.is_capturing("T8170P2000054321")

    assert fake.preset_gotos == [1]

    busy_events = [e for e in events if isinstance(e, CameraBusyChanged)]
    assert busy_events[-1].busy is False


async def test_async_preset_image_busy_errors(
    standalone_station: Station, fake: FakeStation
) -> None:
    img_task = asyncio.create_task(
        standalone_station.async_preset_image("T8170P2000054321", 1, settle=0.3)
    )
    await asyncio.sleep(0.05)

    with pytest.raises(DeviceBusyError):
        await standalone_station.async_preset_image("T8170P2000054321", 2)

    img_task2 = asyncio.create_task(
        standalone_station.async_preset_image("T8170P2000054321", 1, settle=0.3)
    )
    img1 = await img_task
    img2 = await img_task2
    assert img1 is img2

    img_task3 = asyncio.create_task(
        standalone_station.async_preset_image("T8170P2000054321", 1, settle=0.3)
    )
    await asyncio.sleep(0.05)
    with pytest.raises(DeviceBusyError):
        await standalone_station.async_camera_image("T8170P2000054321", source=ImageSource.LIVE)

    await img_task3


async def test_async_preset_image_unsupported(station: Station, fake: FakeStation) -> None:
    with pytest.raises(UnsupportedError):
        await station.async_preset_image(SYNTHETIC.camera_sn, 1)


async def test_async_preset_image_disabled_slot(
    standalone_station: Station, fake: FakeStation
) -> None:
    await standalone_station.async_refresh_presets("T8170P2000054321")
    with pytest.raises(UnsupportedError):
        await standalone_station.async_preset_image("T8170P2000054321", 5)

    assert fake.preset_gotos == []


async def test_async_preset_image_timeout(
    standalone_station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:

    monkeypatch.setattr(session_mod, "MEDIA_PING_INTERVAL", 9999)
    monkeypatch.setattr(session_mod, "MEDIA_IDLE_TIMEOUT", 0.1)
    monkeypatch.setattr(station_mod, "PRESET_STREAM_IDLE_SECONDS", 0.1)
    fake.live_ends_unpinged_after = 0.05

    with pytest.raises(DeviceTimeoutError):
        await standalone_station.async_preset_image("T8170P2000054321", 1, settle=0.5)


async def test_a_preset_image_stream_may_idle_the_patched_stream_idle(
    standalone_station: Station, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A preset image's live open may stay quiet ``PRESET_STREAM_IDLE_SECONDS`` as patched
    when called (``settle`` when longer)."""
    monkeypatch.setattr(station_mod, "PRESET_STREAM_IDLE_SECONDS", 0.75)
    opened = standalone_station._session_live
    idles: list[object] = []

    async def spy(channel: int, **kwargs: Any) -> MediaStream:
        idles.append(kwargs.get("idle_timeout"))
        return await opened(channel, **kwargs)

    monkeypatch.setattr(standalone_station, "_session_live", spy)
    await standalone_station.async_preset_image("T8170P2000054321", 1, settle=0.05)
    assert idles == [0.75]


def test_a_preset_image_stream_ends_sooner_than_a_live_view() -> None:
    """A preset image's stream outlasts the settle and a live view's wait, and ends before
    a live view's idle end."""
    idle = station_mod.PRESET_STREAM_IDLE_SECONDS
    assert idle == 12.0
    assert idle > station_mod.PRESET_SETTLE_SECONDS
    assert session_mod.MEDIA_LIVE_WAIT < idle < session_mod.MEDIA_LIVE_IDLE_TIMEOUT


async def test_presets_refresh_and_cache(standalone_station: Station, fake: FakeStation) -> None:

    cache = SessionCache(MemoryStore(), "test@example.com")
    standalone_station._cache = cache

    assert standalone_station.presets("T8170P2000054321") is None
    events: list[Event] = []
    standalone_station.subscribe(events.append)

    presets_list = await standalone_station.async_refresh_presets("T8170P2000054321")
    assert len(presets_list) == 10
    assert standalone_station.presets("T8170P2000054321") == presets_list

    preset_events = [e for e in events if isinstance(e, PresetsChanged)]
    assert len(preset_events) == 1

    await standalone_station.async_refresh_presets("T8170P2000054321")
    preset_events = [e for e in events if isinstance(e, PresetsChanged)]
    assert len(preset_events) == 1

    device2 = CloudDevice(
        device_sn="T8170P2000054321",
        device_type=18,
        name="PTZ",
        p2p_did=SYNTHETIC.did,
        station_sn="T8170P2000054321",
    )
    station2 = Station(device2, standalone_station.session, cache=cache)
    await station2.async_update()

    assert station2.presets("T8170P2000054321") == presets_list


async def test_pan_tilt_sends_direction(standalone_station: Station, fake: FakeStation) -> None:
    await standalone_station.async_pan_tilt("T8170P2000054321", PanTilt.LEFT, settle=0)
    await standalone_station.async_pan_tilt("T8170P2000054321", PanTilt.UP, settle=0)

    assert fake.pan_tilts == [PanTilt.LEFT, PanTilt.UP]
    body = next(b for b in fake.doorbell_payloads if b.get("commandType") == 6030)
    step = pan_tilt(PanTilt.LEFT)
    assert body["data"] == step.params


async def test_a_t8410_pan_tilt_applies_its_handler_variant(
    t8410_station: Station, fake: FakeStation
) -> None:
    await t8410_station.async_pan_tilt(_T8410_SN, PanTilt.RIGHT, settle=0)

    assert fake.pan_tilts == [PanTilt.RIGHT]
    body = next(b for b in fake.doorbell_payloads if b.get("commandType") == 6030)
    step = pan_tilt(PanTilt.RIGHT, zoom_ivalue=False)
    assert body["data"] == step.params


async def _live_open_body(station: Station, fake: FakeStation) -> dict[str, Any]:
    stream = await station.async_open_live(station.serial)
    async with stream:
        await anext(aiter(stream))
    (body,) = [b["data"] for b in fake.doorbell_payloads if b.get("commandType") == 1000]
    assert fake.live_opens == [0]
    data: dict[str, Any] = body
    return data


async def test_a_t8410_live_open_applies_its_handler_variant(
    t8410_station: Station, fake: FakeStation
) -> None:
    body = await _live_open_body(t8410_station, fake)
    assert live_open("T8410", ConnectType.SINGLE) is LiveOpen.SINGLE_NO_EXT
    assert "extValue" not in body


async def test_a_t8170_live_open_applies_its_handler_variant(
    standalone_station: Station, fake: FakeStation
) -> None:
    body = await _live_open_body(standalone_station, fake)
    assert live_open("T8170", ConnectType.SINGLE) is LiveOpen.SINGLE
    assert body["extValue"] == 1000


async def test_a_standalone_product_whose_handler_sends_the_station_open_gets_it(
    fake: FakeStation,
) -> None:
    # The T8213 handler opens live with the 1350/1003 command object even standalone.
    station = await _standalone(fake, "T8213P2000054321")
    try:
        assert live_open("T8213", ConnectType.SINGLE) is LiveOpen.STATION
        async with await station.async_open_live(station.serial) as stream:
            await anext(aiter(stream))
        (payload,) = fake.live_open_payloads
        assert payload["chn_list"] == []
        assert "extValue" not in payload
        assert not [b for b in fake.doorbell_payloads if b.get("commandType") == 1000]
        async with asyncio.timeout(3):
            while fake.bare_stops == 0:
                await asyncio.sleep(0.02)
        assert fake.bare_stop_frames == [(0, bytes(4))]
    finally:
        await station.async_close()


@pytest.mark.parametrize(
    ("serial", "mode", "value5"),
    [("T8420P2000054321", LiveOpen.STATION_V5, 5), ("T8213P2000054321", LiveOpen.STATION, 0)],
)
async def test_a_standalone_station_open_sends_its_handlers_mvalue5(
    fake: FakeStation, serial: str, mode: LiveOpen, value5: int
) -> None:
    station = await _standalone(fake, serial)
    try:
        assert live_open(serial[:5], ConnectType.SINGLE) is mode
        assert station.live_support(serial).support is Support.DECLARED
        assert ImageSource.LIVE in station.image_sources(serial)
        async with await station.async_open_live(serial) as stream:
            await anext(aiter(stream))
        (command,) = fake.live_open_commands
        assert (command["cmd"], command["mValue3"], command["mValue5"]) == (1003, 1003, value5)
        assert command["mValueStrSub"] == SYNTHETIC.account_id
    finally:
        await station.async_close()


async def test_a_camera_whose_handler_sends_mvalue5_gets_it_behind_a_homebase(
    station: Station, fake: FakeStation
) -> None:
    camera = dataclasses.replace(CAMERA, device_sn="T8420P2000067890")
    hub = Station(station.device, station.session, sub_devices=[camera])
    assert hub.live_support(camera.device_sn).support is Support.DECLARED
    assert ImageSource.LIVE in hub.image_sources(camera.device_sn)
    async with await hub.async_open_live(camera.device_sn) as stream:
        await anext(aiter(stream))
    (command,) = fake.live_open_commands
    assert command["mValue5"] == 5
    assert fake.live_open_payloads[0]["chn_list"]  # the HomeBase 3 fields as for STATION
    async with asyncio.timeout(3):
        while not fake.stop_commands:
            await asyncio.sleep(0.02)
    (stop,) = fake.stop_commands
    assert stop["cmd"] == 1004
    assert "mValue5" not in stop, "the handler's close carries no mValue5"


@pytest.mark.parametrize("channel", [0, 3])
async def test_a_standalone_bare_1003_device_opens_and_stops_live(
    fake: FakeStation, channel: int
) -> None:
    serial = "T8203P1000054321"
    station = await _standalone(fake, serial, channel=channel)
    try:
        assert live_open("T8203", ConnectType.SINGLE) is LiveOpen.BARE
        assert station.live_support(serial).support is Support.DECLARED
        assert ImageSource.LIVE in station.image_sources(serial)
        async with await station.async_open_live(serial) as stream:
            await anext(aiter(stream))
        ((subheader, body),) = fake.bare_live_opens
        assert (subheader[2], subheader[4]) == (channel, LIVE_OPEN_SUBHEADER_FLAG)
        assert body[:4] == bytes(4)  # channel 0 on its own session, whatever its listed one
        assert len(body) == 4 + BARE_OPEN_KEY_LEN + 1
        assert body[-1] == 0
        assert fake.live_open_payloads == []
        async with asyncio.timeout(3):
            while not fake.bare_stops:
                await asyncio.sleep(0.02)
        assert fake.bare_stop_frames == [(channel, bytes(4))]
    finally:
        await station.async_close()


async def test_a_standalone_bare_1003_open_is_not_held_by_a_wake_backoff(fake: FakeStation) -> None:
    # a standalone device is its own station: no station wakes it
    serial = "T8203P1000054321"
    station = await _standalone(fake, serial)
    try:
        station.session._wake_backoff.failures[0] = (1, time.monotonic() + 60, -204)
        async with await station.async_open_live(serial) as stream:
            await anext(aiter(stream))
        assert len(fake.bare_live_opens) == 1
    finally:
        await station.async_close()


async def test_a_camera_whose_handler_open_is_not_implemented_is_refused_before_sending(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    # the T8530 handler sends its bare open behind a HomeBase 1, with a stop the table lacks here
    monkeypatch.setattr(live_open_module, "_STOPS", {})
    hb1_sn = "T8001" + SYNTHETIC.station_sn[5:]
    lock = dataclasses.replace(CAMERA, device_sn="T8530P2000067890", station_sn=hb1_sn)
    hub_device = dataclasses.replace(station.device, device_sn=hb1_sn)
    hub = Station(hub_device, station.session, sub_devices=[lock])
    assert live_open("T8530", ConnectType.HB1) is LiveOpen.BARE
    with pytest.raises(UnsupportedError, match="T8530 live stream behind a HB1 station"):
        await hub.async_open_live(lock.device_sn)
    assert fake.live_opens == []
    assert hub.live_support(lock.device_sn).support is Support.UNKNOWN


_LENS_LIST = '[{"type":1,"id":0},{"type":1,"id":1}]'


def _two_lens_camera(lens_list: str | None = _LENS_LIST) -> CloudDevice:
    params = [] if lens_list is None else [{"param_type": 9240, "param_value": lens_list}]
    return dataclasses.replace(
        CAMERA, device_sn="T8172P2000067890", channel=3, raw={"params": params}
    )


def _entry(index: int, sensor: int) -> dict[str, int]:
    return {"cameraType": 0, "chn": 3, "index": index, "sensor": sensor}


@pytest.mark.parametrize(
    ("lens_list", "lens_view", "expected"),
    [
        (_LENS_LIST, None, (5, [_entry(0, 0), _entry(1, 1)], 0)),
        (_LENS_LIST, LensView.SUB, (1, [_entry(0, 1)], 1)),
        (_LENS_LIST, LensView.PIP, (7, [_entry(0, 0), _entry(1, 1)], 0)),
        (None, None, (1, [_entry(0, 0)], 0)),
        ("[]", LensView.STACKED, (5, [_entry(0, 0)], 0)),
    ],
)
async def test_a_two_lens_camera_behind_a_homebase_3_gets_the_multi_camera_open_for_its_view(
    station: Station,
    fake: FakeStation,
    lens_list: str | None,
    lens_view: LensView | None,
    expected: tuple[int, list[dict[str, int]], int],
) -> None:
    """``expected``: stitch mode, channel list, camera type."""
    camera = _two_lens_camera(lens_list)
    hub = Station(station.device, station.session, sub_devices=[camera])
    assert not hub.app_uses_webrtc(camera.device_sn)
    assert hub.live_support(camera.device_sn).support is Support.DECLARED
    async with await hub.async_open_live(camera.device_sn, lens_view=lens_view) as stream:
        await anext(aiter(stream))
    (payload,) = fake.live_open_payloads
    assert (payload["stitch_mode"], payload["chn_list"], payload["camera_type"]) == expected
    assert "view_mode" not in payload  # a T8172's player adds none
    assert fake.live_opens == [3]
    assert fake.doorbell_payloads == []
    async with asyncio.timeout(3):
        while 1004 not in [o.get("cmd") for o in fake.received]:
            await asyncio.sleep(0.02)
    assert fake.bare_stops == 0


async def test_a_plain_multi_camera_product_names_no_camera_type_for_the_moving_lens(
    station: Station, fake: FakeStation
) -> None:
    # A T8215 behind a HomeBase 3 below the firmware its WebRTC route starts at.
    camera = dataclasses.replace(_two_lens_camera(), device_sn="T8215P2000067890")
    hub_device = dataclasses.replace(station.device, main_sw_version="3.7.0.0")
    hub = Station(hub_device, station.session, sub_devices=[camera])
    assert not hub.app_uses_webrtc(camera.device_sn)
    async with await hub.async_open_live(camera.device_sn, lens_view=LensView.SUB) as stream:
        await anext(aiter(stream))
    (payload,) = fake.live_open_payloads
    assert (payload["stitch_mode"], payload["chn_list"]) == (1, [_entry(0, 1)])
    assert payload["camera_type"] == 0
    assert payload["view_mode"] == -1  # the player's default view mode
    async with asyncio.timeout(3):
        while fake.bare_stops == 0:
            await asyncio.sleep(0.02)
    assert fake.bare_stop_frames == [(3, (3).to_bytes(4, "little"))]


async def test_a_t8217_behind_a_homebase_3_gets_the_multi_camera_open_with_its_view_mode(
    station: Station, fake: FakeStation
) -> None:
    # Below the firmware its WebRTC route starts at; its handler's open names a view mode.
    camera = dataclasses.replace(_two_lens_camera(None), device_sn="T8217P2000067890")
    hub_device = dataclasses.replace(station.device, main_sw_version="3.7.0.0")
    hub = Station(hub_device, station.session, sub_devices=[camera])
    assert not hub.app_uses_webrtc(camera.device_sn)
    assert hub.live_support(camera.device_sn).support is Support.DECLARED
    async with await hub.async_open_live(camera.device_sn) as stream:
        await anext(aiter(stream))
    (payload,) = fake.live_open_payloads
    assert (payload["stitch_mode"], payload["chn_list"], payload["view_mode"]) == (
        1,
        [_entry(0, 0)],
        -1,
    )
    assert fake.live_opens == [3]
    async with asyncio.timeout(3):
        while fake.bare_stops == 0:
            await asyncio.sleep(0.02)
    assert fake.bare_stop_frames == [(3, (3).to_bytes(4, "little"))]


async def test_a_standalone_multi_camera_product_gets_the_open_without_a_view(
    fake: FakeStation,
) -> None:
    # A T8532 on its own below the firmware its WebRTC route starts at.
    station = await _standalone(fake, "T8532P2000054321")
    try:
        assert not station.app_uses_webrtc(station.serial)
        async with await station.async_open_live(
            station.serial, lens_view=LensView.STACKED
        ) as stream:
            await anext(aiter(stream))
        (payload,) = fake.live_open_payloads
        assert (payload["stitch_mode"], payload["chn_list"]) == (1, [])
        assert "extValue" not in payload
        assert station.stats().lens_lists_by_channel == {}  # no layout sent
        assert not fake.doorbell_payloads
        async with asyncio.timeout(3):
            while fake.bare_stops == 0:
                await asyncio.sleep(0.02)
        assert fake.bare_stop_frames == [(0, bytes(4))]
    finally:
        await station.async_close()


def test_a_standalone_device_lists_its_own_lenses(station: Station) -> None:
    device = dataclasses.replace(
        station.device, raw={"params": [{"param_type": 9240, "param_value": _LENS_LIST}]}
    )
    assert Station(device, station.session).lenses(device.device_sn) == (Lens(1, 0), Lens(1, 1))


def test_a_camera_lists_its_lenses_from_the_cloud_parameters(station: Station) -> None:
    camera = _two_lens_camera()
    hub = Station(station.device, station.session, sub_devices=[camera])
    assert hub.lenses(camera.device_sn) == (Lens(1, 0), Lens(1, 1))
    assert (
        Station(station.device, station.session, sub_devices=[_two_lens_camera(None)]).lenses(
            camera.device_sn
        )
        == ()
    )
    assert hub.lenses("T9999P2000067890") == ()


@pytest.mark.parametrize("serial", ["T8172P2000067890", "T85M1P2000067890"])
@pytest.mark.parametrize("read_before", [True, False])
async def test_a_camera_whose_station_reports_its_lens_list_opens_every_lens_stacked(
    station: Station,
    fake: FakeStation,
    caplog: pytest.LogCaptureFixture,
    serial: str,
    read_before: bool,
) -> None:
    """A lens list only the station reports gives the app's default view; an open
    before any read of the camera's block reads the station's parameters first."""
    fake.params[3] = {LENS_LIST_PARAM: _LENS_LIST}
    camera = dataclasses.replace(_two_lens_camera(None), device_sn=serial)
    hub = Station(station.device, station.session, sub_devices=[camera])
    if read_before:
        await hub.async_update()
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.station"):
        async with await hub.async_open_live(camera.device_sn) as stream:
            await anext(aiter(stream))
    (payload,) = fake.live_open_payloads
    assert (payload["stitch_mode"], payload["chn_list"]) == (5, [_entry(0, 0), _entry(1, 1)])
    assert "channel 3 view stacked, lens list station (2)" in caplog.text


@pytest.mark.parametrize(
    ("reported", "cloud", "expected", "source"),
    [
        (_LENS_LIST, None, (Lens(1, 0), Lens(1, 1)), LensSource.STATION),
        (None, _LENS_LIST, (Lens(1, 0), Lens(1, 1)), LensSource.CLOUD),
        ('[{"type":2,"id":1}]', _LENS_LIST, (Lens(2, 1),), LensSource.STATION),
        ("[]", _LENS_LIST, (), LensSource.STATION),
        ('[{"type":"x"}]', _LENS_LIST, (), LensSource.STATION),
        (None, None, (), LensSource.NONE),
    ],
)
async def test_a_cameras_lens_list_is_the_stations_value_before_the_clouds(
    station: Station,
    fake: FakeStation,
    *,
    reported: str | None,
    cloud: str | None,
    expected: tuple[Lens, ...],
    source: LensSource,
) -> None:
    if reported is not None:
        fake.params[3] = {LENS_LIST_PARAM: reported}
    camera = _two_lens_camera(cloud)
    hub = Station(station.device, station.session, sub_devices=[CAMERA, camera])
    await hub.async_update()
    assert hub.lenses(camera.device_sn) == expected
    # Only devices whose live open carries a layout are listed.
    assert hub.stats().lens_lists_by_channel == {
        "3": LensReport(count=len(expected), source=source)
    }


@pytest.mark.parametrize(("held", "expected"), [("[]", ()), ('[{"type":2,"id":1}]', (Lens(2, 1),))])
def test_a_lens_list_the_session_holds_from_the_cloud_comes_before_the_devices_copy(
    station: Station, held: str, expected: tuple[Lens, ...]
) -> None:
    camera = _two_lens_camera()
    hub = Station(station.device, station.session, sub_devices=[camera])
    station.session.ingest_cloud_params(3, [(LENS_LIST_PARAM, held, None)])
    assert hub.lenses(camera.device_sn) == expected
    assert hub.stats().lens_lists_by_channel == {
        "3": LensReport(count=len(expected), source=LensSource.CLOUD)
    }


def test_the_lens_lists_are_listed_by_channel_for_cameras_sent_a_layout(
    station: Station,
) -> None:
    cameras = [
        dataclasses.replace(_two_lens_camera(), device_sn="T85M1P2000067891", channel=12),
        dataclasses.replace(_two_lens_camera(), channel=2),
        dataclasses.replace(CAMERA, channel=4),
    ]
    hub = Station(station.device, station.session, sub_devices=cameras)
    assert list(hub.stats().lens_lists_by_channel) == ["2", "12"]


async def _open_once(hub: Station, device_sn: str) -> None:
    async with await hub.async_open_live(device_sn) as stream:
        await anext(aiter(stream))


async def test_an_unanswered_parameter_read_before_a_multi_camera_open_is_not_repeated(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The open waits :data:`LENS_READ_TIMEOUT`, not the parameter query's own timeout,
    and goes ahead with the cloud's list; the link counts as read."""
    monkeypatch.setattr(station_mod, "LENS_READ_TIMEOUT", 0.3)
    fake.answer_params = False
    camera = _two_lens_camera(None)
    hub = Station(station.device, station.session, sub_devices=[camera])
    await station.session.async_connect()
    started = time.monotonic()
    await _open_once(hub, camera.device_sn)
    assert time.monotonic() - started < session_module.PARAM_QUERY_TIMEOUT / 2
    assert fake.param_queries == 1
    await _open_once(hub, camera.device_sn)
    assert fake.param_queries == 1
    assert [p["stitch_mode"] for p in fake.live_open_payloads] == [1, 1]
    assert hub.stats().lens_lists_by_channel == {"3": LensReport(count=0, source=LensSource.NONE)}


@pytest.mark.parametrize("failing", ["async_connect", "async_get_params"])
async def test_a_parameter_read_that_does_not_reach_the_station_is_repeated_on_the_next_open(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch, failing: str
) -> None:
    """A read whose connect fails, or that fails on a link that stays up, counts for no
    connection."""
    fake.params[3] = {LENS_LIST_PARAM: _LENS_LIST}
    camera = _two_lens_camera(None)
    hub = Station(station.device, station.session, sub_devices=[camera])
    if failing == "async_get_params":
        await station.session.async_connect()
    call = getattr(station.session, failing)
    calls = 0

    async def unreachable_once(**kwargs: Any) -> object:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise StationUnreachableError("no reply")
        return await call(**kwargs)

    monkeypatch.setattr(station.session, failing, unreachable_once)
    await _open_once(hub, camera.device_sn)
    assert fake.param_queries == 0
    await _open_once(hub, camera.device_sn)
    assert fake.param_queries == 1
    assert [p["stitch_mode"] for p in fake.live_open_payloads] == [1, 5]


async def test_a_cancelled_parameter_read_is_repeated_on_the_next_open(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(station_mod, "LENS_READ_TIMEOUT", 30.0)
    fake.answer_params = False
    fake.params[3] = {LENS_LIST_PARAM: _LENS_LIST}
    camera = _two_lens_camera(None)
    hub = Station(station.device, station.session, sub_devices=[camera])
    await station.session.async_connect()
    opening = asyncio.create_task(_open_once(hub, camera.device_sn))
    async with asyncio.timeout(3):
        while fake.param_queries == 0:
            await asyncio.sleep(0.01)
    opening.cancel()
    with pytest.raises(asyncio.CancelledError):
        await opening
    fake.answer_params = True
    await _open_once(hub, camera.device_sn)
    assert fake.param_queries >= 2
    (payload,) = fake.live_open_payloads
    assert payload["stitch_mode"] == 5


async def test_concurrent_multi_camera_opens_share_one_parameter_read(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.params[3] = {LENS_LIST_PARAM: _LENS_LIST}
    camera = _two_lens_camera(None)
    hub = Station(station.device, station.session, sub_devices=[camera])
    views: list[LensView] = []

    async def record_open(channel: int, **kwargs: Any) -> SimpleNamespace:
        views.append(kwargs["live_view"].view)
        return SimpleNamespace(closed=False)

    monkeypatch.setattr(station.session, "async_open_live", record_open)
    await asyncio.gather(*(hub.async_open_live(camera.device_sn) for _ in range(2)))
    assert fake.param_queries == 1
    assert views == [LensView.STACKED, LensView.STACKED]


async def test_an_unexpected_error_of_the_parameter_read_fails_the_open(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken_read(**kwargs: Any) -> None:
        raise RuntimeError("bug")

    camera = _two_lens_camera()
    hub = Station(station.device, station.session, sub_devices=[camera])
    monkeypatch.setattr(station.session, "async_get_params", broken_read)
    with pytest.raises(RuntimeError, match="bug"):
        await hub.async_open_live(camera.device_sn)
    assert fake.live_open_payloads == []


async def test_a_held_block_is_not_read_again_before_a_multi_camera_open(
    station: Station, fake: FakeStation
) -> None:
    fake.params[3] = {LENS_LIST_PARAM: _LENS_LIST}
    camera = _two_lens_camera(None)
    hub = Station(station.device, station.session, sub_devices=[camera])
    await hub.async_update()
    before = fake.param_queries
    await _open_once(hub, camera.device_sn)
    assert fake.param_queries == before


async def test_a_channel_the_station_reports_no_block_for_is_read_once_per_connection(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 0.1)
    camera = _two_lens_camera(None)
    hub = Station(station.device, station.session, sub_devices=[camera])
    await _open_once(hub, camera.device_sn)
    assert fake.param_queries == 1
    await _open_once(hub, camera.device_sn)
    assert fake.param_queries == 1
    # A new link, up before the open, and a link down at the open: each reads again.
    station.session._teardown("dropped")
    await station.session.async_connect()
    await _open_once(hub, camera.device_sn)
    assert fake.param_queries == 2
    station.session._teardown("dropped")
    await _open_once(hub, camera.device_sn)
    assert fake.param_queries == 3


async def test_a_multi_camera_open_behind_a_homebase_2_reads_no_parameters(
    fake: FakeStation,
) -> None:
    camera = _two_lens_camera(None)
    base = await _station_of_model(fake, "T8010P2000054321", "3.4.2.6h")
    hub = Station(base.device, base.session, sub_devices=[camera])
    try:
        assert hub._live_open_of(camera.device_sn) in NVR_OPENS
        await _open_once(hub, camera.device_sn)
        assert fake.live_opens == [3]
        assert fake.param_queries == 0
        assert hub.stats().lens_lists_by_channel == {}
    finally:
        await hub.async_close()


async def test_no_parameter_read_before_an_open_the_camera_wake_backs_off(
    station: Station, fake: FakeStation
) -> None:
    camera = _two_lens_camera(None)
    hub = Station(station.device, station.session, sub_devices=[camera])
    station.session._wake_backoff.failures[3] = (1, time.monotonic() + 60, -1)
    with pytest.raises(CameraWakeError):
        await hub.async_open_live(camera.device_sn)
    assert fake.param_queries == 0


async def test_the_lens_view_changes_nothing_for_a_camera_with_the_station_open(
    station: Station, fake: FakeStation
) -> None:
    async with await station.async_open_live(CAMERA.device_sn, lens_view=LensView.PIP) as stream:
        await anext(aiter(stream))
    (payload,) = fake.live_open_payloads
    assert payload["stitch_mode"] == 1


@pytest.mark.parametrize(
    ("serial", "bare_stop"), [("T8600P2000067890", False), ("T8440P2000067890", True)]
)
async def test_a_wifi_camera_behind_a_homebase_3_gets_its_handlers_1700_open_and_stop(
    station: Station, fake: FakeStation, serial: str, bare_stop: bool
) -> None:
    camera = dataclasses.replace(CAMERA, device_sn=serial, channel=3)
    hub = Station(station.device, station.session, sub_devices=[camera])
    async with await hub.async_open_live(camera.device_sn) as stream:
        await anext(aiter(stream))
    (body,) = fake.doorbell_payloads
    assert body["data"]["mChannel"] == 3
    assert "extValue" not in body["data"]
    assert fake.doorbell_subheaders[0][2] == 3
    assert fake.live_open_payloads == []
    async with asyncio.timeout(3):
        while not fake.bare_stops and 1004 not in [o.get("cmd") for o in fake.received]:
            await asyncio.sleep(0.02)
    assert fake.bare_stop_frames == ([(3, (3).to_bytes(4, "little"))] if bare_stop else [])


async def test_a_wifi_camera_behind_a_homebase_mini_gets_its_handlers_1700_open_and_stop() -> None:
    fake = FakeStation(serial="T8025P2000012345")
    await fake.start()

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(fake.serial, credentials, host="127.0.0.1", port=fake.discovery_port)
    mini = dataclasses.replace(
        STATION, device_sn=fake.serial, station_sn=fake.serial, main_sw_version="4.0.0.0"
    )
    camera = dataclasses.replace(
        CAMERA, device_sn="T8400P2000067890", station_sn=fake.serial, channel=3
    )
    hub = Station(mini, session, sub_devices=[camera])
    try:
        async with await hub.async_open_live(camera.device_sn) as stream:
            await anext(aiter(stream))
        (body,) = fake.doorbell_payloads
        assert body["data"]["mChannel"] == 3
        assert "extValue" not in body["data"]
        assert fake.doorbell_subheaders[0][2] == 3
        async with asyncio.timeout(3):
            while 1004 not in [o.get("cmd") for o in fake.received]:
                await asyncio.sleep(0.02)
        assert fake.bare_stops == 0
    finally:
        await hub.async_close()
        fake.stop()


async def test_a_camera_with_the_station_open_gets_its_handlers_stop_behind_a_homebase_3(
    station: Station, fake: FakeStation
) -> None:
    camera = dataclasses.replace(CAMERA, device_sn="T8203P2000067890", channel=3)
    hub = Station(station.device, station.session, sub_devices=[camera])
    async with await hub.async_open_live(camera.device_sn) as stream:
        await anext(aiter(stream))
    assert fake.live_opens == [3]
    assert fake.doorbell_payloads == []
    async with asyncio.timeout(3):
        while not fake.bare_stops:
            await asyncio.sleep(0.02)
    assert fake.bare_stop_frames == [(3, (3).to_bytes(4, "little"))]
    assert 1004 not in [o.get("cmd") for o in fake.received]


@pytest.mark.parametrize("firmware", ["3.8.7.4", "3.8.8.0"])
async def test_a_t8224_behind_a_homebase_3_is_refused_as_the_app_streams_it_over_webrtc(
    station: Station, fake: FakeStation, firmware: str
) -> None:
    """Grade and refusal are one decision: ``UNKNOWN`` with the refusal's own reason."""
    t8224 = dataclasses.replace(CAMERA, device_sn="T8224P2000067890", channel=3)
    hub_device = dataclasses.replace(station.device, main_sw_version=firmware)
    hub = Station(hub_device, station.session, sub_devices=[t8224])
    evidence = hub.live_support(t8224.device_sn)
    assert evidence.support is Support.UNKNOWN
    with pytest.raises(UnsupportedError, match="T8224 behind a HB3 station over WebRTC") as err:
        await hub.async_open_live(t8224.device_sn)
    assert str(err.value) == evidence.source
    assert fake.doorbell_payloads == []
    assert fake.live_opens == []
    assert ImageSource.LIVE not in hub.image_sources(t8224.device_sn)


def test_routing_leaves_the_reason_of_a_camera_without_pan_tilt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A routed camera whose thing description has no pan/tilt keeps the reason it has
    none; a grade above ``UNKNOWN`` from any source (here a profile entry for a model
    without recorded handler actions) becomes ``UNKNOWN`` with the route."""
    serial = "T8224P2000067890"
    hub = _routed_hub("T8030", "3.8.8.0", serial)
    assert hub.app_uses_webrtc(serial)
    presets = hub.ptz_support(serial, Capability.PTZ_PRESETS)
    assert presets.support is Support.UNKNOWN
    assert "WebRTC" not in presets.source
    monkeypatch.setattr(
        hub._ptz, "_handler_grade", lambda *_: Evidence(Support.VERIFIED, "profile")
    )
    assert hub.ptz_support(serial, Capability.PTZ_PRESETS) == Evidence(
        Support.UNKNOWN,
        "the eufy app sends query_preset_positions and set_ptz_cruise_preview to a T8224 "
        "behind a HB3 station over WebRTC, which this library does not implement",
    )


@pytest.mark.parametrize("firmware", ["4.2.0.0", None])
async def test_a_t8224_behind_a_homebase_3_outside_the_apps_webrtc_window_gets_its_open(
    station: Station, fake: FakeStation, firmware: str | None
) -> None:
    t8224 = dataclasses.replace(CAMERA, device_sn="T8224P2000067890", channel=3)
    hub_device = dataclasses.replace(station.device, main_sw_version=firmware)
    hub = Station(hub_device, station.session, sub_devices=[t8224])
    assert hub.live_support(t8224.device_sn).support is Support.DECLARED
    assert ImageSource.LIVE in hub.image_sources(t8224.device_sn)
    async with await hub.async_open_live(t8224.device_sn) as stream:
        await anext(aiter(stream))
    (body,) = fake.doorbell_payloads
    assert body["data"]["mChannel"] == 3
    assert body["data"]["extValue"] == 1000


_ROUTED_T8170 = "T8170P1000054321"
"""A T8170 whose serial passes the eufy app's WebRTC serial condition (from 3.4.0.0)."""


@pytest.mark.parametrize(("firmware", "routed"), [("3.3.9.9", False), ("3.4.0.0", True)])
async def test_a_standalone_t8170s_live_grade_and_open_follow_its_route(
    fake: FakeStation, firmware: str, routed: bool
) -> None:
    """Below 3.4.0.0 the app reaches it over P2P: the profile's grade and the open. From
    3.4.0.0 over WebRTC: ``UNKNOWN`` with the refusal's own reason, nothing sent."""
    station = await _standalone(fake, _ROUTED_T8170, firmware=firmware)
    try:
        assert station.app_uses_webrtc(_ROUTED_T8170) is routed
        evidence = station.live_support(_ROUTED_T8170)
        if routed:
            assert evidence.support is Support.UNKNOWN
            assert evidence.source == (
                "the eufy app streams a T8170 on its own over WebRTC, which this library "
                "does not implement"
            )
            with pytest.raises(UnsupportedError) as err:
                await station.async_open_live(_ROUTED_T8170)
            assert str(err.value) == evidence.source
            assert fake.doorbell_payloads == []
            assert ImageSource.LIVE not in station.image_sources(_ROUTED_T8170)
        else:
            assert evidence.support is Support.VERIFIED
            assert ImageSource.LIVE in station.image_sources(_ROUTED_T8170)
            async with await station.async_open_live(_ROUTED_T8170) as stream:
                await anext(aiter(stream))
            assert [b["commandType"] for b in fake.doorbell_payloads] == [1000]
    finally:
        await station.async_close()


async def test_a_refused_live_image_holds_no_capture(fake: FakeStation) -> None:
    """A live image the library cannot open raises before the capture starts: no busy
    report for a capture that never ran."""
    station = await _standalone(fake, _ROUTED_T8170, firmware="3.4.0.0")
    events: list[Event] = []
    station.subscribe(events.append)
    try:
        with pytest.raises(UnsupportedError, match="over WebRTC"):
            await station.async_camera_image(_ROUTED_T8170, ImageSource.LIVE)
        assert not [e for e in events if isinstance(e, CameraBusyChanged)]
        assert fake.doorbell_payloads == []
    finally:
        await station.async_close()


def _routed_hub(station_code: str, firmware: str, child: str, channel: int = 3) -> Station:
    """An unconnected ``station_code`` station listed with ``firmware``, ``child`` on
    ``channel``."""
    hub = _unconnected_station(host=None, local_ip=None, local_port=0)
    hub_sn = f"{station_code}P2000012345"
    device = dataclasses.replace(
        hub.device, device_sn=hub_sn, station_sn=hub_sn, main_sw_version=firmware
    )
    camera = dataclasses.replace(
        CAMERA, device_sn=child, station_sn=hub_sn, channel=channel, main_sw_version="9.0.0.0"
    )
    return Station(device, hub.session, sub_devices=[camera])


@pytest.mark.parametrize(
    ("hub_code", "child", "stop"),
    [
        ("T8025", "T8160P2000067890", LiveStop.STATION),
        ("T8010", "T8160P2000067890", LiveStop.BARE),
        ("T8030", "T8203P2000067890", LiveStop.BARE),
        ("T8025", "T8203P2000067890", LiveStop.BARE),
    ],
)
async def test_a_station_open_gets_the_stop_its_handler_sends_behind_that_station(
    monkeypatch: pytest.MonkeyPatch, hub_code: str, child: str, stop: LiveStop
) -> None:
    hub = _routed_hub(hub_code, "9.0.0.0", child)
    opened: list[dict[str, Any]] = []

    async def open_live(channel: int, **kwargs: Any) -> Any:
        opened.append({"channel": channel, **kwargs})
        raise UnsupportedError("stub")

    monkeypatch.setattr(hub.session, "async_open_live", open_live)
    with pytest.raises(UnsupportedError):
        await hub.async_open_live(child)
    (call,) = opened
    assert call["live_open"] is LiveOpen.STATION
    assert call["live_stop"] is stop


@pytest.mark.parametrize(
    ("firmware", "routed"), [("3.8.0.0", False), ("3.8.5.1", True), ("3.8.8.0", True)]
)
def test_pan_tilt_of_a_camera_the_app_reaches_over_webrtc_is_unknown(
    firmware: str, routed: bool
) -> None:
    """A T8L60 behind a HomeBase 3 is routed by the station's sub-device list from
    3.8.5.1 on: every pan/tilt capability is then ``UNKNOWN`` with the route as the reason,
    and the methods refuse before sending. A capability its thing description lacks keeps
    that reason."""
    serial = "T8L60P2000067890"
    hub = _routed_hub("T8030", firmware, serial)
    assert hub.app_uses_webrtc(serial) is routed
    control = hub.ptz_support(serial, Capability.PTZ_CONTROL)
    presets = hub.ptz_support(serial, Capability.PTZ_PRESETS)
    zoom = hub.ptz_support(serial, Capability.PTZ_ZOOM)
    assert zoom == Evidence(
        Support.UNKNOWN, "the T8L60 thing description declares no set_picture_zoom"
    )
    if not routed:
        assert control.support is Support.DECLARED
        assert presets.support is Support.DECLARED
        return
    assert control == Evidence(
        Support.UNKNOWN,
        "the eufy app sends ptz_action_control to a T8L60 behind a HB3 station over WebRTC, "
        "which this library does not implement",
    )
    assert presets.support is Support.UNKNOWN
    assert "over WebRTC" in presets.source
    assert hub.ptz_action_support(serial, PtzAction.SLOT_PICTURE).support is Support.UNKNOWN
    with pytest.raises(UnsupportedError, match="over WebRTC"):
        hub._ptz.stored_slot(serial, 1)


@pytest.mark.parametrize(
    ("serial", "firmware"),
    [(_ROUTED_T8170, "3.4.0.0"), ("T8180P2000054321", None), ("T8172P2000054321", None)],
)
def test_pan_tilt_of_a_standalone_camera_the_app_reaches_over_webrtc_is_unknown(
    serial: str, firmware: str | None
) -> None:
    """A standalone T8170 from 3.4.0.0 and a standalone T8180 or T8172 (routed whatever
    their firmware): even a capability verified on hardware over P2P is ``UNKNOWN``, and
    the route is the reason also where the handler's recipe differs from the library's
    (T8172 on its own)."""
    device = CloudDevice(
        device_sn=serial,
        station_sn=serial,
        p2p_did=SYNTHETIC.did,
        device_type=48,
        channel=0,
        name="standalone",
        main_sw_version=firmware,
    )
    station = Station(device, _unconnected_station(host=None, local_ip=None, local_port=0).session)
    assert station.app_uses_webrtc(serial)
    for capability in (Capability.PTZ_CONTROL, Capability.PTZ_PRESETS, Capability.PTZ_ZOOM):
        evidence = station.ptz_support(serial, capability)
        assert evidence.support is Support.UNKNOWN
        assert "on its own over WebRTC" in evidence.source
    assert station.preset_image_support(serial) == station.ptz_support(
        serial, Capability.PTZ_PRESETS
    )


async def test_a_preset_image_is_refused_before_the_turn_where_the_open_would_be(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A T8172 behind a HomeBase mini has presets the library sends; without a recorded
    stop there it gets no live open: the preset image and a live open at a preset raise
    before the camera turns, and the capture's grade says why."""
    monkeypatch.setattr(live_open_module, "_STOPS", {})
    serial = "T8172P2000067890"
    hub = _routed_hub("T8025", "4.0.8.0", serial)
    sent: list[Recipe] = []

    async def recipe(r: Recipe, **_: Any) -> Any:
        sent.append(r)
        raise AssertionError("nothing may be sent")

    monkeypatch.setattr(hub.session, "async_run_recipe", recipe)
    presets = hub.ptz_support(serial, Capability.PTZ_PRESETS)
    live = hub.live_support(serial)
    assert presets.support is Support.DECLARED
    assert live.support is Support.UNKNOWN
    assert hub.preset_image_support(serial) == live
    with pytest.raises(UnsupportedError) as err:
        await hub.async_preset_image(serial, 1, settle=0)
    assert str(err.value) == live.source
    with pytest.raises(UnsupportedError) as err:
        await hub.async_open_live(serial, preset=1)
    assert str(err.value) == live.source
    assert sent == []
    assert not hub.is_capturing(serial)


def test_the_preset_image_grade_is_the_weaker_of_presets_and_live(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hub = _hub_with(CAMERA)
    grades = {
        "presets": Evidence(Support.DECLARED, "presets"),
        "live": Evidence(Support.VERIFIED, "live"),
    }
    monkeypatch.setattr(hub, "ptz_support", lambda _sn, _cap: grades["presets"])
    monkeypatch.setattr(hub, "live_support", lambda _sn: grades["live"])
    assert hub.preset_image_support(CAMERA.device_sn).source == "presets"
    grades["presets"], grades["live"] = grades["live"], grades["presets"]
    assert hub.preset_image_support(CAMERA.device_sn).source == "presets"
    grades["presets"] = Evidence(Support.UNKNOWN, "presets")
    grades["live"] = Evidence(Support.UNKNOWN, "live")
    assert hub.preset_image_support(CAMERA.device_sn).source == "presets"


_TWIN_CONTEXTS: tuple[tuple[str | None, str | None, str | None], ...] = (
    (None, None, None),
    (None, None, "3.3.9.9"),
    (None, None, "3.4.0.0"),
    (None, None, "9.0.0.0"),
    *((prefix, None, "9.0.0.0") for prefix in PARENT_CONNECT_TYPES),
    *((prefix, "9.0.0.0", "9.0.0.0") for prefix in PARENT_CONNECT_TYPES),
    ("T8030", "3.7.0.0", "9.0.0.0"),
    ("T8030", "3.8.0.0", "9.0.0.0"),
    ("T8030", "3.8.8.0", "9.0.0.0"),
    ("T8025", "4.0.8.0", "9.0.0.0"),
)
"""(station prefix or None for standalone, station firmware, device firmware)."""


def _twin_station(
    code: str, context: tuple[str | None, str | None, str | None], *, seventh: str = "1"
) -> Station:
    """``code``'s device in ``context``; ``seventh`` is its serial's 7th character."""
    prefix, station_fw, device_fw = context
    serial = (code + "P" + seventh + "0" * 16)[:16]
    session = _unconnected_station(host=None, local_ip=None, local_port=0).session
    if prefix is None:
        device = CloudDevice(
            device_sn=serial,
            station_sn=serial,
            p2p_did=SYNTHETIC.did,
            device_type=0,
            channel=0,
            name=code,
            main_sw_version=device_fw,
            raw={"device_new_pn": code},
        )
        return Station(device, session)
    hub_sn = f"{prefix}P2000012345"
    hub = CloudDevice(
        device_sn=hub_sn,
        station_sn=hub_sn,
        p2p_did=SYNTHETIC.did,
        device_type=0,
        name="hub",
        main_sw_version=station_fw,
        raw={"device_new_pn": prefix},
    )
    child = CloudDevice(
        device_sn=serial,
        station_sn=hub_sn,
        p2p_did=SYNTHETIC.did,
        device_type=0,
        channel=3,
        name=code,
        main_sw_version=device_fw,
        raw={"device_new_pn": code},
    )
    return Station(hub, session, sub_devices=[child])


_LIVE_GRADE_CODES = sorted(set(MODELS) | set(LIVE_OPEN) | set(PTZ) | set(ROUTE_PROPERTIES))
"""Every product with a model entry, a recorded open, pan/tilt actions or a routing rule."""


@pytest.mark.parametrize("code", _LIVE_GRADE_CODES)
async def test_every_live_grade_matches_its_open_and_every_preset_grade_its_capture(
    code: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """For a bundled product in every context: ``live_support`` is ``UNKNOWN`` with
    reason R exactly where the open raises ``UnsupportedError(R)`` before sending, and
    ``image_sources`` lists ``LIVE`` exactly where it is sent; ``preset_image_support``
    is ``UNKNOWN`` exactly where ``async_preset_image`` raises before the turn. The one
    exception both ways: a model without a recorded open, graded ``UNKNOWN`` and still
    tried. Every product is refused in some context (behind a station the app reaches
    it through over WebRTC)."""
    refused = 0
    for context in _TWIN_CONTEXTS:
        if context[0] == code:
            continue
        station = _twin_station(code, context)
        serial = station.devices[-1].device_sn
        opened: list[int] = []
        turned: list[str] = []

        async def open_live(channel: int, **_: Any) -> Any:
            opened.append(channel)  # noqa: B023
            raise CommunicationError("stub")

        async def recipe(r: Recipe, **_: Any) -> Any:
            turned.append(r.identifier)  # noqa: B023
            raise CommunicationError("stub")

        async def no_read(_channel: int) -> None:
            return None

        monkeypatch.setattr(station.session, "async_open_live", open_live)
        monkeypatch.setattr(station.session, "async_run_recipe", recipe)
        monkeypatch.setattr(station, "_read_lens_params", no_read)
        live = station.live_support(serial)
        # A model without a recorded open the app does not route over WebRTC: graded
        # UNKNOWN and still tried.
        try_anyway = (
            live.support is Support.UNKNOWN
            and not station.app_uses_webrtc(serial)
            and not has_live_open(code)
        )
        tried = live.support is not Support.UNKNOWN or try_anyway
        where = f"{code} {context}"
        refusal = await _refusal(station.async_open_live(serial))
        if refusal is not None:
            refused += 1
        assert (refusal is None) is tried, where
        assert refusal is None or refusal == live.source, where
        assert (opened != []) is tried, where
        assert (ImageSource.LIVE in station.image_sources(serial)) is tried, where
        grade = station.preset_image_support(serial)
        refusal = await _refusal(station.async_preset_image(serial, 1, settle=0))
        if refusal is not None:
            assert turned == [], where
            assert grade.support is Support.UNKNOWN, where
            assert refusal.endswith(grade.source), where
        else:
            assert turned, where
            assert grade.support is not Support.UNKNOWN or (try_anyway and grade == live), where
    assert refused > 0


async def _refusal(call: Coroutine[Any, Any, object]) -> str | None:
    """``call``'s ``UnsupportedError`` message; None when it went on to send (the test's
    stubs then raise ``CommunicationError``)."""
    try:
        await call
    except UnsupportedError as err:
        return str(err)
    except CommunicationError:
        return None
    raise AssertionError("the stub raises on every send")


_PTZ_CALLS: tuple[
    tuple[
        Callable[[Station, str], Coroutine[Any, Any, object]],
        Callable[[Station, str], Evidence],
    ],
    ...,
] = (
    (
        lambda st, sn: st.async_pan_tilt(sn, PanTilt.LEFT, settle=0),
        lambda st, sn: st.ptz_support(sn, Capability.PTZ_CONTROL),
    ),
    (
        lambda st, sn: st.async_goto_preset(sn, 1, settle=0),
        lambda st, sn: st.ptz_support(sn, Capability.PTZ_PRESETS),
    ),
    (
        lambda st, sn: st.async_refresh_presets(sn),
        lambda st, sn: st.ptz_support(sn, Capability.PTZ_PRESETS),
    ),
    (
        lambda st, sn: st.async_set_zoom(sn, 2.0),
        lambda st, sn: st.ptz_support(sn, Capability.PTZ_ZOOM),
    ),
    (
        lambda st, sn: st.async_store_preset(sn, 1),
        lambda st, sn: st.ptz_action_support(sn, PtzAction.STORE),
    ),
    (
        lambda st, sn: st.async_save_preset(sn, preset=1),
        lambda st, sn: st.ptz_action_support(sn, PtzAction.STORE),
    ),
    (
        lambda st, sn: st.async_delete_preset(sn, 1),
        lambda st, sn: st.ptz_action_support(sn, PtzAction.DELETE),
    ),
    (
        lambda st, sn: st.async_set_default_preset(sn, 1),
        lambda st, sn: st.ptz_action_support(sn, PtzAction.SET_DEFAULT),
    ),
    (
        lambda st, sn: st.async_preset_picture(sn, 1),
        lambda st, sn: st.ptz_action_support(sn, PtzAction.SLOT_PICTURE),
    ),
    (
        lambda st, sn: st.async_open_live(sn, preset=1),
        lambda st, sn: st.preset_image_support(sn),
    ),
)
"""Each pan/tilt, preset and zoom call with the grade that gates it."""


@pytest.mark.parametrize("code", sorted(PTZ))
async def test_every_pan_tilt_grade_matches_its_calls(
    code: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """For a product with recorded pan/tilt actions, in every context and on both sides
    of the T8170's serial condition: each call raises ``UnsupportedError`` ending in its
    grade's reason, with nothing sent, exactly where that grade is ``UNKNOWN``. Every
    such product is refused in some context."""
    refused = 0
    for context in _TWIN_CONTEXTS:
        if context[0] == code:
            continue
        for seventh in ("1", "2"):
            station = _twin_station(code, context, seventh=seventh)
            serial = station.devices[-1].device_sn
            sent: list[str] = []

            async def recipe(r: Recipe, **_: Any) -> Any:
                sent.append(r.identifier)  # noqa: B023
                raise CommunicationError("stub")

            async def open_live(channel: int, **_: Any) -> Any:
                sent.append("live open")  # noqa: B023
                raise CommunicationError("stub")

            monkeypatch.setattr(station.session, "async_run_recipe", recipe)
            monkeypatch.setattr(station.session, "async_open_live", open_live)
            for call, grade_of in _PTZ_CALLS:
                grade = grade_of(station, serial)
                sent.clear()
                refusal = await _refusal(call(station, serial))
                where = f"{code} {context} {serial} {grade}"
                assert (refusal is not None) is (grade.support is Support.UNKNOWN), where
                assert (sent == []) is (refusal is not None), where
                assert refusal is None or refusal.endswith(grade.source), where
                refused += refusal is not None
    assert refused > 0


def test_a_routed_camera_declaring_one_preset_action_keeps_the_missing_ones_reason() -> None:
    """A T84A1 declares only one of the two preset actions: behind a station that routes
    it over WebRTC, the reason stays the one its thing description lacks."""
    serial = "T84A1P2000067890"
    hub = _routed_hub("T8040", "9.0.0.0", serial)
    assert hub.app_uses_webrtc(serial)
    assert hub.ptz_support(serial, Capability.PTZ_PRESETS) == Evidence(
        Support.UNKNOWN, "the T84A1 thing description declares no set_ptz_cruise_preview"
    )


@pytest.mark.parametrize(
    "station",
    [
        pytest.param(lambda: _routed_hub("T8025", "4.0.8.0", "T8223P2000067890"), id="hb-mini"),
        pytest.param(lambda: _standalone_at(_ROUTED_T8170, "3.3.9.9"), id="standalone-t8170"),
    ],
)
def test_the_live_grade_of_a_device_not_paired_here_says_so_first(
    station: Callable[[], Station],
) -> None:
    """A serial not paired to the station is ``UNKNOWN`` for that reason, as every other
    grade is, before its model's refusal (a T8223 the eufy app streams over WebRTC behind a
    HomeBase mini) or its verified profile (a T8170)."""
    hub = station()
    other = hub.devices[-1].device_sn[:10] + "999999"
    assert hub.live_support(other) == Evidence(
        Support.UNKNOWN, "the device is not paired to this station"
    )
    assert hub.preset_image_support(other) == hub.live_support(other)
    with pytest.raises(UnsupportedError, match="not paired"):
        hub.image_sources(other)


def _standalone_at(serial: str, firmware: str | None) -> Station:
    """An unconnected standalone camera ``serial`` listed with ``firmware``."""
    device = CloudDevice(
        device_sn=serial,
        station_sn=serial,
        p2p_did=SYNTHETIC.did,
        device_type=48,
        channel=0,
        name="standalone",
        main_sw_version=firmware,
    )
    return Station(device, _unconnected_station(host=None, local_ip=None, local_port=0).session)


async def test_a_device_list_refresh_moves_a_standalone_t8170_onto_its_route(
    fake: FakeStation,
) -> None:
    """The station's own list entry replaces its record: a T8170 updated to 3.4.0.0 is
    graded and refused as routed from the refresh on, with nothing sent."""
    station = await _standalone(fake, _ROUTED_T8170, firmware="3.3.9.9")
    try:
        assert station.live_support(_ROUTED_T8170).support is Support.VERIFIED
        assert station.ptz_support(_ROUTED_T8170, Capability.PTZ_CONTROL).support is (
            Support.VERIFIED
        )
        updated = dataclasses.replace(station.device, main_sw_version="3.4.0.0")
        assert station.apply_cloud_device(updated) == 0  # the record is no parameter
        assert station.device is updated
        evidence = station.live_support(_ROUTED_T8170)
        assert evidence == Evidence(
            Support.UNKNOWN,
            "the eufy app streams a T8170 on its own over WebRTC, which this library does "
            "not implement",
        )
        with pytest.raises(UnsupportedError) as err:
            await station.async_open_live(_ROUTED_T8170)
        assert str(err.value) == evidence.source
        assert ImageSource.LIVE not in station.image_sources(_ROUTED_T8170)
        control = station.ptz_support(_ROUTED_T8170, Capability.PTZ_CONTROL)
        assert control.support is Support.UNKNOWN
        with pytest.raises(UnsupportedError) as err:
            await station.async_pan_tilt(_ROUTED_T8170, PanTilt.LEFT, settle=0)
        assert str(err.value).endswith(control.source)
        assert fake.doorbell_payloads == []
        assert fake.pan_tilts == []
    finally:
        await station.async_close()


async def test_a_refreshed_record_emits_the_state_it_changes(station: Station) -> None:
    """A record that changes the state (a firmware the dump does not name) emits it; the
    same record again emits nothing."""
    state = await station.async_update()
    assert state.sec_firmware is None
    events: list[Event] = []
    station.subscribe(events.append)
    updated = dataclasses.replace(STATION, sec_sw_version="1.2.3.4")
    assert station.apply_cloud_device(updated) == 0
    assert station.apply_cloud_device(updated) == 0
    changes = [e for e in events if isinstance(e, StationStateChanged)]
    assert [e.state.sec_firmware for e in changes] == ["1.2.3.4"]


def test_a_refreshed_station_firmware_drops_the_settings_it_gates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A paired device's per-mode settings follow the station's firmware gate: a record
    with another firmware drops the memo, the same firmware keeps it."""
    from eufy_home_security.devices import station_config_support  # noqa: PLC0415

    gate = "3.9.0.0"
    monkeypatch.setattr(
        station_config_support,
        "min_firmware",
        lambda _code, feature: gate if feature is StationFeature.MODE_TABLES else None,
    )
    hub = _routed_hub("T8030", "3.8.0.0", SYNTHETIC.camera_sn, channel=0)
    before = hub.settings_for(SYNTHETIC.camera_sn)
    renamed = dataclasses.replace(hub.device, name="renamed")
    hub.apply_cloud_device(renamed)
    assert hub.settings_for(SYNTHETIC.camera_sn) is before
    hub.apply_cloud_device(dataclasses.replace(renamed, main_sw_version=gate))
    after = hub.settings_for(SYNTHETIC.camera_sn)
    assert len(after) > len(before)


def test_a_refreshed_standalone_record_moves_the_channel_reads_wait_for() -> None:
    station = _standalone_at(_ROUTED_T8170, "3.3.9.9")
    station.apply_cloud_device(dataclasses.replace(station.device, channel=2))
    assert station.session.expect_channels == {2}


@pytest.mark.parametrize(
    ("serial", "support", "mode"),
    [
        (SYNTHETIC.camera_sn, Support.VERIFIED, None),
        ("T8113P2000067890", Support.DECLARED, "station"),
        ("T8400P2000067890", Support.DECLARED, "single_no_ext"),
        ("T8600P2000067890", Support.DECLARED, "single_no_ext"),
        ("T9999P2000067890", Support.UNKNOWN, None),
    ],
)
def test_live_support_behind_a_homebase_3(serial: str, support: Support, mode: str | None) -> None:
    camera = dataclasses.replace(CAMERA, device_sn=serial)
    hub = _hub_with(camera)
    evidence = hub.live_support(serial)
    assert evidence.support is support
    if mode is not None:
        assert f"library's {mode} open" in evidence.source


@pytest.mark.parametrize(
    ("hub_code", "firmware", "serial", "mode"),
    [
        ("T8025", "4.0.0.0", "T8400P2000067890", LiveOpen.SINGLE_NO_EXT),
        ("T8025", "4.0.0.0", "T8223P2000067890", LiveOpen.SINGLE),
        ("T8025", "4.0.0.0", "T8172P2000067890", LiveOpen.NVR),
        ("T8025", "4.0.0.0", "T8530P2000067890", LiveOpen.BARE),
        ("T8025", "4.0.0.0", "T8217P2000067890", LiveOpen.NVR_VIEW_MODE),
        ("T8010", "3.2.0.0", "T8217P2000067890", LiveOpen.NVR_VIEW_MODE),
        ("T8025", "4.0.8.0", "T8223P2000067890", None),  # the eufy app streams it over WebRTC
        ("T8025", "4.0.8.3", "T8217P2000067890", None),
    ],
)
def test_behind_a_station_the_handlers_open_goes_on_its_session_where_the_app_uses_p2p(
    hub_code: str, firmware: str, serial: str, mode: LiveOpen | None
) -> None:
    hub = _routed_hub(hub_code, firmware, serial)
    assert hub._live_open_of(serial) is mode
    evidence = hub.live_support(serial)
    if mode is None:
        assert hub.live_route(serial) is LiveRoute.NONE
        assert evidence.support is Support.UNKNOWN
        return
    assert hub.live_route(serial) is LiveRoute.P2P
    assert evidence.support is Support.DECLARED
    assert f"library's {mode.value} open" in evidence.source


def test_live_support_of_a_standalone_camera_follows_its_handler() -> None:
    assert _standalone_t8170().live_support(_T8170_SN).support is Support.VERIFIED
    t8400 = CloudDevice(
        device_sn="T8400P2000054321",
        station_sn="T8400P2000054321",
        p2p_did=SYNTHETIC.did,
        device_type=30,
        channel=0,
        name="indoor",
    )
    station = Station(t8400, _unconnected_station(host=None, local_ip=None, local_port=0).session)
    evidence = station.live_support(t8400.device_sn)
    assert evidence.support is Support.DECLARED
    assert "single_no_ext" in evidence.source


def _station_of(
    serial: str, device_type: int, sub_devices: tuple[CloudDevice, ...] = ()
) -> Station:
    device = CloudDevice(
        device_sn=serial, device_type=device_type, name="HB", p2p_did=SYNTHETIC.did
    )
    session = _unconnected_station(host=None, local_ip=None, local_port=0).session
    return Station(device, session, sub_devices=sub_devices)


def test_local_events_of_a_homebase_3_is_verified() -> None:
    hub = _hub_with(CAMERA)
    assert hub.local_events.support is Support.VERIFIED
    assert "2037" in hub.local_events.source


def test_local_events_of_a_homebase_2_needs_cloud_push() -> None:
    evidence = _station_of("T8010" + SYNTHETIC.station_sn[5:], 0).local_events
    assert evidence.support is Support.UNKNOWN
    assert "no detection push over P2P observed" in evidence.source
    assert "cloud push" in evidence.note


def test_local_events_of_a_standalone_camera_is_its_own_models_entry() -> None:
    evidence = _standalone_t8170().local_events
    assert evidence == Evidence(Support.UNKNOWN, "no local event push recorded for T8170")


def test_local_events_of_a_model_without_a_profile_is_unknown() -> None:
    evidence = _station_of("T8002" + SYNTHETIC.station_sn[5:], 0).local_events
    assert evidence.support is Support.UNKNOWN
    assert evidence.source == "no profile for this model"


_T8530_SN = "T8530P0000000001"
_T8101_SN = "T8101P0000000001"


def _sub(serial: str, device_type: int, channel: int) -> CloudDevice:
    return CloudDevice(
        device_sn=serial,
        device_type=device_type,
        name="sub",
        station_sn=SYNTHETIC.station_sn,
        channel=channel,
    )


def test_local_detections_of_a_measured_camera_behind_a_homebase_3_are_its_own() -> None:
    evidence = _hub_with(CAMERA).local_detections_for(SYNTHETIC.camera_sn)
    assert evidence.support is Support.VERIFIED
    assert "person and vehicle detections" in evidence.source


@pytest.mark.parametrize(("serial", "code"), [(_T8530_SN, "T8530"), (_T8101_SN, "T8101")])
def test_local_detections_of_another_camera_behind_a_homebase_3_extend_the_stations(
    serial: str, code: str
) -> None:
    hub = _hub_with(_sub(_T8530_SN, 0, 1), _sub(_T8101_SN, 0, 2))
    station = hub.local_events
    assert hub.local_detections_for(serial) == Evidence(
        Support.VERIFIED,
        f"{station.source}; extended to {code}, which the eufy app shows as a camera",
        station.note,
    )


def test_a_homebase_3_has_no_local_detections_of_its_own() -> None:
    evidence = _hub_with(CAMERA).local_detections_for(SYNTHETIC.station_sn)
    assert evidence == Evidence(
        Support.UNKNOWN,
        "T8030 has no camera: no detections of its own",
        "its alarm and guard-mode changes arrive as other P2P frames",
    )


def test_local_detections_of_a_motion_sensor_behind_a_homebase_3_need_cloud_push() -> None:
    evidence = _hub_with(CAMERA, MOTION_SENSOR).local_detections_for(SENSOR_SN)
    assert evidence == Evidence(
        Support.UNKNOWN,
        "no local detection push recorded for T8910",
        "the station's local push is verified for camera detections only; this "
        "device's detections arrive through cloud push",
    )


def test_local_detections_of_an_uncatalogued_device_are_unknown() -> None:
    evidence = _hub_with(_sub("TZZZZP0000000001", 0, 3)).local_detections_for("TZZZZP0000000001")
    assert evidence.support is Support.UNKNOWN
    assert evidence.source == "no local detection push recorded for this model"


def test_local_detections_of_an_unverified_stations_devices_are_the_stations() -> None:
    hb2_sn = "T8010" + SYNTHETIC.station_sn[5:]
    camera = dataclasses.replace(CAMERA, station_sn=hb2_sn)
    sensor = dataclasses.replace(MOTION_SENSOR, station_sn=hb2_sn)
    station = _station_of(hb2_sn, 0, sub_devices=(camera, sensor))
    assert station.local_events.support is Support.UNKNOWN
    for serial in (hb2_sn, SYNTHETIC.camera_sn, SENSOR_SN):
        assert station.local_detections_for(serial) == station.local_events


def test_local_detections_of_a_standalone_camera_are_its_own_entry() -> None:
    station = _standalone_t8170()
    assert station.local_detections_for(_T8170_SN) == station.local_events


def test_local_detections_of_a_device_not_paired_here_are_unknown() -> None:
    evidence = _hub_with(CAMERA).local_detections_for(SENSOR_SN)
    assert evidence == Evidence(Support.UNKNOWN, "the device is not paired to this station")


async def test_a_t8410_refuses_every_slot_call_before_sending(
    t8410_station: Station, fake: FakeStation
) -> None:
    """PTZ_CONTROL without PTZ_PRESETS: a slot store, delete or picture is refused."""
    for call in (
        t8410_station.async_store_preset(_T8410_SN, 1),
        t8410_station.async_delete_preset(_T8410_SN, 1),
        t8410_station.async_preset_picture(_T8410_SN, 1),
        t8410_station.async_save_preset(_T8410_SN),
    ):
        with pytest.raises(UnsupportedError, match="presets"):
            await call

    assert fake.doorbell_payloads == []


_FLOODLIGHT = CloudDevice(
    device_sn="T8425P2000067890",
    device_type=47,
    name="Drive",
    station_sn=SYNTHETIC.station_sn,
    channel=2,
)
"""A pan/tilt floodlight camera paired to the HomeBase 3 (synthetic serial)."""


@pytest.fixture
async def floodlight_hub(fake: FakeStation) -> AsyncIterator[Station]:
    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn, credentials, host="127.0.0.1", port=fake.discovery_port
    )
    hub = Station(STATION, session, sub_devices=[CAMERA, _FLOODLIGHT])
    yield hub
    await hub.async_close()


def test_ptz_support_follows_the_handlers_actions_behind_a_homebase_3() -> None:
    hub = _hub_with(CAMERA, _FLOODLIGHT)
    for capability in (Capability.PTZ_CONTROL, Capability.PTZ_PRESETS, Capability.PTZ_ZOOM):
        evidence = hub.ptz_support(_FLOODLIGHT.device_sn, capability)
        assert evidence.support is Support.DECLARED, capability
        assert "T8425 handler's" in evidence.source
        assert "under HB3" in evidence.source
        assert hub.ptz_support(SYNTHETIC.camera_sn, capability).support is Support.UNKNOWN
    with pytest.raises(ValueError, match="not a pan/tilt/zoom capability"):
        hub.ptz_support(_FLOODLIGHT.device_sn, Capability.LIVE_STREAM)


def test_config_support_grades_the_station_model_at_its_firmware() -> None:
    hub = _hub_with(CAMERA)
    assert hub.config_support(StationFeature.MODE_TABLES).support is Support.VERIFIED
    assert hub.config_support(StationFeature.CROSS_CAMERA).support is Support.VERIFIED
    assert hub.config_support(StationFeature.WORKING_MODE).support is Support.DECLARED
    old = Station(
        dataclasses.replace(STATION, main_sw_version="3.2.0.0"), hub.session, sub_devices=[CAMERA]
    )
    evidence = old.config_support(StationFeature.CROSS_CAMERA)
    assert evidence.support is Support.UNKNOWN
    assert "3.2.0.0" in evidence.source
    nvr = Station(dataclasses.replace(STATION, device_sn="T8N00P2000012345"), hub.session)
    assert nvr.config_support(StationFeature.SCHEDULE).support is Support.UNKNOWN


def test_ptz_support_is_unknown_where_the_app_takes_another_route() -> None:
    """Behind a HomeBase 4 the handler routes every pan/tilt action over WebRTC."""
    homebase4 = dataclasses.replace(STATION, device_sn="T8040P2000012345")
    floodlight = dataclasses.replace(_FLOODLIGHT, station_sn=homebase4.device_sn)
    hub = Station(homebase4, _hub_with().session, sub_devices=[floodlight])
    evidence = hub.ptz_support(floodlight.device_sn, Capability.PTZ_CONTROL)
    assert evidence.support is Support.UNKNOWN
    assert "behind a HB4 station" in evidence.source


async def test_a_floodlight_pans_and_reads_presets_in_its_handlers_plain_form(
    floodlight_hub: Station, fake: FakeStation
) -> None:
    serial = _FLOODLIGHT.device_sn
    await floodlight_hub.async_pan_tilt(serial, PanTilt.RIGHT, settle=0)
    slots = await floodlight_hub.async_refresh_presets(serial)

    assert fake.pan_tilts == [PanTilt.RIGHT]
    assert slots == floodlight_hub.presets(serial)
    steps = [b for b in fake.doorbell_payloads if b.get("commandType") == 6030]
    assert steps == [{"commandType": 6030, "data": {"cmd_type": 1, "rotate_type": 2}}]
    queries = [b for b in fake.doorbell_payloads if b.get("commandType") == 6034]
    assert queries == [{"commandType": 6034}]


def _without_action(monkeypatch: pytest.MonkeyPatch, code: str, action: str) -> None:
    """``code``'s thing description as if it declared no ``action``, on a model whose
    other preset actions the fake station answers."""
    table = dict(devices_ptz._TABLE)
    table[code] = {k: v for k, v in table[code].items() if k != action}
    monkeypatch.setattr(devices_ptz, "_TABLE", table)


async def test_a_slot_store_the_thing_description_lacks_is_refused_before_sending(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A T8173 that declares delete and picture actions but no set_preset_positions."""
    _without_action(monkeypatch, "T8173", "set_preset_positions")
    station = await _standalone(fake, "T8173P2000054321")
    try:
        for call in (
            station.async_store_preset(station.serial, 1),
            station.async_save_preset(station.serial),
        ):
            with pytest.raises(
                PtzActionUnsupportedError, match="declares no set_preset_positions"
            ) as err:
                await call
            assert err.value.action == PtzAction.STORE
            assert err.value.device_sn == station.serial
            assert isinstance(err.value, UnsupportedError)
        assert fake.doorbell_payloads == []
    finally:
        await station.async_close()


async def test_a_model_without_the_store_action_still_deletes_and_reads_slot_pictures(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    _without_action(monkeypatch, "T8173", "set_preset_positions")
    station = await _standalone(fake, "T8173P2000054321")
    try:
        await station.async_delete_preset(station.serial, 1)
        await station.async_preset_picture(station.serial, 0)
        assert fake.preset_deletes == [1]
        assert fake.preset_picture_requests == [0]
    finally:
        await station.async_close()


def _solo(serial: str) -> Station:
    """A standalone camera ``serial`` that is its own station; no I/O."""
    device = CloudDevice(device_sn=serial, device_type=18, name="PTZ", station_sn=serial)
    return Station(device, _unconnected_station(host=None, local_ip=None, local_port=0).session)


@pytest.mark.parametrize("action", list(PtzAction))
def test_ptz_action_support_follows_the_data_for_every_listed_product(action: PtzAction) -> None:
    """Behind a HomeBase 3, per product of the generated table (named by ``device_new_pn``,
    under a serial no profile knows): ``DECLARED`` where every capability the action needs
    is supported and the handler sends the action as the library does, else ``UNKNOWN``."""
    grades = set()
    for code in PTZ:
        device = CloudDevice(
            device_sn="TZZZZP2000067890",
            device_type=47,
            name="PTZ",
            station_sn=SYNTHETIC.station_sn,
            channel=2,
            raw={"device_new_pn": code},
        )
        hub = _hub_with(device)
        needs = [hub.ptz_support(device.device_sn, c) for c in PTZ_ACTION_NEEDS[action]]
        sendable = ptz_form(code, action, ConnectType.HB3) is not None
        declared = sendable and all(e.support is not Support.UNKNOWN for e in needs)
        evidence = hub.ptz_action_support(device.device_sn, action)
        assert evidence.support is (Support.DECLARED if declared else Support.UNKNOWN), code
        grades.add(evidence.support)
    assert grades == {Support.DECLARED, Support.UNKNOWN}


def test_a_model_without_the_store_action_grades_only_the_store_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A T8173 (in the generated data only) that declares no set_preset_positions."""
    _without_action(monkeypatch, "T8173", "set_preset_positions")
    station = _solo("T8173P2000054321")
    store = station.ptz_action_support(station.serial, PtzAction.STORE)
    assert store.support is Support.UNKNOWN
    assert "declares no set_preset_positions" in store.source
    for action in (PtzAction.DELETE, PtzAction.SET_DEFAULT, PtzAction.SLOT_PICTURE):
        evidence = station.ptz_action_support(station.serial, action)
        assert evidence.support is Support.DECLARED, action
        assert f"T8173 handler's {action.value} under SINGLE" in evidence.source


def test_ptz_action_support_is_verified_from_the_profile() -> None:
    station = _solo(_T8170_SN)
    for action in PtzAction:
        evidence = station.ptz_action_support(station.serial, action)
        assert evidence.support is Support.VERIFIED, action
        assert "T8170" in evidence.source


def test_ptz_action_support_needs_the_actions_capabilities() -> None:
    """A camera without presets: every action is unknown, for the presets' reason."""
    hub = _hub_with(CAMERA)
    presets = hub.ptz_support(SYNTHETIC.camera_sn, Capability.PTZ_PRESETS)
    for action in PtzAction:
        assert hub.ptz_action_support(SYNTHETIC.camera_sn, action) == presets


def test_a_slot_edit_needs_pan_tilt_control_besides_presets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With presets but no pan/tilt step, the slot edits are unknown, a default change is not."""
    hub = _hub_with(_FLOODLIGHT)
    serial = _FLOODLIGHT.device_sn
    control = Evidence(Support.UNKNOWN, "no step")
    real = hub.ptz_support

    def support(device_sn: str, capability: Capability) -> Evidence:
        return control if capability is Capability.PTZ_CONTROL else real(device_sn, capability)

    monkeypatch.setattr(hub, "ptz_support", support)
    for action in (PtzAction.STORE, PtzAction.DELETE, PtzAction.SLOT_PICTURE):
        assert hub.ptz_action_support(serial, action) == control
    assert hub.ptz_action_support(serial, PtzAction.SET_DEFAULT).support is Support.DECLARED


def test_ptz_action_support_of_a_model_the_table_does_not_list_follows_its_profile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without recorded handler actions the library sends the standard form: the grade is
    the weakest of the profile's for the capabilities the action needs."""
    presets = Evidence(Support.VERIFIED, "presets from the profile")
    control = Evidence(Support.DECLARED, "control from the profile")
    profile = DeviceProfile(
        model="T8160",
        capabilities={Capability.PTZ_PRESETS: presets, Capability.PTZ_CONTROL: control},
        params={},
    )
    monkeypatch.setattr(station_ptz, "own_profile", lambda serial: profile)
    hub = _hub_with(CAMERA)
    assert hub.ptz_action_support(SYNTHETIC.camera_sn, PtzAction.STORE) == control
    assert hub.ptz_action_support(SYNTHETIC.camera_sn, PtzAction.SET_DEFAULT) == presets


def test_ptz_action_support_is_unknown_where_the_app_takes_another_route() -> None:
    """Behind a HomeBase 4 the handler routes the actions over WebRTC."""
    homebase4 = dataclasses.replace(STATION, device_sn="T8040P2000012345")
    floodlight = dataclasses.replace(_FLOODLIGHT, station_sn=homebase4.device_sn)
    hub = Station(homebase4, _hub_with().session, sub_devices=[floodlight])
    evidence = hub.ptz_action_support(floodlight.device_sn, PtzAction.STORE)
    assert evidence.support is Support.UNKNOWN


def test_a_listed_model_whose_handler_sends_the_action_otherwise_is_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Capabilities supported, the action declared, but sent in no form the library has."""
    hub = _hub_with(_FLOODLIGHT)
    monkeypatch.setattr(station_ptz, "ptz_form", lambda code, action, connect: None)
    monkeypatch.setattr(
        hub, "ptz_support", lambda device_sn, capability: Evidence(Support.DECLARED, "x")
    )
    evidence = hub.ptz_action_support(_FLOODLIGHT.device_sn, PtzAction.DELETE)
    assert evidence.support is Support.UNKNOWN
    assert "in a way this library does not implement" in evidence.source


def _placed(code: str, parent: str | None) -> tuple[Station, str]:
    """A device of product ``code``, standalone (``parent`` None) or paired to a station
    whose serial starts with ``parent``, and its serial; no I/O."""
    serial = f"{code}P2000067890"
    session = _unconnected_station(host=None, local_ip=None, local_port=0).session
    if parent is None:
        device = CloudDevice(
            device_sn=serial,
            device_type=18,
            name="PTZ",
            p2p_did=SYNTHETIC.did,
            station_sn=serial,
            raw={"device_new_pn": code},
        )
        return Station(device, session), serial
    hub = CloudDevice(device_sn=f"{parent}P2000012345", device_type=18, name="HB")
    device = CloudDevice(
        device_sn=serial,
        device_type=47,
        name="PTZ",
        station_sn=hub.device_sn,
        channel=2,
        raw={"device_new_pn": code},
    )
    return Station(hub, session, sub_devices=[device]), serial


def _ptz_refuses(station: Station, serial: str, capability: Capability) -> bool:
    """Whether the capability's gate, or the form of one of its actions, refuses."""
    try:
        station._ptz._require_ptz(serial, capability)
        for action in PTZ_ACTIONS[capability]:
            station._ptz._ptz_form(serial, action)
    except UnsupportedError:
        return True
    return False


def _action_refuses(station: Station, serial: str, action: PtzAction) -> bool:
    """Whether the gate of the slot edit ``action`` refuses."""
    try:
        station._ptz._require_ptz_action(serial, action)
    except UnsupportedError:
        return True
    return False


_PTZ_GRADE_CODES = sorted({*bundled_codes(), *PTZ})
"""Every product with a bundled settings file or recorded pan/tilt actions."""


@pytest.mark.parametrize("code", _PTZ_GRADE_CODES)
def test_every_ptz_grade_is_unknown_exactly_where_its_method_refuses(code: str) -> None:
    """A product of the generated data, standalone and behind every parent kind:
    ``ptz_action_support`` is ``UNKNOWN`` exactly where the action's gate refuses, and
    ``ptz_support`` exactly where the capability's gate or one of its actions' forms does."""
    for parent in (None, *PARENT_CONNECT_TYPES):
        station, serial = _placed(code, parent)
        for capability in PTZ_ACTIONS:
            support = station.ptz_support(serial, capability).support
            refused = _ptz_refuses(station, serial, capability)
            assert (support is Support.UNKNOWN) is refused, (code, parent, capability)
        for action in PtzAction:
            support = station.ptz_action_support(serial, action).support
            refused = _action_refuses(station, serial, action)
            assert (support is Support.UNKNOWN) is refused, (code, parent, action)


def test_the_grade_sweeps_span_every_product_and_every_grade() -> None:
    """The per-product sweeps cover more than a thousand placements each, and the products
    with recorded pan/tilt actions, a part of the pan/tilt grade sweep, meet every grade."""

    def placements(codes: Iterable[str]) -> int:
        return sum(1 for code in codes for context in _TWIN_CONTEXTS if context[0] != code)

    assert placements(_LIVE_GRADE_CODES) > 1000
    assert placements(PTZ) * 2 * len(_PTZ_CALLS) > 5000
    assert len(_PTZ_GRADE_CODES) * (1 + len(PARENT_CONNECT_TYPES)) > 1000
    grades: set[Support] = set()
    for code in sorted(PTZ):
        for parent in (None, *PARENT_CONNECT_TYPES):
            station, serial = _placed(code, parent)
            grades.update(station.ptz_support(serial, c).support for c in PTZ_ACTIONS)
            grades.update(station.ptz_action_support(serial, a).support for a in PtzAction)
    assert grades == set(Support) - {Support.REPORTED}  # no pan/tilt grade rests on a report


def test_a_verified_model_behind_a_station_the_library_cannot_reach_it_through_is_unknown() -> None:
    """The T8170's profile is verified, but behind a HomeBase 4 the handler takes another route."""
    station, serial = _placed("T8170", "T8040")
    for capability in PTZ_ACTIONS:
        assert station.ptz_support(serial, capability).support is Support.UNKNOWN, capability
    for action in PtzAction:
        evidence = station.ptz_action_support(serial, action)
        assert evidence.support is Support.UNKNOWN, action
        assert "behind a HB4 station" in evidence.source


def test_a_serial_neither_this_station_nor_paired_to_it_is_unknown() -> None:
    hub = _hub_with(_FLOODLIGHT)
    stranger = "T8425P2000099999"
    for capability in PTZ_ACTIONS:
        evidence = hub.ptz_support(stranger, capability)
        assert evidence == Evidence(Support.UNKNOWN, "the device is not paired to this station")
    for action in PtzAction:
        assert hub.ptz_action_support(stranger, action).support is Support.UNKNOWN, action


@pytest.mark.parametrize("action", [PtzAction.DELETE, PtzAction.SLOT_PICTURE])
async def test_a_delete_or_slot_picture_the_model_lacks_is_refused_before_sending(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, action: PtzAction
) -> None:
    monkeypatch.setattr(
        station_ptz,
        "ptz_form",
        lambda code, name, connect: None if name == action else ptz_form(code, name, connect),
    )
    station = await _standalone(fake, "T8170P2000054321")
    call = (
        station.async_delete_preset if action is PtzAction.DELETE else station.async_preset_picture
    )
    try:
        assert station.ptz_action_support(station.serial, action).support is Support.UNKNOWN
        with pytest.raises(PtzActionUnsupportedError) as err:
            await call(station.serial, 1)
        assert err.value.action == action
        assert err.value.device_sn == station.serial
        assert fake.received == []
    finally:
        await station.async_close()


async def test_without_pan_tilt_control_a_slot_edit_is_a_plain_unsupported_error(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = await _standalone(fake, "T8170P2000054321")
    real = station.ptz_support
    control = Evidence(Support.UNKNOWN, "no step")

    def support(device_sn: str, capability: Capability) -> Evidence:
        return control if capability is Capability.PTZ_CONTROL else real(device_sn, capability)

    monkeypatch.setattr(station, "ptz_support", support)
    try:
        for call in (
            station.async_store_preset(station.serial, 1),
            station.async_delete_preset(station.serial, 1),
            station.async_preset_picture(station.serial, 1),
        ):
            with pytest.raises(UnsupportedError, match="no step") as err:
                await call
            assert not isinstance(err.value, PtzActionUnsupportedError)
        assert fake.received == []
    finally:
        await station.async_close()


async def test_a_default_change_the_model_lacks_is_refused_before_the_slot_check(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A T8419 that declares no default_preset_positions: the refusal names the action,
    not the slot, and nothing is sent."""
    _without_action(monkeypatch, "T8419", "default_preset_positions")
    station = await _standalone(fake, "T8419P2000054321")
    try:
        await station.async_refresh_presets(station.serial)
        sent = list(fake.doorbell_payloads)
        for call in (
            station.async_set_default_preset(station.serial, 9),
            station.async_save_preset(station.serial, make_default=True),
        ):
            with pytest.raises(PtzActionUnsupportedError) as err:
                await call
            assert err.value.action == PtzAction.SET_DEFAULT
        assert fake.doorbell_payloads == sent
        assert fake.default_preset_sets == []
    finally:
        await station.async_close()


async def _until(condition: Callable[[], bool], timeout: float = 2.0) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "condition not met in time"
        await asyncio.sleep(0.01)


async def test_set_zoom_sends_6203_and_the_echo_sets_the_zoom(
    standalone_station: Station, fake: FakeStation
) -> None:
    events: list[Event] = []
    standalone_station.subscribe(events.append)
    assert standalone_station.zoom("T8170P2000054321") is None

    await standalone_station.async_set_zoom("T8170P2000054321", 2.5)

    assert fake.zoom_writes == [2.5]
    body = next(o for o in reversed(fake.received) if o.get("cmd") == 6203)
    assert request_params(body) == set_picture_zoom(2.5).params
    assert body["mChannel"] == 0  # a standalone camera is channel 0
    await _until(lambda: standalone_station.zoom("T8170P2000054321") == 2.5)
    zooms = [e for e in events if isinstance(e, ZoomChanged)]
    assert zooms == [
        ZoomChanged(station_sn="T8170P2000054321", device_sn="T8170P2000054321", zoom=2.5)
    ]


async def test_an_unsolicited_zoom_report_counts_and_0_means_1x(
    standalone_station: Station, fake: FakeStation
) -> None:
    """The camera reports ``{"dstZoom": 0}`` after a go-to or a live open; 0 is 1x."""
    events: list[Event] = []
    standalone_station.subscribe(events.append)

    fake.send_zoom_report(0)
    await _until(lambda: standalone_station.zoom("T8170P2000054321") == 1.0)
    fake.send_zoom_report(1)
    fake.send_zoom_report(3)
    await _until(lambda: standalone_station.zoom("T8170P2000054321") == 3.0)

    assert [e.zoom for e in events if isinstance(e, ZoomChanged)] == [1.0, 3.0]


async def test_zoom_returns_to_1x_when_the_link_drops(
    standalone_station: Station, fake: FakeStation
) -> None:
    """A camera that went idle has returned to 1x; the reset is announced."""
    events: list[Event] = []
    standalone_station.subscribe(events.append)
    await standalone_station.async_set_zoom("T8170P2000054321", 4)
    await _until(lambda: standalone_station.zoom("T8170P2000054321") == 4.0)

    fake.send_close()
    await _until(lambda: standalone_station.zoom("T8170P2000054321") == 1.0)

    assert [e.zoom for e in events if isinstance(e, ZoomChanged)] == [4.0, 1.0]


async def test_a_zoom_report_on_another_channel_is_ignored(
    standalone_station: Station, fake: FakeStation
) -> None:
    events: list[Event] = []
    standalone_station.subscribe(events.append)
    fake.send_json(
        FrameType.NOTIFY_PAYLOAD, {"cmd": 6203, "mChannel": 5, "payload": {"dstZoom": 2}}, channel=2
    )
    fake.send_zoom_report(3)
    await _until(lambda: standalone_station.zoom("T8170P2000054321") == 3.0)

    assert [e.zoom for e in events if isinstance(e, ZoomChanged)] == [3.0]


async def test_zoom_and_the_profile_follow_the_product_code(fake: FakeStation) -> None:
    """A T8172 serial the cloud lists as a T8160 (no zoom) is graded as a T8160: its
    profile has no zoom and its zoom reports are not taken."""
    station = await _standalone(fake, "T8172P2000054321", raw={"device_new_pn": "T8160"})
    try:
        by_serial, profile = profile_for_serial(station.serial), station.profile
        assert by_serial is not None
        assert profile is not None
        assert by_serial.support(Capability.PTZ_ZOOM) is Support.DECLARED
        assert profile.support(Capability.PTZ_ZOOM) is Support.UNKNOWN
        fake.send_zoom_report(3)
        await station.async_update()  # answered after the report
        assert station.zoom(station.serial) is None
    finally:
        await station.async_close()


@pytest.mark.parametrize("zoom", [0.5, 0, 12.5, math.nan, math.inf])
async def test_set_zoom_out_of_range_sends_nothing(
    standalone_station: Station, fake: FakeStation, zoom: float
) -> None:
    with pytest.raises(ValueError, match="zoom"):
        await standalone_station.async_set_zoom("T8170P2000054321", zoom)
    assert fake.zoom_writes == []


async def _refuses_zoom(
    st: Station, device_sn: str, reason: ZoomRefusal, match: str, zoom: float = 3
) -> None:
    """``zoom_refusal`` names ``reason`` and ``async_set_zoom`` raises it, with ``match``."""
    assert st.zoom_refusal(device_sn) is reason
    with pytest.raises(ZoomRefusedError, match=match) as raised:
        await st.async_set_zoom(device_sn, zoom)
    assert raised.value.reason is reason
    assert raised.value.device_sn == device_sn


@pytest.mark.parametrize("zoom", [2, 13])
async def test_set_zoom_unsupported(station: Station, fake: FakeStation, zoom: float) -> None:
    assert issubclass(ZoomRefusedError, UnsupportedError)
    assert station.zoom_refusal(SYNTHETIC.camera_sn) is ZoomRefusal.NO_ZOOM
    with pytest.raises(ZoomRefusedError, match="has no picture zoom") as raised:
        await station.async_set_zoom(SYNTHETIC.camera_sn, zoom)
    assert raised.value.reason is ZoomRefusal.NO_ZOOM
    assert fake.zoom_writes == []


PAIRED_PTZ = CloudDevice(
    device_sn="T8170P2000054321",
    device_type=48,
    name="PTZ",
    station_sn=SYNTHETIC.station_sn,
    channel=2,
)


@pytest.fixture
async def paired_ptz(fake: FakeStation) -> AsyncIterator[Station]:
    """A T8030 with a T8170 paired on channel 2, which it passes 1350 commands on to only
    under that subheader channel."""
    fake.params[2] = fake.params.pop(0)
    fake.relayed_channels = {2}

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn, credentials, host="127.0.0.1", port=fake.discovery_port
    )
    st = Station(STATION, session, sub_devices=[PAIRED_PTZ])
    await st.async_update()
    yield st
    await st.async_close()


async def test_set_zoom_of_a_paired_camera_names_its_channel_in_the_subheader(
    paired_ptz: Station, fake: FakeStation
) -> None:
    await paired_ptz.async_set_zoom(PAIRED_PTZ.device_sn, 4)

    assert fake.zoom_writes == [4]
    assert fake.received_header_channels[-1] == 2
    await _until(lambda: paired_ptz.zoom(PAIRED_PTZ.device_sn) == 4.0)


@pytest.mark.parametrize("zoom", [2, 13])
async def test_set_zoom_refused_in_dual_view(
    standalone_station: Station, fake: FakeStation, zoom: float
) -> None:
    """The app offers zoom only in single view (6243 = 0); the refusal comes before the
    range check."""
    fake.params.setdefault(0, {})[6243] = "12"
    await standalone_station.async_update()

    await _refuses_zoom(
        standalone_station, "T8170P2000054321", ZoomRefusal.DUAL_VIEW, "dual view", zoom
    )
    assert fake.zoom_writes == []


async def _paired(fake: FakeStation, camera: CloudDevice) -> Station:
    """A T8030 with ``camera`` paired on its channel, relayed only under that subheader
    channel."""
    assert camera.channel is not None
    fake.params[camera.channel] = fake.params.pop(0)
    fake.relayed_channels = {camera.channel}

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn, credentials, host="127.0.0.1", port=fake.discovery_port
    )
    st = Station(STATION, session, sub_devices=[camera])
    await st.async_update()
    return st


@pytest.mark.parametrize("view_mode", ["12", "0"])
async def test_a_camera_whose_app_data_does_not_gate_zoom_zooms_in_dual_view(
    fake: FakeStation, view_mode: str
) -> None:
    """A T8172 behind a HomeBase: its thing description and player config tie zoom to no
    view mode, so the app offers it in dual view (6243 = 12) too."""
    camera = dataclasses.replace(PAIRED_PTZ, device_sn="T8172P2000054321", device_type=89)
    fake.params[0][6243] = view_mode
    st = await _paired(fake, camera)
    try:
        await st.async_set_zoom(camera.device_sn, 3)
        assert fake.zoom_writes == [3]
        await _until(lambda: st.zoom(camera.device_sn) == 3.0)
    finally:
        await st.async_close()


async def test_a_paired_camera_whose_app_data_gates_zoom_is_refused_in_dual_view(
    fake: FakeStation,
) -> None:
    """A paired T8170 in dual view: its data ties zoom to single view, nothing is sent."""
    fake.params[0][6243] = "12"
    st = await _paired(fake, PAIRED_PTZ)
    try:
        await _refuses_zoom(st, PAIRED_PTZ.device_sn, ZoomRefusal.DUAL_VIEW, "dual view")
        assert fake.zoom_writes == []
    finally:
        await st.async_close()


_DUAL = (ZoomRefusal.DUAL_VIEW, "is in dual view; zoom needs single")
_UNREADABLE = (ZoomRefusal.UNREADABLE_VIEW_MODE, "cannot read; zoom needs single view")


@pytest.mark.parametrize(
    ("code", "view_mode", "refusal"),
    [
        # the product's own read rule: an empty 6243 is dual on a T8170, single on a T8425
        ("T8170", "", _DUAL),
        ("T8425", "", None),
        ("T8425", "12", _DUAL),
        ("T8425", "0", None),
        # a T8170E (on a T8170 serial) reads its own product's rule
        ("T8170E", "12", _DUAL),
        ("T8170E", "0", None),
        # a value the read rule cannot place
        ("T8170", "7", _UNREADABLE),
        # a view_mode without a read rule reads as not dual, a reported 6243 = 12 too
        ("T8416", "12", None),
        ("T8416", "0", None),
        # a product whose data offers zoom in dual view
        ("T7100", "12", None),
    ],
)
async def test_the_dual_view_gate_reads_the_products_view_mode_setting(
    fake: FakeStation, code: str, view_mode: str, refusal: tuple[ZoomRefusal, str] | None
) -> None:
    camera = dataclasses.replace(
        PAIRED_PTZ, device_sn=f"{code[:5]}P2000054321", raw={"device_new_pn": code}
    )
    fake.params[0][6243] = view_mode
    st = await _paired(fake, camera)
    try:
        if refusal is None:
            assert st.zoom_refusal(camera.device_sn) is None
            await st.async_set_zoom(camera.device_sn, 3)
            assert fake.zoom_writes == [3]
        else:
            await _refuses_zoom(st, camera.device_sn, *refusal)
            assert fake.zoom_writes == []
    finally:
        await st.async_close()


@pytest.mark.parametrize(("view_mode", "refused"), [("12", True), ("0", False)])
async def test_a_camera_without_the_products_data_keeps_zoom_to_single_view(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, view_mode: str, refused: bool
) -> None:
    """A product with no view gate recorded and no data offering dual view: 6243 = 12 is
    refused."""
    monkeypatch.setattr(station_ptz, "zooms_in_dual_view", lambda _code: False)
    camera = dataclasses.replace(PAIRED_PTZ, device_sn="T8172P2000054321", device_type=89)
    fake.params[0][6243] = view_mode
    st = await _paired(fake, camera)
    try:
        if refused:
            await _refuses_zoom(st, camera.device_sn, *_DUAL)
            assert fake.zoom_writes == []
        else:
            assert st.zoom_refusal(camera.device_sn) is None
            await st.async_set_zoom(camera.device_sn, 3)
            assert fake.zoom_writes == [3]
    finally:
        await st.async_close()


def test_a_zoom_gated_on_a_view_mode_without_a_read_rule_keeps_its_grade(
    station: Station,
) -> None:
    """The T8416's view_mode has no read rule: the view gate leaves its zoom grade, the
    handler's, as it is."""
    camera = dataclasses.replace(PAIRED_PTZ, device_sn="T8416P2000054321")
    hub = Station(station.device, station.session, sub_devices=[camera])
    grade = hub.ptz_support(camera.device_sn, Capability.PTZ_ZOOM)
    assert grade.support is Support.DECLARED
    assert grade.source.startswith("the T8416 handler's set_picture_zoom")


async def test_an_unreported_view_mode_is_not_dual(fake: FakeStation) -> None:
    """As in the app: a gated camera that has not reported its view mode zooms."""
    fake.params[0].pop(6243, None)
    st = await _paired(fake, PAIRED_PTZ)
    try:
        await st.async_set_zoom(PAIRED_PTZ.device_sn, 3)
        assert fake.zoom_writes == [3]
    finally:
        await st.async_close()


_FIXED_LENS = (
    ZoomRefusal.FIXED_LENS_VIEW,
    "shows its fixed lens alone; zoom needs another lens view",
)


@pytest.mark.parametrize(
    ("lens_list", "lens_view", "refused"),
    [
        (_LENS_LIST, LensView.MAIN, True),
        (_LENS_LIST, LensView.SUB, False),
        (_LENS_LIST, LensView.STACKED, False),
        (_LENS_LIST, LensView.PIP, False),
        # no lens listed: the lens rule does not apply
        (None, LensView.MAIN, False),
    ],
)
async def test_a_camera_listing_lenses_zooms_in_no_view_of_its_fixed_lens_alone(
    station: Station,
    fake: FakeStation,
    lens_list: str | None,
    lens_view: LensView,
    refused: bool,
) -> None:
    camera = _two_lens_camera(lens_list)
    hub = Station(station.device, station.session, sub_devices=[camera])
    async with await hub.async_open_live(camera.device_sn, lens_view=lens_view) as stream:
        await anext(aiter(stream))
        if refused:
            await _refuses_zoom(hub, camera.device_sn, *_FIXED_LENS)
            assert fake.zoom_writes == []
        else:
            assert hub.zoom_refusal(camera.device_sn) is None
            await hub.async_set_zoom(camera.device_sn, 3)
            assert fake.zoom_writes == [3]


async def test_a_later_view_closed_first_leaves_the_fixed_lens_view_in_force(
    station: Station, fake: FakeStation
) -> None:
    """Two views on one channel: closing the later stacked view leaves the fixed lens's
    view open, and the camera still gets no zoom."""
    camera = _two_lens_camera()
    hub = Station(station.device, station.session, sub_devices=[camera])
    async with await hub.async_open_live(camera.device_sn, lens_view=LensView.SUB) as stream:
        await anext(aiter(stream))
    async with await hub.async_open_live(camera.device_sn, lens_view=LensView.MAIN) as main:
        await anext(aiter(main))
        stacked = await hub.async_open_live(camera.device_sn, lens_view=LensView.STACKED)
        assert [v[2] for v in hub._open_views[3]] == [LensView.MAIN, LensView.STACKED]
        await hub.async_set_zoom(camera.device_sn, 2)
        await stacked.aclose()
        await _refuses_zoom(hub, camera.device_sn, *_FIXED_LENS)
    assert fake.zoom_writes == [2]


@pytest.mark.parametrize(
    ("sent", "refused"),
    [((LensView.MAIN, LensView.STACKED), False), ((LensView.STACKED, LensView.MAIN), True)],
)
async def test_the_view_sent_last_counts_when_opens_complete_out_of_order(
    station: Station,
    fake: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    sent: tuple[LensView, LensView],
    refused: bool,
) -> None:
    """Two opens on one channel whose replies come back in reverse order: the layout of
    the open sent last decides the lens rule."""
    camera = _two_lens_camera()
    hub = Station(station.device, station.session, sub_devices=[camera])
    entered = {view: asyncio.Event() for view in sent}
    release = {view: asyncio.Event() for view in sent}

    async def held_open(_channel: int, *, live_view: Any, **_kwargs: Any) -> SimpleNamespace:
        entered[live_view.view].set()
        await release[live_view.view].wait()
        return SimpleNamespace(closed=False)

    monkeypatch.setattr(hub.session, "async_open_live", held_open)
    async with asyncio.timeout(5):
        tasks = []
        for view in sent:
            tasks.append(asyncio.create_task(hub.async_open_live(camera.device_sn, lens_view=view)))
            await entered[view].wait()
        for view, task in zip(reversed(sent), reversed(tasks), strict=True):
            release[view].set()
            await task
    if refused:
        await _refuses_zoom(hub, camera.device_sn, *_FIXED_LENS)
        assert fake.zoom_writes == []
    else:
        await hub.async_set_zoom(camera.device_sn, 3)
        assert fake.zoom_writes == [3]


async def test_the_lens_rule_refuses_nothing_without_an_open_view(
    station: Station, fake: FakeStation
) -> None:
    """With no live view open, or after the fixed lens's view closed, the camera zooms."""
    camera = _two_lens_camera()
    hub = Station(station.device, station.session, sub_devices=[camera])
    await hub.async_set_zoom(camera.device_sn, 2)
    async with await hub.async_open_live(camera.device_sn, lens_view=LensView.MAIN) as stream:
        await anext(aiter(stream))
    await hub.async_set_zoom(camera.device_sn, 3)
    assert fake.zoom_writes == [2, 3]


@pytest.mark.parametrize(("view_mode", "refusal"), [("12", _DUAL), ("0", _FIXED_LENS)])
async def test_a_dual_view_refusal_comes_before_the_lens_rule(
    station: Station,
    monkeypatch: pytest.MonkeyPatch,
    view_mode: str,
    refusal: tuple[ZoomRefusal, str],
) -> None:
    """A camera whose product zooms in single view only, listing lenses and showing its
    fixed lens alone: in dual view the refusal names the dual view, in single view the
    fixed lens."""
    dump = ParamDump()
    dump.devices = {3: {6243: view_mode}}
    monkeypatch.setattr(station.session, "merged_params", lambda: dump)
    camera = dataclasses.replace(
        PAIRED_PTZ,
        device_sn="T8170P2000054321",
        channel=3,
        raw={
            "device_new_pn": "T8170",
            "params": [{"param_type": 9240, "param_value": _LENS_LIST}],
        },
    )
    hub = Station(station.device, station.session, sub_devices=[camera])
    hub._record_view(3, 0, SimpleNamespace(closed=False), LensView.MAIN)
    await _refuses_zoom(hub, camera.device_sn, *refusal)


async def test_zoom_refusal_and_set_zoom_agree_over_every_zoom_model_and_view_state(
    station: Station, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every zoom model and one without zoom, with and without a lens list, in each
    reported view mode and open lens view: ``zoom_refusal`` names the refusal
    ``async_set_zoom`` raises, and None exactly where the zoom is sent."""
    dump = ParamDump()
    monkeypatch.setattr(station.session, "merged_params", lambda: dump)
    seen: set[ZoomRefusal | None] = set()
    for code in (*ZOOM_VIEW_GATES, "T8410"):
        for lens_list in (_LENS_LIST, None):
            params = [] if lens_list is None else [{"param_type": 9240, "param_value": lens_list}]
            camera = dataclasses.replace(
                PAIRED_PTZ,
                device_sn=f"{code[:5]}P2000054321",
                channel=3,
                raw={"device_new_pn": code, "params": params},
            )
            hub = Station(station.device, station.session, sub_devices=[camera])
            sent: list[Any] = []

            async def record(recipe: Any, _target: int, sent: list[Any] = sent) -> None:
                sent.append(recipe)

            monkeypatch.setattr(hub, "_ptz_recipe", record)
            for view_mode in (None, "", "0", "12", "7"):
                dump.devices = {} if view_mode is None else {3: {6243: view_mode}}
                for view in (None, *LensView):
                    hub._open_views.clear()
                    if view is not None:
                        hub._record_view(3, 0, SimpleNamespace(closed=False), view)
                    refusal = hub.zoom_refusal(camera.device_sn)
                    seen.add(refusal)
                    case = (code, lens_list is not None, view_mode, view)
                    if refusal is None:
                        await hub.async_set_zoom(camera.device_sn, 1)
                        assert len(sent) == 1, case
                        sent.clear()
                        continue
                    with pytest.raises(ZoomRefusedError) as raised:
                        await hub.async_set_zoom(camera.device_sn, 1)
                    assert raised.value.reason is refusal, case
                    assert sent == [], case
    assert seen == {None, *ZoomRefusal}


async def test_zoom_refusal_sends_nothing(fake: FakeStation) -> None:
    """The answer comes from what the station holds: no query reaches the station."""
    fake.params[0][6243] = "12"
    st = await _paired(fake, PAIRED_PTZ)
    try:
        received = len(fake.received)
        assert st.zoom_refusal(PAIRED_PTZ.device_sn) is ZoomRefusal.DUAL_VIEW
        await asyncio.sleep(0.05)
        assert len(fake.received) == received
    finally:
        await st.async_close()


@pytest.mark.parametrize(
    ("code", "levels", "top"),
    [
        # the app's levels cap the zoom
        ("T8172", (1, 3), 3.0),
        ("T8180", (1, 3, 5), 5.0),
        # verified on hardware over 1-12
        ("T8170", (1, 3), MAX_ZOOM),
        # on a T8170 serial, but another product: the app's levels
        ("T8170E", (1, 3), 3.0),
        # no zoom declared
        ("T8410", (), MAX_ZOOM),
    ],
)
def test_the_zoom_levels_and_the_largest_zoom(
    station: Station, code: str, levels: tuple[int, ...], top: float
) -> None:
    camera = dataclasses.replace(
        PAIRED_PTZ, device_sn=f"{code[:5]}P2000054321", raw={"device_new_pn": code}
    )
    hub = Station(station.device, station.session, sub_devices=[camera])
    assert hub.zoom_levels(camera.device_sn) == levels
    assert hub.max_zoom(camera.device_sn) == top


@pytest.mark.parametrize(
    ("support", "top"), [(Support.VERIFIED, MAX_ZOOM), (Support.DECLARED, 3.0)]
)
def test_only_a_verified_zoom_grade_lifts_the_app_levels(
    station: Station, monkeypatch: pytest.MonkeyPatch, support: Support, top: float
) -> None:
    camera = dataclasses.replace(PAIRED_PTZ, raw={"device_new_pn": "T8170"})
    hub = Station(station.device, station.session, sub_devices=[camera])
    monkeypatch.setattr(hub, "ptz_support", lambda *_: Evidence(support, "profile"))
    assert hub.max_zoom(camera.device_sn) == top


async def test_a_t8170e_zooms_up_to_its_app_levels_only(fake: FakeStation) -> None:
    """A T8170E shares the T8170's serial prefix, not its verified 1-12 range."""
    camera = dataclasses.replace(PAIRED_PTZ, raw={"device_new_pn": "T8170E"})
    st = await _paired(fake, camera)
    try:
        assert st.ptz_support(camera.device_sn, Capability.PTZ_ZOOM).support is (Support.VERIFIED)
        with pytest.raises(ValueError, match=r"1\.\.3 for this model"):
            await st.async_set_zoom(camera.device_sn, 4)
        assert fake.zoom_writes == []
    finally:
        await st.async_close()


async def test_a_zoom_above_the_models_levels_sends_nothing(fake: FakeStation) -> None:
    camera = dataclasses.replace(PAIRED_PTZ, device_sn="T8172P2000054321", device_type=89)
    st = await _paired(fake, camera)
    try:
        for zoom in (3.5, 13):
            with pytest.raises(ValueError, match=r"1\.\.3 for this model"):
                await st.async_set_zoom(camera.device_sn, zoom)
        assert fake.zoom_writes == []
        await st.async_set_zoom(camera.device_sn, 1)
        await st.async_set_zoom(camera.device_sn, 3)
        assert fake.zoom_writes == [1, 3]
    finally:
        await st.async_close()


async def test_pan_tilt_unsupported(station: Station, fake: FakeStation) -> None:
    with pytest.raises(UnsupportedError, match="has no pan/tilt control"):
        await station.async_pan_tilt(SYNTHETIC.camera_sn, PanTilt.LEFT, settle=0)


async def test_goto_preset_turns_without_opening_a_stream(
    standalone_station: Station, fake: FakeStation
) -> None:
    await standalone_station.async_goto_preset("T8170P2000054321", 2, settle=0)

    assert fake.preset_gotos == [2]
    assert fake.gotos_while_streaming == [False]
    assert fake.live_opens == []


async def test_goto_preset_keeps_a_running_live_stream(
    standalone_station: Station, fake: FakeStation
) -> None:
    """A go-to while the camera streams turns it and leaves the stream running."""
    stream = await standalone_station.async_open_live("T8170P2000054321")
    async with stream:
        await anext(aiter(stream))
        await standalone_station.async_goto_preset("T8170P2000054321", 2, settle=0)
        before = fake.media_frames_sent
        async with asyncio.timeout(5):
            while fake.media_frames_sent <= before:
                await anext(aiter(stream))
        assert not stream.closed

    assert fake.gotos_while_streaming == [True]
    assert fake.live_opens == [0]


async def test_streaming_recorders_name_the_channel_that_streams(fake: FakeStation) -> None:
    """On a HomeBase, a preset read and a go-to of one camera while another camera streams
    are recorded as not streaming; the same on the streaming camera are recorded as
    streaming."""
    fake.params[2] = dict(fake.params.get(0, {}))
    fake.relayed_channels = {2}

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn, credentials, host="127.0.0.1", port=fake.discovery_port
    )
    st = Station(STATION, session, sub_devices=[CAMERA, PAIRED_PTZ])
    try:
        await st.async_update()
        async with asyncio.timeout(10):
            for streaming in (CAMERA, PAIRED_PTZ):
                stream = await st.async_open_live(streaming.device_sn)
                async with stream:
                    await anext(aiter(stream))
                    await st.async_refresh_presets(PAIRED_PTZ.device_sn)
                    await st.async_goto_preset(PAIRED_PTZ.device_sn, 2, settle=0)
    finally:
        await st.async_close()

    assert fake.live_opens == [0, 2]
    assert fake.preset_queries_while_streaming == [False, True]
    assert fake.gotos_while_streaming == [False, True]


async def test_goto_preset_and_live_open_at_a_preset_unsupported(
    station: Station, fake: FakeStation
) -> None:
    with pytest.raises(UnsupportedError):
        await station.async_goto_preset(SYNTHETIC.camera_sn, 1, settle=0)
    with pytest.raises(UnsupportedError):
        await station.async_open_live(SYNTHETIC.camera_sn, preset=1)

    assert fake.preset_gotos == []
    assert fake.live_opens == []


async def test_settle_none_is_the_library_default_read_at_call_time(
    standalone_station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``settle=None`` resolves the module constant when called, so a caller can pass
    "the default" through and a test can shorten it by patching the constant."""
    monkeypatch.setattr(station_mod, "PTZ_SETTLE_SECONDS", 0.01)
    monkeypatch.setattr(station_mod, "PRESET_SETTLE_SECONDS", 0.01)

    async with asyncio.timeout(3):
        await standalone_station.async_pan_tilt("T8170P2000054321", PanTilt.LEFT, settle=None)
        await standalone_station.async_goto_preset("T8170P2000054321", 1, settle=None)
        await standalone_station.async_goto_preset("T8170P2000054321", 2)
        image = await standalone_station.async_preset_image("T8170P2000054321", 1, settle=None)

    assert image.preset == 1
    assert fake.preset_gotos == [1, 2, 1]


@pytest.mark.parametrize("call", ["pan_tilt", "goto_preset"])
async def test_settle_waits_the_patched_default_or_the_given_seconds(
    standalone_station: Station, monkeypatch: pytest.MonkeyPatch, call: str
) -> None:
    """Without ``settle`` a move waits the module default as patched when called; a given
    ``settle`` replaces it."""
    monkeypatch.setattr(station_mod, "PTZ_SETTLE_SECONDS", 0.4)
    monkeypatch.setattr(station_mod, "PRESET_SETTLE_SECONDS", 0.4)
    loop = asyncio.get_running_loop()

    async def move(settle: float | None) -> float:
        start = loop.time()
        if call == "pan_tilt":
            await standalone_station.async_pan_tilt("T8170P2000054321", PanTilt.LEFT, settle=settle)
        else:
            await standalone_station.async_goto_preset("T8170P2000054321", 1, settle=settle)
        return loop.time() - start

    async with asyncio.timeout(5):
        assert 0.4 <= await move(None) < 1.4
        assert await move(0) < 0.4


async def test_goto_preset_refuses_an_empty_slot(
    standalone_station: Station, fake: FakeStation
) -> None:
    await standalone_station.async_refresh_presets("T8170P2000054321")
    with pytest.raises(UnsupportedError):
        await standalone_station.async_goto_preset("T8170P2000054321", 5, settle=0)

    assert fake.preset_gotos == []


async def test_open_live_at_a_preset_turns_then_opens(
    standalone_station: Station, fake: FakeStation
) -> None:
    stream = await standalone_station.async_open_live("T8170P2000054321", preset=2)
    async with stream:
        await anext(aiter(stream))

    commands = [b["commandType"] for b in fake.doorbell_payloads]
    assert commands.index(6035) < commands.index(1000)
    assert fake.preset_gotos == [2]
    assert fake.gotos_while_streaming == [False]
    assert fake.live_opens == [0]


async def test_open_live_at_a_preset_refuses_before_sending(
    standalone_station: Station, fake: FakeStation
) -> None:
    with pytest.raises(ValueError, match="device_sn"):
        await standalone_station.async_open_live(channel=0, preset=2)
    await standalone_station.async_refresh_presets("T8170P2000054321")
    with pytest.raises(UnsupportedError):
        await standalone_station.async_open_live("T8170P2000054321", preset=5)

    assert fake.preset_gotos == []
    assert fake.live_opens == []


async def test_store_preset_reads_back(standalone_station: Station, fake: FakeStation) -> None:
    slots = await standalone_station.async_store_preset("T8170P2000054321", 3)

    assert fake.preset_stores == [3]
    assert next(s for s in slots if s.index == 3).enabled
    assert standalone_station.presets("T8170P2000054321") == slots


async def test_store_preset_full_camera_raises(
    standalone_station: Station, fake: FakeStation
) -> None:
    """A full camera receipts the store and keeps its slots: the read-back must catch it."""
    for point in fake.preset_points:
        point["enable"] = int(point["index"] < MAX_PRESET_SLOTS)

    with pytest.raises(CommandNotAppliedError):
        await standalone_station.async_store_preset("T8170P2000054321", 7)

    assert fake.preset_stores == [7]
    assert not any(p["index"] == 7 and p["enable"] for p in fake.preset_points)


async def test_delete_preset_frees_the_slot(standalone_station: Station, fake: FakeStation) -> None:
    slots = await standalone_station.async_delete_preset("T8170P2000054321", 2)

    assert fake.preset_deletes == [2]
    assert not next(s for s in slots if s.index == 2).enabled


async def test_delete_of_the_default_slot_leaves_no_default(
    standalone_station: Station, fake: FakeStation
) -> None:
    """Deleting the default slot clears its default flag: no default until one is set."""
    await standalone_station.async_refresh_presets("T8170P2000054321")
    events: list[Event] = []
    standalone_station.subscribe(events.append)

    await standalone_station.async_delete_preset("T8170P2000054321", 0)

    assert standalone_station.default_preset("T8170P2000054321") is None
    changed = [e for e in events if isinstance(e, PresetsChanged)]
    assert len(changed) == 1
    assert not any(s.is_default for s in changed[0].presets)


def _stores(fake: FakeStation) -> list[dict[str, Any]]:
    return [b["data"] for b in fake.doorbell_payloads if b.get("commandType") == 6032]


def _reads(fake: FakeStation) -> int:
    return len([b for b in fake.doorbell_payloads if b.get("commandType") == 6034])


async def test_save_preset_stores_into_the_lowest_free_slot(
    standalone_station: Station, fake: FakeStation
) -> None:
    events: list[Event] = []
    standalone_station.subscribe(events.append)
    assert standalone_station.free_preset("T8170P2000054321") is None

    saved = await standalone_station.async_save_preset("T8170P2000054321")

    assert saved == PresetPosition(index=3, enabled=True, zoom=1, is_default=False)
    assert fake.preset_stores == [3]
    assert fake.default_preset_sets == []
    assert standalone_station.default_preset("T8170P2000054321") == 0
    assert standalone_station.free_preset("T8170P2000054321") == 4
    assert any(
        isinstance(e, PresetsChanged) and any(s.index == 3 and s.enabled for s in e.presets)
        for e in events
    )


async def test_save_preset_rereads_the_slots_before_choosing(
    standalone_station: Station, fake: FakeStation
) -> None:
    """A slot stored elsewhere since the last read is never overwritten by a free-slot save."""
    await standalone_station.async_refresh_presets("T8170P2000054321")
    fake.preset_points[3]["enable"] = 1

    saved = await standalone_station.async_save_preset("T8170P2000054321")

    assert saved.index == 4
    assert fake.preset_stores == [4]


async def test_save_preset_refuses_a_full_cache_before_sending(
    standalone_station: Station, fake: FakeStation
) -> None:
    for point in fake.preset_points:
        point["enable"] = int(point["index"] < MAX_PRESET_SLOTS)
    await standalone_station.async_refresh_presets("T8170P2000054321")
    reads = _reads(fake)
    assert standalone_station.free_preset("T8170P2000054321") is None

    for preset in (None, 7):
        with pytest.raises(CommandNotAppliedError, match="delete one first"):
            await standalone_station.async_save_preset("T8170P2000054321", preset=preset)

    assert fake.preset_stores == []
    assert _reads(fake) == reads


async def test_save_preset_refuses_a_camera_found_full_by_the_read(
    standalone_station: Station, fake: FakeStation
) -> None:
    for point in fake.preset_points:
        point["enable"] = int(point["index"] < MAX_PRESET_SLOTS)

    with pytest.raises(CommandNotAppliedError, match="delete one first") as err:
        await standalone_station.async_save_preset("T8170P2000054321")

    assert err.value.command == 6032
    assert standalone_station.free_preset("T8170P2000054321") is None
    assert fake.preset_stores == []


async def test_full_camera_raises_preset_slots_full_with_the_slots(
    standalone_station: Station, fake: FakeStation
) -> None:
    """A full camera raises PresetSlotsFullError carrying the cap and the slots in use."""
    for point in fake.preset_points:
        point["enable"] = int(point["index"] < MAX_PRESET_SLOTS)

    with pytest.raises(PresetSlotsFullError) as err:
        await standalone_station.async_save_preset("T8170P2000054321")

    assert err.value.slots == MAX_PRESET_SLOTS
    assert err.value.in_use == tuple(range(MAX_PRESET_SLOTS))
    assert isinstance(err.value, CommandNotAppliedError)
    assert fake.preset_stores == []


async def test_save_preset_make_default_not_applied_keeps_the_store(
    standalone_station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A default write that does not take raises for 6242; the stored slot stays."""
    original_on_command = fake._on_command

    def drop_6242(obj: dict[str, Any], subheader: bytes) -> None:
        if obj.get("cmd") != 6242:
            original_on_command(obj, subheader)

    monkeypatch.setattr(fake, "_on_command", drop_6242)

    with pytest.raises(CommandNotAppliedError) as err:
        await standalone_station.async_save_preset("T8170P2000054321", make_default=True)

    assert err.value.command == 6242
    slots = standalone_station.presets("T8170P2000054321")
    assert slots is not None
    assert next(s for s in slots if s.index == 3).enabled
    assert standalone_station.default_preset("T8170P2000054321") == 0


async def test_save_preset_restores_an_enabled_slot_when_named(
    standalone_station: Station, fake: FakeStation
) -> None:
    """A named slot is stored as asked, in use or not; a full camera still re-stores one."""
    for point in fake.preset_points:
        point["enable"] = int(point["index"] < MAX_PRESET_SLOTS)
    await standalone_station.async_refresh_presets("T8170P2000054321")

    saved = await standalone_station.async_save_preset("T8170P2000054321", preset=2)

    assert saved.index == 2
    assert saved.enabled
    assert fake.preset_stores == [2]


async def test_save_preset_make_default(standalone_station: Station, fake: FakeStation) -> None:
    saved = await standalone_station.async_save_preset(
        "T8170P2000054321", make_default=True, confirm=True
    )

    assert saved == PresetPosition(index=3, enabled=True, zoom=1, is_default=True)
    assert _stores(fake) == [{"settingstate": 1, "value": 3}]
    assert fake.default_preset_sets == [(3, 1)]
    assert standalone_station.default_preset("T8170P2000054321") == 3


async def test_store_preset_passes_confirm_flag(
    standalone_station: Station, fake: FakeStation
) -> None:
    await standalone_station.async_store_preset("T8170P2000054321", 3, confirm=True)
    assert _stores(fake) == [{"settingstate": 1, "value": 3}]


async def test_a_save_goes_through_the_station_methods_a_consumer_patches(
    standalone_station: Station, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``async_save_preset`` reads, stores and makes default through the station's public
    methods, so a patch of any of them on :class:`Station` applies."""
    calls: list[str] = []
    for name in (
        "presets",
        "async_refresh_presets",
        "async_store_preset",
        "async_set_default_preset",
    ):
        real = getattr(Station, name)

        def spy(self: Station, *args: Any, _real: Any = real, _name: str = name, **kw: Any) -> Any:
            calls.append(_name)
            return _real(self, *args, **kw)

        monkeypatch.setattr(Station, name, spy)
    await standalone_station.async_save_preset("T8170P2000054321", make_default=True)
    assert set(calls) == {
        "presets",
        "async_refresh_presets",
        "async_store_preset",
        "async_set_default_preset",
    }


async def test_save_preset_rejects_a_slot_outside_the_camera(
    standalone_station: Station, fake: FakeStation
) -> None:
    await standalone_station.async_refresh_presets("T8170P2000054321")

    for preset in (-1, 10):
        with pytest.raises(UnsupportedError):
            await standalone_station.async_save_preset("T8170P2000054321", preset=preset)

    assert fake.preset_stores == []


async def test_save_preset_unsupported_model(station: Station, fake: FakeStation) -> None:
    with pytest.raises(UnsupportedError):
        await station.async_save_preset(SYNTHETIC.camera_sn)
    assert fake.doorbell_payloads == []


async def test_preset_edits_reject_a_slot_outside_the_camera(
    standalone_station: Station, fake: FakeStation
) -> None:
    await standalone_station.async_refresh_presets("T8170P2000054321")
    for call in (
        standalone_station.async_store_preset("T8170P2000054321", 99),
        standalone_station.async_delete_preset("T8170P2000054321", -1),
        standalone_station.async_preset_picture("T8170P2000054321", 42),
    ):
        with pytest.raises(UnsupportedError) as err:
            await call
        assert not isinstance(err.value, PtzActionUnsupportedError)

    assert fake.preset_stores == []
    assert fake.preset_deletes == []
    assert fake.preset_picture_requests == []


async def test_preset_picture_returns_the_stored_jpeg(
    standalone_station: Station, fake: FakeStation
) -> None:
    fake.preset_pictures[1] = b"\xff\xd8JFIF\x00\x01\x02"

    assert await standalone_station.async_preset_picture("T8170P2000054321", 1) == (
        b"\xff\xd8JFIF\x00\x01\x02"
    )
    assert fake.preset_picture_requests == [1]


async def test_preset_picture_of_an_empty_slot_is_none(
    standalone_station: Station, fake: FakeStation
) -> None:
    """An empty slot answers an empty string; that is an answer, not a protocol error."""
    assert await standalone_station.async_preset_picture("T8170P2000054321", 4) is None


async def test_a_busy_preset_command_is_sent_once_more_at_once(
    standalone_station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Receipt code 1 ("still moving"): the recipe is sent once more, and its answer is
    taken."""
    codes = iter([1, 0])
    monkeypatch.setattr(fake, "doorbell_receipt_code", lambda: next(codes, 0))

    slots = await standalone_station.async_refresh_presets("T8170P2000054321")

    assert len(slots) == 10
    assert len([b for b in fake.doorbell_payloads if b.get("commandType") == 6034]) == 2


async def test_live_camera_image_rereads_presets_ptz(
    standalone_station: Station, fake: FakeStation
) -> None:
    events: list[Event] = []
    standalone_station.subscribe(events.append)

    await standalone_station.async_camera_image("T8170P2000054321", source=ImageSource.LIVE)
    preset_events = [e for e in events if isinstance(e, PresetsChanged)]
    assert len(preset_events) == 1


async def test_live_camera_image_no_presets_t8160(station: Station, fake: FakeStation) -> None:
    events: list[Event] = []
    station.subscribe(events.append)

    await station.async_camera_image(SYNTHETIC.camera_sn, source=ImageSource.LIVE)
    preset_events = [e for e in events if isinstance(e, PresetsChanged)]
    assert len(preset_events) == 0


async def test_fresh_keyframe_logic(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(station_mod, "FRESH_KEYFRAME_WINDOW", 0.1)

    class FakeStream:
        def __init__(self, frames: list[MediaFrame], delays: list[float]):
            self.frames = frames
            self.delays = delays
            self.idx = 0

        def __aiter__(self) -> FakeStream:
            return self

        async def __anext__(self) -> MediaFrame:
            if self.idx >= len(self.frames):
                raise StopAsyncIteration
            frame = self.frames[self.idx]
            delay = self.delays[self.idx]
            self.idx += 1
            await asyncio.sleep(delay)
            return frame

    f1 = MediaFrame(kind=MediaKind.VIDEO, data=b"1", is_keyframe=True)
    f2 = MediaFrame(kind=MediaKind.VIDEO, data=b"2", is_keyframe=True)

    stream1 = FakeStream([f1, f2], [0, 0.05])
    res1 = await station_mod._fresh_keyframe(stream1)  # type: ignore[arg-type]
    assert res1 == b"2"

    stream2 = FakeStream([f1, f2], [0, 0.2])
    res2 = await station_mod._fresh_keyframe(stream2)  # type: ignore[arg-type]
    assert res2 == b"1"


class _TimedStream:
    """Frames as ``(delay before it, frame)``; ends after the last one."""

    def __init__(self, frames: list[tuple[float, MediaFrame]]) -> None:
        self._frames = list(frames)

    def __aiter__(self) -> _TimedStream:
        return self

    async def __anext__(self) -> MediaFrame:
        if not self._frames:
            raise StopAsyncIteration
        delay, frame = self._frames.pop(0)
        await asyncio.sleep(delay)
        return frame


def _key(tag: bytes, width: int, height: int) -> MediaFrame:
    return MediaFrame(kind=MediaKind.VIDEO, data=tag, is_keyframe=True, width=width, height=height)


def _p(width: int, height: int) -> MediaFrame:
    return MediaFrame(kind=MediaKind.VIDEO, data=b"p", width=width, height=height)


class _EndingStream:
    """One keyframe, taken ``delay`` seconds after the first read and delivered ``held``
    seconds after that; ``closed`` and ``ended`` take the given values once it is
    delivered."""

    def __init__(self, *, closed: bool, ended: bool, delay: float = 0.0, held: float = 0.0) -> None:
        self.closed = self.ended = False
        self._then = (closed, ended)
        self._sent = False
        self._delay, self._held = delay, held

    async def __aenter__(self) -> _EndingStream:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        return None

    def keep_open(self) -> contextlib.nullcontext[None]:
        return contextlib.nullcontext()

    def __aiter__(self) -> _EndingStream:
        return self

    async def __anext__(self) -> MediaFrame:
        if self._sent:
            raise StopAsyncIteration
        self._sent = True
        await asyncio.sleep(self._delay)
        frame = dataclasses.replace(_key(b"held", 1280, 720), received_at=time.monotonic())
        await asyncio.sleep(self._held)
        self.closed, self.ended = self._then
        return frame


@pytest.mark.parametrize(
    ("closed", "ended"),
    [
        (False, False),  # delivered at a live stream's wait, the stream still open
        (True, False),  # queued before the stream failed
        (True, True),  # delivered by the stream's idle end
    ],
)
@pytest.mark.parametrize("early", [True, False])
async def test_a_settled_keyframe_is_judged_by_when_it_arrived(
    standalone_station: Station,
    monkeypatch: pytest.MonkeyPatch,
    *,
    closed: bool,
    ended: bool,
    early: bool,
) -> None:
    """A keyframe that arrived before the settle deadline may show the camera still
    turning: it is not taken, however late it is read. One that arrived after it is
    taken, also when the stream's end delivered it."""
    settle = 0.1

    async def live(channel: int, **_kwargs: Any) -> _EndingStream:
        if early:  # taken at once, delivered past the deadline
            return _EndingStream(closed=closed, ended=ended, held=2 * settle)
        return _EndingStream(closed=closed, ended=ended, delay=2 * settle)

    monkeypatch.setattr(standalone_station, "_session_live", live)
    settled = standalone_station._ptz._settled_keyframe("T8170P2000054321", 0, settle, wait=False)
    if early:
        with pytest.raises(DeviceTimeoutError, match="before the camera settled"):
            await settled
    else:
        assert await settled == b"held"


async def test_a_keyframe_held_across_a_quiet_gap_past_the_settle_is_not_taken(
    standalone_station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A preset image's keyframe that arrived before the settle deadline and was delivered
    after it, at the live wait of a quiet gap (the stream still open), is not taken: the
    keyframe taken is one sent after the gap."""
    monkeypatch.setattr(session_mod, "MEDIA_LIVE_WAIT", 0.6)
    monkeypatch.setattr(station_mod, "PRESET_STREAM_IDLE_SECONDS", 5.0)
    fake.live_pause = (1, 1.2)  # the first keyframe, then 1.2 s without media
    started = time.monotonic()
    async with asyncio.timeout(5):
        data = await standalone_station._ptz._settled_keyframe(
            "T8170P2000054321", 0, 0.3, wait=False
        )
    assert data == MEDIA_KEYFRAME
    assert time.monotonic() - started >= 1.2, "the keyframe taken came after the gap"
    assert fake.media_frames_sent > 1


async def test_a_held_size_keyframe_waits_out_the_climb() -> None:
    """A woken T8170's climb: the keyframe that opened the size the stream settled on."""
    climb = [
        (0.0, _key(b"stale", 2880, 1616)),  # replayed from the previous stream
        (0.0, _key(b"720", 1280, 720)),
        (0.02, _p(1280, 720)),
        (0.02, _key(b"1080", 1920, 1080)),
        (0.02, _p(1920, 1080)),
        (0.02, _key(b"full", 2880, 1616)),
        (0.02, _p(2880, 1616)),
        (0.02, _key(b"full-later", 2880, 1616)),
        (0.2, _p(2880, 1616)),
    ]
    frame = await station_mod._held_size_keyframe(_TimedStream(climb), 0.1, 5.0)  # type: ignore[arg-type]
    assert (frame.data, frame.width, frame.height) == (b"full", 2880, 1616)


async def test_a_held_size_keyframe_is_bounded_and_keeps_the_largest() -> None:
    """Sizes that never hold: the bound ends the wait with the largest one seen."""
    flapping = [(0.0, _key(b"a", 1280, 720))]
    for n in range(40):
        size = (1920, 1080) if n % 2 else (1280, 720)
        flapping.append((0.02, _key(b"big" if n % 2 else b"a", *size)))
    started = time.monotonic()
    frame = await station_mod._held_size_keyframe(_TimedStream(flapping), 0.1, 0.3)  # type: ignore[arg-type]
    assert time.monotonic() - started < 0.6
    assert (frame.width, frame.height) == (1920, 1080)


@pytest.mark.parametrize(("settle", "bound"), [(0.1, 5.0), (5.0, 0.1)])
async def test_a_held_size_keyframe_ends_on_time_when_the_stream_goes_quiet(
    settle: float, bound: float
) -> None:
    """No frame after the first keyframes: the wait ends at the earlier of settle and bound."""
    quiet = [(0.0, _key(b"stale", 1280, 720)), (0.0, _key(b"720", 1280, 720)), (2.0, _p(1, 1))]
    started = time.monotonic()
    frame = await station_mod._held_size_keyframe(_TimedStream(quiet), settle, bound)  # type: ignore[arg-type]
    assert time.monotonic() - started < 1.0
    assert frame.data == b"720"


async def test_a_held_size_keyframe_returns_what_it_has_when_the_stream_ends() -> None:
    frames = [(0.0, _key(b"720", 1280, 720)), (0.0, _key(b"1080", 1920, 1080))]
    frame = await station_mod._held_size_keyframe(_TimedStream(frames), 5.0, 30.0)  # type: ignore[arg-type]
    assert frame.data == b"1080"
    with pytest.raises(DeviceTimeoutError):
        await station_mod._held_size_keyframe(_TimedStream([(0.0, _p(1, 1))]), 5.0, 30.0)  # type: ignore[arg-type]


async def test_a_live_image_carries_its_size_and_full_resolution_waits_for_it(
    standalone_station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(station_mod, "SETTLE_STANDALONE", 0.1)
    fake.live_keyframe_sizes = [(1280, 720), (1920, 1080), (2880, 1616)]
    sn = "T8170P2000054321"
    first = await standalone_station.async_camera_image(sn, ImageSource.LIVE)
    assert first.width is not None
    assert (first.width, first.height) != (2880, 1616)  # a rung of the climb
    async with asyncio.timeout(5):  # the real settle would wait 6 s per image
        full = await standalone_station.async_camera_image(
            sn, ImageSource.LIVE, full_resolution=True
        )
        assert (full.width, full.height) == (2880, 1616)
        assert full.data == MEDIA_KEYFRAME
        event = _standalone_detection(datetime.now().astimezone())
        hd = await standalone_station.async_event_image(
            event, ImageSource.LIVE, full_resolution=True
        )
    assert (hd.source, hd.width, hd.height) == (ImageSource.LIVE, 2880, 1616)


async def test_full_resolution_waits_at_most_the_patched_bound(
    standalone_station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A size that changed and has not held for the settle window yet ends the wait at
    ``FULL_RESOLUTION_TIMEOUT`` as patched on ``station`` when called."""
    monkeypatch.setattr(station_mod, "SETTLE_STANDALONE", 30.0)
    monkeypatch.setattr(station_mod, "FULL_RESOLUTION_TIMEOUT", 0.3)
    fake.live_keyframe_sizes = [(1280, 720), (1920, 1080), (2880, 1616)]
    async with asyncio.timeout(3):
        image = await standalone_station.async_camera_image(
            "T8170P2000054321", ImageSource.LIVE, full_resolution=True
        )
    assert (image.width, image.height) == (2880, 1616)


async def test_a_standalone_detection_has_no_trigger_frame(
    standalone_station: Station, fake: FakeStation
) -> None:
    event = dataclasses.replace(
        _standalone_detection(datetime.now().astimezone()),
        video_path="/zx/hdd_data0/Camera00/clip.zxvideo",
    )
    with pytest.raises(UnsupportedError, match=r"(?i)standalone.*trigger"):
        await standalone_station.async_event_image(event, ImageSource.TRIGGER_FRAME)
    assert fake.conn_inits == 1  # no short-lived session was opened


def test_image_sources_available(station: Station, standalone_station: Station) -> None:
    assert station.image_sources(SYNTHETIC.camera_sn) == tuple(ImageSource)
    assert standalone_station.image_sources("T8170P2000054321") == (
        ImageSource.THUMBNAIL,
        ImageSource.LIVE,
    )
    with pytest.raises(UnsupportedError):
        station.image_sources("T8160P2000000000")


async def test_standalone_async_camera_image_trigger_frame_raises(
    standalone_station: Station, fake: FakeStation
) -> None:
    with pytest.raises(UnsupportedError, match=r"(?i)standalone.*trigger"):
        await standalone_station.async_camera_image("T8170P2000054321", ImageSource.TRIGGER_FRAME)
    assert fake.event_count_queries == 0


async def test_standalone_async_camera_image_thumbnail(
    standalone_station: Station, fake: FakeStation
) -> None:
    path = "/media/mmcblk0p1/Camera00/event/202609/20260917/20260917223859_snapshot.jpg"
    fake.event_summaries = {
        "T8170P2000054321": {
            "event_count": 3,
            "crop_hb3_path": path,
            "crop_cloud_path": "",
        }
    }
    image = b"\xff\xd8\xff\xe0" + bytes(400) + b"\xff\xd9"
    wrapped = v1_still(image, "T8170P2000054321", did=SYNTHETIC.did)
    fake.images[path] = wrapped

    cam_img = await standalone_station.async_camera_image("T8170P2000054321", ImageSource.THUMBNAIL)
    assert cam_img.source is ImageSource.THUMBNAIL
    assert cam_img.data == image
    assert cam_img.content_type == JPEG_CONTENT_TYPE
    assert cam_img.recorded_at == "2026-09-17 22:38:59"  # hygiene: ok
    assert cam_img.record_id is None


async def test_standalone_async_camera_image_thumbnail_no_event(
    standalone_station: Station, fake: FakeStation
) -> None:
    # A successful summary with zero rows, not a database that has not answered yet.
    fake.event_summaries = {standalone_station.serial: {"event_count": 0}}
    with pytest.raises(RecordNotFoundError):
        await standalone_station.async_camera_image("T8170P2000054321", ImageSource.THUMBNAIL)


@pytest.mark.parametrize("data", [_V8_STILL, _UNKNOWN_STILL], ids=["v8", "unknown"])
async def test_standalone_async_camera_image_thumbnail_rejects_non_jpeg_stills(
    standalone_station: Station, fake: FakeStation, data: bytes
) -> None:
    path = "/media/mmcblk0p1/Camera00/event/202609/20260917/20260917223859_snapshot.jpg"
    fake.event_summaries = {
        "T8170P2000054321": {
            "event_count": 3,
            "crop_hb3_path": path,
            "crop_cloud_path": "",
        }
    }
    fake.images[path] = data
    with pytest.raises(UnsupportedError) as info:
        await standalone_station.async_camera_image("T8170P2000054321", ImageSource.THUMBNAIL)
    _assert_still_refusal(info.value, data)


def _standalone_detection(at: datetime, *, unique_id: str | None = None) -> SecurityEvent:
    return SecurityEvent(
        source=EventSource.CLOUD,
        station_sn="T8170P2000054321",
        device_sn="T8170P2000054321",
        msg_type=18,
        event_type=3102,
        event_time_ms=int(at.timestamp() * 1000),
        unique_id=unique_id,
    )


def _newest_event_still(fake: FakeStation, taken: datetime) -> bytes:
    """Make the still named ``taken`` the camera's newest; its JPEG."""
    path = f"/media/mmcblk0p1/Camera00/event/{taken:%Y%m%d%H%M%S}_snapshot.jpg"
    fake.event_summaries = {
        "T8170P2000054321": {"event_count": 3, "crop_hb3_path": path, "crop_cloud_path": ""}
    }
    image = b"\xff\xd8\xff\xe0" + f"{taken:%H%M%S}".encode() + bytes(400) + b"\xff\xd9"
    fake.images[path] = v1_still(image, "T8170P2000054321", did=SYNTHETIC.did)
    return image


@pytest.mark.parametrize(
    ("still_after", "outcome"),
    [
        (2.0, "image"),
        (-10.0, "image"),
        (-12.0, "image"),
        (-15.0, "image"),
        (-16.0, "not written yet"),
        (-45.0, "not written yet"),
        (30.0, "image"),
        (31.0, "replaced"),
    ],
)
async def test_a_standalone_detection_gets_its_own_still(
    standalone_station: Station, fake: FakeStation, still_after: float, outcome: str
) -> None:
    """The newest still counts as the detection's only within the window around it."""
    trigger = datetime(2026, 10, 2, 20, 48, 50).astimezone()
    image = _newest_event_still(fake, trigger + timedelta(seconds=still_after))
    event = _standalone_detection(trigger)
    if outcome == "image":
        cam_img = await standalone_station.async_event_image(event, ImageSource.THUMBNAIL)
        assert cam_img.data == image
        assert cam_img.content_type == JPEG_CONTENT_TYPE
    else:
        with pytest.raises(RecordNotFoundError, match=outcome) as info:
            await standalone_station.async_event_image(event, ImageSource.THUMBNAIL)
        # Only a still older than the event is "ask again later".
        assert isinstance(info.value, StillNotWrittenError) is (outcome == "not written yet")
        if isinstance(info.value, StillNotWrittenError):
            assert info.value.offset == pytest.approx(still_after, abs=1.0)


async def test_an_earlier_detections_still_is_not_a_later_ones(
    standalone_station: Station, fake: FakeStation
) -> None:
    """A still returned for one detection is "not written yet" to the next, though its time
    fits, until the camera has a newer one; its own detection still gets it."""
    trigger = datetime(2026, 10, 2, 20, 48, 50).astimezone()
    first = _standalone_detection(trigger)
    second = _standalone_detection(trigger + timedelta(seconds=5))
    image = _newest_event_still(fake, trigger - timedelta(seconds=9))
    for _ in range(2):
        shown = await standalone_station.async_event_image(first, ImageSource.THUMBNAIL)
        assert shown.data == image
        with pytest.raises(StillNotWrittenError, match="not written yet") as info:
            await standalone_station.async_event_image(second, ImageSource.THUMBNAIL)
        assert info.value.offset == -14.0

    newer = _newest_event_still(fake, trigger - timedelta(seconds=4))
    shown = await standalone_station.async_event_image(second, ImageSource.THUMBNAIL)
    assert shown.data == newer
    third = _standalone_detection(trigger + timedelta(seconds=10))
    with pytest.raises(StillNotWrittenError):
        await standalone_station.async_event_image(third, ImageSource.THUMBNAIL)


async def test_a_fresh_detection_does_not_get_the_still_of_the_one_before(
    standalone_station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A still well before the detection counts only once the camera had time to write a
    newer one, whether or not an earlier detection was asked for."""
    trigger = datetime(2026, 10, 2, 20, 48, 50).astimezone()
    image = _newest_event_still(fake, trigger - timedelta(seconds=3))
    event = _standalone_detection(trigger)
    clock = SimpleNamespace(time=lambda: trigger.timestamp() + 11.9, monotonic=time.monotonic)
    monkeypatch.setattr("eufy_home_security.station.time", clock)
    with pytest.raises(StillNotWrittenError, match="not written yet") as info:
        await standalone_station.async_event_image(event, ImageSource.THUMBNAIL)
    assert info.value.offset == -3.0
    clock.time = lambda: trigger.timestamp() + 12
    shown = await standalone_station.async_event_image(event, ImageSource.THUMBNAIL)
    assert shown.data == image


async def test_a_fresh_detection_gets_a_still_at_its_time(
    standalone_station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    trigger = datetime(2026, 10, 2, 20, 48, 50).astimezone()
    image = _newest_event_still(fake, trigger - timedelta(seconds=2))
    clock = SimpleNamespace(time=trigger.timestamp, monotonic=time.monotonic)
    monkeypatch.setattr("eufy_home_security.station.time", clock)
    shown = await standalone_station.async_event_image(
        _standalone_detection(trigger), ImageSource.THUMBNAIL
    )
    assert shown.data == image


async def test_two_pushes_of_one_detection_a_second_apart_get_its_still(
    standalone_station: Station, fake: FakeStation
) -> None:
    trigger = datetime(2026, 10, 2, 20, 48, 50).astimezone()
    image = _newest_event_still(fake, trigger)
    for after, unique_id in ((0.5, "a"), (1.5, "b")):
        event = _standalone_detection(trigger + timedelta(seconds=after), unique_id=unique_id)
        shown = await standalone_station.async_event_image(event, ImageSource.THUMBNAIL)
        assert shown.data == image


@pytest.mark.parametrize(
    ("session_id", "body", "text"),
    [
        ("20261002204840", {"file_path": "/a/20261002204838.dat"}, "+0s from its session, +2s"),
        ("clip-7", {"file_path": "/a/clip.dat"}, "- from its session, -"),
        (None, {}, "- from its session, -"),
        ("20269902204840", {}, "- from its session, -"),
    ],
)
async def test_the_log_compares_the_still_with_the_names_a_push_carries(
    *,
    standalone_station: Station,
    fake: FakeStation,
    caplog: pytest.LogCaptureFixture,
    session_id: str | None,
    body: dict[str, str],
    text: str,
) -> None:
    trigger = datetime(2026, 10, 2, 20, 48, 50).astimezone()
    _newest_event_still(fake, trigger - timedelta(seconds=10))
    event = dataclasses.replace(
        _standalone_detection(trigger), session_id=session_id, raw={"payload": json.dumps(body)}
    )
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.station"):
        await standalone_station.async_event_image(event, ImageSource.THUMBNAIL)
    assert f"newest still is -10.0s from the event, {text} from its clip" in caplog.text
    assert ".dat" not in caplog.text


async def test_a_still_serves_every_detection_of_its_recording(
    standalone_station: Station, fake: FakeStation
) -> None:
    """A later detection of the same recording gets the returned still, and so does one at
    the first one's time; a later one of another recording does not."""
    trigger = datetime(2026, 10, 2, 20, 48, 50).astimezone()
    image = _newest_event_still(fake, trigger - timedelta(seconds=5))
    for after, unique_id in ((0, "clip1"), (0, "clip3"), (6, "clip1")):
        event = _standalone_detection(trigger + timedelta(seconds=after), unique_id=unique_id)
        shown = await standalone_station.async_event_image(event, ImageSource.THUMBNAIL)
        assert shown.data == image
    other = _standalone_detection(trigger + timedelta(seconds=3), unique_id="clip2")
    with pytest.raises(StillNotWrittenError):
        await standalone_station.async_event_image(other, ImageSource.THUMBNAIL)


async def test_a_still_returned_too_early_is_still_the_nearer_detections(
    standalone_station: Station, fake: FakeStation
) -> None:
    """A detection asked late gets the next one's still; the next one gets it too, since it
    lies nearer, and from then on it is that one's."""
    trigger = datetime(2026, 10, 2, 20, 48, 50).astimezone()
    image = _newest_event_still(fake, trigger + timedelta(seconds=13))
    for after in (0, 18):
        event = _standalone_detection(trigger + timedelta(seconds=after))
        shown = await standalone_station.async_event_image(event, ImageSource.THUMBNAIL)
        assert shown.data == image
    with pytest.raises(StillNotWrittenError):
        await standalone_station.async_event_image(
            _standalone_detection(trigger + timedelta(seconds=26)), ImageSource.THUMBNAIL
        )


async def test_a_still_that_failed_to_load_is_not_an_earlier_detections(
    standalone_station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only a returned still belongs to its detection."""
    trigger = datetime(2026, 10, 2, 20, 48, 50).astimezone()
    image = _newest_event_still(fake, trigger)

    async def no_reply(path: str, *, timeout: float | None = None) -> Any:
        raise DeviceTimeoutError("no reply")

    with monkeypatch.context() as patch:
        patch.setattr(standalone_station.session, "async_fetch_still", no_reply)
        with pytest.raises(DeviceTimeoutError):
            await standalone_station.async_event_image(
                _standalone_detection(trigger), ImageSource.THUMBNAIL
            )
    shown = await standalone_station.async_event_image(
        _standalone_detection(trigger + timedelta(seconds=5)), ImageSource.THUMBNAIL
    )
    assert shown.data == image


async def test_a_standalone_detection_passes_the_callers_timeout_to_each_query(
    standalone_station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """None reaches the event-count query and the still fetch, so each uses its own default."""
    trigger = datetime(2026, 10, 2, 20, 48, 50).astimezone()
    path = f"/media/mmcblk0p1/Camera00/event/{trigger:%Y%m%d%H%M%S}_snapshot.jpg"
    fake.event_summaries = {
        "T8170P2000054321": {"event_count": 1, "crop_hb3_path": path, "crop_cloud_path": ""}
    }
    image = b"\xff\xd8\xff\xe0" + bytes(400) + b"\xff\xd9"
    fake.images[path] = v1_still(image, "T8170P2000054321", did=SYNTHETIC.did)
    session = standalone_station.session
    passed: dict[str, Any] = {}
    summary, fetch = session.async_event_summary, session.async_fetch_still

    async def summary_spy(device_sn: str, *, timeout: float | None = None) -> Any:
        passed["event count"] = timeout
        return await summary(device_sn, timeout=timeout)

    async def fetch_spy(still_path: str, *, timeout: float | None = None) -> Any:
        passed["image fetch"] = timeout
        return await fetch(still_path, timeout=timeout)

    monkeypatch.setattr(session, "async_event_summary", summary_spy)
    monkeypatch.setattr(session, "async_fetch_still", fetch_spy)
    await standalone_station.async_event_thumbnail(_standalone_detection(trigger))
    assert passed == {"event count": None, "image fetch": None}


async def test_a_standalone_detection_still_is_read_in_the_device_zone(
    standalone_station: Station, fake: FakeStation
) -> None:
    """The still's name is the device's local second, in the zone it reports."""
    fake.params.setdefault(0, {})[1215] = "JST-9|1.1307"  # Asia/Tokyo
    await standalone_station.session.async_get_params()
    trigger = datetime(2026, 10, 2, 11, 48, 50, tzinfo=UTC)
    tokyo_name = "20261002204852"  # 2 s later, Tokyo time
    path = f"/media/mmcblk0p1/Camera00/event/{tokyo_name}_snapshot.jpg"
    fake.event_summaries = {
        "T8170P2000054321": {"event_count": 1, "crop_hb3_path": path, "crop_cloud_path": ""}
    }
    image = b"\xff\xd8\xff\xe0" + bytes(400) + b"\xff\xd9"
    fake.images[path] = v1_still(image, "T8170P2000054321", did=SYNTHETIC.did)
    cam_img = await standalone_station.async_event_image(
        _standalone_detection(trigger), ImageSource.THUMBNAIL
    )
    assert cam_img.data == image


async def test_a_standalone_detection_still_without_state_is_read_in_the_cloud_zone(
    fake: FakeStation,
) -> None:
    """A device whose parameters were never read: its still's name is read in the zone
    of its cloud entry's ``time_zone``."""
    station = await _standalone(
        fake, "T8170P2000054321", raw={"time_zone": encode_zone("Asia/Tokyo")}, update=False
    )
    try:
        assert station.state is None
        trigger = datetime(2026, 10, 2, 11, 48, 50, tzinfo=UTC)
        path = "/media/mmcblk0p1/Camera00/event/20261002204852_snapshot.jpg"  # 2 s later
        fake.event_summaries = {
            "T8170P2000054321": {"event_count": 1, "crop_hb3_path": path, "crop_cloud_path": ""}
        }
        image = b"\xff\xd8\xff\xe0" + bytes(400) + b"\xff\xd9"
        fake.images[path] = v1_still(image, "T8170P2000054321", did=SYNTHETIC.did)
        cam_img = await station.async_event_image(
            _standalone_detection(trigger), ImageSource.THUMBNAIL
        )
        assert cam_img.data == image
    finally:
        await station.async_close()


async def test_a_standalone_detection_without_a_time_is_refused(
    standalone_station: Station, fake: FakeStation
) -> None:
    event = SecurityEvent(source=EventSource.CLOUD, device_sn="T8170P2000054321")
    with pytest.raises(UnsupportedError, match="no time"):
        await standalone_station.async_event_thumbnail(event)
    assert fake.event_count_queries == 0


def test_still_time() -> None:
    assert (
        _still_time("/media/mmcblk0p1/Camera00/event/202609/20260917/20260917223859_snapshot.jpg")
        == "2026-09-17 22:38:59"  # hygiene: ok
    )
    assert _still_time("/zx/push.jpg") is None
    assert _still_time("/x/2026091722385_snapshot.jpg") is None


async def test_default_preset_returns_the_default_slot(
    standalone_station: Station, fake: FakeStation
) -> None:
    assert standalone_station.default_preset("T8170P2000054321") is None
    await standalone_station.async_refresh_presets("T8170P2000054321")
    assert standalone_station.default_preset("T8170P2000054321") == 0
    # For a serial not paired, returns None
    assert standalone_station.default_preset("T0000P2000054321") is None


async def test_async_set_default_preset_sets_slot_and_emits_event(
    standalone_station: Station, fake: FakeStation
) -> None:
    # The preset slots must be known before a default can be set.
    await standalone_station.async_refresh_presets("T8170P2000054321")

    events: list[Event] = []
    standalone_station.subscribe(events.append)

    slots = await standalone_station.async_set_default_preset("T8170P2000054321", 2)
    default_slot = next((s for s in slots if s.index == 2), None)
    assert default_slot is not None
    assert default_slot.is_default is True

    assert standalone_station.default_preset("T8170P2000054321") == 2
    assert fake.default_preset_sets == [(2, 0)]
    assert fake.preset_gotos[-1:] == [2]

    preset_events = [e for e in events if isinstance(e, PresetsChanged)]
    assert len(preset_events) > 0


async def test_async_set_default_preset_passes_confirm_flag(
    standalone_station: Station, fake: FakeStation
) -> None:
    await standalone_station.async_refresh_presets("T8170P2000054321")
    await standalone_station.async_set_default_preset("T8170P2000054321", 1, confirm=True)
    assert fake.default_preset_sets == [(1, 1)]


async def test_the_default_preset_write_waits_the_patched_result_wait(
    standalone_station: Station, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The default-preset write waits ``DEFAULT_PRESET_RESULT_WAIT`` for its result, as
    patched when called."""
    monkeypatch.setattr(station_mod, "DEFAULT_PRESET_RESULT_WAIT", 0.25)
    run = standalone_station.session.async_run_recipe
    timeouts: list[float | None] = []

    async def spy(recipe: Recipe, *, channel: int = 0, timeout: float | None = None) -> RecipeReply:
        timeouts.append(timeout)
        return await run(recipe, channel=channel, timeout=timeout)

    await standalone_station.async_refresh_presets("T8170P2000054321")
    monkeypatch.setattr(standalone_station.session, "async_run_recipe", spy)
    await standalone_station.async_set_default_preset("T8170P2000054321", 1)
    assert timeouts[0] == 0.25


async def test_async_set_default_preset_raises_for_disabled_slot(
    standalone_station: Station, fake: FakeStation
) -> None:
    await standalone_station.async_refresh_presets("T8170P2000054321")
    with pytest.raises(UnsupportedError, match="preset 5 is not set") as err:
        await standalone_station.async_set_default_preset("T8170P2000054321", 5)
    assert not isinstance(err.value, PtzActionUnsupportedError)
    assert fake.default_preset_sets == []


async def test_async_set_default_preset_raises_on_non_ptz_camera(
    station: Station, fake: FakeStation
) -> None:
    with pytest.raises(UnsupportedError):
        await station.async_set_default_preset(SYNTHETIC.camera_sn, 1)


async def test_moving_the_camera_during_a_capture_is_refused(
    standalone_station: Station, fake: FakeStation
) -> None:
    """A default-preset write, a pan/tilt step, a go-to, a live open at a preset or a zoom
    would change the view being captured: each raises DeviceBusyError and sends nothing."""
    await standalone_station.async_refresh_presets("T8170P2000054321")
    capture = asyncio.create_task(
        standalone_station.async_preset_image("T8170P2000054321", 1, settle=0.3)
    )
    await asyncio.sleep(0.05)

    with pytest.raises(DeviceBusyError):
        await standalone_station.async_set_default_preset("T8170P2000054321", 2)
    with pytest.raises(DeviceBusyError):
        await standalone_station.async_pan_tilt("T8170P2000054321", PanTilt.LEFT, settle=0)
    with pytest.raises(DeviceBusyError):
        await standalone_station.async_goto_preset("T8170P2000054321", 2, settle=0)
    with pytest.raises(DeviceBusyError):
        await standalone_station.async_open_live("T8170P2000054321", preset=2)
    with pytest.raises(DeviceBusyError):
        await standalone_station.async_set_zoom("T8170P2000054321", 2)
    with pytest.raises(DeviceBusyError):
        await standalone_station.async_store_preset("T8170P2000054321", 3)
    with pytest.raises(DeviceBusyError):
        await standalone_station.async_save_preset("T8170P2000054321")

    await capture
    assert fake.preset_stores == []
    assert fake.zoom_writes == []
    assert fake.default_preset_sets == []
    assert fake.preset_gotos == [1]
    assert [b for b in fake.doorbell_payloads if b.get("commandType") == 6030] == []


async def test_async_set_default_preset_raises_if_not_applied(
    standalone_station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    await standalone_station.async_refresh_presets("T8170P2000054321")

    original_on_command = fake._on_command

    def wrapped_on_command(obj: dict[str, Any], subheader: bytes) -> None:
        if obj.get("cmd") == 6242:
            return
        original_on_command(obj, subheader)

    monkeypatch.setattr(fake, "_on_command", wrapped_on_command)

    with pytest.raises(CommandNotAppliedError):
        await standalone_station.async_set_default_preset("T8170P2000054321", 2)


async def test_async_get_storage_routes_to_sd_info_on_standalone_station(
    standalone_station: Station, fake: FakeStation
) -> None:
    fake.sd_info = (0, 8000, 2000)
    info = await standalone_station.async_get_storage()
    assert info.emmc is not None
    assert info.emmc.used_percent == 75.0
    assert info.emmc.size_mib == 8000
    assert info.disk is None
    assert standalone_station.storage == info


async def test_a_standalone_camera_without_a_usable_card_answers_storage_at_once(
    standalone_station: Station, fake: FakeStation
) -> None:
    fake.sd_info = (4, 0, 0)
    async with asyncio.timeout(1.0):  # under one SD_INFO_RESEND: answered, not resent
        info = await standalone_station.async_get_storage()
    assert info.emmc is not None
    assert (info.emmc.usable, info.emmc.state) == (False, MediumState.NO_CARD)
    assert info.emmc.size_mib is None
    assert fake.sd_info_queries == 1
    assert standalone_station.storage == info


@pytest.mark.parametrize(
    ("serial", "group", "state"),
    [
        ("T8170P2000054321", 0, MediumState.NORMAL),  # its handler groups 30 as normal
        ("T8115P2000054321", 1, MediumState.OTHER),  # its handler leaves 30 out
    ],
)
async def test_a_standalone_camera_groups_the_status_as_its_model_does(
    fake: FakeStation, serial: str, group: int, state: MediumState
) -> None:
    fake.sd_info = (30, 8000, 2000)
    station = await _standalone(fake, serial)
    try:
        info = await station.async_get_storage()
    finally:
        await station.async_close()
    assert info.emmc is not None
    assert (info.emmc.work_status, info.emmc.status_group, info.emmc.state) == (30, group, state)
    assert info.emmc.usable is (state is MediumState.NORMAL)


@pytest.mark.parametrize(
    ("serial", "ok"),
    [("T8170P2000054321", True), ("T8115P2000054321", False)],  # T8115 leaves 30 out
)
async def test_a_station_s_storage_ok_follows_its_model_s_grouping_once_loaded(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, serial: str, ok: bool
) -> None:
    """Status 1135 = 30: the library's table until the settings are loaded, then the
    model's own grouping, looked up once, off the event loop."""
    on_loop: list[bool] = []

    def lookup(code: str | None) -> SdStatusGroups | None:
        on_loop.append(threading.current_thread() is threading.main_thread())
        return model_settings.sd_status_groups(code)

    monkeypatch.setattr(station_mod, "sd_status_groups", lookup)
    fake.params.setdefault(STATION_CHANNEL, {})[1135] = "30"
    station = await _standalone(fake, serial)
    try:
        before = station.state
        await station.async_load_settings()
        after = await station.async_update()
    finally:
        await station.async_close()
    assert before is not None
    assert before.storage_ok is True
    assert (after.storage_status, after.storage_ok) == (30, ok)
    assert on_loop == [False]


async def test_a_grouping_loaded_after_the_first_state_emits_a_new_state(fake: FakeStation) -> None:
    """The same dump after the grouping loads is a new snapshot: 30 is not normal on a T8115."""
    fake.params.setdefault(STATION_CHANNEL, {})[1135] = "30"
    station = await _standalone(fake, "T8115P2000054321")
    events: list[Event] = []
    station.subscribe(events.append)
    try:
        await station.async_load_settings()
        await station.async_update()
    finally:
        await station.async_close()
    assert [s.storage_ok for s in _snapshots(events)] == [False]


async def test_loading_the_settings_loads_every_paired_device_s_model_data(
    station: Station,
) -> None:
    """A paired device listed under another product code than its serial's: after
    :meth:`Station.async_load_settings` its paths read no package data on the loop, for its
    own code and for its serial's (what a caller without the code grades)."""
    camera = dataclasses.replace(CAMERA, raw={"device_new_pn": "T8160C"})
    hub = Station(station.device, station.session, sub_devices=[camera])
    with model_data_on_loop() as reads:
        await hub.async_load_settings()
        for sn in (hub.serial, camera.device_sn):
            hub.settings_for(sn)
            hub.lights_for(sn)
            hub.live_support(sn)
        assert hub.profile is not None
        profile_for_serial(camera.device_sn)
    assert reads.on_loop == [], reads.stacks
    assert {"models/T8160C.json", "models/T8160.json"} <= set(reads.off_loop)


async def test_a_model_without_a_grouping_groups_with_the_library_table(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(station_mod, "sd_status_groups", lambda code: None)
    fake.sd_info = (30, 8000, 2000)
    station = await _standalone(fake, "T8115P2000054321")
    try:
        info = await station.async_get_storage()
    finally:
        await station.async_close()
    assert info.emmc is not None
    assert (info.emmc.status_group, info.emmc.state, info.emmc.usable) == (
        0,
        MediumState.NORMAL,
        True,
    )


@pytest.mark.parametrize(
    ("value", "group", "state"),
    [("4", 2, MediumState.NO_CARD), ("", 0, MediumState.NORMAL)],
    ids=["set", "empty"],
)
async def test_a_model_that_prefers_the_status_parameter_groups_the_devices_value(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, value: str, group: int, state: MediumState
) -> None:
    """The device's own status parameter (cloud list) wins over the answer's status 0."""
    asked: list[str | None] = []

    def groups(code: str | None) -> SdStatusGroups:
        asked.append(code)
        return SdStatusGroups({0: 0, 4: 2}, 1, 1135)

    monkeypatch.setattr(station_mod, "sd_status_groups", groups)
    fake.sd_info = (0, 8000, 2000)
    raw = {"params": [{"param_type": 1135, "param_value": value}]}
    station = await _standalone(fake, "T8115P2000054321", raw=raw)
    try:
        info = await station.async_get_storage()
    finally:
        await station.async_close()
    assert asked == ["T8115"]
    assert info.emmc is not None
    assert (info.emmc.work_status, info.emmc.status_group, info.emmc.state) == (0, group, state)


@pytest.fixture
def malformed_t8115(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    """``.malform()`` points the models directory at a copy of the bundled files whose T8115
    file has a malformed ``sd_status_groups``; ``.asked`` lists the codes the station's
    grouping lookup was called with."""
    root = model_settings._root()
    doc = json.loads(root.joinpath("T8115.json").read_text(encoding="utf-8"))
    doc["sd_status_groups"] = []
    (tmp_path / "T8115.json").write_text(json.dumps(doc), encoding="utf-8")
    index = json.loads(root.joinpath("INDEX.json").read_text(encoding="utf-8"))
    index["codes"] = ["T8115"]
    (tmp_path / "INDEX.json").write_text(json.dumps(index), encoding="utf-8")
    asked: list[str | None] = []
    caches = (model_settings._load, model_settings.bundled_codes)

    def lookup(code: str | None) -> SdStatusGroups | None:
        asked.append(code)
        return model_settings.sd_status_groups(code)

    def malform() -> None:
        monkeypatch.setattr(model_settings, "_root", lambda: tmp_path)
        for cache in caches:
            cache.cache_clear()

    monkeypatch.setattr(station_mod, "sd_status_groups", lookup)
    yield SimpleNamespace(asked=asked, malform=malform)
    monkeypatch.undo()
    for cache in caches:
        cache.cache_clear()


async def test_a_malformed_grouping_file_still_gives_the_storage_record(
    fake: FakeStation, malformed_t8115: SimpleNamespace, caplog: pytest.LogCaptureFixture
) -> None:
    """The library's table groups the status (30: normal), the file is read once and the
    failure logged once."""
    fake.sd_info = (30, 8000, 2000)
    station = await _standalone(fake, "T8115P2000054321")
    malformed_t8115.malform()
    try:
        with caplog.at_level(logging.WARNING, logger=station_mod.__name__):
            first = await station.async_get_storage()
            second = await station.async_get_storage()
    finally:
        await station.async_close()
    for info in (first, second):
        assert info.emmc is not None
        assert (info.emmc.status_group, info.emmc.state, info.emmc.usable) == (
            0,
            MediumState.NORMAL,
            True,
        )
    assert malformed_t8115.asked == ["T8115"]
    warned = [r for r in caplog.records if "storage status grouping" in r.getMessage()]
    assert len(warned) == 1
    assert "T8115.json" in warned[0].getMessage()


async def test_concurrent_reads_of_a_malformed_grouping_log_it_once(
    fake: FakeStation, malformed_t8115: SimpleNamespace, caplog: pytest.LogCaptureFixture
) -> None:
    station = await _standalone(fake, "T8115P2000054321")
    malformed_t8115.malform()
    try:
        with caplog.at_level(logging.WARNING, logger=station_mod.__name__):
            groups = await asyncio.gather(station._sd_status_group(), station._sd_status_group())
    finally:
        await station.async_close()
    assert malformed_t8115.asked == ["T8115", "T8115"]  # both began before either finished
    assert [g(30) for g in groups] == [0, 0]
    assert len([r for r in caplog.records if "storage status grouping" in r.getMessage()]) == 1


@pytest.mark.parametrize(
    ("dumped", "listed", "group"),
    [("4", "", 2), ("4", "0", 2), ("", "4", 0)],
    ids=["dump-set-cloud-empty", "dump-set-cloud-other", "dump-empty-cloud-set"],
)
async def test_the_devices_own_status_parameter_wins_over_the_clouds_copy(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch, dumped: str, listed: str, group: int
) -> None:
    """The station's dump of 1135 is the value grouped, an empty one included (the answer's
    status 0 then decides)."""
    monkeypatch.setattr(
        station_mod, "sd_status_groups", lambda code: SdStatusGroups({0: 0, 4: 2}, 1, 1135)
    )
    fake.sd_info = (0, 8000, 2000)
    fake.params[255][1135] = dumped
    raw = {"params": [{"param_type": 1135, "param_value": listed}]}
    station = await _standalone(fake, "T8115P2000054321", raw=raw)
    try:
        assert station.state is not None
        assert station.state.setting_params.get(1135) == dumped
        info = await station.async_get_storage()
    finally:
        await station.async_close()
    assert info.emmc is not None
    assert (info.emmc.work_status, info.emmc.status_group) == (0, group)


async def test_async_get_storage_on_homebase_retains_1307_path(
    station: Station, fake: FakeStation
) -> None:
    info = await station.async_get_storage()
    assert info.disk is not None
    assert info.disk.used_mib == 14500  # synthetic_storage_body()'s default
    assert station.storage == info


async def _station_of_model(fake: FakeStation, serial: str, firmware: str | None) -> Station:
    """A station ``serial`` listed with ``firmware``, on ``fake``."""
    fake.serial = serial
    fake.static_key = static_key(serial, fake.did)

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(serial, credentials, host="127.0.0.1", port=fake.discovery_port)
    device = dataclasses.replace(STATION, device_sn=serial, main_sw_version=firmware)
    return Station(device, session)


def _sent_storage_queries(fake: FakeStation) -> list[int]:
    return [obj["cmd"] for obj in fake.received if obj.get("cmd") in (1307, 55000)]


async def test_a_homebase_2_from_3_3_7_7_reads_the_hub_storage_query(fake: FakeStation) -> None:
    """The app's HomeBase 2 handler asks 55000 from firmware 3.3.7.7 (listed 3.4.2.6h)."""
    fake.hub_storage = synthetic_hub_storage()
    station = await _station_of_model(fake, "T8010P2000054321", "3.4.2.6h")
    try:
        info = await station.async_get_storage()
    finally:
        await station.async_close()
    assert _sent_storage_queries(fake) == [55000]
    sent = next(obj for obj in fake.received if obj.get("cmd") == 55000)
    assert request_params(sent) == {"account_id": SYNTHETIC.account_id, "type": 1, "value": 0}
    assert info.emmc is not None
    assert info.emmc.size_mib == 16000
    assert info.disk is not None
    assert info.disk.used_mib == 250000
    assert station.storage == info


@pytest.mark.parametrize(
    ("serial", "firmware"),
    [("T8010P2000054321", "3.3.7.6"), ("T8023P2000054321", "1.2.3.4")],
    ids=["older-homebase-2", "homebase-mini"],
)
async def test_stations_the_app_asks_sd_info_read_the_emmc(
    fake: FakeStation, serial: str, firmware: str
) -> None:
    fake.sd_info = (0, 8000, 6000)
    station = await _station_of_model(fake, serial, firmware)
    try:
        info = await station.async_get_storage()
    finally:
        await station.async_close()
    assert _sent_storage_queries(fake) == []
    assert info.emmc is not None
    assert info.emmc.used_percent == 25.0
    assert info.disk is None


async def test_a_station_the_app_asks_no_storage_query_is_unsupported(fake: FakeStation) -> None:
    station = await _station_of_model(fake, "T8024P2000054321", None)
    try:
        with pytest.raises(CommandUnsupportedError):
            await station.async_get_storage()
    finally:
        await station.async_close()
    assert _sent_storage_queries(fake) == []
    assert fake.received == []


# ── Standalone writes and per-view reports ─────────────────────────────────────


def _per_view_quality(mode_0: int, mode_1: int = 0) -> str:
    """A T8170's 2730 report, as the camera sends it: base64 JSON, one quality per view."""
    report = {"mode_0": {"quality": mode_0}, "mode_1": {"quality": mode_1}, "cur_mode": 0}
    return base64.b64encode(json.dumps(report).encode()).decode()


@pytest.mark.parametrize(
    ("view_mode", "expected"), [("0", 1), (None, 1), ("12", 6)], ids=["single", "absent", "dual"]
)
def test_a_per_view_quality_report_reads_as_the_current_view(
    view_mode: str | None, expected: int
) -> None:
    params = {2730: _per_view_quality(3, 1)}
    if view_mode is not None:
        params[6243] = view_mode
    state = _standalone_t8170()._state(_dump_of({0: params}))
    assert state.devices[0].setting("live_streaming_resolution") == expected


@pytest.mark.parametrize("raw", ["not base64!", base64.b64encode(b"[1]").decode()])
def test_an_undecodable_quality_report_reads_as_unknown(raw: str) -> None:
    state = _standalone_t8170()._state(_dump_of({0: {2730: raw}}))
    assert state.devices[0].setting("live_streaming_resolution") is None


def test_an_empty_quality_report_reads_as_the_handler_decodes_it() -> None:
    state = _standalone_t8170()._state(_dump_of({0: {2730: ""}}))
    assert state.devices[0].setting("live_streaming_resolution") == 0  # Auto


async def test_a_t8170_quality_write_reads_back_through_its_per_view_report(
    on_demand_pair: tuple[Station, FakeStation],
) -> None:
    station, fake = on_demand_pair
    fake.params[0] = {2730: _per_view_quality(3), 6243: "0"}
    fake.reply_to_settings = True
    await station.async_set_setting("live_streaming_resolution", 2)  # Full HD
    assert request_params(fake.received[-1]) == {
        "quality": 2,
        "mode": 0,
        "primary_view": 0,
        "channel": 0,
    }
    report = json.loads(base64.b64decode(fake.params[0][2730]))
    assert report["mode_0"] == {"quality": 2}
    assert report["mode_1"] == {"quality": 0}  # the other view is untouched
    state = station.state
    assert state is not None
    assert state.setting("live_streaming_resolution") == 2  # the cached write
    assert (await station.async_update()).setting("live_streaming_resolution") == 2  # the dump


def _camera_of(code: str, *, params: dict[int, str] | None = None, **fields: Any) -> CloudDevice:
    raw: dict[str, Any] = {"device_new_pn": code}
    if params is not None:
        raw["params"] = [{"param_type": k, "param_value": v} for k, v in params.items()]
    return CloudDevice(
        device_sn=code + SYNTHETIC.camera_sn[5:],
        device_type=31,
        name="camera",
        station_sn=SYNTHETIC.station_sn,
        channel=0,
        raw=raw,
        **fields,
    )


def test_setting_in_use_names_the_member_the_app_uses_for_the_unit() -> None:
    """A camera behind a HomeBase 3 whose device-list parameters report AI empowerment
    uses its ``__v1`` detection types; a key without variants is in use; without any
    parameter of the device the client cannot tell."""
    camera = _camera_of("T8410", params={1299: "1"})
    hub = _hub_with(camera)
    members = ["detection_type_set", "detection_type_set__v1", "detection_type_set__v2"]
    assert [hub.setting_in_use(k, camera.device_sn) for k in members] == [False, True, False]
    assert hub.setting_in_use("time_format_set") is True
    bare = _camera_of("T8410")
    assert _hub_with(bare).setting_in_use("detection_type_set", bare.device_sn) is None
    with pytest.raises(UnsupportedError, match="unknown setting"):
        hub.setting_in_use("no_such_setting", camera.device_sn)
    with pytest.raises(UnsupportedError, match="not paired"):
        hub.setting_in_use("detection_type_set", "T8160P2000099999")


def test_setting_in_use_reads_the_device_s_reported_block_over_the_cloud(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    camera = _camera_of("T8410", params={1299: "1"})
    hub = _hub_with(camera)
    state = SimpleNamespace(setting_params={}, devices={0: SimpleNamespace(params={1299: "0"})})
    monkeypatch.setattr(Station, "state", property(lambda _self: state))
    assert hub.setting_in_use("detection_type_set", camera.device_sn) is True
    state.devices = {}  # no block for its channel: the cloud's copy
    assert hub.setting_in_use("detection_type_set", camera.device_sn) is False


def test_setting_in_use_reads_the_login_country_unless_the_device_s_scope_names_one() -> None:
    members = ("player_model_config", "player_model_config__v1")
    camera = _camera_of("T814X", params={})
    base = _hub_with(camera)
    station = Station(base.device, base.session, sub_devices=[camera], login_country=lambda: "OM")
    assert [station.setting_in_use(k, camera.device_sn) for k in members] == [False, True]
    assert [base.setting_in_use(k, camera.device_sn) for k in members] == [None, None]
    abroad = dataclasses.replace(camera, region="eu:DE")
    station = Station(base.device, base.session, sub_devices=[abroad], login_country=lambda: "OM")
    assert [station.setting_in_use(k, abroad.device_sn) for k in members] == [True, False]


def test_setting_in_use_reads_a_missing_firmware_as_below_every_bound() -> None:
    members = ("record_resolution", "record_resolution__v1")
    camera = _camera_of("T8162", params={})
    assert [_hub_with(camera).setting_in_use(k, camera.device_sn) for k in members] == [True, False]
    newer = dataclasses.replace(camera, main_sw_version="3.1.5.8")
    assert [_hub_with(newer).setting_in_use(k, newer.device_sn) for k in members] == [False, True]


def test_setting_in_use_compares_the_station_s_firmware_for_a_paired_device() -> None:
    """A T8180 behind a HomeBase 3 uses ``is_connect_webrtc__v1`` from the station's
    firmware 3.7.4.3 on; the camera's own firmware plays no part."""
    members = ("is_connect_webrtc", "is_connect_webrtc__v1")
    camera = _camera_of("T8180", params={}, main_sw_version="9.9.9.9")
    base = _hub_with(camera)
    for firmware, expected in (("3.7.4.2", [True, False]), ("3.7.4.3", [False, True])):
        device = dataclasses.replace(base.device, main_sw_version=firmware)
        station = Station(device, base.session, sub_devices=[camera])
        assert [station.setting_in_use(k, camera.device_sn) for k in members] == expected


def test_lights_for_resolves_the_context_as_settings_for() -> None:
    """A paired device's lamps follow its station's kind, a standalone device's its own;
    the station itself has none and an unpaired serial is refused."""
    wall = dataclasses.replace(CAMERA, device_sn="T84A1P0000000001", channel=1, device_type=151)
    unknown = dataclasses.replace(CAMERA, device_sn="T9999P0000000002", channel=3)
    hub = _hub_with(CAMERA, wall, unknown)
    assert hub.lights_for(unknown.device_sn) == ()
    (camera,) = hub.lights_for(SYNTHETIC.camera_sn)
    assert camera.on_off == "spotlight_switch"
    assert camera.evidence.support is Support.VERIFIED  # written and read back behind a HomeBase 3
    (paired_wall,) = hub.lights_for(wall.device_sn)
    assert not paired_wall.on_off_writable
    assert hub.lights_for() == ()
    with pytest.raises(UnsupportedError):
        hub.lights_for("T8160P0000000009")
    (own,) = _standalone_t8170().lights_for()
    assert own.on_off_writable
    assert own.evidence.support is Support.VERIFIED


def _motion_test_hub() -> Station:
    serial = SYNTHETIC.homebase2_station_sn
    sensor = dataclasses.replace(MOTION_SENSOR, station_sn=serial)
    return _station_of(serial, 0, sub_devices=(sensor,))


def test_motion_test_mode_support_and_state() -> None:
    hub = _motion_test_hub()
    assert hub.motion_test_mode_support(SENSOR_SN).support is Support.DECLARED
    assert hub.motion_test_mode(SENSOR_SN) is None

    hub.session._param_state.merge_dump(_dump_of({16: {1612: "1"}}), "read", time.time())
    hub.session._param_state.complete_dump(None)
    assert hub.session.params[(16, 1612)] == "1"
    assert hub.motion_test_mode(SENSOR_SN) is None

    hub.session.apply_reported_params(16, {1612: "1"})
    assert hub.motion_test_mode(SENSOR_SN) is True

    hub.session.apply_reported_params(16, {1612: "0"})
    assert hub.motion_test_mode(SENSOR_SN) is False

    assert hub.motion_test_mode_support(SYNTHETIC.camera_sn).support is Support.UNKNOWN
    assert _hub_with(MOTION_SENSOR).motion_test_mode_support(SENSOR_SN).support is Support.DECLARED

    missing = _hub_with(dataclasses.replace(MOTION_SENSOR, channel=None))
    evidence = missing.motion_test_mode_support(SENSOR_SN)
    assert evidence.support is Support.UNKNOWN
    assert "no channel" in evidence.source
    assert missing.motion_test_mode(SENSOR_SN) is None


def test_paired_motion_activity_cloud_report_selection() -> None:
    """Use the newest usable report; repeating it is not news."""
    sensor = dataclasses.replace(
        MOTION_SENSOR,
        raw={
            "params": [
                {"param_type": 1605, "param_value": str(NOW_MS + 5000)},
                {"param_type": 1605, "param_value": "0"},
                {"param_type": 1605, "param_value": str(NOW_MS + 10000)},
                {"param_type": 1605, "param_value": str(NOW_MS)},
            ],
        },
    )
    hub = _hub_with(sensor)
    hub.session.apply_reported_params(255, {1216: "Synthetic HomeBase"})
    assert hub.apply_cloud_device(hub.device) == 1
    assert hub.session.params[(16, 1605)] == str(NOW_MS + 10000)

    assert hub.apply_cloud_device(hub.device) == 0
    assert hub.session.params[(16, 1605)] == str(NOW_MS + 10000)


def test_paired_motion_activity_cloud_report_duplicate_channel() -> None:
    """Do not merge PIR reports when the device's channel is ambiguous."""
    sensor = dataclasses.replace(
        MOTION_SENSOR,
        raw={
            "params": [
                {"param_type": 1605, "param_value": str(NOW_MS)},
            ]
        },
    )
    duplicate = dataclasses.replace(
        sensor,
        device_sn="T8910P0000000036",
        raw={
            "params": [
                {"param_type": 1605, "param_value": str(NOW_MS + 5000)},
            ]
        },
    )
    hub = _hub_with(sensor, duplicate)
    hub.session.apply_reported_params(255, {1216: "Synthetic HomeBase"})

    assert hub.apply_cloud_device(hub.device) == 0
    assert (16, 1605) not in hub.session.params


@pytest.mark.parametrize("guard_mode", [None, GuardMode.DISARMED, GuardMode.HOME])
async def test_motion_test_mode_enter_and_exit(
    monkeypatch: pytest.MonkeyPatch, guard_mode: GuardMode | None
) -> None:
    hub = _motion_test_hub()
    if guard_mode is not None:
        hub.session.note_guard_mode(guard_mode)

    async def read(**kwargs: Any) -> ParamDump:
        pytest.fail("walk-test must not require a parameter read")

    async def enter(command: int, **kwargs: Any) -> CommandOutcome:
        assert command == 1613
        assert kwargs["channel"] == 16
        assert kwargs["value3"] == 0
        assert kwargs["payload"] == {"channel": 16}
        confirmation = kwargs["confirm"]()
        hub.session.apply_reported_params(16, {1612: "1"})
        assert confirmation.done()
        return CommandOutcome.DELIVERED

    async def leave(command: int, value: int, **kwargs: Any) -> None:
        assert command == 1610
        assert value == 0
        assert kwargs["channel"] == 16
        kwargs["before_send"]()
        hub.session.apply_reported_params(16, {1612: "0"})

    monkeypatch.setattr(hub.session, "async_get_params", read)
    monkeypatch.setattr(hub.session, "async_send_command", enter)
    monkeypatch.setattr(hub.session, "async_send_ecb_scalar", leave)

    assert await hub.async_set_motion_test_mode(SENSOR_SN, True) is CommandOutcome.APPLIED
    assert hub.motion_test_mode(SENSOR_SN) is True

    assert await hub.async_set_motion_test_mode(SENSOR_SN, False) is CommandOutcome.APPLIED
    assert hub.motion_test_mode(SENSOR_SN) is False


@pytest.mark.parametrize("other_report", [False, True])
async def test_motion_test_mode_rejects_stale_confirmation(
    monkeypatch: pytest.MonkeyPatch, other_report: bool
) -> None:
    hub = _motion_test_hub()
    hub.session.apply_reported_params(16, {1612: "0"})

    async def leave(*args: Any, **kwargs: Any) -> None:
        kwargs["before_send"]()
        if other_report:
            hub.session.apply_reported_params(17, {1612: "0"})

    monkeypatch.setattr(hub.session, "async_send_ecb_scalar", leave)

    with pytest.raises(CommandNotAppliedError, match="fresh"):
        await hub.async_set_motion_test_mode(SENSOR_SN, False, timeout=0.05)


async def test_motion_test_mode_accepts_fresh_unchanged_report(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hub = _motion_test_hub()
    hub.session.apply_reported_params(16, {1612: "0"})

    async def leave(*args: Any, **kwargs: Any) -> None:
        kwargs["before_send"]()
        await asyncio.sleep(0.001)
        hub.session.apply_reported_params(16, {1612: "0"})

    monkeypatch.setattr(hub.session, "async_send_ecb_scalar", leave)

    assert await hub.async_set_motion_test_mode(SENSOR_SN, False) is CommandOutcome.APPLIED


@pytest.mark.parametrize(
    ("raw", "volts", "low"),
    [
        ("30", 3.0, False),
        ("32", 3.2, False),
        ("26", 2.6, True),
        ("25", None, True),
    ],
)
def test_t8910_battery_voltage_state(raw: str, volts: float | None, low: bool) -> None:
    sensor = _sub(SENSOR_SN, 10, 35)
    device = _state_of(
        {35: {1101: raw, 1601: str(int(low))}},
        sub_devices=(sensor,),
    ).devices[35]

    assert device.battery is None
    assert device.battery_voltage == volts
    assert device.battery_voltage_raw == int(raw)
    assert device.low_battery is low
    assert device.params[1101] == raw


def test_t8910_battery_voltage_support_and_logging() -> None:
    base = _unconnected_station(host=None, local_ip=None, local_port=0)
    sensor = _sub(SENSOR_SN, 10, 35)
    hub = Station(base.device, base.session, sub_devices=(sensor,))

    state = hub._state(_dump_of({35: {1101: "32", 1601: "0"}}))

    assert hub.has_battery(SENSOR_SN) is False
    assert hub.battery_voltage_support(SENSOR_SN).support is Support.REPORTED
    assert state.devices[35].battery_voltage == 3.2
    assert hub.session._param(1101, 35).describe("32") == ("battery (battery value) = 32")


@pytest.mark.parametrize("enabled", [True, False])
async def test_motion_test_mode_ignores_reports_before_send(
    monkeypatch: pytest.MonkeyPatch, enabled: bool
) -> None:
    hub = _motion_test_hub()
    expected = str(int(enabled))

    async def read(**kwargs: Any) -> ParamDump:
        pytest.fail("walk-test must not require a parameter read")

    async def enter(*args: Any, **kwargs: Any) -> CommandOutcome:
        # An external report arrives while our command is queued.
        hub.session.apply_reported_params(16, {1612: expected})
        confirmation = kwargs["confirm"]()
        assert not confirmation.done()
        # The command gets no subsequent work-mode report.
        return CommandOutcome.DELIVERED

    async def leave(*args: Any, **kwargs: Any) -> None:
        hub.session.apply_reported_params(16, {1612: expected})
        kwargs["before_send"]()
        # No work-mode report after transmission.

    monkeypatch.setattr(hub.session, "async_get_params", read)
    monkeypatch.setattr(hub.session, "async_send_command", enter)
    monkeypatch.setattr(hub.session, "async_send_ecb_scalar", leave)

    with pytest.raises(CommandNotAppliedError, match="fresh"):
        await hub.async_set_motion_test_mode(SENSOR_SN, enabled, timeout=0.05)


async def test_motion_test_mode_does_not_gate_on_queued_guard_mode_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hub = _motion_test_hub()
    hub.session.note_guard_mode(GuardMode.DISARMED)

    async def read(**kwargs: Any) -> ParamDump:
        pytest.fail("walk-test must not require a parameter read")

    async def enter(*args: Any, **kwargs: Any) -> CommandOutcome:
        hub.session.note_guard_mode(GuardMode.HOME)
        confirmation = kwargs["confirm"]()
        assert not confirmation.done()
        hub.session.apply_reported_params(16, {1612: "1"})
        assert confirmation.done()
        return CommandOutcome.DELIVERED

    monkeypatch.setattr(hub.session, "async_get_params", read)
    monkeypatch.setattr(hub.session, "async_send_command", enter)

    assert await hub.async_set_motion_test_mode(SENSOR_SN, True) is CommandOutcome.APPLIED
    assert hub.motion_test_mode(SENSOR_SN) is True


def _loopback_motion_hub(fake: FakeStation) -> Station:
    serial = SYNTHETIC.homebase2_station_sn
    fake.serial = serial
    fake.static_key = static_key(serial, fake.did)
    fake.guard_mode = 63
    fake.params[255].update({1224: "63", 1151: "63"})
    fake.params[16] = {1131: "1", 1607: "0", 1609: "18"}
    fake.motion_test_channels.add(16)

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(serial, credentials, host="127.0.0.1", port=fake.discovery_port)
    device = dataclasses.replace(STATION, device_sn=serial)
    sensor = dataclasses.replace(MOTION_SENSOR, station_sn=serial, name="Synthetic motion sensor")
    return Station(device, session, sub_devices=(sensor,))


async def test_motion_test_mode_loopback(fake: FakeStation) -> None:
    hub = _loopback_motion_hub(fake)
    try:
        assert await hub.async_set_motion_test_mode(SENSOR_SN, True) is CommandOutcome.APPLIED
        assert hub.motion_test_mode(SENSOR_SN) is True

        sent = next(obj for obj in fake.received if obj["cmd"] == 1613)
        assert sent["mChannel"] == 16
        assert sent["mValue3"] == 0
        assert set(sent["payload"]) == {"channel", "transaction"}
        assert sent["payload"]["channel"] == 16
        assert sent["payload"]["transaction"].isdigit()

        assert await hub.async_set_motion_test_mode(SENSOR_SN, False) is CommandOutcome.APPLIED
        assert hub.motion_test_mode(SENSOR_SN) is False
        assert (1610, 16, 0) in fake.ecb_received
    finally:
        await hub.async_close()


async def test_motion_test_mode_exit_on_a_channel_its_scalar_cannot_carry(
    fake: FakeStation,
) -> None:
    """The exit's scalar carries channels up to 50; nothing is sent for a higher one."""
    for channel, error in ((50, None), (51, DeviceChannelError)):
        hub = _loopback_motion_hub(fake)
        hub.sub_devices = tuple(dataclasses.replace(d, channel=channel) for d in hub.sub_devices)
        fake.params[channel] = dict(fake.params[16])
        fake.motion_test_channels.add(channel)
        fake.ecb_received.clear()
        try:
            if error is None:
                await hub.async_set_motion_test_mode(SENSOR_SN, False)
                assert fake.ecb_received == [(1610, 50, 0)]
                continue
            with pytest.raises(error) as raised:
                await hub.async_set_motion_test_mode(SENSOR_SN, False)
        finally:
            await hub.async_close()
        assert isinstance(raised.value, UnsupportedError)
        assert fake.ecb_received == []


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("own_bound", [True, False], ids=["slow", "times-out"])
async def test_motion_test_mode_that_never_connects_is_a_timeout(
    monkeypatch: pytest.MonkeyPatch, enabled: bool, own_bound: bool
) -> None:
    """Nothing went out, so the station refused nothing."""
    hub = _motion_test_hub()

    async def connect() -> None:
        if own_bound:
            await asyncio.sleep(30)
        raise DeviceTimeoutError("no handshake")

    monkeypatch.setattr(hub.session, "async_connect", connect)
    words = "not sent within 0.05 s" if own_bound else "no handshake"
    with pytest.raises(DeviceTimeoutError, match=words):
        await hub.async_set_motion_test_mode(SENSOR_SN, enabled, timeout=0.05)


@pytest.mark.parametrize("enabled", [True, False])
async def test_motion_test_mode_rejects_wrong_value_and_dump_before_notify(
    monkeypatch: pytest.MonkeyPatch, enabled: bool
) -> None:
    hub = _motion_test_hub()
    expected = str(int(enabled))
    wrong = str(int(not enabled))

    def wrong_reports() -> None:
        hub.session.apply_reported_params(16, {1612: wrong})
        hub.session._param_state.merge_dump(_dump_of({16: {1612: expected}}), "read", time.time())
        hub.session._param_state.complete_dump(None)

    async def enter(*args: Any, **kwargs: Any) -> CommandOutcome:
        confirmation = kwargs["confirm"]()
        hub.session.apply_reported_params(16, {1612: wrong})
        assert not confirmation.done()
        hub.session._param_state.merge_dump(_dump_of({16: {1612: expected}}), "read", time.time())
        hub.session._param_state.complete_dump(None)
        assert not confirmation.done()
        hub.session.apply_reported_params(16, {1612: expected})
        assert confirmation.done()
        return CommandOutcome.DELIVERED

    async def leave(*args: Any, **kwargs: Any) -> None:
        kwargs["before_send"]()
        wrong_reports()
        # No fresh matching notification: a dump must not count.

    monkeypatch.setattr(hub.session, "async_send_command", enter)
    monkeypatch.setattr(hub.session, "async_send_ecb_scalar", leave)
    if enabled:
        assert await hub.async_set_motion_test_mode(SENSOR_SN, True) is CommandOutcome.APPLIED
    else:
        with pytest.raises(CommandNotAppliedError, match="fresh"):
            await hub.async_set_motion_test_mode(SENSOR_SN, False, timeout=0.05)


@pytest.mark.parametrize("enabled", [True, False])
async def test_motion_test_mode_rechecks_confirmed_state(
    monkeypatch: pytest.MonkeyPatch, enabled: bool
) -> None:
    hub = _motion_test_hub()
    expected = str(int(enabled))
    opposite = str(int(not enabled))

    async def enter(*args: Any, **kwargs: Any) -> CommandOutcome:
        confirmation = kwargs["confirm"]()
        hub.session.apply_reported_params(16, {1612: expected})
        assert confirmation.done()
        hub.session.apply_reported_params(16, {1612: opposite})
        return CommandOutcome.DELIVERED

    async def leave(*args: Any, **kwargs: Any) -> None:
        kwargs["before_send"]()
        hub.session.apply_reported_params(16, {1612: expected})
        hub.session.apply_reported_params(16, {1612: opposite})

    monkeypatch.setattr(hub.session, "async_send_command", enter)
    monkeypatch.setattr(hub.session, "async_send_ecb_scalar", leave)

    with pytest.raises(CommandNotAppliedError, match="no longer matches"):
        await hub.async_set_motion_test_mode(SENSOR_SN, enabled)
    assert hub.motion_test_mode(SENSOR_SN) is not enabled


@pytest.mark.parametrize("timeout", [0.0, -1.0, float("inf"), float("nan")])
@pytest.mark.parametrize("enabled", [True, False])
async def test_motion_test_mode_invalid_timeout(enabled: bool, timeout: float) -> None:
    hub = _motion_test_hub()
    with pytest.raises(ValueError, match="timeout"):
        await hub.async_set_motion_test_mode(SENSOR_SN, enabled, timeout=timeout)


@pytest.mark.parametrize("enabled", [True, False])
async def test_motion_test_mode_timeout_bounds_send_and_confirmation(
    monkeypatch: pytest.MonkeyPatch, enabled: bool
) -> None:
    hub = _motion_test_hub()
    entered = asyncio.Event()
    cancelled = asyncio.Event()

    async def never_returns() -> None:
        entered.set()
        try:
            await asyncio.Future[None]()
        finally:
            cancelled.set()

    async def enter(*args: Any, **kwargs: Any) -> CommandOutcome:
        kwargs["confirm"]()
        await never_returns()
        return CommandOutcome.DELIVERED

    async def leave(*args: Any, **kwargs: Any) -> None:
        kwargs["before_send"]()
        await never_returns()

    monkeypatch.setattr(hub.session, "async_send_command", enter)
    monkeypatch.setattr(hub.session, "async_send_ecb_scalar", leave)
    # A deadline must also bound the send, even if it is still waiting for
    # the transport or command lock. The outer deadline is a test watchdog.
    async with asyncio.timeout(2):
        with pytest.raises(CommandNotAppliedError, match="fresh"):
            await hub.async_set_motion_test_mode(SENSOR_SN, enabled, timeout=0.05)
    assert entered.is_set()
    assert cancelled.is_set()


async def test_motion_test_mode_send_and_confirm_share_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hub = _motion_test_hub()
    delayed: asyncio.TimerHandle | None = None

    async def leave(*args: Any, **kwargs: Any) -> None:
        nonlocal delayed
        kwargs["before_send"]()
        await asyncio.sleep(0.06)
        # The matching notification would arrive within a separate 0.1s
        # confirmation timeout, but beyond the shared 0.1s deadline.
        delayed = asyncio.get_running_loop().call_later(
            0.06, hub.session.apply_reported_params, 16, {1612: "0"}
        )

    monkeypatch.setattr(hub.session, "async_send_ecb_scalar", leave)
    try:
        with pytest.raises(CommandNotAppliedError, match="fresh"):
            await hub.async_set_motion_test_mode(SENSOR_SN, False, timeout=0.1)
    finally:
        if delayed is not None:
            delayed.cancel()


async def test_a_split_write_looks_for_its_window_after_the_station_s_result(
    paired_t8213: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A slow result takes nothing from the time the doorbell has to show the value."""
    monkeypatch.setattr(station_mod, "SPLIT_READBACK_WINDOW", 0.3)
    monkeypatch.setattr(station_mod, "READBACK_DELAY", 0.05)
    fake.apply_settings = False
    fake.params[1][1705] = "6"
    loop = asyncio.get_running_loop()
    send = paired_t8213.session.async_send_ecb_scalar

    async def sending(*args: Any, **kwargs: Any) -> None:
        await send(*args, **kwargs)
        await asyncio.sleep(0.4)
        loop.call_later(0.1, fake.params[1].update, {1705: "7"})

    monkeypatch.setattr(paired_t8213.session, "async_send_ecb_scalar", sending)
    outcome = await paired_t8213.async_set_setting(_QUALITY, 9, device_sn=_T8213_SN)
    assert outcome is CommandOutcome.APPLIED


class _ClosingStation:
    """A station whose parts record their close; ``held`` waits for ``release`` first,
    ``failing`` raises. ``shares``: its live calls run on the session's login."""

    def __init__(
        self,
        monkeypatch: pytest.MonkeyPatch,
        *,
        held: str = "",
        failing: str = "",
        shares: bool = False,
    ) -> None:
        self.closed: list[str] = []
        self.release = asyncio.Event()
        self._held, self._failing = held, failing

        async def credentials(**_: Any) -> P2PCredentials:
            raise AssertionError("no connect")

        self.station = Station(STATION, StationSession(STATION.device_sn, credentials))
        slot = property(lambda _station: SimpleNamespace() if shares else None)
        monkeypatch.setattr(Station, "_rtc_slot", slot)
        live = SimpleNamespace(close=functools.partial(self._close, "live calls"))
        monkeypatch.setattr(self.station, "_rtc_live", live)
        alarm, session = (functools.partial(self._close, n) for n in ("managed alarm", "session"))
        monkeypatch.setattr(self.station._managed, "close", alarm)
        monkeypatch.setattr(self.station.session, "async_close", session)
        self.timer = asyncio.get_running_loop().call_later(60, lambda: None)
        self.station._alarms.siren_expiry[0] = self.timer

    async def _close(self, part: str) -> None:
        if part == self._held:
            await self.release.wait()
        if part == self._failing and part not in self.closed:
            self.closed.append(part)
            raise RuntimeError(f"{part} did not close")
        self.closed.append(part)


@pytest.mark.parametrize("shares", [False, True])
@pytest.mark.parametrize("held", ["managed alarm", "session", "live calls"])
async def test_a_timeout_around_a_station_close_is_raised_once_it_is_closed(
    monkeypatch: pytest.MonkeyPatch, held: str, shares: bool
) -> None:
    parts = _ClosingStation(monkeypatch, held=held, shares=shares)

    async def bounded() -> None:
        async with asyncio.timeout(0.01):
            await parts.station.async_close()

    closing = asyncio.create_task(bounded())
    await asyncio.sleep(0.05)
    assert not closing.done()
    parts.release.set()
    async with asyncio.timeout(2):
        with pytest.raises(TimeoutError):
            await closing
    first = ["managed alarm", "live calls"] if shares else ["managed alarm"]
    assert parts.closed == [*first, "session", "live calls"]
    assert parts.timer.cancelled()


@pytest.mark.parametrize("shares", [False, True])
@pytest.mark.parametrize("failing", ["session", "live calls"])
async def test_a_part_of_a_station_that_fails_to_close_leaves_no_other_open(
    monkeypatch: pytest.MonkeyPatch, failing: str, shares: bool
) -> None:
    parts = _ClosingStation(monkeypatch, failing=failing, shares=shares)
    with pytest.raises(RuntimeError, match=f"{failing} did not close"):
        await parts.station.async_close()
    assert set(parts.closed) == {"managed alarm", "session", "live calls"}
    assert parts.timer.cancelled()
