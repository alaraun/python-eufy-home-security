from __future__ import annotations

import dataclasses
import json
import struct
from datetime import UTC, datetime, time
from typing import Any, get_args

import pytest

from eufy_home_security.cli import render
from eufy_home_security.cli.render import render_network
from eufy_home_security.cloud.models import CloudDevice, CloudInvite
from eufy_home_security.devices.device_alarm import DeviceAlarm
from eufy_home_security.devices.garage import GarageDoorSource, GarageDoorState
from eufy_home_security.devices.lock_settings import LockSettings
from eufy_home_security.devices.locks import LockState, LockStateSource
from eufy_home_security.devices.online import OnlineSource
from eufy_home_security.devices.recipes import PresetPosition
from eufy_home_security.events import (
    AccountMismatch,
    AlarmChanged,
    AlarmDelayChanged,
    AlarmStopSource,
    CameraBusyChanged,
    CloudProblem,
    ConnectionChanged,
    CredentialsRefreshed,
    DetectedEventsCounted,
    DeviceAlarmChanged,
    DeviceListFetched,
    DeviceOnlineChanged,
    DevicesChanged,
    Event,
    EventSource,
    GarageDoorChanged,
    GuardModeChanged,
    LockBatteryChanged,
    LockSettingsChanged,
    LockStateChanged,
    ManagedAlarmChanged,
    ManagedAlarmEnd,
    MotionActivity,
    MqttConnectionChanged,
    ParamChanged,
    PresetsChanged,
    ProductLine,
    PushChanged,
    RecordedEventsCounted,
    SecurityEvent,
    StationConfigChanged,
    StationsChanged,
    StationStateChanged,
    StorageChanged,
    ZoomChanged,
)
from eufy_home_security.exceptions import (
    CommunicationError,
    DeviceTimeoutError,
    SessionReplacedError,
    _PasswordUnsentError,
)
from eufy_home_security.models import FrameCipher, GuardMode, ValueSource
from eufy_home_security.network import HostSource, LanPath
from eufy_home_security.p2p.did import Did
from eufy_home_security.p2p.discovery import DiscoveredStation
from eufy_home_security.p2p.storage_info import (
    StorageInfo,
    parse_sd_card_info,
    parse_storage_info,
)
from eufy_home_security.station import StationState, SubDeviceState
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import synthetic_storage_body
from tests.json_depth import past_the_bound

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def _state(**overrides: object) -> StationState:
    camera = SubDeviceState(
        channel=0,
        serial=SYNTHETIC.camera_sn,
        name="Front",
        battery=87,
        wifi_rssi=-52,
        firmware="3.4.3.0",
        params={1101: "87", 1142: "-52"},
    )
    base: dict[str, object] = {
        "serial": SYNTHETIC.station_sn,
        "guard_mode": GuardMode.HOME,
        "firmware": "3.8.7.4",
        "devices": {0: camera},
        "params": {1224: "1", 1176: SYNTHETIC.station_ip, 1190: "42"},
    }
    base.update(overrides)
    return StationState(**base)  # type: ignore[arg-type]


def test_device_list_and_state_events_render_and_serialise() -> None:
    changed = DevicesChanged(station_sn=SYNTHETIC.station_sn, added=(SYNTHETIC.camera_sn,))
    assert (
        render.render_event(changed, now=NOW, show_serials=False)
        == "[03:04:05] T8030***2345 devices changed: added T8160***7890"
    )
    firmware = DevicesChanged(station_sn=SYNTHETIC.station_sn, firmware=(SYNTHETIC.station_sn,))
    assert render.render_event(firmware, now=NOW, show_serials=False) == (
        "[03:04:05] T8030***2345 devices changed: new firmware T8030***2345"
    )
    snapshot = StationStateChanged(station_sn=SYNTHETIC.station_sn, state=_state())
    line = render.render_event(snapshot, now=NOW, show_serials=False)
    assert line.startswith("[03:04:05] T8030***2345 state: guard mode")
    assert line.endswith("1 device(s)")
    data = json.loads(json.dumps(render.event_json(snapshot)))
    assert data["type"] == "StationStateChanged"
    assert data["state"]["devices"]["0"]["battery"] == 87


def test_config_events_render_and_serialise() -> None:
    event = StationConfigChanged(
        station_sn=SYNTHETIC.station_sn, revision=7, fields=frozenset({"schedule", "modes"})
    )
    assert render.render_event(event, now=NOW, show_serials=False) == (
        "[03:04:05] T8030***2345 configuration revision 7: modes, schedule"
    )
    data = json.loads(json.dumps(render.event_json(event)))
    assert (data["type"], data["fields"]) == ("StationConfigChanged", ["modes", "schedule"])


def test_storage_events_render_and_serialise() -> None:
    body = synthetic_storage_body()
    body["hdd_info"]["parted_status"] = 2
    changed = StorageChanged(station_sn=SYNTHETIC.station_sn, storage=parse_storage_info(body))
    assert render.render_event(changed, now=NOW, show_serials=False) == (
        "[03:04:05] T8030***2345 storage: disk 14.16 GB used of 232.89 GB FORMATTING"
    )
    del body["hdd_info"]
    bare = StorageChanged(station_sn=SYNTHETIC.station_sn, storage=parse_storage_info(body))
    assert render.render_event(bare, now=NOW, show_serials=False).endswith("storage: no disk")
    assert "Disk:          none reported" in render.render_storage(bare.storage, name="Home Base")
    data = json.loads(json.dumps(render.event_json(changed)))
    assert data["storage"]["disk"]["parted_status"] == 2


def test_a_local_medium_that_is_not_usable_renders_its_state() -> None:
    storage = StorageInfo(emmc=parse_sd_card_info(struct.pack("<3i", 4, 0, 0)))
    text = render.render_storage(storage, name="Camera")
    assert "  SD/eMMC:       ? used of ?" in text
    assert "not usable: no_card (status 4, group 2)" in text
    data = json.loads(json.dumps(render.storage_json(storage, show_serials=False)))
    emmc = data["emmc"]
    assert (emmc["usable"], emmc["state"], emmc["status_group"]) == (False, "no_card", 2)
    assert (emmc["work_status"], emmc["size_mib"], emmc["used_percent"]) == (4, None, None)


def test_a_usable_local_medium_renders_no_state_line() -> None:
    storage = StorageInfo(emmc=parse_sd_card_info(struct.pack("<3i", 0, 8000, 2000)))
    text = render.render_storage(storage, name="Camera")
    assert "  SD/eMMC:       5.86 GB used of 7.81 GB (75.0 %)" in text
    assert "usable" not in text
    assert render.storage_json(storage, show_serials=False)["emmc"]["usable"] is True


def test_stations_changed_lines() -> None:
    assert (
        render.render_event(StationsChanged(), now=NOW, show_serials=False)
        == "[03:04:05] stations changed (unknown list): nothing"
    )
    both = StationsChanged(
        added=(SYNTHETIC.station_sn,),
        removed=(SYNTHETIC.homebase2_station_sn,),
        source="cache",
    )
    assert render.render_event(both, now=NOW, show_serials=False) == (
        "[03:04:05] stations changed (cache list): added T8030***2345; removed T8010***2345"
    )


@pytest.mark.parametrize(
    ("left_out", "line"),
    [
        ((), "device list fetched"),
        (("us", "eu:CH"), "device list fetched; us, eu:CH as listed earlier"),
    ],
)
def test_a_fetched_device_list_line(left_out: tuple[str, ...], line: str) -> None:
    event = DeviceListFetched(left_out=left_out)
    assert render.render_event(event, now=NOW, show_serials=False) == f"[03:04:05] {line}"


def test_security_event_line_names_the_recognised_person() -> None:
    event = SecurityEvent(
        source=EventSource.CLOUD,
        device_sn=SYNTHETIC.camera_sn,
        msg_type=1,
        event_type=3102,
        person_name="Alice",
    )
    assert render.render_event(event, now=NOW, show_serials=False) == (
        "[03:04:05] cloud: identity_person detection  T8160***7890  person Alice"
    )


@pytest.mark.parametrize(
    ("event", "line"),
    [
        (
            SecurityEvent(
                source=EventSource.CLOUD,
                product_line=ProductLine.BABY_CARE,
                msg_type=18,
                event_type=3107,
            ),
            "[03:04:05] cloud: baby left the safety zone",
        ),
        (
            SecurityEvent(source=EventSource.CLOUD, product_line=ProductLine.PET, msg_type=20),
            "[03:04:05] cloud: temperature alarm",
        ),
        (
            SecurityEvent(
                source=EventSource.CLOUD,
                product_line=ProductLine.BABY_CARE,
                msg_type=18,
                event_type=3105,
            ),
            "[03:04:05] cloud: sound detection",
        ),
        (
            SecurityEvent(
                source=EventSource.CLOUD,
                product_line=ProductLine.PET,
                msg_type=20,
                event_type=3101,
            ),
            "[03:04:05] cloud: motion detection",
        ),
    ],
)
def test_a_baby_or_pet_push_line_names_the_product_line_s_meaning(
    event: SecurityEvent, line: str
) -> None:
    assert render.render_event(event, now=NOW, show_serials=False) == line


@pytest.mark.parametrize(
    ("event", "line"),
    [
        (
            SecurityEvent(source=EventSource.CLOUD, msg_type=999),
            "[03:04:05] cloud: msg_type 999 event_type None",
        ),
        (SecurityEvent(source=EventSource.CLOUD), "[03:04:05] cloud: event"),
        (
            SecurityEvent(
                source=EventSource.CLOUD, station_sn=SYNTHETIC.station_sn, msg_type=9, guard_mode=99
            ),
            "[03:04:05] cloud: arming  T8030***2345  guard mode unknown code 99",
        ),
    ],
)
def test_security_event_line_with_unknown_codes(event: SecurityEvent, line: str) -> None:
    assert render.render_event(event, now=NOW, show_serials=False) == line


def test_counted_activity_monitor_lines() -> None:
    detection = DetectedEventsCounted(
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        count=3,
        observed_at=NOW,
    )
    line = render.render_event(detection, now=NOW, show_serials=False)
    assert "detected events counted (aggregate +3)" in line
    assert SYNTHETIC.camera_sn not in line
    assert render.event_json(detection)["type"] == "DetectedEventsCounted"

    recorded = RecordedEventsCounted(
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        count=2,
        observed_at=NOW,
    )
    line = render.render_event(recorded, now=NOW, show_serials=False)
    assert "recorded events counted (aggregate +2)" in line
    assert SYNTHETIC.camera_sn not in line


def test_motion_activity_monitor_line() -> None:
    device_sn = "T8910" + SYNTHETIC.camera_sn[5:]
    event = MotionActivity(
        station_sn=SYNTHETIC.station_sn,
        device_sn=device_sn,
        event_time_ms=1700000000000,
        observed_at=NOW,
    )

    line = render.render_event(event, now=NOW, show_serials=False)
    assert "motion activity (PIR timestamp 1700000000000 ms)" in line
    assert device_sn not in line
    assert render.fmt_serial(device_sn, False) in line

    shown = render.render_event(event, now=NOW, show_serials=True)
    assert device_sn in shown
    assert render.event_json(event)["type"] == "MotionActivity"


def test_every_event_type_has_a_monitor_line() -> None:
    """The renderer table covers the whole Event union; anything else is a bug."""
    assert set(render._RENDERERS) == set(get_args(Event.__value__))
    with pytest.raises(AssertionError, match="unreachable"):
        render.render_event(object(), now=NOW, show_serials=False)  # type: ignore[arg-type]


def test_an_event_subclass_renders_as_its_base() -> None:
    class _Zoom(ZoomChanged):
        __slots__ = ()

    base = ZoomChanged(station_sn=SYNTHETIC.station_sn, device_sn=SYNTHETIC.camera_sn, zoom=2.5)
    sub = _Zoom(station_sn=SYNTHETIC.station_sn, device_sn=SYNTHETIC.camera_sn, zoom=2.5)
    assert render.render_event(sub, now=NOW, show_serials=False) == render.render_event(
        base, now=NOW, show_serials=False
    )


def test_a_second_renderer_for_one_event_type_is_refused() -> None:
    with pytest.raises(ValueError, match="ZoomChanged already has a monitor renderer"):
        render._renders(ZoomChanged)(lambda event, show: "")


def test_serials_are_redacted_unless_asked() -> None:
    assert render.fmt_serial(SYNTHETIC.station_sn, False) == "T8030***2345"
    assert render.fmt_serial(SYNTHETIC.station_sn, True) == SYNTHETIC.station_sn
    assert render.fmt_serial(None, True) == "?"


def test_status_card() -> None:
    text = render.render_status(
        _state(), name="Home Base", host=SYNTHETIC.station_ip, show_serials=False
    )
    assert text.splitlines()[0] == 'HomeBase 3 "Home Base"  T8030***2345'
    assert "  Firmware:    3.8.7.4" in text
    assert "  Guard mode:  Home (1)" in text
    assert f"  Address:     {SYNTHETIC.station_ip}" in text
    assert "eMMC" in text
    assert "42%" in text
    assert (
        '  • ch 0  "Front"  T8160***7890  eufyCam 3  battery 87%  RSSI -52 dBm  fw 3.4.3.0' in text
    )
    assert SYNTHETIC.station_sn not in text


def test_status_card_names_cloud_listed_and_newer_models() -> None:
    from eufy_home_security import ModelStatus  # noqa: PLC0415

    models = {
        "T9999": ModelStatus("T9999", "cloud-listed", None, 3),
        "T8160": ModelStatus("T8160", "bundled", 123, 124),
        "T8030": ModelStatus("T8030", "bundled", 50, 50),
    }
    text = render.render_status(_state(), name="x", host=None, show_serials=False, models=models)
    assert text.splitlines()[-2:] == [
        "  T8160: vendor data newer than bundled (td 124 > 123)",
        "  T9999: not in bundled data: settings listed read-only",
    ]
    assert "T8030:" not in text


def test_status_card_marks_an_offline_device_and_its_values_as_last_known() -> None:
    sensor = SubDeviceState(
        channel=16,
        serial=None,
        name="Path",
        battery=30,
        sub1g_rssi=-76,
        firmware=None,
        online=False,
        params={1131: "0", 1101: "30", 1141: "-76"},
    )
    coded = dataclasses.replace(sensor, channel=17, name="Gate", offline_code=3)
    state = _state(devices={16: sensor, 17: coded})
    text = render.render_status(state, name="x", host=None, show_serials=False)
    assert '  • ch 16  "Path"  OFFLINE  last battery 30%  last RSSI -76 dBm' in text
    assert '  • ch 17  "Gate"  OFFLINE (code 3)  last battery 30%' in text
    data = render.status_json(state, name="x")
    assert (data["devices"]["16"]["online"], data["devices"]["17"]["offline_code"]) == (False, 3)


def test_status_card_shows_charging_source_and_low_battery() -> None:
    camera = SubDeviceState(
        channel=1,
        serial=None,
        name="Yard",
        battery=93,
        firmware=None,
        power_source=4,
        solar_intensity=7,
        siren_actions={GuardMode.AWAY: 1},
        params={},
    )
    plugged = dataclasses.replace(camera, channel=2, name="Door", power_source=0)
    sensor = dataclasses.replace(
        camera, channel=16, name="Path", power_source=None, low_battery=True
    )
    state = _state(devices={1: camera, 2: plugged, 16: sensor})
    text = render.render_status(state, name="x", host=None, show_serials=False)
    assert '  • ch 1  "Yard"  battery 93%  charging (solar) (4)' in text
    assert '  • ch 2  "Door"  battery 93%  not charging (0)' in text
    assert '  • ch 16  "Path"  battery 93%  LOW BATTERY' in text
    data = render.status_json(state, name="x")["devices"]["1"]
    assert (data["charging"], data["solar_charging"], data["solar_intensity"]) == (True, True, 7)
    assert data["siren_actions"] == {"away": 1}


def test_status_card_unknown_mode_and_no_devices() -> None:
    text = render.render_status(
        _state(guard_mode=99, devices={}, firmware=None), name="x", host=None, show_serials=True
    )
    assert "Guard mode:  unknown code 99" in text
    assert "Firmware:    unknown" in text
    assert "Address" not in text
    assert "•" not in text


def test_raw_params_use_catalog_names() -> None:
    text = render.render_raw_params(_state())
    assert "=== station (dev_type 255) — 3 params ===" in text
    assert "1224" in text
    assert "SET_ARMING" in text
    assert "=== device (dev_type 0) — 2 params ===" in text
    assert "GET_BATTERY" in text


@pytest.mark.parametrize(
    ("serial", "label"),
    [
        ("T814XZ5ZZZZZZZZZ", "eufyCam C36"),
        ("T8030ZZZZZZZZZZZ", "HomeBase 3"),
        ("T9999P2000000001", "model T9999 (not in catalog)"),
    ],
)
def test_model_label_is_the_apps_name_for_the_unit(serial: str, label: str) -> None:
    assert render.model_label(serial) == label


def test_status_json_is_serialisable_and_unredacted() -> None:
    data = render.status_json(_state(), name="Home Base")
    text = json.dumps(data)
    assert SYNTHETIC.station_sn in text
    assert SYNTHETIC.camera_sn in text
    assert data["guard_mode"] == "home"


@pytest.mark.parametrize("mode", [None, *GuardMode])
def test_status_json_carries_a_mode_code_that_sets_the_same_mode(mode: GuardMode | None) -> None:
    code = render.status_json(_state(guard_mode=mode), name="Home Base")["guard_mode_code"]
    assert (None if code is None else GuardMode.parse(str(code))) is mode


def test_devices_listing() -> None:
    devices = [
        CloudDevice(device_sn=SYNTHETIC.station_sn, device_type=18, name="Home Base", region="us"),
        CloudDevice(
            device_sn=SYNTHETIC.camera_sn,
            device_type=19,
            name="Front",
            station_sn=SYNTHETIC.station_sn,
            channel=0,
        ),
        CloudDevice(device_sn="T9999P2000000001", device_type=1, name="Mystery"),
        CloudDevice(device_sn="T814XZ5ZZZZZZZZZ", device_type=10037, name="Garden"),
    ]
    text = render.render_devices(devices, show_serials=False)
    assert "HomeBase 3" in text
    assert "eufyCam 3" in text
    assert "eufyCam C36" in text  # the app's name for this unit, by its serial
    assert "T9999***0001" in text
    assert SYNTHETIC.station_sn not in text
    assert text.splitlines()[0].split()[-1] == "REGION"
    assert text.splitlines()[1].split()[-1] == "us"


def test_invites_name_what_each_shares_and_whether_it_needs_a_code() -> None:
    invites = [
        CloudInvite(kind="house", region="eu", invite_id=7, house_name="Lake", inviter="Kim"),
        CloudInvite(kind="house", region="us", invite_id=7, inviter="kim@example.invalid"),
        CloudInvite(kind="house", region="us"),
        CloudInvite(kind="house", region="eu"),
        CloudInvite(
            kind="device",
            region="us",
            invite_id=3,
            device_sn=SYNTHETIC.camera_sn,
            encrypted_data="sealed",
        ),
        CloudInvite(kind="device", region="us", invite_id=4, product_code="T9999"),
        CloudInvite(kind="device", region="eu", invite_id=5, device_sn="T817LZZZZZZZZZZZ"),
        CloudInvite(
            kind="device",
            region="eu",
            invite_id=6,
            device_sn="T8124ZZZZZZZZZZZ",
            product_code="T8124R",
        ),
    ]
    rows = render.render_invites(invites, show_serials=False).splitlines()
    assert rows[0].split() == ["ID", "SHARES", "FROM", "CODE", "REGION"]
    assert rows[1].split() == ["H7@eu", "home", '"Lake"', "Kim", "-", "eu"]
    assert rows[2].split() == ["H7@us", "home", '"(unnamed)"', "***alid", "-", "us"]
    assert rows[3].split() == ["-", "home", '"(unnamed)"', "?", "-", "us"]
    assert rows[4].split() == ["-", "home", '"(unnamed)"', "?", "-", "eu"]
    assert rows[5].startswith("D3 ")
    assert "eufyCam 3" in rows[5]
    assert rows[5].split()[-4:] == ["T8160***7890", "?", "needed", "us"]
    assert rows[6].split() == ["D4", "T9999", "?", "?", "-", "us"]
    assert rows[7].split()[:3] == ["D5", "eufyCam", "C31"]  # the unit's product name
    assert rows[8].split()[:4] == ["D6", "SoloCam", "S40", "T8124***ZZZZ"]  # by product code
    shown = render.render_invites(invites, show_serials=True)
    assert "kim@example.invalid" in shown
    assert SYNTHETIC.camera_sn in shown
    assert "invites accept ID" in rows[-1]
    assert render.render_invites([], show_serials=True) == "No pending invitations."


def test_discovered() -> None:
    text = render.render_discovered(
        [DiscoveredStation(ip=SYNTHETIC.station_ip, port=12345, did=Did.parse(SYNTHETIC.did))]
    )
    assert SYNTHETIC.station_ip in text
    assert SYNTHETIC.did in text
    assert "No station" in render.render_discovered([])


def test_a_station_row_nested_past_the_bound_reads_as_a_plain_station_event() -> None:
    extra = past_the_bound({"msg_type": 9, "arm_mode": 0})
    assert render.describe_station_row(extra) == "(station event)"


def test_events_listing_media_and_station_rows() -> None:
    rows: list[dict[str, Any]] = [
        {
            "device_sn": SYNTHETIC.camera_sn,
            "start_time": 1_700_000_000_000,
            "video_type": 3,
            "thumb_path": "/zx/thumb.jpg",
            "storage_path": "/zx/clip.zxvideo",
        },
        {
            "station_sn": SYNTHETIC.station_sn,
            "create_time": 1_700_000_100,
            "str_extra": json.dumps({"msg_type": 9, "arm_mode": 0, "user_name": "someone"}),
        },
        {"str_extra": "not json"},
    ]
    text = render.render_events(rows, "20260101", "20260102", show_serials=False)
    assert text.startswith("3 record(s), 20260101 to 20260102:")
    assert "type 3" in text
    assert "thumb: /zx/thumb.jpg" in text
    assert "video: /zx/clip.zxvideo" in text
    assert "arming · Away (0) · by someone" in text
    assert "(station event)" in text
    assert SYNTHETIC.camera_sn not in text
    assert "Fetch a still" in text  # a media row was present
    assert "No records" in render.render_events([], "20260101", "20260102", show_serials=False)


def test_render_entities_lists_the_picture_library() -> None:
    rows: list[dict[str, Any]] = [
        {
            "reid_id": 2760,
            "reid_name": "stranger14",
            "person_id": 17,
            "recognize_cnt": 4,
            "create_time": "2024-08-12 08:30:49",  # hygiene: ok
            "reid_picture_content": "/zx/aidata/ai_feature_picture/reidpic/17/x.jpg",
        },
        {
            "person_id": 53,
            "name": "stranger44",
            "relation": "family",
            "update_time": "2026-09-09",  # hygiene: ok
        },
    ]
    text = render.render_entities(rows, "body pictures")
    assert text.startswith("2 body pictures:")
    assert "stranger14 · person 17 · seen 4x" in text
    assert "picture: /zx/aidata/ai_feature_picture/reidpic/17/x.jpg" in text
    assert "stranger44 · person 53 · family" in text
    assert "Fetch a picture" in text  # the picture path is fetchable
    assert render.render_entities([], "recognised people") == "No recognised people on the station."


def test_events_does_not_render_picture_db_rows_as_events() -> None:
    # picture-DB rows have no device/media/str_extra, so events shows them plainly, not as a library
    rows: list[dict[str, Any]] = [{"person_id": 17, "reid_name": "x", "create_time": 1_700_000_000}]
    text = render.render_events(rows, "20240101", "20261231", show_serials=False)
    assert "person 17" not in text  # entity rendering is not mixed into events


def test_events_audit_only_explains_scope() -> None:
    rows: list[dict[str, Any]] = [
        {
            "station_sn": SYNTHETIC.station_sn,
            "create_time": 1_700_000_100,
            "str_extra": json.dumps({"msg_type": 9, "arm_mode": 0, "user_name": "someone"}),
        }
    ]
    text = render.render_events(rows, "20260101", "20260102", show_serials=False)
    assert "Fetch a still" not in text  # nothing to fetch
    assert "monitor" in text
    assert "cloud plan" in text


def test_event_lines() -> None:
    push = SecurityEvent(
        source=EventSource.P2P,
        device_sn=SYNTHETIC.camera_sn,
        device_name="Front",
        channel=0,
        msg_type=18,
        event_type=3102,
        thumb_path="/zx/t.jpg",
    )
    line = render.render_event(push, now=NOW, show_serials=False)
    assert line == '[03:04:05] p2p: person detection  "Front" T8160***7890  ch 0  thumb /zx/t.jpg'
    ecb = dataclasses.replace(push, frame_cipher=FrameCipher.ECB)
    assert render.render_event(ecb, now=NOW, show_serials=False).startswith(
        "[03:04:05] p2p: person detection  unauthenticated (ECB)  "
    )
    cloud = SecurityEvent(
        source=EventSource.CLOUD, station_sn=SYNTHETIC.station_sn, msg_type=9, guard_mode=63
    )
    assert "guard mode Disarmed (63)" in render.render_event(cloud, now=NOW, show_serials=False)
    arm = dataclasses.replace(cloud, arming_user=1, rejected_fields=frozenset({"thumb_path"}))
    assert render.render_event(arm, now=NOW, show_serials=False).endswith(
        "guard mode Disarmed (63)  by keypad  rejected thumb_path"
    )
    alarm = SecurityEvent(source=EventSource.CLOUD, msg_type=10, alarm_type=3)
    assert "alarm triggered" in render.render_event(alarm, now=NOW, show_serials=False)
    assert (
        render.render_event(
            GuardModeChanged(
                station_sn=SYNTHETIC.station_sn, mode=GuardMode.AWAY, source=EventSource.P2P
            ),
            now=NOW,
            show_serials=False,
        )
        == "[03:04:05] p2p: guard mode Away (0)  T8030***2345"
    )
    stopped = AlarmChanged(
        station_sn=SYNTHETIC.station_sn,
        alarming=False,
        source=EventSource.P2P,
        channel=255,
        event_type=16,
        stop_source=AlarmStopSource.APP,
    )
    assert render.render_event(stopped, now=NOW, show_serials=False) == (
        "[03:04:05] p2p: alarm ended  ch 255  type 16  stopped from app  T8030***2345"
    )
    schedule = GuardModeChanged(
        station_sn=SYNTHETIC.station_sn,
        mode=GuardMode.SCHEDULE,
        active_mode=GuardMode.HOME,
        source=EventSource.CLOUD,
    )
    assert "guard mode Schedule (2) (in force Home (1))" in render.render_event(
        schedule, now=NOW, show_serials=False
    )
    assert (
        render.render_event(
            ParamChanged(
                station_sn=SYNTHETIC.station_sn, channel=0, param_id=1101, old="87", new="86"
            ),
            now=NOW,
            show_serials=False,
        )
        == "[03:04:05] param ch 0 1101 GET_BATTERY: 87 → 86"
    )
    assert (
        render.render_event(
            ConnectionChanged(station_sn=SYNTHETIC.station_sn, connected=False, reason="closed"),
            now=NOW,
            show_serials=True,
        )
        == f"[03:04:05] {SYNTHETIC.station_sn} disconnected (closed)"
    )
    assert (
        render.render_event(
            CloudProblem(error=SessionReplacedError("kicked"), station_sn=SYNTHETIC.station_sn),
            now=NOW,
            show_serials=False,
        )
        == "[03:04:05] cloud problem: SessionReplacedError: kicked  T8030***2345"
    )
    unsent = CloudProblem(error=_PasswordUnsentError("async_login(force=True)"))
    assert render.render_event(unsent, now=NOW, show_serials=False) == (
        "[03:04:05] cloud problem: eufy refused this password before, so it was not sent again: "
        "correct $EUFY_PASSWORD if it is set, or send it once more with `eufy-security login`, "
        "after stopping this command"
    )
    assert (
        render.render_event(
            CredentialsRefreshed(
                station_sn=SYNTHETIC.station_sn, cipher=True, owner_id=False, login=True
            ),
            now=NOW,
            show_serials=False,
        )
        == "[03:04:05] T8030***2345 credentials refreshed (cipher, login)"
    )
    enrichment = dataclasses.replace(push, enriches=True)
    assert render.render_event(enrichment, now=NOW, show_serials=False).endswith(
        "thumb /zx/t.jpg  (adds media to an event already shown)"
    )
    assert render.render_event(
        AccountMismatch(station_sn=SYNTHETIC.station_sn), now=NOW, show_serials=False
    ) == (
        "[03:04:05] T8030***2345 account mismatch: the station stamps another account id "
        "than commands carry; commands may be ignored"
    )
    assert (
        render.render_event(PushChanged(running=True), now=NOW, show_serials=False)
        == "[03:04:05] cloud push listening"
    )
    assert (
        render.render_event(
            PushChanged(running=False, error=CommunicationError("down")),
            now=NOW,
            show_serials=False,
        )
        == "[03:04:05] cloud push not listening: CommunicationError: down"
    )
    lock_sn = "T85L0P2000000001"
    assert (
        render.render_event(
            MqttConnectionChanged(connected=False, device_sns=(lock_sn,)),
            now=NOW,
            show_serials=False,
        )
        == "[03:04:05] MQTT broker connection down (T85L0***0001)"
    )
    assert (
        render.render_event(
            MqttConnectionChanged(connected=True, device_sns=(lock_sn, SYNTHETIC.station_sn)),
            now=NOW,
            show_serials=True,
        )
        == f"[03:04:05] MQTT broker connection up ({lock_sn}, {SYNTHETIC.station_sn})"
    )
    assert (
        render.render_event(MqttConnectionChanged(connected=True), now=NOW, show_serials=False)
        == "[03:04:05] MQTT broker connection up"
    )


def test_event_json_round_trips() -> None:
    push = SecurityEvent(
        source=EventSource.CLOUD,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        event_time_ms=1_700_000_000_000,
        guard_mode=1,
        push_id="span",
        raw={"k": 1},
    )
    data = json.loads(json.dumps(render.event_json(push)))
    assert data["source"] == "cloud"
    assert (data["push_id"], data["dedupe_key"], data["enriches"]) == (
        "span",
        f"{SYNTHETIC.camera_sn}:1700000000:",
        False,
    )
    alarm = SecurityEvent(
        source=EventSource.CLOUD,
        msg_type=10,
        alarm_type=16,
        rejected_fields=frozenset({"video_path"}),
    )
    data = json.loads(json.dumps(render.event_json(alarm)))
    assert (data["scope"], data["alarm_phase"], data["arming_source"]) == (
        "station",
        "stopped",
        None,
    )
    assert data["rejected_fields"] == ["video_path"]


def test_data_uri_and_image_description() -> None:
    blob, ext = render.decode_data_uri("data:image/png;base64,iVBORw0KGgo=")
    assert blob.startswith(b"\x89PNG")
    assert ext == ".png"
    assert "JPEG" in render.describe_image(b"\xff\xd8\xff" + b"\x00" * 10)


def test_render_network_advises_per_warning() -> None:
    paths = [
        LanPath(
            serial="T8030P2000012345",
            name="Base",
            host=None,
            host_source=HostSource.BROADCAST,
            cloud_ip=None,
            observed_ip=None,
            local_port=0,
            answered=False,
        ),
        LanPath(
            serial="T8400P2000000001",
            name="Hall",
            host="192.168.1.9",
            host_source=HostSource.CONFIGURED,
            cloud_ip="192.168.1.8",
            observed_ip=None,
            local_port=32109,
        ),
    ]
    out = render_network(paths, show_serials=False)
    assert "Base: no LAN address is known" in out
    assert "--local-port 32110" in out  # 32109 is taken by Hall
    assert "Base: did not answer LAN discovery" in out
    assert (
        "Hall: the configured address 192.168.1.9 is not where the station is (192.168.1.8)" in out
    )
    assert "Hall: allow UDP from 192.168.1.9 to this host's port 32109" in out
    assert "fixed IP (a DHCP reservation)" in out
    found = LanPath(
        serial="T8030P2000012345",
        name="Base",
        host=None,
        host_source=HostSource.BROADCAST,
        cloud_ip=None,
        observed_ip="192.168.1.5",
        local_port=0,
        answered=True,
    )
    out = render_network([found], show_serials=False)
    assert "Base: found only by broadcast (at 192.168.1.5)" in out
    assert "--host 192.168.1.5" in out
    assert "allow all UDP from 192.168.1.5" in out
    assert render_network([], show_serials=False) == "The account has no station."


@pytest.mark.parametrize(
    ("source", "label"),
    [
        (HostSource.CONFIGURED, "the configured address 192.168.1.9"),
        (HostSource.CLOUD, "the address the cloud reports, 192.168.1.9,"),
        (HostSource.DEVICE, "the address the station reports, 192.168.1.9,"),
    ],
)
def test_render_network_names_where_a_moved_address_came_from(
    source: HostSource, label: str
) -> None:
    path = LanPath(
        serial="T8030P2000012345",
        name="Base",
        host="192.168.1.9",
        host_source=source,
        cloud_ip=None,
        observed_ip="192.168.1.7",
        local_port=32109,
    )
    out = render_network([path], show_serials=False)
    assert f"Base: {label} is not where the station is (192.168.1.7)" in out


def test_render_network_advises_on_a_reported_address_and_the_servers() -> None:
    path = LanPath(
        serial="T8030P2000012345",
        name="Base",
        host="192.168.7.21",
        host_source=HostSource.DEVICE,
        cloud_ip=None,
        observed_ip=None,
        local_port=32109,
        answered=False,
    )
    out = render_network([path], show_serials=False)
    assert (
        "Base: searched at the address it reports (192.168.7.21), which can change; "
        "give the station a fixed IP and pass --host 192.168.7.21" in out
    )
    assert "no LAN address is known" not in out
    assert "may still connect through its rendezvous servers" in out
    assert "no firewall rule is needed" in out


@pytest.mark.parametrize(
    ("local_port", "fix"),
    [
        (
            0,
            "allow all UDP from 192.168.7.21, or pin a port (--station 'Base' --local-port "
            "32109) and allow UDP from 192.168.7.21 to it",
        ),
        (32109, "allow UDP from 192.168.7.21 to this host's port 32109"),
    ],
)
def test_render_network_advises_on_a_blocked_lan_reply(local_port: int, fix: str) -> None:
    """The firewall fix is stated once, in the blocked-reply line: no separate
    ephemeral-port or pinned-port line repeats it."""
    path = LanPath(
        serial="T8030P2000012345",
        name="Base",
        host="192.168.7.21",
        host_source=HostSource.CLOUD,
        cloud_ip="192.168.7.21",
        observed_ip=None,
        local_port=local_port,
        lan_reply_blocked=True,
    )
    out = render_network([path], show_serials=False)
    assert (
        "Base: on this host's network, but its LAN replies do not arrive (a firewall here "
        "drops them), so every connect goes through eufy's servers and needs internet "
        f"access; {fix}" in out
    )
    assert out.count("192.168.7.21 to") == 1
    assert "filters inbound UDP" not in out
    # A probe it answered: its replies arrive, so only the usual port advice is left.
    answered = render_network([dataclasses.replace(path, answered=True)], show_serials=False)
    assert "LAN replies do not arrive" not in answered
    assert answered.count("192.168.7.21 to") == 1


def test_render_network_advises_where_a_station_was_found_over_what_it_reports() -> None:
    path = LanPath(
        serial="T8030P2000012345",
        name="Base",
        host="192.168.7.21",
        host_source=HostSource.DEVICE,
        cloud_ip=None,
        observed_ip="192.168.7.30",
        local_port=32109,
    )
    out = render_network([path], show_serials=False)
    assert (
        "Base: searched at the address it reports (192.168.7.21), which can change; "
        "give the station a fixed IP and pass --host 192.168.7.30" in out
    )


def test_camera_busy_and_presets_changed_render_and_serialise() -> None:
    busy = CameraBusyChanged(
        station_sn=SYNTHETIC.station_sn, device_sn=SYNTHETIC.camera_sn, busy=True
    )
    assert render.render_event(busy, now=NOW, show_serials=False).endswith("capturing")

    not_busy = CameraBusyChanged(
        station_sn=SYNTHETIC.station_sn, device_sn=SYNTHETIC.camera_sn, busy=False
    )
    assert render.render_event(not_busy, now=NOW, show_serials=False).endswith("free")

    data = json.loads(json.dumps(render.event_json(busy)))
    assert data["type"] == "CameraBusyChanged"
    assert data["busy"] is True

    presets_event = PresetsChanged(
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        presets=(
            PresetPosition(index=1, enabled=True, zoom=1, is_default=False),
            PresetPosition(index=2, enabled=False, zoom=1, is_default=False),
        ),
    )
    assert render.render_event(presets_event, now=NOW, show_serials=False).endswith("presets: 1")

    data_p = json.loads(json.dumps(render.event_json(presets_event)))
    assert data_p["type"] == "PresetsChanged"


def test_zoom_changed_renders_and_serialises() -> None:
    event = ZoomChanged(station_sn=SYNTHETIC.station_sn, device_sn=SYNTHETIC.camera_sn, zoom=2.5)
    assert render.render_event(event, now=NOW, show_serials=False).endswith("zoom: 2.5x")
    data = json.loads(json.dumps(render.event_json(event)))
    assert (data["type"], data["zoom"]) == ("ZoomChanged", 2.5)


def test_lock_and_garage_door_changes_render_and_serialise() -> None:
    pushed = LockStateChanged(
        device_sn=SYNTHETIC.camera_sn,
        state=LockState.UNLOCKED,
        source=LockStateSource.PUSH,
        event_type=259,
    )
    dumped = LockStateChanged(
        device_sn=SYNTHETIC.camera_sn, state=LockState.LOCKED, source=LockStateSource.P2P, raw="4"
    )
    door = GarageDoorChanged(
        station_sn=SYNTHETIC.camera_sn,
        device_sn=SYNTHETIC.camera_sn,
        door=2,
        state=GarageDoorState.OPENING,
        source=GarageDoorSource.COMMAND,
    )
    lines = [render.render_event(e, now=NOW, show_serials=False) for e in (pushed, dumped, door)]
    assert lines[0].endswith("lock: unlocked (push 259)")
    assert lines[1].endswith("lock: locked (p2p)")
    assert lines[2].endswith("garage door 2: opening (command)")
    data = json.loads(json.dumps(render.event_json(door)))
    assert (data["type"], data["door"], data["state"]) == ("GarageDoorChanged", 2, "opening")
    data = json.loads(json.dumps(render.event_json(pushed)))
    assert (data["type"], data["state"], data["event_type"]) == (
        "LockStateChanged",
        "unlocked",
        259,
    )


def test_a_lock_battery_change_renders_and_serialises() -> None:
    event = LockBatteryChanged(
        device_sn=SYNTHETIC.camera_sn, level=62, source=LockStateSource.LOCK, observed_at=1.0
    )
    line = render.render_event(event, now=NOW, show_serials=False)
    assert line.endswith("lock battery: 62% (lock)")
    data = json.loads(json.dumps(render.event_json(event)))
    assert (data["type"], data["level"], data["source"]) == ("LockBatteryChanged", 62, "lock")


def test_a_lock_settings_change_renders_and_serialises() -> None:
    settings = LockSettings(
        auto_lock=False, auto_lock_seconds=30, auto_lock_schedule_end=time(6, 5)
    )
    event = LockSettingsChanged(device_sn=SYNTHETIC.camera_sn, settings=settings)
    line = render.render_event(event, now=NOW, show_serials=False)
    # Names only: the values say when a door locks itself.
    assert line.endswith("listed: auto_lock, auto_lock_seconds, auto_lock_schedule_end")
    data = json.loads(json.dumps(render.event_json(event)))
    assert data["type"] == "LockSettingsChanged"
    assert data["settings"]["auto_lock_schedule_end"] == "06:05"
    assert data["settings"]["volume"] is None
    unread = LockSettingsChanged(device_sn=SYNTHETIC.camera_sn, settings=LockSettings())
    line = render.render_event(unread, now=NOW, show_serials=False)
    assert line.endswith("lock settings listed: none read")


def test_lock_settings_without_an_upload_time_show_none() -> None:
    rows = render.render_lock_settings(LockSettings(auto_lock=True)).splitlines()
    assert rows[0].split() == ["auto_lock", "on"]
    assert rows[-1].split() == ["last", "upload", "-"]


@pytest.mark.parametrize(
    ("online", "source", "code", "expected"),
    [
        (True, OnlineSource.MQTT, None, "online (mqtt)"),
        (False, OnlineSource.CLOUD, None, "offline (cloud)"),
        (False, OnlineSource.CLOUD, 3, "offline, reason 3 (cloud)"),
        (None, None, None, "online: unknown"),
    ],
)
def test_a_device_online_change_renders_and_serialises(
    online: bool | None, source: OnlineSource | None, code: int | None, expected: str
) -> None:
    event = DeviceOnlineChanged(
        device_sn=SYNTHETIC.camera_sn, online=online, source=source, code=code
    )
    assert render.render_event(event, now=NOW, show_serials=False).endswith(expected)
    data = json.loads(json.dumps(render.event_json(event)))
    assert (data["type"], data["online"], data["code"]) == ("DeviceOnlineChanged", online, code)


def test_the_devices_listing_shows_the_battery_level_of_a_lock() -> None:
    devices = [
        CloudDevice(device_sn="T85D0P2000000001", device_type=202, name="Door", region="eu"),
        CloudDevice(device_sn=SYNTHETIC.camera_sn, device_type=19, name="Front", region="eu"),
    ]
    text = render.render_devices(devices, show_serials=False, batteries={devices[0].device_sn: 62})
    header, door, front = text.splitlines()
    assert header.split()[-1] == "BATTERY"
    assert door.split()[-1] == "62%"
    assert front.split()[-1] == "eu"
    text = render.render_devices(
        devices,
        show_serials=False,
        batteries={devices[0].device_sn: 62},
        online={devices[0].device_sn: "no (3)"},
    )
    header, door, front = text.splitlines()
    assert header.split()[-2:] == ["BATTERY", "ONLINE"]
    assert door.split()[-3:] == ["62%", "no", "(3)"]
    assert front.split()[-1] == "eu"


def test_alarm_delay_changed_renders_and_serialises() -> None:
    start = AlarmDelayChanged(
        station_sn=SYNTHETIC.station_sn, delaying=True, channel=255, alarm_type=6, seconds=30
    )
    line = render.render_event(start, now=NOW, show_serials=False)
    assert line.startswith("[03:04:05] alarm in 30s  ch 255  type 6")
    end = AlarmDelayChanged(station_sn=SYNTHETIC.station_sn, delaying=False, channel=255)
    assert "alarm delay ended  ch 255" in render.render_event(end, now=NOW, show_serials=False)
    data = json.loads(json.dumps(render.event_json(start), default=str))
    assert (data["type"], data["delaying"], data["seconds"]) == ("AlarmDelayChanged", True, 30)


def test_a_notified_param_change_names_its_source() -> None:
    event = ParamChanged(
        station_sn=SYNTHETIC.station_sn,
        channel=19,
        param_id=1550,
        old="0",
        new="1",
        source=ValueSource.NOTIFY,
    )
    line = render.render_event(event, now=NOW, show_serials=False)
    assert line == "[03:04:05] param ch 19 1550 ENTRY_SENSOR_STATUS: 0 → 1 (notify)"
    assert render.event_json(event)["source"] == "notify"


def test_managed_alarm_changed_renders_and_serialises() -> None:
    on = ManagedAlarmChanged(
        station_sn=SYNTHETIC.station_sn, device_sn=SYNTHETIC.camera_sn, on=True
    )
    assert render.render_event(on, now=NOW, show_serials=False).endswith("managed alarm on")
    off = dataclasses.replace(
        on, on=False, reason=ManagedAlarmEnd.FAILED, error=DeviceTimeoutError("no answer")
    )
    assert render.render_event(off, now=NOW, show_serials=False).endswith(
        "managed alarm off (failed)"
    )
    data = json.loads(json.dumps(render.event_json(off), default=str))
    assert (data["type"], data["on"], data["reason"]) == ("ManagedAlarmChanged", False, "failed")


def test_device_alarm_changed_renders_and_serialises() -> None:
    on = DeviceAlarmChanged(
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        on=True,
        alarm=DeviceAlarm.SOUND_AND_LIGHT,
        event_type=23,
    )
    assert render.render_event(on, now=NOW, show_serials=False).endswith(
        "alarm on (sound_and_light)"
    )
    off = DeviceAlarmChanged(
        station_sn=SYNTHETIC.station_sn, device_sn=SYNTHETIC.camera_sn, on=False
    )
    assert render.render_event(off, now=NOW, show_serials=False).endswith("alarm off")
    data = json.loads(json.dumps(render.event_json(on), default=str))
    assert (data["type"], data["on"], data["alarm"]) == ("DeviceAlarmChanged", True, 2)
    assert data["alarm_test"] is False
    test = dataclasses.replace(off, on=True, alarm_test=True)
    assert render.render_event(test, now=NOW, show_serials=False).endswith("alarm on (alarm test)")
    assert render.event_json(test)["alarm_test"] is True


def test_an_object_setting_value_shows_as_its_json_text() -> None:
    assert render.setting_value({"enable": 1, "name": "ä"}) == '{"enable": 1, "name": "ä"}'
    assert render.setting_value(True) == "true"


def test_status_card_shows_a_battery_voltage_with_two_decimals_as_last_known_when_offline() -> None:
    siren = SubDeviceState(
        channel=5,
        serial=None,
        name="Hall",
        battery=None,
        battery_voltage=3.1,
        battery_voltage_raw=54,
        firmware=None,
        online=False,
        params={1131: "0", 1101: "54"},
    )
    text = render.render_status(_state(devices={5: siren}), name="x", host=None, show_serials=False)
    assert '  \u2022 ch 5  "Hall"  OFFLINE  last battery 3.10 V' in text
