"""The generated station configuration support table (devices/_station_config_data.py)."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from eufy_home_security.devices import station_config_support as scs
from eufy_home_security.devices._station_config_data import FEATURES, OWN_STATION_MODE_TABLES
from eufy_home_security.devices._webrtc_routing_data import ROUTE_PROPERTIES
from eufy_home_security.devices.app_models import APP_NO_OFF_MODE, APP_OFF_MODE_FIRMWARE
from eufy_home_security.devices.model_settings import settings_of
from eufy_home_security.devices.station_config_support import (
    ALARM_AFFECTING,
    CROSS_CAMERA_EXCLUDED_PREFIXES,
    ModeTableStorage,
    StationFeature,
    config_support,
    cross_camera_candidate,
    cross_camera_eligible,
    cross_camera_intervals,
    max_custom_modes,
    min_firmware,
    mode_table_params,
    mode_table_storage,
    own_station_models,
    restart_command,
    station_config_models,
    stored_mode_table_params,
)
from eufy_home_security.devices.support import Evidence, Support
from eufy_home_security.devices.types import MODELS, DeviceKind
from eufy_home_security.devices.webrtc import RouteDevice, app_webrtc_only
from eufy_home_security.models import GuardMode
from eufy_home_security.p2p.station_config_codecs import (
    PRO_ALARM_MODE_TABLE_PARAMS,
    STORED_MODE_TABLE_PARAMS,
)

from .verification_log import VERIFIED_MARK, log_rows

ROOT = Path(__file__).resolve().parents[2]


def _generator() -> ModuleType:
    """The generator script as a module."""
    path = ROOT / "scripts" / "gen_station_config.py"
    spec = importlib.util.spec_from_file_location("gen_station_config", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # its dataclasses look their module up
    spec.loader.exec_module(module)
    return module


CACHE = ROOT / ".work" / "cache" / "things_all"
DATA = ROOT / ".work" / "notes" / "hb-config" / "data"

#: Station models with a thing description and handler on record.
ON_RECORD = (
    "T7000",
    "T8001",
    "T8002",
    "T8010",
    "T8020",
    "T8021",
    "T8023",
    "T8024",
    "T8025",
    "T8026",
    "T8028",
    "T8030",
    "T8040",
    "T8N00",
    "T9000",
)
#: Station models with no mode table (``arming_config``) the library can send: none
#: declared, or the handler builds none.
WITHOUT_MODE_TABLES = ("T8021", "T8028")

# The hardware-verification row that traces each verified (model, feature).
LOG_AREA: dict[tuple[str, StationFeature], str] = {
    ("T8030", StationFeature.GUARD_MODE): "Guard mode write",
    ("T8030", StationFeature.CUSTOM_MODES): "Custom modes (1256) library write",
    ("T8030", StationFeature.SCHEDULE): "Schedule (1254) library write",
    ("T8030", StationFeature.CROSS_CAMERA): "Cross-camera tracking cameras (1072) library write",
    (
        "T8030",
        StationFeature.CROSS_CAMERA_GROUPS,
    ): "Cross-camera tracking groups (1073) library write",
    ("T8030", StationFeature.MODE_TABLES): "Settings, mode table (1255) library write",
    ("T8030", StationFeature.MODE_DELAYS): "Settings, mode table (1255) library write",
    ("T8030", StationFeature.RESTART): "Station restart (1034) library call",
    ("T8030", StationFeature.SOUND_ALARM): "Station siren sound and stop (1201) library call",
    ("T8030", StationFeature.ARMING_GROUPS): "Arming groups (cloud)",
}


def test_every_station_model_has_every_feature() -> None:
    assert station_config_models() == ON_RECORD
    for code in station_config_models():
        assert set(FEATURES[code]) == {f.value for f in StationFeature}, code
        for feature in StationFeature:
            evidence = config_support(code, feature)
            assert evidence.source, (code, feature)


def test_a_model_without_a_mode_table_has_no_mode_table_features() -> None:
    for code in WITHOUT_MODE_TABLES:
        for feature in (StationFeature.MODE_TABLES, StationFeature.MODE_DELAYS):
            evidence = config_support(code, feature)
            assert evidence.support is Support.UNKNOWN
            assert "arming_config" in evidence.source
        assert mode_table_storage(code) is None
        assert max_custom_modes(code) == 0


def test_homebase_3_grades_follow_the_hardware_checks() -> None:
    verified = {
        StationFeature.GUARD_MODE,
        StationFeature.MODE_TABLES,
        StationFeature.MODE_DELAYS,
        StationFeature.RESTART,
        StationFeature.SOUND_ALARM,
        StationFeature.CUSTOM_MODES,
        StationFeature.SCHEDULE,
        StationFeature.CROSS_CAMERA,
        StationFeature.CROSS_CAMERA_GROUPS,
        StationFeature.ARMING_GROUPS,
    }
    for feature in StationFeature:
        expected = Support.VERIFIED if feature in verified else Support.DECLARED
        assert config_support("T8030", feature).support is expected, feature
    note = config_support("T8030", StationFeature.ARMING_GROUPS).note
    assert note == "an activation that changes the guard mode is declared"


def test_every_verified_entry_is_in_the_verification_log() -> None:
    assert set(LOG_AREA) == set(scs._VERIFIED)
    rows = log_rows()
    for key, evidence in scs._VERIFIED.items():
        assert evidence.support is Support.VERIFIED
        assert rows[LOG_AREA[key]][0] == VERIFIED_MARK, key


def test_alarm_affecting_features() -> None:
    assert {
        StationFeature.GUARD_MODE,
        StationFeature.SCHEDULE,
        StationFeature.MODE_TABLES,
        StationFeature.MODE_DELAYS,
        StationFeature.ARMING_GROUPS,
        StationFeature.RESTART,
        StationFeature.SOUND_ALARM,
    } == ALARM_AFFECTING
    assert StationFeature.MODE_TABLES.alarm_affecting
    assert not StationFeature.CROSS_CAMERA.alarm_affecting
    assert not StationFeature.WORKING_MODE.alarm_affecting


@pytest.mark.parametrize(
    ("code", "storage"),
    [
        ("T8030", ModeTableStorage.HB3_TABLES),
        ("T8001", ModeTableStorage.ACTION_PARAMS),
        ("T8025", ModeTableStorage.ACTION_PARAMS),
        ("T8020", ModeTableStorage.PRO_ALARM),
        ("T8N00", ModeTableStorage.PRO_ALARM),
        ("t9000", ModeTableStorage.PRO_ALARM),
    ],
)
def test_mode_table_storage(code: str, storage: ModeTableStorage) -> None:
    assert mode_table_storage(code) is storage
    params = mode_table_params(code)
    assert set(params) == {
        GuardMode.AWAY,
        GuardMode.HOME,
        GuardMode.CUSTOM_1,
        GuardMode.CUSTOM_2,
        GuardMode.CUSTOM_3,
        GuardMode.DISARMED,
    }
    if storage is ModeTableStorage.HB3_TABLES:
        assert params == STORED_MODE_TABLE_PARAMS
    if storage is ModeTableStorage.PRO_ALARM:
        assert params == PRO_ALARM_MODE_TABLE_PARAMS
        assert stored_mode_table_params(code) == PRO_ALARM_MODE_TABLE_PARAMS
    else:
        assert stored_mode_table_params(code) == STORED_MODE_TABLE_PARAMS
    if storage is ModeTableStorage.ACTION_PARAMS:
        assert params[GuardMode.AWAY] == 1239
        assert params[GuardMode.HOME] == 1225


def test_every_model_with_a_mode_table_names_its_storage() -> None:
    for code in ON_RECORD:
        assert (mode_table_storage(code) is None) is (code in WITHOUT_MODE_TABLES), code


@pytest.mark.parametrize(
    ("serial", "eligible"),
    [
        ("T8160P0000000001", True),  # a camera
        ("T8210P0000000001", True),  # a doorbell
        ("T8910P0000000001", False),  # a motion sensor
        ("T8960P0000000001", False),  # a keypad
        ("T8970P0000000001", False),  # a siren
        ("T870GP0000000001", False),  # left out by the app's own list
        ("T8520P0000000001", True),  # a lock: the app lists it
        ("T0000P0000000001", True),  # no catalogued model: the app lists it
        ("", False),
        (None, False),
    ],
)
def test_cross_camera_offers_every_paired_device_the_app_lists(
    serial: str | None, eligible: bool
) -> None:
    assert cross_camera_candidate(serial) is eligible


def test_cross_camera_eligible_keeps_the_order_given() -> None:
    serials = ["T8210P0000000001", None, "T8910P0000000001", "T8160P0000000001"]
    assert cross_camera_eligible(serials) == ("T8210P0000000001", "T8160P0000000001")


def test_no_excluded_prefix_is_a_camera_or_doorbell_model() -> None:
    for prefix in CROSS_CAMERA_EXCLUDED_PREFIXES:
        model = MODELS.get(prefix)
        assert model is None or model.kind not in {DeviceKind.CAMERA, DeviceKind.DOORBELL}, prefix


def test_cross_camera_intervals_match_the_settings_file() -> None:
    for code in ON_RECORD:
        intervals = cross_camera_intervals(code)
        if config_support(code, StationFeature.CROSS_CAMERA).support is Support.UNKNOWN:
            assert intervals == (), code
            continue
        setting = settings_of(code)["device_cross_cam_interval"]
        assert [setting.decode(str(s)) for s in intervals] == list(setting.values), code
    assert cross_camera_intervals("T8030")[0] == 120


def test_a_station_below_the_apps_firmware_gate_is_unknown() -> None:
    """A verified feature too: the hardware check ran above the gate."""
    gate = min_firmware("T8030", StationFeature.CROSS_CAMERA)
    assert gate is not None
    old = config_support("T8030", StationFeature.CROSS_CAMERA, firmware="3.3.0.0")
    assert old.support is Support.UNKNOWN
    assert gate in old.source
    new = config_support("T8030", StationFeature.CROSS_CAMERA, firmware="3.8.7.4")
    assert new == config_support("T8030", StationFeature.CROSS_CAMERA)
    assert new.support is Support.VERIFIED
    assert new.note.endswith(
        f"settings, not written here; the eufy app offers it from firmware {gate}"
    )
    odd = config_support("T8030", StationFeature.CROSS_CAMERA, firmware="3.3.1.5m_2.6")
    assert odd.support is Support.VERIFIED
    assert min_firmware("T8030", StationFeature.SCHEDULE) is None


@pytest.mark.parametrize(
    ("code", "feature", "reason"),
    [
        ("T8N00", StationFeature.CUSTOM_MODES, "WebRTC"),
        ("T9000", StationFeature.ARMING_GROUPS, "professional arming"),
        ("T8023", StationFeature.MODE_DELAYS, "arming_support_arm_delay false"),
        ("T8026", StationFeature.MODE_DELAYS, "arming_support_arm_delay false"),
        ("T8020", StationFeature.MODE_DELAYS, "arming_support_arm_delay false"),
        ("T8001", StationFeature.CROSS_CAMERA, "declares no"),
        ("T8024", StationFeature.RESTART, "declares no restart_device"),
    ],
)
def test_unknown_carries_the_reason(code: str, feature: StationFeature, reason: str) -> None:
    evidence = config_support(code, feature)
    assert evidence.support is Support.UNKNOWN
    assert reason in evidence.source


@pytest.mark.parametrize("code", ["T8400", "t8170", "T8200", "T8410C"])
def test_a_camera_that_is_its_own_station_declares_its_mode_tables(code: str) -> None:
    evidence = config_support(code, StationFeature.MODE_TABLES)
    assert evidence.support is Support.DECLARED
    assert evidence.source.startswith(f"the {code.upper()} handler builds arming_config as 1255")
    assert "not seen" in evidence.note
    assert mode_table_storage(code) is ModeTableStorage.ACTION_PARAMS
    assert mode_table_params(code) == {
        GuardMode.AWAY: 1239,
        GuardMode.HOME: 1225,
        GuardMode.CUSTOM_1: 1148,
        GuardMode.CUSTOM_2: 1149,
        GuardMode.CUSTOM_3: 1150,
    }
    assert stored_mode_table_params(code) == STORED_MODE_TABLE_PARAMS


def test_a_camera_that_is_its_own_station_has_no_other_feature() -> None:
    for feature in StationFeature:
        evidence = config_support("T8400", feature)
        if feature is StationFeature.MODE_DELAYS:
            assert evidence.support is Support.UNKNOWN
            assert "no entry or exit delay" in evidence.source
        elif feature is not StationFeature.MODE_TABLES:
            assert evidence == Evidence(Support.UNKNOWN, "T8400 is not a station model on record")


@pytest.mark.parametrize(
    ("code", "reason"),
    [
        ("T8210", "the T8210 thing description declares no arming_config"),
        ("T8172", "over WebRTC"),
        ("T8174", "over WebRTC"),
        ("T8180", "over WebRTC"),
        ("T8404", "over WebRTC"),
        ("T8215", "the T8215 thing description declares no arming_config"),
        ("T84A1", "the T84A1 handler builds arming_config as None, not 1255"),
        ("T8450", "no thing description or handler of the T8450 is on record"),
        ("T8530", "T8530 is not a station model on record"),
    ],
)
def test_a_camera_without_the_action_carries_the_reason(code: str, reason: str) -> None:
    evidence = config_support(code, StationFeature.MODE_TABLES)
    assert evidence.support is Support.UNKNOWN
    assert reason in evidence.source
    assert evidence.note == ""
    assert mode_table_storage(code) is None
    assert mode_table_params(code) == {}


def _below(bound: str) -> str:
    """The version just below ``bound``, with 999 in each part after the lowered one."""
    parts = [int(p) for p in bound.split(".")]
    last = max(i for i, part in enumerate(parts) if part)
    lowered = [*parts[:last], parts[last] - 1, *[999] * (len(parts) - last - 1)]
    return ".".join(map(str, lowered))


def test_every_catalogued_camera_and_doorbell_has_an_own_station_grade() -> None:
    assert own_station_models() == tuple(sorted(OWN_STATION_MODE_TABLES))
    assert not OWN_STATION_MODE_TABLES.keys() & FEATURES.keys()
    video = {DeviceKind.CAMERA, DeviceKind.DOORBELL}
    assert {c for c, m in MODELS.items() if m.kind in video} <= OWN_STATION_MODE_TABLES.keys()
    for code, (grade, source) in OWN_STATION_MODE_TABLES.items():
        assert MODELS[code[:5]].kind in video, code
        assert grade in {"declared", "unknown"}
        assert code in source


#: The bounds of the route rule's firmware conditions, one below each, and the extremes.
_ROUTE_FIRMWARE = (
    None,
    "",
    "0.0.0.1",
    *sorted(
        {
            text
            for properties in ROUTE_PROPERTIES.values()
            for _, _, available, read in properties
            for group in (*available, *read)
            for kind, _, bound in group
            if kind == "device_version"
            for text in (bound, bound + ".1", _below(bound))
        }
    ),
    "99.9.9.9",
)


@pytest.mark.parametrize("tail", ["P1000000001", "P2000000001"])
def test_a_camera_is_declared_only_where_the_app_reaches_it_over_p2p(tail: str) -> None:
    """Every product against the route rule, around each firmware bound."""
    moved = set()
    for code, (grade, source) in OWN_STATION_MODE_TABLES.items():
        serial = code[:5] + tail
        for firmware in _ROUTE_FIRMWARE:
            route = RouteDevice(serial=serial, product_code=code, firmware=firmware)
            evidence = config_support(
                code, StationFeature.MODE_TABLES, firmware=firmware, serial=serial
            )
            if grade == "declared" and app_webrtc_only(route):
                moved.add(code)
                assert evidence.support is Support.UNKNOWN, (code, firmware)
                assert "over WebRTC" in evidence.source
                assert evidence.note == ""
            else:
                assert (evidence.support, evidence.source) == (grade, source), (code, firmware)
    assert moved == {"T8174", "T8180", "T8404"} | ({"T8170"} if tail[1] != "2" else set())


def test_without_a_serial_the_route_rule_reads_an_empty_one() -> None:
    def support(firmware: str | None) -> Support:
        return config_support("t8170", StationFeature.MODE_TABLES, firmware=firmware).support

    assert [support(f) for f in (None, "3.3.9.9", "3.4.0.0")] == [
        Support.DECLARED,
        Support.DECLARED,
        Support.UNKNOWN,
    ]


_BODY = {"mode_id": 1, "devices": [{"device_channel": 0, "action": 9}]}


@pytest.mark.parametrize(
    ("declares", "recipe", "grade"),
    [
        (True, {"cmd": 1255, "params": _BODY}, "declared"),
        (True, {"cmd": 1255, "params": _BODY, "webRtc": True}, "unknown"),
        (True, {"cmd": 1350, "subCmd": 1254, "params": _BODY}, "unknown"),
        (True, {"cmd": 1255, "params": {**_BODY, "devices": []}}, "unknown"),
        (True, {}, "unknown"),
        (False, {"cmd": 1255, "params": _BODY}, "unknown"),
    ],
)
def test_the_generator_declares_only_the_librarys_own_request(
    declares: bool, recipe: dict[str, Any], grade: str
) -> None:
    found, source = _generator().own_station_grade("T8400", declares, _BODY, recipe)
    assert found == grade
    assert "T8400" in source


def test_lookups_for_a_model_not_on_record() -> None:
    for code in (None, "T8530"):
        assert config_support(code, StationFeature.SCHEDULE).support is Support.UNKNOWN
        assert mode_table_storage(code) is None
        assert mode_table_params(code) == {}
        assert stored_mode_table_params(code) == STORED_MODE_TABLE_PARAMS
        assert cross_camera_intervals(code) == ()
        assert restart_command(code) is None
        assert max_custom_modes(code) == 0
    assert scs.app_version()
    assert scs.remote_config_template() > 0


def test_custom_modes_and_restart() -> None:
    assert max_custom_modes("T8030") == 3
    assert max_custom_modes("T8N00") == 0
    assert restart_command("t8030") == (1034, None)
    assert restart_command("T8023") is None


@pytest.mark.needs_node
@pytest.mark.skipif(
    not CACHE.is_dir() or not DATA.is_dir(),
    reason="needs the private thing-model cache and the app data",
)
def test_the_table_is_what_the_generator_writes() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_station_config.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    ("serial", "firmware", "device_types", "added"),
    [
        ("T8010P0000000001", "3.4.2.6h", (10, 2, 11), True),
        ("T8030P0000000001", "3.8.7.4", (11,), True),
        ("T8010P0000000001", "3.4.2.6h", (10, 2), False),  # no keypad
        ("T8010P0000000001", "3.4.2.6h", (), False),
        ("T8010P0000000001", APP_OFF_MODE_FIRMWARE, (11,), True),
        ("T8010P0000000001", "2.0.8.3", (11,), False),
        ("T8010P0000000001", None, (11,), False),
        *((f"{prefix}P0000000001", "9.9.9.9", (11,), False) for prefix in sorted(APP_NO_OFF_MODE)),
        ("t9000p0000000001", "9.9.9.9", (11,), False),
    ],
)
def test_the_off_mode_is_added_for_a_keypad_from_a_firmware(
    serial: str, firmware: str | None, device_types: tuple[int, ...], added: bool
) -> None:
    assert scs.adds_off_mode(serial, firmware, device_types) is added


def test_the_keypad_type_is_the_catalogued_one() -> None:
    assert MODELS["T8960"].cloud_device_type == scs.KEYPAD_DEVICE_TYPE
