"""Loading, validating, encoding and decoding the per-model settings."""

from __future__ import annotations

import base64
import collections
import copy
import functools
import json
import logging
import operator
from collections.abc import Iterator, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest

from eufy_home_security.devices import model_settings
from eufy_home_security.devices.model_settings import (
    BATTERY_DEVICE_FLAG,
    CHIME_SETTING,
    Setting,
    SettingControl,
    SettingKind,
    SettingMeaning,
    SettingRole,
    SettingShown,
    WriteContext,
    WritePath,
    arms_by_scalar,
    bundled_codes,
    declares_battery,
    keepalive_window,
    load_device_data,
    mode_table_settings,
    product_code_of,
    reached_on_demand,
    settings_of,
    unit_meaning,
)
from eufy_home_security.devices.param_info import STATE_PARAM_INFO
from eufy_home_security.devices.recipes import ConnectType
from eufy_home_security.devices.settings import Scope, SettingUnit, mode_table_setting
from eufy_home_security.devices.types import DeviceKind, connects_on_demand, model_for_serial
from eufy_home_security.exceptions import ModelDataError, UnsupportedError
from eufy_home_security.p2p.mode_actions import ACTION_FLAGS, MODE_DELAY_CHOICES
from eufy_home_security.testing import SYNTHETIC
from tests.loop_io import cold_model_caches, model_data_on_loop

CHILD = WriteContext(
    standalone=False, channel=3, device_sn="T0000CHILDSN0001", station_sn="T0000STATION0001"
)
ALONE = WriteContext(
    standalone=True, channel=0, device_sn="T0000ALONESN0001", station_sn="T0000ALONESN0001"
)


def _setting(product_code: str, key: str) -> Setting:
    return settings_of(product_code)[key]


@pytest.mark.parametrize(("enabled", "raw"), [(True, "1"), (False, "0")])
def test_t84a1_standalone_spotlight_switch_writes_its_handlers_1700_recipe(
    enabled: bool, raw: str
) -> None:
    """The T84A1 manual light on its own: 1700/1400 with the state as an int, read from 1400."""
    setting = settings_of("T84A1", standalone=True)["spotlight_switch"]
    assert (setting.kind, setting.control) == (SettingKind.BOOL, SettingControl.SWITCH)
    assert setting.writable
    assert setting.read_param == 1400
    assert setting.decode(raw) is enabled
    wire = setting.encode(enabled, ALONE)
    assert (wire.path, wire.cmd) == (WritePath.RECIPE_1700, 1400)
    assert wire.params == {"value": int(enabled), "open": int(enabled), "type": 2}
    assert wire.updates == ((1400, raw),)


@pytest.mark.parametrize("connect", [ConnectType.HB2, ConnectType.HB3, ConnectType.HB4])
def test_t84a1_spotlight_switch_behind_a_homebase_is_read_only(connect: ConnectType) -> None:
    """No write behind a HomeBase: the handler names no command (HB3) or none at all."""
    setting = settings_of("T84A1", connect)["spotlight_switch"]
    assert not setting.writable
    assert setting.read_param == 1400


@pytest.mark.parametrize("connect", [None, ConnectType.HB2, ConnectType.HB3, ConnectType.HB4])
@pytest.mark.parametrize("enabled", [True, False])
def test_t84a1_microphone_switch_writes_1240_with_the_state_as_an_int(
    connect: ConnectType | None, enabled: bool
) -> None:
    """The T84A1 microphone, a string in its description, is a switch written in every
    context; its handler names no read, and the description's default "true" is kept."""
    if connect is None:
        setting, context = settings_of("T84A1", standalone=True)["microphone_on_off"], ALONE
    else:
        setting, context = settings_of("T84A1", connect)["microphone_on_off"], CHILD
    assert (setting.kind, setting.control) == (SettingKind.BOOL, SettingControl.SWITCH)
    assert setting.default is True
    assert setting.read_param is None
    wire = setting.encode(enabled, context)
    assert (wire.path, wire.cmd, wire.params) == (WritePath.ECB, 1240, {"enable": int(enabled)})
    assert wire.updates == ((1240, str(int(enabled))),)


def test_power_manager_mode_round_trip() -> None:
    """T8160 power_manager_mode 3 is ECB 1246 value 2; parameter "2" reads back as 3."""
    setting = _setting("T8160", "power_manager_mode")
    assert setting.kind is SettingKind.ENUM
    wire = setting.encode(3, CHILD)
    assert wire.path is WritePath.ECB
    assert wire.cmd == 1246
    assert wire.value == 2
    assert wire.updates == ((1246, "2"),)
    assert setting.decode("2") == 3


@pytest.mark.parametrize(
    ("key", "role"),
    [
        ("sensor_door_status", SettingRole.STATUS),  # the device card's open/closed state
        ("device_ability_data", SettingRole.DIAGNOSTIC),  # shown nowhere in the app
        ("battery_value", SettingRole.DIAGNOSTIC),  # the device's battery level already
        ("alarm_volume_value", SettingRole.SETTING),  # written by the library
    ],
)
def test_a_bundled_entry_sensor_carries_each_role(key: str, role: SettingRole) -> None:
    assert _setting("T90E0", key).role is role


@pytest.mark.parametrize(
    ("code", "key"),
    [
        ("T8030", "is_device_upgrade"),  # the station's flag: StationState.upgrading
        ("T8900", "is_device_upgrade"),  # a device's flag: SubDeviceState.upgrading
        ("T81A0", "device_status"),  # filled from the camera info: CloudDevice.camera_info
    ],
)
def test_a_card_status_the_library_already_reports_is_a_diagnostic(code: str, key: str) -> None:
    setting = _setting(code, key)
    assert setting.read_param in STATE_PARAM_INFO
    assert (setting.role, setting.shown) == (SettingRole.DIAGNOSTIC, SettingShown.CARD)


@pytest.mark.parametrize(
    ("code", "key"),
    [
        ("T9000", "arming_get_alarm_home_mode"),  # base64 JSON the handler decodes
        ("T8030", "arming_get_alarm_home_mode"),
        ("T9000", "device_simslot_info"),
    ],
)
def test_a_structured_status_is_a_diagnostic(code: str, key: str) -> None:
    setting = _setting(code, key)
    assert setting.readable
    assert setting.structured
    assert (setting.role, setting.shown) == (SettingRole.DIAGNOSTIC, SettingShown.PAGE)


@pytest.mark.parametrize(
    ("code", "key"),
    [
        ("T8030", "setting_current_connection_type"),  # the card's 4G icon
        ("T8030", "device_wifi_signal_strength_level"),  # the card's Wi-Fi icon
        ("T8E00", "device_connect_type"),
        ("T7000", "general_device_plugin_type"),
        ("T85V0", "device_radar_rain_level"),
    ],
)
def test_a_card_status_that_is_a_bare_code_is_a_diagnostic(code: str, key: str) -> None:
    setting = _setting(code, key)
    assert setting.readable
    assert (setting.kind, setting.labels, setting.unit) == (SettingKind.OTHER, {}, None)
    assert (setting.role, setting.shown) == (SettingRole.DIAGNOSTIC, SettingShown.CARD)


def test_a_card_bool_stays_a_status() -> None:
    setting = _setting("T90R0", "sensor_siren_ring_status")
    assert (setting.role, setting.shown, setting.structured) == (
        SettingRole.STATUS,
        SettingShown.CARD,
        False,
    )


@pytest.mark.parametrize("code", ["T90E0", "T8900"])
def test_an_entry_sensor_s_door_state_is_on_its_device_card(code: str) -> None:
    setting = _setting(code, "sensor_door_status")
    assert (setting.role, setting.shown) == (SettingRole.STATUS, SettingShown.CARD)


def test_mode_table_settings_are_settings() -> None:
    assert {s.role for s in mode_table_settings(Scope.CAMERA)} == {SettingRole.SETTING}


def test_setting_has_no_evidence_fields() -> None:
    fields = set(Setting.__dataclass_fields__)
    assert not fields & {"evidence", "tier", "support", "verified"}


def test_product_codes_match_case_insensitively() -> None:
    assert settings_of("t8160") is settings_of("T8160")
    assert _setting("t8160", "power_manager_mode").product_code == "T8160"


@pytest.mark.parametrize("code", ["T0000", "", "../T8160", "T8160.json"])
def test_unknown_or_invalid_code_has_no_settings(code: str) -> None:
    assert dict(settings_of(code)) == {}


@pytest.mark.parametrize(
    ("serial", "code"),
    [
        ("T8410X5000000001", "T8410C"),
        ("t8410x5000000001", "T8410C"),
        ("T8410X4000000001", "T8410"),
        ("T8420X6000000001", "T8420X"),
        ("T8420X5000000001", "T8420"),
        ("T8210X8000000001", "T8210C"),
        ("T8210X7000000001", "T8210"),
        ("T8520X8000000001", "T8510P"),
        ("T8520X9000000001", "T8520P"),
        ("T8520X7000000001", "T8520"),
        ("T8W11P0000000001", "T8W11C"),
        ("T8W11X0000000001", "T8W11"),
        ("T8160X5000000001", "T8160"),
        ("T8410X", "T8410"),
        ("T0000X0000000001", None),
    ],
)
def test_without_a_cloud_code_the_serial_names_the_product(serial: str, code: str | None) -> None:
    assert product_code_of(None, serial) == code


def test_the_cloud_code_wins_over_the_serial() -> None:
    assert product_code_of("t8410", "T8410X5000000001") == "T8410"


def test_load_device_data_loads_what_the_loop_reads_for_a_device_list() -> None:
    """The index, the zone table, and per device its product code's file and its serial's
    own: each once."""
    with model_data_on_loop() as reads:
        load_device_data(
            [
                ("T8160C", SYNTHETIC.camera_sn),
                (None, SYNTHETIC.station_sn),
                ("T8030", SYNTHETIC.station_sn),
                (None, "T0000X0000000001"),  # names no product
            ]
        )
    assert sorted(reads.off_loop) == [
        "models/INDEX.json",
        "models/T8030.json",
        "models/T8160.json",
        "models/T8160C.json",
        "timezones.json",
    ]


def test_load_device_data_leaves_a_malformed_file_to_its_reader(data_root: Path) -> None:
    (data_root / "T0001.json").write_text("{", encoding="utf-8")
    load_device_data([("T0001", SYNTHETIC.camera_sn)])
    with pytest.raises(ModelDataError, match="T0001"):
        settings_of("T0001")


@pytest.mark.parametrize(
    ("serial", "code", "expected"),
    [
        ("T81A0P0000000001", "T81A0", True),  # a camera listing the battery property
        ("T8213P0000000001", "T8213", True),  # a doorbell
        ("T84A1P0000000001", "T84A1", False),  # a camera listing settings, no battery
        ("T81A0P0000000001", "T9999", None),  # no settings: unknown
        ("T9000P0000000001", "T9000", True),  # a station listing one
        ("T8910P0000000001", "T8910", True),  # a sensor listing one
        ("T8970P0000000001", "T8970", False),  # a siren listing none (low battery only)
        ("T8960P0000000001", "T8960", False),  # a keypad
        ("T8030P0000000001", "T8030", False),  # a station
        ("T0000P0000000001", "T81A0", None),  # an uncatalogued serial
    ],
)
def test_declares_battery_reads_the_models_settings(
    serial: str, code: str, expected: bool | None
) -> None:
    settings = settings_of(code, standalone=True).values()
    assert declares_battery(serial, settings) is expected


@pytest.mark.parametrize("code", bundled_codes())
def test_every_catalogued_model_declares_a_battery_as_its_file_lists_battery_value(
    code: str,
) -> None:
    """Every kind, every context: True exactly when the bundled file lists
    ``battery_value``; None for a serial outside the catalogue."""
    data = json.loads(model_settings._root().joinpath(f"{code}.json").read_text(encoding="utf-8"))
    serial = f"{code[:5]}P0000000001"
    expected = "battery_value" in data["settings"] if model_for_serial(serial) else None
    contexts = [settings_of(code, standalone=True)]
    contexts += [settings_of(code, connect) for connect in (None, *ConnectType)]
    assert [declares_battery(serial, s.values()) for s in contexts] == [expected] * len(contexts)


@pytest.mark.parametrize(
    ("serial", "code", "expected"),
    [
        ("T8170P0000000001", None, True),  # on the app's list: no model needed
        ("T81A0P0000000001", "T81A0", True),  # off the list, the battery device flag
        ("T8213P0000000001", "T8213", True),  # a doorbell
        ("T81A0P0000000001", None, False),  # no model: unknown
        ("T84A1P0000000001", "T84A1", False),  # the flag declared False
        ("T8203P0000000001", "T8203", False),  # a doorbell without the flag
        ("T8030P0000000001", "T8030", False),  # a station without it
        ("T9000P0000000001", "T9000", False),  # a station with it: not this rule's
        ("T85M0P0000000001", "T85M0", True),  # a lock off the list
        ("T85M2P0000000001", "T85M2", False),  # a lock without a file: unknown
        ("T870GP0000000001", "T870G", False),  # a sensor with it: not this rule's
        ("T870GP0000000001", "T81A0", False),  # the serial's kind decides, not the file's
    ],
)
def test_reached_on_demand_takes_the_app_list_or_the_battery_device_flag(
    serial: str, code: str | None, expected: bool
) -> None:
    assert reached_on_demand(serial, code) is expected


@pytest.mark.parametrize(
    ("code", "listed", "expected"),
    [
        ("T8191", (), True),  # the app files it under battery cameras
        ("T8126", (), True),  # among others
        ("T8360", (), False),
        ("T8360", (1101, 2111), True),
        ("T8360", (7013, 2111, 1101), True),
        ("T8360", (1101,), False),  # a mains camera can list it
        ("T8360", (2111,), False),
        ("T8212", (1101, 2111), True),  # a doorbell
        ("T85M2", (1101, 2111), False),  # a lock
        ("T90H1", (1101, 2111), False),  # a station
    ],
)
def test_reached_on_demand_without_a_settings_file_takes_the_signs_of_a_battery(
    code: str, listed: tuple[int, ...], expected: bool
) -> None:
    assert code not in bundled_codes()
    assert reached_on_demand(f"{code}P0000000001", code, listed) is expected


def test_reached_on_demand_takes_the_serials_model_for_a_code_without_a_file() -> None:
    """A product code the library has no file of yet, on the serial of a known battery model."""
    assert "T9ZZZ" not in bundled_codes()
    assert reached_on_demand("T8172P0000000001", "T9ZZZ") is True
    assert reached_on_demand("T8410P0000000001", "T9ZZZ") is False


@pytest.mark.parametrize(
    "code",
    [
        code
        for code in bundled_codes()
        if (model := model_for_serial(f"{code}P0000000001"))
        and model.kind in {DeviceKind.CAMERA, DeviceKind.DOORBELL}
    ],
)
def test_the_listed_parameters_of_a_model_with_a_settings_file_decide_nothing(code: str) -> None:
    """The wired T8203 lists both, and a mains camera's entry may keep old values."""
    serial = f"{code[:5]}P0000000001"
    flag = settings_of(code, standalone=True).get(BATTERY_DEVICE_FLAG)
    declared = connects_on_demand(serial) or (flag is not None and flag.default is True)
    assert reached_on_demand(serial, code, (1101, 2111)) is declared


@pytest.mark.parametrize(
    ("flag", "expected"),
    [
        ({"default": True}, True),
        ({"default": False}, False),
        ({"default": None}, False),
        (None, False),  # no flag
    ],
)
def test_reached_on_demand_reads_the_flags_declared_default_as_its_own_station(
    monkeypatch: pytest.MonkeyPatch, flag: dict[str, bool | None] | None, expected: bool
) -> None:
    """Only the standalone context's settings count, and only a declared default of True."""

    def settings(code: str, *_args: object, standalone: bool = False) -> dict[str, Setting]:
        if not standalone or flag is None:
            return {}
        setting = Setting(
            key=BATTERY_DEVICE_FLAG,
            product_code=code,
            name="Battery device",
            kind=SettingKind.BOOL,
            default=flag["default"],
        )
        return {BATTERY_DEVICE_FLAG: setting}

    monkeypatch.setattr(model_settings, "settings_of", settings)
    assert reached_on_demand("T84A1P0000000001", "T84A1") is expected


@pytest.mark.parametrize(
    "code",
    [
        code
        for code in bundled_codes()
        if (model := model_for_serial(f"{code}P0000000001")) and model.kind is DeviceKind.LOCK
    ],
)
def test_every_bundled_lock_model_is_reached_on_demand(code: str) -> None:
    """Every lock runs on a battery: by the app's list or by the flag its file declares."""
    assert reached_on_demand(f"{code[:5]}P0000000001", code) is True


def test_a_malformed_settings_file_is_not_reached_on_demand(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def malformed(*_args: object, **_kwargs: object) -> dict[str, Setting]:
        raise ModelDataError("malformed")

    monkeypatch.setattr(model_settings, "settings_of", malformed)
    with caplog.at_level(logging.DEBUG, logger=model_settings.__name__):
        assert reached_on_demand("T81A0P0000000001", "T81A0") is False
    assert [r.getMessage() for r in caplog.records] == [
        "T81A0***0001: the settings file of T81A0 is malformed: held session"
    ]
    assert reached_on_demand("T8170P0000000001", "T8170") is True  # the list needs no file


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("T8174", 60.0),  # its declared p2p_ping_timeout
        ("t8174", 60.0),
        ("T8172", 300.0),  # none declared: the eufy app's default
        ("T8215", 0.0),  # declares 60 s, but the app keeps no link of it alive
        ("T8170", 0.0),
        (None, 0.0),
    ],
)
def test_the_keepalive_window_is_the_models_declared_ping_timeout(
    code: str | None, expected: float
) -> None:
    """A product on the eufy app's keep-alive list takes its declared ping timeout (300 s
    without one); any other product gets no window."""
    assert keepalive_window(code) == expected


@pytest.mark.parametrize("default", ["0", "-5", "soon", None])
def test_a_keepalive_window_that_is_no_positive_number_is_the_default(
    monkeypatch: pytest.MonkeyPatch, default: str | None
) -> None:
    def settings(code: str, *_args: object, standalone: bool = False) -> dict[str, Setting]:
        assert standalone
        setting = Setting(
            key="p2p_ping_timeout",
            product_code=code,
            name="Ping timeout",
            kind=SettingKind.OTHER,
            default=default,
        )
        return {"p2p_ping_timeout": setting}

    monkeypatch.setattr(model_settings, "settings_of", settings)
    assert keepalive_window("T8180") == 300.0


def test_a_malformed_settings_file_has_the_default_keepalive_window(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def malformed(*_args: object, **_kwargs: object) -> dict[str, Setting]:
        raise ModelDataError("malformed")

    monkeypatch.setattr(model_settings, "settings_of", malformed)
    assert keepalive_window("T8174") == 300.0


# ── decode ──────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("key", "raw", "value"),
    [
        ("power_manager_mode", "2", 3),
        ("power_manager_mode", "7", None),
        ("motion_stop_end_early", "0", True),
        ("motion_stop_end_early", "1", False),
        ("speaker_volume", "90", 0),
        ("nightvision_type", "2", 2),
        ("nightvision_type", "9", None),
        ("video_clip_length", "30", 30),
        ("power_manager_mode", None, None),
    ],
)
def test_t8160_decode(key: str, raw: str | None, value: object) -> None:
    decoded = _setting("T8160", key).decode(raw)
    assert decoded == value
    assert type(decoded) is type(value)


def test_unreadable_setting_decodes_to_none() -> None:
    setting = _setting("T8160", "device_name")
    assert not setting.readable
    assert setting.decode("x") is None


# ── encode paths ────────────────────────────────────────────────────────────


def test_recipe_1700_path() -> None:
    wire = _setting("T8170", "ptz_turn_speed").encode(5, ALONE)
    assert wire.path is WritePath.RECIPE_1700
    assert wire.cmd == 6015
    assert wire.params is not None
    assert wire.params["value"] == 5
    assert wire.updates == ((6015, "5"),)


def test_sub_1350_path_carries_the_channel() -> None:
    wire = _setting("T8170", "nightvision_type").encode(1, CHILD)
    assert wire.path is WritePath.SUB_1350
    assert wire.cmd == 1277
    assert wire.params == {"night_sion": 1, "channel": 3}
    assert wire.value is None


def test_a_snooze_time_is_written_as_the_app_s_json_text_frame() -> None:
    """1271 is a JSON-text frame of its own type: the body is the handler's params as compact
    JSON, the owner's account id first."""
    wire = _setting("T8170", "device_snooze_time").encode(0, ALONE)
    assert wire.path is WritePath.JSON_FRAME
    params = {"account_id": model_settings.ACCOUNT_SLOT, "snooze_time": 1800}
    assert (wire.cmd, wire.params, wire.value) == (1271, params, None)
    assert wire.account_members == ("account_id",)
    text = b'{"account_id":"OWNER","snooze_time":1800}'
    assert model_settings.json_frame_text(wire, "OWNER") == text


def test_a_1350_body_fills_the_owner_id_where_the_template_names_it() -> None:
    """A 1350 body member the handler fills from the app's account (a doorbell's chime list
    ``encrypt_key``) is the owner's id, filled only at send time; the value's own copy of
    that member is not sent."""
    template = {
        "cmd": 1350,
        "subCmd": 6239,
        "params": {"chimes": "$v.chimes:json", "encrypt_key": "$account_id"},
        "update": {"needUpdate": True, "cmd": 6239, "paramValue": "$v:b64json"},
    }
    chimes = [{"chime_sn": "T8023P0000000000", "voice_type": 3}]
    value = {"chimes": chimes, "encrypt_key": "stale"}
    recipe = model_settings._render(
        template, value, channel=1, device_sn="T0000CHILDSN0001", station_sn="", params={}
    )
    wire = model_settings._classify(template, recipe)
    assert (wire.path, wire.cmd, wire.account_members) == (
        WritePath.SUB_1350,
        6239,
        ("encrypt_key",),
    )
    assert wire.params == {"chimes": chimes, "encrypt_key": model_settings.ACCOUNT_SLOT}
    assert model_settings.body_with_account(wire, "OWNER") == {
        "chimes": chimes,
        "encrypt_key": "OWNER",
    }
    assert model_settings.body_with_account(
        model_settings._classify({"cmd": 1350, "subCmd": 1277, "params": {"night_sion": "$v"}},
                                 {"cmd": 1350, "subCmd": 1277, "params": {"night_sion": 1}}),
        "OWNER",
    ) == {"night_sion": 1}  # fmt: skip


_CHIME_ENTRY: dict[str, Any] = {
    "access": "rw",
    "control": "object",
    "kind": "object",
    "read": {"param": 6239, "map": None},
    "role": "setting",
    "section": "doorbell",
    "structured": True,
    "write": {
        "cmd": 1350,
        "subCmd": 6239,
        "params": {"chimes": "$v.chimes:json", "encrypt_key": "$account_id"},
        "update": {"needUpdate": True, "cmd": 6239, "paramValue": "$v:b64json"},
    },
}


def test_an_object_read_leaves_out_the_members_its_write_fills_with_the_owner_id() -> None:
    """The doorbell stores the owner id beside its chime list; the value is the list only."""
    setting = model_settings._build("T8213", "chimes", copy.deepcopy(_CHIME_ENTRY))
    chimes = [{"chime_sn": "T8023P0000000011", "voice_type": 3}]
    stored = {"chimes": chimes, "encrypt_key": "OWNER"}
    raw = base64.b64encode(json.dumps(stored).encode()).decode()
    assert setting.decode(raw) == {"chimes": chimes}
    assert setting.decode(json.dumps(stored)) == {"chimes": chimes}
    other = {**copy.deepcopy(_CHIME_ENTRY), "write": {"cmd": 1350, "subCmd": 6239,
             "params": {"chimes": "$v.chimes:json", "encrypt_key": "$v.encrypt_key:json"}}}  # fmt: skip
    assert model_settings._build("T8213", "chimes", other).decode(raw) == stored


def test_the_chime_list_is_written_through_the_chime_api_only() -> None:
    """The generic write refuses the chime list and names the per-chime calls; the chime API
    renders the generated write all the same."""
    setting = model_settings._build("T8213", CHIME_SETTING, copy.deepcopy(_CHIME_ENTRY))
    assert (setting.writable, setting.control) == (False, None)
    assert "async_set_chime_tone" in (setting.note or "")
    ctx = model_settings.WriteContext(
        standalone=False, channel=1, device_sn="T8213P0000000000", station_sn="T8030P0000000000"
    )
    with pytest.raises(UnsupportedError):
        setting.encode({"chimes": []}, ctx)
    chimes = [{"chime_sn": "T8023P0000000011", "voice_type": 3}]
    wire = model_settings.typed_write(setting, {"chimes": chimes}, ctx)
    assert (wire.path, wire.cmd) == (WritePath.SUB_1350, 6239)
    assert model_settings.body_with_account(wire, "OWNER") == {
        "chimes": chimes,
        "encrypt_key": "OWNER",
    }
    plain = model_settings._build("T8213", "chimes", copy.deepcopy(_CHIME_ENTRY))
    with pytest.raises(UnsupportedError):
        model_settings.typed_write(plain, {"chimes": chimes}, ctx)


SCHEDULE_ENTRY = {
    "cross_day": "$v.cross_day:json", "enable": "$v.enable:json", "end_h": "$v.end_h:json",
    "end_m": "$v.end_m:json", "interval": {"$or": ["$v.interval:json", 0]},
    "start_h": "$v.start_h:json",
    "start_m": "$v.start_m:json", "week": "$v.week:json",
}  # fmt: skip


def test_a_json_frame_fills_the_owner_id_where_the_template_names_it() -> None:
    """The light schedule as the floodlight screen sends it: ``{account_id, schedules:
    {loop}}``, the entries as given, ``once`` left out."""
    template = {
        "cmd": 1404,
        "params": {
            "account_id": "$account_id",
            "schedules": {"loop": {"$each": ["$v.schedules.loop:json", SCHEDULE_ENTRY]}},
        },
        "update": {"needUpdate": True, "cmd": 1404, "paramValue": "$v:b64json"},
    }
    entry = {  # as the handler reports it: no interval
        "start_h": 18, "start_m": 30, "end_h": 6, "end_m": 0, "cross_day": 1,
        "enable": 1, "week": [{"day": 1}, {"day": 3}],
    }  # fmt: skip
    value = {"schedules": {"loop": [entry], "once": []}}
    recipe = model_settings._render(
        template, value, channel=0, device_sn="T0000ALONESN0001", station_sn="", params={}
    )
    wire = model_settings._classify(template, recipe)
    assert wire.path is WritePath.JSON_FRAME
    assert model_settings.json_frame_text(wire, "OWNER") == (
        b'{"account_id":"OWNER","schedules":{"loop":[{"cross_day":1,"enable":1,"end_h":6,'
        b'"end_m":0,"interval":0,"start_h":18,"start_m":30,"week":[{"day":1},{"day":3}]}]}}'
    )
    assert wire.params is not None
    assert wire.params["account_id"] == "$account_id"  # filled only at send time
    timed = {**entry, "interval": 30}
    recipe = model_settings._render(
        template, {"schedules": {"loop": [timed]}},
        channel=0, device_sn="T0000ALONESN0001", station_sn="", params={},
    )  # fmt: skip
    assert recipe["params"]["schedules"]["loop"][0]["interval"] == 30
    weekless = {k: v for k, v in entry.items() if k != "week"}
    with pytest.raises(ValueError, match="no member 'week'"):
        model_settings._render(
            template, {"schedules": {"loop": [weekless]}},
            channel=0, device_sn="T0000ALONESN0001", station_sn="", params={},
        )  # fmt: skip
    with pytest.raises(ValueError, match="not a list of objects"):
        model_settings._render(
            template, {"schedules": {"loop": [1]}},
            channel=0, device_sn="T0000ALONESN0001", station_sn="", params={},
        )  # fmt: skip


def test_a_channel_value_command_goes_out_as_its_scalar() -> None:
    """1013 (night vision) is the eight-byte channel + value frame: the scalar path."""
    recipe = {"cmd": 1013, "params": {"value": 1, "channel": 3}}
    wire = model_settings._classify(recipe, recipe)
    assert (wire.path, wire.cmd, wire.value) == (WritePath.ECB, 1013, 1)


def test_a_recipe_s_mvalue_overrides_the_command_s_field() -> None:
    """As the app's request builder: ``mValue`` in the params replaces the value it read."""
    recipe = {
        "cmd": 1507,
        "params": {"msgType": 10, "mValue": 3, "mValueStr": "", "mValueStrSub": " "},
    }
    wire = model_settings._classify(recipe, recipe)
    assert (wire.path, wire.cmd, wire.value) == (WritePath.ECB, 1507, 3)
    flagged = {"cmd": 1403, "params": {"switch": True, "mValue": "0"}}
    assert model_settings._classify(flagged, flagged).value == 0


DUSK_TO_DAWN = {
    "cmd": 1414,
    "params": {
        "msgType": 16,
        "mValue": "$v.enable:flag",
        "mValueStr": {"$format": ['{"lat": "%s","lng": "%s"}', "$v.lat:str", "$v.lng:str"]},
    },
    "update": {
        "needUpdate": True,
        "cmd": 1414,
        "paramValue": {"$format": ["%s", "$v.enable:flag"]},
    },
    "extUpdates": [
        {
            "cmd": 1415,
            "paramValue": {
                "$jsontext": {"sn": "$device_sn", "lat": "$v.lat:str", "lng": "$v.lng:str"}
            },
        }
    ],
}


@pytest.mark.parametrize(
    ("enable", "number"), [(1, 1), (True, 1), ("1", 1), ("true", 1), (0, 0), (False, 0), (2, 0)]
)
def test_dusk_to_dawn_is_a_string_frame_with_the_switch_as_its_number(
    enable: object, number: int
) -> None:
    value = {"enable": enable, "lat": "59.437", "lng": 24.7536}
    recipe = model_settings._render(
        DUSK_TO_DAWN, value, channel=0, device_sn="T0000ALONESN0001", station_sn="", params={}
    )
    wire = model_settings._classify(DUSK_TO_DAWN, recipe)
    assert wire.path is WritePath.STRING
    assert (wire.cmd, wire.number) == (1414, number)
    assert wire.text == '{"lat": "59.437","lng": "24.7536"}'
    assert wire.updates == (
        (1414, str(number)),
        (1415, '{"sn":"T0000ALONESN0001","lat":"59.437","lng":"24.7536"}'),
    )


@pytest.mark.parametrize("value", [{"enable": 1, "lat": "1"}, {"lat": "1", "lng": "2"}])
def test_dusk_to_dawn_needs_every_member_it_sends(value: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="no member"):
        model_settings._render(
            DUSK_TO_DAWN, value, channel=0, device_sn="T0000ALONESN0001", station_sn="", params={}
        )


@pytest.mark.parametrize("cmd", [9258, 1350])
def test_a_command_with_no_frame_form_is_not_sent(cmd: int) -> None:
    """9258 has no frame form; a 1350 without its sub-command is no transfer."""
    recipe = {"cmd": cmd, "params": {"interval": 60}}
    with pytest.raises(ValueError, match=f"{cmd}"):
        model_settings._classify(recipe, recipe)
    assert model_settings._refusal(recipe) == f"no frame the eufy app sends for command {cmd}"


@pytest.mark.parametrize(
    ("write", "note"),
    [
        ({"cmd": 1414, "params": {"deviceName": "$v"}},
         "string command 1414 needs its text in mValueStr"),
        ({"cmd": 1271}, "JSON-text command 1271 has no object body to send"),
        ({"cmd": 1246, "params": {"channel": "$channel"}},
         "ECB command 1246: the body holds no value to send"),
    ],
)  # fmt: skip
def test_a_body_its_frame_form_cannot_carry_is_not_writable(
    write: dict[str, object], note: str
) -> None:
    """The writability note and the encode-time error come from one check."""
    recipe = model_settings._render(
        write, "1", channel=0, device_sn="T0000ALONESN0001", station_sn="", params={}
    )
    with pytest.raises(ValueError, match=note):
        model_settings._classify(write, recipe)
    entry = {"kind": "string", "access": "rw", "control": "text", "section": "picture",
             "role": "setting", "read": None, "write": write}  # fmt: skip
    setting = model_settings._build("T0000", "x", entry)
    assert (setting.writable, setting.note) == (False, note)


def test_a_time_zone_string_frame_takes_its_text_from_the_domain() -> None:
    """A domain setting's string frame needs no ``mValueStr``: the domain renders the text."""
    entry = {"kind": "string", "access": "rw", "control": "select", "section": "picture",
             "role": "setting", "read": None, "domain": "timezone",
             "write": {"cmd": 1215, "params": {"value": "$v"}}}  # fmt: skip
    setting = model_settings._build("T0000", "x", entry)
    assert setting.writable
    assert setting.encode(setting.values[0], ALONE).path is WritePath.STRING


def _span_setting(**span: object) -> Setting:
    entry = {
        "kind": "enum",
        "values": [0, 1, -1],
        "access": "ro",
        "section": "picture",
        "role": "setting",
        "read": {
            "param": 1271,
            "map": {"": -1},
            "span": {"member": "snooze_time", "start": "startTime",
                     "map": {"0": -1, "1800": 0, "3600": 1}} | span,
        },
    }  # fmt: skip
    return model_settings._build("T0000", "snooze", entry)


def _b64(obj: object) -> str:
    return base64.b64encode(json.dumps(obj).encode()).decode()


@pytest.mark.parametrize(
    ("stored", "value"),
    [
        (_b64({"snooze_time": 1795512559, "startTime": 1795510759}), 0),
        (_b64({"startTime": 100, "snooze_time": 3700, "x": "y"}), 1),
        (_b64({"snooze_time": 5000, "startTime": 5000}), -1),
        ("", -1),  # the read map first
        (_b64({"snooze_time": 1795512559}), None),
        (_b64({"snooze_time": 1795512560, "startTime": 1795510759}), None),
        (_b64({"snooze_time": "1795512559", "startTime": 1795510759}), None),
        (_b64({"snooze_time": True, "startTime": False}), None),
        (_b64({"snooze_time": True, "startTime": True}), None),
        (_b64([1800]), None),
        ("not base64", None),
    ],
)
def test_a_span_read_takes_end_minus_start_as_its_duration(stored: str, value: int | None) -> None:
    """A timed value stored as its end and start epochs reads as the choice of its
    duration; anything else the read map does not hold reads unknown."""
    assert _span_setting().decode(stored) == value


def test_a_span_read_comes_after_the_read_map() -> None:
    """A stored text the read map holds reads through the map, even when its span names
    another value."""
    stored = _b64({"snooze_time": 3700, "startTime": 100})
    entry = {
        "kind": "enum",
        "values": [0, 1, -1],
        "access": "ro",
        "section": "picture",
        "role": "setting",
        "read": {
            "param": 1271,
            "map": {stored: 0},
            "span": {"member": "snooze_time", "start": "startTime", "map": {"3600": 1}},
        },
    }
    setting = model_settings._build("T0000", "snooze", entry)
    assert setting.decode(stored) == 0
    assert setting.decode(_b64({"snooze_time": 3600, "startTime": 0})) == 1


def test_a_span_read_names_only_values_of_the_setting() -> None:
    setting = _span_setting(map={"1800": 7})
    assert setting.decode(_b64({"snooze_time": 1800, "startTime": 0})) is None


@pytest.mark.parametrize(
    "span",
    [
        {"member": 1},
        {"start": None},
        {"map": []},
        {"map": {"x": 0}},
        {"map": {"\u0663": 0}},  # a non-ASCII digit
        {"extra": 1},
    ],
)
def test_a_malformed_span_read_is_refused(span: dict[str, object]) -> None:
    with pytest.raises((TypeError, ValueError), match="span"):
        _span_setting(**span)


class _EveryParam(dict[int, str]):
    """Current parameters where every id reads ``"1"``."""

    def get(self, key: object, default: object = None) -> str:
        return "1"


def _put(node: dict[str, object], path: list[str], leaf: object) -> None:
    for member in path[:-1]:
        node = cast(dict[str, object], node.setdefault(member, {}))
    node.setdefault(path[-1], leaf)


def _object_sample(template: object, sample: dict[str, object]) -> dict[str, object]:
    """An object holding every member ``template``'s slots read: 1 at each leaf, one item
    per ``$each`` list."""
    if isinstance(template, Mapping):
        if "$each" in template:
            slot, item = template["$each"]
            m = model_settings.OBJECT_SLOT.fullmatch(slot)
            assert m is not None
            _put(sample, m[1].split(".")[1:], [_object_sample(item, {})])
            return sample
        for v in template.values():
            _object_sample(v, sample)
    elif isinstance(template, list):
        for v in template:
            _object_sample(v, sample)
    elif (
        isinstance(template, str) and (m := model_settings.OBJECT_SLOT.fullmatch(template)) and m[1]
    ):
        _put(sample, m[1].split(".")[1:], 1)
    return sample


def _sample(setting: Setting) -> object:
    if setting.values:
        return setting.values[0]
    if setting.minimum is not None:
        return setting.minimum
    if setting.kind is SettingKind.BOOL:
        return True
    if setting.kind is SettingKind.OBJECT:
        return _object_sample(setting._write, {}) or {"enable": 1}
    return "1"


@pytest.mark.parametrize("standalone", [False, True], ids=["child", "alone"])
def test_every_bundled_writable_setting_encodes_a_sample_value(standalone: bool) -> None:
    """Writability is the twin of the encode refusal: a setting that reads writable in a
    context renders a value there."""
    ctx = replace(ALONE if standalone else CHILD, params=_EveryParam())
    failed = []
    for code in bundled_codes():
        for key, setting in settings_of(code, standalone=standalone).items():
            if not setting.writable:
                continue
            try:
                if setting.bit is not None:
                    setting.encode_mask(setting.bit, ctx)
                else:
                    setting.encode(_sample(setting), ctx)
            except ValueError as err:
                failed.append(f"{code}:{key}: {err}")
    assert failed == []


FLOODLIGHTS = ("T8420", "T8420X", "T8422", "T8423", "T8424")


@pytest.mark.parametrize(("member", "sent"), [(18, 18), ("18", 18), (18.0, 18), (True, None)])
def test_a_light_schedule_entry_sends_its_members_as_integers(
    member: object, sent: int | None
) -> None:
    """The screen's schedule entry holds integers only: a digit text or a whole float goes
    out as its number, anything else is refused before sending."""
    schedule = settings_of("T8420")["ambient_light_schedule_config"]
    entry = {"start_h": member, "start_m": 0, "end_h": 6, "end_m": 0, "cross_day": 1,
             "enable": 1, "week": [{"day": "3"}]}  # fmt: skip
    value = {"schedules": {"loop": [entry]}}
    if sent is None:
        with pytest.raises(ValueError, match="start_h"):
            schedule.encode(value, CHILD)
        return
    params = schedule.encode(value, CHILD).params
    assert params is not None
    (item,) = params["schedules"]["loop"]
    assert (item["start_h"], item["week"]) == (sent, [{"day": 3}])


@pytest.mark.parametrize("code", FLOODLIGHTS)
def test_a_floodlight_s_schedule_and_dusk_to_dawn_go_out_as_its_light_screen_sends_them(
    code: str,
) -> None:
    """The bundled writes: the schedule as a JSON-text frame with the owner id and the
    entries in the screen's member order, no once list; dusk to dawn as a string frame
    whose number is the switch; its read assembled from 1414 and 1415."""
    settings = settings_of(code)
    schedule = settings["ambient_light_schedule_config"]
    entry = {"start_h": 18, "start_m": 30, "end_h": 6, "end_m": 0, "cross_day": 1,
             "enable": 1, "week": [{"day": 1}]}  # fmt: skip
    wire = schedule.encode({"schedules": {"loop": [entry], "once": []}}, CHILD)
    assert (wire.path, wire.cmd) == (WritePath.JSON_FRAME, 1404)
    assert model_settings.json_frame_text(wire, "OWNER") == (
        b'{"account_id":"OWNER","schedules":{"loop":[{"cross_day":1,"enable":1,"end_h":6,'
        b'"end_m":0,"interval":0,"start_h":18,"start_m":30,"week":[{"day":1}]}]}}'
    )
    dusk = settings["ambient_light_schedule_sunset_to_sunrise"]
    wire = dusk.encode({"enable": 1, "lat": "59.437", "lng": "24.7536"}, CHILD)
    assert (wire.path, wire.cmd, wire.number) == (WritePath.STRING, 1414, 1)
    assert wire.text == '{"lat": "59.437","lng": "24.7536"}'
    block = dict(wire.updates)
    assert block[1414] == "1"
    assert dusk.decode(block[1414], block) == {
        "enable": 1, "lat": "59.437", "lng": "24.7536", "sun_rise": "", "sun_set": ""
    }  # fmt: skip


def test_an_object_read_assembles_its_members_from_several_parameters(data_root: Path) -> None:
    read = {
        "param": 1414,
        "map": None,
        "members": {
            "enable": {"param": 1414, "as": "flag"},
            "lat": {"param": 1415, "member": "lat"},
            "sun_set": {"param": 1415, "member": "sun_set"},
        },
    }
    entry = {**GOOD_ENTRY, "kind": "object", "structured": True, "read": read}
    _write_model(data_root, {"dusk": entry})
    setting = settings_of("T0001")["dusk"]
    block = {1414: "1", 1415: '{"sn":"T0000ALONESN0001","lat":"1.5","lng":"2.5"}'}
    assert setting.decode("1", block) == {"enable": 1, "lat": "1.5", "sun_set": ""}
    assert setting.decode("true", {1415: "not json"}) == {"enable": 1, "lat": "", "sun_set": ""}
    assert setting.decode("0", None) == {"enable": 0, "lat": "", "sun_set": ""}
    assert setting.decode(None, block) is None


@pytest.mark.parametrize(
    "members",
    [
        {"enable": {"param": 1414, "as": "int"}},
        {"lat": {"param": "1415", "member": "lat"}},
        {"lat": {"param": 1415}},
        [],
    ],
)
def test_a_malformed_member_read_is_refused(data_root: Path, members: object) -> None:
    read = {"param": 1414, "map": None, "members": members}
    entry = {**GOOD_ENTRY, "kind": "object", "structured": True, "read": read}
    _write_model(data_root, {"dusk": entry})
    with pytest.raises(ModelDataError):
        settings_of("T0001")


def test_a_time_zone_is_written_as_the_app_s_string_frame() -> None:
    """``timezone_set`` takes an IANA id and sends the device form ``<rule>|1.<sn>``."""
    setting = _setting("T8170", "timezone_set")
    wire = setting.encode("Europe/Helsinki", ALONE)
    assert wire.path is WritePath.STRING
    assert wire.cmd == 1215
    assert wire.text == "EET-2EEST,M3.5.0/3,M10.5.0/4|1.1386"
    assert (wire.params, wire.value) == (None, None)
    assert wire.updates == ((1215, wire.text),)


def test_ecb_command_with_a_numeric_string_value_goes_ecb() -> None:
    """A handler that writes an ECB command's value as a digit string still uses ECB."""
    wire = _setting("T8160", "detection_sensitivity").encode(3, CHILD)
    assert wire.path is WritePath.ECB
    assert (wire.cmd, wire.value) == (1210, 3)
    assert wire.updates == ((1210, "3"),)


@pytest.mark.parametrize("value", [1, "1"])
def test_ecb_path_does_not_depend_on_the_caller_type(value: object) -> None:
    wire = _setting("T8030", "time_format_set").encode(value, ALONE)
    assert wire.path is WritePath.ECB
    assert (wire.cmd, wire.value) == (1253, 1)


@pytest.mark.parametrize("value", ["abc", "\u0663", "--3"])
def test_ecb_command_with_a_non_numeric_value_is_refused(data_root: Path, value: str) -> None:
    """An open-kind setting on an ECB command takes only an integer value (ASCII digits)."""
    write = {
        "cmd": 1253,
        "params": {"timeSystem": "$v"},
        "update": {"needUpdate": True, "cmd": 1253, "paramValue": "$v:str"},
    }
    entry = {**GOOD_ENTRY, "access": "rw", "kind": "other", "role": "setting", "write": write}
    _write_model(data_root, {"time_format_set": entry})
    with pytest.raises(ValueError, match="1253"):
        settings_of("T0001")["time_format_set"].encode(value, ALONE)


def test_ecb_value_repeated_under_two_names_goes_ecb() -> None:
    wire = _setting("T8172", "video_clip_length").encode(30, CHILD)
    assert wire.path is WritePath.ECB
    assert (wire.cmd, wire.value) == (1249, 30)


def _bare_1400_lights() -> list[tuple[str, str]]:
    """``(model, context)`` for every bundled model whose manual light (``spotlight_switch``)
    writes the bare command 1400, behind a HomeBase 3 or on its own, read from the files."""
    root = Path(model_settings.__file__).parent / "data" / "models"
    cases = []
    for code in bundled_codes():
        entry = json.loads((root / f"{code}.json").read_text(encoding="utf-8"))["settings"]
        light = entry.get("spotlight_switch") or {}
        for context in ("HB3", "standalone"):
            write = light.get("write")
            for item in light.get("contexts", []):
                if context in item["names"] and "write" in item["entry"]:
                    write = item["entry"]["write"]
            if isinstance(write, dict) and write.get("cmd") == 1400 and "subCmd" not in write:
                cases.append((code, context))
    return cases


BARE_1400_LIGHTS = _bare_1400_lights()


def test_the_bare_1400_light_cases_come_from_the_files() -> None:
    assert {("T8160", "HB3"), ("T8162", "HB3"), ("T8160", "standalone")} <= set(BARE_1400_LIGHTS)


@pytest.mark.parametrize(("product_code", "context"), BARE_1400_LIGHTS)
def test_a_bare_1400_light_is_an_ecb_scalar_of_its_open_field(
    product_code: str, context: str
) -> None:
    """The handler's body ``{value, open, type: 2}`` goes out as ECB 1400, value = ``open``."""
    alone = context == "standalone"
    settings = settings_of(product_code, None if alone else ConnectType.HB3, standalone=alone)
    setting = settings["spotlight_switch"]
    for on in (True, False):
        wire = setting.encode(on, ALONE if alone else CHILD)
        assert (wire.path, wire.cmd, wire.value) == (WritePath.ECB, 1400, int(on))


@pytest.mark.parametrize(
    ("switch", "value", "sent"),
    [
        (False, 0, 0),
        (True, 1, 1),
        (False, 1, 0),
        (True, 0, 1),
        ("1", 0, 1),
        ("true", 0, 1),
        ("yes", 1, 0),
        (1, 0, 1),
        (2, 2, 0),
        ([1], 1, 0),
    ],
)
def test_a_flag_field_is_the_ecb_value_whatever_the_other_fields_hold(
    switch: object, value: int, sent: int
) -> None:
    """1035 reads ``switch`` as a flag (true, 1, "1", "true" -> 1, else 0); ``value`` is unused."""
    recipe = {"cmd": 1035, "params": {"switch": switch, "value": value}}
    wire = model_settings._classify(recipe, recipe)
    assert (wire.path, wire.cmd, wire.value) == (WritePath.ECB, 1035, sent)


@pytest.mark.parametrize(("open_", "sent"), [(1, 1), (0, 0), (True, 1), ("1", 1), (1.7, 1)])
def test_the_command_s_field_wins_over_a_differing_field(open_: object, sent: int) -> None:
    recipe = {"cmd": 1400, "params": {"value": 1 - sent, "open": open_, "type": 2}}
    wire = model_settings._classify(recipe, recipe)
    assert (wire.path, wire.cmd, wire.value) == (WritePath.ECB, 1400, sent)


@pytest.mark.parametrize(
    ("cmd", "body", "value"),
    [
        (1230, {"value": 7}, 7),  # the command's field (volume) is absent
        (1230, {"value": 7, "mode": 2}, None),
        (1017, {"a": True, "b": 1}, 1),  # an ECB command with no known field
        (1017, {"a": 4, "b": 5}, None),
    ],
)
def test_a_body_without_the_command_s_field_must_hold_one_value(
    cmd: int, body: dict[str, object], value: int | None
) -> None:
    recipe = {"cmd": cmd, "params": body}
    if value is None:
        with pytest.raises(ValueError, match=f"{cmd}"):
            model_settings._classify(recipe, recipe)
        return
    wire = model_settings._classify(recipe, recipe)
    assert (wire.path, wire.value) == (WritePath.ECB, value)


def test_bool_ecb_value_is_zero_or_one() -> None:
    wire = _setting("T8160", "motion_stop_end_early").encode(True, CHILD)
    assert wire.path is WritePath.ECB
    assert (wire.cmd, wire.value) == (1251, 0)


def test_ext_updates_follow_the_main_update() -> None:
    wire = _setting("T8162", "speaker_volume").encode(60, CHILD)
    assert wire.path is WritePath.ECB
    assert wire.updates == ((2003, "60"), (1230, "60"), (2003, "60"))


# ── refusals ────────────────────────────────────────────────────────────────


def _find(transport: str) -> Setting:
    """The first setting in the bundled files whose child write template carries ``transport``."""
    root = Path(model_settings.__file__).parent / "data" / "models"
    for path in sorted(root / f"{code}.json" for code in bundled_codes()):
        entries = json.loads(path.read_text(encoding="utf-8"))["settings"]
        for key, entry in entries.items():
            if key == "arming_selected_mode" or entry["access"] != "rw":
                continue
            templates = [entry.get("write"), *(entry.get("write_table") or {}).values()]
            if any(isinstance(t, dict) and _carries(t, transport) for t in templates):
                return settings_of(path.stem)[key]
    raise AssertionError(transport)


def _carries(template: dict[str, object], transport: str) -> bool:
    if transport == "param_data":
        return template.get("cmd") == 1700 and "param_data" in template
    if transport == "scalar":
        return "subCmd" not in template and template.get("cmd") == 1254
    return transport in template


@pytest.mark.parametrize(
    ("transport", "note"),
    [
        ("sendRequestUrl", "cloud request"),
        ("multipleRequest", "multi-command write"),
        ("localParams", "app-local"),
        ("http", "cloud request"),
        ("ble", "Bluetooth"),
        ("param_data", "1700 data body not supported"),
        ("scalar", "scalar body on a non-ECB command"),
    ],
)
def test_unsent_transports_are_not_writable(transport: str, note: str) -> None:
    setting = _find(transport)
    assert not setting.writable
    assert setting.note is not None
    assert setting.note.endswith(note)
    with pytest.raises(UnsupportedError, match=note):
        setting.encode(setting.values[0] if setting.values else False, CHILD)


def test_existing_note_is_kept_before_the_refusal() -> None:
    setting = _setting("T8160", "device_name")
    assert setting.note == "round trip does not return the written value; cloud request"


@pytest.mark.parametrize("code", ["T8001", "T8111"])
def test_guard_mode_is_not_a_writable_setting(code: str) -> None:
    setting = _setting(code, "arming_selected_mode")
    assert not setting.writable
    assert setting.note == "guard mode: use Station.async_set_guard_mode"


def test_a_write_the_standalone_handler_sends_by_mqtt_is_refused_standalone_only() -> None:
    child = settings_of("T85V0")["device_rain_mode"]
    assert child.writable
    assert child.encode(True, CHILD).path is WritePath.SUB_1350
    alone = settings_of("T85V0", standalone=True)["device_rain_mode"]
    assert not alone.writable
    assert alone.note is not None
    assert alone.note.endswith("MQTT")
    with pytest.raises(UnsupportedError, match="MQTT"):
        alone.encode(True, ALONE)


def test_read_only_setting_refuses_encode() -> None:
    setting = next(s for s in settings_of("T8160").values() if not s.writable and s.note is None)
    with pytest.raises(UnsupportedError):
        setting.encode(0, CHILD)


# ── validate ────────────────────────────────────────────────────────────────


def test_enum_accepts_values_numbers_as_text_and_labels() -> None:
    setting = _setting("T8160", "power_manager_mode")
    assert setting.validate(3) == 3
    assert setting.validate("3") == 3
    assert setting.validate("Custom recording") == 3
    assert setting.validate("custom RECORDING") == 3
    assert setting.label(3) == "Custom recording"
    assert setting.label(9) is None
    with pytest.raises(ValueError, match="not one of"):
        setting.validate(2)
    with pytest.raises(ValueError, match="not one of"):
        setting.validate(True)


@pytest.mark.parametrize(
    ("raw", "value"),
    [("on", True), ("off", False), ("true", True), ("false", False), (0, False), (1, True)],
)
def test_bool_accepts_text_and_zero_one(raw: object, value: bool) -> None:
    assert _setting("T8160", "motion_stop_end_early").validate(raw) is value


@pytest.mark.parametrize("raw", [2, "maybe", None, 0.5])
def test_bool_rejects_other_values(raw: object) -> None:
    with pytest.raises(ValueError, match="not a bool"):
        _setting("T8160", "motion_stop_end_early").validate(raw)


def test_range_checks_bounds_and_step() -> None:
    setting = _setting("T8160", "video_clip_length")
    assert (setting.minimum, setting.maximum, setting.step) == (5, 120, 1)
    assert setting.validate(30) == 30
    assert setting.validate("30") == 30
    with pytest.raises(ValueError, match="outside"):
        setting.validate(121)
    with pytest.raises(ValueError, match="step"):
        setting.validate(30.5)
    with pytest.raises(ValueError, match="number"):
        setting.validate(True)


def test_string_accepts_str_only() -> None:
    setting = _setting("T8030", "device_name")
    assert setting.validate("Home") == "Home"
    with pytest.raises(ValueError, match="string"):
        setting.validate(2)


def test_a_time_zone_setting_offers_the_app_s_zones_and_reads_back_the_id() -> None:
    setting = _setting("T8170", "timezone_set")
    assert (setting.control, setting.domain) == (SettingControl.SELECT, "timezone")
    assert "Europe/Tallinn" in setting.values
    assert len(setting.values) == len(set(setting.values)) > 400
    assert setting.validate("Europe/Tallinn") == "Europe/Tallinn"
    for wrong in ("GMT+2", "EET-2EEST,M3.5.0/3,M10.5.0/4|1.1416", "Mars/Olympus"):
        with pytest.raises(ValueError, match="timezone ids"):
            setting.validate(wrong)
    assert setting.decode("EET-2EEST,M3.5.0/3,M10.5.0/4|1.1416") == "Europe/Tallinn"
    # The device form without a row number, or with an unknown one, is not placed.
    for raw in ("Europe/Tokyo", "EET-2EEST,M3.5.0/3,M10.5.0/4", "GMT0|1.9999", "x|1.abc", "0"):
        assert setting.decode(raw) is None


def test_labels_are_keyed_by_public_value() -> None:
    setting = _setting("T8160", "power_manager_mode")
    assert dict(setting.labels) == {
        0: "Optimal battery life",
        1: "Optimal surveillance",
        3: "Custom recording",
    }
    assert setting.applies_when is None
    assert _setting("T8160", "video_clip_length").applies_when == ("power_manager_mode", 3)


def test_file_units_map_to_setting_units() -> None:
    assert _setting("T8222", "video_clip_length").unit is SettingUnit.SECONDS
    assert _setting("T8160", "video_clip_length").unit is SettingUnit.SECONDS
    assert SettingUnit("ms") is SettingUnit.MILLISECONDS
    assert SettingUnit("d") is SettingUnit.DAYS
    units = {s.unit for code in ("T8172", "T8222") for s in settings_of(code).values()}
    assert {SettingUnit.PERCENT, SettingUnit.MILLISECONDS} <= units


@pytest.mark.parametrize("code", ["T8160", "T8170"])
def test_custom_recording_settings_carry_app_titles_and_seconds(code: str) -> None:
    names = {k: _setting(code, k).name for k in ("video_clip_length", "trigger_interval_time")}
    assert names == {
        "video_clip_length": "Clip length",
        "trigger_interval_time": "Intervals between triggers",
    }
    assert _setting(code, "motion_stop_end_early").name == "End clip early if motion stops"
    assert _setting(code, "trigger_interval_time").unit is SettingUnit.SECONDS


@pytest.mark.parametrize(
    ("code", "key", "primary"),
    [
        ("T8170", "record_resolution__v1", "record_resolution"),
        ("T8170", "detection_type_set__v2", "detection_type_set"),
        ("T8160", "nightvision_type", "nightvision_type_new"),
    ],
)
def test_bundled_variants_name_their_primary(code: str, key: str, primary: str) -> None:
    assert _setting(code, key).variant_of == primary
    assert _setting(code, primary).variant_of is None


def test_spotlight_switches_are_not_variants() -> None:
    assert _setting("T8170", "spotlight_status").variant_of is None
    assert _setting("T8170", "spotlight_switch").variant_of is None


@pytest.mark.parametrize("code", bundled_codes())
def test_no_two_controls_of_a_model_share_a_name(code: str) -> None:
    """Settings a UI offers as controls have distinct names, variants of one primary aside."""
    by_name: dict[str, set[str]] = {}
    for setting in settings_of(code).values():
        if setting.writable and setting.control is not None:
            by_name.setdefault(setting.name.casefold(), set()).add(
                setting.variant_of or setting.key
            )
    assert {name: keys for name, keys in by_name.items() if len(keys) > 1} == {}


def test_working_mode_is_an_advanced_select_with_the_app_s_labels() -> None:
    setting = _setting("T8030", "working_mode_value")
    assert (setting.name, setting.advanced, setting.writable) == ("Working mode", True, True)
    assert dict(setting.labels) == {0: "Standard", 1: "Performance (beta)"}
    assert setting.note == "switching to Standard reduces the HomeBase's Wi-Fi range"


def test_keypad_passcode_set_is_a_readable_status() -> None:
    setting = _setting("T8030", "hb_keypad_is_password_set")
    assert (setting.writable, setting.readable, setting.control) == (False, True, None)
    assert setting.decode("1") is True


def test_tracking_assistance_defaults_to_on_as_in_the_app() -> None:
    assert _setting("T8030", "device_cross_cam_assistance_switch").default is True


@pytest.mark.parametrize("code", bundled_codes())
def test_sounding_the_alarm_is_no_setting(code: str) -> None:
    assert [k for k in settings_of(code) if k.startswith("set_alarm_type")] == []


@pytest.mark.parametrize("code", bundled_codes())
def test_switching_notification_has_no_keyfob_or_alarm_delay_member(code: str) -> None:
    setting = settings_of(code).get("switching_notification")
    if setting is not None:
        assert not {"4", "7"} & set(setting.flags)


# ── malformed files ─────────────────────────────────────────────────────────


@pytest.fixture
def data_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A temporary models directory the loader reads from, indexing ``T0001``."""
    monkeypatch.setattr(model_settings, "_root", lambda: tmp_path)
    _write_index(tmp_path, ["T0001"])
    yield tmp_path
    model_settings._load.cache_clear()
    model_settings.bundled_codes.cache_clear()


def _write_index(root: Path, codes: object, schema_version: int = 3) -> None:
    index = {"schema_version": schema_version, "codes": codes}
    (root / "INDEX.json").write_text(json.dumps(index), encoding="utf-8")
    model_settings._load.cache_clear()
    model_settings.bundled_codes.cache_clear()


GOOD_ENTRY = {"access": "ro", "kind": "bool", "read": None, "section": "other", "role": "status"}


@pytest.mark.parametrize(
    "doc",
    [
        "{not json",
        json.dumps([]),
        json.dumps({"schema_version": 1, "product_code": "T0001", "settings": {}}),
        json.dumps({"schema_version": 2, "product_code": "T0001", "settings": {}}),
        json.dumps({"schema_version": 3, "product_code": "T0002", "settings": {}}),
        json.dumps({"schema_version": 3, "product_code": "T0001"}),
        json.dumps(
            {"schema_version": 3, "product_code": "T0001", "settings": {"x": {"kind": "bool"}}}
        ),
        json.dumps(
            {
                "schema_version": 3,
                "product_code": "T0001",
                "settings": {"x": {**GOOD_ENTRY, "kind": "colour"}},
            }
        ),
        json.dumps(
            {
                "schema_version": 3,
                "product_code": "T0001",
                "settings": {"x": {**GOOD_ENTRY, "access": "rw", "write": "1350"}},
            }
        ),
    ],
)
def test_malformed_file_names_the_file(data_root: Path, doc: str) -> None:
    (data_root / "T0001.json").write_text(doc, encoding="utf-8")
    with pytest.raises(ModelDataError, match=r"T0001\.json"):
        settings_of("T0001")


def _write_model(root: Path, settings: dict[str, object]) -> None:
    doc = {"schema_version": 3, "product_code": "T0001", "settings": settings}
    (root / "T0001.json").write_text(json.dumps(doc), encoding="utf-8")


@pytest.mark.parametrize(
    ("field", "expected"),
    [
        ({}, False),
        ({"motion_test": True}, True),
        ({"motion_test": False}, False),
        ({"motion_test": 1}, None),
        ({"motion_test": "true"}, None),
        ({"motion_test": None}, None),
        ({"motion_test": []}, None),
        ({"motion_test": {}}, None),
    ],
)
def test_motion_test_declaration_from_model_file(
    data_root: Path, field: dict[str, object], expected: bool | None
) -> None:
    """Walk-test support is read from model data, not a hard-coded product list."""
    _write_model(data_root, {"mode": GOOD_ENTRY})
    path = data_root / "T0001.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc.update(field)
    path.write_text(json.dumps(doc), encoding="utf-8")
    if expected is None:
        with pytest.raises(ModelDataError, match=r"T0001\.json.*motion_test is not a bool"):
            model_settings.declares_motion_test("T0001")
    else:
        assert model_settings.declares_motion_test("t0001") is expected


def test_name_and_variant_of_come_from_the_file(data_root: Path) -> None:
    _write_model(
        data_root,
        {
            "mode": GOOD_ENTRY,
            "mode__v1": {**GOOD_ENTRY, "name": "App Title", "variant_of": "mode"},
        },
    )
    loaded = settings_of("T0001")
    assert (loaded["mode__v1"].name, loaded["mode__v1"].variant_of) == ("App Title", "mode")
    assert (loaded["mode"].name, loaded["mode"].variant_of) == ("Mode", None)


def test_advanced_comes_from_the_file_and_defaults_to_false(data_root: Path) -> None:
    _write_model(data_root, {"mode": GOOD_ENTRY, "radio": {**GOOD_ENTRY, "advanced": True}})
    loaded = settings_of("T0001")
    assert (loaded["radio"].advanced, loaded["mode"].advanced) == (True, False)


def test_structured_comes_from_the_file_and_defaults_to_false(data_root: Path) -> None:
    _write_model(data_root, {"mode": GOOD_ENTRY, "rules": {**GOOD_ENTRY, "structured": True}})
    loaded = settings_of("T0001")
    assert (loaded["rules"].structured, loaded["mode"].structured) == (True, False)


def test_meaning_comes_from_the_file_else_from_the_unit(data_root: Path) -> None:
    rng = {**GOOD_ENTRY, "kind": "range", "min": 0, "max": 100, "step": 1}
    _write_model(
        data_root,
        {
            "door": {**GOOD_ENTRY, "meaning": "opening"},
            "clip": {**rng, "unit": "s"},
            "stamp": {**rng, "unit": "s", "meaning": "timestamp"},
            "level": {**rng, "unit": "%"},
            "days": {**rng, "unit": "d"},
            "count": rng,
        },
    )
    got = {k: s.meaning for k, s in settings_of("T0001").items()}
    assert got == {
        "door": SettingMeaning.OPENING,
        "clip": SettingMeaning.DURATION,
        "stamp": SettingMeaning.TIMESTAMP,
        "level": SettingMeaning.PERCENT,
        "days": SettingMeaning.DURATION,
        "count": None,
    }


@pytest.mark.parametrize("value", ["door", 1])
def test_a_meaning_must_be_a_setting_meaning(data_root: Path, value: object) -> None:
    _write_model(data_root, {"mode": {**GOOD_ENTRY, "meaning": value}})
    with pytest.raises(ModelDataError, match=r"T0001\.json"):
        settings_of("T0001")


def test_unit_meaning_covers_every_time_unit() -> None:
    assert {u: unit_meaning(u) for u in SettingUnit} == {
        SettingUnit.NONE: None,
        SettingUnit.SECONDS: SettingMeaning.DURATION,
        SettingUnit.MILLISECONDS: SettingMeaning.DURATION,
        SettingUnit.DAYS: SettingMeaning.DURATION,
        SettingUnit.PERCENT: SettingMeaning.PERCENT,
    }
    assert unit_meaning(None) is None


def test_binary_meanings_are_the_sensor_card_statuses() -> None:
    """Every status meaning a bool or a flags member carries, and none of the value
    meanings."""
    assert {
        SettingMeaning.OPENING,
        SettingMeaning.TAMPER,
        SettingMeaning.LOW_BATTERY,
        SettingMeaning.MOISTURE,
        SettingMeaning.COLD,
        SettingMeaning.SIREN_RINGING,
        SettingMeaning.SMOKE,
        SettingMeaning.PROBLEM,
        SettingMeaning.MUTED,
        SettingMeaning.END_OF_LIFE,
        SettingMeaning.TESTING,
    } == model_settings.BINARY_MEANINGS


def test_storage_types_carry_the_apps_two_choices_on_every_model() -> None:
    """The app's storage-type screen offers the same two labelled choices whatever the TD."""
    labels = {0: "Only Events", 1: "Continuous Recording and Events"}
    seen = 0
    for code in bundled_codes():
        for key in ("hb_connect_storage_type", "hb_connect_nas_storage_type"):
            setting = settings_of(code).get(key)
            if setting is None:
                continue
            seen += 1
            assert setting.kind is SettingKind.ENUM, (code, key)
            assert dict(setting.labels) == labels, (code, key)
    assert seen >= 70


def test_app_domains_fill_settings_the_td_leaves_open() -> None:
    """Ring volume, response delay, time format and recording type get the app's domain;
    the T8110 family's light schedule is a structured value, read-only: the eufy app sends
    nothing for its write."""
    volume = settings_of("T8220")["device_chime_hb_ring_volume"]
    assert (volume.kind, volume.minimum, volume.maximum) == (SettingKind.RANGE, 1, 26)
    delay = settings_of("T8217")["device_response_timeout_delay_time"]
    assert (delay.kind, delay.values) == (SettingKind.ENUM, (0, 5, 10, 15))
    time_format = settings_of("T8030")["time_format_set"]
    assert dict(time_format.labels) == {0: "12-hour", 1: "24-hour"}
    recording = settings_of("T7100")["device_recording_type"]
    assert dict(recording.labels) == {2: "Event-based", 3: "Continuous"}
    schedule = settings_of("T8110")["spotlight_schedule_config"]
    assert schedule.structured
    assert not schedule.writable
    assert schedule.note == "the eufy app sends nothing for this write"


def test_the_recording_type_reads_any_other_value_as_continuous() -> None:
    """The app's screen shows a value outside Event-based/Continuous as Continuous."""
    for code in ("T7100", "T8E00", "T8P00", "T8P10"):
        recording = settings_of(code)["device_recording_type"]
        assert recording.default == 3, code
        assert [recording.decode(raw) for raw in ("0", "2", "3", "x")] == [3, 2, 3, 3], code
        with pytest.raises(ValueError, match="device_recording_type"):
            recording.validate(0)


def test_open_time_formats_get_the_twelve_or_twenty_four_hour_choice() -> None:
    for code in ("T8001", "T8002", "T8023", "T8024"):
        time_format = settings_of(code)["time_format_set"]
        assert (time_format.kind, time_format.values) == (SettingKind.ENUM, (0, 1)), code
        assert dict(time_format.labels) == {0: "12-hour", 1: "24-hour"}, code


def test_the_response_delay_labels_are_the_screens_texts() -> None:
    delay = settings_of("T8214")["device_response_timeout_delay_time"]
    assert dict(delay.labels) == {0: "0s", 5: "5s", 10: "10s", 15: "15s"}


_FALLBACK_READ: dict[str, object] = {"param": 6010, "map": None, "fallback": 3}
_FALLBACK_ENTRY = {**GOOD_ENTRY, "kind": "enum", "values": [2, 3], "read": _FALLBACK_READ}


def test_a_read_fallback_decodes_every_value_outside_the_values(data_root: Path) -> None:
    _write_model(
        data_root,
        {
            "rec": _FALLBACK_ENTRY,
            "mapped": {**_FALLBACK_ENTRY, "read": {**_FALLBACK_READ, "map": {"9": 2}}},
        },
    )
    rec = settings_of("T0001")["rec"]
    assert [rec.decode(raw) for raw in ("2", "3", "0", "", "abc")] == [2, 3, 3, 3, 3]
    assert rec.decode(None) is None  # unreported: the default path decides
    mapped = settings_of("T0001")["mapped"]
    assert [mapped.decode(raw) for raw in ("9", "2")] == [2, 3]


@pytest.mark.parametrize(
    "entry",
    [
        {**_FALLBACK_ENTRY, "read": {**_FALLBACK_READ, "fallback": 4}},
        {**_FALLBACK_ENTRY, "kind": "range", "min": 0, "max": 5, "step": 1},
    ],
    ids=["outside-values", "not-enum"],
)
def test_a_read_fallback_must_be_one_of_the_enums_values(
    data_root: Path, entry: dict[str, object]
) -> None:
    _write_model(data_root, {"rec": entry})
    with pytest.raises(ModelDataError, match=r"T0001\.json: rec: read fallback"):
        settings_of("T0001")


@pytest.mark.parametrize("value", ["yes", 1, None])
def test_structured_must_be_a_bool(data_root: Path, value: object) -> None:
    _write_model(data_root, {"mode": {**GOOD_ENTRY, "structured": value}})
    with pytest.raises(ModelDataError, match=r"T0001\.json.*structured"):
        settings_of("T0001")


@pytest.mark.parametrize("value", ["yes", 1, None])
def test_advanced_must_be_a_bool(data_root: Path, value: object) -> None:
    _write_model(data_root, {"mode": {**GOOD_ENTRY, "advanced": value}})
    with pytest.raises(ModelDataError, match=r"T0001\.json.*advanced"):
        settings_of("T0001")


@pytest.mark.parametrize("target", ["gone", "mode", "Bad-Key"])
def test_variant_of_must_name_another_setting(data_root: Path, target: str) -> None:
    _write_model(data_root, {"mode": {**GOOD_ENTRY, "variant_of": target}})
    with pytest.raises(ModelDataError, match=r"T0001\.json.*variant_of"):
        settings_of("T0001")


def test_section_comes_from_the_file(data_root: Path) -> None:
    _write_model(data_root, {"mode": {**GOOD_ENTRY, "section": "power"}})
    loaded = settings_of("T0001")["mode"]
    assert (loaded.section, loaded.section_info.heading) == ("power", "Power")


@pytest.mark.parametrize("section", ["lights", None, 3])
def test_section_must_be_a_catalogue_id(data_root: Path, section: object) -> None:
    _write_model(data_root, {"mode": {**GOOD_ENTRY, "section": section}})
    with pytest.raises(ModelDataError, match=r"T0001\.json.*section"):
        settings_of("T0001")


def test_section_is_required(data_root: Path) -> None:
    entry = {k: v for k, v in GOOD_ENTRY.items() if k != "section"}
    _write_model(data_root, {"mode": entry})
    with pytest.raises(ModelDataError, match=r"T0001\.json.*section"):
        settings_of("T0001")


def test_role_comes_from_the_file(data_root: Path) -> None:
    roles = {"a": "setting", "b": "status", "c": "diagnostic"}
    _write_model(data_root, {k: {**GOOD_ENTRY, "role": r} for k, r in roles.items()})
    loaded = settings_of("T0001")
    assert {k: loaded[k].role for k in roles} == {
        "a": SettingRole.SETTING,
        "b": SettingRole.STATUS,
        "c": SettingRole.DIAGNOSTIC,
    }


@pytest.mark.parametrize("role", ["control", None, 1])
def test_role_must_be_a_known_role(data_root: Path, role: object) -> None:
    _write_model(data_root, {"mode": {**GOOD_ENTRY, "role": role}})
    with pytest.raises(ModelDataError, match=r"T0001\.json.*mode"):
        settings_of("T0001")


def test_shown_comes_from_the_file(data_root: Path) -> None:
    shown = {"a": "card", "b": "page", "c": None}
    entries = {k: {**GOOD_ENTRY, "shown": s} for k, s in shown.items() if s is not None}
    _write_model(data_root, {**entries, "c": GOOD_ENTRY})
    loaded = settings_of("T0001")
    assert {k: loaded[k].shown for k in shown} == {
        "a": SettingShown.CARD,
        "b": SettingShown.PAGE,
        "c": None,
    }


@pytest.mark.parametrize("shown", ["home", 1, True])
def test_shown_must_be_a_known_place(data_root: Path, shown: object) -> None:
    _write_model(data_root, {"mode": {**GOOD_ENTRY, "shown": shown}})
    with pytest.raises(ModelDataError, match=r"T0001\.json.*mode"):
        settings_of("T0001")


def test_role_is_required(data_root: Path) -> None:
    entry = {k: v for k, v in GOOD_ENTRY.items() if k != "role"}
    _write_model(data_root, {"mode": entry})
    with pytest.raises(ModelDataError, match=r"T0001\.json.*role"):
        settings_of("T0001")


def test_a_variant_shares_its_primary_s_section(data_root: Path) -> None:
    variant = {**GOOD_ENTRY, "variant_of": "mode", "section": "power"}
    _write_model(data_root, {"mode": GOOD_ENTRY, "mode__v1": variant})
    with pytest.raises(ModelDataError, match=r"T0001\.json.*mode__v1.*primary"):
        settings_of("T0001")


def test_identifiers_outside_the_pattern_are_skipped(data_root: Path) -> None:
    doc = {
        "schema_version": 3,
        "product_code": "T0001",
        "settings": {"ok_1": GOOD_ENTRY, "Bad-Key": GOOD_ENTRY},
    }
    (data_root / "T0001.json").write_text(json.dumps(doc), encoding="utf-8")
    assert list(settings_of("T0001")) == ["ok_1"]


def _b64_json(obj: object) -> str:
    return base64.b64encode(json.dumps(obj).encode()).decode()


def _report(first: int, second: int, cur_mode: int) -> str:
    return _b64_json(
        {"mode_0": {"quality": first}, "mode_1": {"quality": second}, "cur_mode": cur_mode}
    )


_QUALITY = {
    "section": "recording",
    "role": "setting",
    "kind": "enum",
    "values": [1, 2],
    "access": "rw",
    "control": "select",
    "write": {
        "cmd": 1350,
        "subCmd": 2731,
        "params": {"quality": {"$map": {"1": 3, "2": 2}}, "mode": "$param:6243:int"},
    },
    "read": {"param": 2731, "map": {}, "view": {"by": 6243, "map": {"2": 2, "3": 1}}},
}


def test_a_context_replaces_the_fields_it_names_and_null_removes_one(data_root: Path) -> None:
    base = {**GOOD_ENTRY, "read": {"param": 6020, "map": None}, "note": "base note"}
    hb = {"read": {"param": 1289, "map": None}, "note": None}
    alone = {"read": None}
    _write_model(
        data_root,
        {
            "x": {
                **base,
                "contexts": [
                    {"names": ["HB2", "HB3"], "entry": hb},
                    {"names": ["standalone"], "entry": alone},
                ],
            }
        },
    )
    assert (settings_of("T0001")["x"].read_param, settings_of("T0001")["x"].note) == (
        6020,
        "base note",
    )
    behind = settings_of("T0001", ConnectType.HB3)["x"]
    assert (behind.read_param, behind.note) == (1289, None)
    assert settings_of("T0001", ConnectType.HB1)["x"].read_param == 6020
    assert settings_of("T0001", ConnectType.SINGLE)["x"].read_param == 6020
    assert settings_of("T0001", standalone=True)["x"].read_param is None


@pytest.mark.parametrize(
    "hb3",
    [{"kind": "colour"}, {"section": "recording"}],
    ids=["malformed-entry", "variant-leaves-its-primary-s-section"],
)
def test_a_context_only_fault_fails_the_load_in_every_context(
    data_root: Path, hb3: dict[str, object]
) -> None:
    """The load checks every context the file names: a fault only the HomeBase 3 context
    has (a bad field, a primary moved out of its variant's section) refuses the base too."""
    _write_model(
        data_root,
        {
            "p": {**GOOD_ENTRY, "contexts": [{"names": ["HB3"], "entry": hb3}]},
            "v": {**GOOD_ENTRY, "variant_of": "p"},
        },
    )
    with pytest.raises(ModelDataError, match=r"T0001\.json"):
        settings_of("T0001")


CONTEXT_SWEEP_MODEL = "T8410C"  # the bundled model with the most contexts


def test_a_model_builds_each_setting_once_per_context_that_changes_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A cold load builds every entry once, plus once per context whose ``contexts`` item
    changes it; reading any context after the load builds nothing. Each context's settings
    equal the entry built for that context on its own."""
    code = CONTEXT_SWEEP_MODEL
    built: list[str] = []
    build = model_settings._build

    def counting(code: str, key: str, entry: dict[str, Any]) -> Setting:
        built.append(key)
        return build(code, key, entry)

    monkeypatch.setattr(model_settings, "_build", counting)
    contexts: list[tuple[str | None, dict[str, Any]]] = [
        (None, {}),
        ("standalone", {"standalone": True}),
        *((c.value, {"connect": c}) for c in ConnectType if c is not ConnectType.SINGLE),
    ]
    with cold_model_caches():
        entries = model_settings._load(code).entries
        expected = {
            key: 1 + len({n for item in e.get("contexts") or () for n in item["names"]})
            for key, e in entries.items()
        }
        assert sum(expected.values()) > 2 * len(entries)  # the model changes many entries
        assert collections.Counter(built) == expected
        resolved = {name: settings_of(code, **kw) for name, kw in contexts}
        assert collections.Counter(built) == expected
    for name, settings in resolved.items():
        assert settings == {
            key: model_settings._setting(code, key, model_settings._in_context(e, name))
            for key, e in entries.items()
        }, name


@pytest.mark.parametrize(
    "kw",
    [{}, {"standalone": True}, {"connect": ConnectType.HB3}, {"connect": ConnectType.SINGLE}],
    ids=["base", "standalone", "HB3", "unnamed"],
)
def test_a_model_s_settings_are_read_only_in_every_context(kw: dict[str, Any]) -> None:
    """The kept build of each context is shared by every caller: no caller can change it."""
    settings = settings_of(CONTEXT_SWEEP_MODEL, **kw)
    with pytest.raises(TypeError):
        settings["x"] = next(iter(settings.values()))  # type: ignore[index]


@pytest.mark.parametrize(
    ("by", "raw", "view_mode", "value"),
    [
        (6243, _report(3, 2, 0), "0", 1),
        (6243, _report(3, 2, 0), "12", 2),
        (6243, _report(3, 2, 2), None, 1),
        ("cur_mode", _report(3, 2, 0), "12", 1),
        ("cur_mode", _report(3, 2, 1), None, 1),
        ("cur_mode", _report(3, 2, 2), "0", 2),
        (None, _report(3, 2, 2), "12", 1),
        (None, _b64_json({"mode_1": {"quality": 2}}), None, None),
        (None, _b64_json({"mode_0": {"quality": 7}}), None, None),
        (6243, "not base64!", "0", None),
    ],
)
def test_a_per_view_read_takes_the_current_view_s_quality(
    data_root: Path, by: object, raw: str, view_mode: str | None, value: int | None
) -> None:
    read = {"param": 2731, "map": {}, "view": {"by": by, "map": {"2": 2, "3": 1}}}
    _write_model(data_root, {"q": {**_QUALITY, "read": read}})
    block = {} if view_mode is None else {6243: view_mode}
    assert settings_of("T0001")["q"].decode(raw, block) == value


def test_a_per_view_read_comes_after_the_map(data_root: Path) -> None:
    read = {"param": 2730, "map": {"Mw==": 2}, "view": {"by": None, "map": {"3": 1}}}
    _write_model(data_root, {"q": {**_QUALITY, "read": read}})
    setting = settings_of("T0001")["q"]
    assert setting.decode("Mw==") == 2
    assert setting.decode(_report(3, 3, 0)) == 1


def test_a_param_leaf_takes_the_device_s_current_value(data_root: Path) -> None:
    _write_model(data_root, {"q": _QUALITY})
    setting = settings_of("T0001")["q"]
    assert setting.write_params == {6243}
    wire = setting.encode(1, replace(CHILD, params={6243: "12"}))
    assert (wire.cmd, wire.params) == (2731, {"quality": 3, "mode": 12})
    with pytest.raises(ValueError, match="6243 is not reported"):
        setting.encode(1, CHILD)
    with pytest.raises(ValueError, match="6243 is not an int"):
        setting.encode(1, replace(CHILD, params={6243: "dual"}))


@pytest.mark.parametrize(
    "view",
    [{"by": "mode_1", "map": {}}, {"by": True, "map": {}}, {"by": None}, "6243"],
)
def test_a_malformed_view_names_the_file(data_root: Path, view: object) -> None:
    read = {"param": 2731, "map": {}, "view": view}
    _write_model(data_root, {"q": {**_QUALITY, "read": read}})
    with pytest.raises(ModelDataError, match=r"T0001\.json"):
        settings_of("T0001")


_MODES = ("away", "home", "custom_1", "custom_2", "custom_3")
_DELAY_PIN = tuple(
    (f"{kind}_delay_{mode}", 0, 300, param)
    for kind, first in (("alarm", 1166), ("leaving", 1171))
    for param, mode in enumerate(("home", "away", "custom_1", "custom_2", "custom_3"), first)
)
_ACTION_PARAMS = (1239, 1225, 1148, 1149, 1150)


@pytest.mark.parametrize("scope", [Scope.CAMERA, Scope.SENSOR])
def test_mode_table_settings_keys_ranges_and_read_params(scope: Scope) -> None:
    actions = tuple(
        (f"{scope}_action_{mode}", 0, 511, param)
        for mode, param in zip(_MODES, _ACTION_PARAMS, strict=True)
    )
    pinned = tuple((s.key, s.minimum, s.maximum, s.read_param) for s in mode_table_settings(scope))
    assert pinned == _DELAY_PIN + actions


def test_mode_table_settings_wrap_the_hand_written_entries() -> None:
    camera = {s.key: s for s in mode_table_settings(Scope.CAMERA)}
    sensor = {s.key for s in mode_table_settings(Scope.SENSOR)}
    assert "camera_action_away" in camera
    assert "sensor_action_away" in sensor - set(camera)
    assert mode_table_settings(Scope.STATION) == ()
    delay = camera["alarm_delay_home"]
    assert (delay.kind, delay.minimum, delay.maximum, delay.step) == (SettingKind.RANGE, 0, 300, 1)
    assert delay.unit is SettingUnit.SECONDS
    assert delay.meaning is SettingMeaning.DURATION
    assert delay.read_param == mode_table_setting("alarm_delay_home").read_param
    action = camera["camera_action_away"]
    assert (action.minimum, action.maximum, action.unit) == (
        0,
        functools.reduce(operator.or_, ACTION_FLAGS.values()),
        None,
    )
    assert action.meaning is None
    assert action.writable
    assert not action.labels
    assert action.validate(3) == 3
    with pytest.raises(ValueError, match=r"outside 0\.\.300"):
        delay.validate(301)
    assert delay.values == MODE_DELAY_CHOICES
    assert [delay.validate(s) for s in MODE_DELAY_CHOICES] == list(MODE_DELAY_CHOICES)
    with pytest.raises(ValueError, match=r"20 is not one of \[0, 15, 30, 45, 60, 180, 300\]"):
        delay.validate(20)
    assert action.values == ()


def test_bundled_td_version_comes_from_the_files_source_block() -> None:
    version = model_settings.bundled_td_version("t8160")
    assert isinstance(version, int)
    assert version > 0
    assert model_settings.bundled_td_version("T9999") is None
    assert model_settings.bundled_td_version("bad code!") is None


def test_a_code_missing_from_the_index_has_no_settings(data_root: Path) -> None:
    doc = {"schema_version": 3, "product_code": "T0002", "settings": {"ok_1": GOOD_ENTRY}}
    (data_root / "T0002.json").write_text(json.dumps(doc), encoding="utf-8")
    assert settings_of("T0002") == {}
    assert bundled_codes() == ("T0001",)


def test_an_indexed_code_without_a_file_names_the_file(data_root: Path) -> None:
    with pytest.raises(ModelDataError, match=r"T0001\.json: listed in INDEX\.json but missing"):
        settings_of("T0001")


@pytest.mark.parametrize(
    ("codes", "schema_version"),
    [(["T0001"], 1), ("T0001", 2), (["t0001"], 2), ([1], 2)],
)
def test_a_malformed_index_names_the_index(
    data_root: Path, codes: object, schema_version: int
) -> None:
    _write_index(data_root, codes, schema_version)
    with pytest.raises(ModelDataError, match=r"INDEX\.json"):
        bundled_codes()


ENUM_SWEEP = bundled_codes()


def _enum_round_trips(code: str) -> Iterator[tuple[Setting, WriteContext]]:
    """Every readable, writable enum of the model (per-view reads aside), in the base,
    standalone and HomeBase 3 contexts."""
    for connect, ctx in ((None, CHILD), (None, ALONE), (ConnectType.HB3, CHILD)):
        for setting in settings_of(code, connect, standalone=ctx.standalone).values():
            if (
                setting.kind is SettingKind.ENUM
                and setting.readable
                and setting.writable
                and setting._read_view is None
            ):
                yield setting, ctx


def _check_enum_reads(code: str) -> int:
    """Assert each stored value of the model's enums reads as the value that wrote it;
    returns the number of values checked."""
    checked = 0
    for setting, ctx in _enum_round_trips(code):
        param = cast(int, setting.read_param)
        stored = {
            value: raw
            for value in setting.values
            if (raw := dict(setting.encode(value, ctx).updates).get(param)) is not None
        }
        decoded = {value: setting.decode(raw) for value, raw in stored.items()}
        assert decoded == {value: value for value in stored}, (code, setting.key, stored)
        checked += len(stored)
    return checked


@pytest.mark.parametrize("code", ENUM_SWEEP)
def test_every_readable_enum_reads_each_stored_value_as_one_of_its_values(code: str) -> None:
    """Write -> read: the parameter value each write stores decodes to the value written."""
    _check_enum_reads(code)


def test_the_enum_sweep_covers_the_catalogue() -> None:
    """The sweep runs per bundled model and checks values on a station, a camera and a
    doorbell."""
    assert len(ENUM_SWEEP) > 100
    assert sum(_check_enum_reads(code) for code in ("T8030", "T8160", "T8213")) > 300


@pytest.mark.parametrize(
    ("code", "key", "stored", "read"),
    [
        ("T8414", "watermark_set", {0: "2", 1: "0", 2: "1"}, {"2": 0, "0": 1, "1": 2}),
        (
            "T8414",
            "device_continuous_recording_time",
            {"default:00": "0", 1: "1"},
            {"0": "default:00", "1": 1},
        ),
    ],
)
def test_an_enum_the_handler_does_not_read_back_reads_as_generated(
    code: str, key: str, stored: dict[object, str], read: dict[str, object]
) -> None:
    """Each value's write stores its parameter value, and each parameter value reads as
    the value that wrote it."""
    setting = settings_of(code, standalone=True)[key]
    for value, raw in stored.items():
        assert dict(setting.encode(value, ALONE).updates)[cast(int, setting.read_param)] == raw
        assert setting.decode(raw) == read[raw] == value


@pytest.mark.parametrize(
    ("code", "scalar"),
    [("T8441", True), ("T8172", False), ("T8030", False), ("T9ZZ9", False)],
    ids=["bare-1224", "1350-camera", "homebase", "no-file"],
)
def test_the_arm_form_follows_the_models_handler(code: str, scalar: bool) -> None:
    assert arms_by_scalar(code) is scalar


def test_t8910_pir_sensitivity_hardware_readback() -> None:
    """Decode five app-verified T8910 sensitivity levels."""
    setting = _setting("T8910", "sensor_motion_detection_sensitivity_level")
    assert setting.read_param == 1609

    for raw, level in {
        "80": 0,
        "53": 1,
        "37": 2,
        "18": 3,
        "8": 4,
    }.items():
        assert setting.decode(raw) == level

    assert setting.decode(None) is None


# ── object values ───────────────────────────────────────────────────────────

# Its base64 ends in padding and holds characters the URL-safe alphabet replaces.
_LIGHT = {
    "enable": 1,
    "time": 60,
    "schedule": [{"start_hour": 18, "week": 10}],
    "note": "~~?",
    "name": "ä",
}
_LIGHT_B64 = base64.b64encode(
    json.dumps(_LIGHT, separators=(",", ":"), ensure_ascii=False).encode()
).decode()


def _object_setting(read: bool = True) -> Setting:
    """A synthetic writable ``OBJECT`` setting: the object in the body, its base64 stored."""
    entry = {
        "kind": "object",
        "access": "rw",
        "control": "object",
        "section": "picture",
        "role": "setting",
        "structured": True,
        "read": {"param": 1422, "map": None} if read else None,
        "write": {
            "cmd": 1350,
            "subCmd": 1422,
            "params": "$v:json",
            "update": {"needUpdate": True, "cmd": 1422, "paramValue": "$v:b64json"},
        },
    }
    return model_settings._build("T0000", "light_setting", entry)


def test_an_object_write_sends_the_object_and_stores_its_base64() -> None:
    setting = _object_setting()
    assert (setting.kind, setting.control, setting.writable) == (
        SettingKind.OBJECT,
        SettingControl.OBJECT,
        True,
    )
    wire = setting.encode(_LIGHT, CHILD)
    assert (wire.path, wire.cmd, wire.params) == (WritePath.SUB_1350, 1422, _LIGHT)
    assert wire.updates == ((1422, _LIGHT_B64),)
    assert list(cast(dict[str, object], wire.params)) == list(_LIGHT)  # member order kept
    assert _LIGHT_B64.endswith("=")
    assert {"+", "/"} & set(_LIGHT_B64)


def test_an_object_read_round_trips_the_written_object() -> None:
    setting = _object_setting()
    stored = dict(setting.encode(_LIGHT, CHILD).updates)[1422]
    assert setting.decode(stored) == _LIGHT
    assert setting.decode(json.dumps(_LIGHT)) == _LIGHT


def test_an_object_takes_its_json_text_and_writes_integral_floats_as_ints() -> None:
    setting = _object_setting()
    assert setting.validate(json.dumps(_LIGHT)) == _LIGHT
    assert setting.validate({"time": 60.0, "level": 0.5}) == {"time": 60, "level": 0.5}
    assert type(setting.validate({"time": 60.0})["time"]) is int  # type: ignore[index]


@pytest.mark.parametrize(
    "value",
    [[1], "[1]", "1", "not json", 7, None, {1: 2}, {"x": float("nan")}, {"x": {1, 2}}],
    ids=["list", "list-text", "number-text", "text", "int", "none", "int-key", "nan", "set"],
)
def test_an_object_setting_refuses_anything_but_a_json_object(value: object) -> None:
    with pytest.raises(ValueError, match="light_setting"):
        _object_setting().encode(value, CHILD)


@pytest.mark.parametrize(
    ("raw", "found"),
    [
        (_LIGHT_B64, True),
        (json.dumps(_LIGHT), True),
        (f"  {json.dumps(_LIGHT)}\n", True),
        (_LIGHT_B64.rstrip("="), False),
        (f"{_LIGHT_B64[:8]}\n{_LIGHT_B64[8:]}", False),
        (f" {_LIGHT_B64}", False),
        ("urlsafe", False),
        ("", False),
        ("1234", False),
        (base64.b64encode(b"[1,2]").decode(), False),
        (base64.b64encode(b'{"a":NaN}').decode(), False),
        (base64.b64encode(b"\xff\xfe{}").decode(), False),
        ("{", False),
    ],
    ids=[
        "base64",
        "json-text",
        "json-text-blanks",
        "unpadded",
        "wrapped",
        "leading-blank",
        "urlsafe",
        "empty",
        "digits",
        "array",
        "nan",
        "not-utf8",
        "broken",
    ],
)
def test_an_object_reads_as_the_apps_handler_decodes_it(raw: str, found: bool) -> None:
    """Base64 only padded and unbroken, else JSON text; anything else is no value."""
    if raw == "urlsafe":
        raw = _LIGHT_B64.replace("+", "-").replace("/", "_")
    assert model_settings.decode_object(raw) == (_LIGHT if found else None)
    assert _object_setting().decode(raw) == (_LIGHT if found else None)


def test_an_object_member_slot_renders_that_member() -> None:
    value = {"account": 1, "schedules": {"loop": [], "once": []}}
    assert model_settings.object_slot("$v.schedules:json", value) == value["schedules"]
    assert model_settings.object_slot("$v.schedules.loop:json", value) == []
    assert (
        model_settings.object_slot("$v.schedules:b64json", value)
        == base64.b64encode(b'{"loop":[],"once":[]}').decode()
    )
    with pytest.raises(ValueError, match="no member 'other'"):
        model_settings.object_slot("$v.other:json", value)
    with pytest.raises(ValueError, match="non-object"):
        model_settings.object_slot("$v:json", "text")
    with pytest.raises(ValueError, match="unknown placeholder"):
        model_settings.object_slot("$v:yaml", value)


@pytest.mark.parametrize(
    ("slot", "member", "rendered"),
    [
        ("$v.x:int", 18, 18),
        ("$v.x:int", "18", 18),
        ("$v.x:int", "-3", -3),
        ("$v.x:int", 18.0, 18),
        ("$v.x:int", -2, -2),
        ("$v.x:str", True, "true"),
        ("$v.x:str", {"a": 1}, ValueError),
        ("$v.x:flag", float("nan"), 0),
        ("$v.x:flag", float("inf"), 0),
        ("$v.x:int", True, ValueError),
        ("$v.x:int", 1.5, ValueError),
        ("$v.x:int", "x", ValueError),
        ("$v.x:int", "\u0663", ValueError),  # a non-ASCII digit
        ("$v.x:int", "--3", ValueError),
        ("$v.x:int", "3x", ValueError),
        ("$v.x:int", [1], ValueError),
        ("$v.x:int", float("nan"), ValueError),
    ],
)
def test_a_scalar_member_slot_renders_its_form(slot: str, member: object, rendered: object) -> None:
    """``int`` takes a whole number (or its digit text) and nothing else; ``str`` spells a
    bool as its JSON text; a non-finite number is no switch."""
    if rendered is ValueError:
        with pytest.raises(ValueError, match=r"\$v\.x"):
            model_settings.object_slot(slot, {"x": member})
    else:
        assert model_settings.object_slot(slot, {"x": member}) == rendered


def test_an_object_slot_renders_a_copy() -> None:
    """Changing the rendered body leaves the caller's object as it was."""
    value = {"schedule": [{"week": 1}]}
    rendered = model_settings.object_slot("$v:json", value)
    rendered["schedule"][0]["week"] = 2
    assert value == {"schedule": [{"week": 1}]}


def test_an_int_slot_sends_a_digit_text_as_its_number() -> None:
    """An open value given as a digit text goes out as the int, as given as a number."""
    entry = {
        "kind": "other",
        "access": "rw",
        "section": "picture",
        "role": "setting",
        "read": None,
        "write": {"cmd": 1350, "subCmd": 1, "params": {"v": "$v:int"}},
    }
    setting = model_settings._build("T0000", "x", entry)
    for value in ("7", 7, 7.0):
        assert setting.encode(value, CHILD).params == {"v": 7}
    with pytest.raises(ValueError, match="invalid literal"):
        setting.encode("seven", CHILD)


@pytest.mark.parametrize(
    ("code", "key", "context"),
    [
        ("T8010", "alarm_tones_mode", ALONE),
        ("T84A1", "light_daily_lighting", ALONE),
    ],
)
def test_a_bundled_int_slot_sends_a_read_back_text_as_its_number(
    code: str, key: str, context: WriteContext
) -> None:
    """A value read back as text ("1") is written as the int the handler sends."""
    setting = settings_of(code)[key]
    assert setting.encode("1", context) == setting.encode(1, context)


def test_an_int_slot_refuses_an_object() -> None:
    entry = {
        "kind": "object",
        "access": "rw",
        "control": "object",
        "section": "picture",
        "role": "setting",
        "structured": True,
        "read": None,
        "write": {"cmd": 1350, "subCmd": 1, "params": {"v": "$v:int"}},
    }
    with pytest.raises(ValueError, match="non-number"):
        model_settings._build("T0000", "x", entry).encode({"enable": 1}, CHILD)


def test_an_rw_object_setting_needs_the_object_control() -> None:
    entry = {
        "kind": "object",
        "access": "rw",
        "control": "text",
        "section": "picture",
        "role": "setting",
        "structured": True,
        "read": None,
        "write": {"cmd": 1350, "subCmd": 1, "params": "$v:json"},
    }
    with pytest.raises(ValueError, match="control 'text' for kind object"):
        model_settings._build("T0000", "x", entry)


def test_an_object_setting_file_must_mark_it_structured() -> None:
    entry = {
        "kind": "object",
        "access": "ro",
        "section": "picture",
        "role": "setting",
        "read": {"param": 1422, "map": None},
    }
    with pytest.raises(ValueError, match="object setting without structured"):
        model_settings._build("T0000", "x", entry)
    with pytest.raises(ValueError, match="object setting without structured"):
        model_settings._build("T0000", "x", {**entry, "structured": False})
    assert model_settings._build("T0000", "x", {**entry, "structured": True}).structured


@pytest.mark.parametrize(
    ("params", "refusal"),
    [
        ("$v:json", None),
        ("$v:b64json", "scalar body on a non-ECB command"),
        ("$v.schedule:json", "scalar body on a non-ECB command"),
        ("$v.enable:json", "scalar body on a non-ECB command"),
    ],
)
def test_only_the_whole_object_is_a_body_of_its_own(params: str, refusal: str | None) -> None:
    """A member or the base64 form as the whole body would send no object: refused."""
    template = {"cmd": 1350, "subCmd": 1422, "params": params}
    assert model_settings._refusal(template) == refusal


@pytest.mark.parametrize(
    "recipe",
    [
        {"cmd": 1350, "subCmd": 1422, "params": [1]},
        {"cmd": 1700, "subCmd": 6085, "params": "text"},
        {"cmd": 1404, "params": 1},
        {"cmd": 1214, "subCmd": 5, "params": 2},
    ],
    ids=["sub-1350-list", "recipe-1700-text", "direct-int", "ecb-with-sub"],
)
def test_a_body_that_renders_to_no_object_is_refused_at_encode(recipe: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="not an object"):
        model_settings._classify({}, recipe)


def test_an_empty_object_is_refused() -> None:
    setting = _object_setting()
    empty: object
    for empty in ({}, "{}", " {} "):
        with pytest.raises(ValueError, match="empty object"):
            setting.validate(empty)


def test_an_object_nested_deeper_than_the_limit_is_refused() -> None:
    def nested(levels: int) -> dict[str, object]:
        value: dict[str, object] = {"enable": 1}
        for _ in range(levels - 1):
            value = {"a": value}
        return value

    setting = _object_setting()
    assert setting.validate(nested(32)) == nested(32)
    assert setting.validate({"l": [nested(30)]}) == {"l": [nested(30)]}  # a list is a level
    with pytest.raises(ValueError, match="deeper than 32"):
        setting.validate(nested(33))
    with pytest.raises(ValueError, match="deeper than 32"):
        setting.validate({"l": [nested(31)]})


def test_a_value_that_contains_itself_is_refused() -> None:
    looped: dict[str, object] = {"enable": 1}
    looped["self"] = looped
    listed: list[object] = []
    listed.append(listed)
    for value in (looped, {"schedule": listed}):
        with pytest.raises(ValueError, match="light_setting: nested deeper"):
            _object_setting().validate(value)


def test_an_object_text_nested_past_the_parse_limit_is_refused() -> None:
    """The nesting bound holds before parsing, whatever the interpreter's recursion limit."""
    deep = '{"a":' * 65 + "1" + "}" * 65
    setting = _object_setting()
    with pytest.raises(ValueError, match="light_setting: expected a JSON object"):
        setting.validate(deep)
    assert model_settings.decode_object(deep) is None
    assert model_settings.decode_object(base64.b64encode(deep.encode()).decode()) is None
    report = '{"mode_0":{"quality":3},"x":' + "[" * 64 + "]" * 64 + "}"
    shallow = '{"mode_0":{"quality":3},"x":' + "[" * 63 + "]" * 63 + "}"
    assert (
        model_settings._view_quality(base64.b64encode(shallow.encode()).decode(), None, {}) == "3"
    )
    assert (
        model_settings._view_quality(base64.b64encode(report.encode()).decode(), None, {}) is None
    )


def test_a_very_deep_object_text_is_refused_on_write_and_unread_on_read() -> None:
    deep = '{"a":' * 100_000 + "1" + "}" * 100_000
    setting = _object_setting()
    with pytest.raises(ValueError, match="light_setting: expected a JSON object"):
        setting.validate(deep)
    assert setting.decode(deep) is None
    assert setting.decode(base64.b64encode(deep.encode()).decode()) is None
    assert model_settings.decode_object(deep) is None


_SMOKE_MEMBERS = [
    "alarm",
    "localTesting",
    "remotingTesting",
    "battery",
    "trouble",
    "muting",
    "endoflife",
    "highAlarm",
]


@pytest.mark.parametrize("code", ["T90S0", "T8931"])
def test_a_smoke_sensors_status_is_the_flags_of_its_smoke_parameter(code: str) -> None:
    """The smoke status is the mask its handler builds the app's card status from: one
    member per bit of parameter 1823, read-only, unreported reads None."""
    s = _setting(code, "sensor_smoke_status")
    assert (s.kind, s.writable, s.read_param) == (SettingKind.FLAGS, False, 1823)
    assert dict(s.flags) == {m: 1 << k for k, m in enumerate(_SMOKE_MEMBERS)}
    assert s.flag_values(s.decode("3")) == {m: m in {"alarm", "localTesting"} for m in s.flags}
    assert s.decode(None) is None


@pytest.mark.parametrize("code", ["T90S0", "T8931"])
@pytest.mark.parametrize(
    ("raw", "smoke"), [("1", True), ("128", True), ("0", False), ("2", False), (None, None)]
)
def test_a_smoke_sensors_smoke_is_its_alarm_or_high_alarm(
    code: str, raw: str | None, smoke: bool | None
) -> None:
    s = _setting(code, "sensor_smoke_status")
    assert {k for k, m in s.flag_meanings.items() if m is SettingMeaning.SMOKE} == {
        "alarm",
        "highAlarm",
    }
    assert s.meaning_on(s.decode(raw), SettingMeaning.SMOKE) is smoke
