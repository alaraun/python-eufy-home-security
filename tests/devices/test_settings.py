from __future__ import annotations

import base64
import json
from dataclasses import replace
from types import MappingProxyType

import pytest

from eufy_home_security import devices
from eufy_home_security.devices import settings
from eufy_home_security.devices._device_alarm_data import DEVICE_ALARMS
from eufy_home_security.devices.app_models import (
    APP_MODE_EDITOR_SERIALS,
    APP_MODE_EDITOR_TYPES,
)
from eufy_home_security.devices.device_alarm import device_alarms
from eufy_home_security.devices.recipes import ConnectType
from eufy_home_security.devices.settings import (
    CAMERA_TYPE_ACTIONS,
    DOORBELL_TYPE_ACTIONS,
    DUAL_VIEW,
    MODE_ACTION_ALARM_AFFECTING,
    MODE_ACTION_FLAGS,
    MODE_ACTION_LABELS,
    MODE_TABLE_SETTINGS,
    MOTION_SENSOR_DEVICE_TYPES,
    SCOPE_DEFAULT_CHANNEL,
    Scope,
    SettingKind,
    SettingUnit,
    mode_action_flags,
    mode_action_key,
    mode_action_label,
    mode_delay_key,
    mode_table_setting,
    report_value,
    scope_for_kind,
)
from eufy_home_security.devices.types import MODELS, DeviceKind
from eufy_home_security.exceptions import UnsupportedError
from eufy_home_security.models import GuardMode
from eufy_home_security.p2p.mode_actions import (
    ACTION_FLAGS,
    FIELD_PARAMS,
    MODE_ACTION_CLEARS,
    MODE_ACTION_INVERTED,
    MODE_DELAY_CHOICES,
    MODE_TABLE_MODES,
    MODE_TABLE_PARAMS,
    ModeTableField,
    mode_action_on,
)

MODES = ("home", "away", "custom_1", "custom_2", "custom_3")
DELAY_KEYS = {f"{kind}_delay_{mode}" for kind in ("alarm", "leaving") for mode in MODES}
ACTION_KEYS = {
    f"{kind}_action_{mode}" for kind in ("camera", "doorbell", "sensor") for mode in MODES
}


def test_the_mode_table_settings_are_every_mode_table_param() -> None:
    """Ten delays per sub-device, and one action mask per mode for each kind with named
    action bits; each read back from its own parameter."""
    table = {s.key: s for s in MODE_TABLE_SETTINGS}
    assert len(table) == len(MODE_TABLE_SETTINGS)
    assert set(table) == DELAY_KEYS | ACTION_KEYS
    assert {s.command_id for s in table.values()} == set(MODE_TABLE_PARAMS)
    for key, setting in table.items():
        mode, table_field = MODE_TABLE_PARAMS[setting.command_id]
        assert setting.read_param == setting.command_id, key
        if table_field is ModeTableField.ACTION:
            assert key == mode_action_key(mode, setting.scope)
            assert setting.flags == MODE_ACTION_FLAGS[setting.scope]
            assert setting.kind is SettingKind.FLAGS
            assert setting.unit is SettingUnit.NONE
        else:
            assert key == mode_delay_key(table_field, mode)
            assert setting.scope is Scope.SUB_DEVICE
            assert setting.kind is SettingKind.NUMBER
            assert (setting.value_range, setting.unit) == ((0, 300), SettingUnit.SECONDS)
            assert setting.values == MODE_DELAY_CHOICES == (0, 15, 30, 45, 60, 180, 300)


def test_mode_table_names() -> None:
    assert mode_table_setting("alarm_delay_custom_1").name == "Alarm delay (Custom 1)"
    assert mode_table_setting("leaving_delay_away").name == "Leaving delay (Away)"
    assert mode_table_setting("camera_action_away").name == "Camera actions (Away)"
    assert mode_table_setting("sensor_action_home").name == "Sensor actions (Home)"
    assert mode_table_setting("doorbell_action_away").name == "Doorbell actions (Away)"


def test_action_flags_per_kind_are_the_apk_bits() -> None:
    assert dict(MODE_ACTION_FLAGS[Scope.CAMERA]) == {
        "record": 1,
        "camera_siren": 2,
        "station_alarm": 4,
        "notification": 8,
        "report_monitor_center": 64,
        "light_alarm": 128,
    }
    assert MODE_ACTION_FLAGS[Scope.DOORBELL] == MODE_ACTION_FLAGS[Scope.CAMERA]
    assert dict(MODE_ACTION_FLAGS[Scope.SENSOR]) == {
        "station_alarm": 4,
        "notification": 8,
        "motion_sensor_respond": 32,
        "report_monitor_center": 64,
    }
    assert all(ACTION_FLAGS[n] == b for f in MODE_ACTION_FLAGS.values() for n, b in f.items())
    away = mode_table_setting("camera_action_away")
    # 143, a mask a station reported: record, camera siren, HomeBase alarm, notification, light.
    assert away.decode_flags(143) == (
        frozenset({"record", "camera_siren", "station_alarm", "notification", "light_alarm"}),
        0,
    )
    assert away.with_flag(143, "camera_siren", False) == 141
    assert mode_table_setting("sensor_action_away").decode_flags(40) == (
        frozenset({"notification"}),
        0,
    )


def test_mode_keys() -> None:
    assert mode_action_key(GuardMode.CUSTOM_2, Scope.SENSOR) == "sensor_action_custom_2"
    assert mode_delay_key(ModeTableField.LEAVING_DELAY, GuardMode.AWAY) == "leaving_delay_away"
    assert (
        mode_table_setting("leaving_delay_away").command_id
        == FIELD_PARAMS[ModeTableField.LEAVING_DELAY][GuardMode.AWAY]
    )
    with pytest.raises(UnsupportedError, match="no per-device actions"):
        mode_action_key(GuardMode.OFF, Scope.CAMERA)
    with pytest.raises(UnsupportedError, match="no catalogued per-mode actions"):
        mode_action_key(GuardMode.AWAY, Scope.SUB_DEVICE)
    with pytest.raises(UnsupportedError, match="no action delay"):
        mode_delay_key(ModeTableField.ACTION, GuardMode.AWAY)
    assert len(MODE_TABLE_MODES) == 5


def test_delay_scopes_follow_the_parameter_dump() -> None:
    """The ten per-mode alarm/leaving delays sit on every sub-device block, never the
    station's."""
    delays = {s.command_id: s for s in MODE_TABLE_SETTINGS if s.key in DELAY_KEYS}
    assert sorted(delays) == list(range(1166, 1176))
    for setting in delays.values():
        assert setting.applies_to(Scope.CAMERA)
        assert setting.applies_to(Scope.SENSOR)
        assert not setting.applies_to(Scope.STATION)


def test_an_action_mask_applies_to_its_own_scope() -> None:
    camera = mode_table_setting("camera_action_home")
    assert camera.applies_to(Scope.CAMERA)
    assert not camera.applies_to(Scope.SENSOR)
    assert not camera.applies_to(Scope.STATION)


def test_decode() -> None:
    delay = mode_table_setting("alarm_delay_home")
    assert delay.decode("60") == 60
    assert delay.decode("n/a") == "n/a"


def test_scope_default_channel() -> None:
    assert SCOPE_DEFAULT_CHANNEL == {
        Scope.STATION: 255,
        Scope.CAMERA: 0,
        Scope.SENSOR: 0,
        Scope.DOORBELL: 0,
        Scope.SUB_DEVICE: 0,
    }


@pytest.mark.parametrize(
    ("device_type", "respond"), [(10, True), (127, True), (None, True), (2, False)]
)
def test_only_a_motion_sensor_s_actions_name_respond(
    device_type: int | None, respond: bool
) -> None:
    flags = mode_action_flags(Scope.SENSOR, device_type)
    assert ("motion_sensor_respond" in flags) is respond
    assert {"notification", "station_alarm", "report_monitor_center"} <= set(flags)
    action = mode_table_setting("sensor_action_away").for_device_type(device_type)
    assert action.flags == flags
    camera = mode_table_setting("camera_action_away")
    assert camera.for_device_type(2) is camera
    assert mode_action_flags(Scope.CAMERA, 2) == MODE_ACTION_FLAGS[Scope.CAMERA]
    assert dict(mode_action_flags(Scope.SUB_DEVICE)) == {}


@pytest.mark.parametrize("scope", [Scope.CAMERA, Scope.DOORBELL])
@pytest.mark.parametrize("device_type", [None, 1, 5, 19, 30, 48, 91])
def test_a_device_that_is_its_own_station_names_record_and_notification_only(
    scope: Scope, device_type: int | None
) -> None:
    serial = "T8400P2000067890"
    flags = mode_action_flags(scope, device_type, serial=serial, own_station=True)
    assert dict(flags) == {"record": 1, "notification": 8}
    action = mode_table_setting(f"{scope}_action_home").for_device_type(
        device_type, serial=serial, own_station=True
    )
    assert action.flags == flags
    assert action.decode_flags(0b1_1111_1111) == (
        frozenset({"record", "notification"}),
        0b1_1111_0110,
    )
    for paired_only in ("camera_siren", "station_alarm", "light_alarm", "report_monitor_center"):
        with pytest.raises(UnsupportedError, match=r"known flags: record, notification$"):
            action.with_flag(0, paired_only, True)


def test_no_other_kind_has_actions_as_its_own_station() -> None:
    for scope in set(Scope) - {Scope.CAMERA, Scope.DOORBELL}:
        assert dict(mode_action_flags(scope, own_station=True)) == {}


def test_the_own_station_input_is_off_by_default() -> None:
    for scope in Scope:
        for device_type in (None, 2, 5, 10, 30):
            assert mode_action_flags(scope, device_type, own_station=False) == mode_action_flags(
                scope, device_type
            )


_FULL_CAMERA = [
    "record",
    "camera_siren",
    "station_alarm",
    "notification",
    "report_monitor_center",
    "light_alarm",
]
_UNLIT_CAMERA = _FULL_CAMERA[:-1]


@pytest.mark.parametrize(
    ("device_type", "flags"),
    [
        *((t, _UNLIT_CAMERA) for t in (1, 8, 9, 14, 15)),
        *((t, _FULL_CAMERA) for t in (19, 23, 24, 26, 49, 301, 302, 303, 311)),
        # without a serial, a type unknown or one the type list does not name: every flag
        (None, _FULL_CAMERA),
        (2, _FULL_CAMERA),
        (32, _FULL_CAMERA),
    ],
)
def test_a_camera_s_light_alarm_follows_its_cloud_type(
    device_type: int | None, flags: list[str]
) -> None:
    assert list(mode_action_flags(Scope.CAMERA, device_type)) == flags
    action = mode_table_setting("camera_action_home").for_device_type(device_type)
    assert list(action.flags or {}) == flags
    assert dict(mode_action_flags(Scope.SUB_DEVICE, device_type)) == {}


def _serial(prefix: str, rest: str = "P2000067890") -> str:
    """A synthetic serial of ``prefix``."""
    return prefix + rest


@pytest.mark.parametrize(
    ("serial", "device_type", "flags"),
    [
        # indoor cameras: the light only on those the editor's light condition names
        (_serial("T8400"), 30, _UNLIT_CAMERA),
        (_serial("T8417"), 105, _FULL_CAMERA),
        (_serial("T817L"), None, _FULL_CAMERA),
        # solo cameras
        (_serial("T8130"), 32, _UNLIT_CAMERA),
        (_serial("T8170"), 48, _FULL_CAMERA),
        (_serial("T8423"), 38, _UNLIT_CAMERA),  # a floodlight the solo condition takes first
        # the serial's seventh character picks the variant
        (_serial("T8110", "P5000067890"), 10035, _UNLIT_CAMERA),
        (_serial("T8110", "P2000067890"), 10035, _FULL_CAMERA),
        (_serial("T8110", "P200006789"), 10035, _UNLIT_CAMERA),  # shorter than 16
        (_serial("T814X", "P6000067890"), 10037, _UNLIT_CAMERA),
        (_serial("T814X", "P9000067890"), 10037, _FULL_CAMERA),
        (_serial("T814X", "P2000067890"), 10037, _FULL_CAMERA),
        # floodlights
        (_serial("T8422"), 37, _UNLIT_CAMERA),
        (_serial("T8425"), 47, _FULL_CAMERA),
        (_serial("T8L60"), None, _FULL_CAMERA),  # the floodlight condition takes it first
        # the delivery box, wall lights
        (_serial("T8790"), None, _UNLIT_CAMERA),
        (_serial("T86C1"), 298, _FULL_CAMERA),
        (_serial("T81A0"), 10005, _UNLIT_CAMERA),
        (_serial("T84A1"), 151, _UNLIT_CAMERA),
        # a catalogued camera no condition names: none, as the editor's last branch
        (_serial("T8352"), None, _UNLIT_CAMERA),
        # a product the generated app data does not know: every flag
        (_serial("T8999"), None, _FULL_CAMERA),
        (_serial("T8999"), 2, _UNLIT_CAMERA),  # a sensor's type decides first
        # an empty or blank serial is none: every flag, no sensor row either
        ("", None, _FULL_CAMERA),
        ("  ", None, _FULL_CAMERA),
        ("  ", 2, _FULL_CAMERA),
        # the type list decides first
        (_serial("T8417"), 8, _UNLIT_CAMERA),
        (_serial("T8400"), 19, _FULL_CAMERA),
        # a sensor's or a doorbell's type comes before every serial condition
        *((_serial("T8170"), t, _UNLIT_CAMERA) for t in (2, 5, 7, 10, 16, 20, 22, 91, 93)),
        *((_serial("T8170"), t, _UNLIT_CAMERA) for t in (94, 95, 96, 126, 127)),
        # serials are read as the cloud lists them, in any case
        (" t8417p2000067890 ", None, _FULL_CAMERA),
        (" t8400p2000067890 ", None, _UNLIT_CAMERA),
    ],
)
def test_with_its_serial_a_camera_s_light_alarm_follows_the_mode_editor(
    serial: str, device_type: int | None, flags: list[str]
) -> None:
    assert list(mode_action_flags(Scope.CAMERA, device_type, serial=serial)) == flags
    action = mode_table_setting("camera_action_away").for_device_type(device_type, serial=serial)
    assert list(action.flags or {}) == flags


def test_a_serial_changes_only_a_camera_s_flags() -> None:
    serial = _serial("T8400")
    for scope in Scope:
        if scope is not Scope.CAMERA:
            assert mode_action_flags(scope, 30, serial=serial) == mode_action_flags(scope, 30)


_LIT = "T9001P2000067890"
#: The mode editor's sensor and doorbell rows: by type, by serial or by both.
_SENSOR_ROLES = (
    "sensor_motion",
    "sensor_water_glass",
    "sensor_smoke",
    "sensor_entry",
    "sensor_panic_keyfob",
    "doorbell",
    "doorbell_battery",
    "doorbell_solo",
)
_ROLES = (
    *_SENSOR_ROLES,
    "indoor",
    "indoor_light",
    "solo",
    "solo_light",
    "floodlight",
    "floodlight_light",
    "delivery_box",
    "wall_light",
    "wall_light_excluded",
    "wall_light_light",
)


@pytest.mark.parametrize(
    ("roles", "lit"),
    [
        *(({sensor, "indoor", "indoor_light"}, False) for sensor in _SENSOR_ROLES),
        ({"indoor", "solo", "solo_light"}, False),
        ({"indoor", "indoor_light", "solo"}, True),
        ({"solo", "floodlight", "floodlight_light"}, False),
        ({"solo", "solo_light", "floodlight"}, True),
        ({"floodlight", "delivery_box", "wall_light", "wall_light_light"}, False),
        ({"floodlight", "floodlight_light", "delivery_box"}, True),
        ({"delivery_box", "wall_light", "wall_light_light"}, False),
        ({"wall_light", "wall_light_excluded", "wall_light_light"}, False),
        ({"wall_light", "wall_light_light"}, True),
        ({"wall_light"}, False),
        # a light condition counts only within its own branch
        *(({role}, False) for role in _ROLES if role.endswith("_light")),
    ],
)
def test_the_mode_editor_s_first_matching_condition_decides(
    monkeypatch: pytest.MonkeyPatch, roles: set[str], lit: bool
) -> None:
    table = {role: ((_LIT[:5], 0, ()),) if role in roles else () for role in _ROLES}
    monkeypatch.setattr(settings, "_MODE_EDITOR_SERIALS", table)
    monkeypatch.setattr(settings, "_APP_PREFIXES", frozenset({_LIT[:5]}))
    flags = mode_action_flags(Scope.CAMERA, None, serial=_LIT)
    assert ("light_alarm" in flags) is lit


@pytest.mark.parametrize(
    ("clause", "serial", "fits"),
    [
        (("T9001", 0, ()), "T9001", True),
        (("T9001", 0, ()), "T9002P2000067890", False),
        (("T9001", 16, ()), "T9001P2000067890", True),
        (("T9001", 16, ()), "T9001P200006789", False),
        (("T9001", 0, ((6, "5", True),)), "T9001P5", True),
        (("T9001", 0, ((6, "5", True),)), "T9001P4", False),
        (("T9001", 0, ((6, "5", True),)), "T9001P", False),
        (("T9001", 0, ((6, "5", False),)), "T9001P4", True),
        (("T9001", 0, ((6, "5", False),)), "T9001P5", False),
        (("T9001", 0, ((6, "5", False),)), "T9001P", True),  # too short: not a '5'
        (("T9001", 0, ((6, "5", True), (7, "0", True))), "T9001P50", True),
        (("T9001", 0, ((6, "5", True), (7, "0", True))), "T9001P51", False),
    ],
)
def test_a_serial_fits_a_clause_by_prefix_length_and_characters(
    monkeypatch: pytest.MonkeyPatch,
    clause: tuple[str, int, tuple[tuple[int, str, bool], ...]],
    serial: str,
    fits: bool,
) -> None:
    table: dict[str, tuple[tuple[str, int, tuple[tuple[int, str, bool], ...]], ...]]
    table = dict.fromkeys(_ROLES, ())
    table.update(wall_light=(("T9001", 0, ()),), wall_light_light=(clause,))
    monkeypatch.setattr(settings, "_MODE_EDITOR_SERIALS", table)
    monkeypatch.setattr(settings, "_APP_PREFIXES", frozenset({"T9001", "T9002"}))
    assert ("light_alarm" in mode_action_flags(Scope.CAMERA, None, serial=serial)) is fits


@pytest.mark.parametrize("role", _SENSOR_ROLES)
def test_a_camera_of_a_sensor_or_doorbell_row_s_type_has_no_light_alarm(
    monkeypatch: pytest.MonkeyPatch, role: str
) -> None:
    lit = ((_LIT[:5], 0, ()),)
    table = {role: lit if role in ("indoor", "indoor_light") else () for role in _ROLES}
    monkeypatch.setattr(settings, "_MODE_EDITOR_SERIALS", table)
    monkeypatch.setattr(settings, "_MODE_EDITOR_TYPES", {role: frozenset({9001})})
    monkeypatch.setattr(settings, "_APP_PREFIXES", frozenset({_LIT[:5]}))
    assert "light_alarm" not in mode_action_flags(Scope.CAMERA, 9001, serial=_LIT)
    assert "light_alarm" in mode_action_flags(Scope.CAMERA, 9002, serial=_LIT)


def test_the_generated_data_gives_every_mode_editor_role_the_library_reads() -> None:
    assert set(APP_MODE_EDITOR_SERIALS) | set(APP_MODE_EDITOR_TYPES) == set(_ROLES)


def test_every_product_a_mode_editor_condition_names_is_in_the_app_data() -> None:
    """The unknown-product rule never shadows a condition of the mode editor."""
    named = {clause[0] for clauses in APP_MODE_EDITOR_SERIALS.values() for clause in clauses}
    assert named <= settings._APP_PREFIXES


def test_the_mode_editor_s_sensor_and_doorbell_types_are_the_library_s() -> None:
    """The types the mode editor gives a motion sensor's or a doorbell's row are those the
    library reads such a device by."""
    assert APP_MODE_EDITOR_TYPES["sensor_motion"] == MOTION_SENSOR_DEVICE_TYPES
    doorbells = ("doorbell", "doorbell_battery", "doorbell_solo")
    assert frozenset().union(*(APP_MODE_EDITOR_TYPES[r] for r in doorbells)) == set(
        DOORBELL_TYPE_ACTIONS
    )


def test_a_camera_without_the_light_alarm_keeps_its_bit_on_a_write() -> None:
    """A camera of a type without the light alarm (eufyCam 2C, type 8) refuses the flag
    and reads bit 128 as an unnamed bit, which a write of another flag keeps."""
    action = mode_table_setting("camera_action_home").for_device_type(8)
    assert action.decode_flags(137) == (frozenset({"record", "notification"}), 128)
    assert action.decode_flags(-119) == (frozenset({"record", "notification"}), 128)
    assert action.with_flag(137, "notification", False) == 129
    assert action.with_flags(-119, {"record": False, "notification": False}) == 128
    with pytest.raises(
        UnsupportedError,
        match=r"'light_alarm' is not a flag of camera_action_home; known flags: record, "
        r"camera_siren, station_alarm, notification, report_monitor_center$",
    ):
        action.with_flag(137, "light_alarm", False)


_DEFAULT_DOORBELL = ["station_alarm", "notification", "report_monitor_center"]
_FULL_DOORBELL = [
    "record",
    "camera_siren",
    "station_alarm",
    "notification",
    "report_monitor_center",
    "light_alarm",
]


@pytest.mark.parametrize(
    ("device_type", "flags"),
    [
        (5, ["record", "notification", "report_monitor_center"]),
        (93, ["record", "notification", "report_monitor_center"]),
        *(
            (t, ["record", "station_alarm", "notification", "report_monitor_center"])
            for t in (7, 16, 91, 94, 95, 96)
        ),
        (312, _FULL_DOORBELL),  # its product has a siren and light of its own
        (97, _FULL_DOORBELL),
        # type unknown, or one no list names: the app's default for an unlisted device
        (None, _DEFAULT_DOORBELL),
        (1, _DEFAULT_DOORBELL),
        (98, _DEFAULT_DOORBELL),
    ],
)
def test_a_doorbell_s_actions_follow_its_cloud_type(
    device_type: int | None, flags: list[str]
) -> None:
    assert list(mode_action_flags(Scope.DOORBELL, device_type)) == flags
    action = mode_table_setting("doorbell_action_home").for_device_type(device_type)
    assert list(action.flags or {}) == flags


def test_an_untabled_doorbell_type_has_the_whole_row_iff_it_has_its_own_alarm() -> None:
    """Decided from the generated device-alarm data, per catalogued doorbell."""
    assert {
        model.cloud_device_type
        for model in MODELS.values()
        if model.kind is DeviceKind.DOORBELL
        and model.cloud_device_type is not None
        and device_alarms(model.model, ConnectType.HB3) is not None
    } == settings._DEVICE_ALARM_DOORBELL_TYPES
    seen = set()
    for model in MODELS.values():
        device_type = model.cloud_device_type
        if model.kind is not DeviceKind.DOORBELL or device_type is None:
            continue
        if device_type in DOORBELL_TYPE_ACTIONS:
            continue
        seen.add(model.model)
        full = device_alarms(model.model, ConnectType.HB3) is not None
        assert list(mode_action_flags(Scope.DOORBELL, device_type)) == (
            _FULL_DOORBELL if full else _DEFAULT_DOORBELL
        )
    assert seen


def test_an_alarm_only_without_a_station_is_no_alarm_behind_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    single = DEVICE_ALARMS["T8217"][0]
    assert single[0] == ("SINGLE",)
    monkeypatch.setitem(DEVICE_ALARMS, "T0001", [single])
    assert not settings._alarm_behind_station("T0001")
    assert settings._alarm_behind_station("t8217")
    assert not settings._alarm_behind_station("T0002")  # no alarm of its own


def test_a_doorbell_refuses_an_action_its_type_does_not_have() -> None:
    action = mode_table_setting("doorbell_action_away").for_device_type(93)
    assert action.with_flag(0, "record", True) == 1
    assert action.decode_flags(4 | 8) == (frozenset({"notification"}), 4)
    with pytest.raises(UnsupportedError, match="known flags: record, notification"):
        action.with_flag(0, "station_alarm", True)


def test_the_type_rules_are_exported() -> None:
    assert devices.CAMERA_TYPE_ACTIONS is CAMERA_TYPE_ACTIONS
    assert {t for t, names in CAMERA_TYPE_ACTIONS.items() if "light_alarm" in names} == {
        19,
        23,
        24,
        26,
        49,
        301,
        302,
        303,
        311,
    }
    assert devices.DOORBELL_TYPE_ACTIONS is DOORBELL_TYPE_ACTIONS
    assert {"notification", "station_alarm"} == devices.DOORBELL_DEFAULT_ACTIONS


def test_a_mask_without_named_actions_says_so() -> None:
    action = replace(mode_table_setting("doorbell_action_away"), flags=MappingProxyType({}))
    with pytest.raises(UnsupportedError, match=r"record'.*; no catalogued actions$"):
        action.with_flag(0, "record", True)


def test_with_flag_keeps_every_other_bit() -> None:
    action = mode_table_setting("camera_action_away")
    assert action.with_flag(0x300, "notification", True) == 0x308
    assert action.with_flag(0x30F, "record", False) == 0x30E
    assert action.with_flag(0x301, "record", True) == 0x301
    assert action.decode_flags(0x309) == (frozenset({"record", "notification"}), 0x300)


def test_motion_sensor_respond_is_on_while_its_bit_is_clear() -> None:
    """The app's "React to motion" is ticked while bit 32 is clear."""
    assert {"motion_sensor_respond"} == MODE_ACTION_INVERTED
    assert mode_action_on("motion_sensor_respond", 8)
    assert not mode_action_on("motion_sensor_respond", 40)
    assert mode_action_on("notification", 40)
    sensor = mode_table_setting("sensor_action_away").for_device_type(10)
    assert sensor.decode_flags(0) == (frozenset({"motion_sensor_respond"}), 0)
    assert sensor.decode_flags(32) == (frozenset(), 0)
    assert sensor.with_flag(8, "motion_sensor_respond", False) == 40
    assert sensor.with_flag(40, "motion_sensor_respond", True) == 8
    assert mode_action_label("motion_sensor_respond") == "React to motion"


def test_ignoring_motion_also_clears_notification_and_homebase_alarm() -> None:
    assert {"motion_sensor_respond": {"notification", "station_alarm"}} == MODE_ACTION_CLEARS
    sensor = mode_table_setting("sensor_action_away").for_device_type(10)
    assert sensor.with_flags(76, {"motion_sensor_respond": False}) == 96
    assert sensor.with_flags(96, {"motion_sensor_respond": True}) == 64  # restores nothing
    assert sensor.with_flags(12, {"notification": False}) == 4  # only the coupled flag clears
    with pytest.raises(ValueError, match="station_alarm cannot be turned on"):
        sensor.with_flags(0, {"motion_sensor_respond": False, "station_alarm": True})
    door = mode_table_setting("sensor_action_away").for_device_type(2)
    assert door.with_flags(12, {"station_alarm": False}) == 8


def test_flags_refuse_unknown_names_other_kinds_and_negatives() -> None:
    action = mode_table_setting("camera_action_away")
    delay = mode_table_setting("alarm_delay_home")
    with pytest.raises(UnsupportedError, match="known flags: record, camera_siren"):
        action.with_flag(1, "motion_sensor_respond", True)
    with pytest.raises(UnsupportedError, match="not a bitmask of flags"):
        delay.decode_flags(1)
    with pytest.raises(UnsupportedError, match="not a bitmask of flags"):
        delay.with_flag(1, "record", True)
    with pytest.raises(ValueError, match="-129 is not a bitmask"):
        action.decode_flags(-129)
    with pytest.raises(ValueError, match="'-1' is not a bitmask"):
        action.decode_flags("-1")
    with pytest.raises(ValueError, match="'x' is not a bitmask"):
        action.decode_flags("x")
    with pytest.raises(ValueError, match="-129 is not a bitmask"):
        action.with_flag(-129, "record", True)
    with pytest.raises(ValueError, match="-1 is not a bitmask"):
        action.with_flag(-1, "record", True)
    with pytest.raises(ValueError, match="-129 is not a bitmask"):
        action.with_flags(-129, {"record": True})


def test_an_action_reported_as_a_signed_byte_reads_as_that_byte() -> None:
    """-119 is 137 (record, notification, light alarm) read as a signed byte; a change
    writes the unsigned mask."""
    home = mode_table_setting("camera_action_home")
    lit = (frozenset({"record", "notification", "light_alarm"}), 0)
    assert home.decode_flags(-119) == lit
    assert home.decode_flags("-119") == lit
    assert home.with_flag(-119, "light_alarm", False) == 9
    assert home.with_flags(-119, {"notification": False}) == 129


def test_every_action_flag_has_a_sentence_case_label() -> None:
    assert MODE_ACTION_LABELS.keys() == ACTION_FLAGS.keys()
    assert len(set(MODE_ACTION_LABELS.values())) == len(MODE_ACTION_LABELS)
    for label in MODE_ACTION_LABELS.values():
        assert label[0].isupper()
        rest = label.replace("HomeBase", "homebase")[1:]  # the product name keeps its case
        assert rest == rest.lower()
    assert mode_action_label("camera_siren") == "Camera alarm"
    assert mode_action_label("station_alarm") == "HomeBase alarm"
    with pytest.raises(UnsupportedError, match="unknown action flag 'siren'; known: record"):
        mode_action_label("siren")


def test_the_sounding_flags_and_their_clearer_are_alarm_affecting() -> None:
    assert {"camera_siren", "station_alarm", "light_alarm", "motion_sensor_respond"} == (
        MODE_ACTION_ALARM_AFFECTING
    )


def test_scope_for_kind() -> None:
    assert scope_for_kind(DeviceKind.STATION) is Scope.STATION
    assert scope_for_kind(DeviceKind.CAMERA) is Scope.CAMERA
    assert scope_for_kind(DeviceKind.SENSOR) is Scope.SENSOR
    assert scope_for_kind(DeviceKind.DOORBELL) is Scope.DOORBELL
    # Only known to be some sub-device: just the settings every sub-device carries.
    assert scope_for_kind(DeviceKind.KEYPAD) is Scope.SUB_DEVICE
    assert scope_for_kind(None) is Scope.SUB_DEVICE
    assert mode_table_setting("alarm_delay_home").applies_to(scope_for_kind(None))
    assert not mode_table_setting("camera_action_home").applies_to(scope_for_kind(None))


def _per_view(single: object, dual: object) -> str:
    report = {"mode_0": {"quality": single}, "mode_1": {"quality": dual}, "cur_mode": 0}
    return base64.b64encode(json.dumps(report).encode()).decode().rstrip("=")


@pytest.mark.parametrize(
    ("raw", "view_mode", "value"),
    [
        (None, None, None),
        ("42", None, 42),
        ("-1", None, -1),
        (_per_view(3, 5), None, 3),
        (_per_view(3, 5), "0", 3),
        (_per_view(3, 5), str(DUAL_VIEW), 5),
        (_per_view("4", 5), "x", 4),
        (_per_view(True, 5), None, None),
        (_per_view("high", 5), None, None),
        ("not base64!", None, None),
        (base64.b64encode(b"[1, 2]").decode(), None, None),
    ],
)
def test_report_value(raw: str | None, view_mode: str | None, value: int | None) -> None:
    assert report_value(raw, view_mode) == value


def test_report_value_of_a_report_nested_past_the_parse_limit_is_none() -> None:
    shallow = '{"mode_0":{"quality":3},"x":' + "[" * 63 + "]" * 63 + "}"
    deep = '{"mode_0":{"quality":3},"x":' + "[" * 100_000 + "]" * 100_000 + "}"
    assert report_value(base64.b64encode(shallow.encode()).decode(), None) == 3
    assert report_value(base64.b64encode(deep.encode()).decode(), None) is None


def test_mode_table_setting_looks_up_a_mode_table_key() -> None:
    assert mode_table_setting("camera_action_away").command_id == 1239
    with pytest.raises(UnsupportedError, match=r"known: .*alarm_delay_home"):
        mode_table_setting("mirror")


def test_settings_carry_no_tiers_or_catalogue() -> None:
    from eufy_home_security.devices import settings, support  # noqa: PLC0415

    for name in ("Tier", "TIER_ORDER", "rank", "tier_for_support"):
        assert not hasattr(support, name), name
    for name in ("SETTINGS", "get_setting", "check_shape", "check_applies_when"):
        assert not hasattr(settings, name), name
