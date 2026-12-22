"""The app model generator: product categories, constants, the device-type map."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import MappingProxyType, ModuleType

import pytest

from eufy_home_security.devices.app_models import (
    APP_MODE_EDITOR_SERIALS,
    APP_MODE_EDITOR_TYPES,
    APP_MODELS,
    APP_NO_OFF_MODE,
    APP_NO_VIEW_MODE,
    APP_OFF_MODE_FIRMWARE,
    APP_PERIOD_PING,
    APP_STATIONS,
    APP_VERSION,
)
from eufy_home_security.devices.types import MODELS

ROOT = Path(__file__).resolve().parents[2]

# Synthetic lines in the shape of the app's model tables.
_CONSTANTS = """
    public static final String CAMERA9X = "T9101";
    public static final String CAMERA9X_PRO = "T9102";
    public static final String STATION_9 = "T9001";
    public static final String DOORBELL_9 = "T9201";
    public static final String SOLO_CAM_9201 = "T9201";
    public static final String DOORBELL_START = "T92";
    public static final String NOT_A_SERIAL = "abc";
"""
_TYPE_MAP = """
        hashMap.put(7, new String[]{"T9101", "T9102"});
        hashMap.put(Integer.valueOf(DeviceTypes.TYPE_NINE), new String[]{"T9001"});
        hashMap.put(Integer.valueOf(DeviceTypes.TYPE_UNDEFINED), new String[]{"T9201"});
"""
_TYPE_INTS = """
    public static final int TYPE_NINE = 10009;
    public static final int TYPE_DEVICE_CAMERA9_MAX = 26;
    public static final int TYPE_DEVICE_TWICE_A = 27;
    public static final int TYPE_DEVICE_TWICE_B = 27;
"""
_DEVICE_CONFIG = json.dumps(
    {
        "Base": {"parent": None},
        "Camera": {"parent": "Base"},
        "BatteryCamera": {"parent": "Camera"},
        "VideoDoorbell": {"parent": "Camera"},
        "Sensor": {"parent": "Base"},
        "SirenSensor": {"parent": "Sensor"},
        "Scale": {"parent": "Base"},
        "Tools": {"parent": "Base"},  # a category label shaped like a serial prefix
        "T9201": {"parent": "VideoDoorbell"},
        "T9301": {"parent": "BatteryCamera", "extras": ["period_ping"]},
        "T9301E": {"parent": "T9301"},
        "T9401": {"parent": "T9402"},
        "T9402": {"parent": "BatteryCamera"},
        "t9501": {"parent": "base"},
        "TONVIF": {"parent": "Camera"},
    }
)


_STATION_CHECK = """
    public static final boolean isHub(@NotNull String str) {
        return startsWithAny(str, "T9001", "<this>", Models.CAMERA9X, NOT_A_SERIAL, "T9");
    }
"""
_VIEW_MODE_CHECK = """
    public static boolean noViewMode(String str) {
        return !TextUtils.isEmpty(str) && str.startsWith(Models.SOLO_CAM_9201);
    }
"""
# The app's serial helpers: one boolean test of a serial per method.
_SERIAL_HELPERS = """
public class Helpers {
    public static boolean isNine(String str) {
        return !TextUtils.isEmpty(str) && str.startsWith("T9101");
    }

    public static boolean isNinePro(String str) {
        if (TextUtils.isEmpty(str)) {
            return false;
        }
        return str.startsWith(Models.CAMERA9X_PRO) || str.startsWith("T9103")
            || str.startsWith("T9108P");
    }

    public static boolean isFamily(String str) {
        return isNine(str) || isNinePro(str);
    }

    public static boolean isLate(String str) {
        return !TextUtils.isEmpty(str) && str.startsWith("T9104") && str.length() >= 16
            && str.charAt(6) != '5';
    }

    public static boolean isMarked(String str) {
        return !TextUtils.isEmpty(str) && str.startsWith("T9105") && str.length() >= 7
            && str.charAt(6) == '9';
    }

    public static boolean isOther(String str) {
        return !TextUtils.isEmpty(str) && str.startsWith("T9105") && str.length() > 6
            && str.charAt(6) == '6';
    }

    public static boolean isPlain(String str) {
        return (TextUtils.isEmpty(str) || !str.startsWith("T9105") || isMarked(str)
            || isOther(str)) ? false : true;
    }

    public static boolean isPair(String str) {
        return !TextUtils.isEmpty(str) && str.length() >= 8 && str.startsWith("T9106")
            && str.charAt(6) == '4' && str.charAt(7) == '0';
    }

    public static boolean isLong(String str) {
        return !TextUtils.isEmpty(str) && str.startsWith("T9107") && str.length() > 7
            && str.charAt(6) == '6';
    }

    public static boolean isShort(String str) {
        return (TextUtils.isEmpty(str) || !str.startsWith("T9107") || isLong(str)) ? false : true;
    }

    public static boolean isWithin(String str) {
        return str.startsWith("T9101") && str.charAt(1) == '9';
    }

    public static boolean isNever(String str) {
        return str.startsWith("T9101") && str.charAt(1) == '8';
    }

    public static boolean isHub(String str) {
        return isHubNine(str) || str.startsWith("T9001");
    }

    public static boolean isHubNine(String str) {
        if (TextUtils.isEmpty(str)) {
            return false;
        }
        return str.startsWith("T9002") || str.startsWith("t9002");
    }

    public static boolean isCount(int i) {
        return i == 301;
    }
}
"""
# The app's guard-mode list: the branch that adds the Off mode, between two others.
_MODE_LIST = """
        if (!z2) {
            Mode mode3 = new Mode();
            mode3.mode = 0;
            this.modes.add(1, mode3);
        }
        if (!z9 && a.b.Remote.get().reached("off_since", this.station.version) && Stations.get()\
.keypads(this.station.sn) > 0 && !a.b.Helpers.isHub(this.station.sn)) {
            Mode mode4 = new Mode();
            mode4.mode = 6;
            this.modes.add(2, mode4);
        }
        if (!z10) {
            Mode mode5 = new Mode();
            mode5.mode = 63;
        }
"""
_REMOTE_DEFAULTS = """
    <entry>
        <key>off_since_beta
        </key>
        <value>9.9.9.9
        </value>
    </entry>
    <entry>
        <key>off_since
        </key>
        <value>1.0.8.4
        </value>
    </entry>
"""
# The mode editor's device-row conditions: type tests, helper calls, the light row's writes.
_MODE_EDITOR = """
        int i5 = device.deviceType;
        if (i5 != 1 && i5 != 8 && !Helpers.isCount(i5)) {
            if (i5 == 10 || i5 == 127) {
                row.setVisibility(8);
            } else if (device.deviceType == 20 || Helpers.isNinePro(device.deviceSn)) {
            } else if (Helpers.isFamily(device.deviceSn) || Helpers.isLate(device.deviceSn)) {
                if (data != null
                    && (Helpers.isPair(data.device_sn) || Helpers.isPlain(data.device_sn))) {
                    this.light.setVisibility(0);
                }
            } else if (!Helpers.isMarked(data.device_sn) || Helpers.isOther(data.device_sn)) {
            } else if (Helpers.isNine(data.device_sn) || !Helpers.isPair(data.device_sn)) {
            } else if (Helpers.isNever(data.device_sn)) {
            } else if (device.isOn) {
                this.light.setVisibility(device.isOn ? 0 : 8);
            }
        }
"""
#: The mode editor above as the generator reduces it (the roles below name the helpers).
_SKELETON = (
    "if t!=1 && t!=8 && !? { if t==10 || t==127 else if t==20 || water else if alpha || alpha"
    " { if && beta || beta { L0=0 } } else if !gamma || ? else if ? || !beta else if ? else if"
    " s0 { L0=device.isOn?0:8 } }"
)
_ROLES: dict[str, list[str | int]] = {
    "motion": [10, 127],
    "water": [20, "isNinePro"],
    "alpha": ["isFamily", "isLate"],
    "beta": ["isPair", "isPlain"],
    "gamma": ["isMarked"],
}


def _roles_file(roles: object = None, **fields: object) -> str:
    """A roles file of the mode editor above: ``roles`` (default :data:`_ROLES`) and the
    fields, each replaced by ``fields``."""
    data: dict[str, object] = {
        "roles": _ROLES if roles is None else roles,
        "light_fields": ["light"],
        "state_fields": ["isOn"],
        "type_field": "deviceType",
        "skeleton": _SKELETON,
    }
    data.update(fields)
    return json.dumps(data)


_MODE_EDITOR_ROLES = _roles_file()


@pytest.fixture
def gen(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """``scripts/gen_app_models.py``, registered in ``sys.modules`` for this test only."""
    spec = importlib.util.spec_from_file_location(
        "gen_app_models", ROOT / "scripts" / "gen_app_models.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("constant", "kind"),
    [
        ("STATION_NVR", "station"),
        ("KEYPAD_85A3", "keypad"),
        ("WIFI_LOCK_NO_FINGER", "lock"),
        ("BATTERY_DOORBELL_8210", "doorbell"),
        ("INDOOR_SIREN_SENSOR", "other"),
        ("DOORBELL_CHIME_8028", "other"),
        ("PANIC_SENSOR_T90P0", "sensor"),
        ("CAMERA2C_PRO", "camera"),
        ("BATTERY_SOLO_CAM_8170", "camera"),
        ("FLOODLIGHT_E_2K", "camera"),
        ("WALLLIGHT_T84A1", "camera"),
        ("TRACKER_87B0", "other"),
        ("LIGHT_8L00", "other"),
    ],
)
def test_a_constant_name_reads_as_a_kind(gen: ModuleType, constant: str, kind: str) -> None:
    assert gen.kind_of(constant) == kind


@pytest.mark.parametrize(
    ("categories", "kind"),
    [
        (("HomeBase",), "station"),
        (("VideoDoorbell", "Camera"), "doorbell"),
        (("VideoSmartLock", "Camera"), "lock"),
        (("SmartLock",), "lock"),
        (("SirenSensor", "Sensor"), "other"),
        (("MotionSensor", "Sensor"), "sensor"),
        (("IndoorCamera", "WiredCamera", "Camera"), "camera"),
        (("SmartTracker",), "other"),
        ((), None),
    ],
)
def test_a_product_category_reads_as_a_kind(
    gen: ModuleType, categories: tuple[str, ...], kind: str | None
) -> None:
    assert gen.category_kind(categories) == kind


def test_the_device_configuration_gives_each_product_its_categories(gen: ModuleType) -> None:
    assert gen.categories(_DEVICE_CONFIG) == {
        "T9201": ("VideoDoorbell", "Camera"),
        "T9301": ("BatteryCamera", "Camera"),
        "T9401": ("BatteryCamera", "Camera"),  # filed under another product
        "T9402": ("BatteryCamera", "Camera"),
        "T9501": (),
    }


def test_a_parent_cycle_is_refused(gen: ModuleType) -> None:
    cycle = json.dumps({"T9001": {"parent": "T9002"}, "T9002": {"parent": "T9001"}})
    with pytest.raises(ValueError, match="cycle"):
        gen.categories(cycle)


def test_a_feature_is_inherited_from_the_parent_parsed_before_and_excludable(
    gen: ModuleType,
) -> None:
    config = json.dumps(
        {
            "Base": {"extras": ["share"]},
            "Camera": {"parent": "Base", "extras": ["period_ping"]},
            "T9101": {"parent": "Camera"},
            "t9102": {"parent": "camera", "excludes": ["period_ping"]},
            "T9103": {"parent": "T9104"},  # its parent comes later: nothing inherited
            "T9104": {"parent": "Camera"},
            "T9105": {"parent": "Base", "extras": ["period_ping"], "excludes": []},
            "T9106": {"parent": "Base", "extras": ["forever_ping"]},
        }
    )
    assert gen.feature_products(config, "period_ping") == {"T9101", "T9104", "T9105"}
    assert gen.feature_products(config, "share") >= {"T9102", "T9106"}
    assert "CAMERA" not in gen.feature_products(config, "period_ping")  # a category label


def test_a_device_type_named_once_gives_its_name(gen: ModuleType) -> None:
    assert gen.type_names(_TYPE_INTS) == {10009: "NINE", 26: "CAMERA9_MAX"}


def _build(gen: ModuleType, **extra: object) -> tuple[list[tuple[object, ...]], list[str]]:
    named = gen.constants(_CONSTANTS)
    types = gen.device_types(_TYPE_MAP, _TYPE_INTS)
    args = {
        "named": named,
        "types": types,
        "categorised": gen.categories(_DEVICE_CONFIG),
        "typed_names": gen.type_names(_TYPE_INTS),
    }
    args.update(extra)
    rows, conflicts = gen.build(**args)
    return list(rows), conflicts


def test_the_tables_build_one_row_per_prefix_any_of_them_names(gen: ModuleType) -> None:
    assert gen.constants(_CONSTANTS) == {
        "T9101": ["CAMERA9X"],
        "T9102": ["CAMERA9X_PRO"],
        "T9001": ["STATION_9"],
        "T9201": ["DOORBELL_9", "SOLO_CAM_9201"],
    }
    assert gen.device_types(_TYPE_MAP, _TYPE_INTS) == {"T9101": 7, "T9102": 7, "T9001": 10009}
    rows, conflicts = _build(gen)
    assert rows == [
        ("T9001", "STATION_9", "station", 10009, ()),
        ("T9101", "CAMERA9X", "camera", 7, ()),
        ("T9102", "CAMERA9X_PRO", "camera", 7, ()),
        ("T9201", "DOORBELL_9", "doorbell", None, ("VideoDoorbell", "Camera")),
        ("T9301", None, "camera", None, ("BatteryCamera", "Camera")),
        ("T9401", None, "camera", None, ("BatteryCamera", "Camera")),
        ("T9402", None, "camera", None, ("BatteryCamera", "Camera")),
        ("T9501", None, "other", None, ()),
    ]
    assert conflicts == []


def test_without_a_category_mixed_constant_kinds_are_left_out(gen: ModuleType) -> None:
    rows, conflicts = _build(gen, categorised={})
    assert "T9201" not in {row[0] for row in rows}
    assert conflicts == ["T9201: DOORBELL_9 (doorbell), SOLO_CAM_9201 (camera)"]


def test_the_category_overrides_the_constants_name(gen: ModuleType) -> None:
    rows, _ = _build(gen, categorised={"T9101": ("VideoDoorbell", "Camera")})
    assert ("T9101", "CAMERA9X", "doorbell", 7, ("VideoDoorbell", "Camera")) in rows


def test_a_keypad_under_the_generic_sensor_category_stays_a_keypad(gen: ModuleType) -> None:
    named = {"T9601": ["KEYPAD_9"], "T9602": ["SENSOR_9"]}
    categorised = {"T9601": ("Sensor",), "T9602": ("Sensor",)}
    rows, _ = _build(gen, named=named, types={}, categorised=categorised)
    assert rows == [
        ("T9601", "KEYPAD_9", "keypad", None, ("Sensor",)),
        ("T9602", "SENSOR_9", "sensor", None, ("Sensor",)),
    ]


def test_a_mapped_prefix_without_a_constant_takes_its_device_types_name(gen: ModuleType) -> None:
    rows, _ = _build(gen, named={}, types={"T9701": 26, "T9702": 27}, categorised={})
    assert rows == [
        ("T9701", "CAMERA9_MAX", "camera", 26, ()),
        ("T9702", None, "other", 27, ()),  # type 27 has two names: none is taken
    ]


def test_the_constant_reading_as_the_kind_names_the_row(gen: ModuleType) -> None:
    named = {"T9801": ["SOLO_CAM_9801"], "T9802": ["CAM_9802", "DOORBELL_LONG_9802"]}
    categorised = {"T9801": ("VideoDoorbell",), "T9802": ("VideoDoorbell",)}
    typed = {26: "DOORBELL_9801"}
    rows, _ = _build(
        gen, named=named, types={"T9801": 26}, categorised=categorised, typed_names=typed
    )
    assert [row[1] for row in rows] == ["DOORBELL_9801", "DOORBELL_LONG_9802"]


def test_a_prefix_mapped_to_two_device_types_is_refused(gen: ModuleType) -> None:
    twice = _TYPE_MAP + '        hashMap.put(8, new String[]{"T9101"});\n'
    with pytest.raises(ValueError, match="T9101"):
        gen.device_types(twice, _TYPE_INTS)


def test_the_device_type_map_is_read_whatever_its_variable_name(gen: ModuleType) -> None:
    renamed = _TYPE_MAP.replace("hashMap.put(", "map.put(")
    assert gen.device_types(renamed, _TYPE_INTS) == gen.device_types(_TYPE_MAP, _TYPE_INTS)
    assert gen.device_types(renamed, _TYPE_INTS) == {"T9101": 7, "T9102": 7, "T9001": 10009}


def test_the_station_check_names_its_prefix_literals_and_constants(gen: ModuleType) -> None:
    assert gen.check_prefixes(_STATION_CHECK, _CONSTANTS) == {"T9001", "T9101"}
    assert gen.check_prefixes(_VIEW_MODE_CHECK, _CONSTANTS) == {"T9201"}


@pytest.mark.parametrize(
    "check",
    [
        'str.startsWith("T917")',
        'str.startsWith("T9172E")',
        'StringsKt.startsWith$default(str, "T917", false, 2, null)',
        'StringsKt.startsWith$default("T9201", "T917", false, 2, null)',
        'str.startsWith(Models.SOLO_CAM_9201) || str.startsWith("<this>")',
        "str.startsWith(Models.DOORBELL_START)",
    ],
)
@pytest.mark.parametrize("flag", ["station_check", "view_mode_check"])
def test_a_starts_with_that_names_no_five_character_prefix_is_refused(
    gen: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str], check: str, flag: str
) -> None:
    with pytest.raises(ValueError, match="five-character"):
        gen.check_prefixes(check, _CONSTANTS)
    out = tmp_path / "out.py"
    args = [*_inputs(tmp_path, **{flag: check}), "--out", str(out)]
    assert gen.main([*args, "--app-version", "9.9.9"]) == 1
    assert "five-character prefix; nothing written" in capsys.readouterr().err
    assert not out.exists()


def test_a_starts_with_prefix_literal_is_read_in_either_call_form(gen: ModuleType) -> None:
    kotlin = 'return StringsKt.startsWith$default(str, "T9301", false, 2, null);'
    assert gen.check_prefixes(kotlin, _CONSTANTS) == {"T9301"}
    assert gen.check_prefixes('str.startsWith("T9302")', _CONSTANTS) == {"T9302"}


def test_a_serial_helper_reads_as_clauses_of_a_prefix_a_length_and_character_tests(
    gen: ModuleType,
) -> None:
    def clauses(*names: str) -> tuple[tuple[object, ...], ...]:
        return tuple(gen.helper_clauses(_SERIAL_HELPERS, _CONSTANTS, names))

    assert clauses("isFamily") == (
        ("T9101", 0, ()),
        ("T9102", 0, ()),
        ("T9103", 0, ()),
        ("T9108", 0, ((5, "P", True),)),
    )
    assert clauses("isLate") == (("T9104", 16, ((6, "5", False),)),)
    assert clauses("isMarked") == (("T9105", 0, ((6, "9", True),)),)
    assert clauses("isPlain") == (("T9105", 0, ((6, "6", False), (6, "9", False))),)
    assert clauses("isPair") == (("T9106", 0, ((6, "4", True), (7, "0", True))),)
    # several helpers are one OR; a clause another one covers is dropped
    assert clauses("isMarked", "isNine", "isPlain") == (
        ("T9101", 0, ()),
        ("T9105", 0, ((6, "6", False),)),  # covers the '9' case
    )
    # the cases of one prefix that together cover all its serials read as the prefix
    assert clauses("isMarked", "isOther", "isPlain") == (("T9105", 0, ()),)
    assert clauses("isShort", "isLong") == (("T9107", 0, ()),)
    assert clauses("isLong") == (("T9107", 8, ((6, "6", True),)),)
    # a character test within the prefix holds or fails by the prefix itself
    assert clauses("isWithin") == (("T9101", 0, ()),)
    assert clauses("isNever") == ()
    with pytest.raises(ValueError, match="length upper bound"):
        clauses("isShort")


@pytest.mark.parametrize(
    ("body", "match"),
    [
        ('return str.contains("T9101");', "cannot read"),
        ("return Other.check(str);", "cannot read"),
        ('return str.startsWith("T9101") && str.length() < 12;', "cannot read"),
        ('return str.startsWith("T9101") && !(str.length() >= 12);', "length"),
        ("return !TextUtils.isEmpty(str);", "no serial prefix"),
        ('return str.startsWith("T91");', "five-character"),
        ("return isLoop(str);", "calls itself"),
        ("return isMissing(str);", "no helper isMissing"),
    ],
)
def test_a_helper_the_generator_cannot_read_is_refused(
    gen: ModuleType, body: str, match: str
) -> None:
    helpers = f"public static boolean isLoop(String str) {{\n        {body}\n    }}\n"
    with pytest.raises(ValueError, match=match):
        gen.helper_clauses(helpers, _CONSTANTS, ["isLoop"])


def test_a_clause_with_two_lengths_keeps_the_longer(gen: ModuleType) -> None:
    helpers = (
        "public class Helpers {\n"
        "    public static boolean isTwice(String str) {\n"
        '        return str.startsWith("T9109") && str.length() > 7 && str.length() >= 16;\n'
        "    }\n}\n"
    )
    assert gen.helper_clauses(helpers, _CONSTANTS, ["isTwice"]) == (("T9109", 16, ()),)


def test_the_roles_name_the_operands_of_one_mode_editor_condition(gen: ModuleType) -> None:
    roles = gen.mode_editor_roles(_MODE_EDITOR_ROLES, _MODE_EDITOR, "Helpers")
    assert roles == {
        "motion": (10, 127),
        "water": (20, "isNinePro"),
        "alpha": ("isFamily", "isLate"),
        "beta": ("isPair", "isPlain"),
        "gamma": ("isMarked",),
    }
    serials = gen.role_serials(roles, _SERIAL_HELPERS, _CONSTANTS)
    assert serials["beta"] == (
        ("T9105", 0, ((6, "6", False), (6, "9", False))),
        ("T9106", 0, ((6, "4", True), (7, "0", True))),
    )
    assert serials["water"] == (("T9102", 0, ()), ("T9103", 0, ()), ("T9108", 0, ((5, "P", True),)))
    assert "motion" not in serials  # a role of types only
    assert gen.role_types(roles) == {"motion": frozenset({10, 127}), "water": frozenset({20})}


@pytest.mark.parametrize(
    "roles",
    [
        {"alpha": ["isLate", "isFamily"]},  # not the order the mode editor tests them in
        {"alpha": ["isFamily"]},  # part of a condition
        {"alpha": ["isWithin"]},  # a helper the mode editor does not call
        {"alpha": ["isNine", "isPair"]},  # a negated call is a condition of its own
        {"motion": [127, 10]},
        {"motion": [10]},
        {"water": ["isNinePro"]},  # without its type test
        {"motion": [1, 8]},  # a type the device must not have is no condition
        {"motion": [True, 127]},
        {"alpha": []},
        {"alpha": "isFamily"},
        {},
        [],
    ],
)
def test_roles_that_are_no_mode_editor_condition_are_refused(
    gen: ModuleType, roles: object
) -> None:
    with pytest.raises(ValueError, match="mode editor"):
        gen.mode_editor_roles(_roles_file(roles), _MODE_EDITOR, "Helpers")


@pytest.mark.parametrize(
    "text",
    [
        "[",
        "[]",
        _roles_file(light_fields=[]),
        _roles_file(light_fields="light"),
        _roles_file(state_fields=[1]),
        _roles_file(type_field=""),
        _roles_file(skeleton=None),
    ],
)
def test_a_roles_file_of_another_shape_is_refused(gen: ModuleType, text: str) -> None:
    with pytest.raises(ValueError, match="mode editor roles"):
        gen.mode_editor_roles(text, _MODE_EDITOR, "Helpers")


def test_a_role_operand_that_is_a_bool_is_refused(gen: ModuleType) -> None:
    with pytest.raises(ValueError, match="no condition"):
        gen.read_editor_roles(_roles_file({"one": [True]}))


def _skeleton(gen: ModuleType, editor: str, roles: object = None) -> str:
    spec = gen.read_editor_roles(_roles_file(roles))
    return str(gen.mode_editor_skeleton(editor, "Helpers", spec))


def test_a_role_whose_helpers_no_serial_fits_is_refused(gen: ModuleType) -> None:
    roles = {"never": ["isNever"]}
    skeleton = _skeleton(gen, _MODE_EDITOR, roles)
    found = gen.mode_editor_roles(_roles_file(roles, skeleton=skeleton), _MODE_EDITOR, "Helpers")
    with pytest.raises(ValueError, match="role 'never': no serial fits"):
        gen.role_serials(found, _SERIAL_HELPERS, _CONSTANTS)


def test_the_skeleton_keeps_the_type_tests_the_conditions_and_the_light_writes(
    gen: ModuleType,
) -> None:
    assert _skeleton(gen, _MODE_EDITOR) == _SKELETON


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("        } else if (Helpers.isNever", "\n\n  } else if  (Helpers.isNever"),
        ("row.setVisibility(8);", "row.setVisibility(0);\n                row.setText(1);"),
        (
            "            } else if (device.isOn) {",
            "            } else if (device.isOn) { // }}{ if",
        ),
        ("row.setVisibility(8);", 'row.setText("} else if {");'),
        ("this.light.setVisibility(0);", "this.light.setVisibility( 0 );"),
        ("row.setVisibility(8);", "row.setVisibility(8); /* } else if (a || b) { */"),
    ],
)
def test_a_cosmetic_edit_keeps_the_skeleton(gen: ModuleType, old: str, new: str) -> None:
    assert _MODE_EDITOR.count(old) == 1
    assert _skeleton(gen, _MODE_EDITOR.replace(old, new)) == _SKELETON


def test_renamed_helpers_keep_the_skeleton_once_the_roles_name_them(gen: ModuleType) -> None:
    editor = _MODE_EDITOR.replace("isFamily(", "isKin(").replace("isNinePro(", "isTwo(")
    roles = {**_ROLES, "alpha": ["isKin", "isLate"], "water": [20, "isTwo"]}
    assert _skeleton(gen, editor, roles) == _SKELETON


@pytest.mark.parametrize(
    ("old", "new"),
    [
        # a new branch that shows the light, before the others
        (
            "            } else if (Helpers.isFamily",
            "            } else if (Helpers.isWithin(device.deviceSn)) {\n"
            "                this.light.setVisibility(0);\n"
            "            } else if (Helpers.isFamily",
        ),
        ("i5 == 127", "i5 == 128"),  # a sensor type
        ("i5 != 8 &&", "i5 != 8 && i5 != 30 &&"),  # the type list
        # the light shown in another branch
        (
            "} else if (Helpers.isNever(data.device_sn)) {",
            "} else if (Helpers.isNever(data.device_sn)) {\n this.light.setVisibility(0);",
        ),
        ("this.light.setVisibility(0);", "this.light.setVisibility(8);"),
        ("!Helpers.isMarked(data.device_sn) ||", "!Helpers.isMarked(data.device_sn) &&"),
        ("} else if (device.isOn) {", "} else if (!device.isOn) {"),
        ("Helpers.isLate(device.deviceSn)) {", "Helpers.isLate(device.deviceSn)) {\n return;"),
    ],
)
def test_a_changed_chain_changes_the_skeleton(gen: ModuleType, old: str, new: str) -> None:
    assert _MODE_EDITOR.count(old) == 1
    assert _skeleton(gen, _MODE_EDITOR.replace(old, new)) != _SKELETON


def test_a_roles_file_whose_skeleton_the_source_no_longer_has_is_refused(
    gen: ModuleType,
) -> None:
    editor = _MODE_EDITOR.replace("i5 != 8 &&", "i5 != 9 &&")
    with pytest.raises(ValueError, match=r"skeleton differs .*'t!=8 .*'t!=9 "):
        gen.mode_editor_roles(_MODE_EDITOR_ROLES, editor, "Helpers")


def test_the_rendered_module_holds_the_rows(gen: ModuleType, tmp_path: Path) -> None:
    rows = [
        ("T9001", "STATION_9", "station", 10009, ()),
        ("T9101", None, "camera", None, ("Camera",)),
        ("T9201", "DOORBELL_9", "doorbell", 5, ("VideoDoorbell", "Camera")),
    ]
    namespace: dict[str, object] = {}
    text = gen.render(
        rows,
        "9.9.9",
        frozenset({"T9001", "T9002"}),
        frozenset({"T9201"}),
        frozenset({"T9101", "T9101E"}),
        mode_editor_serials={"alpha": (("T9101", 0, ()), ("T9104", 16, ((6, "5", False),)))},
        mode_editor_types={"motion": frozenset({10, 127})},
        off_mode=("1.0.8.4", frozenset({"T9001", "T9002"})),
    )
    exec(compile(text, "app_models", "exec"), namespace)  # noqa: S102
    assert (namespace["APP_VERSION"], namespace["APP_MODELS"]) == ("9.9.9", tuple(rows))
    assert namespace["APP_STATIONS"] == frozenset({"T9001", "T9002"})
    assert namespace["APP_NO_VIEW_MODE"] == frozenset({"T9201"})
    assert namespace["APP_PERIOD_PING"] == frozenset({"T9101", "T9101E"})
    assert namespace["APP_MODE_EDITOR_SERIALS"] == {
        "alpha": (("T9101", 0, ()), ("T9104", 16, ((6, "5", False),)))
    }
    assert namespace["APP_MODE_EDITOR_TYPES"] == {"motion": frozenset({10, 127})}
    assert namespace["APP_OFF_MODE_FIRMWARE"] == "1.0.8.4"
    assert namespace["APP_NO_OFF_MODE"] == frozenset({"T9001", "T9002"})
    for table in ("APP_MODE_EDITOR_SERIALS", "APP_MODE_EDITOR_TYPES"):
        assert isinstance(namespace[table], MappingProxyType)


def test_the_committed_module_is_in_the_catalogue() -> None:
    assert len(APP_MODELS) > 150
    assert {prefix for prefix, *_ in APP_MODELS} <= set(MODELS)
    assert len({prefix for prefix, *_ in APP_MODELS}) == len(APP_MODELS)
    assert APP_STATIONS
    assert set(APP_STATIONS) <= set(MODELS)
    assert APP_NO_VIEW_MODE
    assert set(APP_NO_VIEW_MODE) <= set(MODELS)
    assert APP_PERIOD_PING
    assert {code[:5] for code in APP_PERIOD_PING} <= set(MODELS)
    assert APP_OFF_MODE_FIRMWARE
    assert APP_NO_OFF_MODE
    assert set(APP_NO_OFF_MODE) <= set(MODELS)
    assert all(APP_MODE_EDITOR_SERIALS.values())
    assert all(APP_MODE_EDITOR_TYPES.values())
    assert isinstance(APP_MODE_EDITOR_SERIALS, MappingProxyType)
    assert isinstance(APP_MODE_EDITOR_TYPES, MappingProxyType)


def test_check_without_the_app_tables_exits_2(gen: ModuleType, tmp_path: Path) -> None:
    missing = str(tmp_path / "none.java")
    args = ["--device-config", missing, "--constants", missing]
    args += ["--type-map", missing, "--device-types", missing, "--station-check", missing]
    args += ["--view-mode-check", missing, "--serial-helpers", missing]
    args += ["--mode-editor", missing, "--mode-editor-roles", missing]
    args += ["--mode-list", missing, "--remote-config-defaults", missing]
    assert gen.main([*args, "--app-version", "9.9.9", "--check"]) == 2


def _inputs(
    tmp_path: Path,
    *,
    constants: str = _CONSTANTS,
    config: str = _DEVICE_CONFIG,
    type_map: str = _TYPE_MAP,
    station_check: str = _STATION_CHECK,
    view_mode_check: str = _VIEW_MODE_CHECK,
    roles: str = _MODE_EDITOR_ROLES,
    mode_list: str = _MODE_LIST,
) -> list[str]:
    files = {
        "device-config": config,
        "constants": constants,
        "type-map": type_map,
        "device-types": _TYPE_INTS,
        "station-check": station_check,
        "view-mode-check": view_mode_check,
        "serial-helpers": _SERIAL_HELPERS,
        "mode-editor": _MODE_EDITOR,
        "mode-editor-roles": roles,
        "mode-list": mode_list,
        "remote-config-defaults": _REMOTE_DEFAULTS,
    }
    args: list[str] = []
    for flag, text in files.items():
        path = tmp_path / f"{flag}.java"
        path.write_text(text, encoding="utf-8")
        args += [f"--{flag}", str(path)]
    return args


def test_the_app_version_defaults_to_the_generators_app_build(
    gen: ModuleType, tmp_path: Path
) -> None:
    build = json.loads((ROOT / "scripts" / "data" / "app_version.json").read_text())
    out = tmp_path / "out.py"
    assert gen.main([*_inputs(tmp_path), "--out", str(out)]) == 0
    assert f'APP_VERSION: Final = "{build["app_version"]}"' in out.read_text(encoding="utf-8")


def test_no_rows_are_refused_and_nothing_is_written(gen: ModuleType, tmp_path: Path) -> None:
    out = tmp_path / "out.py"
    inputs = _inputs(tmp_path, constants="", config="{}", type_map="")
    args = [*inputs, "--out", str(out), "--app-version", "9.9.9"]
    assert gen.main(args) == 1
    assert not out.exists()


def test_no_station_prefix_is_refused_and_nothing_is_written(
    gen: ModuleType, tmp_path: Path
) -> None:
    out = tmp_path / "out.py"
    args = [*_inputs(tmp_path, station_check='startsWithAny(str, "<this>")'), "--out", str(out)]
    assert gen.main([*args, "--app-version", "9.9.9"]) == 1
    assert not out.exists()
    assert gen.main([*_inputs(tmp_path), "--out", str(out), "--app-version", "9.9.9"]) == 0
    assert 'APP_STATIONS: Final[frozenset[str]] = frozenset({\n    "T9001",\n    "T9101",\n})' in (
        out.read_text(encoding="utf-8")
    )


def test_no_view_mode_prefix_is_refused_and_nothing_is_written(
    gen: ModuleType, tmp_path: Path
) -> None:
    out = tmp_path / "out.py"
    args = [*_inputs(tmp_path, view_mode_check="return TextUtils.isEmpty(str);"), "--out", str(out)]
    assert gen.main([*args, "--app-version", "9.9.9"]) == 1
    assert not out.exists()
    assert gen.main([*_inputs(tmp_path), "--out", str(out), "--app-version", "9.9.9"]) == 0
    assert 'APP_NO_VIEW_MODE: Final[frozenset[str]] = frozenset({\n    "T9201",\n})' in (
        out.read_text(encoding="utf-8")
    )


def test_no_keepalive_product_is_refused_and_nothing_is_written(
    gen: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out.py"
    config = _DEVICE_CONFIG.replace('"extras": ["period_ping"]', '"extras": []')
    args = [*_inputs(tmp_path, config=config), "--out", str(out)]
    assert gen.main([*args, "--app-version", "9.9.9"]) == 1
    assert "no period_ping product" in capsys.readouterr().err
    assert not out.exists()
    assert gen.main([*_inputs(tmp_path), "--out", str(out), "--app-version", "9.9.9"]) == 0
    assert (
        'APP_PERIOD_PING: Final[frozenset[str]] = frozenset({\n    "T9301",\n    "T9301E",\n})'
        in (out.read_text(encoding="utf-8"))
    )


@pytest.mark.parametrize(
    ("roles", "error"),
    [
        (_roles_file({"alpha": ["isLate", "isFamily"]}), "mode editor"),
        (_roles_file({"gamma": ["isPlain"]}), "mode editor"),
        (_roles_file(skeleton=_SKELETON.replace("t==127", "t==128")), "skeleton differs"),
        ("[", "roles"),
    ],
)
def test_roles_the_inputs_do_not_bear_out_are_refused_and_nothing_is_written(
    gen: ModuleType,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    roles: str,
    error: str,
) -> None:
    out = tmp_path / "out.py"
    args = [*_inputs(tmp_path, roles=roles), "--out", str(out), "--app-version", "9.9.9"]
    assert gen.main(args) == 1
    assert error in capsys.readouterr().err
    assert not out.exists()
    assert gen.main([*_inputs(tmp_path), "--out", str(out), "--app-version", "9.9.9"]) == 0
    assert "APP_MODE_EDITOR_SERIALS: Final[" in out.read_text(encoding="utf-8")
    assert '    "motion": frozenset({10, 127}),' in out.read_text(encoding="utf-8")
    assert '    "gamma": (\n        ("T9105", 0, ((6, "9", True),)),\n    ),' in (
        out.read_text(encoding="utf-8")
    )


def test_the_off_mode_rule_is_read_from_the_mode_list(gen: ModuleType) -> None:
    rule = gen.off_mode_rule(_MODE_LIST, _SERIAL_HELPERS, _CONSTANTS, _REMOTE_DEFAULTS)
    assert rule == ("1.0.8.4", frozenset({"T9001", "T9002"}))


@pytest.mark.parametrize(
    ("old", "new", "error"),
    [
        ("mode4.mode = 6;", "mode4.mode = 7;", "in 0 known branches"),
        ("> 0 &&", "> 1 &&", "in 0 known branches"),
        ("&& !a.b", "&& a.b", "in 0 known branches"),
        ("isHub(this.station.sn)) {", "isHub(this.station.sn) && x) {", "in 0 known branches"),
        ('"off_since"', '"off_until"', "no version for off_until"),
        ("isHub(", "isLate(", "isLate: not a test of serial prefixes alone"),
        ("isHub(", "isMarked(", "isMarked: not a test of serial prefixes alone"),
        ("isHub(", "isNever(", "isNever: not a test of serial prefixes alone"),
        ("isHub(", "isGone(", "no helper isGone"),
    ],
)
def test_another_off_mode_branch_is_refused(
    gen: ModuleType, old: str, new: str, error: str
) -> None:
    assert _MODE_LIST.count(old) == 1
    changed = _MODE_LIST.replace(old, new)
    with pytest.raises(ValueError, match=error):
        gen.off_mode_rule(changed, _SERIAL_HELPERS, _CONSTANTS, _REMOTE_DEFAULTS)


def test_a_mode_list_without_the_off_mode_writes_nothing(
    gen: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out.py"
    args = [*_inputs(tmp_path, mode_list=""), "--out", str(out), "--app-version", "9.9.9"]
    assert gen.main(args) == 1
    assert "in 0 known branches" in capsys.readouterr().err
    assert not out.exists()


def test_two_off_mode_branches_are_refused(gen: ModuleType) -> None:
    with pytest.raises(ValueError, match="in 2 known branches"):
        gen.off_mode_rule(_MODE_LIST * 2, _SERIAL_HELPERS, _CONSTANTS, _REMOTE_DEFAULTS)


def test_print_skeleton_prints_the_mode_editor_s_and_writes_nothing(
    gen: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out.py"
    stale = _roles_file(skeleton="")
    args = [*_inputs(tmp_path, roles=stale), "--out", str(out), "--print-skeleton"]
    assert gen.main(args) == 0
    assert capsys.readouterr().out == json.dumps(_SKELETON) + "\n"
    assert not out.exists()


def test_a_shrinking_catalogue_needs_allow_shrink(gen: ModuleType, tmp_path: Path) -> None:
    out = tmp_path / "out.py"
    rows = [(f"T9{n:03d}", f"CAMERA_{n}", "camera", None, ()) for n in range(20)]
    before = gen.render(
        rows,
        "9.9.8",
        frozenset({"T9000"}),
        frozenset({"T9001"}),
        frozenset({"T9002"}),
        mode_editor_serials={"alpha": (("T9003", 0, ()),)},
        mode_editor_types={},
        off_mode=("1.0.8.4", frozenset({"T9001"})),
    )
    out.write_text(before, encoding="utf-8")
    args = [*_inputs(tmp_path), "--out", str(out), "--app-version", "9.9.9"]
    assert gen.main(args) == 1  # 8 rows against 20
    assert out.read_text(encoding="utf-8") == before
    assert gen.main([*args, "--allow-shrink"]) == 0
    assert out.read_text(encoding="utf-8").count('\n    ("T') == 8


def test_a_drop_within_the_margin_is_written(gen: ModuleType, tmp_path: Path) -> None:
    out = tmp_path / "out.py"
    gen.main([*_inputs(tmp_path), "--out", str(out), "--app-version", "9.9.8"])
    # the same rows again are within the margin
    assert gen.main([*_inputs(tmp_path), "--out", str(out), "--app-version", "9.9.9"]) == 0
    assert 'APP_VERSION: Final = "9.9.9"' in out.read_text(encoding="utf-8")


#: The app's eleven input files for the generator, kept privately (git-ignored); the
#: test below skips without them.
APP_INPUTS = ROOT / ".work" / "cache" / "app_models"
_APP_INPUT_FILES = {
    "--device-config": "device_configuration.json",
    "--constants": "constants.java",
    "--type-map": "type_map.java",
    "--device-types": "device_types.java",
    "--station-check": "station_check.java",
    "--view-mode-check": "view_mode_check.java",
    "--serial-helpers": "serial_helpers.java",
    "--mode-editor": "mode_editor.java",
    "--mode-editor-roles": "mode_editor_roles.json",
    "--mode-list": "mode_list.java",
    "--remote-config-defaults": "remote_config_defaults.xml",
}


@pytest.mark.skipif(
    not all((APP_INPUTS / name).is_file() for name in _APP_INPUT_FILES.values()),
    reason="needs the private app-model inputs",
)
def test_the_committed_model_list_is_what_the_app_inputs_give(
    gen: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    committed = gen.DEFAULT_OUT.read_text(encoding="utf-8")
    out = tmp_path / "app_models.py"
    out.write_text(committed, encoding="utf-8")
    inputs = [
        arg for opt, name in _APP_INPUT_FILES.items() for arg in (opt, str(APP_INPUTS / name))
    ]
    args = [*inputs, "--out", str(out), "--app-version", APP_VERSION, "--check"]
    assert gen.main(args) == 0, capsys.readouterr()
    assert out.read_text(encoding="utf-8") == committed
