"""The app model generator: product categories, constants, the device-type map."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

from eufy_home_security.devices.app_models import (
    APP_MODELS,
    APP_NO_VIEW_MODE,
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
    )
    exec(compile(text, "app_models", "exec"), namespace)  # noqa: S102
    assert (namespace["APP_VERSION"], namespace["APP_MODELS"]) == ("9.9.9", tuple(rows))
    assert namespace["APP_STATIONS"] == frozenset({"T9001", "T9002"})
    assert namespace["APP_NO_VIEW_MODE"] == frozenset({"T9201"})
    assert namespace["APP_PERIOD_PING"] == frozenset({"T9101", "T9101E"})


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


def test_check_without_the_app_tables_exits_2(gen: ModuleType, tmp_path: Path) -> None:
    missing = str(tmp_path / "none.java")
    args = ["--device-config", missing, "--constants", missing]
    args += ["--type-map", missing, "--device-types", missing, "--station-check", missing]
    args += ["--view-mode-check", missing]
    assert gen.main([*args, "--app-version", "9.9.9", "--check"]) == 2


def _inputs(
    tmp_path: Path,
    *,
    constants: str = _CONSTANTS,
    config: str = _DEVICE_CONFIG,
    type_map: str = _TYPE_MAP,
    station_check: str = _STATION_CHECK,
    view_mode_check: str = _VIEW_MODE_CHECK,
) -> list[str]:
    files = {
        "device-config": config,
        "constants": constants,
        "type-map": type_map,
        "device-types": _TYPE_INTS,
        "station-check": station_check,
        "view-mode-check": view_mode_check,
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


def test_a_shrinking_catalogue_needs_allow_shrink(gen: ModuleType, tmp_path: Path) -> None:
    out = tmp_path / "out.py"
    rows = [(f"T9{n:03d}", f"CAMERA_{n}", "camera", None, ()) for n in range(20)]
    before = gen.render(
        rows, "9.9.8", frozenset({"T9000"}), frozenset({"T9001"}), frozenset({"T9002"})
    )
    out.write_text(before, encoding="utf-8")
    args = [*_inputs(tmp_path), "--out", str(out), "--app-version", "9.9.9"]
    assert gen.main(args) == 1  # 8 rows against 20
    assert out.read_text(encoding="utf-8") == before
    assert gen.main([*args, "--allow-shrink"]) == 0
    assert out.read_text(encoding="utf-8").count('    ("T') == 8


def test_a_drop_within_the_margin_is_written(gen: ModuleType, tmp_path: Path) -> None:
    out = tmp_path / "out.py"
    gen.main([*_inputs(tmp_path), "--out", str(out), "--app-version", "9.9.8"])
    # the same rows again are within the margin
    assert gen.main([*_inputs(tmp_path), "--out", str(out), "--app-version", "9.9.9"]) == 0
    assert 'APP_VERSION: Final = "9.9.9"' in out.read_text(encoding="utf-8")


#: The app's six input files for the generator, kept privately (git-ignored); the
#: test below skips without them.
APP_INPUTS = ROOT / ".work" / "cache" / "app_models"
_APP_INPUT_FILES = {
    "--device-config": "device_configuration.json",
    "--constants": "constants.java",
    "--type-map": "type_map.java",
    "--device-types": "device_types.java",
    "--station-check": "station_check.java",
    "--view-mode-check": "view_mode_check.java",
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
