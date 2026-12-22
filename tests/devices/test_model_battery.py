"""A device's battery level from the parameters its model's file names
(``devices.model_settings.battery_level``)."""

from __future__ import annotations

import importlib.resources
import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from eufy_home_security.devices import model_settings
from eufy_home_security.devices.battery_voltage import battery_voltage_scale
from eufy_home_security.devices.model_settings import (
    BATTERY_PROPERTY,
    DEFAULT_BATTERY_READS,
    LOCK_BATTERY_READ,
    BatteryRead,
    battery_level,
    battery_reads,
    bundled_codes,
)
from eufy_home_security.devices.types import DeviceKind, model_for_serial
from eufy_home_security.exceptions import ModelDataError

GOOD_ENTRY = {"access": "ro", "kind": "bool", "read": None, "section": "other", "role": "status"}


def _clear() -> None:
    model_settings._load.cache_clear()
    model_settings.bundled_codes.cache_clear()


@pytest.fixture
def data_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A temporary models directory the loader reads from, indexing ``T0001``."""
    monkeypatch.setattr(model_settings, "_root", lambda: tmp_path)
    index = {"schema_version": 3, "codes": ["T0001"]}
    (tmp_path / "INDEX.json").write_text(json.dumps(index), encoding="utf-8")
    _clear()
    yield tmp_path
    _clear()


def _write(root: Path, battery: object, *, declared: bool = True) -> None:
    """``T0001.json`` with ``battery``; its settings list ``battery_value`` when ``declared``."""
    settings = {"mode": GOOD_ENTRY, **({BATTERY_PROPERTY: GOOD_ENTRY} if declared else {})}
    doc = {"schema_version": 3, "product_code": "T0001", "settings": settings}
    if battery is not None:
        doc["battery"] = battery
    (root / "T0001.json").write_text(json.dumps(doc), encoding="utf-8")


def test_the_file_names_the_battery_parameters_in_order(data_root: Path) -> None:
    _write(data_root, [{"param": 1101, "levels": {"0": None, "200": 100}}, {"param": 6001}])
    assert battery_reads("t0001") == (
        BatteryRead(1101, {"0": None, "200": 100}),
        BatteryRead(6001),
    )


@pytest.mark.parametrize(
    ("params", "level"),
    [
        ({1101: "57"}, 57),
        ({1101: "0"}, None),  # a raw value the file reads as no level
        ({1101: "200"}, 100),  # a raw value the file reads as another level
        ({1101: "abc"}, None),
        ({1101: "-1"}, None),  # the app's no-level value
        ({1101: "", 6001: "40"}, None),  # the first listed one decides, even when empty
        ({6001: "40"}, 40),  # the second parameter when the first is not reported
        ({1101: "30", 6001: "40"}, 30),  # the first one listed wins
        ({1101: "0", 6001: "40"}, None),  # even when it reads as no level
        ({6001: "0"}, 0),  # levels belong to their own parameter
        ({1102: "40"}, None),
        ({}, None),
    ],
)
def test_the_level_is_the_first_listed_parameter_the_device_reports(
    data_root: Path, params: dict[int, str], level: int | None
) -> None:
    _write(data_root, [{"param": 1101, "levels": {"0": None, "200": 100}}, {"param": 6001}])
    assert battery_level("T0001", params) == level


@pytest.mark.parametrize("code", [None, "T9ZZ9", "not a code!"])
def test_a_model_without_a_file_reads_1101_as_reported(code: str | None) -> None:
    assert battery_reads(code) == DEFAULT_BATTERY_READS == (BatteryRead(1101),)
    assert battery_level(code, {1101: "255", 6001: "40"}) == 255
    assert battery_level(code, {1101: "-1"}) is None


def test_a_file_declaring_a_battery_without_reads_reads_1101_as_reported(
    data_root: Path,
) -> None:
    _write(data_root, None)
    assert battery_reads("T0001") == DEFAULT_BATTERY_READS
    assert battery_level("T0001", {1101: "0", 6001: "40"}) == 0


@pytest.mark.parametrize("battery", [None, [{"param": 1101}]])
def test_a_file_declaring_no_battery_value_has_no_level(data_root: Path, battery: object) -> None:
    """The eufy app shows a battery level only for a model whose thing description declares
    ``battery_value``: without it, no parameter is read, whatever the file lists."""
    _write(data_root, battery, declared=False)
    assert battery_reads("T0001") == ()
    assert battery_level("T0001", {1101: "49", 6001: "40"}) is None


def _declared_battery_params(code: str) -> tuple[int, ...]:
    """The percentage reads declared in the bundled model before voltage conversion."""
    root = importlib.resources.files("eufy_home_security.devices.data.models")
    data = json.loads(root.joinpath(f"{code}.json").read_text(encoding="utf-8"))
    if "battery_value" not in data["settings"]:
        return ()
    return tuple(entry["param"] for entry in data.get("battery") or [{"param": 1101}])


@pytest.mark.parametrize("code", bundled_codes())
def test_every_bundled_model_has_a_level_only_where_it_declares_battery_value(code: str) -> None:
    scale = battery_voltage_scale(code)
    expected = tuple(
        param for param in _declared_battery_params(code) if scale is None or param != scale.param
    )
    reads = battery_reads(code)
    assert tuple(read.param for read in reads) == expected
    params = {read.param: "49" for read in (*reads, *DEFAULT_BATTERY_READS)}
    assert (battery_level(code, params) is not None) is bool(expected)
    if scale is not None:
        assert battery_level(code, {scale.param: "30"}) is None


@pytest.mark.parametrize(
    ("code", "params", "level"),
    [
        ("T85P1", {1101: "255"}, None),  # its handler reads 0 and 255 as no level
        ("T85P1", {1101: "0"}, None),
        ("T85P1", {1101: "57"}, 57),
        ("T8503", {6001: "40"}, 40),  # its handler reads 1101 and 6001
        ("T8503", {1101: "30", 6001: "40"}, 30),
        ("T8160", {1101: "255"}, 255),  # 1101 as reported
        ("T8160", {6001: "40"}, None),
        ("T90C0", {1101: "57"}, 57),  # declares battery_value, names no read: 1101
        ("T8910", {1101: "30", 1601: "0"}, None),
        ("T8910", {1101: "32", 1601: "0"}, None),
        ("T8970", {1101: "49", 1601: "0"}, None),  # declares no battery_value
        ("T8030", {1101: "49"}, None),
    ],
)
def test_bundled_models_read_their_battery_as_their_file_says(
    code: str, params: dict[int, str], level: int | None
) -> None:
    assert battery_level(code, params) == level


@pytest.mark.parametrize(
    ("code", "params", "level"),
    [
        ("T8520", {6001: "55"}, 55),
        ("t8520", {6001: "55"}, 55),
        ("T8520", {1101: "30", 6001: "55"}, 55),  # the lock page's parameter first
        ("T8520", {1101: "30"}, 30),  # the model's own read where the lock reports no other
        ("T8520", {1101: "30", 6001: "0"}, None),  # reported, and no level
        ("T8520", {6001: "255"}, None),
        ("T8520", {6001: "-1"}, None),
        ("T8503", {1101: "30", 6001: "55"}, 55),
        ("T85P1", {1101: "255"}, None),  # the model's own read keeps its levels
        ("T8530", {1101: "30", 6001: "55"}, 30),  # a video lock
        ("T8530", {6001: "55"}, None),
        ("T8170", {6001: "55"}, None),  # a camera
        ("T9ZZ9", {6001: "55"}, None),
    ],
)
def test_a_lock_on_its_own_reads_its_own_battery_parameter_first(
    code: str, params: dict[int, str], level: int | None
) -> None:
    assert battery_level(code, params, standalone=True) == level


@pytest.mark.parametrize("code", bundled_codes())
def test_only_a_lock_without_a_camera_reads_another_parameter_on_its_own(code: str) -> None:
    model = model_for_serial(code)
    assert model is not None
    paired, alone = battery_reads(code), battery_reads(code, standalone=True)
    if model.kind is DeviceKind.LOCK and not model.has_camera:
        assert alone == (LOCK_BATTERY_READ, *(r for r in paired if r.param != 6001))
        assert len(alone) == 2
    else:
        assert alone == paired


@pytest.mark.parametrize(
    ("battery", "match"),
    [
        ({"param": 1101}, "not a list"),
        ([1101], r"\{param, levels\}"),
        ([{"param": 1101, "map": {}}], r"\{param, levels\}"),
        ([{"levels": {}}], "no parameter id"),
        ([{"param": "1101"}], "no parameter id"),
        ([{"param": True}], "no parameter id"),
        ([{"param": 0}], "no parameter id"),
        ([{"param": 65536}], "no parameter id"),
        ([{"param": 1101, "levels": [0]}], "text -> level"),
        ([{"param": 1101, "levels": {"0": "1"}}], "text -> level"),
        ([{"param": 1101, "levels": {"0": False}}], "text -> level"),
        ([{"param": 1101}, {"param": 1101}], "listed twice"),
    ],
)
def test_a_malformed_battery_names_the_file(data_root: Path, battery: object, match: str) -> None:
    _write(data_root, battery)
    with pytest.raises(ModelDataError, match=rf"T0001\.json.*{match}"):
        battery_reads("T0001")


def test_the_boundary_parameter_ids_load(data_root: Path) -> None:
    _write(data_root, [{"param": 1}, {"param": 65535}])
    assert [r.param for r in battery_reads("T0001")] == [1, 65535]
