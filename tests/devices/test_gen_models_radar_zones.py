"""The settings generator turns a radar mode whose write sends the whole zone into the
zone's distance settings (scripts/gen_models.py ``apply_radar_zones``, title file
``radar_zones``): the Standard distance and one distance per angle, written through the
library's zone codec."""

from __future__ import annotations

import copy
import dataclasses
import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from eufy_home_security.devices.model_settings import WriteContext, WritePath
from eufy_home_security.devices.model_settings import _build as build_setting
from eufy_home_security.devices.radar_zones import encode_rows

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gen_models = _load("gen_models")

PN = "T9ZZ8"
MODE = "radar_mode"
STANDARD = "radar_standard"
ADVANCED = "radar_advanced"
LABELS = {str(d): f"{d} ft" for d in range(1, 6)}
RULE: dict[str, Any] = {"standard": STANDARD, "advanced": ADVANCED, "labels": LABELS, "source": "-"}
TITLES = {"radar_zones": {MODE: RULE}}
MODE_ENTRY: dict[str, Any] = {
    "access": "rw",
    "control": "select",
    "kind": "enum",
    "values": [0, 1],
    "labels": {"0": "Standard", "1": "Advanced"},
    "read": {"param": 2705, "map": None, "member": "model"},
    "write": {
        "cmd": 1350,
        "subCmd": 2705,
        "params": {"block_list": [0, 0, 0, 65535, 65535], "model": "$v"},
        "update": {"needUpdate": True, "cmd": 2705, "paramValue": {"$map": {"0": "a", "1": "b"}}},
    },
}
TD_ENTRY: dict[str, Any] = {
    "access": "ro",
    "kind": "string",
    "note": "no handler write path",
    "read": None,
}
CHILD = WriteContext(
    standalone=False, channel=3, device_sn="T0000CHILDSN0001", station_sn="T0000STATION0001"
)


def _settings(**change: Any) -> dict[str, Any]:
    settings = {
        MODE: copy.deepcopy(MODE_ENTRY),
        STANDARD: copy.deepcopy(TD_ENTRY),
        ADVANCED: copy.deepcopy(TD_ENTRY),
    }
    settings.update(change)
    return settings


def _apply(settings: dict[str, Any], titles: dict[str, Any] = TITLES) -> dict[str, str]:
    counts: dict[str, int] = {}
    added: dict[str, str] = gen_models.apply_radar_zones(PN, settings, titles, counts)
    return added


def _zone(angle: int | None) -> dict[str, Any]:
    return {"param": 2705, "angle": angle}


def test_the_standard_distance_writes_the_zone_at_every_angle() -> None:
    settings = _settings()
    _apply(settings)
    assert settings[STANDARD] == {
        "access": "rw",
        "applies_when": [MODE, 0],
        "control": "select",
        "default": 3,
        "kind": "enum",
        "labels": LABELS,
        "read": {"param": 2705, "map": None, "zone": {"angle": None}},
        "values": [1, 2, 3, 4, 5],
        "write": {
            "cmd": 1350,
            "subCmd": 2705,
            "params": {"$zone": _zone(None)},
            "update": {
                "needUpdate": True,
                "cmd": 2705,
                "paramValue": {"$jsontext": {"$zone": _zone(None)}},
            },
        },
    }


def test_each_angle_gets_a_distance_setting_of_its_own() -> None:
    settings = _settings()
    added = _apply(settings)
    keys = [f"{ADVANCED}_angle_{c}" for c in "abcdefgh"]
    assert added == dict.fromkeys([STANDARD, *keys], MODE)
    assert settings[ADVANCED] == TD_ENTRY  # the description's own entry is kept
    for angle, key in enumerate(keys, start=1):
        entry = settings[key]
        assert entry["applies_when"] == [MODE, 1]
        assert entry["read"]["zone"] == {"angle": angle}
        assert entry["write"]["params"] == {"$zone": _zone(angle)}


def test_the_generated_entries_write_and_read_through_the_library() -> None:
    settings = _settings()
    _apply(settings)
    placed = {"section": "detection", "role": "setting"}  # assigned after the rule

    def setting(key: str) -> Any:
        return build_setting(PN, key, {**settings[key], **placed})

    rows = list(encode_rows((1, 2, 3, 4, 5, 4, 3, 2)))
    ctx = dataclasses.replace(CHILD, params={2705: f'{{"block_list":{rows},"model":1}}'})
    wire = setting(f"{ADVANCED}_angle_c").encode(5, ctx)
    assert (wire.path, wire.cmd) == (WritePath.SUB_1350, 2705)
    assert wire.params == {"block_list": list(encode_rows((1, 2, 5, 4, 5, 4, 3, 2))), "model": 1}
    assert setting(STANDARD).decode(wire.updates[0][1]) == 4


def test_a_model_without_the_distance_properties_gets_none() -> None:
    settings = _settings()
    del settings[STANDARD], settings[ADVANCED]
    assert _apply(settings) == {}
    assert set(settings) == {MODE}


@pytest.mark.parametrize(
    "mode",
    [
        {**TD_ENTRY},  # not written: the rule does not apply
        None,
    ],
)
def test_a_radar_mode_the_library_does_not_write_gets_no_zone(mode: Any) -> None:
    settings = _settings() if mode is None else _settings(**{MODE: mode})
    if mode is None:
        del settings[MODE]
    assert _apply(settings) == {}
    assert settings[STANDARD] == TD_ENTRY


@pytest.mark.parametrize(
    "write",
    [
        {**MODE_ENTRY["write"], "params": {"model": "$v"}},  # no rows
        {**MODE_ENTRY["write"], "subCmd": None},
        {**MODE_ENTRY["write"], "update": {"needUpdate": True, "cmd": 2706, "paramValue": "x"}},
    ],
)
def test_a_mode_write_that_sends_no_whole_zone_fails_the_model(write: dict[str, Any]) -> None:
    settings = _settings(**{MODE: {**MODE_ENTRY, "write": write}})
    with pytest.raises(gen_models.GeneratorError, match="radar zone"):
        _apply(settings)


def test_a_mode_whose_write_differs_by_context_fails_the_model() -> None:
    other = {"names": ["standalone"], "entry": {"write": {**MODE_ENTRY["write"], "subCmd": 7}}}
    settings = _settings(**{MODE: {**MODE_ENTRY, "contexts": [other]}})
    with pytest.raises(gen_models.GeneratorError, match="radar zone"):
        _apply(settings)


@pytest.mark.parametrize(
    "rule",
    [
        {**RULE, "labels": {"1": "1"}},
        {k: v for k, v in RULE.items() if k != "source"},
        {**RULE, "standard": 3},
    ],
)
def test_a_malformed_rule_fails_the_model(rule: dict[str, Any]) -> None:
    with pytest.raises(gen_models.GeneratorError, match="radar zone"):
        _apply(_settings(), {"radar_zones": {MODE: rule}})


def test_a_distance_setting_is_shown_where_its_radar_mode_is() -> None:
    zones = {STANDARD: MODE, f"{ADVANCED}_angle_a": MODE, "other": "unshown_mode"}
    shown = gen_models.zone_shown({MODE: "page", STANDARD: "card"}, zones)
    assert shown == {MODE: "page", STANDARD: "page", f"{ADVANCED}_angle_a": "page"}


@pytest.mark.parametrize("distances", [True, False], ids=["with distances", "mode only"])
def test_the_radar_mode_is_read_from_the_zone_as_the_app_reads_it(distances: bool) -> None:
    """The mode is the stored zone's (unreadable: the default zone's, Standard), and an
    unreported zone reads the default zone's mode."""
    settings = _settings()
    if not distances:
        del settings[STANDARD], settings[ADVANCED]
    _apply(settings)
    entry = settings[MODE]
    assert entry["read"] == {"param": 2705, "map": None, "zone": {"mode": True}}
    assert entry["default"] == 0
    mode = build_setting(PN, MODE, {**entry, "section": "detection", "role": "setting"})
    assert [mode.decode(raw) for raw in ('{"model":1}', "", "{}", '{"model":2}')] == [1, 0, 0, 1]


@pytest.mark.parametrize(
    "change",
    [
        {"read": {"param": 2706, "map": None, "member": "model"}},  # read from elsewhere
        {"read": None},
        {"values": [0, 1, 2], "labels": {"0": "a", "1": "b", "2": "c"}},
    ],
)
def test_a_radar_mode_that_is_no_zone_mode_fails_the_model(change: dict[str, Any]) -> None:
    settings = _settings(**{MODE: {**MODE_ENTRY, **change}})
    with pytest.raises(gen_models.GeneratorError, match="radar zone"):
        _apply(settings)
