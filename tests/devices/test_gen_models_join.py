"""``scripts/gen_models_join.py``: labels, applies_when, group/order/page and source."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


_load("gen_models_codec")
join = _load("gen_models_join")

PN = "T0001"


def _td(*props: dict[str, Any], plugin_path: str | None = None) -> dict[str, Any]:
    return {
        "large_version": 7,
        "profile": {
            "plugin_path": plugin_path
            or f"https://cdn.example/product/2024/05/06/abc/{PN}Handle.mix.js"
        },
        "properties": list(props),
    }


def _enum(ident: str, *rows: tuple[str, str]) -> dict[str, Any]:
    return {
        "identifier": ident,
        "data_type": {
            "type": "enum",
            "specs": {"eunmList": [{"value": v, "desc": d} for v, d in rows]},
        },
    }


MODE = _enum("mode", ("0", "LONG_LIFE"), ("1", "BEST_VIEW"), ("3", "CUSTOM"))
TREE_MODE = {"enum": [["0", "0", "LONG_LIFE"], ["1", "1", "BEST_VIEW"], ["3", "2", "CUSTOM"]]}


def _settings() -> dict[str, Any]:
    return {
        "mode": {"kind": "enum", "values": [0, 1, 3]},
        "clip": {"kind": "range"},
        "flag": {"kind": "bool"},
        "alerts": {"kind": "bool"},
    }


def _tree(**over: Any) -> dict[str, Any]:
    tree: dict[str, Any] = {
        "gates": [],
        "pages": {},
        "positions": {},
        "properties": {"mode": TREE_MODE},
    }
    tree.update(over)
    return tree


def test_labels_take_the_app_title_and_fall_back_to_the_td_desc() -> None:
    settings = _settings()
    app = {"mode": [{"ui": "3", "wire": "2", "td": "CUSTOM", "app": "Custom Recording"}]}
    join.join(PN, settings, _td(MODE), app, None)
    assert settings["mode"]["labels"] == {
        "0": "Long life",
        "1": "Best view",
        "3": "Custom Recording",
    }


def test_labels_ignore_app_rows_for_values_the_td_does_not_have() -> None:
    settings = _settings()
    app = {"mode": [{"ui": "9", "wire": "9", "td": "x", "app": "Ghost"}]}
    counts = join.join(PN, settings, _td(MODE), app, None)
    assert "9" not in settings["mode"]["labels"]
    assert counts["labels:app row without TD value"] == 1


def test_non_int_enum_value_without_a_clean_label_uses_the_raw_desc_or_value() -> None:
    prop = _enum("tone", ("a", "钟声"), ("b", ""))
    settings: dict[str, Any] = {"tone": {"kind": "enum", "values": ["a", "b"]}}
    join.join(PN, settings, _td(prop), None, None)
    assert settings["tone"]["labels"] == {"a": "钟声", "b": "b"}


def test_only_enum_settings_get_labels() -> None:
    settings = _settings()
    join.join(PN, settings, _td(MODE), None, None)
    assert [k for k, v in settings.items() if "labels" in v] == ["mode"]


def test_value_gate_sets_applies_when_on_shown_settings() -> None:
    gate = {"when": {"mode": "CUSTOM"}, "shows": ["clip", "flag", "gone"], "page": "Custom"}
    present = {"when": {"mode": "present"}, "shows": ["alerts"], "page": "Home"}
    settings = _settings()
    counts = join.join(PN, settings, _td(MODE), None, _tree(gates=[gate, present]))
    assert settings["clip"]["applies_when"] == ["mode", 3]
    assert settings["flag"]["applies_when"] == ["mode", 3]
    assert "applies_when" not in settings["alerts"]
    assert counts["applies_when:shown not a setting"] == 1


def test_gate_desc_that_does_not_map_raises() -> None:
    gate = {"when": {"mode": "UNKNOWN"}, "shows": ["clip"], "page": "Custom"}
    with pytest.raises(join.GeneratorError, match=f"{PN}.*mode"):
        join.join(PN, _settings(), _td(MODE), None, _tree(gates=[gate]))


def test_identifier_shown_by_two_gates_raises() -> None:
    gates = [
        {"when": {"mode": "CUSTOM"}, "shows": ["clip"], "page": "A"},
        {"when": {"mode": "BEST_VIEW"}, "shows": ["clip"], "page": "B"},
    ]
    with pytest.raises(join.GeneratorError, match=f"{PN}.*clip"):
        join.join(PN, _settings(), _td(MODE), None, _tree(gates=gates))


def test_setting_model_config_gives_group_order_and_page() -> None:
    positions = {
        "setting_model_config": {"SettingsNotification": ["alerts#B#1", "flag#A#2"]},
        "player_model_config": {"Live": ["clip#C#4"]},
    }
    settings = _settings()
    join.join(PN, settings, _td(MODE), None, _tree(positions=positions))
    assert {k: settings["alerts"][k] for k in ("group", "order", "page")} == {
        "group": "B",
        "order": 1,
        "page": "SettingsNotification",
    }
    assert settings["flag"]["group"] == "A"
    assert not {"group", "order", "page"} & set(settings["clip"])


def test_setting_model_config_entry_without_section_keeps_only_the_page() -> None:
    positions = {"setting_model_config": {"SettingsNotification": ["alerts##"]}}
    settings = _settings()
    join.join(PN, settings, _td(MODE), None, _tree(positions=positions))
    assert settings["alerts"]["page"] == "SettingsNotification"
    assert "group" not in settings["alerts"]
    assert "order" not in settings["alerts"]


def test_identifier_on_two_settings_pages_has_no_position() -> None:
    positions = {"setting_model_config": {"Home": ["alerts#A#1"], "General": ["alerts#B#1"]}}
    settings = _settings()
    join.join(PN, settings, _td(MODE), None, _tree(positions=positions))
    assert not {"group", "order", "page"} & set(settings["alerts"])


def test_page_precedence_gate_then_config_then_single_route() -> None:
    gate = {"when": {"mode": "CUSTOM"}, "shows": ["clip"], "page": "Custom"}
    positions = {"setting_model_config": {"Config": ["clip#A#1", "flag#A#2"]}}
    pages = {
        "g1": [{"route": "OnlyRoute", "props": ["alerts", "clip"]}],
        "g2": [
            {"route": "R1", "props": ["mode"]},
            {"route": "R2", "props": ["mode", "clip"]},
        ],
    }
    settings = _settings()
    tree = _tree(gates=[gate], positions=positions, pages=pages)
    join.join(PN, settings, _td(MODE), None, tree)
    assert settings["clip"]["page"] == "Custom"
    assert settings["flag"]["page"] == "Config"
    assert settings["alerts"]["page"] == "OnlyRoute"
    assert "page" not in settings["mode"]


def test_model_without_tree_gets_no_ui_placement() -> None:
    settings = _settings()
    join.join(PN, settings, _td(MODE), None, None)
    assert not any({"group", "order", "page", "applies_when"} & set(v) for v in settings.values())


def _titles(**over: Any) -> dict[str, Any]:
    titles: dict[str, Any] = {
        "titles": {
            "clip": {"title": "Clip length"},
            "flag": {"title": "Flag", "kind": "enum"},
            "mode": {"title": " Mode title "},
        },
        "models": {PN: {"mode": {"title": "Model mode"}}},
        "units": {"clip": {"unit": "s", "page": "Custom"}},
        "variants": {"alerts": {"primary": "flag", "kind": "bool"}},
    }
    titles.update(over)
    return titles


RN_TREE = {"settings_ui": "rn"}


def test_names_take_the_models_title_then_the_identifiers_matching_kind() -> None:
    settings = _settings()
    settings["clip__v1"] = {"kind": "range"}
    counts = join.join(PN, settings, _td(MODE), None, _tree(**RN_TREE), titles=_titles())
    names = {k: v.get("name") for k, v in settings.items()}
    assert names == {
        "mode": "Model mode",
        "clip": "Clip length",
        "flag": None,
        "alerts": None,
        "clip__v1": "Clip length",
    }
    assert counts["name:app"] == 3


def test_app_titles_become_sentence_case_names() -> None:
    settings = _settings()
    titles = _titles(titles={"clip": {"title": "Continuous Tracking Time"}})
    join.join(PN, settings, _td(MODE), None, _tree(**RN_TREE), titles=titles)
    assert settings["clip"]["name"] == "Continuous tracking time"


def test_app_title_another_setting_is_named_is_not_applied() -> None:
    settings = _settings()
    settings["flag_v"] = {"kind": "bool"}
    titles = _titles(
        titles={"clip": {"title": "Flag"}, "alerts": {"title": "Same"}, "flag_v": {"title": "same"}}
    )
    counts = join.join(PN, settings, _td(MODE), None, _tree(**RN_TREE), titles=titles)
    assert not any("name" in settings[k] for k in ("clip", "alerts", "flag_v"))
    assert counts["name:app title shared with another setting"] == 3


def test_variants_of_one_primary_may_share_its_title() -> None:
    settings = _settings()
    settings["mode__v1"] = {"kind": "enum"}
    join.join(PN, settings, _td(MODE), None, _tree(**RN_TREE), titles=_titles())
    assert settings["mode"]["name"] == settings["mode__v1"]["name"] == "Model mode"


def test_app_unit_applies_on_its_page_and_wins_over_the_td() -> None:
    gate = {"when": {"mode": "CUSTOM"}, "shows": ["clip"], "page": "Custom"}
    settings = _settings()
    settings["clip"].update(min=5, max=60)
    tree = _tree(gates=[gate], **RN_TREE)
    counts = join.join(PN, settings, _td(MODE), None, tree, titles=_titles())
    assert settings["clip"]["unit"] == "s"
    assert counts["unit:app"] == 1
    elsewhere = _settings()
    join.join(PN, elsewhere, _td(MODE), None, _tree(**RN_TREE), titles=_titles())
    assert "unit" not in elsewhere["clip"]
    days = _settings()
    days["clip"]["unit"] = "d"
    counts = join.join(PN, days, _td(MODE), None, tree, titles=_titles())
    assert days["clip"]["unit"] == "s"
    assert counts["unit:app replaces TD"] == 1
    native = _settings()
    native["clip"].update(unit="d", page="Custom")
    join.join(PN, native, _td(MODE), None, _tree(settings_ui="native"), titles=_titles())
    assert native["clip"]["unit"] == "d"


def test_a_pageless_app_unit_applies_on_every_model_and_none_drops_the_td_unit() -> None:
    units = {"clip": {"unit": None, "page": None}, "flag": {"unit": "s", "page": None}}
    for tree in (None, _tree(settings_ui="native"), _tree(**RN_TREE)):
        settings = _settings()
        settings["clip"]["unit"] = "d"
        settings["clip__v1"] = {"kind": "range", "unit": "d"}
        counts = join.join(PN, settings, _td(MODE), None, tree, titles=_titles(units=units))
        assert "unit" not in settings["clip"]
        assert "unit" not in settings["clip__v1"]
        assert settings["flag"]["unit"] == "s"
        assert counts["unit:app drops TD unit"] == 2
        assert counts["unit:app"] == 1


def test_app_meanings_apply_to_the_identifier_and_its_variants_on_every_model() -> None:
    meanings = {
        "flag": {"meaning": "opening"},
        "clip": {"meaning": "timestamp"},
        "mode": {"meaning": "tamper"},
    }
    for tree in (None, _tree(settings_ui="native"), _tree(**RN_TREE)):
        settings = _settings()
        settings["flag__v2"] = {"kind": "bool"}
        counts = join.join(PN, settings, _td(MODE), None, tree, titles=_titles(meanings=meanings))
        got = {k: v.get("meaning") for k, v in settings.items()}
        assert got == {
            "mode": None,
            "clip": "timestamp",
            "flag": "opening",
            "alerts": None,
            "flag__v2": "opening",
        }
        assert counts["meaning:app"] == 3
        assert counts["meaning:binary on a non-bool"] == 1


def test_an_app_meaning_wins_over_the_td_unit_meaning() -> None:
    settings = _settings()
    settings["clip"]["meaning"] = "temperature"
    meanings = {"clip": {"meaning": "timestamp"}}
    join.join(PN, settings, _td(MODE), None, None, titles=_titles(meanings=meanings))
    assert settings["clip"]["meaning"] == "timestamp"


@pytest.mark.parametrize("rule", [{"meaning": "door"}, {}, {"meaning": None}])
def test_a_meaning_rule_naming_no_meaning_is_refused(rule: dict[str, Any]) -> None:
    with pytest.raises(join.GeneratorError, match="flag is not a meaning"):
        join.join(PN, _settings(), _td(MODE), None, None, titles=_titles(meanings={"flag": rule}))


def test_names_and_units_need_a_model_on_the_rn_settings_screens() -> None:
    settings = _settings()
    join.join(PN, settings, _td(MODE), None, _tree(settings_ui="native"), titles=_titles())
    join.join(PN, settings, _td(MODE), None, None, titles=_titles())
    assert not any({"name", "unit"} & set(v) for v in settings.values())


def test_a_native_screen_model_takes_only_its_own_native_titles() -> None:
    titles = _titles(native_models={PN: {"clip": {"title": "Native clip"}}})
    native = _settings()
    join.join(PN, native, _td(MODE), None, _tree(settings_ui="native"), titles=titles)
    assert {k: v.get("name") for k, v in native.items() if "name" in v} == {"clip": "Native clip"}
    assert not any("unit" in v for v in native.values())
    rn = _settings()
    join.join(PN, rn, _td(MODE), None, _tree(**RN_TREE), titles=titles)
    assert rn["clip"]["name"] == "Clip length"
    untreed = _settings()
    join.join(PN, untreed, _td(MODE), None, None, titles=titles)
    assert not any("name" in v for v in untreed.values())


def test_a_native_title_another_setting_is_named_is_not_applied() -> None:
    settings = _settings()
    titles = _titles(native_models={PN: {"clip": {"title": "Flag"}}})
    counts = join.join(PN, settings, _td(MODE), None, _tree(settings_ui="native"), titles=titles)
    assert "name" not in settings["clip"]
    assert counts["name:app title shared with another setting"] == 1


def test_variant_of_marks_versioned_and_listed_identifiers() -> None:
    settings = _settings()
    settings.update(
        {"mode__v1": {"kind": "enum"}, "mode__v2": {"kind": "enum"}, "orphan__v1": {"kind": "bool"}}
    )
    counts = join.join(PN, settings, _td(MODE), None, None, titles=_titles())
    marks = {k: v["variant_of"] for k, v in settings.items() if "variant_of" in v}
    assert marks == {"mode__v1": "mode", "mode__v2": "mode", "alerts": "flag"}
    assert counts["variant_of"] == 3


def test_listed_variant_needs_its_kind_and_a_present_primary() -> None:
    other_kind = _titles(variants={"alerts": {"primary": "flag", "kind": "enum"}})
    no_primary = _titles(variants={"alerts": {"primary": "gone"}})
    for titles in (other_kind, no_primary):
        settings = _settings()
        join.join(PN, settings, _td(MODE), None, None, titles=titles)
        assert "variant_of" not in settings["alerts"]


def test_variant_chain_resolves_to_the_primary_and_a_cycle_raises() -> None:
    chain = _titles(variants={"alerts": {"primary": "flag"}, "flag": {"primary": "clip"}})
    settings = _settings()
    join.join(PN, settings, _td(MODE), None, None, titles=chain)
    assert (settings["alerts"]["variant_of"], settings["flag"]["variant_of"]) == ("clip", "clip")
    cycle = _titles(variants={"alerts": {"primary": "flag"}, "flag": {"primary": "alerts"}})
    with pytest.raises(join.GeneratorError, match=f"{PN}: variant cycle"):
        join.join(PN, _settings(), _td(MODE), None, None, titles=cycle)


def test_empty_app_title_raises() -> None:
    titles = _titles(titles={"clip": {"title": " "}})
    with pytest.raises(join.GeneratorError, match=f"{PN}: clip"):
        join.join(PN, _settings(), _td(MODE), None, _tree(**RN_TREE), titles=titles)


def test_without_titles_no_name_unit_or_variant() -> None:
    settings = _settings()
    settings["mode__v1"] = {"kind": "enum"}
    join.join(PN, settings, _td(MODE), None, _tree(**RN_TREE))
    assert not any({"name", "variant_of"} & set(v) for v in settings.values())


def _station() -> dict[str, Any]:
    return {
        "assist": {"kind": "bool", "access": "rw", "default": False},
        "pin_set": {
            "kind": "bool",
            "access": "rw",
            "read": {"param": 1670, "map": None},
            "write": {"cmd": 1350, "subCmd": 1670, "params": {"value": "$v:int"}},
            "control": "switch",
        },
        "radio": {
            "kind": "enum",
            "access": "rw",
            "values": [0, 1],
            "labels": {"0": "EU", "1": "US"},
            "read": {"param": 1296, "map": {"": 1, "EU": 0, "US": 1}},
            "note": "round trip does not return the written value",
        },
        "radio_text": {"kind": "string", "access": "ro"},
        "siren": {"kind": "enum", "access": "rw", "values": [0, 3]},
        "siren__v1": {"kind": "enum", "access": "rw", "values": [0]},
        "notify": {"kind": "flags", "flags": {"0": 64, "1": 16, "7": 512}, "labels": {"7": "Fob"}},
    }


HAND = {
    "defaults": {"assist": {"value": True, "models": [PN]}},
    "read_only": {"pin_set": {}},
    "read_empty": {"radio": {"value": 0}},
    "labels": {"radio": {"labels": {"0": "Standard", "1": "Performance (beta)"}}},
    "advanced": {"radio": {"note": "Standard reduces the range", "kind": "enum"}},
    "excluded": {"siren": {}},
    "held_members": {"notify": {"4": "another parameter", "7": "bit unknown"}},
}


def test_hand_default_applies_on_its_listed_models_only() -> None:
    settings = _station()
    counts = join.join(PN, settings, _td(), None, None, titles=_titles(**HAND))
    assert settings["assist"]["default"] is True
    assert counts["default:app"] == 1
    other = _station()
    join.join("T0002", other, _td(), None, None, titles=_titles(**HAND))
    assert other["assist"]["default"] is False


@pytest.mark.parametrize("value", [1, "on", None])
def test_hand_default_outside_the_domain_raises(value: object) -> None:
    titles = _titles(defaults={"assist": {"value": value, "models": [PN]}})
    with pytest.raises(join.GeneratorError, match=f"{PN}: assist default"):
        join.join(PN, _station(), _td(), None, None, titles=titles)


def test_read_empty_maps_an_empty_read_to_the_apps_value() -> None:
    settings = _station()
    counts = join.join(PN, settings, _td(), None, None, titles=_titles(**HAND))
    assert settings["radio"]["read"]["map"] == {"": 0, "EU": 0, "US": 1}
    assert counts["read:empty as the app"] == 1
    bad = _titles(read_empty={"radio": {"value": 7}})
    with pytest.raises(join.GeneratorError, match=f"{PN}: radio empty read"):
        join.join(PN, _station(), _td(), None, None, titles=bad)


def test_read_only_setting_keeps_its_read_and_drops_its_write() -> None:
    settings = _station()
    join.join(PN, settings, _td(), None, None, titles=_titles(**HAND))
    assert settings["pin_set"] == {
        "kind": "bool",
        "access": "ro",
        "read": {"param": 1670, "map": None},
        "note": join.STATUS_NOTE,
    }


def test_advanced_setting_takes_hand_labels_and_the_warning_after_its_note() -> None:
    settings = _station()
    counts = join.join(PN, settings, _td(), None, None, titles=_titles(**HAND))
    radio = settings["radio"]
    assert radio["labels"] == {"0": "Standard", "1": "Performance (beta)"}
    assert radio["advanced"] is True
    assert radio["note"] == "round trip does not return the written value; " + (
        "Standard reduces the range"
    )
    assert "advanced" not in settings["radio_text"]
    assert (counts["labels:hand"], counts["advanced"]) == (2, 1)


def test_hand_labels_for_a_value_the_setting_lacks_raise() -> None:
    titles = _titles(labels={"radio": {"labels": {"2": "Ghost"}}})
    with pytest.raises(join.GeneratorError, match=f"{PN}: radio hand labels"):
        join.join(PN, _station(), _td(), None, None, titles=titles)


def test_excluded_identifier_and_its_versions_are_dropped() -> None:
    settings = _station()
    counts = join.join(PN, settings, _td(), None, None, titles=_titles(**HAND))
    assert not {"siren", "siren__v1"} & set(settings)
    assert counts["excluded"] == 2


def test_a_gate_on_an_excluded_identifier_raises() -> None:
    settings = _station()
    settings["assist"]["applies_when"] = ["siren", 3]
    with pytest.raises(join.GeneratorError, match=f"{PN}: assist applies when excluded siren"):
        join.join(PN, settings, _td(), None, None, titles=_titles(**HAND))


def test_held_members_leave_the_flags_and_their_labels() -> None:
    settings = _station()
    counts: dict[str, int] = {}
    join.hold_members(PN, settings, _titles(**HAND), counts)
    assert settings["notify"] == {"kind": "flags", "flags": {"0": 64, "1": 16}, "labels": {}}
    assert counts == {"flags:member held": 1}
    join.hold_members(PN, settings, None, counts)
    assert counts == {"flags:member held": 1}


def test_holding_every_member_raises() -> None:
    settings = _station()
    titles = _titles(held_members={"notify": {"0": "x", "1": "x", "7": "x"}})
    with pytest.raises(join.GeneratorError, match=f"{PN}: notify would keep no flags member"):
        join.hold_members(PN, settings, titles, {})


def test_source_block_from_td_and_app_version() -> None:
    assert join.source_block(_td(), "9.9.9") == {
        "td_version": 7,
        "handler": f"{PN}Handle.mix.js",
        "handler_date": "2024-05-06",  # hygiene: ok (parsed from the synthetic path)
        "app_version": "9.9.9",
    }


def test_source_block_without_a_date_segment_raises() -> None:
    td = _td(plugin_path=f"https://cdn.example/product/abc/{PN}Handle.mix.js")
    with pytest.raises(join.GeneratorError, match="date"):
        join.source_block(td, "9.9.9")


def test_join_does_not_touch_its_inputs() -> None:
    app = {"mode": [{"ui": "3", "wire": "2", "td": "CUSTOM", "app": "Custom"}]}
    gate = {"when": {"mode": "CUSTOM"}, "shows": ["clip"], "page": "Custom"}
    tree = _tree(gates=[gate], **RN_TREE)
    titles = _titles(**HAND)
    before = copy.deepcopy((app, tree, titles))
    join.join(PN, _settings(), _td(MODE), app, tree, titles=titles)
    assert (app, tree, titles) == before


def test_generated_t8160_custom_recording_settings_apply_when_mode_is_3() -> None:
    path = ROOT / "src" / "eufy_home_security" / "devices" / "data" / "models" / "T8160.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    settings = doc["settings"]
    assert set(doc["source"]) == {"td_version", "handler", "handler_date", "app_version"}
    assert 3 in settings["power_manager_mode"]["values"]
    for ident in ("video_clip_length", "trigger_interval_time", "motion_stop_end_early"):
        assert settings[ident]["applies_when"] == ["power_manager_mode", 3]
        assert settings[ident]["access"] == "rw"


@pytest.mark.parametrize(
    ("raw", "minimum", "maximum", "unit"),
    [
        ("s", 2, 60, "s"),
        ("秒", None, None, "s"),
        ("毫秒", None, None, "ms"),
        ("day", 10, 120, None),
        ("天", 10, 120, None),
        ("音量", 1, 100, "%"),
        ("音量", 0, 100, "%"),
        ("音量", 1, 63, None),
        ("音量", 0, 10, None),
        ("无", 0, 1, None),
        ("个", 1, 2, None),
        ("degree", 0, 100, None),
        ("decibel", 0, 100, None),
    ],
)
def test_vendor_units_normalise_to_setting_units(
    raw: str, minimum: int | None, maximum: int | None, unit: str | None
) -> None:
    assert join.normalise_unit(PN, "x", raw, minimum, maximum) == unit


@pytest.mark.parametrize(
    ("raw", "minimum", "maximum"), [("音量", None, None), ("音量", 1, None), ("lux", 0, 100)]
)
def test_unmapped_vendor_unit_raises_naming_model_and_identifier(
    raw: str, minimum: int | None, maximum: int | None
) -> None:
    with pytest.raises(join.GeneratorError, match=rf"{PN}: speaker_volume unit"):
        join.normalise_unit(PN, "speaker_volume", raw, minimum, maximum)


def test_an_unmapped_unit_is_a_generator_error_from_the_librarys_value_error() -> None:
    from eufy_home_security.devices.settings import SettingUnit  # noqa: PLC0415

    assert join.normalise_unit(PN, "x", "音量", 0, 100) == SettingUnit.PERCENT.value
    with pytest.raises(join.GeneratorError) as raised:
        join.normalise_unit(PN, "x", "lux", 0, 100)
    assert isinstance(raised.value.__cause__, ValueError)


_STORAGE = {
    "kind": "enum",
    "labels": {"0": "Only Events", "1": "Continuous Recording and Events"},
    "td": "replace",
    "source": "screen",
}
_VOLUME = {"kind": "range", "min": 1, "max": 26, "step": 1, "td": "fill", "source": "screen"}


def _prop(ident: str, dtype: str, specs: dict[str, Any]) -> dict[str, Any]:
    return {"identifier": ident, "access_mode": "RW", "data_type": {"type": dtype, "specs": specs}}


def _domain_of(td: dict[str, Any], ident: str) -> dict[str, Any]:
    domain: dict[str, Any] = next(
        p["data_type"] for p in td["properties"] if p["identifier"] == ident
    )
    return domain


def test_a_replace_domain_overrides_the_td_range_and_keeps_its_default() -> None:
    td = _td(_prop("storage", "int", {"min": "0", "max": "1", "step": "1", "defaultValue": "1"}))
    counts: dict[str, int] = {}
    out = join.apply_domains(PN, td, {"domains": {"storage": _STORAGE}}, counts)
    dtype = _domain_of(out, "storage")
    assert dtype["type"] == "enum"
    assert dtype["specs"]["defaultValue"] == "1"
    assert [(r["value"], r["desc"]) for r in dtype["specs"]["eunmList"]] == [
        ("0", "Only Events"),
        ("1", "Continuous Recording and Events"),
    ]
    assert counts == {"domain:app replace": 1}
    assert _domain_of(td, "storage")["type"] == "int"  # input untouched


def test_a_replace_domain_keeps_the_td_default_marks_of_an_enum() -> None:
    rows = [
        {"value": "0", "desc": "x", "isDefault": 1},
        {"value": "1", "desc": "y", "isDefault": 0},
    ]
    td = _td(_prop("storage", "enum", {"eunmList": rows}))
    out = join.apply_domains(PN, td, {"domains": {"storage": _STORAGE}}, {})
    marks = [(r["value"], r["isDefault"]) for r in _domain_of(out, "storage")["specs"]["eunmList"]]
    assert marks == [("0", 1), ("1", 0)]


def test_a_fill_domain_applies_only_where_the_td_declares_none() -> None:
    td = _td(
        _prop("vol", "int", {}),
        _prop("vol__v2", "int", {"min": 0, "max": 26, "step": 1}),
    )
    counts: dict[str, int] = {}
    out = join.apply_domains(PN, td, {"domains": {"vol": _VOLUME}}, counts)
    assert _domain_of(out, "vol")["specs"] == {"min": 1, "max": 26, "step": 1}
    assert _domain_of(out, "vol__v2")["specs"] == {"min": 0, "max": 26, "step": 1}
    assert counts == {"domain:app fill": 1}


def test_a_domain_reaches_a_versioned_identifier() -> None:
    td = _td(_prop("storage__v1", "int", {}))
    out = join.apply_domains(PN, td, {"domains": {"storage": _STORAGE}}, {})
    assert _domain_of(out, "storage__v1")["type"] == "enum"


@pytest.mark.parametrize(
    "rule",
    [
        {**_STORAGE, "source": None},
        {**_STORAGE, "td": "always"},
        {**_STORAGE, "labels": {}},
        {**_STORAGE, "labels": {"a": "x"}},
        {**_STORAGE, "labels": {"0": " "}},
        {**_VOLUME, "max": "26"},
        {**_VOLUME, "min": True},
        {**_VOLUME, "max": 1},
        {**_VOLUME, "step": 0},
        {**_VOLUME, "kind": "bool"},
        {**_STORAGE, "fallback": 2},
        {**_STORAGE, "fallback": True},
        {**_VOLUME, "fallback": 1},
        "enum",
    ],
)
def test_a_malformed_domain_rule_is_a_generator_error(rule: Any) -> None:
    with pytest.raises(join.GeneratorError, match="domain"):
        join.apply_domains(PN, _td(), {"domains": {"x": rule}}, {})


def test_domains_must_be_a_mapping() -> None:
    with pytest.raises(join.GeneratorError, match="domains"):
        join.apply_domains(PN, _td(), {"domains": ["x"]}, {})


def test_structured_marks_the_identifier_and_its_variants_and_keeps_the_control() -> None:
    settings: dict[str, dict[str, Any]] = {
        "sched": {"kind": "string", "control": "text", "access": "rw"},
        "sched__v1": {"kind": "string"},
        "sched__v2": {"kind": "string", "structured": True},
        "other": {"kind": "string", "control": "text"},
    }
    counts: dict[str, int] = {}
    join.mark_structured(PN, settings, {"structured": {"sched": {"source": "s"}}}, counts)
    assert settings["sched"] == {
        "kind": "string",
        "control": "text",
        "access": "rw",
        "structured": True,
    }
    assert settings["sched__v1"]["structured"] is True
    assert "structured" not in settings["other"]
    assert counts == {"structured:app": 2}


def test_a_structured_rule_without_a_source_is_a_generator_error() -> None:
    with pytest.raises(join.GeneratorError, match="structured"):
        join.mark_structured(PN, {}, {"structured": {"sched": {}}}, {})


_RECORDING = {
    "kind": "enum",
    "labels": {"2": "Event-based", "3": "Continuous"},
    "td": "replace",
    "fallback": 3,
    "source": "screen",
}


@pytest.mark.parametrize(
    ("rule", "default"),
    [(_RECORDING, "3"), ({**_RECORDING, "fallback": None}, None), (_STORAGE, None)],
    ids=["fallback", "none", "no-fallback"],
)
def test_a_td_default_outside_the_labels_becomes_the_fallback_or_is_dropped(
    rule: dict[str, Any], default: str | None
) -> None:
    td = _td(_prop("rec", "int", {"defaultValue": "7"}))
    counts: dict[str, int] = {}
    specs = _domain_of(join.apply_domains(PN, td, {"domains": {"rec": rule}}, counts), "rec")[
        "specs"
    ]
    assert specs.get("defaultValue") == default
    assert counts["domain:default outside the labels"] == 1


def test_a_td_default_inside_the_labels_stays_whatever_the_fallback() -> None:
    td = _td(_prop("rec", "int", {"defaultValue": "2"}))
    out = join.apply_domains(PN, td, {"domains": {"rec": _RECORDING}}, {})
    assert _domain_of(out, "rec")["specs"]["defaultValue"] == "2"


def test_a_fill_domain_applies_to_a_string_the_td_leaves_open() -> None:
    td = _td(_prop("fmt", "string", {}), _prop("fmt__v1", "string", {"min": 0, "max": 1}))
    applied: dict[str, Any] = {}
    rule = {**_STORAGE, "td": "fill"}
    out = join.apply_domains(PN, td, {"domains": {"fmt": rule}}, {}, applied)
    assert _domain_of(out, "fmt")["type"] == "enum"
    assert _domain_of(out, "fmt__v1")["type"] == "string"  # a numeric range is a domain
    assert applied == {"fmt": rule}


def test_finish_domains_writes_the_screens_labels_and_the_read_fallback() -> None:
    settings: dict[str, dict[str, Any]] = {
        "rec": {
            "kind": "enum",
            "labels": {"2": "Event based", "3": "Continuous"},
            "read": {"param": 6010, "map": None},
            "contexts": [
                {"names": ["standalone"], "entry": {"read": {"param": 6011, "map": None}}},
                {"names": ["HB3"], "entry": {"read": None}},
            ],
        },
        "vol": {"kind": "range", "read": {"param": 1, "map": None}},
        "other": {"kind": "enum", "labels": {"2": "x"}, "read": {"param": 2, "map": None}},
    }
    counts: dict[str, int] = {}
    applied = {"rec": _RECORDING, "vol": _VOLUME, "gone": _RECORDING}
    join.finish_domains(settings, applied, counts)
    rec = settings["rec"]
    assert rec["labels"] == {"2": "Event-based", "3": "Continuous"}
    assert rec["read"] == {"param": 6010, "map": None, "fallback": 3}
    assert rec["contexts"][0]["entry"]["read"]["fallback"] == 3
    assert rec["contexts"][1]["entry"] == {"read": None}
    assert settings["vol"] == {"kind": "range", "read": {"param": 1, "map": None}}
    assert settings["other"]["labels"] == {"2": "x"}
    assert "fallback" not in settings["other"]["read"]
    assert counts == {"domain:read fallback": 2}


@pytest.mark.parametrize(
    ("entry", "exit_", "motion", "expected"),
    [
        (False, False, False, {}),
        (False, False, True, {}),
        (True, False, False, {}),
        (True, False, True, {}),
        (False, True, False, {}),
        (False, True, True, {}),
        (True, True, False, {}),
        (True, True, True, {"motion_test": True}),
    ],
)
def test_motion_test_block(
    entry: bool, exit_: bool, motion: bool, expected: dict[str, bool]
) -> None:
    actions = [{"identifier": "unrelated"}]
    properties = [{"identifier": "unrelated_property"}]
    if entry:
        actions.append({"identifier": "sensor_entry_test_mode"})
    if exit_:
        actions.append({"identifier": "sensor_exit_test_mode"})
    if motion:
        properties.append({"identifier": "sensor_motion_trigger_time"})
    td = {"actions": actions, "properties": properties}
    assert join.motion_test_block(td) == expected
