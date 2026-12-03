"""The settings generator writes an enum whose app screen writes a JSON object per choice
(scripts/gen_models.py, title file ``screen_values`` with object values) where the thing
description types the property ``text``, reads it by the member that holds the choice,
checks every choice's round trip, and takes a domain's labels per settings UI.

Runs a synthetic handler through the real driver, so it needs Node.
"""

from __future__ import annotations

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


codec = _load("gen_models_codec")
join = _load("gen_models_join")
gen_models = _load("gen_models")

PN = "T9ZZ8"  # a product code named nowhere in the library

# view: {video_type, restore} -> 1350/2700, stored as the type's text, read back as the
# object. zone/zone_enum: {model} -> 1350/2705 with the default rows, stored as the body's
# JSON text, read back as that text with one more member. READ_SHIFT moves the member the
# read gives back (a handler whose read does not return the choice).
HANDLER = """
function parse(s) { return JSON.parse(s.slice(0, s.lastIndexOf("EOF;"))); }
const READ_SHIFT = @SHIFT@;
module.exports.controlDevice = function (s) {
  const m = parse(s);
  const ident = Object.keys(m.input)[0];
  if (m.action !== "setProperty") return JSON.stringify({ data: {} });
  const p = JSON.parse(m.input[ident])["payload-value"];
  if (ident === "view") {
    const body = { video_type: Number(p && p.video_type) || 0, restore: 1 };
    return JSON.stringify({ data: { p2p: { cmd: 1350, subCmd: 2700, params: body,
      update: { needUpdate: true, cmd: 2700, paramValue: String(body.video_type) } } } });
  }
  const model = p !== null && typeof p === "object" ? p.model : undefined;
  const body = { block_list: [0, 0, 0, 65535, 65535], model };
  return JSON.stringify({ data: { p2p: { cmd: 1350, subCmd: 2705, params: body,
    update: { needUpdate: true, cmd: 2705, paramValue: JSON.stringify(body) } } } });
};
module.exports.deviceStatus = function (s) {
  const m = parse(s);
  const get = (id) => (m.device.params || []).find((x) => x.param_type === id);
  const out = {};
  const v = get(2700);
  if (v) out.view = { video_type: Number(v.param_value) + READ_SHIFT, restore: 1 };
  const z = get(2705);
  if (z) {
    const stored = JSON.parse(z.param_value);
    const text = JSON.stringify({ ...stored, model: stored.model + READ_SHIFT, parsed: [] });
    out.zone = text;
    out.zone_enum = text;
  }
  return JSON.stringify({ data: { p2p: out } });
};
"""

TEXT = {"type": "text", "specs": {"defaultValue": None}}
ENUM = {"type": "enum", "specs": {"eunmList": [{"value": str(v)} for v in (0, 1, 2)]}}
VIEW_LABELS = {"2": "Upper left", "3": "Upper right", "12": "Split view"}
TITLES: dict[str, Any] = {
    "screen_values": {
        "view": {
            "values": {k: {"video_type": int(k), "restore": 1} for k in (*VIEW_LABELS, "14")},
            "models": {},
            "source": "-",
        },
        "zone": {"values": {"0": {"model": 0}, "1": {"model": 1}}, "models": {}, "source": "-"},
        "zone_enum": {
            "values": {"0": {"model": 0}, "1": {"model": 1}},
            "models": {},
            "source": "-",
        },
    },
    "domains": {
        "view": {
            "kind": "enum",
            "labels": VIEW_LABELS,
            "td": "fill",
            "source": "-",
            "settings_ui": {"native": {"labels": {**VIEW_LABELS, "14": "Mirror"}}},
        },
        "zone": {
            "kind": "enum",
            "labels": {"0": "Standard", "1": "Advanced"},
            "td": "fill",
            "source": "-",
        },
    },
}

pytestmark = pytest.mark.needs_node


def _generate(
    tmp_path: Path, *, shift: int = 0, tree: dict[str, Any] | None = None
) -> dict[str, Any]:
    folder = tmp_path / PN
    folder.mkdir()
    props = [
        {"identifier": ident, "access_mode": "RW", "data_type": dtype}
        for ident, dtype in (("view", TEXT), ("zone", TEXT), ("zone_enum", ENUM))
    ]
    td = {
        "large_version": 3,
        "profile": {"plugin_path": f"https://cdn.example/p/2024/05/06/x/{PN}Handle.mix.js"},
        "properties": props,
    }
    (folder / "td.json").write_text(json.dumps(td), encoding="utf-8")
    handler = HANDLER.replace("@SHIFT@", str(shift))
    (folder / f"{PN}Handle.mix.js").write_text(handler, encoding="utf-8")
    doc, _ = gen_models.generate(PN, tmp_path, titles=TITLES, tree=tree)
    settings: dict[str, Any] = doc["settings"]
    return settings


@pytest.fixture(scope="module")
def settings(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return _generate(tmp_path_factory.mktemp("cache"))


@pytest.mark.timeout(120)
def test_each_choice_is_written_as_the_object_its_screen_writes(settings: dict[str, Any]) -> None:
    view = settings["view"]
    assert (view["kind"], view["access"], view["values"]) == ("enum", "rw", [2, 3, 12])
    assert view["write"] == {
        "cmd": 1350,
        "subCmd": 2700,
        "params": {"video_type": "$v", "restore": 1},
        "update": {"needUpdate": True, "cmd": 2700, "paramValue": "$v:str"},
    }
    assert view["read"] == {"param": 2700, "map": None}


@pytest.mark.timeout(120)
def test_a_choice_stored_in_a_json_object_is_read_by_its_member(settings: dict[str, Any]) -> None:
    zone = settings["zone"]
    assert (zone["kind"], zone["access"], zone["values"]) == ("enum", "rw", [0, 1])
    assert zone["write"]["params"] == {"block_list": [0, 0, 0, 65535, 65535], "model": "$v"}
    assert zone["read"] == {"param": 2705, "map": None, "member": "model"}
    assert "note" not in zone


@pytest.mark.timeout(120)
def test_object_choices_apply_only_where_the_property_is_typed_text(
    settings: dict[str, Any],
) -> None:
    """An enum the thing description declares keeps its own values and is swept with them:
    the handler takes no number, so it stays read-only."""
    entry = settings["zone_enum"]
    assert (entry["kind"], entry["access"], entry["values"]) == ("enum", "ro", [0, 1, 2])
    assert entry["note"] == "handler ignores the value"


@pytest.mark.timeout(120)
def test_a_choice_whose_read_does_not_give_it_back_fails_the_model(tmp_path: Path) -> None:
    with pytest.raises(gen_models.GeneratorError, match="view: the read of choice 2 gives 3"):
        _generate(tmp_path, shift=1)


@pytest.mark.timeout(120)
@pytest.mark.parametrize(
    ("ui", "values"), [("native", [2, 3, 12, 14]), ("rn", [2, 3, 12]), (None, [2, 3, 12])]
)
def test_a_domain_takes_the_labels_of_the_model_s_settings_ui(
    tmp_path: Path, ui: str | None, values: list[int]
) -> None:
    tree = None if ui is None else {"settings_ui": ui}
    view = _generate(tmp_path, tree=tree)["view"]
    assert view["values"] == values
    assert view.get("labels", {}).get("14") == ("Mirror" if 14 in values else None)


def test_screen_values_may_be_objects() -> None:
    titles = {"screen_values": {"view": {"values": {"2": {"video_type": 2}}, "models": {}}}}
    assert join.screen_values(PN, titles) == {"view": {"2": {"video_type": 2}}}


def test_object_screen_values_reach_only_text_properties() -> None:
    """``text``: the identifiers the thing description types ``text`` (before any domain
    is applied); a scalar screen value applies to any enum as before."""
    props = [{"identifier": i, "data_type": ENUM} for i in ("zone", "zone_enum")]
    screens = {i: {"0": {"model": 0}, "1": 5} for i in ("zone", "zone_enum")}
    wire = gen_models.app_wire_values(props, {}, screens, text={"zone"})
    assert wire == {"zone": ((0, {"model": 0}), (1, 5)), "zone_enum": ((1, 5),)}


def _sample(value: int, stored: str, answer: Any) -> Any:
    return codec.ReadSample(value, 2705, stored, answer)


def test_a_member_read_needs_one_member_that_holds_each_value() -> None:
    ok = [_sample(v, json.dumps({"rows": [0], "model": v}), {"model": v, "x": 9}) for v in (0, 1)]
    assert codec.member_read("enum", ok) == {"param": 2705, "map": None, "member": "model"}
    twice = [_sample(v, json.dumps({"a": v, "b": v}), {"a": v, "b": v}) for v in (0, 1)]
    assert codec.member_read("enum", twice) is None
    lost = [_sample(v, json.dumps({"model": v}), {"x": v}) for v in (0, 1)]
    assert codec.member_read("enum", lost) is None
    plain = [_sample(v, str(v), v) for v in (0, 1)]
    assert codec.member_read("enum", plain) is None
    text = [_sample(v, json.dumps({"model": v}), json.dumps({"model": v})) for v in (0, 1)]
    assert codec.member_read("enum", text) is not None
    assert codec.member_read("range", text) is None


@pytest.mark.parametrize(
    ("answer", "ok"),
    [
        ({"video_type": 2, "restore": 1, "extra": 0}, True),  # every member, as sent
        (json.dumps({"video_type": 2, "restore": 1}), True),  # the same as JSON text
        ({"video_type": 3, "restore": 1}, False),  # every member present, one value differs
        ({"video_type": 2}, False),  # a member missing
    ],
)
def test_an_object_choice_must_read_back_every_member_s_value(answer: Any, ok: bool) -> None:
    sent = {"video_type": 2, "restore": 1}
    wire = {"view": ((2, sent),)}
    samples = [codec.ReadSample(2, 2700, "2", answer)]
    if ok:
        gen_models.check_object_choices(PN, "view", "rw", samples, wire)
        return
    with pytest.raises(gen_models.GeneratorError, match="the read of choice 2 gives"):
        gen_models.check_object_choices(PN, "view", "rw", samples, wire)
