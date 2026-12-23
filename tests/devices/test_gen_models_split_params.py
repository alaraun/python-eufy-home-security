"""The settings generator turns the settings that share one parameter's number into parts of
it (scripts/gen_models_split.py, title file ``split_params``), after checking the rule
against the product's handler."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from eufy_home_security.devices.model_settings import WriteContext
from eufy_home_security.devices.model_settings import _build as build_setting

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
split = _load("gen_models_split")
gen_models = _load("gen_models")

PN = "T9ZZ8"  # a product code named nowhere in the library
PARAM = 1705
SPEED, LAMP = "speed", "lamp"
RULE: dict[str, Any] = {
    "by": 4,
    "settings": {
        SPEED: {"part": "low", "map": {"0": 0, "7": 1, "9": 2}},
        LAMP: {"part": "high", "map": {"0": 1, "1": 0}},
    },
    "models": {PN: {SPEED: "handler", LAMP: "page"}},
    "source": "synthetic page",
}
CONTEXTS = {"SINGLE": codec.CHILD, "standalone": codec.STANDALONE}
type Handler = Callable[[str, str | None, int], int]


def _entry(sent: dict[str, int]) -> dict[str, Any]:
    """A setting as the sweep leaves it: written over nothing stored."""
    return {
        "access": "rw",
        "control": "select",
        "kind": "enum",
        "values": [int(k) for k in sent],
        "read": {"param": PARAM, "map": {"": 0, **{str(v): int(k) for k, v in sent.items()}}},
        "write": {
            "cmd": PARAM,
            "params": {"quality": {"$map": dict(sent)}, "ch": "$channel"},
            "update": {
                "needUpdate": True,
                "cmd": PARAM,
                "paramValue": {"$map": {k: str(v) for k, v in sent.items()}},
            },
        },
    }


def _settings() -> dict[str, dict[str, Any]]:
    entries = {SPEED: _entry({"0": 0, "7": 1, "9": 2}), LAMP: _entry({"0": 4, "1": 0})}
    return {name: copy.deepcopy(entries) for name in CONTEXTS}


def _writes(ident: str, raw: str | None, value: int) -> int:
    """The synthetic handler: the rule for the speed, fixed numbers for the lamp."""
    if ident == LAMP:
        return {0: 4, 1: 0}[value]
    return {0: 0, 7: 1, 9: 2}[value] + (4 if int(raw or 0) >= 4 else 0)


def _reads(ident: str, raw: str) -> str | None:
    if ident == LAMP:
        return {"4": "0", "0": "1"}.get(raw)
    return {0: "0", 1: "7", 2: "9"}.get(int(raw) % 4)


def _apply(
    rule: dict[str, Any] = RULE,
    settings: dict[str, dict[str, Any]] | None = None,
    *,
    writes: Handler = _writes,
    reads: Callable[[str, str], Any] = _reads,
    page_rules: bool = True,
) -> dict[str, dict[str, Any]]:
    settings = _settings() if settings is None else settings

    def read(_ctx: Any, param: int, ident: str, raws: Sequence[str]) -> list[Any]:
        assert param == PARAM
        return [reads(ident, raw) for raw in raws]

    def write(_ctx: Any, param: int, ident: str, asked: Sequence[tuple[str | None, int]]) -> Any:
        assert param == PARAM
        out = []
        for raw, value in asked:
            sent = writes(ident, raw, value)
            out.append({"params": {"quality": sent}, "update": {"paramValue": str(sent)}})
        return out

    split.apply(
        PN,
        settings,
        CONTEXTS,
        {str(PARAM): rule},
        page_rules=page_rules,
        read=read,
        write=write,
    )
    return settings


def _changed(**models: str) -> dict[str, Any]:
    return {**RULE, "models": {PN: models}}


def test_each_setting_becomes_its_part_of_the_number_in_every_context() -> None:
    for settings in _apply().values():
        shape = {"by": 4, "part": "high", "sizes": [3, 2]}
        form = {"$split": {"param": PARAM, **shape, "map": {"0": 1, "1": 0}}}
        lamp = settings[LAMP]
        assert lamp["read"] == {"param": PARAM, "map": {"": 0, "1": 0, "0": 1}, "split": shape}
        assert lamp["write"] == {
            "cmd": PARAM,
            "params": {"quality": form, "ch": "$channel"},
            "update": {"needUpdate": True, "cmd": PARAM, "paramValue": {"$jsontext": form}},
        }
        speed = settings[SPEED]
        assert speed["read"]["map"] == {"": 0, "0": 0, "1": 7, "2": 9}
        assert speed["read"]["split"] == {**shape, "part": "low"}


def test_the_library_reads_and_writes_the_generated_entry() -> None:
    entry = {**_apply()["SINGLE"][SPEED], "section": "recording", "role": "setting"}
    setting = build_setting(PN, SPEED, entry)
    ctx = WriteContext(
        standalone=False, channel=3, device_sn="D", station_sn="S", params={PARAM: "5"}
    )
    assert setting.decode("6") == 9
    wire = setting.encode(9, ctx)
    assert (wire.value, wire.updates) == (6, ((PARAM, "6"),))


def test_a_product_the_rule_does_not_list_keeps_its_entries() -> None:
    before = _settings()
    assert _apply({**RULE, "models": {"T9ZZ9": {SPEED: "handler"}}}, _settings()) == before


def test_a_handler_with_another_rule_stops_the_run() -> None:
    """A setting listed as the handler's own rule: a read or a write that differs for one
    stored number is named."""
    with pytest.raises(codec.GeneratorError, match=r"another rule: SINGLE: reads 6 as '0', not 9"):
        _apply(reads=lambda i, raw: "0" if (i, raw) == (SPEED, "6") else _reads(i, raw))
    with pytest.raises(codec.GeneratorError, match=r"writes \[1, '1'\] for 7 over 4, not 5"):
        _apply(writes=lambda i, raw, v: 1 if (i, raw, v) == (SPEED, "4", 7) else _writes(i, raw, v))
    with pytest.raises(codec.GeneratorError, match=r"another rule: .* over None, not 2"):
        _apply(
            writes=lambda i, raw, v: 6 if (i, raw, v) == (SPEED, None, 9) else _writes(i, raw, v)
        )


def test_a_stated_difference_the_handler_does_not_have_stops_the_run() -> None:
    with pytest.raises(codec.GeneratorError, match="the handler has the rule: list handler"):
        _apply(_changed(speed="page", lamp="page"))


def test_a_difference_that_is_not_stated_stops_the_run() -> None:
    with pytest.raises(codec.GeneratorError, match="lamp: the handler has another rule"):
        _apply(_changed(speed="handler", lamp="handler"))


def test_a_page_rule_needs_a_page_of_the_product_s_own() -> None:
    with pytest.raises(codec.GeneratorError, match="a page the product does not have"):
        _apply(page_rules=False)


def test_a_model_lists_every_setting_it_declares_and_no_other() -> None:
    with pytest.raises(codec.GeneratorError, match=r"lists \['speed'\], declared"):
        _apply(_changed(speed="handler"))
    settings = _settings()
    for entries in settings.values():
        del entries[LAMP]
    with pytest.raises(codec.GeneratorError, match=r"declared \['speed'\]"):
        _apply(RULE, settings)


def _lamp(item: dict[str, Any]) -> dict[str, Any]:
    return {**RULE["settings"], LAMP: item}


def _set(entry: dict[str, Any], path: str, value: Any) -> None:
    *parents, last = path.split(".")
    for name in parents:
        entry = entry[name]
    entry[last] = value


@pytest.mark.parametrize(
    ("path", "value"),
    [
        ("access", "ro"),
        ("values", [0, 7]),
        ("read.param", 1706),
        ("read.fallback", 0),
        ("write.cmd", 1706),
        ("write.update.cmd", 1706),
        ("write.update.needUpdate", False),
        ("write.extUpdates", []),
        ("write.params", {"quality": "$v"}),
        ("write.params.quality", {"$map": {"0": 1, "7": 0, "9": 2}}),  # swapped parts
        ("write.update.paramValue", {"$map": {"0": "0", "7": "1", "9": "1"}}),
    ],
)
def test_an_entry_that_is_no_plain_choice_of_the_parameter_stops_the_run(
    path: str, value: Any
) -> None:
    settings = _settings()
    _set(settings["standalone"][SPEED], path, value)
    with pytest.raises(codec.GeneratorError, match=r"speed \(standalone\)"):
        _apply(settings=settings)


@pytest.mark.parametrize(
    ("change", "text"),
    [
        ({"source": " "}, "and a source"),
        ({"by": 2}, "does not clear the low part"),
        ({"extra": 1}, "needs by, settings, models"),
        ({"models": {PN: {}}}, "lists other settings"),
        ({"models": {PN: {"other": "page"}}}, "lists other settings"),
        ({"models": {PN: {SPEED: "yes", LAMP: "page"}}}, "neither handler nor page"),
        ({"settings": {SPEED: RULE["settings"][SPEED]}}, "a setting for each of"),
        ({"settings": _lamp({"part": "high", "map": {"0": 1, "1": 2}})}, "not 0 and up"),
        ({"settings": _lamp({"part": "top", "map": {"0": 1, "1": 0}})}, "a setting for each of"),
        ({"settings": {**RULE["settings"], "x": {"part": "high", "map": {"0": 0}}}}, "another num"),
        ({"settings": None}, "NoneType"),
    ],
)
def test_a_malformed_rule_stops_the_run(change: dict[str, Any], text: str) -> None:
    with pytest.raises(codec.GeneratorError, match=f"split parameter 1705: .*{text}"):
        _apply({**RULE, **change})


# ── through the generator ───────────────────────────────────────────────────

# The speed keeps the lamp's part of the stored number; the lamp writes a fixed number.
HANDLER = """
function parse(s) { return JSON.parse(s.slice(0, s.lastIndexOf("EOF;"))); }
function held(m) {
  const p = (m.device.params || []).find((x) => x.param_type === 1705);
  return p ? parseInt(p.param_value, 10) : null;
}
const PART = { "0": 0, "7": 1, "9": 2 };
module.exports.controlDevice = function (s) {
  const m = parse(s);
  if (m.action !== "setProperty") return JSON.stringify({ data: {} });
  const ident = Object.keys(m.input)[0];
  const v = String(JSON.parse(m.input[ident])["payload-value"]);
  const q = ident === "speed" ? PART[v] + (held(m) >= @EDGE@ ? 4 : 0) : v === "0" ? 4 : 0;
  return JSON.stringify({ data: { p2p: { cmd: 1705, params: { quality: q },
    update: { needUpdate: true, cmd: 1705, paramValue: String(q) } } } });
};
module.exports.deviceStatus = function (s) {
  const raw = held(parse(s));
  if (raw === null) return JSON.stringify({ data: { p2p: {} } });
  const speed = Number(Object.keys(PART).find((k) => PART[k] === raw % 4) || 0);
  return JSON.stringify({ data: { p2p: { speed: speed, lamp: raw === 4 ? 0 : 1 } } });
};
"""


def _generate(tmp_path: Path, handler: str) -> dict[str, Any]:
    folder = tmp_path / PN
    folder.mkdir()
    props = [
        {
            "identifier": ident,
            "access_mode": "RW",
            "data_type": {"type": "ienum", "specs": {"eunmList": [{"value": v} for v in values]}},
        }
        for ident, values in ((SPEED, ("0", "7", "9")), (LAMP, ("0", "1")))
    ]
    plugin = f"https://cdn.example/p/2024/05/06/x/{PN}Handle.mix.js"
    td = {"large_version": 3, "profile": {"plugin_path": plugin}, "properties": props}
    (folder / "td.json").write_text(json.dumps(td), encoding="utf-8")
    (folder / f"{PN}Handle.mix.js").write_text(handler, encoding="utf-8")
    doc, _ = gen_models.generate(PN, tmp_path, titles={"split_params": {str(PARAM): RULE}})
    settings: dict[str, Any] = doc["settings"]
    return settings


@pytest.mark.needs_node
@pytest.mark.timeout(120)
def test_the_generator_checks_the_rule_against_the_handler_and_writes_the_parts(
    tmp_path: Path,
) -> None:
    settings = _generate(tmp_path, HANDLER.replace("@EDGE@", "4"))
    assert {k: s["read"]["split"]["part"] for k, s in settings.items()} == {
        SPEED: "low",
        LAMP: "high",
    }
    assert all("contexts" not in s for s in settings.values())


@pytest.mark.needs_node
@pytest.mark.timeout(120)
def test_the_generator_stops_on_a_handler_with_another_edge(tmp_path: Path) -> None:
    with pytest.raises(gen_models.GeneratorError, match="the handler has another rule"):
        _generate(tmp_path, HANDLER.replace("@EDGE@", "5"))
