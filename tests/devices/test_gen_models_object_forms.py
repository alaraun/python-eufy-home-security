"""A parameter that holds the write's one-member body as a JSON object in place of the plain
value: the generator gives the setting ``read.member`` when the handler reads both forms
(scripts/gen_models.py ``object_form_reads``).

The generator test runs a synthetic handler through the real driver, so it needs Node.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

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
gen_models = _load("gen_models")

PN = "T9ZZ8"  # a product code named nowhere in the library

IDENTS = (
    "level", "power", "amount", "ignored", "partly", "pair", "whole", "single",
    "offset", "renamed", "object_only", "scaled", "screen",
)  # fmt: skip

# Per property: its parameter, the body and the stored text of a written value, and what
# the handler reads from the plain text (plain) and from a stored object (object). A
# property without its own entry sends {lvl: v + 1}, stores that number's text and reads
# both forms.
HANDLER = """
function parse(s) { return JSON.parse(s.slice(0, s.lastIndexOf("EOF;"))); }
const IDS = @IDS@;
const BASE = { body: (v) => ({ lvl: v + 1 }), text: (v) => String(v + 1),
               plain: (n) => n - 1, object: (o) => o.lvl - 1 };
const OWN = {
  power: { body: (v) => ({ on: v ? 1 : 0 }), text: (v) => (v ? "1" : "0"),
           plain: (n) => n === 1, object: (o) => o.on === 1 },
  amount: { body: (v) => ({ lvl: v }), text: String, plain: (n) => n, object: (o) => o.lvl },
  ignored: { object: () => 0 },
  partly: { object: (o) => Math.min(o.lvl - 1, 1) },
  pair: { body: (v) => ({ lvl: v + 1, ch: 0 }) },
  whole: { text: (v) => JSON.stringify({ lvl: v + 1 }) },
  offset: { body: (v) => ({ lvl: v + 11 }), object: (o) => o.lvl - 11 },
  renamed: { body: (v) => ({ ["lvl" + v]: v + 1 }), object: (o) => Object.values(o)[0] - 1 },
  object_only: { plain: () => undefined },
  screen: { body: (v) => ({ sec: v }), text: String, plain: (n) => n, object: (o) => o.sec },
};
const RULES = Object.fromEntries(IDS.map((id, i) => [id, { param: 7101 + i, ...BASE, ...OWN[id] }]));
module.exports.controlDevice = function (s) {
  const m = parse(s);
  const id = Object.keys(m.input)[0];
  const rule = RULES[id];
  if (m.action !== "setProperty" || !rule) return JSON.stringify({ data: {} });
  const v = JSON.parse(m.input[id])["payload-value"];
  const value = typeof v === "boolean" ? v : Number(v);
  return JSON.stringify({ data: { p2p: { cmd: 1350, subCmd: rule.param, params: rule.body(value),
    update: { needUpdate: true, cmd: rule.param, paramValue: rule.text(value) } } } });
};
module.exports.deviceStatus = function (s) {
  const m = parse(s);
  const out = {};
  for (const [id, rule] of Object.entries(RULES)) {
    const held = (m.device.params || []).find((p) => p.param_type === rule.param);
    if (!held) continue;
    let raw;
    try { raw = JSON.parse(held.param_value); } catch (e) { continue; }
    const got = raw !== null && typeof raw === "object" ? rule.object(raw) : rule.plain(raw);
    if (got !== undefined) out[id] = got;
  }
  return JSON.stringify({ data: { p2p: out } });
};
"""


def _enum(*values: int, desc: tuple[str, ...] = ()) -> dict[str, Any]:
    rows = [{"value": str(v), "desc": d} for v, d in zip(values, desc or [""] * 9, strict=False)]
    return {"type": "enum", "specs": {"eunmList": rows}}


TYPES = {
    "power": {"type": "bool", "specs": {}},
    "amount": {"type": "int", "specs": {"min": 1, "max": 3, "step": 1}},
    "single": _enum(1),
    "scaled": _enum(0, 1, 2, desc=("1", "2", "3")),
    "screen": _enum(0, 1),
}
# The app's screen writes seconds for the choices 0 and 1.
TITLES = {"screen_values": {"screen": {"values": {"0": 30, "1": 60}, "models": {}, "source": "-"}}}


@pytest.fixture(scope="module")
def settings(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    cache = tmp_path_factory.mktemp("things")
    folder = cache / PN
    folder.mkdir()
    td = {
        "large_version": 3,
        "profile": {"plugin_path": f"https://cdn.example/p/2024/05/06/x/{PN}Handle.mix.js"},
        "properties": [
            {"identifier": i, "access_mode": "RW", "data_type": TYPES.get(i, _enum(0, 1, 2))}
            for i in IDENTS
        ],
    }
    (folder / "td.json").write_text(json.dumps(td), encoding="utf-8")
    handler = HANDLER.replace("@IDS@", json.dumps(IDENTS))
    (folder / f"{PN}Handle.mix.js").write_text(handler, encoding="utf-8")
    doc, _ = gen_models.generate(PN, cache, titles=TITLES)
    entries: dict[str, Any] = doc["settings"]
    assert set(entries) == set(IDENTS)
    assert all(e["access"] == "rw" for e in entries.values())
    return entries


@pytest.mark.needs_node
@pytest.mark.timeout(120)
def test_every_context_reads_both_forms(settings: dict[str, Any]) -> None:
    assert [ident for ident, entry in settings.items() if "contexts" in entry] == []


@pytest.mark.needs_node
@pytest.mark.timeout(120)
@pytest.mark.parametrize(
    ("ident", "read", "values"),
    [
        (
            "level",
            {"param": 7101, "map": {"1": 0, "2": 1, "3": 2}, "member": "lvl"},
            {"2": 1, '{"lvl":2}': 1, '{"lvl":"3"}': 2, '{"lvl":9}': None, '{"on":2}': None},
        ),
        (
            "power",
            {"param": 7102, "map": None, "member": "on"},
            {"1": True, '{"on":1}': True, '{"on":0}': False, "{}": None},
        ),
        (
            "amount",
            {"param": 7103, "map": None, "member": "lvl"},
            {"2": 2, '{"lvl":3}': 3, '{"lvl":"x"}': None, '{"lvl":{"lvl":3}}': None},
        ),
        # The handler reads the object only: the plain value by the inverse of the write.
        (
            "object_only",
            {"param": 7111, "map": {"1": 0, "2": 1, "3": 2}, "member": "lvl"},
            {"3": 2, '{"lvl":3}': 2},
        ),
        # An enum labelled 1-3 becomes a range of those numbers and keeps the member.
        (
            "scaled",
            {"param": 7112, "map": None, "member": "lvl"},
            {"3": 3, '{"lvl":3}': 3},
        ),
        # The value the app's screen writes for a choice reads as that choice.
        (
            "screen",
            {"param": 7113, "map": {"30": 0, "60": 1}, "member": "sec"},
            {"60": 1, '{"sec":60}': 1, '{"sec":1}': None},
        ),
    ],
)
def test_a_one_member_object_reads_as_the_plain_value(
    settings: dict[str, Any], ident: str, read: dict[str, Any], values: dict[str, Any]
) -> None:
    assert settings[ident]["read"] == read
    setting = build_setting(PN, ident, settings[ident])
    assert {raw: setting.decode(raw) for raw in values} == values


@pytest.mark.needs_node
@pytest.mark.timeout(120)
@pytest.mark.parametrize(
    "ident",
    [
        "ignored",  # an object reads as the first choice
        "partly",  # an object reads as another choice for one of the values
        "pair",  # the body has a second member
        "whole",  # the parameter holds the object already: the map reads it
        "single",  # one value: an answer that ignores the object looks the same
        "offset",  # the member's number is not the plain value's
        "renamed",  # each value has a member of its own
    ],
)
def test_any_other_write_keeps_its_plain_read(settings: dict[str, Any], ident: str) -> None:
    read = settings[ident]["read"]
    assert set(read) == {"param", "map"}


def _write(body: Any, *stored: tuple[int, Any]) -> dict[str, Any]:
    items = [{"cmd": cmd, "paramValue": text} for cmd, text in stored]
    return {"params": body, "update": items[0], "extUpdates": items[1:]}


def test_the_object_form_is_the_body_held_in_the_read_parameter() -> None:
    raw = [(v, _write({"lvl": v}, (7001, "x"), (7002, str(v)))) for v in (4, 5)]
    assert gen_models._object_form(raw, 7002) == (
        "lvl",
        [(v, {"update": {"cmd": 7002, "paramValue": f'{{"lvl":{v}}}'}}) for v in (4, 5)],
    )


@pytest.mark.parametrize(
    "bad",
    [
        None,  # a value without a write
        _write("5", (7002, "5")),
        _write({"lvl": [5]}, (7002, "[5]")),
        _write({"lvl": 5}, (7001, "5")),  # the read parameter is not written
        _write({"lvl": 5}, (7002, "5"), (7002, "6")),
    ],
)
def test_one_write_of_another_kind_leaves_no_object_form(bad: dict[str, Any] | None) -> None:
    raw = [(v, _write({"lvl": v}, (7002, str(v)))) for v in (3, 4)]
    assert gen_models._object_form(raw, 7002) is not None
    assert gen_models._object_form([*raw, (5, bad)], 7002) is None


def test_an_object_setting_or_one_without_a_read_gets_no_member(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An object setting's value is the whole stored object, whatever plain texts the
    handler also takes."""

    def driver(_pn: str, _handler: Path, requests: list[Any], _wire: Any = None) -> list[Any]:
        held = [json.loads(r["device"]["params"][0]["param_value"]) for r in requests]
        return [{"data": {"p2p": {"cfg": h["cfg"], "txt": h["cfg"]}}} for h in held]

    monkeypatch.setattr(gen_models, "run_driver", driver)
    raw = [
        (v, {"params": {"cfg": v}, "update": {"cmd": 7201, "paramValue": v}}) for v in ("a", "b")
    ]
    entries: dict[str, dict[str, Any]] = {
        ident: {"kind": kind, "access": "rw", "read": {"param": 7201, "map": None}}
        for ident, kind in (("cfg", "object"), ("txt", "string"))
    }
    entries["none"] = {"kind": "string", "access": "rw", "read": None}
    swept = {ident: gen_models.Sweep(raw=raw) for ident in entries}
    gen_models.object_form_reads(PN, Path("-"), entries, swept, codec.CHILD, counts={})
    assert entries["cfg"]["read"] == {"param": 7201, "map": None}
    assert entries["none"]["read"] is None
    assert entries["txt"]["read"] == {"param": 7201, "map": None, "member": "cfg"}
