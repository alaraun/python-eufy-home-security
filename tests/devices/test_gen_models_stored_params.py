"""The settings generator probes a write that reads the device's stored parameter on a
device holding that parameter (scripts/gen_models.py, ``lacks_stored_param`` /
``needed_params`` / ``sweep``), for the keys the seeded-writes manifest names.

The generate cases run a synthetic handler through the real driver, so they need Node.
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


gen_models = _load("gen_models")
answers = gen_models.answers

PN = "T9ZZ9"  # a product code named nowhere in the library
MISSING = "Cannot read properties of undefined (reading 'param_value')"

# A handler shaped like the vendor's: wd_time and wd_range read their own stored
# parameter (2708, 2707) with no fallback, so a device without it throws; a plain stored
# value gives a plain write, a JSON object a merged one. Both also read 1999 when the
# device holds it (an optional field). wd_level (an open number) reads 2709 the same way
# and writes the number its text parses to. plain needs no stored parameter. getProperty
# reads 2707-2709 when they are command ids.
HANDLER = """
function parse(s) { return JSON.parse(s.slice(0, s.lastIndexOf("EOF;"))); }
const OWN = { wd_time: 2708, wd_range: 2707, wd_level: 2709 };
module.exports.controlDevice = function (s) {
  const m = parse(s);
  if (m.action !== "setProperty") return JSON.stringify({ data: {} });
  const [ident, text] = Object.entries(m.input)[0];
  const v = JSON.parse(text)["payload-value"];
  const params = m.device.params;
  if (ident === "plain") {
    return JSON.stringify({ data: { p2p: {
      cmd: 1350, subCmd: 1400, params: { on: v ? 1 : 0 },
      update: { needUpdate: true, cmd: 1400, paramValue: v ? "1" : "0" } } } });
  }
  if (!(ident in OWN)) return JSON.stringify({ data: {} });
  try {
    const id = OWN[ident];
    const stored = JSON.parse(params.find((p) => p.param_type === id).param_value) ?? {};
    const extra = (params.find((p) => p.param_type === 1999) || {}).param_value;
    const t = ident === "wd_level" ? parseInt(v, 10) : v + 1;
    let r;
    if (typeof stored === "object") { stored.value = t; r = JSON.stringify(stored); }
    else r = String(t);
    const sent = extra === undefined ? { value: t } : { value: t, extra };
    const update = { needUpdate: true, cmd: id, paramValue: r };
    return JSON.stringify({ data: { p2p: { cmd: 1350, subCmd: id, params: sent, update } } });
  } catch (e) {
    return JSON.stringify({ code: 0, data: { p2p: { error: {
      message: "controlDevice error", input: m.input, error: e.message } } } });
  }
};
module.exports.deviceStatus = function (s) {
  const m = parse(s);
  const cmds = m.input.commandId || [];
  const out = {};
  for (const p of m.device.params || []) {
    if (cmds.indexOf(p.param_type) < 0) continue;
    if (p.param_type === 1400) out.plain = p.param_value === "1";
    for (const [ident, id] of Object.entries(OWN)) {
      if (p.param_type === id) out[ident] = parseInt(p.param_value, 10) - (id === 2709 ? 0 : 1);
    }
  }
  return JSON.stringify({ data: { p2p: out } });
};
"""


def _enum(ident: str) -> dict[str, Any]:
    values = [{"value": str(v), "desc": f"l{v}"} for v in range(3)]
    return {
        "identifier": ident,
        "access_mode": "RW",
        "data_type": {"type": "enum", "specs": {"eunmList": values}},
    }


PROPS = [
    _enum("wd_time"),
    _enum("wd_range"),
    {"identifier": "wd_level", "access_mode": "RW", "data_type": {"type": "int"}},
    {"identifier": "plain", "access_mode": "RW", "data_type": {"type": "bool"}},
]


def _cache(root: Path) -> Path:
    folder = root / PN
    folder.mkdir()
    td = {
        "large_version": 3,
        "profile": {"plugin_path": f"https://cdn.example/p/2024/05/06/x/{PN}Handle.mix.js"},
        "properties": PROPS,
    }
    (folder / "td.json").write_text(json.dumps(td), encoding="utf-8")
    (folder / f"{PN}Handle.mix.js").write_text(HANDLER, encoding="utf-8")
    return root


def _error_reply(text: str) -> dict[str, Any]:
    return {
        "code": 0,
        "data": {"p2p": {"error": {"message": "controlDevice error", "error": text}}},
    }


@pytest.mark.parametrize(
    ("reply", "lacks"),
    [
        pytest.param(_error_reply(MISSING), True, id="handler-error"),
        pytest.param({"error": f"TypeError: {MISSING}"}, True, id="driver-error"),
        pytest.param(
            _error_reply("Cannot read properties of undefined (reading 'find')"),
            False,
            id="other-read",
        ),
        pytest.param(_error_reply("Cannot create property 'x' on number '0'"), False, id="other"),
        pytest.param({"error": "SyntaxError: Unexpected token"}, False, id="driver-other"),
        pytest.param({"data": {"p2p": {"cmd": 1350, "params": {}}}}, False, id="recipe"),
        pytest.param({"data": {"p2p": {"error": MISSING}}}, False, id="error-not-an-object"),
        pytest.param("text", False, id="no-object"),
    ],
)
def test_only_a_read_of_a_missing_stored_parameter_counts(reply: Any, lacks: bool) -> None:
    assert gen_models.lacks_stored_param(reply) is lacks


IDS = [1001, 1002, 1003, 1004, 1005, 1006, 1007, 1008, 1009]


@pytest.mark.parametrize(
    "needed",
    [[1001], [1005], [1009], [1001, 1009], [1004, 1005, 1006], IDS],
    ids=["first", "middle", "last", "both-ends", "run", "all"],
)
def test_needed_params_are_exactly_the_ids_the_write_reads(needed: list[int]) -> None:
    asked: list[list[int]] = []

    def works(held: list[int]) -> bool:
        asked.append(list(held))
        return set(needed) <= set(held)

    assert gen_models.needed_params(IDS, works) == needed
    assert asked[0] == IDS  # the full set first: none of them may be enough


def test_no_needed_params_when_every_id_is_not_enough() -> None:
    assert gen_models.needed_params(IDS, lambda held: False) is None


def test_no_needed_params_when_the_write_reads_none() -> None:
    assert gen_models.needed_params(IDS, lambda held: True) == []


@pytest.fixture(scope="module")
def cache(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _cache(tmp_path_factory.mktemp("cache"))


@pytest.fixture(scope="module")
def seeded(cache: Path) -> dict[str, Any]:
    out: dict[str, Any] = gen_models.generate(PN, cache, seeded=("wd_time", "wd_level"))[0][
        "settings"
    ]
    return out


@pytest.mark.needs_node
@pytest.mark.timeout(120)
def test_a_listed_write_is_probed_holding_its_own_stored_parameter(
    seeded: dict[str, Any],
) -> None:
    """The write a plain stored value gives, read back from that parameter; the optional
    parameter (1999) stays unheld, so it is no field of the template."""
    entry = seeded["wd_time"]
    assert entry["access"] == "rw"
    mapped = {"$map": {"0": 1, "1": 2, "2": 3}}
    assert entry["write"] == {
        "cmd": 1350,
        "subCmd": 2708,
        "params": {"value": mapped},
        "update": {
            "needUpdate": True,
            "cmd": 2708,
            "paramValue": {"$map": {"0": "1", "1": "2", "2": "3"}},
        },
    }
    assert entry["read"]["param"] == 2708
    assert "note" not in entry


@pytest.mark.needs_node
@pytest.mark.timeout(120)
def test_a_listed_open_number_takes_its_type_probes_holding_its_parameter(
    seeded: dict[str, Any],
) -> None:
    """The type probes run on the seeded device too, so the write sends the number the
    text parses to."""
    entry = seeded["wd_level"]
    assert entry["access"] == "rw"
    assert entry["write"]["subCmd"] == 2709
    assert entry["write"]["params"] == {"value": "$v:int"}


@pytest.mark.needs_node
@pytest.mark.timeout(120)
def test_an_unlisted_write_that_needs_a_stored_parameter_stays_read_only(
    seeded: dict[str, Any],
) -> None:
    entry = seeded["wd_range"]
    assert entry["access"] == "ro"
    assert entry["note"] == "handler rejects the probed values"
    assert "write" not in entry


@pytest.mark.needs_node
@pytest.mark.timeout(120)
def test_without_the_list_every_such_write_stays_read_only(cache: Path) -> None:
    settings = gen_models.generate(PN, cache)[0]["settings"]
    assert {k: settings[k]["access"] for k in ("wd_time", "wd_range", "plain")} == {
        "wd_time": "ro",
        "wd_range": "ro",
        "plain": "rw",
    }


@pytest.mark.needs_node
@pytest.mark.timeout(120)
def test_seeded_probes_replay_from_the_answer_store(
    cache: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The held parameters are part of each stored job, so a second run replays every
    job and generates the same file."""
    store = answers.AnswerStore(
        tmp_path / "answers",
        driver=gen_models.node.DRIVER,
        runtime=lambda: answers.runtime_version(gen_models.node.node_path()),
    )
    monkeypatch.setattr(gen_models, "ANSWERS", store)
    docs, asked = [], []
    for _ in range(2):
        store.open(PN)
        docs.append(gen_models.generate(PN, cache, seeded=("wd_time",))[0])
        asked.append(store.stats.asked)
        assert store.close(ok=True) is None
    assert docs[0] == docs[1]
    assert docs[0]["settings"]["wd_time"]["access"] == "rw"
    assert asked[0] > 0
    assert asked[1] == 0
