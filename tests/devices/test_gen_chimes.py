"""``scripts/gen_chimes.py``: the MiniBase Chime screen's rules, the doorbells' limits and
the check of the library's chime entry against each handler."""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from eufy_home_security.devices.chimes import handler_entry

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / ".work" / "cache" / "things_all"


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gen = _load("gen_chimes")

RULES: dict[str, Any] = {
    "source": "-",
    "tones": [{"value": "0", "label": "Default"}, {"value": "1", "label": "Silent"}],
    "volume_min": 1,
    "chimes": {
        "T9ZZ1": {"volume_max": 26, "repeater": False},
        "T9ZZ2": {"volume_max": 100, "repeater": True},
    },
    "excluded": {"T9ZZ5": ["T9ZZ2"]},
}


def _td(default: object) -> dict[str, Any]:
    return {
        "properties": [
            {"identifier": "device_chime_minibase_chime_setting", "data_type": {"type": "string"}},
            {
                "identifier": "setting_model_config",
                "data_type": {"type": "text", "specs": {"defaultValue": default}},
            },
        ]
    }


def test_the_rules_become_the_table_s_constants() -> None:
    table = gen.rules(RULES)
    assert table == {
        "tones": [[0, "Default"], [1, "Silent"]],
        "volume_min": 1,
        "chimes": {
            "T9ZZ1": {"volume_max": 26, "repeater": False},
            "T9ZZ2": {"volume_max": 100, "repeater": True},
        },
        "excluded": {"T9ZZ5": ["T9ZZ2"]},
    }


@pytest.mark.parametrize(
    "broken",
    [
        {"tones": [{"value": "x", "label": "Default"}]},
        {"tones": [{"value": "0", "label": "A"}, {"value": "0", "label": "B"}]},
        {"tones": [{"value": "0", "label": ""}]},
        {"tones": []},
        {"volume_min": 0},
        {"chimes": {"T9ZZ1": {"volume_max": 1, "repeater": False}}},
        {"chimes": {"T9ZZ1": {"volume_max": 26, "repeater": 0}}},
        {"chimes": {}},
        {"excluded": {"T9ZZ5": ["T9ZZ7"]}},
        {"source": ""},
    ],
)
def test_rules_the_library_cannot_take_stop_the_generator(broken: dict[str, Any]) -> None:
    with pytest.raises(gen.GenerationError):
        gen.rules({**copy.deepcopy(RULES), **broken})


@pytest.mark.parametrize(
    ("default", "limit"),
    [
        (json.dumps({"config": {"max_chime_association_count": 7}}), 7),
        (json.dumps({"config": {"max_chime_association_count": 0}}), None),
        (json.dumps({"config": {"max_chime_association_count": "7"}}), None),
        (json.dumps({"config": {"max_chime_association_count": 7.5}}), None),
        (json.dumps({"config": {"max_chime_association_count": True}}), None),
        (json.dumps({"config": {}}), None),
        (json.dumps({"other": 1}), None),
        ("not json", None),
        (None, None),
    ],
)
def test_a_doorbell_s_limit_is_its_setting_config_s_positive_integer(
    default: object, limit: int | None
) -> None:
    assert gen.association_limit(_td(default)) == limit


def test_a_doorbell_without_the_setting_config_has_no_limit() -> None:
    td = _td(None)
    td["properties"] = td["properties"][:1]
    assert gen.association_limit(td) is None


def test_a_handler_sending_the_library_s_entries_passes() -> None:
    sent = [[handler_entry(p)] for p in gen.ENTRY_PROBES]
    gen.check_entries("T9ZZ5", sent)


def test_a_handler_sending_other_entries_stops_the_generator() -> None:
    sent = [[handler_entry(p)] for p in gen.ENTRY_PROBES]
    sent[1] = [{**sent[1][0], "trigger_type": 0}]
    with pytest.raises(gen.GenerationError, match="T9ZZ5"):
        gen.check_entries("T9ZZ5", sent)


def test_a_handler_reordering_the_members_stops_the_generator() -> None:
    sent = [[handler_entry(p)] for p in gen.ENTRY_PROBES]
    sent[0] = [dict(reversed(list(sent[0][0].items())))]
    with pytest.raises(gen.GenerationError):
        gen.check_entries("T9ZZ5", sent)


def test_the_module_text_lists_the_rules_and_doorbells() -> None:
    table = gen.rules(RULES)
    text = gen.render(table, {"T9ZZ5": None, "T9ZZ6": 7})
    namespace: dict[str, Any] = {}
    exec(compile(text, "_chime_data.py", "exec"), namespace)  # noqa: S102 - the generated module
    assert namespace["TONES"] == ((0, "Default"), (1, "Silent"))
    assert namespace["VOLUME_MIN"] == 1
    assert namespace["CHIMES"]["T9ZZ2"] == {"volume_max": 100, "repeater": True}
    assert namespace["EXCLUDED"] == {"T9ZZ5": ("T9ZZ2",)}
    assert namespace["DOORBELLS"] == {"T9ZZ5": None, "T9ZZ6": 7}


# A chime handler as the doorbells' (each entry reshaped, the owner id beside the list);
# ``trigger`` is the trigger type it sends: 1, or the entry's own for a flawed one.
HANDLER = """
function parse(s) { return JSON.parse(s.slice(0, s.lastIndexOf("EOF;"))); }
const asBool = (e) => e === true || e === 1 || e === "true" || e === "1";
function toInt(e, t = NaN) {
  if (typeof e === "number" && Number.isInteger(e)) return e;
  if (e === null || e === "") return t;
  const a = String(e).trim();
  if (!/^-?\\d+$/.test(a)) return t;
  const s = parseInt(a, 10);
  return Number.isFinite(s) ? s : t;
}
module.exports.controlDevice = function (s) {
  const m = parse(s);
  const ident = Object.keys(m.input)[0];
  if (m.action !== "setProperty" || ident !== "device_chime_minibase_chime_setting")
    return JSON.stringify({ data: {} });
  const v = JSON.parse(m.input[ident])["payload-value"];
  const chimes = v.chimes.map((e) => ({
    chime_mac: e.chime_mac, chime_sn: e.chime_sn, enable: asBool(e.enable) ? 1 : 0,
    volume: toInt(e.volume, 13), voice_type: toInt(e.voice_type), is_play: asBool(e.is_play) ? 1 : 0,
    trigger_type: TRIGGER,
  }));
  return JSON.stringify({ code: 0, data: { p2p: { cmd: 1350, subCmd: 6239,
    params: { chimes, encrypt_key: m.user_id } } } });
};
module.exports.deviceStatus = function () { return JSON.stringify({ data: { p2p: {} } }); };
"""


def _cache(root: Path, products: dict[str, tuple[bool, str]]) -> Path:
    """A cache of synthetic products: code -> (declares the chime list, trigger form)."""
    for code, (declares, trigger) in products.items():
        folder = root / code
        folder.mkdir()
        td = _td(json.dumps({"config": {"max_chime_association_count": 3}}))
        if not declares:
            td["properties"] = td["properties"][1:]
        (folder / "td.json").write_text(json.dumps(td), encoding="utf-8")
        handler = HANDLER.replace("TRIGGER", trigger)
        (folder / f"{code}Handle.mix.js").write_text(handler, encoding="utf-8")
    return root


@pytest.mark.needs_node
def test_each_doorbell_s_handler_is_run_and_its_limit_read(tmp_path: Path) -> None:
    cache = _cache(tmp_path, {"T9ZZ5": (True, "1"), "T9ZZ7": (False, "1")})
    assert gen.generate(cache) == {"T9ZZ5": 3}


@pytest.mark.needs_node
def test_a_doorbell_handler_sending_another_entry_form_stops_the_generator(
    tmp_path: Path,
) -> None:
    cache = _cache(tmp_path, {"T9ZZ5": (True, "1"), "T9ZZ6": (True, "e.trigger_type")})
    with pytest.raises(gen.GenerationError, match="T9ZZ6"):
        gen.generate(cache)


@pytest.mark.needs_node
@pytest.mark.skipif(
    not CACHE.is_dir() or not gen.DEFAULT_RULES.is_file(),
    reason="needs the private thing-model cache and the chime rules",
)
def test_the_table_is_what_the_generator_writes() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_chimes.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert result.returncode == 0, result.stdout + result.stderr
