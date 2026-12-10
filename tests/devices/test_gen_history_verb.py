"""``scripts/gen_history_verb.py`` and its table (devices/_history_verb_data.py)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from eufy_home_security.devices.types import MODELS
from eufy_home_security.p2p import messages

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gen = _load("gen_history_verb")


def _model(tmp_path: Path, code: str, settings: dict[str, Any]) -> None:
    body = {"product_code": code, "settings": settings}
    (tmp_path / f"{code}.json").write_text(json.dumps(body), encoding="utf-8")


def _declared(default: object) -> dict[str, Any]:
    return {"query_event_list_cmd": {"access": "ro", "default": default, "read": None}}


def test_the_table_is_what_the_generator_writes() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_history_verb.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_verb_is_the_declared_query_event_list_cmd_default(tmp_path: Path) -> None:
    _model(tmp_path, "T9990", _declared("10011"))
    _model(tmp_path, "T9991", _declared("10017"))
    _model(tmp_path, "T9992", {"query_event_list": {"default": "10011"}})
    (tmp_path / "INDEX.json").write_text('{"T9990": {}}', encoding="utf-8")
    assert gen.declared_verbs(tmp_path) == {"T9990": 10011, "T9991": 10017}


@pytest.mark.parametrize(
    ("code", "default", "message"),
    [
        ("T9990", "ten", "is not a verb"),
        ("T9990", True, "is not a verb"),
        ("T9990", "10099", "is not a verb"),
        ("T9990", 10012, "is not a verb"),
        ("T9990X", "10011", "variant"),
    ],
)
def test_a_verb_without_a_rule_stops_the_generator(
    tmp_path: Path, code: str, default: object, message: str
) -> None:
    _model(tmp_path, code, _declared(default))
    with pytest.raises(SystemExit, match=message):
        gen.declared_verbs(tmp_path)


def test_the_generator_knows_the_two_history_verbs() -> None:
    assert gen.GROUP_VERB == messages.DB_QUERY_HISTORY
    assert {messages.DB_QUERY_HISTORY, messages.DB_QUERY_LOCAL_EVENTS} == gen.VERBS


def _group_declared() -> dict[str, int]:
    return dict.fromkeys(gen.HB3_GROUP, 10011) | {"T8010": 10017}


def test_the_hb3_group_holds_app_stations_only(monkeypatch: pytest.MonkeyPatch) -> None:
    assert gen.hb3_group(_group_declared()) == sorted(gen.HB3_GROUP)
    monkeypatch.setattr(gen, "HB3_GROUP", (*gen.HB3_GROUP, "T9999"))
    with pytest.raises(SystemExit, match="T9999"):
        gen.hb3_group(_group_declared() | {"T9999": 10011})


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"T8010": 10011}, r"only declared \['T8010'\]"),
        ({"T8030": 10017}, r"only in the group \['T8030'\]"),
    ],
)
def test_the_hb3_group_must_equal_the_products_declaring_10011(
    change: dict[str, int], message: str
) -> None:
    with pytest.raises(SystemExit, match=message):
        gen.hb3_group(_group_declared() | change)


def test_the_generator_stops_on_settings_files_that_differ_from_the_group(tmp_path: Path) -> None:
    _model(tmp_path, "T8030", _declared("10011"))
    out = tmp_path / "table.py"
    with pytest.raises(SystemExit, match="only in the group"):
        gen.main(["--models", str(tmp_path), "--out", str(out)])
    assert not out.exists()


def test_check_fails_on_a_stale_table_and_writes_nothing(tmp_path: Path) -> None:
    out = tmp_path / "table.py"
    assert gen.main(["--out", str(out), "--check"]) == 1
    assert not out.exists()
    assert gen.main(["--out", str(out)]) == 0
    fresh = out.read_text(encoding="utf-8")
    assert gen.main(["--out", str(out), "--check"]) == 0
    out.write_text(fresh.replace("10011", "10017", 1), encoding="utf-8")
    assert gen.main(["--out", str(out), "--check"]) == 1
    assert out.read_text(encoding="utf-8") == fresh.replace("10011", "10017", 1)


def test_the_rendered_table_reads_back() -> None:
    text = gen.render({"T9990": 10011}, ["T9991"], ["T9992", "T9993"])
    namespace: dict[str, Any] = {}
    exec(compile(text, "<rendered>", "exec"), namespace)  # noqa: S102
    assert namespace["QUERY_EVENT_LIST_CMD"] == {"T9990": 10011}
    assert namespace["HB3_GROUP"] == frozenset({"T9991"})
    assert namespace["NO_LOCAL_EVENTS"] == frozenset({"T9992", "T9993"})


def test_no_local_events_are_the_safes_drops_trackers_and_locks_without_a_camera() -> None:
    codes = gen.no_local_events(MODELS)
    assert codes == sorted(codes)
    assert {"T7400", "T7402", "T8520", "T8790", "T87B5"} <= set(codes)
    assert not set(codes) & set(gen.VIDEO_LOCKS)
    assert set(codes) == {
        *gen.SMART_SAFES,
        *gen.SMART_DROPS,
        *gen.TRACKERS,
        *(set(gen.SMART_LOCKS) - set(gen.VIDEO_LOCKS)),
    }


@pytest.mark.parametrize(
    ("name", "extra", "message"),
    [
        ("VIDEO_LOCKS", "T9990", "video locks outside the lock list: T9990"),
        ("SMART_SAFES", "T9990", "T9990 not catalogued"),
        ("TRACKERS", "T8030", "T8030 in the HB3 group"),
    ],
)
def test_a_no_local_events_list_without_a_rule_stops_the_generator(
    monkeypatch: pytest.MonkeyPatch, name: str, extra: str, message: str
) -> None:
    monkeypatch.setattr(gen, name, (*getattr(gen, name), extra))
    with pytest.raises(SystemExit, match=message):
        gen.no_local_events(MODELS)
