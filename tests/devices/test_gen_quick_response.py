"""``scripts/gen_quick_response.py``: which request form each handler sends, and the gates."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from eufy_home_security.devices.quick_response import (
    ListForm,
    PlayForm,
    handler_entry,
    list_recipe,
)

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


gen = _load("gen_quick_response")

PLAYS = [{"cmd": 1706, "params": {"voiceId": v}} for v in gen.VOICE_PROBES]
LIST = {
    "cmd": 1350,
    "subCmd": 6237,
    "notifyCmd": 1351,
    "notifySubCmd": 6237,
    "resultFrom": 1,
    "parsePayloadAction": "get_quickresponse_list_p2p_parse_payload",
    "payloadFrom": "mapOf",
}


def test_the_voice_id_passed_through_is_the_ecb_form() -> None:
    assert gen.classify_play("T9ZZ9", PLAYS) is PlayForm.ECB_1706


def test_the_route_flag_is_not_part_of_the_form() -> None:
    flagged = [{**p, "webRtc": True} for p in PLAYS]
    assert gen.classify_play("T9ZZ9", flagged) is PlayForm.ECB_1706
    assert gen.classify_list("T9ZZ9", {**LIST, "webRtc": True}) is ListForm.NOTIFY_6237
    assert gen.classify_play("T9ZZ9", [{"webRtc": True}, {}]) is None


def test_a_handler_that_builds_nothing_has_no_form() -> None:
    assert gen.classify_play("T9ZZ9", [{}, {}]) is None
    assert gen.classify_list("T9ZZ9", {}) is None


@pytest.mark.parametrize(
    "recipes",
    [
        # the doorbell wrapper form
        [{"cmd": 1700, "subCmd": 1004, "params": {"voiceID": v}} for v in gen.VOICE_PROBES],
        # a fixed voice id: the caller's value would not reach the frame
        [{"cmd": 1706, "params": {"voiceId": 3}}, {"cmd": 1706, "params": {"voiceId": 3}}],
        # the value under another field
        [{"cmd": 1706, "params": {"voice_id": v}} for v in gen.VOICE_PROBES],
        # one input sends, the other does not
        [PLAYS[0], {}],
    ],
)
def test_any_other_play_request_stops_the_generator(recipes: list[dict[str, Any]]) -> None:
    with pytest.raises(gen.GenerationError, match="play_quickresponse_p2p: unknown request"):
        gen.classify_play("T9ZZ9", recipes)


@pytest.mark.parametrize(
    "recipe",
    [
        {**LIST, "subCmd": 6238},
        {**LIST, "params": {"value": 0}},
        {**LIST, "resultFrom": 0},
        {"cmd": 1700, "subCmd": 6237},
    ],
)
def test_any_other_list_request_stops_the_generator(recipe: dict[str, Any]) -> None:
    with pytest.raises(gen.GenerationError, match="get_quickresponse_list_p2p: unknown request"):
        gen.classify_list("T9ZZ9", recipe)


def test_the_library_list_recipe_is_the_handlers() -> None:
    assert gen.comparable(LIST) == gen.comparable(list_recipe().as_handler_dict())


@pytest.mark.parametrize("id_text", [False, True])
def test_the_parse_reading_is_the_one_both_runs_agree_on(id_text: bool) -> None:
    parsed = [[handler_entry(p, id_text=id_text)] for p in gen.PARSE_PROBES]
    assert gen.classify_parse("T9ZZ9", parsed) is id_text


def test_a_parse_of_a_third_reading_stops_the_generator() -> None:
    parsed = [[handler_entry(p, id_text=False)] for p in gen.PARSE_PROBES]
    plus = gen.PARSE_PROBES.index({"voice_id": "+5"})
    parsed[plus] = [{"voice_id": 5}]
    with pytest.raises(gen.GenerationError, match="unknown parse"):
        gen.classify_parse("T9ZZ9", parsed)


def test_contexts_that_disagree_stop_the_generator() -> None:
    assert gen.one("T9ZZ9", "a", ["x", "x"]) == "x"
    with pytest.raises(gen.GenerationError, match="the contexts disagree"):
        gen.one("T9ZZ9", "a", ["x", None])


def _action(identifier: str, *groups: list[tuple[str, str, str]]) -> dict[str, Any]:
    conditions = [
        {"conditions": [{"type": t, "qualifier": q, "value": v} for t, q, v in g]} for g in groups
    ]
    return {"identifier": identifier, "available_conditions": {"condition_list": conditions}}


def test_the_gates_of_every_variant_are_joined() -> None:
    actions = [
        _action("play_quickresponse_p2p", [("parent_sn", "RE", "T8030")]),
        _action("play_quickresponse_p2p__v1", [("device_version", ">=", "2.0.0.0")]),
        _action("play_quickresponse", [("device_version", ">=", "9.0.0.0")]),
    ]
    assert gen.available("T9ZZ9", actions, "play_quickresponse_p2p") == [
        [["parent_sn", "RE", "T8030"]],
        [["device_version", ">=", "2.0.0.0"]],
    ]


def test_a_variant_without_conditions_offers_the_action_always() -> None:
    actions = [
        _action("play_quickresponse_p2p", [("parent_sn", "RE", "T8030")]),
        _action("play_quickresponse_p2p__v1"),
    ]
    assert gen.available("T9ZZ9", actions, "play_quickresponse_p2p") == []


def test_a_condition_type_the_rule_does_not_evaluate_stops_the_generator() -> None:
    actions = [_action("play_quickresponse_p2p", [("user_country", "RE", "EE")])]
    with pytest.raises(gen.GenerationError, match="condition type 'user_country'"):
        gen.available("T9ZZ9", actions, "play_quickresponse_p2p")


@pytest.mark.needs_node
@pytest.mark.skipif(not CACHE.is_dir(), reason="needs the private thing-model cache")
def test_the_table_is_what_the_generator_writes() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_quick_response.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert result.returncode == 0, result.stdout + result.stderr
