"""``scripts/gen_talkback.py``: the start and stop forms, the conditions and the model
config it reads, and every input it refuses."""

from __future__ import annotations

import ast
import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from eufy_home_security.devices.talkback import StartForm, StopForm

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gen = _load("gen_talkback")


def _cond(kind: str, qualifier: str, value: str) -> dict[str, Any]:
    return {"type": kind, "qualifier": qualifier, "value": value}


def _list(*groups: list[dict[str, Any]]) -> dict[str, Any]:
    return {"condition_list": [{"conditions": g} for g in groups]}


@pytest.mark.parametrize(
    ("recipe", "form"),
    [
        ({"cmd": 1005}, StartForm.TALKBACK),
        ({"cmd": 1005, "webRtc": True}, StartForm.TALKBACK),
        ({"cmd": 1005, "params": {"value": 0}}, StartForm.TALKBACK_VALUE),
        ({"cmd": 1700, "subCmd": 1001, "rtcSendRoute": 1}, StartForm.DOORBELL),
        ({}, None),
        ({"webRtc": True}, None),
    ],
)
def test_classify_start(recipe: dict[str, Any], form: StartForm | None) -> None:
    assert gen.classify_start("T0000", recipe) is form


@pytest.mark.parametrize(
    ("recipe", "form"),
    [
        ({"cmd": 1006}, StopForm.TALKBACK),
        ({"cmd": 1700, "subCmd": 1002}, StopForm.DOORBELL),
        ({}, None),
    ],
)
def test_classify_stop(recipe: dict[str, Any], form: StopForm | None) -> None:
    assert gen.classify_stop("T0000", recipe) is form


@pytest.mark.parametrize(
    "recipe",
    [{"cmd": 1005, "params": {"value": 1}}, {"cmd": 1700, "subCmd": 1002}, {"cmd": 1350}],
)
def test_an_unknown_start_stops(recipe: dict[str, Any]) -> None:
    with pytest.raises(gen.GenerationError, match="unknown request"):
        gen.classify_start("T0000", recipe)


def test_an_unknown_stop_stops() -> None:
    with pytest.raises(gen.GenerationError, match="unknown request"):
        gen.classify_stop("T0000", {"cmd": 1700, "subCmd": 1001})


@pytest.mark.parametrize("mark", [None, 0])
def test_an_unmarked_request_passes(mark: int | None) -> None:
    gen.check_unmarked("T0000", "start_intercom", {"cmd": 1005, "rtcSendRoute": mark})


def test_a_request_marked_for_the_live_call_stops() -> None:
    with pytest.raises(gen.GenerationError, match="T0000 stop_intercom: rtcSendRoute 1"):
        gen.check_unmarked("T0000", "stop_intercom", {"cmd": 1006, "rtcSendRoute": 1})


def test_firmware_versions_that_disagree_stop() -> None:
    assert gen.one("T0000", "x", [StartForm.TALKBACK, StartForm.TALKBACK]) is StartForm.TALKBACK
    with pytest.raises(gen.GenerationError, match="disagree"):
        gen.one("T0000", "x", [StartForm.TALKBACK, StartForm.DOORBELL])


def test_conditions_are_kept_as_triples() -> None:
    raw = _list(
        [_cond("user_country", "RE", "^(?i)(?!OM).*$")],
        [_cond("user_country", "RE", "^(?i)OM.*"), _cond("sdk_version", "<", "2.3.3.0")],
    )
    assert gen.conditions("T0000", "a", raw) == [
        [["user_country", "RE", "^(?i)(?!OM).*$"]],
        [["user_country", "RE", "^(?i)OM.*"], ["sdk_version", "<", "2.3.3.0"]],
    ]
    assert gen.conditions("T0000", "a", {}) == []


@pytest.mark.parametrize(
    ("raw", "match"),
    [
        (_list([_cond("associated_field", "=", "1")]), "condition type"),
        (_list([_cond("product_code", "=", "T8210")]), "condition type"),
        (_list([_cond("user_country", "RE", "^(")]), "pattern"),
        (_list([_cond("device_sn", "SE", "[")]), "pattern"),
    ],
)
def test_a_condition_without_a_rule_stops(raw: dict[str, Any], match: str) -> None:
    with pytest.raises(gen.GenerationError, match=match):
        gen.conditions("T0000", "a", raw)


def test_the_start_actions_conditions_join_its_variants() -> None:
    first = _list([_cond("user_country", "RE", "^DE$")])
    second = _list([_cond("device_version", ">=", "2.0.0.0")])
    actions = [
        {"identifier": "start_intercom", "available_conditions": first},
        {"identifier": "stop_intercom", "available_conditions": second},
        {"identifier": "start_intercom__v1", "available_conditions": second},
    ]
    assert gen.available("T0000", actions) == [
        [["user_country", "RE", "^DE$"]],
        [["device_version", ">=", "2.0.0.0"]],
    ]
    # one without conditions offers it always
    actions.append({"identifier": "start_intercom__v2", "available_conditions": {}})
    assert gen.available("T0000", actions) == []


def test_property_entries() -> None:
    read = _list([_cond("device_version", ">=", "3.4.3.0")])
    props = [
        {"identifier": "video_intercom_duplex", "data_type": {"specs": {"defaultValue": "1"}}},
        {"identifier": "video_intercom_audio_type", "data_type": {"specs": {}}},
        {
            "identifier": "video_intercom_duplex__v1",
            "data_type": {"specs": {"defaultValue": "0"}},
            "read_conditions": read,
        },
    ]
    assert gen.property_entries("T0000", props, "video_intercom_duplex") == [
        ["video_intercom_duplex", "1", [], []],
        ["video_intercom_duplex__v1", "0", [], [[["device_version", ">=", "3.4.3.0"]]]],
    ]
    assert gen.property_entries("T0000", props, "video_intercom_audio_type") == [
        ["video_intercom_audio_type", None, [], []]
    ]


@pytest.mark.parametrize(
    ("specs", "default"),
    [
        ({"defaultValue": "2", "enumList": [{"value": "0"}, {"value": "1", "isDefault": 1}]}, "1"),
        ({"defaultValue": "2", "enumList": [{"value": "0"}]}, None),
        ({"defaultValue": "2"}, "2"),
        ({"defaultValue": ""}, None),
    ],
)
def test_a_default_reads_the_enums_default_entry_first(
    specs: dict[str, Any], default: str | None
) -> None:
    props = [{"identifier": "video_intercom_audio_type", "data_type": {"specs": specs}}]
    assert gen.property_entries("T0000", props, "video_intercom_audio_type") == [
        ["video_intercom_audio_type", default, [], []]
    ]


def test_a_default_that_is_not_text_stops() -> None:
    props = [{"identifier": "video_intercom_duplex", "data_type": {"specs": {"defaultValue": 0}}}]
    with pytest.raises(SystemExit, match="not text"):
        gen.property_entries("T0000", props, "video_intercom_duplex")
    with pytest.raises(SystemExit, match="not text"):
        gen.skip_command("T0000", [_config({"mediaConfig": {}})])


def _config(default: Any, **extra: Any) -> dict[str, Any]:
    return {"identifier": "sdk_model_config", "data_type": {"specs": {"defaultValue": default}}} | (
        extra
    )


@pytest.mark.parametrize(
    ("props", "skip"),
    [
        ([], False),
        ([_config('{"jsTdList": []}')], False),
        ([_config('{"mediaConfig": {}}')], False),
        ([_config('{"mediaConfig": {"skipIntercomCmd": false}}')], False),
        ([_config('{"mediaConfig": {"skipIntercomCmd": true}}')], True),
        ([_config(None)], False),
    ],
)
def test_skip_command(props: list[dict[str, Any]], skip: bool) -> None:
    assert gen.skip_command("T0000", props) is skip


@pytest.mark.parametrize(
    ("props", "match"),
    [
        ([_config("{")], "no JSON"),
        ([_config("[]")], "mediaConfig"),
        ([_config('{"mediaConfig": []}')], "mediaConfig"),
        ([_config('{"mediaConfig": {"skipIntercomCmd": 1}}')], "mediaConfig"),
        ([_config("{}"), {"identifier": "sdk_model_config__v1"}], "variants"),
        ([{"identifier": "sdk_model_config__v1"}], "variants"),
        (
            [_config("{}", read_conditions=_list([_cond("device_version", ">", "1")]))],
            "conditions",
        ),
        (
            [_config("{}", available_conditions=_list([_cond("device_version", ">", "1")]))],
            "conditions",
        ),
    ],
)
def test_a_model_config_without_a_rule_stops(props: list[dict[str, Any]], match: str) -> None:
    with pytest.raises(gen.GenerationError, match=match):
        gen.skip_command("T0000", props)


def test_render_is_formatted_source() -> None:
    entry = {
        "available": [[["user_country", "RE", "^DE$"]]],
        "skip_command": True,
        "duplex": [["video_intercom_duplex", "1", [], [[["device_sn", "SE", "^.{6}[^2]"]]]]],
        "audio_type": [["video_intercom_audio_type", None, [], []]],
        "start": {"SINGLE": "doorbell", "HB3": None},
        "stop": {"SINGLE": "doorbell", "HB3": "talkback"},
    }
    text = gen.render({"T0000": entry})
    module = ast.parse(text)
    namespace: dict[str, Any] = {}
    exec(compile(module, "talkback", "exec"), namespace)  # noqa: S102 - our own render
    assert namespace["TALKBACK"] == {"T0000": entry}
    done = subprocess.run(
        [sys.executable, "-m", "ruff", "format", "--check", "-"],
        input=text,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert done.returncode == 0, done.stdout + done.stderr


def test_a_start_without_a_stop_stops() -> None:
    td = {"actions": [{"identifier": "start_intercom"}], "properties": []}
    harness = SimpleNamespace(
        load_td=lambda cache, code: td,
        identifiers=lambda doc, kind: [a["identifier"] for a in doc[kind]],
    )
    with pytest.raises(gen.GenerationError, match="without stop_intercom"):
        gen.product(harness, Path("unused"), "T0000")
    td["actions"] = [{"identifier": "stop_intercom"}]
    assert gen.product(harness, Path("unused"), "T0000") is None


@pytest.mark.parametrize("stop", ["stop_intercom", "stop_intercom__v1"])
def test_a_stop_with_available_conditions_stops(stop: str) -> None:
    limited = {
        "identifier": stop,
        "available_conditions": _list([_cond("user_country", "RE", "^DE$")]),
    }
    bare = [] if stop == "stop_intercom" else [{"identifier": "stop_intercom"}]
    td = {"actions": [{"identifier": "start_intercom"}, *bare, limited], "properties": []}
    harness = SimpleNamespace(
        load_td=lambda cache, code: td,
        identifiers=lambda doc, kind: [a["identifier"] for a in doc[kind]],
    )
    with pytest.raises(gen.GenerationError, match=f"T0000 {stop}: available conditions"):
        gen.product(harness, Path("unused"), "T0000")
