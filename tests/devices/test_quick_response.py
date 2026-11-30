"""The generated quick-response table and the handler's list entry (devices/quick_response.py)."""

from __future__ import annotations

from typing import Any

import pytest

from eufy_home_security.devices._quick_response_data import QUICK_RESPONSE
from eufy_home_security.devices.conditions import Condition
from eufy_home_security.devices.quick_response import (
    LIST_ACTION,
    ListForm,
    PlayForm,
    QuickResponse,
    handler_entry,
    list_recipe,
    parse_quick_responses,
    play_request,
    quick_response_actions,
)
from eufy_home_security.devices.recipes import ResultFrom
from eufy_home_security.exceptions import ProtocolError


def test_a_station_gated_doorbell_lists_its_station_groups() -> None:
    actions = quick_response_actions("t8210")
    assert actions is not None
    assert actions.play is not None
    assert actions.play.form is PlayForm.ECB_1706
    assert actions.play.available[0] == (
        Condition(kind="parent_sn", qualifier="RE", value="T8030"),
        Condition(kind="parent_version", qualifier=">=", value="3.8.2.8"),
    )
    assert actions.list is not None
    assert (actions.list.form, actions.list.available, actions.list.id_text) == (
        ListForm.NOTIFY_6237,
        (),
        False,
    )


def test_an_ungated_doorbell_plays_anywhere() -> None:
    actions = quick_response_actions("T8214")
    assert actions is not None
    assert actions.play is not None
    assert (actions.play.form, actions.play.available) == (PlayForm.ECB_1706, ())


def test_a_camera_whose_handler_sends_nothing_has_no_play_form() -> None:
    actions = quick_response_actions("T8400")
    assert actions is not None
    assert actions.play is not None
    assert actions.play.form is None


def test_a_product_declaring_only_the_list_has_no_play() -> None:
    actions = quick_response_actions("T8203")
    assert actions is not None
    assert actions.play is None
    assert actions.list is not None


def test_a_doorbell_without_a_device_list_declares_only_play() -> None:
    actions = quick_response_actions("T8221")
    assert actions is not None
    assert actions.play is not None
    assert actions.list is None


def test_one_handler_passes_the_id_on_as_reported() -> None:
    texts = {
        code
        for code, raw in QUICK_RESPONSE.items()
        if raw["list"] is not None and raw["list"]["id_text"]
    }
    assert texts == {"T8531"}


def test_an_unlisted_product_declares_nothing() -> None:
    assert quick_response_actions("T8160") is None
    assert quick_response_actions(None) is None


def test_the_play_request_carries_the_voice_id_in_the_ecb_field() -> None:
    assert play_request(7) == {"cmd": 1706, "params": {"voiceId": 7}}


def test_the_list_query_is_answered_by_its_own_notify() -> None:
    recipe = list_recipe()
    assert (recipe.identifier, recipe.cmd, recipe.sub_cmd, recipe.params) == (
        LIST_ACTION,
        1350,
        6237,
        None,
    )
    assert (recipe.result_from, recipe.answer_cmd) == (ResultFrom.NOTIFY, 6237)


@pytest.mark.parametrize(
    ("entry", "as_int", "as_text"),
    [
        (
            {"voice_id": "3", "voice_name": "Hi", "voice_path": "/p"},
            {"voice_id": 3, "desc": "Hi", "voice_link": "/p"},
            {"voice_id": "3", "desc": "Hi", "voice_link": "/p"},
        ),
        ({"voice_id": " 7\n"}, {"voice_id": 7}, {"voice_id": " 7\n"}),
        ({"voice_id": "-2"}, {"voice_id": -2}, {"voice_id": "-2"}),
        ({"voice_id": "+5"}, {"voice_id": None}, {"voice_id": "+5"}),
        ({"voice_id": "\u0663"}, {"voice_id": None}, {"voice_id": "\u0663"}),
        ({"voice_id": 7.0}, {"voice_id": 7}, {"voice_id": 7.0}),
        ({"voice_id": 3.5}, {"voice_id": None}, {"voice_id": 3.5}),
        ({"voice_id": float("inf")}, {"voice_id": None}, {"voice_id": float("inf")}),
        ({"voice_id": True}, {"voice_id": None}, {"voice_id": True}),
        ({"voice_name": "n"}, {"voice_id": None, "desc": "n"}, {"desc": "n"}),
        (5, {"voice_id": None}, {}),
    ],
)
def test_the_handler_entry(entry: Any, as_int: dict[str, Any], as_text: dict[str, Any]) -> None:
    assert handler_entry(entry, id_text=False) == as_int
    assert handler_entry(entry, id_text=True) == as_text


@pytest.mark.parametrize("payload", [{}, {"voice_list": None}, {"voice_list": []}])
def test_no_list_is_no_responses(payload: dict[str, Any]) -> None:
    assert parse_quick_responses(payload, id_text=False) == ()


def test_the_responses_in_list_order() -> None:
    payload = {
        "voice_list": [
            {"voice_id": 101, "voice_name": "Own", "voice_path": "/v/101.aac", "extra": 1},
            {"voice_id": "2", "voice_name": 7, "voice_path": None},
            {"voice_id": 3.0, "voice_name": True},
        ]
    }
    assert parse_quick_responses(payload, id_text=False) == (
        QuickResponse(101, "Own", "/v/101.aac"),
        QuickResponse(2, "7", None),
        QuickResponse(3, "true", None),
    )


@pytest.mark.parametrize(
    ("voice_id", "parsed"),
    [("3", 3), ("+3", 3), ("-2147483648", -(2**31)), (7.0, 7)],
)
def test_an_id_passed_on_as_reported_is_read_as_a_32_bit_integer(
    voice_id: object, parsed: int
) -> None:
    payload = {"voice_list": [{"voice_id": voice_id}]}
    assert parse_quick_responses(payload, id_text=True) == (QuickResponse(parsed),)


@pytest.mark.parametrize(
    ("entry", "id_text"),
    [
        ({"voice_id": "x"}, False),  # the handler reads no integer: no id
        ({"voice_id": "x"}, True),
        ({"voice_id": " 7"}, True),  # a text the handler passes on with spaces
        ({"voice_id": 3.5}, True),
        ({"voice_id": True}, True),
        ({"voice_id": 2**31}, False),
        ({"voice_id": "-2147483649"}, True),
        ({"voice_name": "no id"}, True),
        ({"voice_name": "no id"}, False),
        ({"voice_id": 1, "voice_name": {"a": 1}}, False),
        ({"voice_id": 1, "voice_path": [1]}, False),
        (5, False),
    ],
)
def test_one_malformed_entry_is_a_malformed_list(entry: object, id_text: bool) -> None:
    payload = {"voice_list": [{"voice_id": 1}, entry]}
    with pytest.raises(ProtocolError):
        parse_quick_responses(payload, id_text=id_text)


@pytest.mark.parametrize("voice_list", ["1,2", {"voice_id": 1}, 3])
def test_a_list_that_is_no_list_is_malformed(voice_list: object) -> None:
    with pytest.raises(ProtocolError, match="voice_list is not a list"):
        parse_quick_responses({"voice_list": voice_list}, id_text=False)
