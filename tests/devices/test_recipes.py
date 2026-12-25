import json
from collections.abc import Mapping

import pytest

from eufy_home_security.devices.recipes import (
    BARE_OPEN_KEY_LEN,
    MAX_PRESET_SLOTS,
    PARENT_CONNECT_TYPES,
    ConnectType,
    PanTilt,
    PresetPosition,
    Recipe,
    RecipeCommand,
    ResultFrom,
    SubCommand,
    close_live_stream,
    connect_type,
    free_preset_slot,
    goto_preset,
    open_live_stream_bare,
    open_live_stream_nvr,
    open_live_stream_station,
    open_live_stream_station_rtc,
    parse_preset_positions,
    ptz_rotate,
    query_preset_positions,
    set_default_preset,
    set_picture_zoom,
)
from eufy_home_security.exceptions import ProtocolError, UnsupportedError
from eufy_home_security.p2p.xzyh import FrameType
from tests.json_depth import past_the_bound


@pytest.mark.parametrize(("prefix", "expected"), PARENT_CONNECT_TYPES.items())
def test_connect_type_maps_known_prefixes(prefix: str, expected: ConnectType) -> None:
    assert connect_type(f"{prefix}12345", "T816012345") == expected


def test_connect_type_standalone_is_single() -> None:
    assert connect_type("T817012345", "T817012345") == ConnectType.SINGLE


def test_connect_type_unknown_prefix_is_single() -> None:
    assert connect_type("T000012345", "T816012345") == ConnectType.SINGLE


def test_connect_type_none_is_single() -> None:
    assert connect_type(None, "T816012345") == ConnectType.SINGLE
    assert connect_type("T803012345", None) == ConnectType.SINGLE


def test_recipe_plaintext() -> None:
    assert goto_preset(1).plaintext() == b'{"commandType":6035,"data":{"value":1}}'
    assert Recipe(identifier="test", cmd=1700, sub_cmd=1700).plaintext() == b'{"commandType":1700}'
    assert close_live_stream().plaintext() == b"\x00\x00\x00\x00"
    assert close_live_stream().plaintext(channel=3) == b"\x03\x00\x00\x00"

    with pytest.raises(UnsupportedError):
        Recipe(identifier="test", cmd=1350).plaintext()


@pytest.mark.parametrize(
    ("command", "params"),
    [
        (FrameType.START_TALKBACK, None),
        (FrameType.START_TALKBACK, {"value": 0}),
        (FrameType.START_TALKBACK, {"value": 1}),
        (FrameType.STOP_TALKBACK, None),
    ],
    ids=["bare-start", "start-value-0", "start-value-1", "bare-stop"],
)
def test_bare_talkback_body_is_the_camera_channel(
    command: FrameType, params: dict[str, int] | None
) -> None:
    recipe = Recipe(identifier="talkback", cmd=command, params=params)
    assert recipe.plaintext(channel=0) == bytes(4)
    assert recipe.plaintext(channel=3) == b"\x03\x00\x00\x00"


RSA_KEY = "0123456789ABCDEF" * 16
"""A synthetic 256-character stream key (the length of an RSA-1024 modulus in hex)."""


def test_a_bare_live_open_is_the_channel_the_key_and_a_nul() -> None:
    recipe = open_live_stream_bare(key_hex=RSA_KEY)
    assert recipe.cmd == RecipeCommand.START_LIVE_STREAM
    assert int(RecipeCommand.START_LIVE_STREAM) == 1003
    assert recipe.as_handler_dict() == {"cmd": 1003, "params": {"cryptoKey": RSA_KEY}}
    assert len(RSA_KEY) == BARE_OPEN_KEY_LEN
    assert recipe.plaintext() == b"\x00\x00\x00\x00" + RSA_KEY.encode() + b"\x00"
    body = recipe.plaintext(channel=3)
    assert body == b"\x03\x00\x00\x00" + RSA_KEY.encode() + b"\x00"
    assert len(body) == 261


@pytest.mark.parametrize(
    "key", ["AB" * 64, RSA_KEY[:-1], RSA_KEY + "0", ""], ids=["ecc", "short", "long", "empty"]
)
def test_a_bare_live_open_leaves_out_a_key_of_another_length(key: str) -> None:
    # an ECC public key (128 characters) and keys one off the RSA length
    assert open_live_stream_bare(key_hex=key).plaintext(channel=2) == b"\x02\x00\x00\x00"


def test_recipe_answer_cmd() -> None:
    assert query_preset_positions().answer_cmd == 6034
    assert (
        Recipe(
            identifier="test",
            cmd=1700,
            sub_cmd=1700,
            notify_sub_cmd=1701,
            result_from=ResultFrom.NOTIFY,
        ).answer_cmd
        == 1701
    )
    assert (
        Recipe(
            identifier="test", cmd=1700, sub_cmd=1700, result_from=ResultFrom.CALLBACK
        ).answer_cmd
        is None
    )


def test_ptz_rotate_zoom_type() -> None:
    assert b'"zoom":1,' in ptz_rotate(cmd_type=0, rotate_type=1, zoom=1.0).plaintext()
    assert b'"zoom":1.5,' in ptz_rotate(cmd_type=0, rotate_type=1, zoom=1.5).plaintext()


def test_parse_preset_positions() -> None:
    payload = {
        "points": [
            {"index": 2},
            {"index": 1},
        ]
    }
    slots = parse_preset_positions(payload)
    assert len(slots) == 2
    assert slots[0].index == 1
    assert slots[1].index == 2

    with pytest.raises(ProtocolError):
        parse_preset_positions({})

    with pytest.raises(ProtocolError):
        parse_preset_positions({"points": "bad"})

    with pytest.raises(ProtocolError):
        parse_preset_positions({"points": [{"name": "A"}]})


def _slots(enabled: set[int], count: int = 10) -> tuple[PresetPosition, ...]:
    return tuple(
        PresetPosition(index=i, enabled=i in enabled, zoom=1, is_default=False)
        for i in range(count)
    )


def test_free_preset_slot_is_the_lowest_empty_index() -> None:
    assert free_preset_slot(_slots({0, 1, 2})) == 3
    assert free_preset_slot(_slots({1, 4})) == 0
    assert free_preset_slot(tuple(reversed(_slots({0, 2})))) == 1


def test_free_preset_slot_none_when_the_camera_is_full() -> None:
    assert free_preset_slot(_slots(set(range(MAX_PRESET_SLOTS)))) is None
    assert free_preset_slot(_slots({1, 3, 5, 7, 9})) is None
    assert free_preset_slot(_slots({0, 1}, count=2)) is None
    assert free_preset_slot(()) is None


def test_set_default_preset_returns_the_default_slot_recipe() -> None:
    recipe = set_default_preset(2)
    assert recipe.identifier == "default_preset_positions"
    assert recipe.cmd == RecipeCommand.SET_PAYLOAD
    assert recipe.sub_cmd == SubCommand.COMMAND_APP_SET_DEFAULT_POSITION
    assert recipe.params == {"index": 2, "settingstate": 0}


def test_set_default_preset_passes_confirm_flag() -> None:
    recipe = set_default_preset(1, confirm=True)
    assert recipe.params == {"index": 1, "settingstate": 1}


def test_set_default_preset_as_handler_dict_has_expected_format() -> None:
    recipe = set_default_preset(0)
    handler_dict = recipe.as_handler_dict()
    assert handler_dict == {
        "cmd": 1350,
        "subCmd": 6242,
        "params": {"index": 0, "settingstate": 0},
    }

    with pytest.raises(UnsupportedError):
        recipe.plaintext()


def test_set_picture_zoom_is_the_handlers_1350_6203_with_no_window() -> None:
    recipe = set_picture_zoom(2)
    assert recipe.as_handler_dict() == {
        "cmd": 1350,
        "subCmd": 6203,
        "params": {"x": 0, "y": 0, "w": 0, "h": 0, "offset": False, "orgZoom": 0, "dstZoom": 2},
    }
    params = set_picture_zoom(2.5).params
    assert params is not None
    assert params["dstZoom"] == 2.5


def test_pan_tilt_directions_are_the_cameras() -> None:
    """``rotate_type`` 1 turns the camera left, 2 right, 3 up, 4 down (the picture's
    directions; see docs/reference/hardware-verification.md)."""
    assert [(d.name, int(d)) for d in PanTilt] == [
        ("LEFT", 1),
        ("RIGHT", 2),
        ("UP", 3),
        ("DOWN", 4),
    ]


def test_the_plain_preset_query_sends_no_data_and_names_its_notify() -> None:
    plain = query_preset_positions(value=False)
    assert plain.plaintext() == b'{"commandType":6034}'
    assert plain.as_handler_dict()["notifySubCmd"] == 6034
    assert plain.answer_cmd == query_preset_positions().answer_cmd == 6034
    assert b'"data":{"value":0}' in query_preset_positions().plaintext()


def _nvr_payload(player: Mapping[str, object], **kwargs: bool) -> dict[str, object]:
    params = open_live_stream_nvr(channel=3, player=player, **kwargs).params
    assert params is not None
    payload = params["payload"]
    assert isinstance(payload, dict)
    return payload


_RTC_LENSES = [
    {"cameraType": 0, "chn": 3, "index": 0, "sensor": 0},
    {"cameraType": 0, "chn": 3, "index": 1, "sensor": 1},
]
_RTC_PLAYER = {
    "userId": "u",
    "ClientOS": "ANDROID",
    "streamType": 2,
    "cameraType": 0,
    "entryType": 0,
    "extValue": 1000,
    "chn_list": json.dumps(_RTC_LENSES),
    "audio_chn": 3,
    "stitch_mode": 7,
    "station_video_type": 9,
    "pip_cord": '{"x1":0.65,"y1":0.7,"x2":0.95,"y2":0.9}',
    "view_mode": -1,
    "msg_id": 7,
}
"""The WebRTC live player's input for a picture-in-picture view."""


def test_the_station_open_of_the_webrtc_player_copies_its_fields() -> None:
    recipe = open_live_stream_station_rtc(channel=3, player=_RTC_PLAYER)
    expected = {
        "cmd": 1350,
        "subCmd": 1003,
        "timeout": 15000,
        "params": {
            "cmd": 1003,
            "mChannel": 3,
            "account_id": "u",
            "mValue3": 1003,
            "mValueStrSub": "u",
            "mValue5": 0,
            "payload": {
                "streamtype": 2,
                "camera_type": 0,
                "entrytype": 0,
                "accountId": "u",
                "chn_list": _RTC_LENSES,
                "ClientOS": "ANDROID",
                "extValue": 1000,
                "audio_chn": 3,
                "stitch_mode": 7,
                "station_video_type": 9,
                "pip_cord": '{"x1":0.65,"y1":0.7,"x2":0.95,"y2":0.9}',
                "view_mode": -1,
                "msg_id": 7,
            },
        },
    }
    # The text compares the key order too: the body goes out as this JSON.
    assert json.dumps(recipe.as_handler_dict()) == json.dumps(expected)


def test_the_station_open_of_the_webrtc_player_takes_the_players_camera_type() -> None:
    """Not the lens of a one-lens view, as the multi-camera open does."""
    one_lens = json.dumps(_RTC_LENSES[1:])
    player = {**_RTC_PLAYER, "chn_list": one_lens, "cameraType": 4, "entryType": 2}
    params = open_live_stream_station_rtc(channel=3, player=player).params
    assert params is not None
    payload = params["payload"]
    assert (payload["camera_type"], payload["entrytype"]) == (4, 2)
    assert payload["chn_list"] == _RTC_LENSES[1:]


def test_a_paged_view_names_its_channel_in_the_station_open() -> None:
    player = {**_RTC_PLAYER, "mChannel": 20}
    params = open_live_stream_station_rtc(channel=3, player=player).params
    assert params is not None
    assert (params["mChannel"], params["payload"]["mChannel"]) == (20, 20)


def test_the_station_opens_share_one_command_object() -> None:
    """The handler builds both with one function; the P2P player's input gives the P2P open."""
    player = {
        "key": "k",
        "userId": "u",
        "ClientOS": "ANDROID",
        "streamType": 0,
        "cameraType": 0,
        "entryType": 0,
    }
    over_p2p = open_live_stream_station(channel=3, account_id="u", key_hex="k")
    over_rtc = open_live_stream_station_rtc(channel=3, player=player)
    assert over_rtc == over_p2p


def test_the_multi_camera_open_defaults_as_the_handler_does() -> None:
    recipe = open_live_stream_nvr(channel=3, player={"userId": "u"})
    assert recipe.as_handler_dict() == {
        "cmd": 1350,
        "subCmd": 1003,
        "timeout": 15000,
        "params": {
            "cmd": 1003,
            "mChannel": 3,
            "account_id": "u",
            "mValue3": 1003,
            "mValue5": 0,
            "payload": {
                "accountId": "u",
                "streamtype": 2,
                "camera_type": 0,
                "entrytype": 0,
                "stitch_mode": 1,
                "chn_list": [],
            },
        },
    }


@pytest.mark.parametrize(
    ("given", "sent"), [(None, -1), (0, -1), (-1, -1), (5, 5)], ids=["none", "0", "-1", "5"]
)
def test_the_multi_camera_open_with_a_default_view_mode_names_one(
    given: int | None, sent: int
) -> None:
    player: dict[str, object] = {"userId": "u"}
    if given is not None:
        player["view_mode"] = given
    payload = _nvr_payload(player, default_view_mode=True)
    assert payload["view_mode"] == sent
    assert "view_mode" not in _nvr_payload({"userId": "u"})


def test_a_default_view_mode_the_player_lacks_comes_last() -> None:
    payload = _nvr_payload({"userId": "u", "key": "k"}, default_view_mode=True)
    assert list(payload)[-2:] == ["key", "view_mode"]


def test_the_multi_camera_open_takes_a_page_channel_from_the_player() -> None:
    params = open_live_stream_nvr(channel=3, player={"mChannel": 21}).params
    assert params is not None
    assert params["mChannel"] == 21
    assert "mChannel" not in params["payload"]


def test_the_multi_camera_open_keeps_the_players_other_keys_but_not_the_mapped_ones() -> None:
    player = {
        "userId": "u",
        "streamType": 0,
        "entryType": 0,
        "chn_list": "",
        "stitch_mode": 5,
        "station_video_type": 0,
        "key": "k",
        "extValue": 1000,
    }
    payload = _nvr_payload(player)
    assert {"userId", "streamType", "entryType", "station_video_type"}.isdisjoint(payload)
    assert (payload["key"], payload["extValue"], payload["stitch_mode"]) == ("k", 1000, 5)


@pytest.mark.parametrize(
    ("entry", "from_lens", "camera_type"),
    [
        ({"cameraType": 0, "sensor": 1}, False, 0),
        ({"cameraType": 0, "sensor": 1}, True, 1),
        ({"cameraType": 0, "sensor": 0}, True, 0),
        ({"sensor": 1}, False, 1),
        ({"cameraType": 2, "sensor": 0}, True, 2),
    ],
)
def test_the_multi_camera_open_names_the_camera_type_of_a_one_lens_view(
    entry: dict[str, int], from_lens: bool, camera_type: int
) -> None:
    player = {"chn_list": json.dumps([entry])}
    assert _nvr_payload(player, camera_type_from_lens=from_lens)["camera_type"] == camera_type


def test_the_multi_camera_open_names_no_camera_type_for_several_lenses() -> None:
    player = {"chn_list": json.dumps([{"cameraType": 0, "sensor": 1}] * 2)}
    assert _nvr_payload(player, camera_type_from_lens=True)["camera_type"] == 0


_CORD = json.dumps({"x1": 0.0005, "y1": 0.7, "x2": 0.9994, "y2": 0.9})


def test_a_picture_in_picture_open_rounds_the_inset_to_thousandths() -> None:
    payload = _nvr_payload({"stitch_mode": 7, "station_video_type": 9, "pip_cord": _CORD})
    assert payload["station_video_type"] == 9
    assert payload["pip_cord"] == {"x1": 1, "y1": 700, "x2": 999, "y2": 900}


@pytest.mark.parametrize("video_type", [0, 1])
def test_a_picture_in_picture_open_of_one_lens_keeps_the_inset_as_given(video_type: int) -> None:
    payload = _nvr_payload({"stitch_mode": 7, "station_video_type": video_type, "pip_cord": _CORD})
    assert payload["station_video_type"] == video_type
    assert payload["pip_cord"] == _CORD


@pytest.mark.parametrize(
    "player",
    [
        {"chn_list": f"[{past_the_bound({'cameraType': 2})}]"},
        {"stitch_mode": 7, "station_video_type": 9, "pip_cord": past_the_bound(json.loads(_CORD))},
    ],
    ids=["chn-list", "pip-cord"],
)
def test_a_player_field_nested_past_the_bound_is_a_value_error(player: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="nested deeper"):
        open_live_stream_nvr(channel=0, player=player)


def test_only_a_picture_in_picture_open_names_the_station_video_type() -> None:
    payload = _nvr_payload({"stitch_mode": 5, "station_video_type": 9, "pip_cord": ""})
    assert "station_video_type" not in payload
    assert payload["pip_cord"] == ""
