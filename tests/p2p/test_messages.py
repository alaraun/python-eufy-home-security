"""Request builders and inbound payload decoders."""

from __future__ import annotations

import base64
import contextlib
import json
import struct
import time
from datetime import date
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from hypothesis import given, settings
from hypothesis import strategies as st

from eufy_home_security.devices.types import MODELS, DeviceKind
from eufy_home_security.exceptions import DeviceChannelError, ProtocolError, UnsupportedError
from eufy_home_security.models import GuardMode
from eufy_home_security.p2p import _json, crypto, messages
from eufy_home_security.p2p.messages import (
    CMD_SET_TONE_FILE,
    DB_EVENT_COUNT,
    event_count_payload,
    tone_file_payload,
)
from eufy_home_security.p2p.xzyh import MAGIC, Frame, FrameCipher, FrameType
from eufy_home_security.testing import SYNTHETIC


def test_conn_init_request_is_the_empty_seq1_flags_ff_frame() -> None:
    frame = messages.conn_init_request()
    assert frame[:4] == MAGIC
    assert struct.unpack_from("<H", frame, 4)[0] == 0x044C
    assert struct.unpack_from("<I", frame, 6)[0] == 0  # empty payload
    assert frame[10:16] == b"\x01\x00\xff\x00\x00\x00"  # seq=1, flags=0xFF


@pytest.mark.parametrize(
    ("counter", "dev_type", "flag", "expected"),
    [
        (5, 0xFF, 0, bytes([0x08, 5, 0xFF, 0x08, 0, 0])),
        (10, 1, 0x0A, bytes([0x08, 10, 1, 0x08, 0x0A, 0])),
    ],
)
def test_gcm_subheader_layout(counter: int, dev_type: int, flag: int, expected: bytes) -> None:
    assert messages.gcm_subheader(counter, dev_type=dev_type, flag=flag) == expected


def test_database_command_ids_are_their_reply_frame_types() -> None:
    assert messages.CMD_DATABASE == int(FrameType.DB_SYNC) == 1306
    assert messages.CMD_DATABASE_IMAGE == int(FrameType.MEDIA_DOWNLOAD) == 1308


def test_device_msg_shape() -> None:
    """Compact JSON in the command object's member order; without a ``transaction`` none is
    added."""
    raw = messages.device_msg("acct", 1224, {"mode_type": 0}, channel=255, value3=7)
    assert raw == (
        b'{"account_id":"acct","cmd":1224,"mChannel":255,"mValue3":7,"payload":{"mode_type":0}}'
    )
    raw = messages.device_msg("acct", 1308, [{"file": "/x"}])
    assert raw == (
        b'{"account_id":"acct","cmd":1308,"mChannel":0,"mValue3":0,"payload":[{"file":"/x"}]}'
    )


def _app_bean(
    account_id: str,
    cmd: int,
    params: dict[str, Any] | list[dict[str, str]],
    channel: int,
    transaction: str,
) -> bytes:
    """The app's request client, written independently: the parameters map gets the
    request's ``transaction`` put into it, and the command object carries it as ``payload``; a list
    of parameters replaces the payload and drops the map."""
    payload: object = params
    if isinstance(params, dict):
        payload = dict(params)
        payload["transaction"] = transaction  # put: a key already there keeps its place
    bean: dict[str, object] = {"account_id": account_id, "cmd": cmd, "mChannel": channel}
    bean["mValue3"] = 0
    bean["payload"] = payload
    return json.dumps(bean, separators=(",", ":")).encode()


@pytest.mark.parametrize(
    ("cmd", "params", "expected_payload"),
    [
        (1826, {}, b'{"transaction":"1700000000000"}'),
        (
            1224,
            {"mode_type": 1, "user_name": "u"},
            b'{"mode_type":1,"user_name":"u","transaction":"1700000000000"}',
        ),
        (
            1306,
            {"cmd": 10000, "transaction": "old", "table": "t"},
            b'{"cmd":10000,"transaction":"1700000000000","table":"t"}',
        ),
        (1308, [{"file": "/x"}], b'[{"file":"/x"}]'),
    ],
    ids=["empty-object", "object", "object-holding-a-transaction", "list"],
)
def test_device_msg_puts_the_transaction_where_the_app_does(
    cmd: int, params: dict[str, Any] | list[dict[str, str]], expected_payload: bytes
) -> None:
    """An object payload carries the request's ``transaction`` as its last member (one already there
    keeps its place), a list payload carries none, and the command object never does."""
    raw = messages.device_msg("acct", cmd, params, channel=3, transaction="1700000000000")
    assert raw == (
        b'{"account_id":"acct","cmd":%d,"mChannel":3,"mValue3":0,"payload":%s}'
        % (cmd, expected_payload)
    )
    assert raw == _app_bean("acct", cmd, params, 3, "1700000000000")


def test_a_media_command_keeps_the_transaction_on_the_bean() -> None:
    """A media command's command object is its request's own fields: ``transaction`` is its last
    member."""
    raw = messages.device_msg("acct", 1003, {"a": 1}, channel=2, transaction="7", media=True)
    assert raw == (
        b'{"account_id":"acct","cmd":1003,"mChannel":2,"mValue3":0,"payload":{"a":1},'
        b'"mValueStrSub":"acct","mValue5":0,"transaction":"7"}'
    )


@pytest.mark.parametrize(
    ("payload", "head", "expected"),
    [
        (
            {"userName": "u"},
            None,
            b'{"account_id":"acct","cmd":1961,"mChannel":4,"mValue3":0,"payload":{"userName":"u"},'
            b'"transaction":"7"}',
        ),
        (
            "c2VhbGVk",
            {"key": "ab"},
            b'{"key":"ab","account_id":"acct","cmd":1961,"mChannel":4,"mValue3":0,'
            b'"payload":"c2VhbGVk","transaction":"7"}',
        ),
    ],
    ids=["object", "sealed"],
)
def test_transaction_on_bean_keeps_it_the_beans_last_member(
    payload: dict[str, str] | str, head: dict[str, str] | None, expected: bytes
) -> None:
    raw = messages.device_msg(
        "acct", 1961, payload, channel=4, transaction="7", head=head, transaction_on_bean=True
    )
    assert raw == expected


def test_a_string_payload_without_transaction_on_bean_carries_none() -> None:
    raw = messages.device_msg("acct", 1961, "c2VhbGVk", channel=4, transaction="7")
    assert raw == b'{"account_id":"acct","cmd":1961,"mChannel":4,"mValue3":0,"payload":"c2VhbGVk"}'


def test_arm_payload() -> None:
    assert messages.arm_payload(GuardMode.AWAY, "someone") == {
        "mode_type": 0,
        "user_name": "someone",
    }


def test_history_query_payload_matches_the_app_field_set() -> None:
    p = messages.history_query_payload("20260914", "20260915", count=30, transaction="t")
    assert p["cmd"] == messages.DB_QUERY_HISTORY == 10011
    assert p["table"] == "history_record_info"
    assert p["transaction"] == "t"
    inner = p["payload"]
    # the app sends no device_info and string sentinels for the blank id/time fields
    assert "device_info" not in inner
    assert inner["start_time"] == "0"
    assert inner["update_time"] == "0"
    assert inner["alarm_id"] == ""
    assert (inner["count"], inner["start_id"], inner["end_id"], inner["need_ai"]) == (30, 0, 1, 1)


def test_the_history_verb_follows_the_generated_data() -> None:
    """The HomeBase 3 group (T7000 and T8040 among it) lists with 10011; a station whose
    thing description names no verb gets the app's default 10017."""
    assert messages.history_query_verb(SYNTHETIC.station_sn) == messages.DB_QUERY_HISTORY
    for code in ("T8030", "T8025", "T8N00", "T9000", "T7000", "T8040"):
        assert messages.history_query_verb(f"{code}P2000000001") == 10011
    for code in ("T8010", "T8001", "T8170", "T8410", "T90H1", "T9999"):
        assert messages.history_query_verb(f"{code}P2000000001") == 10017


@pytest.mark.parametrize(
    ("declared", "group", "verb"),
    [
        ({}, frozenset({"T9990"}), 10011),  # the group needs no declaration
        ({"T9990": 10017}, frozenset({"T9990"}), 10011),  # and overrides one
        ({"T9990": 10011}, frozenset(), 10011),  # a declaration alone
        ({"T9990": 10017}, frozenset(), 10017),
        ({"T9990": 10099}, frozenset(), 10017),  # any verb but 10011 lists as 10017
        ({}, frozenset(), 10017),  # neither: the app's default
    ],
)
def test_the_history_verb_rule(
    monkeypatch: pytest.MonkeyPatch, declared: dict[str, int], group: frozenset[str], verb: int
) -> None:
    """As the app decides: 10011 for its HomeBase 3 group or a thing description naming
    10011 (``query_event_list_cmd``), else 10017."""
    monkeypatch.setattr(messages, "QUERY_EVENT_LIST_CMD", declared)
    monkeypatch.setattr(messages, "HB3_GROUP", group)
    assert messages.history_query_verb("T9990P2000000001") == verb


#: One catalogued model per kind, and the keypad, which the app files under "Sensor".
_ONE_PER_KIND = sorted(
    {*{m.kind: code for code, m in sorted(MODELS.items(), reverse=True)}.values(), "T8960"}
)


@pytest.mark.parametrize("code", _ONE_PER_KIND)
def test_history_query_device_depends_on_the_station_family(code: str) -> None:
    """A HomeBase 2 (a recorded camera filter) names the device; other 10017 hubs name
    sensors only."""
    sn = code + SYNTHETIC.camera_sn[5:]
    sensor = MODELS[code].kind is DeviceKind.SENSOR
    chime = "T8021" + SYNTHETIC.station_sn[5:]
    assert messages.history_query_device(SYNTHETIC.homebase2_station_sn, sn) == sn
    assert messages.history_query_device(chime, sn) == (sn if sensor else None)
    assert messages.history_query_device(chime, sn, sensor_list=False) is None
    assert (
        messages.history_query_device(SYNTHETIC.homebase2_station_sn, sn, sensor_list=False) == sn
    )
    assert messages.history_query_device(SYNTHETIC.station_sn, sn) is None
    assert messages.history_query_device(SYNTHETIC.homebase2_station_sn, None) is None


def test_unknown_device_is_named_only_on_a_homebase_2() -> None:
    assert "TZZZZ" not in MODELS
    sn = "TZZZZ" + SYNTHETIC.camera_sn[5:]
    assert messages.history_query_device(SYNTHETIC.homebase2_station_sn, sn) == sn
    assert messages.history_query_device("T8021" + SYNTHETIC.station_sn[5:], sn) is None
    assert messages.history_query_device(SYNTHETIC.station_sn, sn) is None


def test_local_events_query_payload_matches_the_app_field_set() -> None:
    p = messages.local_events_query_payload("20260914", "20260915", transaction="t")
    assert p["cmd"] == messages.DB_QUERY_LOCAL_EVENTS == 10017
    assert p["table"] == "history_record_info"
    assert p["transaction"] == "t"
    assert p["payload"] == {
        "count": 20,
        "start_date": "20260914",
        "end_date": "20260915",
        "start_time": "0",
        "event_type": 0,
        "ai_type": 0,
        "storage_cloud": -1,
        "trigger_type": 0,
        "detection_type": 0,
        "flag": 0,
    }
    later = messages.local_events_query_payload(
        "20260914", "20260915", count=5, start_time="20260914120000", transaction="u"
    )
    assert (later["payload"]["count"], later["payload"]["start_time"]) == (5, "20260914120000")
    assert messages.history_cursor_time("2026-09-14 12:00:34") == "20260914120034"  # hygiene: ok


def test_flatten_history_rows_unwraps_nested_payload_and_bare_rows() -> None:
    nested = {
        "cmd": 10011,
        "data": [
            {"payload": [{"record_id": 1}, {"record_id": 2}], "table_name": "history_record_info"},
            {"payload": [{"record_id": 3}]},
            # every page also carries other tables, the person library among them
            {"payload": [{"person_id": 7, "name": "stranger7"}], "table_name": "person_basic_info"},
        ],
    }
    assert [r["record_id"] for r in messages.flatten_history_rows(nested)] == [1, 2, 3]
    assert messages.flatten_history_rows(nested, "person_basic_info") == [
        {"record_id": 3},
        {"person_id": 7, "name": "stranger7"},
    ]
    # a reply that already has bare rows in data is tolerated
    bare = {"cmd": 10011, "data": [{"record_id": 9}]}
    assert messages.flatten_history_rows(bare) == [{"record_id": 9}]
    assert messages.flatten_history_rows({"cmd": 10011}) == []
    # non-object entries (a string-encoded list of ints) are dropped, not dereferenced
    assert messages.flatten_history_rows({"data": "[1,2]"}) == []
    assert messages.flatten_history_rows({"data": [None, "x", {"record_id": 4}]}) == [
        {"record_id": 4}
    ]


def test_database_query_payload_carries_the_mandatory_paging_fields() -> None:
    inner = messages.database_query_payload(["T8160X"], "20260908", "20260911", transaction="1")
    assert inner["cmd"] == messages.DB_QUERY
    assert inner["table"] == "history_record_info"
    assert inner["payload"]["device_info"] == [{"device_sn": "T8160X"}]
    for field in ("start_id", "end_id", "need_ai", "update_time", "alarm_id"):
        assert field in inner["payload"], field
    assert inner["payload"]["start_time"] == "20260908000000"


def test_image_request_payload_is_a_list() -> None:
    assert messages.image_request_payload("/zx/a.jpg") == [{"file": "/zx/a.jpg"}]


def test_is_ecb_scalar() -> None:
    assert messages.is_ecb_scalar(1250)  # value cmd
    assert messages.is_ecb_scalar(1224)  # station cmd
    assert messages.is_ecb_scalar(1210)  # channel-value cmd
    assert messages.is_ecb_scalar(1013)  # channel-value cmd without an account
    assert not messages.is_ecb_scalar(1167)  # a delay: default handler, not a scalar


def test_every_ecb_value_field_belongs_to_an_ecb_command() -> None:
    assert messages.ECB_VALUE_FIELDS
    assert all(messages.is_ecb_scalar(cmd) for cmd in messages.ECB_VALUE_FIELDS)
    assert all(spec.name for spec in messages.ECB_VALUE_FIELDS.values())


def test_ecb_value_fields_snapshot() -> None:
    """The app's field per ECB command and its reader (True: a flag). An edit is deliberate."""
    table = {cmd: (spec.name, spec.flag) for cmd, spec in messages.ECB_VALUE_FIELDS.items()}
    assert table == {
        1011: ("enable", True),
        1013: ("value", False),
        1015: ("value", False),
        1035: ("switch", True),
        1045: ("ledStatus", False),
        1145: ("value", False),
        1146: ("value", False),
        1200: ("languageType", False),
        1207: ("enable", False),
        1210: ("value", False),
        1214: ("value", False),
        1224: ("mode_type", False),
        1230: ("volume", False),
        1235: ("volume", False),
        1240: ("enable", True),
        1241: ("enable", True),
        1243: ("value", False),
        1246: ("mode", False),
        1249: ("duration", False),
        1250: ("interval", False),
        1251: ("enable", True),
        1252: ("type", False),
        1253: ("timeSystem", False),
        1269: ("open", False),
        1272: ("value", False),
        1400: ("open", False),
        1401: ("brightness", False),
        1403: ("switch", True),
        1410: ("colorTemperature", False),
        1609: ("value", False),
        1702: ("value", False),
        1703: ("value", False),
        1704: ("status", False),
        1705: ("quality", False),
        1706: ("voiceId", False),
        1708: ("volume", False),
        1709: ("value", False),
    }


def test_a_number_field_holding_a_list_is_refused() -> None:
    with pytest.raises(ValueError, match="1400 needs an integer 'open'"):
        messages.ecb_field_value(1400, {"open": [1], "value": 1})


@pytest.mark.parametrize("raw", [float("inf"), float("-inf"), float("nan")])
def test_a_number_field_holding_a_non_finite_float_is_refused(raw: float) -> None:
    with pytest.raises(ValueError, match="1401 needs an integer 'brightness'"):
        messages.ecb_field_value(1401, {"brightness": raw})


@pytest.mark.parametrize("raw", [float("inf"), float("-inf"), float("nan")])
def test_a_flag_field_holding_a_non_finite_float_is_off(raw: float) -> None:
    assert messages.ecb_field_value(1403, {"switch": raw}) == 0


@pytest.mark.parametrize(
    ("cmd", "body", "value"),
    [
        (1400, {"open": 1, "value": 0}, 1),
        (1400, {"open": 1.7}, 1),  # a float's integer part
        (1401, {"brightness": 50.0, "value": 3}, 50),
        (1400, {"open": "1"}, "1"),  # a digit string is converted by the caller
        (1400, {"value": 1}, None),  # the body lacks the command's field
        (1400, {"open": None}, None),
        (1403, {"value": 1}, None),
        (1403, {"switch": "TRUE"}, 1),
        (1403, {"switch": 1.0}, 1),
        (1403, {"switch": "0"}, 0),
        (1017, {"value": 1}, None),  # an ECB command with no known field
    ],
)
def test_ecb_field_value(cmd: int, body: dict[str, object], value: object) -> None:
    assert messages.ecb_field_value(cmd, body) == value


def test_encode_ecb_scalar_frame_value_layout() -> None:
    frame = messages.encode_ecb_scalar_frame(
        SYNTHETIC.static_key, 1250, 0, "OWNERID", channel=1, seq=3
    )
    assert frame[:4] == MAGIC
    assert struct.unpack_from("<H", frame, 4)[0] == 1250  # frame type == command id
    assert struct.unpack_from("<I", frame, 6)[0] == 144  # 132 -> padded to 144
    assert frame[10] == FrameCipher.ECB
    assert frame[11] == 3  # seq
    assert frame[12] == 1  # channel
    assert frame[13] == 0x01  # enc flag
    body = crypto.ecb_decrypt(SYNTHETIC.static_key, frame[16:])
    assert struct.unpack_from("<I", body, 0)[0] == 0  # value (no channel prefix)
    assert body[4:11] == b"OWNERID"
    assert body[11] == 0
    # a value command defaults to the station channel
    assert messages.encode_ecb_scalar_frame(SYNTHETIC.static_key, 1250, 0, "OWNERID")[12] == 255


def test_encode_ecb_scalar_frame_in_clear_sends_the_body_unpadded() -> None:
    frame = messages.encode_ecb_scalar_frame(
        SYNTHETIC.static_key, 1250, 7, "OWNERID", encryption=crypto.FRAME_PLAIN
    )
    assert frame[13] == crypto.FRAME_PLAIN
    assert struct.unpack_from("<I", frame, 6)[0] == 132  # value + account field, no padding
    assert struct.unpack_from("<I", frame, 16)[0] == 7
    assert frame[20:27] == b"OWNERID"


def test_encode_ecb_scalar_frame_body_layout_follows_the_handler() -> None:
    # channel-value command leads with the channel u32
    pir = messages.encode_ecb_scalar_frame(SYNTHETIC.static_key, 1210, 6, "OWNERID", channel=1)
    assert pir[12] == 1
    body = crypto.ecb_decrypt(SYNTHETIC.static_key, pir[16:])
    assert struct.unpack_from("<II", body, 0) == (1, 6)  # channel, value
    assert body[8:15] == b"OWNERID"
    # a station command forces channel 255
    station = messages.encode_ecb_scalar_frame(SYNTHETIC.static_key, 1253, 1, "OWNERID", channel=0)
    assert station[12] == 255


def test_the_quick_response_play_frame_is_the_apps_channel_value_form() -> None:
    """1706 as the app's channel + value handler writes it, built here from the layout:
    ``XZYH`` header, subheader ``[ECB tag, seq, channel, 1, 0, 0]``, then AES-128-ECB under
    the static key of ``[u32 channel][u32 voice id][128-byte NUL-padded account]`` padded
    with zeros to 144 bytes."""
    account = SYNTHETIC.account_id.encode()
    plain = struct.pack("<II", 3, 0x01020304) + account + bytes(128 - len(account)) + bytes(8)
    encryptor = Cipher(algorithms.AES(SYNTHETIC.static_key), modes.ECB()).encryptor()  # noqa: S305
    body = encryptor.update(plain) + encryptor.finalize()
    expected = b"XZYH" + bytes([0xAA, 0x06]) + struct.pack("<I", 144) + bytes([1, 9, 3, 1, 0, 0])
    frame = messages.encode_ecb_scalar_frame(
        SYNTHETIC.static_key, 1706, 0x01020304, SYNTHETIC.account_id, channel=3, seq=9
    )
    assert frame == expected + body


def test_the_native_frame_forms_by_command() -> None:
    """The eufy app's send handler picks a frame form by the command id. An edit is deliberate:
    the private routing input checks these sets against the app at every regeneration."""
    assert {1013, 1202, 1205, 1206} == messages.CHANNEL_VALUE_CMDS
    assert {
        1060, 1204, 1254, 1255, 1256, 1258, 1259, 1260, 1261, 1262, 1264, 1271, 1350, 1404,
    } == messages.JSON_TEXT_CMDS  # fmt: skip
    assert {1204, 1271} == messages.JSON_TEXT_CALLER_CHANNEL_CMDS
    assert {1025, 1132, 1215, 1216, 1217, 1414} == messages.STRING_CMDS
    forms = (
        messages.ECB_VALUE_CMDS,
        messages.ECB_STATION_CMDS,
        messages.ECB_CHANNEL_VALUE_CMDS,
        messages.CHANNEL_VALUE_CMDS,
        messages.JSON_TEXT_CMDS,
        messages.STRING_CMDS,
    )
    assert sum(len(f) for f in forms) == len(frozenset().union(*forms))  # disjoint


def test_a_channel_value_frame_carries_channel_and_value_without_an_account() -> None:
    frame = messages.encode_ecb_scalar_frame(
        SYNTHETIC.static_key, 1013, 1, "OWNERID", channel=3, seq=5
    )
    assert struct.unpack_from("<H", frame, 4)[0] == 1013
    assert struct.unpack_from("<I", frame, 6)[0] == 16  # 8 bytes, padded to one block
    assert frame[10:14] == bytes([FrameCipher.ECB, 5, 3, 0x01])
    body = crypto.ecb_decrypt(SYNTHETIC.static_key, frame[16:])
    assert body == struct.pack("<II", 3, 1) + bytes(8)
    clear = messages.encode_ecb_scalar_frame(
        SYNTHETIC.static_key, 1013, 2, "OWNERID", channel=0, encryption=crypto.FRAME_PLAIN
    )
    assert struct.unpack_from("<I", clear, 6)[0] == 8
    assert clear[16:] == struct.pack("<II", 0, 2)


def test_a_string_command_body_carries_its_number_in_the_first_word() -> None:
    body = messages.string_command_body(
        '{"lat": "1.5","lng": "2.5"}', "OWNERID", channel=0, number=1
    )
    assert body[:5] == bytes([1, 0, 0, 0, 0])
    assert messages.string_command_number(body) == 1
    assert messages.decode_string_command_body(body) == (
        0,
        '{"lat": "1.5","lng": "2.5"}',
        "OWNERID",
    )
    assert messages.string_command_body("x", "OWNERID", channel=2, number=0xFFFF)[:2] == b"\xff\xff"
    assert messages.string_command_number(messages.string_command_body("x", "A", channel=0)) == 0


@pytest.mark.parametrize("number", [-1, 0x10000])
def test_a_string_command_number_outside_a_u16_is_refused(number: int) -> None:
    with pytest.raises(ValueError, match="number"):
        messages.string_command_body("x", "OWNERID", channel=0, number=number)


def test_encode_ecb_scalar_frame_rejects_non_scalar_and_bad_caller_input() -> None:
    with pytest.raises(UnsupportedError):
        messages.encode_ecb_scalar_frame(SYNTHETIC.static_key, 1167, 10, "OWNERID")  # a delay
    with pytest.raises(DeviceChannelError, match="channel") as raised:
        messages.encode_ecb_scalar_frame(SYNTHETIC.static_key, 1250, 0, "OWNERID", channel=51)
    assert isinstance(raised.value, UnsupportedError)
    assert isinstance(raised.value, ValueError)
    with pytest.raises(ValueError, match="ASCII"):
        messages.encode_ecb_scalar_frame(SYNTHETIC.static_key, 1250, 0, "öwner")
    with pytest.raises(ValueError, match="127"):
        messages.encode_ecb_scalar_frame(SYNTHETIC.static_key, 1250, 0, "a" * 128)
    # 127 bytes + the terminating NUL is the largest id that fits
    frame = messages.encode_ecb_scalar_frame(SYNTHETIC.static_key, 1250, 0, "a" * 127)
    body = crypto.ecb_decrypt(SYNTHETIC.static_key, frame[16:])
    assert body[4:131] == b"a" * 127
    assert body[131] == 0


def test_decode_json_payload_tolerates_padding_and_rejects_non_objects() -> None:
    assert messages.decode_json_payload(b'{"cmd":2037}\x00\x00') == {"cmd": 2037}
    assert messages.decode_json_payload(b"not json") is None
    assert messages.decode_json_payload(b"[1,2,3]") is None  # not an object


def test_json_decoders_reject_non_finite_numbers_and_deep_nesting() -> None:
    for text in (b'{"a":NaN}', b'{"a":Infinity}', b'{"a":-Infinity}'):
        assert messages.decode_json_payload(text) is None
        with pytest.raises(ProtocolError):
            _json.loads_json(text)
    deep = b'{"a":' + b"[" * 100_000 + b"]" * 100_000 + b"}"
    assert messages.decode_json_payload(deep) is None
    with pytest.raises(ProtocolError):
        _json.loads_json(deep)
    assert messages.decode_database_rows({"data": "[" * 100_000}) == []
    limit = _json.MAX_JSON_DEPTH
    assert _json.loads_json("[" * limit + "]" * limit) is not None
    with pytest.raises(ProtocolError):
        _json.loads_json("[" * (limit + 1) + "]" * (limit + 1))
    # brackets inside strings do not count
    nested_text = "[{" * 1000 + '"]'
    assert _json.loads_json(json.dumps({"k": nested_text})) == {"k": nested_text}
    assert _json.loads_json(' {"a": [1]} ') == {"a": [1]}
    with pytest.raises(ProtocolError):
        _json.loads_json('{"a":1} trailing')


@pytest.mark.parametrize(
    ("text", "match"),
    [
        ("[" * (_json.MAX_JSON_DEPTH + 1) + "]" * (_json.MAX_JSON_DEPTH + 1), "nested deeper"),
        ('{"a":NaN}', "non-finite"),
        ('{"a":1} x', "trailing data"),
        ("", "Expecting value"),
        ("\xa0{}", "Expecting value"),
    ],
    ids=["past-limit", "nan", "trailing", "empty", "non-json-blank"],
)
def test_parse_json_refuses_before_or_while_parsing(text: str, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        _json.parse_json(text)


def test_an_unterminated_string_of_escaped_quotes_is_scanned_in_linear_time() -> None:
    text = '["' + '\\"' * 100_000 + "]"
    started = time.monotonic()
    assert not _json._too_deep(text)
    assert time.monotonic() - started < 1.0
    assert _json._too_deep('"' + "[" * (_json.MAX_JSON_DEPTH + 1)) is False  # inside a string
    assert _json._too_deep("[" * (_json.MAX_JSON_DEPTH + 1) + '"')


def test_parse_json_takes_the_limit_and_json_whitespace() -> None:
    limit = _json.MAX_JSON_DEPTH
    assert _json.parse_json("[" * limit + "]" * limit) is not None
    assert _json.parse_json(' \n{"a": [1]}\r\t') == {"a": [1]}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (1224, 1224),
        ("1224", 1224),
        ("-6", -6),
        (True, None),
        (1.9, None),
        ("1.9", None),
        (" 1", None),
        ("\u0661", None),
        (None, None),
        ([1], None),
        ("9" * 40, None),
    ],
)
def test_json_int(value: object, expected: int | None) -> None:
    assert _json.json_int(value) == expected


def test_ecb_result_codes() -> None:
    assert messages.ECB_RESULT_CODES[-104] == "INVALID_ACCOUNT"
    assert messages.ECB_RESULT_CODES[-110] == "INVALID_PARAM"


@pytest.mark.parametrize(
    ("ftype", "cipher", "payload", "code"),
    [
        (FrameType.CMD_TRANSFER, FrameCipher.GCM, bytes.fromhex("94ffffff") + bytes(128), -108),
        (FrameType.PARAM_NOTIFY, FrameCipher.GCM, bytes(132), 0),  # the query's receipt
        (0x04E7, FrameCipher.GCM, bytes(132), 0),  # a command-id frame's receipt
        (FrameType.CMD_TRANSFER, FrameCipher.ECB, bytes(132), None),
        (FrameType.CMD_TRANSFER, FrameCipher.GCM, bytes(131) + b"\x01", 0),  # filled data area
        (
            FrameType.CMD_TRANSFER,
            FrameCipher.GCM,
            bytes.fromhex("94ffffff") + bytes(32),
            -108,
        ),  # 36-byte receipt
        (
            FrameType.CMD_TRANSFER,
            FrameCipher.GCM,
            bytes.fromhex("94ffffff") + bytes(31) + b"\x01",
            -108,
        ),  # 36-byte, the data area filled at its end
        (
            FrameType.DOORBELL_PAYLOAD,
            FrameCipher.GCM,
            struct.pack("<i", 1) + bytes(range(1, 33)),
            1,
        ),  # 36-byte, the data area filled throughout
    ],
)
def test_decode_command_receipt(ftype: int, cipher: int, payload: bytes, code: int | None) -> None:
    frame = Frame(type=ftype, subheader=bytes([cipher, 0, 0, 0, 1, 0]), payload=payload)
    assert messages.decode_command_receipt(frame) == code


RESULT_LENGTHS = (0, 1, 3, 4, 35, 36, 37, 131, 132, 133)
"""Channel-0 reply lengths at each boundary of the result read: empty, shorter than the
code, the code alone, around a T8170's 36, around the longest 132."""


def _result_body(code: int, length: int) -> bytes:
    """``length`` bytes: ``int32le code`` then a filled data area, or the code's first
    bytes when shorter."""
    return (struct.pack("<i", code) + bytes(range(1, 130)))[:length]


def _expected_code(code: int, length: int) -> int | None:
    """What the eufy app reads from a ``length``-byte result body carrying ``code``."""
    if length > messages.RECEIPT_LEN:
        return None
    return int.from_bytes(struct.pack("<i", code)[:length], "little", signed=length >= 4)


@pytest.mark.parametrize("length", RESULT_LENGTHS)
@pytest.mark.parametrize("code", [0, -108, 0x1FF])
def test_a_result_of_any_length_the_app_reads_carries_its_code(code: int, length: int) -> None:
    """Up to 132 bytes a channel-0 reply is a result, GCM receipt and RSA result alike: the
    int32 at bytes 0..3, or a shorter body's bytes as the code's low bytes and the rest 0
    (an empty body: 0). A longer one is none; an ECB-tagged frame is no GCM receipt."""
    payload = _result_body(code, length)
    assert len(payload) == length
    expected = _expected_code(code, length)
    assert messages.decode_command_result(payload) == expected
    gcm = Frame(
        type=FrameType.DOORBELL_PAYLOAD, subheader=bytes([8, 0, 0, 8, 1, 0]), payload=payload
    )
    assert messages.decode_command_receipt(gcm) == expected
    ecb = Frame(type=gcm.type, subheader=bytes([1, 0, 0, 0, 1, 0]), payload=payload)
    assert messages.decode_command_receipt(ecb) is None


@pytest.mark.parametrize(
    ("payload", "code"),
    [
        (bytes.fromhex("94ffffff") + bytes(32), -108),  # a T8170's, zero after the code
        (b"\xff", 0xFF),  # a short body's high bytes are 0, so it is never negative
        (b"\xff\xff\xff", 0xFFFFFF),
        (b"\xff" * 4, -1),
    ],
    ids=["t8170", "ff-1", "ff-3", "ff-4"],
)
def test_decode_command_result(payload: bytes, code: int) -> None:
    """Vectors beside the length matrix below: a zero data area, and the sign."""
    assert messages.decode_command_result(payload) == code


def _alarm_frame(payload: bytes, cipher: int) -> Frame:
    return Frame(type=0x047F, subheader=bytes([cipher, 0x71, 0xFF, 0x02, 0, 0]), payload=payload)


def _gcm_broadcast(session_key: bytes, plaintext: bytes) -> bytes:
    """A base->app GCM frame: tag(16) ‖ nonce(12) ‖ ct (the decrypt_broadcast layout)."""
    nonce = bytes(range(12))
    ct_tag = AESGCM(session_key).encrypt(nonce, plaintext, crypto.GCM_AAD)
    return ct_tag[-16:] + nonce + ct_tag[:-16]


def test_decode_alarm_mode_notify_gcm_reads_u64_under_the_session_key() -> None:
    """The live-verified path: cipher 0x08, 8-byte u64-LE guard mode under the session key."""
    body = struct.pack("<Q", int(GuardMode.HOME))  # 01 00 00 00 00 00 00 00
    frame = _alarm_frame(_gcm_broadcast(SYNTHETIC.session_key, body), FrameCipher.GCM)
    assert messages.decode_alarm_mode_notify(frame, session_key=SYNTHETIC.session_key) == int(
        GuardMode.HOME
    )
    # wrong/absent session key or a failed tag => None, never a bogus value
    assert messages.decode_alarm_mode_notify(frame, session_key=None) is None
    assert messages.decode_alarm_mode_notify(frame, session_key=b"x" * 32) is None


def test_decode_alarm_mode_notify_ecb_reads_the_first_u32_under_the_static_key() -> None:
    """The fallback path: cipher 0x01, first LE u32 under the static serial key."""
    block = struct.pack("<I", int(GuardMode.HOME)) + b"\x7d\x7b\x5a\x6e" + b"\x00" * 8
    frame = _alarm_frame(crypto.ecb_encrypt(SYNTHETIC.static_key, block), FrameCipher.ECB)
    assert messages.decode_alarm_mode_notify(frame, static_key=SYNTHETIC.static_key) == int(
        GuardMode.HOME
    )
    assert messages.decode_alarm_mode_notify(_alarm_frame(b"", FrameCipher.ECB)) is None


def test_decode_alarm_mode_notify_clear_reads_the_first_u32_as_is() -> None:
    """An RSA session's clear body (encryption type 0): the first LE u32, no key."""
    frame = _alarm_frame(struct.pack("<I", int(GuardMode.HOME)), FrameCipher.ECB)
    assert messages.decode_alarm_mode_notify(frame, clear=True) == int(GuardMode.HOME)
    short = _alarm_frame(b"\x01\x00\x00", FrameCipher.ECB)
    assert messages.decode_alarm_mode_notify(short, clear=True) is None


def test_decode_database_rows_handles_the_empty_string_and_a_list() -> None:
    assert messages.decode_database_rows({"data": "[]"}) == []
    assert messages.decode_database_rows({"data": [{"x": 1}]}) == [{"x": 1}]
    assert messages.decode_database_rows({"count": 0}) is None  # no data key
    assert messages.decode_database_rows({"data": "not json"}) == []
    assert messages.decode_database_rows({"data": [{"x": 1}, 2, None, [3]]}) == [{"x": 1}]


def test_decode_image_content_uses_urlsafe_base64() -> None:
    raw = b"\xfb\xef\xbe\xff\xd8imag\xff\xd9"  # encodes to "----_9hpbWFn_9k="
    padded = base64.urlsafe_b64encode(raw).decode()
    assert "-" in padded
    assert "_" in padded
    assert messages.decode_image_content({"content": padded}) == raw
    assert messages.decode_image_content({"content": padded.rstrip("=")}) == raw
    assert messages.decode_image_content({"content": f"{padded[:8]}\r\n{padded[8:]}\n"}) == raw
    assert messages.decode_image_content({"file": "/x"}) is None


@pytest.mark.parametrize(
    "content",
    ["!!!=", "", "====", "abcde", "ab+/", " \n"],
    ids=["foreign", "empty", "only-padding", "bad-length", "std-alphabet", "only-whitespace"],
)
def test_decode_image_content_rejects_malformed_content(content: str) -> None:
    with pytest.raises(ProtocolError):
        messages.decode_image_content({"content": content})


def test_decode_image_content_caps_the_size_before_decoding() -> None:
    at_cap = base64.urlsafe_b64encode(b"\x00" * messages.MAX_IMAGE_BYTES).decode()
    assert len(messages.decode_image_content({"content": at_cap}) or b"") == (
        messages.MAX_IMAGE_BYTES
    )
    with pytest.raises(ProtocolError, match="exceeds"):
        messages.decode_image_content({"content": at_cap + "AAAA"})


@given(cmd=st.integers(1, 0xFFFF), value=st.integers(0, 0xFFFFFFFF), channel=st.integers(0, 50))
@settings(max_examples=80)
def test_ecb_scalar_frame_round_trips_the_value(cmd: int, value: int, channel: int) -> None:
    if not messages.is_ecb_scalar(cmd):
        return
    frame = messages.encode_ecb_scalar_frame(
        SYNTHETIC.static_key, cmd, value, SYNTHETIC.account_id, channel=channel
    )
    body = crypto.ecb_decrypt(SYNTHETIC.static_key, frame[16:])
    channel_first = cmd in messages.ECB_CHANNEL_VALUE_CMDS or cmd in messages.CHANNEL_VALUE_CMDS
    off = 4 if channel_first else 0
    assert struct.unpack_from("<I", body, off)[0] == value


_JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=8),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=12), children, max_size=4)
    ),
    max_leaves=40,
)


@given(data=_JSON, as_text=st.booleans())
@settings(max_examples=200)
def test_row_decoders_accept_any_json(data: Any, as_text: bool) -> None:
    value: Any = data
    if as_text:
        with contextlib.suppress(ValueError):
            value = json.dumps(data)  # may contain NaN/Infinity: must be rejected, not raise
    obj = {"data": value}
    rows = messages.decode_database_rows(obj)
    assert rows is not None
    assert all(isinstance(row, dict) for row in rows)
    assert all(isinstance(row, dict) for row in messages.flatten_history_rows(obj))


@given(data=st.binary(max_size=200))
@settings(max_examples=150)
def test_a_result_is_read_from_any_body_without_raising(data: bytes) -> None:
    code = messages.decode_command_result(data)
    assert (code is None) == (len(data) > messages.RECEIPT_LEN)


@pytest.mark.parametrize(
    ("record_id", "expected"),
    [
        (2026091700003, date(2026, 9, 17)),
        (2026010100000, date(2026, 1, 1)),
        (0, None),
        (42, None),
        (2026139900001, None),
        (2026023000001, None),
        (2026022800001, date(2026, 2, 28)),
    ],
)
def test_record_id_day(record_id: int, expected: date | None) -> None:
    assert messages.record_id_day(record_id) == expected


def test_event_count_payload_shape() -> None:
    assert event_count_payload("123") == {
        "cmd": 10013,
        "table": "history_record_info",
        "transaction": "123",
    }
    assert DB_EVENT_COUNT == 10013


def test_a_string_command_body_is_channel_value_and_account_in_fixed_fields() -> None:
    body = messages.string_command_body("JST-9|1.1307", "OWNERID", channel=3)
    assert len(body) == 4 + 1 + 128 + 128
    assert body[:5] == bytes([0, 0, 0, 0, 3])
    assert body[5:17] == b"JST-9|1.1307"
    assert not any(body[17:133])
    assert body[133:140] == b"OWNERID"
    assert messages.decode_string_command_body(body) == (3, "JST-9|1.1307", "OWNERID")


@pytest.mark.parametrize(
    ("value", "channel", "match"),
    [
        ("x" * 128, 0, "field"),
        ("a\x00b", 0, "field"),
        ("Zürich", 0, "ASCII"),
        ("x", 256, "channel"),
    ],
)
def test_a_string_command_body_refuses_what_its_fields_cannot_carry(
    value: str, channel: int, match: str
) -> None:
    with pytest.raises(ValueError, match=match):
        messages.string_command_body(value, "OWNERID", channel=channel)


def test_a_short_string_command_body_does_not_decode() -> None:
    with pytest.raises(ValueError, match="short"):
        messages.decode_string_command_body(bytes(100))


def test_the_tone_file_body_byte_for_byte() -> None:
    assert messages.device_msg("acct", CMD_SET_TONE_FILE, tone_file_payload(30, "user")) == (
        b'{"account_id":"acct","cmd":1201,"mChannel":0,"mValue3":0,'
        b'"payload":{"time_out":30,"user_name":"user"}}'
    )
    assert messages.SOUND_ALARM_SECONDS == (30,)


def test_local_history_device_filter_is_optional() -> None:
    all_rows = messages.local_events_query_payload("20261025", "20261026", transaction="synthetic")
    assert "device_info" not in all_rows["payload"]
    filtered = messages.local_events_query_payload(
        "20261025", "20261026", device_sns=(SYNTHETIC.camera_sn,), transaction="synthetic"
    )
    assert filtered["payload"]["device_info"] == [{"device_sn": SYNTHETIC.camera_sn}]
    assert filtered["payload"]["count"] == 20


# 10017 station-family native recording frames, encrypted with the station static key.


@pytest.mark.parametrize("command", [messages.CMD_DOWNLOAD_VIDEO, messages.CMD_RECORD_VIEW])
def test_native_recording_frame_wire_format(command: int) -> None:
    path = "/media/mmcblk0p1/Camera05/20310203112233.dat"
    frame = messages.native_recording_frame(
        path, SYNTHETIC.account_id, 5, SYNTHETIC.static_key, command=command
    )
    assert frame.startswith(MAGIC)
    pos = len(MAGIC)
    assert frame[pos : pos + 2] == command.to_bytes(2, "little")
    assert frame[pos + 2 : pos + 6] == (272).to_bytes(4, "little")
    assert frame[pos + 6 : pos + 12] == bytes([1, 0, 5, 1, 0, 0])
    ciphertext = frame[pos + 12 :]
    assert len(ciphertext) == 272
    cipher = Cipher(algorithms.AES(SYNTHETIC.static_key), modes.ECB())  # noqa: S305
    plaintext = cipher.decryptor().update(ciphertext)
    assert plaintext[:5] == bytes(5)
    assert plaintext[5:133].rstrip(b"\0") == path.encode()
    assert plaintext[133:261].rstrip(b"\0") == SYNTHETIC.account_id.encode()
    assert plaintext[261:] == bytes(11)


@pytest.mark.parametrize(
    "path",
    ["/media/mmcblk0p1/Camera05/../x.dat", "/not-a-homebase/x.dat"],
)
def test_native_recording_rejects_invalid_paths(path: str) -> None:
    with pytest.raises(ValueError, match=r"not a validated station recording path"):
        messages.native_recording_frame(path, SYNTHETIC.account_id, 5, SYNTHETIC.static_key)


@pytest.mark.parametrize("channel", [-1, 256])
def test_native_recording_rejects_bad_channels(channel: int) -> None:
    with pytest.raises(ValueError, match="invalid recording camera channel"):
        messages.native_recording_frame(
            "/media/mmcblk0p1/Camera05/20310203112233.dat",
            SYNTHETIC.account_id,
            channel,
            SYNTHETIC.static_key,
        )


def test_native_recording_accepts_validated_zxvideo_path() -> None:
    frame = messages.native_recording_frame(
        "/zx/clip.zxvideo",
        SYNTHETIC.account_id,
        5,
        SYNTHETIC.static_key,
        command=messages.CMD_RECORD_VIEW,
    )
    assert frame.startswith(MAGIC)


@pytest.mark.parametrize("command", [0, 10011, 1306])
def test_native_recording_rejects_unrelated_command(command: int) -> None:
    with pytest.raises(ValueError, match="invalid native recording command"):
        messages.native_recording_frame(
            "/zx/clip.zxvideo",
            SYNTHETIC.account_id,
            5,
            SYNTHETIC.static_key,
            command=command,
        )


@pytest.mark.parametrize(
    ("path", "account_id"),
    [
        ("/zx/" + "a" * 120 + ".zxvideo", SYNTHETIC.account_id),
        ("/zx/clip.zxvideo", "a" * 128),
    ],
)
def test_native_recording_rejects_unbounded_strings(path: str, account_id: str) -> None:
    with pytest.raises(ValueError, match="exceeds 127 bytes"):
        messages.native_recording_frame(path, account_id, 5, SYNTHETIC.static_key)


def test_native_recording_accepts_prefixed_doorbell_path() -> None:
    frame = messages.native_recording_frame(
        "/media/mmcblk0p1/Camera05/A123_20310203112233.dat",
        SYNTHETIC.account_id,
        5,
        SYNTHETIC.static_key,
    )
    assert frame.startswith(MAGIC)
