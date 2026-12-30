from __future__ import annotations

import base64
import json
import logging
import subprocess
import sys
import threading
from collections.abc import Iterator

import pytest

from eufy_home_security._logging import (
    IDENTIFYING_KEY_SUFFIXES,
    IDENTIFYING_KEYS,
    LOCATION_KEY_SUFFIXES,
    LOCATION_KEYS,
    Address,
    Answer,
    Credential,
    HexDump,
    Identifier,
    LogThrottle,
    Payload,
    Secret,
    _hidden_bytes,
    json_in_base64,
    mask_tokens,
    redact,
    redact_location,
    redact_serial,
    scrub,
    set_secret_logging,
    set_wire_logging,
    wire_logger,
)
from eufy_home_security.devices.model_settings import settings_of
from eufy_home_security.p2p._json import MAX_JSON_DEPTH


def test_secrets_render_redacted_until_secret_logging_is_on() -> None:
    body = {
        "email": "a@b.example",
        "password": "hunter2hunter2",
        "nested": [{"auth_token": "t" * 20}],
        "n": 3,
    }
    key = bytes(range(16))
    assert str(Secret(key)) == "***0e0f"
    assert str(Payload(body)) == (
        '{"email": "***mple", "password": "***", "nested": [{"auth_token": "***tttt"}], "n": 3}'
    )
    set_secret_logging(True)
    try:
        assert str(Secret(key)) == key.hex()
        assert str(Secret(None)) == "None"
        assert '"password": "hunter2hunter2"' in str(Payload(body))
        assert "more chars" in str(Payload({"x": "y" * 50}, limit=10))
    finally:
        set_secret_logging(False)


def test_package_debug_does_not_enable_wire_dumps() -> None:
    logging.getLogger("eufy_home_security").setLevel(logging.DEBUG)
    try:
        assert not wire_logger("p2p").isEnabledFor(logging.DEBUG)
        set_wire_logging(True)
        assert wire_logger("p2p").isEnabledFor(logging.DEBUG)
    finally:
        set_wire_logging(False)
        logging.getLogger("eufy_home_security").setLevel(logging.NOTSET)


def test_hexdump_renders_lazily_and_truncates() -> None:
    text = str(HexDump(bytes(range(40)), limit=16))
    assert text.startswith("(40 bytes)")
    assert "0000  00 01 02" in text
    assert "24 more bytes" in text


@pytest.mark.parametrize("value", ["pw", "hunter2hunter2", "a-much-longer-password-aja!"])
def test_a_credential_keeps_no_tail_and_no_length(value: str) -> None:
    assert str(Credential(value)) == "***"
    assert str(Payload({"password": value, "verify_code": value, "captcha_answer": value})) == (
        '{"password": "***", "verify_code": "***", "captcha_answer": "***"}'
    )
    set_secret_logging(True)
    try:
        assert str(Credential(value)) == value
    finally:
        set_secret_logging(False)


def test_an_invitations_sealed_code_is_masked() -> None:
    sealed = "c2FsdHNhbHRzYWx0c2FsdG5vbmNlbm9uY2Vub25jZQ=="
    assert sealed[:-4] not in str(Payload({"invites": [{"encrypted_data": sealed}]}))


def test_a_rejected_dsk_is_masked_in_its_request() -> None:
    body = {"device_dsks": [{"invalid_dsk": "TESTDSKTESTDSK", "category": "c"}], "invalid_dsks": {}}
    assert json.loads(str(Payload(body))) == {
        "device_dsks": [{"invalid_dsk": str(Secret("TESTDSKTESTDSK")), "category": "c"}],
        "invalid_dsks": {},
    }


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("setup_code", "12345678"),
        ("setupCode", "12345678"),
        ("setup_id", "X-HM://0000TEST0TEST"),
        ("setupId", "X-HM://0000TEST0TEST"),
        ("p2p_license", "TESTLI"),
        ("ndt_license", "TESTLI"),
        ("login_id", "TESTLOGIN"),
    ],
)
def test_payload_masks_a_device_s_pairing_and_license_values(key: str, value: str) -> None:
    entry = {"device_model": "T8030", key: value}
    assert str(Payload(entry)) == f'{{"device_model": "T8030", "{key}": "***"}}'
    assert value not in str(Payload({"data": json.dumps([entry])}))
    assert str(Payload({key: ""})) == f'{{"{key}": ""}}'


def test_payload_masks_the_family_id_of_a_member_record() -> None:
    entry = {"member": {"family_id": 987654321, "member_type": 1}}
    assert str(Payload(entry)) == '{"member": {"family_id": "***4321", "member_type": 1}}'


def test_payload_masks_the_station_wifi_mac_parameter() -> None:
    entry = {"params": [{"param_type": 1071, "param_value": "02005E001234"}]}
    shown = str(Payload(entry))
    assert "02005E001234" not in shown
    assert '"***1234"' in shown


def test_a_credential_still_shows_whether_one_was_given() -> None:
    assert str(Credential(None)) == "None"
    assert str(Credential("")) == ""


def test_redaction() -> None:
    assert redact_serial("T8030P2000012345") == "T8030***2345"
    assert redact("0123456789abcdef") == "***cdef"
    assert redact("short") == "*****"
    assert redact(None) == "None"


def test_throttle() -> None:
    throttle = LogThrottle(interval=3600)
    assert throttle.should_log("k")
    assert not throttle.should_log("k")
    assert throttle.should_log("other")


def test_throttle_keys_are_bounded() -> None:
    """Keys come off the wire, so the table must not grow without limit.

    A peer address or a frame type from any host on the LAN becomes a key, in an object
    that lives as long as the session does.
    """
    throttle = LogThrottle(interval=3600, max_keys=64)
    for i in range(10_000):
        assert throttle.should_log(f"host-{i}")
    assert len(throttle._last) <= 64


def test_throttle_still_suppresses_a_repeat_after_eviction() -> None:
    """Eviction must not turn the throttle into a pass-through."""
    throttle = LogThrottle(interval=3600, max_keys=64)
    assert throttle.should_log("noisy")
    for i in range(32):
        throttle.should_log(f"other-{i}")
    assert not throttle.should_log("noisy"), "a recent key survives while there is room"


def test_import_keeps_an_application_configured_wire_level() -> None:
    """Home Assistant sets ``logger:`` levels before importing the library."""
    code = (
        "import logging; logging.getLogger('eufy_home_security.wire').setLevel(logging.DEBUG); "
        "import eufy_home_security._logging as l; print(l.WIRE_LOGGER.level)"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert out.stdout.strip() == str(logging.DEBUG)


@pytest.fixture
def _secrets_restored() -> Iterator[None]:
    """Secret logging starts off; whatever a test switches, it is off again afterwards."""
    set_secret_logging(False)
    yield
    set_secret_logging(False)


@pytest.mark.parametrize(
    ("key", "value", "expected"),
    [
        ("device_sn", "T8030P2000012345", "T8030***2345"),
        ("deviceSn", "T8030P2000012345", "T8030***2345"),
        ("mValueStrSub", "T8030P2000012345", "T8030***2345"),
        ("app-conn", "conn", "****"),
        ("user_name", "john", "****"),
        ("name", "Home", "****"),
        ("thumb_path", "/a/b.jpg", "********"),
        ("openudid", "1234", "****"),
        ("android_id", "5678", "****"),
        ("house_name", "Cottage", "*******"),
        ("action_user_nick", "Kim Smith", "***mith"),
        ("nick", "Kim", "***"),
        ("address", "Main St 1", "***St 1"),
        ("cpuid", "000a00b0c000d0ee", "***d0ee"),
        ("ap_cloud_user_id", "123456789012", "***9012"),
        ("avatar", "https://x.example/a/42.png", "***.png"),
    ],
)
@pytest.mark.usefixtures("_secrets_restored")
def test_payload_masks_identifying_keys(key: str, value: str, expected: str) -> None:
    body = {key: value, "table_name": "device", "cmd": 123, "app-name": "eufySecurity"}
    result = str(Payload(body))
    assert '"table_name": "device"' in result
    assert '"cmd": 123' in result
    assert '"app-name": "eufySecurity"' in result
    assert f'"{key}": "{expected}"' in result

    set_secret_logging(True)
    assert value in str(Payload(body))


@pytest.mark.usefixtures("_secrets_restored")
def test_payload_masks_face_records_and_their_ids() -> None:
    body = {
        "ai_face_ids": [1715004, 1715005],
        "station_sn": "T8134P2000012345",
        "data": [{"ai_face_id": 1715004, "face_url": "https://h.example/f.jpg?sig=abcdef"}],
        "push": {"i": "1a2b3c4d", "f": "Alice", "pic_url": "https://h.example/p.jpg?sig=1"},
    }
    result = str(Payload(body))
    for shown in ("1715004", "1715005", "sig=abcdef", "1a2b3c4d", "Alice", "sig=1"):
        assert shown not in result

    set_secret_logging(True)
    assert "1715005" in str(Payload(body))


@pytest.mark.usefixtures("_secrets_restored")
def test_payload_masks_a_numeric_location() -> None:
    body = {"latitude": 59.4372, "longitude": 24.7536, "lat": 1.5, "lng": -2.25, "member_type": 1}
    result = str(Payload(body))
    for shown in ("59.4372", "24.7536", "1.5", "2.25"):
        assert shown not in result
    assert '"member_type": 1' in result

    set_secret_logging(True)
    assert "59.4372" in str(Payload(body))


_PREFIXED_COORDINATES = {
    "gps_latitude": 12.3456,
    "sw_lng": "-45.6789",
    "neLat": 7.0625,
    "filter_gps": 1,
    "alarm_time_long": 30,
}


@pytest.mark.usefixtures("_secrets_restored")
def test_payload_and_hexdump_mask_a_coordinate_by_its_last_word() -> None:
    """A prefixed coordinate key is masked like ``lat``, in a payload and in a hexdump;
    ``filter_gps`` and ``alarm_time_long`` hold no coordinate and stay."""
    result = str(Payload(_PREFIXED_COORDINATES))
    hidden = _hidden_bytes(json.dumps(_PREFIXED_COORDINATES).encode())
    for shown in ("12.3456", "45.6789", "7.0625"):
        assert shown not in result
        assert shown.encode() not in hidden
    for kept in ('"filter_gps": 1', '"alarm_time_long": 30'):
        assert kept in result
        assert kept.encode() in hidden

    set_secret_logging(True)
    assert "12.3456" in str(Payload(_PREFIXED_COORDINATES))


_LIGHT_AT_HOME = {
    "enable": 1,
    "sunset2rise": {"latitude": 59.4372, "longtitude": "24.7536", "lng": -2.25},
}


@pytest.mark.usefixtures("_secrets_restored")
def test_payload_masks_a_location_in_a_nested_object() -> None:
    """A light object's location members (``longtitude`` as eufy spells it) are redacted
    at any depth, whether the object is sent as JSON or stored as base64 of its text."""
    stored = base64.b64encode(json.dumps(_LIGHT_AT_HOME).encode()).decode()
    for body in (
        {"cmd": 1350, "payload": {"light": _LIGHT_AT_HOME}},
        {"param_type": 1422, "param_value": stored},
    ):
        result = str(Payload(body))
        for shown in ("59.4372", "24.7536", "2.25"):
            assert shown not in result
        assert '"enable": 1' in result

    set_secret_logging(True)
    assert "24.7536" in str(Payload({"light": _LIGHT_AT_HOME}))
    assert stored in str(Payload({"param_value": stored}))


@pytest.mark.parametrize(
    "text",
    [
        "e30",
        "e30=\n",
        "W10==",
        base64.b64encode(b"7").decode(),
        base64.b64encode(b"\xff{}").decode(),
        base64.b64encode(b"[" * 100_000 + b"]" * 100_000).decode(),
        base64.b64encode(b"[" * 65 + b"]" * 65).decode(),
    ],
    ids=[
        "unpadded",
        "blank",
        "bad-padding",
        "not-a-container",
        "not-utf8",
        "too-deep",
        "past-limit",
    ],
)
def test_only_padded_base64_of_a_json_container_is_decoded(text: str) -> None:
    assert json_in_base64(text) is None
    assert json_in_base64("e30=") == {}
    assert json_in_base64(base64.b64encode(b"[1]").decode()) == [1]


@pytest.mark.usefixtures("_secrets_restored")
def test_hexdump_stars_identifying_json_members() -> None:
    """A clear JSON frame keeps its offsets; identifying members' values are starred."""
    data = json.dumps({"cmd": 1350, "payload": {"light": _LIGHT_AT_HOME}}).encode()
    hidden = _hidden_bytes(data)
    assert len(hidden) == len(data)
    for shown in (b"59.4372", b"24.7536", b"2.25"):
        assert shown not in hidden
    assert b'"latitude": *******' in hidden
    assert b'"longtitude": *********' in hidden
    assert b'"enable": 1' in hidden
    assert b'"cmd": 1350' in hidden

    set_secret_logging(True)
    assert str(HexDump(data)) != str(HexDump(hidden))


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("setup_code", "12345678"),
        ("p2p_license", "TESTLI"),
        ("password", "hunter2x"),
        ("dsk_key", "abcdefgh"),
    ],
)
def test_hexdump_stars_credential_and_secret_json_members(key: str, value: str) -> None:
    data = json.dumps({"cmd": 1350, key: value}).encode()
    hidden = _hidden_bytes(data)
    assert len(hidden) == len(data)
    assert value.encode() not in hidden
    assert b'"cmd": 1350' in hidden


@pytest.mark.usefixtures("_secrets_restored")
def test_payload_masks_json_in_string() -> None:
    body = {"data": '{"device_sn": "T8030P2000012345", "cmd": 123}'}
    result = str(Payload(body))
    assert "T8030***2345" in result
    assert "T8030P2000012345" not in result

    set_secret_logging(True)
    assert "T8030P2000012345" in str(Payload(body))


@pytest.mark.usefixtures("_secrets_restored")
@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("token: 0123456789abcdef, gtoken not equal", "token: ***, gtoken not equal"),
        ("token: 0123456789abcde", "token: 0123456789abcde"),
        ("ab+/12-_" * 3 + "==", "***"),
        ("/app/house/get_devs_list refused", "/app/house/get_devs_list refused"),
        (r"0123\/4567\u002b89ab%2Fcdef", "***"),
    ],
    ids=["16 characters", "15 characters", "base64", "no digit", "escaped"],
)
def test_mask_tokens(text: str, shown: str) -> None:
    assert mask_tokens(text) == shown


_TOKEN = "0123456789abcdef" * 3
_TRACE = "6b1fab9cdacd456aaa9ea00463874c6e"


@pytest.mark.parametrize(
    "body",
    [
        json.dumps({"code": 401, "msg": f"token: {_TOKEN}, not equal"}),
        json.dumps({"code": 401, "msg": f"token: {_TOKEN}"}).replace("8", r"\u0038"),
        json.dumps({"code": 401, "data": {"detail": [{"why": f"token: {_TOKEN}"}]}}),
        json.dumps({"code": 401, "errors": [f"token: {_TOKEN}"]}),
        json.dumps([f"token: {_TOKEN}", 401]),
        json.dumps({"code": 401, "msg": json.dumps({"why": f"token: {_TOKEN}"})}),
        json.dumps({"code": 401, "trace_id": f"token: {_TOKEN}"}),
        json.dumps({"code": 401, "trace_id": _TOKEN}),
        json.dumps({"code": 401, "data": _TOKEN}),
        json.dumps({"code": 401, "file_path": [{"why": _TOKEN}]}),
        json.dumps(f"token: {_TOKEN}"),
        f"<html>401, denied for {_TOKEN}</html>",
        '{"code": 401, "msg": "token: ' + _TOKEN,
        '{"code": 401, "msg": "token: ' + r"\/".join(_TOKEN[i : i + 8] for i in range(0, 48, 8)),
        "",
    ],
    ids=[
        *("message", "escaped message", "nested", "list", "top-level list", "JSON in a string"),
        *("in trace_id", "as trace_id", "as data", "list under an identifying key"),
        *("JSON text", "page", "cut JSON", "cut escaped JSON", "empty"),
    ],
)
@pytest.mark.usefixtures("_secrets_restored")
def test_an_answer_shows_no_token_it_quotes(body: str) -> None:
    """Wherever it stands; in full with secret logging on."""
    shown = str(Answer(body))
    assert _TOKEN[:8] not in shown
    assert _TOKEN[-8:] not in shown
    assert ("401" in shown) is ("401" in body)

    set_secret_logging(True)
    assert str(Answer(body)) == body


def test_an_answer_is_masked_by_key_and_keeps_what_tells_no_secret() -> None:
    body = {
        "code": 0,
        "msg": "success!",
        "data": {"auth_token": "abcdefgh", "nick_name": "Kim", "devices": [{"device_type": 18}]},
        "trace_id": _TRACE,
    }
    expected = {
        **body,
        "data": {"auth_token": "********", "nick_name": "***", "devices": [{"device_type": 18}]},
    }
    assert json.loads(str(Answer(json.dumps(body)))) == expected
    assert json.loads(str(Answer(body))) == expected
    assert json.loads(str(Answer(json.dumps([body])))) == [expected]
    uuid = f"{_TRACE[:8]}-{_TRACE[8:12]}-{_TRACE[12:16]}-{_TRACE[16:20]}-{_TRACE[20:]}"
    assert json.loads(str(Answer({"trace_id": uuid}))) == {"trace_id": uuid}
    sealed = {"code": 0, "data": "ab+/" * 8 + "=="}
    assert json.loads(str(Answer(sealed))) == {"code": 0, "data": "<34 chars>"}


def test_an_answer_that_is_no_json_is_masked_in_place() -> None:
    """By key where it holds JSON members, and an address or a serial anywhere."""
    page = '<p>é {"auth_token": "abcdefgh", "code": 7} a@b.example T8030P2000012345</p>'
    shown = str(Answer(page))
    assert shown.startswith('<p>é {"auth_token": **********, "code": 7} ')
    assert shown.endswith("</p>")
    assert "a@b.example" not in shown
    assert "T8030P2000012345" not in shown


@pytest.mark.usefixtures("_secrets_restored")
def test_an_answer_is_cut_at_its_limit() -> None:
    body = {"code": 1, "msg": "x " * 400}
    for form in (json.dumps(body), "x " * 400):
        assert len(str(Answer(form, limit=500))) == 500
    set_secret_logging(True)
    assert str(Answer(json.dumps(body), limit=500)) == json.dumps(body)[:500]
    assert str(Answer(body, limit=500)) == str(Payload(body, limit=500))


def test_scrub() -> None:
    text = (
        "Serial T8030P2000012345 and account 0123456789abcdef0123456789abcdef01234567 "
        "email a@b.com, path /zx/hdd_data0/Camera00/snapshort.jpg!"
    )
    scrubbed = scrub(text)
    assert "T8030P2000012345" not in scrubbed
    assert "T8030***2345" in scrubbed
    assert "0123456789abcdef0123456789abcdef01234567" not in scrubbed
    assert "***4567" in scrubbed
    assert "a@b.com" not in scrubbed
    assert "/zx/" not in scrubbed

    set_secret_logging(True)
    assert "T8030P2000012345" in scrub(text)


@pytest.mark.parametrize(
    ("params", "shown"),
    [
        ([{"param_type": 1217, "param_value": "Garden"}], '"param_value": "******"'),
        ([{"param_type": "1216", "param_value": "Station"}], '"param_value": "*******"'),
        ([{"param_type": 1101, "param_value": "87"}], '"param_value": "87"'),
    ],
)
@pytest.mark.usefixtures("_secrets_restored")
def test_payload_masks_identifying_parameter_values(params: list[object], shown: str) -> None:
    assert shown in str(Payload({"params": params}))


@pytest.mark.parametrize(
    ("raw", "redacted"),
    [
        ("192.168.1.1", "192.168.1.1"),
        ("127.0.0.1", "127.0.0.1"),
        ("169.254.1.1", "169.254.1.1"),
        ("8.8.8.8", "*******"),
        ("2607:f8b0:4005:801::200e", "***200e"),
        ("some-host.local", "some-host.local"),  # hygiene: ok
    ],
)
@pytest.mark.usefixtures("_secrets_restored")
def test_address(raw: str, redacted: str) -> None:
    assert str(Address(raw)) == redacted
    set_secret_logging(True)
    assert str(Address(raw)) == raw


@pytest.mark.usefixtures("_secrets_restored")
def test_identifier() -> None:
    assert str(Identifier("T8030P2000012345")) == "T8030***2345"
    assert str(Identifier("john")) == "****"
    assert str(Identifier("1234567890abcdef")) == "***cdef"
    set_secret_logging(True)
    assert str(Identifier("T8030P2000012345")) == "T8030P2000012345"


@pytest.mark.usefixtures("_secrets_restored")
def test_hexdump_stars_secrets() -> None:

    # 40-hex account id
    data1 = b"abc 0123456789abcdef0123456789abcdef01234567 def"
    hd1 = str(HexDump(data1))
    assert b"0123456789abcdef0123456789abcdef01234567".hex()[:10] not in hd1
    assert "2a 2a 2a 2a 2a" in hd1  # ***...

    # Serial
    data2 = b"T8030P2000012345"
    hd2 = str(HexDump(data2))
    assert "2a 2a 2a 2a 2a 2a 2a" in hd2

    # DID struct
    data3 = b"EST\x00\x00\x00\x00\x001234ABCDE"
    hd3 = str(HexDump(data3))
    assert "2a 2a 2a 2a 2a 2a 2a 2a  EST.....********" in hd3

    # DID text
    data4 = b"EST-123456-ABCDE"
    hd4 = str(HexDump(data4))
    assert "2a 2a 2a 2a 2a 2a 2a 2a 2a 2a 2a 2a" in hd4

    set_secret_logging(True)
    assert "2a 2a 2a 2a 2a" not in str(HexDump(data1))


def test_a_deeply_nested_json_text_is_logged_as_text() -> None:
    deep = "[" * 100_000 + "]" * 100_000
    assert str(Payload({"value": deep}))


def test_the_location_keys_are_the_identifying_keys_that_locate_the_house() -> None:
    """The house-location keys and last words; the logs mask each of them too."""
    assert {
        "address", "houseaddress", "location", "latitude", "longitude", "longtitude", "lat",
        "lng", "lon",
    } == LOCATION_KEYS  # fmt: skip
    assert {
        "address", "addr", "latitude", "longitude", "longtitude", "lat", "lng", "lon",
    } == LOCATION_KEY_SUFFIXES  # fmt: skip
    assert LOCATION_KEYS <= IDENTIFYING_KEYS
    assert LOCATION_KEY_SUFFIXES <= IDENTIFYING_KEY_SUFFIXES


def test_redact_location_drops_location_members_at_any_depth() -> None:
    value = {
        "enable": 1,
        "lat": "1.5",
        "light": {"sunset2rise": {"latitude": 1.5, "longtitude": "2.5", "on": True}},
        "places": [{"lng": -2.25, "name": "Porch"}, ({"address": "Main St 1", "s": 3},)],
    }
    assert redact_location(value) == {
        "enable": 1,
        "light": {"sunset2rise": {"on": True}},
        "places": [{"name": "Porch"}, ({"s": 3},)],
    }


@pytest.mark.parametrize(
    "key",
    ["Lat", "LAT", "lng", "lon", "Longtitude", "location", "house_address", "houseAddress",
     "home-address", "router_addr", "routerAddr", "ADDRESS"],
)  # fmt: skip
def test_redact_location_matches_keys_as_the_logs_do(key: str) -> None:
    """Case, ``_`` and ``-`` ignored for whole keys; a last word ``address``/``addr``."""
    assert redact_location({key: "1.5", "enable": 1}) == {"enable": 1}


@pytest.mark.parametrize(
    "key",
    ["gps_lat", "gps_latitude", "GPS_LONGITUDE", "sw_lat", "ne_lng", "neLng", "home-lon",
     "neLat", "ecl_mow_gps_info_robot_position_longitude", "GPSLatitude", "point1Lat",
     "sunset_longtitude", "latLng", "lat_lng"],
)  # fmt: skip
def test_redact_location_drops_a_key_whose_last_word_is_a_coordinate(key: str) -> None:
    """A coordinate word after any prefix: a photo's ``gps_latitude``, a map corner's
    ``sw_lat``, a mower's
    ``ecl_mow_gps_info_robot_position_longitude``."""
    assert redact_location({key: 12.3456, "enable": 1}) == {"enable": 1}


@pytest.mark.parametrize(
    "key",
    ["name", "path", "s", "sn", "ip", "mac", "table_name", "address_book", "relation",
     "sun_set", "flat", "filter_gps", "coordinates", "click_coord", "img_sn_location",
     "preset_position", "alarm_time_long", "lat_count", "latest_ts", "platform"],
)  # fmt: skip
def test_redact_location_keeps_members_that_locate_nothing(key: str) -> None:
    """Other identifying keys and keys merely containing a location word stay."""
    assert redact_location({key: "x"}) == {key: "x"}


def test_redact_location_returns_a_copy_and_leaves_its_input_alone() -> None:
    inner = {"lat": 1.5, "on": 1}
    value = {"a": inner, "b": [inner], "c": (inner,)}
    before = json.dumps(value)
    result = redact_location(value)
    assert json.dumps(value) == before
    assert result == {"a": {"on": 1}, "b": [{"on": 1}], "c": ({"on": 1},)}
    assert isinstance(result, dict)
    assert result is not value
    assert result["a"] is not inner
    plain = {"b": [1], "c": {"d": 2}}
    copied = redact_location(plain)
    assert isinstance(copied, dict)
    assert copied == plain
    assert copied is not plain
    assert copied["b"] is not plain["b"]
    assert copied["c"] is not plain["c"]


def test_redact_location_keeps_scalars_and_non_string_keys() -> None:
    """Scalars come back as they are, a JSON text included (parse it first); a key that
    is no string is kept."""
    for scalar in ("1.5", '{"lat": "1.5"}', 3, 2.5, True, None, b"lat"):
        assert redact_location(scalar) == scalar
    assert redact_location({1: "a", ("lat",): "b", None: "c", "lat": "d"}) == {
        1: "a", ("lat",): "b", None: "c",
    }  # fmt: skip


def _nested(depth: int, wrap: type[list[object]] | type[tuple[object, ...]] = list) -> object:
    """A location object at nesting level ``depth``, inside ``wrap`` containers (the
    outermost is level 1)."""
    value: object = {"lat": 1.5, "on": 1}
    for _ in range(depth - 1):
        value = wrap([value])
    return value


def _innermost(value: object) -> object:
    while isinstance(value, list | tuple) and value:
        value = value[0]
    return value


def test_redact_location_is_bounded_in_depth() -> None:
    """Containers as deep as a parsed JSON value may nest are redacted; deeper ones come
    back empty."""
    assert _innermost(redact_location(_nested(MAX_JSON_DEPTH))) == {"on": 1}
    assert _innermost(redact_location(_nested(MAX_JSON_DEPTH + 1))) == {}
    assert _innermost(redact_location(_nested(MAX_JSON_DEPTH + 2))) == []
    assert _innermost(redact_location(_nested(MAX_JSON_DEPTH + 2, tuple))) == ()
    assert _innermost(redact_location(_nested(100_000))) == []


def _finishes(value: object) -> object:
    """redact_location(value), failing the test when it runs past 5 s."""
    out: list[object] = []
    worker = threading.Thread(target=lambda: out.append(redact_location(value)), daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive(), "redact_location ran past 5 s"
    return out[0]


def test_redact_location_empties_a_container_met_again_inside_itself() -> None:
    """A cycle ends at the container that repeats, however many members lead back."""
    cycle: list[object] = []
    cycle.append(cycle)
    assert _finishes(cycle) == [[]]
    twice: list[object] = []
    twice += [twice, twice]
    assert _finishes(twice) == [[], []]
    loop: dict[str, object] = {"lat": 1.5, "on": 1}
    loop["self"] = loop
    assert _finishes(loop) == {"on": 1, "self": {}}


def test_redact_location_reads_a_shared_container_once() -> None:
    """A container referenced from many members is copied once: no blow-up on a DAG."""
    node: object = {"lat": 1.5, "on": 1}
    for _ in range(40):
        node = [node, node]
    out = _finishes(node)
    for _ in range(40):
        assert isinstance(out, list)
        assert out[0] is out[1]
        out = out[0]
    assert out == {"on": 1}


def test_a_floodlight_s_dusk_to_dawn_value_loses_its_location() -> None:
    """The decoded dusk-to-dawn object keeps its switch and sun times, not lat/lng."""
    dusk = settings_of("T8420")["ambient_light_schedule_sunset_to_sunrise"]
    stored = '{"lat": "1.5", "lng": "2.5", "sun_rise": "06:10", "sun_set": "18:20"}'
    value = dusk.decode("1", {1415: stored})
    assert isinstance(value, dict)
    assert {"lat", "lng"} <= value.keys()
    assert redact_location(value) == {"enable": 1, "sun_rise": "06:10", "sun_set": "18:20"}
