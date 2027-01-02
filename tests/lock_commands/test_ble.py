"""The 1911 form's blob (:mod:`eufy_home_security.lock_commands.ble`)."""

from __future__ import annotations

import base64
import json

import pytest

from eufy_home_security.exceptions import LockReplyMismatchError, ProtocolError
from eufy_home_security.lock_commands import ble
from eufy_home_security.lock_commands.actions import (
    LockAction,
    LockReply,
    LockResult,
    cbc_decrypt,
    cbc_encrypt,
    serial_iv,
)
from eufy_home_security.lock_commands.cm2 import LockStatusReport

ADMIN = "0" * 40
STATION_SN = "T8000P0000000000"
NOW = 1_795_125_600


def _request(action: LockAction, **changes: object) -> ble.Ble1911Request:
    args: dict[str, object] = {
        "admin_user_id": ADMIN,
        "short_user_id": "0004",
        "nickname": "someone",
        "station_sn": STATION_SN,
        "seq_num": NOW + 1,
        "timestamp": NOW,
    } | changes
    return ble.build_1911_request(action, **args)  # type: ignore[arg-type]


def test_the_on_off_body_is_the_short_id_the_direction_the_time_and_the_nickname() -> None:
    body = ble.on_off_body(LockAction.LOCK, "0004", "someone", timestamp=NOW)
    assert body.hex() == "a1020004a20101a3046071ff6aa407736f6d656f6e65"
    unlock = ble.on_off_body(LockAction.UNLOCK, "0004", "someone", timestamp=NOW)
    assert unlock[6] == 0


@pytest.mark.parametrize(
    ("action", "expected"),
    [
        # Built outside the library from docs/protocol/locks.md § 1911.
        (
            LockAction.LOCK,
            "T0xLpPfOfF51lb1NNdhhXLW+Rs5IXp/i196jbdlHaz4yQpbx1XwwsWtI4YO+IH7Jrcojn/OKu7jj"
            "XsOHY5w2cUpO/qPGtos6Ctsv/v5rRSAl2l9d/OWWn/mUnfHH2GwXl4SgUfoNHKEXTCNdsrejFg==",
        ),
        (
            LockAction.UNLOCK,
            "T0xLpPfOfF51lb1NNdhhXLW+Rs5IXp/i196jbdlHaz4yQpbx1XwwsWtI4YO+IH7J9IDf78lhW/oV"
            "jZJukvFfltHi45IFwkmR/FHNGmeVmeGoorxkYVkng3PdjyTo/l4mA+Hh71Tdre/4ZfnSRQnnTA==",
        ),
    ],
)
def test_the_blob_of_a_fixed_input(action: LockAction, expected: str) -> None:
    request = _request(
        action,
        admin_user_id="0123456789abcdef0123456789abcdeffedcba98",
        station_sn="T8021P0123456789",
        short_user_id="01a2",
        nickname="Mäe",
        seq_num=1_700_000_001,
        timestamp=1_700_000_000,
    )
    assert request.blob == expected
    assert request.command == ble.COMMAND_1911
    assert request.payload == {"payload": expected}


def test_the_blob_opens_under_the_station_key_to_the_plain_object() -> None:
    request = _request(LockAction.UNLOCK)
    key = ble.station_lock_key(ADMIN, STATION_SN)
    plain = cbc_decrypt(base64.b64decode(request.blob), key, serial_iv(STATION_SN))
    assert len(plain) % 16 == 0  # zero-padded to whole blocks before PKCS#7
    obj = json.loads(plain.rstrip(b"\0"))
    assert obj == request.plain
    assert list(obj) == ["channel", "lock_cmd", "lock_payload", "seq_num"]
    assert obj["channel"] == 0
    assert obj["lock_cmd"] == ble.LOCK_CMD_ON_OFF


def test_only_a_partial_block_is_zero_padded() -> None:
    assert ble.zero_pad(b"x" * 16) == b"x" * 16
    assert ble.zero_pad(b"x" * 17) == b"x" * 17 + bytes(15)


def test_a_long_nickname_is_cut_at_the_length_field() -> None:
    body = ble.on_off_body(LockAction.LOCK, "0004", "x" * 300, timestamp=NOW)
    assert body[14] == 0xFF
    assert len(body) == 15 + 0xFF
    cut = ble.on_off_body(LockAction.LOCK, "0004", "x" * 254 + "é", timestamp=NOW)
    assert cut[14:] == bytes([254]) + b"x" * 254  # never half a character


@pytest.mark.parametrize(
    ("admin", "station"), [(ADMIN[1:], STATION_SN), (ADMIN, STATION_SN[1:]), ("", "")]
)
def test_a_wrong_length_admin_id_or_station_serial_gives_no_key(admin: str, station: str) -> None:
    with pytest.raises(ValueError, match="40-character admin id"):
        ble.station_lock_key(admin, station)


@pytest.mark.parametrize("short", ["4", "000004", "zz"])
def test_a_short_user_id_that_is_not_two_hex_bytes_is_refused(short: str) -> None:
    with pytest.raises(ValueError, match="short user id"):
        ble.on_off_body(LockAction.LOCK, short, "someone", timestamp=NOW)


def _answer(plain: bytes, **changes: object) -> dict[str, object]:
    sealed = cbc_encrypt(plain, ble.station_lock_key(ADMIN, STATION_SN), serial_iv(STATION_SN))
    return {"lock_cmd": 8, "lock_payload": base64.b64encode(sealed).decode()} | changes


def test_the_locks_answer_is_its_first_byte() -> None:
    request = _request(LockAction.LOCK)
    read = ble.parse_1911_reply
    assert read(_answer(b"\x00\x01"), request) == LockReply(0, LockResult.ACCEPTED)
    assert read(_answer(b"\x50"), request) == LockReply(0x50, LockResult.ALREADY_UNLOCKED)
    assert read(_answer(b"\x51"), request) == LockReply(0x51, LockResult.ALREADY_LOCKED)
    assert read(_answer(b"\x01"), request) == LockReply(1, LockResult.REFUSED)
    with pytest.raises(LockReplyMismatchError):
        read(_answer(b"\x00", lock_cmd=17), request)


@pytest.mark.parametrize("payload", [None, "", "%%", "AAAA", 5])
def test_an_unreadable_answer_is_a_protocol_error(payload: object) -> None:
    with pytest.raises(ProtocolError):
        ble.parse_1911_reply(_answer(b"", lock_payload=payload), _request(LockAction.LOCK))


def test_an_empty_answer_is_a_protocol_error() -> None:
    with pytest.raises(ProtocolError):
        ble.parse_1911_reply(_answer(b""), _request(LockAction.LOCK))


# ── the status report (lock_cmd 18) ──────────────────────────────────────────


def _status(
    body: bytes | str, *, admin: str = ADMIN, station_sn: str = STATION_SN, **changes: object
) -> dict[str, object]:
    plain = bytes.fromhex(body) if isinstance(body, str) else body
    sealed = cbc_encrypt(plain, ble.station_lock_key(admin, station_sn), serial_iv(station_sn))
    return {"lock_cmd": 18, "lock_payload": base64.b64encode(sealed).decode()} | changes


def _read(answer: dict[str, object]) -> LockStatusReport:
    return ble.parse_1911_status(answer, admin_user_id=ADMIN, station_sn=STATION_SN)


@pytest.mark.parametrize(
    ("body", "report"),
    [
        ("00 a1015a a20104", LockStatusReport(code=0, state_code=4, battery=90)),
        ("00 a10100 a20100", LockStatusReport(code=0, state_code=0, battery=0)),
        ("00 a10164 a20109", LockStatusReport(code=0, state_code=9, battery=100)),
        ("01 a1015a a20104", LockStatusReport(code=1, state_code=4, battery=90)),
        ("ff a1015a a2014d", LockStatusReport(code=255, state_code=77, battery=90)),
    ],
)
def test_a_status_report_is_a_code_a_battery_level_and_a_state(
    body: str, report: LockStatusReport
) -> None:
    assert _read(_status(body)) == report


@pytest.mark.parametrize(
    "body",
    [
        "00",
        "00 a1015a",
        "00 a1015a a201",  # cut short
        "00 a1015a a20104 00",
        "00 a1015a a20104 a30101",
        "00 a2015a a10104",  # the tags swapped
        "00 a1025a a20104",
        "00 a1015a a20204",
        "00 a1015a a30104",
        "00 a0015a a20104",
    ],
)
def test_a_status_report_of_another_layout_raises(body: str) -> None:
    with pytest.raises(ProtocolError, match="unknown body"):
        _read(_status(body))


@pytest.mark.parametrize("state", ["0a", "4d", "84", "ff"])
def test_a_status_report_of_an_unknown_state_raises(state: str) -> None:
    with pytest.raises(ProtocolError, match="unknown lock-state code"):
        _read(_status(f"00 a1015a a201{state}"))


@pytest.mark.parametrize(
    "answer",
    [
        _status("00 a1015a a20104", admin="1" * 40),
        _status("00 a1015a a20104", station_sn="T8000P0000000001"),
        _status("", lock_payload=base64.b64encode(b"\0\xa1\x01\x5a\xa2\x01\x04").decode()),
        _status(""),
        _status("", lock_payload=None),
        _status("", lock_payload="no base64"),
        {"lock_cmd": 18},
    ],
    ids=["another-owner", "another-station", "clear", "empty", "null", "no-base64", "missing"],
)
def test_a_status_report_that_does_not_open_raises(answer: dict[str, object]) -> None:
    with pytest.raises(ProtocolError):
        _read(answer)


@pytest.mark.parametrize(
    ("admin", "station_sn"), [("", STATION_SN), (ADMIN, "T8000"), (ADMIN, STATION_SN + "0")]
)
def test_a_status_report_without_a_key_raises(admin: str, station_sn: str) -> None:
    with pytest.raises(ProtocolError, match="has no key"):
        ble.parse_1911_status(
            _status("00 a1015a a20104"), admin_user_id=admin, station_sn=station_sn
        )
