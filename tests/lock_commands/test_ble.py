"""The 1911 form's blob (:mod:`eufy_home_security.lock_commands.ble`)."""

from __future__ import annotations

import base64
import json

import pytest

from eufy_home_security.lock_commands import ble
from eufy_home_security.lock_commands.actions import LockAction, cbc_decrypt, serial_iv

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
        # The blobs another implementation seals for the same synthetic input (eufy-sdk's
        # doorlock-pass-through spec): the two agree byte for byte.
        (
            LockAction.LOCK,
            "W1cTgnL98bNA+cucZYuLgy3LbvtEwDuw15PWz+N7axlVaZ2o0IruZRKYnNIiaiWIKJyOqUrm56z7"
            "ZNKE4qO2UU4UlwcIoKTm+DuYs9VhiL7NEr9Hz5MkqNFtfwbTR2ISPWzchnrLCLANtRP6rxmw2Fv2"
            "a8sAYEeQTxo4lXZYPBk=",
        ),
        (
            LockAction.UNLOCK,
            "W1cTgnL98bNA+cucZYuLgy3LbvtEwDuw15PWz+N7axlVaZ2o0IruZRKYnNIiaiWIBN3OIfXqUEFz"
            "1f2K1JAtkfH0Lea5xUXb6frXt19qVkBm6pTafOWZV1F2BC/UvK667oXx8dJSG6dbUkYWL/jQgkAs"
            "6fAFhpW4dFIwIrxz+Eo=",
        ),
    ],
)
def test_the_blob_is_sealed_as_the_app_seals_it(action: LockAction, expected: str) -> None:
    request = _request(action)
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


def test_a_long_nickname_is_cut_at_the_length_field() -> None:
    body = ble.on_off_body(LockAction.LOCK, "0004", "x" * 300, timestamp=NOW)
    assert body[14] == 0xFF
    assert len(body) == 15 + 0xFF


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
