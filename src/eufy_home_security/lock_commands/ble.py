"""The 1911 form: a Bluetooth lock's on/off frame, passed on by the station it is paired to.

A Bluetooth lock (T8500, T8510) takes its commands over Bluetooth only: the station it is
paired to (a HomeBase or a Smart Lock Wi-Fi Bridge) passes a sealed blob on. The command is
1911 in the station's 1350 wrapper on the lock's channel, its payload ``{"payload": blob}``
(declared, eufy app):

- ``blob`` is base64 of AES-128-CBC with PKCS#7 padding over the plaintext zero-padded to
  whole blocks, under :func:`station_lock_key` with the station serial as the IV
  (:func:`~.actions.serial_iv`);
- the plaintext is the JSON object ``{channel, lock_cmd, lock_payload, seq_num}``:
  ``channel`` 0 (the lock's channel rides the 1350 wrapper), ``lock_cmd`` 8 (on/off),
  ``lock_payload`` base64 of :func:`on_off_body`, ``seq_num`` the station's sequence number;
- :func:`on_off_body` is a TLV of the member's short user id (2 bytes, big endian), the
  direction (1 lock, 0 unlock), the time in seconds (4 bytes, little endian) and the
  account's nickname.

The owner id of the key and the short user id come from the lock's own member record, as on
the other lock forms; only the serial in the key and the IV is the station's.

The lock answers through the station with a 1911 notify ``{lock_cmd, lock_payload}``
(:func:`parse_1911_reply`), sealed under the same key and IV; the station's own result only
says that it took the frame. It reports its state the same way, under ``lock_cmd`` 18
(:func:`parse_1911_status`).
"""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final

from ..devices.locks import CODE_STATES
from ..exceptions import LockReplyMismatchError, ProtocolError
from ..p2p._json import json_int
from . import cm2
from .actions import (
    LockAction,
    LockDataError,
    LockReply,
    LockResult,
    cbc_decrypt,
    cbc_encrypt,
    hex_bytes,
    serial_iv,
    utf8,
)
from .frames import tlv

COMMAND_1911: Final = 1911
"""A Bluetooth lock's frame, through its station."""
LOCK_CMD_ON_OFF: Final = 8
"""The blob's ``lock_cmd`` of lock/unlock."""
LOCK_CMD_STATUS: Final = 18
"""``lock_cmd`` of the notify in which the lock reports its state."""

_KEY_SEED: Final = (104, -83, -72, 38, -107, 99, -110, 17, -95, -121, 54, 57, -46, -98, -111, 89)
"""The seed :func:`station_lock_key` adds the owner id's and station serial's bytes to."""
_RESULTS: Final = {
    0: LockResult.ACCEPTED,
    0x50: LockResult.ALREADY_UNLOCKED,
    0x51: LockResult.ALREADY_LOCKED,
}
"""The answer codes the eufy app names, as on the 1930 form; any other is a refusal."""
_ADMIN_ID_LEN: Final = 40
_STATION_SN_LEN: Final = 16
_SHORT_USER_ID_LEN: Final = 2
_BLOCK: Final = 16
_STATUS_LEN: Final = 7
"""A status body: the code byte and two entries of one byte each."""


def station_lock_key(admin_user_id: str, station_sn: str) -> bytes:
    """The AES-128 key of a 1911 blob, from the owner's 40-character user id and
    the 16-character station serial. Another length raises :class:`LockDataError`: it would
    still give a key, one the lock ignores without a word."""
    owner, station = utf8(admin_user_id, "owner's user id"), utf8(station_sn, "station serial")
    if len(owner) != _ADMIN_ID_LEN or len(station) != _STATION_SN_LEN:
        raise LockDataError(
            "a 1911 key needs a 40-character admin id and a 16-character station serial, "
            f"got {len(owner)} and {len(station)}"
        )
    return bytes(
        (
            seed
            + station[(station[i] * 3 + 5) % _STATION_SN_LEN]
            + owner[(owner[i] * 3 + 5) % _ADMIN_ID_LEN]
        )
        & 0xFF
        for i, seed in enumerate(_KEY_SEED)
    )


def on_off_body(action: LockAction, short_user_id: str, nickname: str, *, timestamp: int) -> bytes:
    """The on/off TLV: short user id (hex text, 2 bytes), direction, time, nickname (cut to
    whole characters within 255 bytes, the length field's bound)."""
    short = hex_bytes(short_user_id, "short user id")
    if len(short) != _SHORT_USER_ID_LEN:
        raise LockDataError(f"a 1911 short user id must be 2 bytes, got {len(short)}")
    return tlv(
        [
            short,
            bytes([1 if action is LockAction.LOCK else 0]),
            (timestamp & 0xFFFF_FFFF).to_bytes(4, "little"),
            utf8(nickname, "account's name")[:0xFF].decode(errors="ignore").encode(),
        ]
    )


def zero_pad(data: bytes) -> bytes:
    """``data`` zero-padded to whole AES blocks (unchanged when it already is)."""
    return data + b"\0" * (-len(data) % _BLOCK)


@dataclass(frozen=True, slots=True, kw_only=True)
class Ble1911Request:
    """A built 1911 request: its plaintext object and the 1350 payload that carries it."""

    plain: dict[str, object]
    blob: str
    key: bytes = field(repr=False)
    station_sn: str
    command: int = COMMAND_1911

    @property
    def payload(self) -> dict[str, object]:
        """The 1350 wrapper's ``payload``."""
        return {"payload": self.blob}


def build_1911_request(
    action: LockAction,
    *,
    admin_user_id: str,
    short_user_id: str,
    nickname: str,
    station_sn: str,
    seq_num: int,
    timestamp: int,
) -> Ble1911Request:
    """The 1911 lock/unlock request of a Bluetooth lock paired to ``station_sn``, sealed
    for the owner ``admin_user_id``."""
    plain: dict[str, object] = {
        "channel": 0,
        "lock_cmd": LOCK_CMD_ON_OFF,
        "lock_payload": base64.b64encode(
            on_off_body(action, short_user_id, nickname, timestamp=timestamp)
        ).decode(),
        "seq_num": seq_num,
    }
    text = json.dumps(plain, separators=(",", ":"), ensure_ascii=False).encode()
    key = station_lock_key(admin_user_id, station_sn)
    sealed = cbc_encrypt(zero_pad(text), key, serial_iv(station_sn))
    return Ble1911Request(
        plain=plain, blob=base64.b64encode(sealed).decode(), key=key, station_sn=station_sn
    )


def parse_1911_reply(answer: Mapping[str, Any], request: Ble1911Request) -> LockReply:
    """The lock's answer to ``request``: its first byte is the result (0 accepted, 0x50 already
    unlocked, 0x51 already locked, anything else refused). An answer to another ``lock_cmd``
    raises :class:`LockReplyMismatchError`."""
    if json_int(answer.get("lock_cmd")) != LOCK_CMD_ON_OFF:
        raise LockReplyMismatchError("1911 answer to another lock command")
    body = _open(answer, request.key, serial_iv(request.station_sn))
    return LockReply(body[0], _RESULTS.get(body[0], LockResult.REFUSED))


def _open(answer: Mapping[str, Any], key: bytes, iv: bytes) -> bytes:
    """The opened, non-empty body of a 1911 notify's ``payload`` object."""
    try:
        sealed = base64.b64decode(answer["lock_payload"], validate=True)
    except (KeyError, TypeError, ValueError) as err:
        raise ProtocolError("1911 answer without a readable lock_payload") from err
    body = cbc_decrypt(sealed, key, iv)
    if not body:
        raise ProtocolError("1911 answer with an empty body")
    return body


def parse_1911_status(
    answer: Mapping[str, Any], *, admin_user_id: str, station_sn: str
) -> cm2.LockStatusReport:
    """The status report in a 1911 notify's ``payload`` object of ``lock_cmd`` 18, sealed under
    the station lock key. Its body is the 1940 form's (:func:`~.cm2.read_status_body`) in
    exactly 7 bytes: the code, the battery level, the lock-state code. :class:`ProtocolError`
    for anything else, a code-0 report of an unknown lock-state code included."""
    try:
        key, iv = station_lock_key(admin_user_id, station_sn), serial_iv(station_sn)
    except LockDataError as err:
        raise ProtocolError(f"1911 status report has no key: {err}") from err
    body = _open(answer, key, iv)
    if (
        len(body) != _STATUS_LEN
        or body[1:3] != bytes([cm2.TAG_BATTERY, 1])
        or body[4:6] != bytes([cm2.TAG_STATE, 1])
    ):
        raise ProtocolError(f"1911 status report with an unknown body of {len(body)} bytes")
    report = cm2.read_status_body(body)
    if report.code == 0 and report.state_code not in CODE_STATES:
        raise ProtocolError(
            f"1911 status report with the unknown lock-state code {report.state_code}"
        )
    return report
