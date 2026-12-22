"""The 1911 form: a Bluetooth lock's on/off frame, passed on by the station it is paired to.

A Bluetooth lock (cloud device type 50: T8500, T8510) has no P2P endpoint of its own. The
station it is paired to (a HomeBase or a Smart Lock Wi-Fi Bridge) relays a sealed blob to it
over Bluetooth. The command is ``CMD_DOORLOCK_DATA_PASS_THROUGH`` (1911) in the station's 1350
wrapper on the lock's channel, its payload ``{"payload": blob}`` (declared, eufy app, as
eufy-security-client and eufy-sdk send it):

- ``blob`` is base64 of AES-128-CBC with PKCS#7 padding over the plaintext zero-padded to
  whole blocks, under :func:`station_lock_key` with the station serial as the IV
  (:func:`~.actions.serial_iv`);
- the plaintext is the JSON object ``{channel, lock_cmd, lock_payload, seq_num}``:
  ``channel`` 0 (the lock's channel rides the 1350 wrapper), ``lock_cmd`` 8 (on/off),
  ``lock_payload`` base64 of :func:`on_off_body`, ``seq_num`` the lock's sequence number;
- :func:`on_off_body` is a TLV of the station member's short user id (2 bytes, big
  endian), the direction (1 lock, 0 unlock), the time in seconds (4 bytes, little endian)
  and the member's nickname.

The key and the TLV name the station's member record (``admin_user_id``,
``short_user_id``, ``nick_name``), not the lock's.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Final

from .actions import LockAction, cbc_encrypt, hex_bytes, serial_iv
from .frames import tlv

COMMAND_1911: Final = 1911
"""``CMD_DOORLOCK_DATA_PASS_THROUGH``: a Bluetooth lock's frame, through its station."""
LOCK_CMD_ON_OFF: Final = 8
"""The blob's ``lock_cmd`` of lock/unlock."""

_KEY_SEED: Final = (104, -83, -72, 38, -107, 99, -110, 17, -95, -121, 54, 57, -46, -98, -111, 89)
"""The seed :func:`station_lock_key` adds the owner id's and station serial's bytes to."""
_ADMIN_ID_LEN: Final = 40
_STATION_SN_LEN: Final = 16
_SHORT_USER_ID_LEN: Final = 2
_BLOCK: Final = 16


def station_lock_key(admin_user_id: str, station_sn: str) -> bytes:
    """The AES-128 key of a 1911 blob, from the station owner's 40-character admin id and
    the 16-character station serial. Another length raises :class:`ValueError`: it would
    still give a key, one the lock ignores without a word."""
    owner, station = admin_user_id.encode(), station_sn.encode()
    if len(owner) != _ADMIN_ID_LEN or len(station) != _STATION_SN_LEN:
        raise ValueError(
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
    """The on/off TLV: short user id (hex text, 2 bytes), direction, time, nickname (cut at
    255 bytes, the length field's bound)."""
    short = hex_bytes(short_user_id, "short user id")
    if len(short) != _SHORT_USER_ID_LEN:
        raise ValueError(f"a 1911 short user id must be 2 bytes, got {len(short)}")
    return tlv(
        [
            short,
            bytes([1 if action is LockAction.LOCK else 0]),
            (timestamp & 0xFFFF_FFFF).to_bytes(4, "little"),
            nickname.encode()[:0xFF],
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
    for the station member ``admin_user_id``."""
    plain: dict[str, object] = {
        "channel": 0,
        "lock_cmd": LOCK_CMD_ON_OFF,
        "lock_payload": base64.b64encode(
            on_off_body(action, short_user_id, nickname, timestamp=timestamp)
        ).decode(),
        "seq_num": seq_num,
    }
    text = json.dumps(plain, separators=(",", ":"), ensure_ascii=False).encode()
    sealed = cbc_encrypt(
        zero_pad(text), station_lock_key(admin_user_id, station_sn), serial_iv(station_sn)
    )
    return Ble1911Request(plain=plain, blob=base64.b64encode(sealed).decode())
