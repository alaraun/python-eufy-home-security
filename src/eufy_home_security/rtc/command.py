"""Command and notification encryption on an RTC call.

Commands the client sends the station (in an RTCP APP packet or over the data
channel) and the notifications the station sends back are AES-128-GCM with the AAD
``b"eufy security"`` under the call's media key (:func:`media_key`): of the CALL answer's
``crypto_key`` when that is a non-empty text, else of the content key the client named in its
own CALL (:attr:`~.session.CallAnswer.call_key`). A command is an XZYH frame whose body is
replaced by ``tag | iv | counter | ciphertext``, a notification carries ``tag | iv |
ciphertext`` after its frame header.

Declared (eufy app); the ``crypto_key`` rule is not verified on hardware. A HomeBase 3's
CALL 200 carries no ``crypto_key`` (verified), so its calls take the client's own key.
See ``docs/protocol/rtc-signaling.md`` § Command encryption.
"""

from __future__ import annotations

import os
import struct
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..exceptions import ProtocolError
from ..p2p.crypto import GCM_AAD
from ..p2p.xzyh import HEADER_LEN as FRAME_HEADER_LEN

#: The media key is an AES-128 key: the first 16 bytes of the key text, zero-padded.
MEDIA_KEY_LEN: Final = 16
_GCM_IV_LEN: Final = 12
_GCM_TAG_LEN: Final = 16
_COUNTER_LEN: Final = 4
#: XZYH subheader version byte of a GCM-sealed command.
VERSION_GCM: Final = 10
#: What precedes a command's ciphertext: GCM tag, IV and the command counter.
_WRAPPER_LEN: Final = _GCM_TAG_LEN + _GCM_IV_LEN + _COUNTER_LEN


def is_sealed(frame: bytes) -> bool:
    """Whether an XZYH ``frame``'s header marks its body GCM-sealed (version byte 10)."""
    return len(frame) >= FRAME_HEADER_LEN and frame[0x0A] == VERSION_GCM


def media_key(content_key: str | bytes) -> bytes:
    """The 16-byte media key of a call key, as the eufy app keys its commands: the key
    text up to its first NUL, cut to 16 bytes, a shorter one padded with zero bytes.
    Raises :class:`~.exceptions.ProtocolError` for a key that is empty up to its first
    NUL (the app seals no command under it)."""
    raw = content_key.encode() if isinstance(content_key, str) else bytes(content_key)
    raw = raw.split(b"\0", 1)[0]
    if not raw:
        raise ProtocolError("RTC media key is empty")
    return raw[:MEDIA_KEY_LEN].ljust(MEDIA_KEY_LEN, b"\0")


def encrypt_command(key: bytes, frame: bytes, counter: int, *, iv: bytes | None = None) -> bytes:
    """An XZYH command ``frame`` (16-byte header + body) sealed for the station.

    Sets the header's version byte to 10, its encrypted flag and its length, and
    replaces the body with ``tag | iv | counter | ciphertext``. ``counter`` is the
    per-call command counter (carried in the clear, outside the GCM). ``iv`` defaults to
    a fresh random nonce. Raises :class:`ValueError` for a frame shorter than its header
    or an IV that is not 12 bytes.
    """
    if len(frame) < FRAME_HEADER_LEN:
        raise ValueError("RTC command frame is shorter than its header")
    nonce = iv if iv is not None else os.urandom(_GCM_IV_LEN)
    if len(nonce) != _GCM_IV_LEN:
        raise ValueError("RTC command IV is not 12 bytes")
    sealed = AESGCM(key).encrypt(nonce, frame[FRAME_HEADER_LEN:], GCM_AAD)
    ciphertext, tag = sealed[:-_GCM_TAG_LEN], sealed[-_GCM_TAG_LEN:]
    header = bytearray(frame[:FRAME_HEADER_LEN])
    header[0x0A] = VERSION_GCM
    header[0x0D] = 1
    struct.pack_into("<I", header, 0x06, len(ciphertext) + _WRAPPER_LEN)
    return bytes(header) + tag + nonce + struct.pack("<I", counter & 0xFFFFFFFF) + ciphertext


def _open(keys: tuple[bytes | None, ...], payload: bytes, skip: int, what: str) -> bytes:
    """``payload`` = ``tag | iv | <skip bytes> | ciphertext`` opened with the first key
    that authenticates it."""
    if len(payload) < _GCM_TAG_LEN + _GCM_IV_LEN + skip:
        raise ProtocolError(f"RTC {what} payload is too short")
    tag = payload[:_GCM_TAG_LEN]
    nonce = payload[_GCM_TAG_LEN : _GCM_TAG_LEN + _GCM_IV_LEN]
    ciphertext = payload[_GCM_TAG_LEN + _GCM_IV_LEN + skip :]
    for key in keys:
        if key is None:
            continue
        try:
            return AESGCM(key).decrypt(nonce, ciphertext + tag, GCM_AAD)
        except InvalidTag:
            continue
    raise ProtocolError(f"RTC {what} did not authenticate")


def decrypt_notification(
    key: bytes | None, payload: bytes, *, previous_key: bytes | None = None
) -> bytes:
    """A station notification's payload (``tag | iv | ciphertext``, after its frame
    header), opened with ``key``, else ``previous_key`` (the station keeps the previous
    key usable across a key change; None: no such key). Raises
    :class:`~.exceptions.ProtocolError` when neither authenticates it or it is too short."""
    return _open((key, previous_key), payload, 0, "notification")


def decrypt_command_reply(
    key: bytes | None, payload: bytes, *, previous_key: bytes | None = None
) -> bytes:
    """A station command reply's payload (``tag | iv | counter | ciphertext``, after its
    frame header), opened like :func:`decrypt_notification`."""
    return _open((key, previous_key), payload, _COUNTER_LEN, "command reply")


def _call_key(content_key: str | bytes | None) -> bytes | None:
    """:func:`media_key` of ``content_key``; None for None or a key empty up to its NUL."""
    try:
        return None if content_key is None else media_key(content_key)
    except ProtocolError:
        return None


class CommandCipher:
    """A call's media key for commands, notifications and replies: counts the commands
    and opens with the station's last call's key what its own does not (:meth:`next_call`).
    A call key empty up to its
    first NUL is taken: as in the eufy app, only sealing a command under it is refused."""

    def __init__(
        self, content_key: str | bytes, *, previous_key: str | bytes | None = None
    ) -> None:
        self._key = _call_key(content_key)
        self._previous = _call_key(previous_key)
        self._counter = 0

    def encrypt(self, frame: bytes, *, iv: bytes | None = None) -> bytes:
        """Seal an XZYH command ``frame`` and advance the counter. Raises
        :class:`~.exceptions.ProtocolError` under an empty call key (the eufy app sends no
        command under it)."""
        if self._key is None:
            raise ProtocolError("RTC call key is empty: the command cannot be sealed")
        packet = encrypt_command(self._key, frame, self._counter, iv=iv)
        self._counter = (self._counter + 1) & 0xFFFFFFFF
        return packet

    def decrypt_notification(self, payload: bytes) -> bytes:
        """Open a station notification payload (current key, then the previous)."""
        return decrypt_notification(self._key, payload, previous_key=self._previous)

    def decrypt_reply(self, payload: bytes) -> bytes:
        """Open a station command reply payload (current key, then the previous)."""
        return decrypt_command_reply(self._key, payload, previous_key=self._previous)

    def next_call(self, content_key: str | bytes) -> CommandCipher:
        """The cipher of the station's next call, keyed ``content_key``: this call's key is
        its fallback, or this one's own fallback when this call's key was empty."""
        return CommandCipher(content_key, previous_key=self._key or self._previous)
