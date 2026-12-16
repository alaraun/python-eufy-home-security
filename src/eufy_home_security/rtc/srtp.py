"""SRTP for a live call's media: ``AES_CM_128_HMAC_SHA1_80`` (RFC 3711).

A call keys SRTP through SDES with the SDP template's constant master key
(:data:`~.sdp.SDES_INLINE_KEY`, both directions), so SRTP adds no secrecy of its own here;
the in-frame encryption (:mod:`.frame_crypto`) carries the call's key. Session keys come
from the RFC 3711 key derivation (key derivation rate 0); the rollover counter is estimated
per SSRC (RFC 3711 appendix A) and moves only when a packet authenticates;
:meth:`SrtpContext.receive` also gives a packet's extended index and says whether it is
the newest of its SSRC (a duplicate or a late packet is not). Declared (eufy app); no
media has been received from a device yet.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import struct
from collections import OrderedDict
from enum import StrEnum
from typing import Final, NamedTuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from ..exceptions import ProtocolError
from .media import RTP_HEADER_LEN, RTP_VERSION

AUTH_TAG_LEN: Final = 10
"""Bytes of the HMAC-SHA1 tag after each SRTP packet (``_80``)."""
MASTER_KEY_LEN: Final = 16
MASTER_SALT_LEN: Final = 14
AUTH_KEY_LEN: Final = 20
MAX_SSRCS: Final = 16
"""SSRCs whose rollover counter one context keeps; the least recently used is dropped."""

_LABEL_CIPHER_KEY: Final = 0
_LABEL_AUTH_KEY: Final = 1
_LABEL_SALT: Final = 2
_SEQ_MOD: Final = 1 << 16
_HALF_SEQ: Final = 1 << 15
_ROC_MOD: Final = 1 << 32


def _aes_cm(key: bytes, iv: int, data: bytes) -> bytes:
    """``data`` XOR the AES counter-mode keystream from the 128-bit ``iv``."""
    encryptor = Cipher(algorithms.AES(key), modes.CTR(iv.to_bytes(16, "big"))).encryptor()
    return encryptor.update(data) + encryptor.finalize()


class SessionKeys(NamedTuple):
    """One direction's SRTP session keys."""

    cipher_key: bytes
    cipher_salt: bytes
    auth_key: bytes

    def crypt(self, data: bytes, *, ssrc: int, index: int) -> bytes:
        """``data`` en- or decrypted for the packet with ``ssrc`` and the 48-bit ``index``."""
        iv = (int.from_bytes(self.cipher_salt, "big") << 16) ^ (ssrc << 64) ^ (index << 16)
        return _aes_cm(self.cipher_key, iv, data)

    def keystream(self, *, ssrc: int, index: int, length: int) -> bytes:
        """``length`` bytes of the keystream :meth:`crypt` applies."""
        return self.crypt(b"\0" * length, ssrc=ssrc, index=index)


def derive_session_keys(master_key: bytes, master_salt: bytes) -> SessionKeys:
    """The SRTP session keys of a master key and salt (RFC 3711 § 4.3, rate 0)."""
    if len(master_key) != MASTER_KEY_LEN or len(master_salt) != MASTER_SALT_LEN:
        raise ValueError("an SRTP master key is 16 bytes and its salt 14")
    salt = int.from_bytes(master_salt, "big")

    def prf(label: int, length: int) -> bytes:
        return _aes_cm(master_key, (salt ^ (label << 48)) << 16, b"\0" * length)

    return SessionKeys(
        cipher_key=prf(_LABEL_CIPHER_KEY, MASTER_KEY_LEN),
        cipher_salt=prf(_LABEL_SALT, MASTER_SALT_LEN),
        auth_key=prf(_LABEL_AUTH_KEY, AUTH_KEY_LEN),
    )


class SrtpDrop(StrEnum):
    """Why an SRTP packet does not open."""

    SHORT = "short"
    """Shorter than an RTP header (and the tag, on receive)."""
    VERSION = "version"
    """Another RTP version."""
    EXTENSION = "extension"
    """A header extension cut short."""
    HEADER = "header"
    """Shorter than its own header (CSRCs, extension)."""
    AUTH = "auth"
    """The tag does not verify."""


_DROP_TEXT: Final = {
    SrtpDrop.SHORT: "SRTP packet shorter than an RTP header",
    SrtpDrop.VERSION: "SRTP packet of another RTP version",
    SrtpDrop.EXTENSION: "SRTP header extension truncated",
    SrtpDrop.HEADER: "SRTP packet shorter than its header",
    SrtpDrop.AUTH: "SRTP packet failed authentication",
}


def drop_text(reason: SrtpDrop) -> str:
    """The error text of a ``reason``."""
    return _DROP_TEXT[reason]


def _header(packet: bytes) -> int | SrtpDrop:
    """The RTP header's length (CSRCs and extension included), or why it does not read."""
    if len(packet) < RTP_HEADER_LEN:
        return SrtpDrop.SHORT
    b0 = packet[0]
    if b0 >> 6 != RTP_VERSION:
        return SrtpDrop.VERSION
    offset = RTP_HEADER_LEN + 4 * (b0 & 0x0F)
    if b0 & 0x10:
        if len(packet) < offset + 4:
            return SrtpDrop.EXTENSION
        offset += 4 + 4 * struct.unpack_from("!H", packet, offset + 2)[0]
    if offset > len(packet):
        return SrtpDrop.HEADER
    return offset


def _header_len(packet: bytes) -> int:
    """The RTP header's length (CSRCs and extension included). Raises
    :class:`~..exceptions.ProtocolError` for another version or a truncated header."""
    header = _header(packet)
    if isinstance(header, SrtpDrop):
        raise ProtocolError(drop_text(header))
    return header


class ReceivedPacket(NamedTuple):
    """One opened SRTP packet."""

    rtp: bytes
    newest: bool
    """Whether its extended index (rollover counter and sequence number) is above every
    earlier packet's of its SSRC: False for a duplicate or a late packet."""
    extended_index: int
    """Its extended index: the rollover counter and the sequence number (48 bits)."""


class SrtpContext:
    """One SRTP master key: protects and opens RTP packets of any SSRC."""

    def __init__(self, master_key: bytes, master_salt: bytes) -> None:
        self._keys = derive_session_keys(master_key, master_salt)
        # ssrc -> (rollover counter, highest sequence number seen)
        self._receive: OrderedDict[int, tuple[int, int]] = OrderedDict()
        self._send: dict[int, tuple[int, int]] = {}

    @classmethod
    def from_inline(cls, inline: str) -> SrtpContext:
        """A context for an SDES ``inline:`` key (base64 of the 30-byte key and salt)."""
        try:
            master = base64.b64decode(inline, validate=True)
        except (binascii.Error, ValueError):
            master = b""
        if len(master) != MASTER_KEY_LEN + MASTER_SALT_LEN:
            raise ValueError("an SDES inline key is base64 of a 30-byte key and salt")
        return cls(master[:MASTER_KEY_LEN], master[MASTER_KEY_LEN:])

    @property
    def tracked_ssrcs(self) -> tuple[int, ...]:
        """The SSRCs whose rollover counter the receive side keeps, oldest first."""
        return tuple(self._receive)

    def _tag(self, authenticated: bytes, roc: int) -> bytes:
        mac = hmac.new(self._keys.auth_key, authenticated + roc.to_bytes(4, "big"), hashlib.sha1)
        return mac.digest()[:AUTH_TAG_LEN]

    def _crypt(self, packet: bytes, header: int, ssrc: int, index: int) -> bytes:
        return packet[:header] + self._keys.crypt(packet[header:], ssrc=ssrc, index=index)

    def protect(self, packet: bytes) -> bytes:
        """The SRTP form of the RTP ``packet``: payload encrypted, tag appended."""
        header = _header_len(packet)
        seq, ssrc = struct.unpack_from("!H", packet, 2)[0], struct.unpack_from("!I", packet, 8)[0]
        roc, last = self._send.get(ssrc, (0, seq))
        if seq < last and last - seq > _HALF_SEQ:
            roc = (roc + 1) % _ROC_MOD
        self._send[ssrc] = (roc, seq)
        encrypted = self._crypt(packet, header, ssrc, roc * _SEQ_MOD + seq)
        return encrypted + self._tag(encrypted, roc)

    def _estimate_roc(self, ssrc: int, seq: int) -> int:
        """The rollover counter of a packet with ``seq`` (RFC 3711 appendix A)."""
        state = self._receive.get(ssrc)
        if state is None:
            return 0
        roc, last = state
        if last < _HALF_SEQ:
            if seq - last > _HALF_SEQ:
                return (roc - 1) % _ROC_MOD
            return roc
        if last - _HALF_SEQ > seq:
            return (roc + 1) % _ROC_MOD
        return roc

    def unprotect(self, packet: bytes) -> bytes:
        """The RTP packet inside an SRTP ``packet`` (:meth:`receive`'s ``rtp``)."""
        return self.receive(packet).rtp

    def receive(self, packet: bytes) -> ReceivedPacket:
        """Open an SRTP ``packet``. Raises :class:`~..exceptions.ProtocolError` for a
        malformed packet or one whose tag does not verify; such a packet changes no state."""
        opened = self.open(packet)
        if isinstance(opened, SrtpDrop):
            raise ProtocolError(drop_text(opened))
        return opened

    def open(self, packet: bytes) -> ReceivedPacket | SrtpDrop:
        """:meth:`receive`, with the reason a packet does not open returned instead of
        raised."""
        body, tag = packet[:-AUTH_TAG_LEN], packet[-AUTH_TAG_LEN:]
        header = _header(body)
        if isinstance(header, SrtpDrop):
            return header
        seq, ssrc = struct.unpack_from("!H", body, 2)[0], struct.unpack_from("!I", body, 8)[0]
        roc = self._estimate_roc(ssrc, seq)
        if not hmac.compare_digest(self._tag(body, roc), tag):
            return SrtpDrop.AUTH
        index = roc * _SEQ_MOD + seq
        newest = self._advance(ssrc, roc, seq)
        return ReceivedPacket(self._crypt(body, header, ssrc, index), newest, index)

    def _advance(self, ssrc: int, roc: int, seq: int) -> bool:
        """Record an authenticated packet; returns whether it is its SSRC's newest."""
        state = self._receive.pop(ssrc, None)
        if state is not None and roc * _SEQ_MOD + seq <= state[0] * _SEQ_MOD + state[1]:
            self._receive[ssrc] = state
            return False
        self._receive[ssrc] = (roc, seq)
        while len(self._receive) > MAX_SSRCS:
            self._receive.popitem(last=False)
        return True
