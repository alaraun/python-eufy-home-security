"""The in-frame layer of a live call's media: its encryption and its frame trailer.

The encryption, the only one the packets carry, is AES-128-GCM under the call's key and IV
(:attr:`~.session.CallAnswer.call_key` and ``call_iv``, read as C strings: the key's first 16 bytes,
the IV's first 63, the same IV for every frame; :meth:`MediaCipher.from_text`), no additional data,
the 16-byte tag after the ciphertext. Encrypted are the parameter sets, each in its own RTP payload
(H.265 VPS, SPS, PPS; H.264 SPS, PPS; the first two bytes clear), and each keyframe from two bytes
into its first IDR slice to the end of the access unit, as one message (later slices' start codes
lie inside it). Other frames are clear, and so is a keyframe without such an IDR slice or shorter
than :data:`MIN_SEALED_KEYFRAME`. An audio payload is encrypted whole, with no clear bytes.

A device asked for it (:attr:`~.sdp.SdpInfo.frame_trailer`) ends every video frame and every audio
payload, encrypted or clear, with a trailer behind the tag: a time and the channel of the live
view, or the channel alone (:func:`strip_trailer`). It comes off before a keyframe or an audio
payload is opened. The audio a client sends (:mod:`.talkback`) is encrypted the same way, under the
same key and IV, and carries no trailer. Declared (eufy app); see docs/protocol/rtc-signaling.md
§ Media plane.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..exceptions import ProtocolError
from ..p2p.media import VideoCodec

KEY_LEN: Final = 16
"""The in-frame key: the first 16 bytes of the call key (AES-128)."""
MIN_IV_LEN: Final = 8
"""The shortest IV the client takes (a library rule: the shortest AES-GCM nonce it uses)."""
MAX_IV_LEN: Final = 63
"""The longest IV: the call IV's first 63 bytes, as the eufy app keeps it."""
TAG_LEN: Final = 16
CLEAR_PREFIX: Final = 2
"""Bytes left clear at the start of an encrypted parameter set or IDR slice."""

IDR_SEARCH_LIMIT_H264: Final = 0x3FF
"""The search for an H.264 keyframe's IDR slice ends at the first NAL header at or past this
offset (an IDR slice there still counts)."""
MIN_SEALED_KEYFRAME: Final = 17
"""The shortest keyframe that is opened; a shorter one passes as received."""

TRAILER_LEN: Final = 9
"""A trailer with its time: 8 bytes little-endian, then the channel byte."""
_TRAILER_MAX_AHEAD: Final = 100 * 365 * 86_400
"""Seconds a trailer's time may lie ahead of the client's clock."""

_PARAMETER_SETS: Final[Mapping[VideoCodec, frozenset[int]]] = MappingProxyType(
    {VideoCodec.HEVC: frozenset({32, 33, 34}), VideoCodec.H264: frozenset({7, 8})}
)
_IDR: Final[Mapping[VideoCodec, int]] = MappingProxyType({VideoCodec.HEVC: 19, VideoCodec.H264: 5})
_MIN_PARAMETER_SET: Final[Mapping[VideoCodec, int]] = MappingProxyType(
    {VideoCodec.HEVC: CLEAR_PREFIX + TAG_LEN, VideoCodec.H264: CLEAR_PREFIX + TAG_LEN + 1}
)
"""The shortest parameter-set payload that is opened; a shorter one passes as received."""


def nal_type(codec: VideoCodec, header: bytes) -> int:
    """The NAL unit type of a NAL header in ``codec`` (-1 for an empty header)."""
    if not header:
        return -1
    if codec is VideoCodec.HEVC:
        return (header[0] >> 1) & 0x3F
    return header[0] & 0x1F


def _idr_header(codec: VideoCodec, unit: bytes) -> int | None:
    """The offset of the first IDR slice's NAL header in ``unit``; None without one, and in
    H.264 for one behind another NAL header at or past :data:`IDR_SEARCH_LIMIT_H264`."""
    offset = 0
    while (found := unit.find(b"\x00\x00\x01", offset)) >= 0:
        header = found + 3
        if nal_type(codec, unit[header : header + 1]) == _IDR[codec]:
            return header
        if codec is VideoCodec.H264 and header >= IDR_SEARCH_LIMIT_H264:
            return None
        offset = header
    return None


def strip_trailer(data: bytes, channel: int, now: float) -> bytes | None:
    """``data`` (a video frame or an audio payload as received) without its trailer; None
    when its last byte is not ``channel`` (it is of another view, and refused).

    The 8 bytes before the channel byte belong to the trailer when they are a time: read as
    unsigned milliseconds, at most 100 years after ``now`` (the client's clock, seconds). A
    time in seconds always passes that test too. Otherwise the trailer is the channel byte
    alone."""
    if not data or data[-1] != channel:
        return None
    if len(data) >= TRAILER_LEN:
        time = int.from_bytes(data[-TRAILER_LEN:-1], "little")
        if time <= (int(now) + _TRAILER_MAX_AHEAD) * 1000:
            return data[:-TRAILER_LEN]
    return data[:-1]


class MediaCipher:
    """One call's in-frame cipher."""

    def __init__(self, key: bytes, iv: bytes) -> None:
        if len(key) != KEY_LEN or not MIN_IV_LEN <= len(iv) <= MAX_IV_LEN:
            raise ValueError("the in-frame cipher takes a 16-byte key and an 8- to 63-byte IV")
        self._aead = AESGCM(key)
        self._iv = iv

    @classmethod
    def from_text(cls, key: str, iv: str) -> MediaCipher:
        """A cipher for the call's key and IV texts as the eufy app keys it: each read as a C
        string (UTF-8, up to its first NUL), the key's first 16 bytes, the IV's first 63.
        Raises :class:`ValueError` for a key shorter than 16 bytes (the app reads past its
        end) or an IV shorter than 8 bytes (library rules)."""
        raw_key, raw_iv = (text.encode().split(b"\0", 1)[0] for text in (key, iv))
        return cls(raw_key[:KEY_LEN], raw_iv[:MAX_IV_LEN])

    def _open(self, sealed: bytes) -> bytes:
        return self._aead.decrypt(self._iv, sealed, None)

    def parameter_set(self, codec: VideoCodec, payload: bytes) -> bytes:
        """The RTP ``payload`` of one NAL unit, opened when it is a parameter set long
        enough to carry a tag; any other payload as it is. Raises
        :class:`~..exceptions.ProtocolError` when its tag does not verify."""
        if nal_type(codec, payload[:1]) not in _PARAMETER_SETS[codec]:
            return payload
        if len(payload) < _MIN_PARAMETER_SET[codec]:
            return payload
        try:
            return payload[:CLEAR_PREFIX] + self._open(payload[CLEAR_PREFIX:])
        except InvalidTag as err:
            raise ProtocolError("RTC parameter set failed authentication") from err

    def audio(self, payload: bytes) -> bytes:
        """An audio RTP ``payload`` opened. Raises :class:`~..exceptions.ProtocolError` when
        it is too short for a tag or its tag does not verify."""
        if len(payload) < TAG_LEN:
            raise ProtocolError("RTC audio shorter than its tag")
        try:
            return self._open(payload)
        except InvalidTag as err:
            raise ProtocolError("RTC audio failed authentication") from err

    def seal_audio(self, payload: bytes) -> bytes:
        """The client's own audio ``payload`` sealed whole, its tag behind it (what
        :meth:`audio` opens)."""
        return self._aead.encrypt(self._iv, payload, None)

    def keyframe(self, codec: VideoCodec, unit: bytes) -> bytes:
        """The Annex-B keyframe ``unit`` opened from its first IDR slice on (H.265 type 19,
        H.264 type 5, found as :data:`IDR_SEARCH_LIMIT_H264` says); a unit without one, or
        shorter than :data:`MIN_SEALED_KEYFRAME`, as it is. Raises
        :class:`~..exceptions.ProtocolError` when the sealed part is too short for a tag
        or its tag does not verify."""
        if len(unit) < MIN_SEALED_KEYFRAME:
            return unit
        if (idr := _idr_header(codec, unit)) is None:
            return unit
        start = idr + CLEAR_PREFIX
        if len(unit) - start < TAG_LEN:
            raise ProtocolError("RTC keyframe shorter than its tag")
        try:
            return unit[:start] + self._open(unit[start:])
        except InvalidTag as err:
            raise ProtocolError("RTC keyframe failed authentication") from err

    def bytes_after_tag(self, codec: VideoCodec, unit: bytes) -> int | None:
        """How many bytes follow the tag of keyframe ``unit`` as received: the first of
        :data:`TRAILER_LEN`, 1 and 0 with which it opens, None for none of them. For
        diagnostics only: three decryptions, no content."""
        for extra in (TRAILER_LEN, 1, 0):
            sealed = unit[: len(unit) - extra]
            try:
                opened = self.keyframe(codec, sealed)
            except ProtocolError:
                continue
            if len(opened) < len(sealed):  # opened, not passed as received
                return extra
        return None
