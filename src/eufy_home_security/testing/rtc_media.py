"""The media half of an RTC live call, as a device sends it: synthetic video in SRTP.

:class:`FakeRtcMediaSender` turns Annex-B access units into the datagrams a device sends on a
live call: RTP packets (single NAL units, or fragmentation units past the MTU), the
parameter sets and keyframes sealed with the call's in-frame key as the device seals them,
and SRTP under the SDP template's constant key. Feed them to
:class:`~eufy_home_security.rtc.live_media.RtcMediaReceiver`. The packetizer here is written
apart from the library's depacketizers. Synthetic content only.
"""

from __future__ import annotations

import struct
from collections.abc import Sequence
from typing import Final

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..p2p.media import VideoCodec
from ..rtc.media import PayloadType
from ..rtc.sdp import SDES_INLINE_KEY
from ..rtc.srtp import SrtpContext

MEDIA_KEY: Final = b"KKKKKKKKkkkkkkkk"
"""A synthetic in-frame content key (16 ASCII bytes, as in a device's answer)."""
MEDIA_IV: Final = b"IIIIIIiiiiii"
"""A synthetic in-frame IV (12 ASCII bytes)."""
VIDEO_SSRC: Final = 0x5EC0FFEE
START_CODE: Final = b"\x00\x00\x00\x01"

_PARAMETER_SETS: Final = {VideoCodec.HEVC: (32, 33, 34), VideoCodec.H264: (7, 8)}
_IDR: Final = {VideoCodec.HEVC: 19, VideoCodec.H264: 5}
_PAYLOAD_TYPE: Final = {VideoCodec.HEVC: PayloadType.H265, VideoCodec.H264: PayloadType.H264}


def _kind(codec: VideoCodec, nal: bytes) -> int:
    return (nal[0] >> 1) & 0x3F if codec is VideoCodec.HEVC else nal[0] & 0x1F


def hevc_nal(kind: int, body: bytes) -> bytes:
    """An H.265 NAL unit of ``kind`` (layer 0, temporal id 1) with ``body``."""
    return bytes([kind << 1, 0x01]) + body


def h264_nal(kind: int, body: bytes) -> bytes:
    """An H.264 NAL unit of ``kind`` (nal_ref_idc 3) with ``body``."""
    return bytes([0x60 | kind]) + body


def keyframe(codec: VideoCodec, size: int = 3000, seed: int = 0) -> list[bytes]:
    """A synthetic keyframe's NAL units: parameter sets, then an IDR slice of ``size`` bytes."""
    fill = bytes((seed + i) % 251 + 1 for i in range(size))
    if codec is VideoCodec.HEVC:
        return [
            hevc_nal(32, b"vps" + bytes(range(1, 20))),
            hevc_nal(33, b"sps" + bytes(range(20, 50))),
            hevc_nal(34, b"pps" + bytes(range(50, 60))),
            hevc_nal(19, fill),
        ]
    return [
        h264_nal(7, b"sps" + bytes(range(1, 30))),
        h264_nal(8, b"pps" + bytes(range(30, 45))),
        h264_nal(5, fill),
    ]


def delta_frame(codec: VideoCodec, size: int = 800, seed: int = 0) -> list[bytes]:
    """A synthetic non-key frame: one trailing (H.265 type 1) or non-IDR (H.264 type 1) slice."""
    fill = bytes((seed * 7 + i) % 251 + 1 for i in range(size))
    return [hevc_nal(1, fill) if codec is VideoCodec.HEVC else h264_nal(1, fill)]


def annex_b(nals: Sequence[bytes]) -> bytes:
    """``nals`` joined with 4-byte start codes."""
    return b"".join(START_CODE + nal for nal in nals)


class FakeRtcMediaSender:
    """A device's video sender on one live call (one SSRC, one codec)."""

    def __init__(
        self,
        codec: VideoCodec,
        *,
        key: bytes | None = MEDIA_KEY,
        iv: bytes = MEDIA_IV,
        inline: str = SDES_INLINE_KEY,
        ssrc: int = VIDEO_SSRC,
        mtu: int = 1200,
        sequence: int = 1000,
    ) -> None:
        self.codec = codec
        self._aead = None if key is None else AESGCM(key)
        self._iv = iv
        self._srtp = SrtpContext.from_inline(inline)
        self._ssrc = ssrc
        self._mtu = mtu
        self._seq = sequence & 0xFFFF

    def packet(self, payload_type: int, payload: bytes, timestamp: int, *, marker: bool) -> bytes:
        """One SRTP datagram of ``payload``; the sequence number advances."""
        header = struct.pack(
            "!BBHII",
            0x80,
            payload_type | (0x80 if marker else 0),
            self._seq,
            timestamp & 0xFFFFFFFF,
            self._ssrc,
        )
        self._seq = (self._seq + 1) & 0xFFFF
        return self._srtp.protect(header + payload)

    def wire_nals(self, nals: Sequence[bytes]) -> list[bytes]:
        """The NAL units as the device sends them: each parameter set sealed on its own,
        and the first IDR slice with everything after it sealed as one unit."""
        aead = self._aead
        if aead is None:
            return list(nals)
        out: list[bytes] = []
        for at, nal in enumerate(nals):
            kind = _kind(self.codec, nal)
            if kind in _PARAMETER_SETS[self.codec]:
                out.append(nal[:2] + aead.encrypt(self._iv, nal[2:], None))
            elif kind == _IDR[self.codec]:
                rest = annex_b(nals[at:])[len(START_CODE) :]
                out.append(rest[:2] + aead.encrypt(self._iv, rest[2:], None))
                return out
            else:
                out.append(nal)
        return out

    def _fragments(self, nal: bytes) -> list[bytes]:
        room = self._mtu - 3
        if len(nal) <= self._mtu:
            return [nal]
        if self.codec is VideoCodec.HEVC:
            head = bytes([(nal[0] & 0x81) | (49 << 1), nal[1]])
            kind, body = (nal[0] >> 1) & 0x3F, nal[2:]
        else:
            head = bytes([(nal[0] & 0xE0) | 28])
            kind, body = nal[0] & 0x1F, nal[1:]
        chunks = [body[i : i + room] for i in range(0, len(body), room)]
        out = []
        for i, chunk in enumerate(chunks):
            fu = kind | (0x80 if i == 0 else 0) | (0x40 if i == len(chunks) - 1 else 0)
            out.append(head + bytes([fu]) + chunk)
        return out

    def access_unit(self, nals: Sequence[bytes], timestamp: int) -> list[bytes]:
        """The datagrams of one access unit at the 90 kHz ``timestamp``; the marker bit on
        the last."""
        payloads = [p for nal in self.wire_nals(nals) for p in self._fragments(nal)]
        pt = _PAYLOAD_TYPE[self.codec]
        return [
            self.packet(pt, p, timestamp, marker=i == len(payloads) - 1)
            for i, p in enumerate(payloads)
        ]
