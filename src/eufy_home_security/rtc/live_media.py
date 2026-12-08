"""A live call's media: SRTP datagrams to the frames a P2P live stream yields.

:class:`RtcMediaReceiver` takes the datagrams of one live call's ICE connection and returns
:class:`~..p2p.media.MediaFrame` video frames, the type
:class:`~..p2p.session.media_stream.MediaStream` yields: RTCP ignored, SRTP opened
(:mod:`.srtp`), the codec named by the RTP payload type (97 H.265, 99 H.264), parameter
sets opened before depacketizing and keyframes after (:mod:`.frame_crypto`), nothing
before the first keyframe. A packet no newer than the last of its SSRC (a duplicate, a
late one) is dropped as lost, and so is a frame not after the last one delivered, unless
it is a keyframe: that one restarts the clock (a sender's restart, a new SSRC). A
keyframe that does not open is dropped with every frame after it until the next keyframe;
an H.265 keyframe without its VPS, SPS and PPS is dropped the same way. Timestamps come
from the 90 kHz RTP clock in milliseconds from the first frame.
Audio is counted and dropped (its framing is not established). Declared (eufy app); no
media has been received from a device yet.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Final

from .._logging import LogThrottle
from ..exceptions import ProtocolError
from ..p2p.media import MediaFrame, MediaKind, VideoCodec
from .frame_crypto import MediaCipher, nal_type
from .media import AccessUnit, H264Depacketizer, H265Depacketizer, PayloadType, RtpPacket, is_rtcp
from .srtp import SrtpContext

_LOGGER = logging.getLogger(__name__)

VIDEO_CLOCK_HZ: Final = 90_000
_TICKS_PER_MS: Final = VIDEO_CLOCK_HZ // 1000
_TS_MOD: Final = 1 << 32
_TS_HALF: Final = 1 << 31

_CODECS: Final[Mapping[int, VideoCodec]] = MappingProxyType(
    {PayloadType.H265: VideoCodec.HEVC, PayloadType.H264: VideoCodec.H264}
)
_HEVC_PARAMETER_SETS: Final = frozenset({32, 33, 34})
PARAMETER_SET_SCAN: Final = 0x400
"""An H.265 keyframe's parameter sets are looked for in its first bytes only."""


@dataclass(slots=True)
class ReceiverStats:
    """Counts of what a :class:`RtcMediaReceiver` took and dropped."""

    frames: int = 0
    rtcp: int = 0
    unauthenticated: int = 0
    late: int = 0
    """Packets no newer than the last of their SSRC (duplicates included)."""
    malformed: int = 0
    audio: int = 0
    other: int = 0
    """Packets of another payload type (FEC included)."""
    parameter_sets_failed: int = 0
    keyframes_failed: int = 0
    keyframes_incomplete: int = 0
    frames_behind: int = 0
    """Frames other than keyframes whose RTP time is not after the last delivered frame's."""
    clock_restarts: int = 0
    """Keyframes delivered behind the last frame's RTP time (the sender's clock restarted)."""
    dropped_before_keyframe: int = 0


def _hevc_parameter_sets(unit: bytes) -> set[int]:
    """The H.265 parameter-set types named in ``unit``'s first bytes."""
    head = unit[:PARAMETER_SET_SCAN]
    found = set()
    offset = 0
    while (at := head.find(b"\x00\x00\x01", offset)) >= 0 and at + 3 < len(head):
        kind = nal_type(VideoCodec.HEVC, head[at + 3 : at + 4])
        if kind in _HEVC_PARAMETER_SETS:
            found.add(kind)
        offset = at + 3
    return found


def _ticks(earlier: int, later: int) -> int:
    """RTP ticks from ``earlier`` to ``later`` (32-bit timestamps, wrapping; signed)."""
    delta = (later - earlier) % _TS_MOD
    return delta - _TS_MOD if delta >= _TS_HALF else delta


class RtcMediaReceiver:
    """One live call's video, datagram by datagram (not thread-safe; one caller)."""

    def __init__(self, srtp: SrtpContext, cipher: MediaCipher | None) -> None:
        """``cipher`` opens the in-frame encryption; None for a call that sends it clear."""
        self._srtp = srtp
        self._cipher = cipher
        self._depacketizers = {
            VideoCodec.HEVC: H265Depacketizer(),
            VideoCodec.H264: H264Depacketizer(),
        }
        self._waiting = True
        self._last_ts: int | None = None
        self._elapsed = 0
        self.stats = ReceiverStats()
        self._throttle = LogThrottle()

    def feed(self, datagram: bytes) -> list[MediaFrame]:
        """Take one datagram; returns the frames it completes."""
        if is_rtcp(datagram):
            self.stats.rtcp += 1
            return []
        try:
            received = self._srtp.receive(datagram)
        except ProtocolError as err:
            self.stats.unauthenticated += 1
            self._log("srtp", "RTC media packet dropped: %s", err)
            return []
        if not received.newest:
            self.stats.late += 1
            return []
        try:
            packet = RtpPacket.parse(received.rtp)
        except ProtocolError as err:
            self.stats.malformed += 1
            self._log("rtp", "RTC media packet dropped: %s", err)
            return []
        codec = _CODECS.get(packet.payload_type)
        if codec is None:
            if packet.payload_type == PayloadType.AUDIO:
                self.stats.audio += 1
            else:
                self.stats.other += 1
            return []
        if self._cipher is not None:
            try:
                payload = self._cipher.parameter_set(codec, packet.payload)
            except ProtocolError as err:
                self.stats.parameter_sets_failed += 1
                self._log("ps", "RTC parameter set dropped: %s", err)
                return []
            packet = replace(packet, payload=payload)
        units = self._depacketizers[codec].push(packet)
        return [f for unit in units if (f := self._frame(codec, unit)) is not None]

    def _frame(self, codec: VideoCodec, unit: AccessUnit) -> MediaFrame | None:
        behind = self._last_ts is not None and _ticks(self._last_ts, unit.timestamp) <= 0
        if behind and not unit.keyframe:
            self.stats.frames_behind += 1
            return None
        data = unit.data
        if unit.keyframe:
            if codec is VideoCodec.HEVC and _hevc_parameter_sets(data) != _HEVC_PARAMETER_SETS:
                self.stats.keyframes_incomplete += 1
                self._lose_keyframe("without its parameter sets")
                return None
            if self._cipher is not None:
                try:
                    data = self._cipher.keyframe(codec, data)
                except ProtocolError as err:
                    self.stats.keyframes_failed += 1
                    self._lose_keyframe(str(err))
                    return None
            self._waiting = False
            if behind:
                self.stats.clock_restarts += 1
                self._log(
                    "restart", "RTC video clock restarted at a keyframe behind the last frame"
                )
        elif self._waiting:
            self.stats.dropped_before_keyframe += 1
            return None
        self.stats.frames += 1
        return MediaFrame(
            MediaKind.VIDEO,
            data,
            is_keyframe=unit.keyframe,
            timestamp_ms=self._clock(unit.timestamp, restart=behind),
            codec=codec,
        )

    def _lose_keyframe(self, why: str) -> None:
        """Wait for the next keyframe after a lost one."""
        self._waiting = True
        self._log("keyframe", "RTC keyframe dropped: %s", why)

    def _clock(self, timestamp: int, *, restart: bool) -> int:
        """``timestamp`` (90 kHz, wrapping at 32 bits) in ms from the first frame's; on a
        ``restart`` the time goes on 1 ms after the last frame's, so it never runs back."""
        if restart:
            self._elapsed += _TICKS_PER_MS
        elif self._last_ts is not None:
            self._elapsed += _ticks(self._last_ts, timestamp)
        self._last_ts = timestamp
        return self._elapsed // _TICKS_PER_MS

    def _log(self, key: str, message: str, *args: object) -> None:
        if self._throttle.should_log(key):
            _LOGGER.debug(message, *args)
