"""A live call's media: RTP datagrams to the frames a P2P live stream yields.

:class:`RtcMediaReceiver` takes the datagrams of one live call's ICE connection and returns
:class:`~..p2p.media.MediaFrame` video and audio frames, the type
:class:`~..p2p.session.media_stream.MediaStream` yields: RTCP counted only, the station's stream
heartbeat (payload type 44 with the marker bit masked, as the eufy app takes it) counted and
skipped, every other packet read as plain RTP. The eufy app's player does so on every live
call: the SDP names an SRTP key, but the player neither decrypts a packet nor checks a tag,
so nothing below the in-frame layer is authenticated, and that layer hides content without
proving who sent it (parameter sets and keyframes not in the sealed form are taken as they
are). The codec is named by the RTP payload type (97 H.265, 99 H.264), parameter sets are
opened before depacketizing and keyframes after (:mod:`.frame_crypto`), and nothing is
delivered before the first keyframe. The trailer the client asked for comes off every frame
(:func:`~.frame_crypto.strip_trailer`) before a keyframe is opened; a frame whose trailer
names another channel is dropped with every frame after it until the next keyframe.
A video SSRC's packets are put back in sequence order first (:mod:`.reorder`: duplicates and
packets behind the last one taken dropped, a packet far from the others followed only when
the next one follows it); a gap given up drops the packets before it of
the frame it cuts, the next packet's frame when that packet continues a NAL unit, and every
delta frame after them until the next keyframe. A frame not after the last one delivered is
dropped, unless it is a keyframe: that one restarts the clock (a sender's restart, a new
SSRC). A keyframe that does not open is dropped with every frame after it until the next
keyframe, and so is a keyframe without its parameter sets and one whose first slice does not
begin the picture (its head lost behind a gap). An H.265 keyframe carries its VPS, SPS and
PPS in its first :data:`PARAMETER_SET_SCAN` bytes (the eufy app's check); in H.264 the
receiver keeps the SPS and PPS the call sent by id; a keyframe whose PPS or that PPS's SPS
was not received is dropped, as the eufy app's receiver checks; the PPS its first slice
names and that PPS's SPS are put in front of a keyframe that does not carry them, so a
consumer can start at any keyframe (library rule); sets sent only out of band are not used
(library rule). Timestamps come from the 90 kHz RTP clock in milliseconds from the first
frame. Forward error correction is counted and dropped (nothing is rebuilt; it takes no place
in the video's order). Audio loses its trailer (a payload that names another channel is
refused) and is opened; an ADTS AAC-LC frame comes out on the video's clock, once whatever
copies of it come, from the first picture on (:mod:`.live_audio`), AAC-ELD is counted and
dropped. Every packet but RTCP is also counted by payload type and SSRC
(:attr:`ReceiverStats.groups`), and each drop reason is logged once per call. Declared (eufy
app); users report a picture behind a HomeBase 3 (``docs/reference/hardware-verification.md``).
"""

from __future__ import annotations

import dataclasses
import logging
import struct
import time
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Any, Final

from .._logging import LogThrottle
from ..exceptions import ProtocolError
from ..p2p.live_audio_log import LiveAudioLog
from ..p2p.media import LiveAudio, MediaFrame, MediaKind, VideoCodec
from .frame_crypto import TRAILER_LEN, MediaCipher, nal_type, strip_trailer
from .live_audio import (
    AUDIO_CLOCK_HZ,
    AUDIO_TICKS_PER_MS,
    FRAME_TICKS,
    MAX_REPORT_KEPT,
    MAX_STEPS,
    AudioClock,
    audio_framing,
    format_text,
    playable_frame,
    rtp_ticks,
)
from .media import (
    FEC_PAYLOAD_TYPES,
    MEDIA_PAYLOAD_TYPES,
    RTP_HEADER_LEN,
    RTP_VERSION,
    START_CODE,
    AccessUnit,
    H264Depacketizer,
    H265Depacketizer,
    PayloadType,
    RtpDrop,
    RtpPacket,
    drop_text,
    is_rtcp,
    sender_clocks,
)
from .reorder import MAX_SSRCS, ReorderStats, RtpReorderBuffer

_LOGGER = logging.getLogger(__name__)

VIDEO_CLOCK_HZ: Final = 90_000
_TICKS_PER_MS: Final = VIDEO_CLOCK_HZ // 1000

_CODECS: Final[Mapping[int, VideoCodec]] = MappingProxyType(
    {PayloadType.H265: VideoCodec.HEVC, PayloadType.H264: VideoCodec.H264}
)
_FORMATS: Final = MappingProxyType(
    {VideoCodec.HEVC: H265Depacketizer, VideoCodec.H264: H264Depacketizer}
)
_PARAMETER_SETS: Final[Mapping[VideoCodec, tuple[int, ...]]] = MappingProxyType(
    {VideoCodec.HEVC: (32, 33, 34), VideoCodec.H264: (7, 8)}
)
"""A codec's parameter-set types, in their order in front of a slice."""
_SPS_IDS: Final = 32
_PPS_IDS: Final = 256
_ID_BYTES: Final = 4
"""Bytes an H.264 NAL unit's ids are read from, after its header (and an SPS's profile and
level): the ue(v) values of ids in range take at most 28 bits."""
_MAX_SET: Final = 0x400
"""Bytes an H.264 SPS or PPS NAL unit is remembered up to; a larger one is not kept (real
sets are tens to a few hundred bytes)."""
_SLICES: Final[Mapping[VideoCodec, range]] = MappingProxyType(
    {VideoCodec.HEVC: range(32), VideoCodec.H264: range(1, 6)}
)
"""A codec's slice (VCL) NAL unit types."""
_NAL_HEADER: Final[Mapping[VideoCodec, int]] = MappingProxyType(
    {VideoCodec.HEVC: 2, VideoCodec.H264: 1}
)
PARAMETER_SET_SCAN: Final = 0x400
"""An H.265 keyframe's parameter sets are looked for in its first bytes only."""
MAX_GROUPS: Final = MAX_SSRCS
"""Payload type and SSRC pairs counted apart; later pairs count together under
:data:`OTHER_GROUP`."""
OTHER_GROUP: Final = "other"
UNREAD_GROUP: Final = "unread"
"""The group of packets whose RTP header does not read (too short, another version)."""
VIDEO_FRESH: Final = 0.5
"""Seconds the newest video packet tells where the video is."""
VIDEO_GONE: Final = 1.0
"""Seconds without a video packet after which no audio is delivered (library choice): it would
run ahead of a video that comes back on another clock."""
_AUDIO_AHEAD: Final = MAX_REPORT_KEPT + int(VIDEO_GONE * AUDIO_CLOCK_HZ)
"""Audio further than this past the newest video packet is on a clock that jumped."""
_VIDEO_RANGE: Final = 10 * VIDEO_CLOCK_HZ
"""A video packet further than this from the last frame is on another clock."""


@dataclass(slots=True)
class PacketGroup:
    """The packets of one payload type and SSRC on a live call (sizes as received)."""

    packets: int = 0
    dropped: dict[str, int] = field(default_factory=dict)
    """Packets dropped, by reason (:class:`~.media.RtpDrop` values)."""
    nal_headers: int = 0
    """Video packets whose payload begins with a payload header of the payload type's codec
    (``reads_as_payload_header`` of its depacketizer): all of them for plain RTP, a share
    when the packets are encrypted below the in-frame layer."""
    nal_types: dict[str, int] = field(default_factory=dict)
    """The NAL units those packets begin, by type (a decimal string)."""
    min_size: int | None = None
    max_size: int | None = None

    def count(self, size: int) -> None:
        self.packets += 1
        self.min_size = size if self.min_size is None else min(self.min_size, size)
        self.max_size = size if self.max_size is None else max(self.max_size, size)

    def summary(self) -> str:
        parts = [f"{self.packets} packets"]
        if self.dropped:
            parts.append(f"dropped {_reasons(self.dropped)}")
        if self.nal_headers:
            parts.append(f"{self.nal_headers} with a NAL header")
        if self.nal_types:
            kinds = sorted(self.nal_types.items(), key=lambda item: int(item[0]))
            parts.append("NAL types " + " ".join(f"{kind}:{count}" for kind, count in kinds))
        parts.append(f"{self.min_size}-{self.max_size} bytes")
        return ", ".join(parts)


def _reasons(dropped: Mapping[str, int]) -> str:
    return ", ".join(f"{reason} {count}" for reason, count in dropped.items())


_HEADLINE: Final = ("media_packets", "heartbeats", "frames")
"""The counts the summary always names, after the packet total."""
_NOT_COUNTS: Final = frozenset(
    {
        *_HEADLINE,
        "sealed",
        "dropped",
        "groups",
        "trailer_channel",
        "trailer_channel_seen",
        "audio_steps",
    }
)


@dataclass(slots=True)
class ReceiverStats(ReorderStats):
    """Counts of what a :class:`RtcMediaReceiver` took and dropped (the video packets'
    order: :class:`~.reorder.ReorderStats`); JSON-safe through :meth:`as_dict`, without
    payload bytes or SSRCs (a group names its SSRC by arrival order)."""

    sealed: bool = False
    """Whether the call's media is read as sealed by the in-frame encryption."""
    frames: int = 0
    rtcp: int = 0
    sender_reports: int = 0
    """The device's RTCP sender reports."""
    reports_sent: int = 0
    """The client's RTCP reports (:mod:`.media_feedback`)."""
    keyframes_requested: int = 0
    """Those of them that asked for a keyframe."""
    heartbeats: int = 0
    """The station's stream heartbeats (:attr:`~.media.PayloadType.STREAM_HEARTBEAT`)."""
    media_packets: int = 0
    """Packets of a media payload type (:data:`~.media.MEDIA_PAYLOAD_TYPES`), read or
    not."""
    dropped: dict[str, int] = field(default_factory=dict)
    """Packets dropped, by reason (:class:`~.media.RtpDrop` values)."""
    groups: dict[str, PacketGroup] = field(default_factory=dict)
    """Every packet but RTCP by payload type and SSRC (``"pt99 ssrc#1"``: the first SSRC
    of the call), :data:`UNREAD_GROUP` and :data:`OTHER_GROUP`."""
    audio: int = 0
    audio_failed: int = 0
    """Audio packets the in-frame layer does not open."""
    audio_mismatched: int = 0
    """Audio packets refused for their trailer's channel (in ``trailers_mismatched`` too)."""
    audio_adts: int = 0
    """Audio packets framed as ADTS (AAC-LC); the eufy app takes any other as AAC-ELD, which
    is not delivered."""
    audio_format: str | None = None
    """The rate and channels the first ADTS header names (``"16000 Hz x1"``)."""
    audio_frames: int = 0
    """Audio frames delivered."""
    audio_unsupported: int = 0
    """ADTS packets that are not AAC-LC at 16 kHz mono, or are cut short."""
    audio_copies: int = 0
    """Packets that repeat the frame delivered last."""
    audio_late: int = 0
    """Audio frames not after the last one delivered, or that begin more than one frame before
    the end of the audio delivered."""
    audio_unplaced: int = 0
    """Audio frames from before the first picture, or with no video to tell their time (none
    for :data:`VIDEO_GONE`)."""
    audio_restarts: int = 0
    """Times the audio was moved on the video's clock (:class:`~.live_audio.AudioClock`)."""
    audio_offset_ms: int | None = None
    """Where the sender reports put the audio, from the video packet it arrived behind (the
    last value); None before both streams have a report."""
    audio_steps: dict[str, int] = field(default_factory=dict)
    """RTP ticks (48 kHz) from one opened audio packet to the next, with how often; the first
    :data:`~.live_audio.MAX_STEPS` different ones."""
    fec: int = 0
    """Forward error correction packets (:data:`~.media.FEC_PAYLOAD_TYPES`)."""
    other: int = 0
    """Packets of another payload type."""
    video_span_ms: int = 0
    """Milliseconds from the first to the last video packet received."""
    parameter_sets_opened: int = 0
    parameter_sets_short: int = 0
    """Parameter sets of a sealed call taken as received: too short to hold a tag."""
    parameter_sets_failed: int = 0
    keyframes_failed: int = 0
    """Keyframes that do not open (an H.264 one before its sets are checked)."""
    bytes_after_tag: str | None = None
    """Of the first keyframe that did not open or was refused for its trailer, as received:
    whether its tag verifies in front of its last ``"9"``, ``"1"`` or ``"0"`` bytes, or
    ``"none"`` of them. Measured once per call; no frame is read by it; None while every
    keyframe opens, and on a call read as clear."""
    keyframes_incomplete: int = 0
    """Keyframes without their parameter sets, or whose first slice does not begin the
    picture."""
    frames_behind: int = 0
    """Frames other than keyframes whose RTP time is not after the last delivered frame's."""
    clock_restarts: int = 0
    """Keyframes delivered behind the last frame's RTP time (the sender's clock restarted)."""
    trailers_timed: int = 0
    """Video frames and audio payloads whose trailer had a time (9 bytes taken off)."""
    trailers_plain: int = 0
    """Those whose trailer was the channel alone (1 byte taken off)."""
    trailers_mismatched: int = 0
    """Those refused because their trailer names another channel."""
    trailer_channel: int | None = None
    """The channel the trailers must name; None for a call that asked for none."""
    trailer_channel_seen: int | None = None
    """The last byte of the last one refused."""
    dropped_before_keyframe: int = 0
    """Frames dropped while waiting for a keyframe (the first, or the next after a loss
    or a keyframe that did not open), the frames a loss cut included."""

    def as_dict(self) -> dict[str, Any]:
        """The counts as a JSON-safe dict."""
        return dataclasses.asdict(self)

    def summary(self) -> str:
        """The counts on one line: whether the media is read as sealed or clear, packets,
        media, heartbeats and frames, the other counts that are not 0, the trailer channel
        refused last, the drops by reason, then each group."""
        total = sum(group.packets for group in self.groups.values())
        parts = [f"read as {'sealed' if self.sealed else 'clear'}", f"{total} packets"]
        parts += [f"{getattr(self, name)} {name.split('_')[0]}" for name in _HEADLINE]
        parts += [
            f"{f.name} {value}"
            for f in dataclasses.fields(self)
            if f.name not in _NOT_COUNTS and (value := getattr(self, f.name))
        ]
        if self.trailers_mismatched:
            seen, own = self.trailer_channel_seen, self.trailer_channel
            parts.append(f"last trailer channel {seen}, not {own}")
        line = ", ".join(parts)
        if self.dropped:
            line += f"; dropped {_reasons(self.dropped)}"
        if self.audio_steps:
            steps = " ".join(f"{step}:{count}" for step, count in self.audio_steps.items())
            line += f"; audio steps {steps}"
        for label, group in self.groups.items():
            line += f"; {label}: {group.summary()}"
        return line


def _head(codec: VideoCodec, unit: bytes) -> Iterator[tuple[int, int, int]]:
    """The start-code offset, type and header offset of ``unit``'s NAL units up to its
    first slice, that one included (never a byte past the first slice's header)."""
    found = unit.find(b"\x00\x00\x01")
    while found >= 0 and found + 3 < len(unit):
        header = found + 3
        kind = nal_type(codec, unit[header : header + 1])
        yield (found - 1 if found and unit[found - 1] == 0 else found), kind, header
        if kind in _SLICES[codec]:
            return
        found = unit.find(b"\x00\x00\x01", header)


def _begins_picture(codec: VideoCodec, unit: bytes, head: list[tuple[int, int, int]]) -> bool:
    """Whether keyframe ``unit`` has a slice and its first (the last of its ``head``) begins the
    picture: the first bit after its NAL header is set (H.264 ``first_mb_in_slice`` 0, H.265
    ``first_slice_segment_in_pic_flag``). A malformed one can lose its slice to the trailer."""
    if not head or head[-1][1] not in _SLICES[codec]:
        return False
    at = head[-1][2] + _NAL_HEADER[codec]
    return at < len(unit) and bool(unit[at] & 0x80)


def _parameter_sets(codec: VideoCodec, unit: bytes) -> set[int]:
    """The ``codec`` parameter-set types named in ``unit``'s first bytes."""
    head = unit[:PARAMETER_SET_SCAN]
    found = set()
    offset = 0
    while (at := head.find(b"\x00\x00\x01", offset)) >= 0 and at + 3 < len(head):
        kind = nal_type(codec, head[at + 3 : at + 4])
        if kind in _PARAMETER_SETS[codec]:
            found.add(kind)
        offset = at + 3
    return found


def _exp_golomb(data: bytes, at: int, count: int) -> list[int]:
    """The first ``count`` ue(v) values from byte ``at`` of ``data`` on (no
    emulation-prevention byte can come before an H.264 id in range).

    Raises:
        ProtocolError: they do not parse within :data:`_ID_BYTES` bytes.
    """
    bits = "".join(f"{b:08b}" for b in data[at : at + _ID_BYTES])
    values = []
    bit = 0
    for _ in range(count):
        one = bits.find("1", bit)
        end = 2 * one - bit + 1
        if one < 0 or end > len(bits):
            raise ProtocolError("H.264 ids do not parse")
        values.append(int(bits[one:end], 2) - 1)
        bit = end
    return values


def _bounded(value: int, ids: int) -> int:
    """``value`` when it is below ``ids``; raises :class:`ProtocolError` otherwise."""
    if value >= ids:
        raise ProtocolError(f"H.264 id {value} out of range")
    return value


@dataclass(slots=True)
class _H264Sets:
    """An H.264 call's parameter sets by id: SPS by ``seq_parameter_set_id``, PPS by
    ``pic_parameter_set_id`` with the SPS id it names (the last of an id wins)."""

    sps: dict[int, bytes] = field(default_factory=dict)
    pps: dict[int, tuple[int, bytes]] = field(default_factory=dict)

    def keep(self, nal: bytes) -> None:
        """Remember SPS or PPS ``nal``; one larger than :data:`_MAX_SET` or whose ids do not
        parse or are out of range is not kept."""
        if len(nal) > _MAX_SET:
            return
        try:
            if nal_type(VideoCodec.H264, nal[:1]) == _PARAMETER_SETS[VideoCodec.H264][0]:
                (sps_id,) = _exp_golomb(nal, 4, 1)
                self.sps[_bounded(sps_id, _SPS_IDS)] = nal
            else:
                pps_id, sps_id = _exp_golomb(nal, 1, 2)
                self.pps[_bounded(pps_id, _PPS_IDS)] = (sps_id, nal)
        except ProtocolError:
            return

    def named_by(self, unit: bytes, header: int) -> dict[int, bytes]:
        """The SPS and PPS (by NAL type) named by the slice whose NAL header is at ``header``
        in ``unit``.

        Raises:
            ProtocolError: its PPS id does not parse, or that PPS or its SPS was not received.
        """
        pps_id = _exp_golomb(unit, header + 1, 3)[2]
        if (pps := self.pps.get(pps_id)) is None:
            raise ProtocolError(f"PPS {pps_id} not received")
        if (sps := self.sps.get(pps[0])) is None:
            raise ProtocolError(f"SPS {pps[0]} not received")
        return dict(zip(_PARAMETER_SETS[VideoCodec.H264], (sps, pps[1]), strict=True))


def _sets_in(
    codec: VideoCodec, unit: bytes, head: list[tuple[int, int, int]]
) -> Iterator[tuple[int, bytes]]:
    """The type and bytes of each parameter set in ``unit``'s ``head``."""
    for n, (_, kind, header) in enumerate(head):
        if kind in _PARAMETER_SETS[codec]:
            yield kind, unit[header : head[n + 1][0] if n + 1 < len(head) else len(unit)]


def _with_sets(
    codec: VideoCodec, unit: bytes, head: list[tuple[int, int, int]], sets: Mapping[int, bytes]
) -> bytes:
    """``unit`` with each set of ``sets`` its head does not carry (those bytes, so a set of
    another id does not count) put in front of its first later set or its first slice."""
    order = _PARAMETER_SETS[codec]
    own = {kind for kind, nal in _sets_in(codec, unit, head) if nal == sets[kind]}
    out = bytearray()
    taken = 0
    for n, kind in enumerate(order):
        if kind in own:
            continue
        at = next(s for s, k, _ in head if k in order[n + 1 :] or k in _SLICES[codec])
        out += unit[taken:at] + START_CODE + sets[kind]
        taken = at
    return bytes(out + unit[taken:])


class _VideoFrames:
    """The frame bounds of an H.264 or H.265 RTP packet, by its payload type."""

    def opens(self, packet: RtpPacket, /) -> bool:
        return _FORMATS[_CODECS[packet.payload_type]].opens_access_unit(packet.payload)

    def begins(self, packet: RtpPacket, /) -> bool:
        return _FORMATS[_CODECS[packet.payload_type]].begins_nal_unit(packet.payload)

    def ends(self, packet: RtpPacket, /) -> bool:
        return packet.marker

    def keyframe(self, packet: RtpPacket, /) -> bool:
        return _FORMATS[_CODECS[packet.payload_type]].carries_keyframe(packet.payload)


_VIDEO_FRAMES: Final = _VideoFrames()


def _clear_header(datagram: bytes) -> tuple[int, int] | None:
    """The payload type and SSRC of an RTP datagram; None when its fixed header does not
    read."""
    if len(datagram) < RTP_HEADER_LEN or datagram[0] >> 6 != RTP_VERSION:
        return None
    return datagram[1] & 0x7F, struct.unpack_from("!I", datagram, 8)[0]


class RtcMediaReceiver:
    """One live call's video and audio, datagram by datagram (not thread-safe; one caller)."""

    def __init__(
        self,
        cipher: MediaCipher | None,
        *,
        trailer_channel: int | None,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        """``cipher`` opens the in-frame encryption; None for a call that sends it clear.
        ``trailer_channel`` is the channel every frame's trailer must name; None for a call
        whose client asked for no trailer (:attr:`~.sdp.SdpInfo.frame_trailer`). ``clock``
        times the reorder window, ``wall_clock`` judges a trailer's time."""
        self._cipher = cipher
        self._trailer_channel = trailer_channel
        self._now = clock
        self._wall_clock = wall_clock
        self._order: OrderedDict[int, RtpReorderBuffer[RtpPacket]] = OrderedDict()
        self._depacketizers = {codec: kind() for codec, kind in _FORMATS.items()}
        self._h264_sets = _H264Sets()
        self._waiting = True
        self.breaks = 0
        """Times the picture could not go on without a new keyframe: packets lost, a frame
        refused for its trailer, a keyframe dropped."""
        self.live_audio: LiveAudio | None = None
        """The audio the call carries, as its latest opened payload shows it."""
        self.audio_log = LiveAudioLog(_LOGGER, "RTC live call")
        """The debug log of the call's audio; its stream puts the camera into the name."""
        self.on_video: Callable[[RtpPacket, bool], None] | None = None
        """Gets every video packet as it arrives, and whether it carries part of a keyframe."""
        self._last_ts: int | None = None
        self._elapsed = 0
        self._shown_ssrc: int | None = None
        """The SSRC of the last delivered frame, whose clock ``_last_ts`` is on."""
        self._newest_video: tuple[int, float] | None = None
        """The RTP time and arrival of the newest video packet on the clock of ``_last_ts``."""
        self._sender_clocks: OrderedDict[int, tuple[int, int]] = OrderedDict()
        """The NTP and RTP time of each SSRC's last sender report."""
        self._audio_clock = AudioClock()
        self._last_audio: tuple[int, bytes] | None = None
        """The place and bytes of the last audio frame delivered."""
        self._audio_end = 0
        """Where the audio delivered ends, each frame counted with its whole duration."""
        self._audio_packet: tuple[int, int] | None = None
        """The SSRC and RTP time of the last audio packet opened."""
        self.stats = ReceiverStats(sealed=cipher is not None, trailer_channel=trailer_channel)
        self._first_video: float | None = None
        self._throttle = LogThrottle()
        self._ssrcs: dict[int, int] = {}
        """The SSRCs seen, each with its place in arrival order (from 1)."""
        self._groups: dict[tuple[int, int], PacketGroup] = {}

    @property
    def waiting(self) -> bool:
        """Whether every frame is dropped until the next keyframe."""
        return self._waiting

    def _break(self) -> None:
        """Wait for the next keyframe: the picture cannot go on without it."""
        self._waiting = True
        self.breaks += 1

    def feed(self, datagram: bytes) -> list[MediaFrame]:
        """Take one datagram; returns the frames it completes."""
        if is_rtcp(datagram):
            self.stats.rtcp += 1
            for ssrc, ntp, rtp in sender_clocks(datagram):
                self._sender_clocks.pop(ssrc, None)
                if ntp:  # 0: a sender without a clock
                    self._sender_clocks[ssrc] = (ntp, rtp)
                if len(self._sender_clocks) > MAX_SSRCS:
                    self._sender_clocks.popitem(last=False)
            return []
        header = _clear_header(datagram)
        group = self._group(header)
        group.count(len(datagram))
        if header is not None and header[0] == PayloadType.STREAM_HEARTBEAT:
            self.stats.heartbeats += 1
            return []
        if header is not None and header[0] in MEDIA_PAYLOAD_TYPES:
            self.stats.media_packets += 1
        packet = RtpPacket.read(datagram)
        if isinstance(packet, RtpDrop):
            self._drop(group, packet, header, len(datagram))
            return []
        if (codec := _CODECS.get(packet.payload_type)) is None:
            if packet.payload_type == PayloadType.AUDIO:
                return self._audio(packet)
            if packet.payload_type in FEC_PAYLOAD_TYPES:
                self.stats.fec += 1
            else:
                self.stats.other += 1
            return []
        now = self._now()
        if self._first_video is None:
            self._first_video = now
        self.stats.video_span_ms = int((now - self._first_video) * 1000)
        if _FORMATS[codec].reads_as_payload_header(packet.payload):
            group.nal_headers += 1
            for kind in map(str, _FORMATS[codec].begun_types(packet.payload)):
                group.nal_types[kind] = group.nal_types.get(kind, 0) + 1
        if self.on_video is not None:
            self.on_video(packet, _VIDEO_FRAMES.keyframe(packet))
        frames: list[MediaFrame] = []
        for ordered, after_loss in self._ordered(packet):
            frames += self._video(ordered, after_loss=after_loss)
        if frames or self._on_shown_clock(packet):
            self._newest_video = (packet.timestamp, now)
        return frames

    def _audio(self, packet: RtpPacket) -> list[MediaFrame]:
        """Count an audio packet (whether its trailer names the call's channel, whether it
        opens, its framing) and return its frame when it is one to deliver."""
        stats, payload = self.stats, packet.payload
        stats.audio += 1
        self.audio_log.came()
        if (stripped := self._stripped(payload)) is None:
            stats.audio_mismatched += 1
            self._mismatch("audio payload", payload)
            return []
        self._count_trailer(payload, stripped)
        payload = stripped
        if self._cipher is not None:
            try:
                payload = self._cipher.audio(payload)
            except ProtocolError as err:
                stats.audio_failed += 1
                self._log("audio", "RTC audio not opened: %s", err)
                return []
        if (framing := audio_framing(payload)) is not None:
            self.live_audio = framing
        self._count_step(packet)
        if framing is not LiveAudio.AAC_LC:
            if framing is not None:
                self.audio_log.read(framing, delivered=False)
            return []
        stats.audio_adts += 1
        if stats.audio_format is None:
            stats.audio_format = format_text(payload)
        if (frame := playable_frame(payload)) is None:
            stats.audio_unsupported += 1
            self.audio_log.read(framing, delivered=False, detail=format_text(payload))
            return []
        at = self._audio_place(packet)
        if at is None or at < 0:
            stats.audio_unplaced += 1
            return []
        self.audio_log.read(framing, delivered=True)
        if self._last_audio is not None:
            last, data = self._last_audio
            if frame == data and at - last < FRAME_TICKS:
                stats.audio_copies += 1
                return []
            if at <= last or at < self._audio_end - FRAME_TICKS:
                stats.audio_late += 1
                return []
        self._last_audio = (at, frame)
        self._audio_end = max(self._audio_end, at) + FRAME_TICKS
        stats.audio_frames += 1
        return [MediaFrame(MediaKind.AUDIO, frame, timestamp_ms=at // AUDIO_TICKS_PER_MS)]

    def _count_step(self, packet: RtpPacket) -> None:
        """Count the RTP step from the audio packet before (of the same SSRC)."""
        before, self._audio_packet = self._audio_packet, (packet.ssrc, packet.timestamp)
        if before is None or before[0] != packet.ssrc:
            return
        steps, step = self.stats.audio_steps, str(rtp_ticks(before[1], packet.timestamp))
        if step in steps or len(steps) < MAX_STEPS:
            steps[step] = steps.get(step, 0) + 1

    def _on_shown_clock(self, packet: RtpPacket) -> bool:
        """Whether a video packet's RTP time is on the clock of the last delivered frame."""
        if self._last_ts is None or packet.ssrc != self._shown_ssrc:
            return False
        return abs(rtp_ticks(self._last_ts, packet.timestamp)) <= _VIDEO_RANGE

    def _video_place(self, timestamp: int) -> int:
        """The video's RTP time ``timestamp`` in audio ticks from the first picture."""
        ticks = self._elapsed + rtp_ticks(self._last_ts or 0, timestamp)
        return ticks * AUDIO_CLOCK_HZ // VIDEO_CLOCK_HZ

    def _audio_place(self, packet: RtpPacket) -> int | None:
        """Where audio ``packet`` belongs on the video's clock, in audio ticks; None before the
        first picture or while no video tells."""
        if self._newest_video is None or self._shown_ssrc is None:
            return None
        timestamp, came = self._newest_video
        newest, age = self._video_place(timestamp), self._now() - came
        if age > VIDEO_GONE:
            return None
        video = newest if age <= VIDEO_FRESH else None
        reported = None
        own = self._sender_clocks.get(packet.ssrc)
        its = self._sender_clocks.get(self._shown_ssrc)
        if own is not None and its is not None:
            apart = (own[0] - its[0]) * AUDIO_CLOCK_HZ + (1 << 31) >> 32  # rounded
            reported = self._video_place(its[1]) + apart + rtp_ticks(own[1], packet.timestamp)
            if video is not None:
                self.stats.audio_offset_ms = (reported - video) // AUDIO_TICKS_PER_MS
        at = self._audio_clock.place(packet.ssrc, packet.timestamp, video=video, reported=reported)
        self.stats.audio_restarts = self._audio_clock.restarts
        return None if at is not None and at - newest > _AUDIO_AHEAD else at

    def _group(self, header: tuple[int, int] | None) -> PacketGroup:
        """The group of a packet with ``header`` (payload type, SSRC)."""
        groups = self.stats.groups
        if header is None:
            return groups.setdefault(UNREAD_GROUP, PacketGroup())
        if (group := self._groups.get(header)) is not None:
            return group
        if len(self._groups) >= MAX_GROUPS:
            return groups.setdefault(OTHER_GROUP, PacketGroup())
        payload_type, ssrc = header
        place = self._ssrcs.setdefault(ssrc, len(self._ssrcs) + 1)
        group = self._groups[header] = groups[f"pt{payload_type} ssrc#{place}"] = PacketGroup()
        return group

    def _drop(
        self,
        group: PacketGroup,
        reason: RtpDrop,
        header: tuple[int, int] | None,
        size: int,
    ) -> None:
        """Count a dropped packet; each reason is logged once per call."""
        for dropped in (self.stats.dropped, group.dropped):
            dropped[reason.value] = dropped.get(reason.value, 0) + 1
        kind = "?" if header is None else header[0]
        self._log(
            f"drop:{reason}",
            "RTC media packet dropped: %s (payload type %s, %d bytes)",
            drop_text(reason),
            kind,
            size,
        )

    def _ordered(self, packet: RtpPacket) -> list[tuple[RtpPacket, bool]]:
        """The packets of ``packet``'s SSRC it releases, in order (at most
        :data:`~.reorder.MAX_SSRCS` SSRCs kept; the least recently used is dropped)."""
        order = self._order.pop(packet.ssrc, None)
        if order is None:
            order = RtpReorderBuffer(clock=self._now, stats=self.stats, frames=_VIDEO_FRAMES)
        self._order[packet.ssrc] = order
        while len(self._order) > MAX_SSRCS:
            self._order.popitem(last=False)
        released = order.push(order.extend(packet.sequence), packet)
        return [(r.packet, r.after_loss) for r in released]

    def _video(self, packet: RtpPacket, *, after_loss: bool) -> list[MediaFrame]:
        codec = _CODECS[packet.payload_type]
        depacketizer = self._depacketizers[codec]
        cut = depacketizer.cut_frames
        if after_loss:
            depacketizer.lose()
            self._break()
            self._log("lost", "RTC video packets lost: waiting for the next keyframe")
        opened = self._opened(codec, packet)
        units = [] if opened is None else depacketizer.push(opened)
        self.stats.dropped_before_keyframe += depacketizer.cut_frames - cut
        frames = [f for unit in units if (f := self._frame(codec, unit)) is not None]
        if frames:
            self._shown_ssrc = packet.ssrc
        return frames

    def _opened(self, codec: VideoCodec, packet: RtpPacket) -> RtpPacket | None:
        """``packet`` with its parameter sets opened; None when one does not open."""
        if self._cipher is None:
            return packet
        try:
            payload = self._cipher.parameter_set(codec, packet.payload)
        except ProtocolError as err:
            self.stats.parameter_sets_failed += 1
            self._log(
                "ps",
                "RTC parameter set dropped: %s (NAL type %d, %d bytes)",
                err,
                nal_type(codec, packet.payload[:1]),
                len(packet.payload),
            )
            return None
        if nal_type(codec, payload[:1]) in _PARAMETER_SETS[codec]:
            if len(payload) < len(packet.payload):
                self.stats.parameter_sets_opened += 1
            else:
                self.stats.parameter_sets_short += 1
        return replace(packet, payload=payload)

    def _stripped(self, data: bytes) -> bytes | None:
        """``data`` (a frame or an audio payload) without the trailer the call asked for;
        None when that names another channel."""
        if self._trailer_channel is None:
            return data
        return strip_trailer(data, self._trailer_channel, self._wall_clock())

    def _mismatch(self, what: str, data: bytes) -> None:
        """Count ``data``, refused for its trailer's channel."""
        seen = data[-1] if data else None
        self.stats.trailers_mismatched += 1
        self.stats.trailer_channel_seen = seen
        self._log(
            f"trailer:{what}",
            "RTC %s dropped: its trailer names channel %s, not %s",
            what,
            seen,
            self._trailer_channel,
        )

    def _measure_tag(self, codec: VideoCodec, data: bytes) -> None:
        """Record where the tag of the call's first unopened keyframe ``data`` verifies
        (:attr:`ReceiverStats.bytes_after_tag`)."""
        if self._cipher is not None and self.stats.bytes_after_tag is None:
            extra = self._cipher.bytes_after_tag(codec, data)
            self.stats.bytes_after_tag = "none" if extra is None else str(extra)

    def _count_trailer(self, data: bytes, stripped: bytes) -> None:
        """Count the trailer that ``stripped`` is ``data`` without."""
        taken = len(data) - len(stripped)
        if taken == TRAILER_LEN:
            self.stats.trailers_timed += 1
        elif taken:
            self.stats.trailers_plain += 1

    def _frame(self, codec: VideoCodec, unit: AccessUnit) -> MediaFrame | None:
        stripped = self._stripped(unit.data)
        data = unit.data if stripped is None else stripped
        head = list(_head(codec, data))
        remembered = self._h264_sets if codec is VideoCodec.H264 else None
        if remembered is not None:
            self._remember(codec, data, head, remembered)
        behind = self._last_ts is not None and rtp_ticks(self._last_ts, unit.timestamp) <= 0
        if self._waiting and not unit.keyframe:
            if behind:
                self.stats.frames_behind += 1
            else:
                self.stats.dropped_before_keyframe += 1
            return None
        own_sets = remembered is None and unit.keyframe
        if own_sets and _parameter_sets(codec, data) != set(_PARAMETER_SETS[codec]):
            self.stats.keyframes_incomplete += 1
            self._lose_keyframe("without its parameter sets")
            return None
        if stripped is None:
            self._break()
            self._mismatch("video frame", unit.data)
            if unit.keyframe:
                self._measure_tag(codec, unit.data)
            return None
        self._count_trailer(unit.data, stripped)
        if behind and not unit.keyframe:
            self.stats.frames_behind += 1
            return None
        if unit.keyframe:
            if self._cipher is not None:
                try:
                    data = self._cipher.keyframe(codec, data)
                except ProtocolError as err:
                    self.stats.keyframes_failed += 1
                    self._measure_tag(codec, unit.data)
                    self._lose_keyframe(str(err))
                    return None
            if not _begins_picture(codec, data, head):
                self.stats.keyframes_incomplete += 1
                self._lose_keyframe("without its first slice")
                return None
            if remembered is not None:
                try:
                    sets = remembered.named_by(data, head[-1][2])
                except ProtocolError as err:
                    self.stats.keyframes_incomplete += 1
                    self._lose_keyframe(f"without its parameter sets ({err})")
                    return None
                data = _with_sets(codec, data, head, sets)
            self._waiting = False
            if behind:
                self.stats.clock_restarts += 1
                self._sender_clocks.clear()  # their RTP times are on the clock before
                self._log(
                    "restart", "RTC video clock restarted at a keyframe behind the last frame"
                )
        self.stats.frames += 1
        return MediaFrame(
            MediaKind.VIDEO,
            data,
            is_keyframe=unit.keyframe,
            timestamp_ms=self._clock(unit.timestamp, restart=behind),
            codec=codec,
        )

    @staticmethod
    def _remember(
        codec: VideoCodec, unit: bytes, head: list[tuple[int, int, int]], sets: _H264Sets
    ) -> None:
        """Keep the parameter sets in front of ``unit``'s first slice."""
        for _, nal in _sets_in(codec, unit, head):
            sets.keep(nal)

    def _lose_keyframe(self, why: str) -> None:
        """Wait for the next keyframe after a lost one."""
        self._break()
        self._log("keyframe", "RTC keyframe dropped: %s", why)

    def _clock(self, timestamp: int, *, restart: bool) -> int:
        """``timestamp`` (90 kHz, wrapping at 32 bits) in ms from the first frame's; on a
        ``restart`` the time goes on 1 ms after the last frame's, so it never runs back."""
        if restart:
            self._elapsed += _TICKS_PER_MS
        elif self._last_ts is not None:
            self._elapsed += rtp_ticks(self._last_ts, timestamp)
        self._last_ts = timestamp
        return self._elapsed // _TICKS_PER_MS

    def _log(self, key: str, message: str, *args: object) -> None:
        if self._throttle.should_log(key):
            _LOGGER.debug(message, *args)
