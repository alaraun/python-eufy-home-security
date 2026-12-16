"""A live call's media: SRTP datagrams to the frames a P2P live stream yields.

:class:`RtcMediaReceiver` takes the datagrams of one live call's ICE connection and returns
:class:`~..p2p.media.MediaFrame` video frames, the type
:class:`~..p2p.session.media_stream.MediaStream` yields: RTCP ignored, the station's stream
heartbeat (payload type 44 with the marker bit masked, as the eufy app takes it) counted and
skipped before SRTP (library rule), SRTP opened (:mod:`.srtp`), the codec named by the RTP
payload type (97 H.265, 99 H.264), parameter sets opened before depacketizing and keyframes
after (:mod:`.frame_crypto`), nothing before the first keyframe.
A video SSRC's packets are put back in sequence order first (:mod:`.reorder`: duplicates and
packets behind the last one taken dropped); a gap given up drops the packets before it of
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
frame. Audio is counted and dropped (its framing is not established). Every packet but RTCP is
also counted by payload type and SSRC (:attr:`ReceiverStats.groups`), and each drop reason is
logged once per call. Declared (eufy app); no media has been received from a device yet.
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
from ..p2p.media import MediaFrame, MediaKind, VideoCodec
from .frame_crypto import MediaCipher, nal_type
from .media import (
    MEDIA_PAYLOAD_TYPES,
    RTP_HEADER_LEN,
    RTP_VERSION,
    START_CODE,
    AccessUnit,
    H264Depacketizer,
    H265Depacketizer,
    PayloadType,
    RtpPacket,
    is_rtcp,
)
from .reorder import ReorderStats, RtpReorderBuffer
from .srtp import MAX_SSRCS, SrtpContext, SrtpDrop, drop_text

_LOGGER = logging.getLogger(__name__)

VIDEO_CLOCK_HZ: Final = 90_000
_TICKS_PER_MS: Final = VIDEO_CLOCK_HZ // 1000
_TS_MOD: Final = 1 << 32
_TS_HALF: Final = 1 << 31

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
MALFORMED: Final = "malformed"
"""The drop reason of an opened packet that does not parse as RTP."""


@dataclass(slots=True)
class PacketGroup:
    """The packets of one payload type and SSRC on a live call (sizes as received)."""

    packets: int = 0
    authenticated: int = 0
    dropped: dict[str, int] = field(default_factory=dict)
    """Packets dropped, by reason (:class:`~.srtp.SrtpDrop` values, :data:`MALFORMED`)."""
    nal_headers: int = 0
    """Packets SRTP did not open whose payload, read as plain RTP, begins with a payload
    header of the payload type's codec (``reads_as_payload_header`` of its depacketizer):
    nearly all of them for unprotected video, a share for encrypted video (another key or
    another SRTP profile)."""
    min_size: int | None = None
    max_size: int | None = None

    def count(self, size: int) -> None:
        self.packets += 1
        self.min_size = size if self.min_size is None else min(self.min_size, size)
        self.max_size = size if self.max_size is None else max(self.max_size, size)

    def summary(self) -> str:
        parts = [f"{self.packets} packets", f"{self.authenticated} authenticated"]
        if self.dropped:
            parts.append(f"dropped {_reasons(self.dropped)}")
        if self.nal_headers:
            parts.append(f"{self.nal_headers} with a NAL header")
        parts.append(f"{self.min_size}-{self.max_size} bytes")
        return ", ".join(parts)


def _reasons(dropped: Mapping[str, int]) -> str:
    return ", ".join(f"{reason} {count}" for reason, count in dropped.items())


_HEADLINE: Final = ("media_packets", "heartbeats", "frames")
"""The counts the summary always names, after the packet total."""
_NOT_COUNTS: Final = frozenset({*_HEADLINE, "dropped", "groups"})


@dataclass(slots=True)
class ReceiverStats(ReorderStats):
    """Counts of what a :class:`RtcMediaReceiver` took and dropped (the video packets'
    order: :class:`~.reorder.ReorderStats`); JSON-safe through :meth:`as_dict`, without
    payload bytes or SSRCs (a group names its SSRC by arrival order)."""

    frames: int = 0
    rtcp: int = 0
    heartbeats: int = 0
    """The station's stream heartbeats (:attr:`~.media.PayloadType.STREAM_HEARTBEAT`)."""
    media_packets: int = 0
    """Packets of a media payload type (:data:`~.media.MEDIA_PAYLOAD_TYPES`), opened or
    not."""
    dropped: dict[str, int] = field(default_factory=dict)
    """Packets dropped, by reason (:class:`~.srtp.SrtpDrop` values, :data:`MALFORMED`)."""
    groups: dict[str, PacketGroup] = field(default_factory=dict)
    """Every packet but RTCP by payload type and SSRC (``"pt99 ssrc#1"``: the first SSRC
    of the call), :data:`UNREAD_GROUP` and :data:`OTHER_GROUP`."""
    audio: int = 0
    other: int = 0
    """Packets of another payload type (FEC included)."""
    parameter_sets_failed: int = 0
    keyframes_failed: int = 0
    """Keyframes that do not open (an H.264 one before its sets are checked)."""
    keyframes_incomplete: int = 0
    """Keyframes without their parameter sets, or whose first slice does not begin the
    picture."""
    frames_behind: int = 0
    """Frames other than keyframes whose RTP time is not after the last delivered frame's."""
    clock_restarts: int = 0
    """Keyframes delivered behind the last frame's RTP time (the sender's clock restarted)."""
    dropped_before_keyframe: int = 0
    """Frames dropped while waiting for a keyframe (the first, or the next after a loss
    or a keyframe that did not open), the frames a loss cut included."""

    @property
    def unauthenticated(self) -> int:
        """Packets SRTP did not open, every reason together."""
        return sum(n for reason, n in self.dropped.items() if reason != MALFORMED)

    @property
    def malformed(self) -> int:
        """Opened packets that do not parse as RTP."""
        return self.dropped.get(MALFORMED, 0)

    def as_dict(self) -> dict[str, Any]:
        """The counts as a JSON-safe dict."""
        return dataclasses.asdict(self)

    def summary(self) -> str:
        """The counts on one line: packets, media, heartbeats and frames, the other
        counts that are not 0, the drops by reason, then each group."""
        total = sum(group.packets for group in self.groups.values())
        parts = [f"{total} packets"]
        parts += [f"{getattr(self, name)} {name.split('_')[0]}" for name in _HEADLINE]
        parts += [
            f"{f.name} {value}"
            for f in dataclasses.fields(self)
            if f.name not in _NOT_COUNTS and (value := getattr(self, f.name))
        ]
        line = ", ".join(parts)
        if self.dropped:
            line += f"; dropped {_reasons(self.dropped)}"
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
    """Whether keyframe ``unit``'s first slice (the last of its ``head``) begins the picture:
    the first bit after its NAL header is set (H.264 ``first_mb_in_slice`` 0, H.265
    ``first_slice_segment_in_pic_flag``)."""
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


def _ticks(earlier: int, later: int) -> int:
    """RTP ticks from ``earlier`` to ``later`` (32-bit timestamps, wrapping; signed)."""
    delta = (later - earlier) % _TS_MOD
    return delta - _TS_MOD if delta >= _TS_HALF else delta


def _clear_header(datagram: bytes) -> tuple[int, int] | None:
    """The payload type and SSRC of an RTP or SRTP datagram (its header is clear in both);
    None when the header does not read."""
    if len(datagram) < RTP_HEADER_LEN or datagram[0] >> 6 != RTP_VERSION:
        return None
    return datagram[1] & 0x7F, struct.unpack_from("!I", datagram, 8)[0]


def _reads_as_nal(datagram: bytes) -> bool:
    """Whether ``datagram``, read as plain RTP of a video payload type, begins its payload
    with a payload header of that codec."""
    try:
        packet = RtpPacket.parse(datagram)
    except ProtocolError:
        return False
    codec = _CODECS.get(packet.payload_type)
    return codec is not None and _FORMATS[codec].reads_as_payload_header(packet.payload)


class RtcMediaReceiver:
    """One live call's video, datagram by datagram (not thread-safe; one caller)."""

    def __init__(
        self,
        srtp: SrtpContext,
        cipher: MediaCipher | None,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """``cipher`` opens the in-frame encryption; None for a call that sends it clear.
        ``clock`` times the reorder window."""
        self._srtp = srtp
        self._cipher = cipher
        self._now = clock
        self._order: OrderedDict[int, RtpReorderBuffer[RtpPacket]] = OrderedDict()
        self._depacketizers = {codec: kind() for codec, kind in _FORMATS.items()}
        self._h264_sets = _H264Sets()
        self._waiting = True
        self._last_ts: int | None = None
        self._elapsed = 0
        self.stats = ReceiverStats()
        self._throttle = LogThrottle()
        self._ssrcs: dict[int, int] = {}
        """The SSRCs seen, each with its place in arrival order (from 1)."""
        self._groups: dict[tuple[int, int], PacketGroup] = {}

    def feed(self, datagram: bytes) -> list[MediaFrame]:
        """Take one datagram; returns the frames it completes."""
        if is_rtcp(datagram):
            self.stats.rtcp += 1
            return []
        header = _clear_header(datagram)
        group = self._group(header)
        group.count(len(datagram))
        if header is not None and header[0] == PayloadType.STREAM_HEARTBEAT:
            self.stats.heartbeats += 1
            return []
        if header is not None and header[0] in MEDIA_PAYLOAD_TYPES:
            self.stats.media_packets += 1
        received = self._srtp.open(datagram)
        if isinstance(received, SrtpDrop):
            if _reads_as_nal(datagram):
                group.nal_headers += 1
            self._drop(group, received, drop_text(received), header, len(datagram))
            return []
        group.authenticated += 1
        try:
            packet = RtpPacket.parse(received.rtp)
        except ProtocolError as err:
            self._drop(group, MALFORMED, str(err), header, len(datagram))
            return []
        if packet.payload_type not in _CODECS:
            if packet.payload_type == PayloadType.AUDIO:
                self.stats.audio += 1
            else:
                self.stats.other += 1
            return []
        frames: list[MediaFrame] = []
        for ordered, after_loss in self._ordered(received.extended_index, packet):
            frames += self._video(ordered, after_loss=after_loss)
        return frames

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
        reason: str,
        why: str,
        header: tuple[int, int] | None,
        size: int,
    ) -> None:
        """Count a dropped packet; each reason is logged once per call."""
        for dropped in (self.stats.dropped, group.dropped):
            dropped[reason] = dropped.get(reason, 0) + 1
        kind = "?" if header is None else header[0]
        self._log(
            f"drop:{reason}",
            "RTC media packet dropped: %s (payload type %s, %d bytes)",
            why,
            kind,
            size,
        )

    def _ordered(self, index: int, packet: RtpPacket) -> list[tuple[RtpPacket, bool]]:
        """The packets of ``packet``'s SSRC it releases, in order (at most
        :data:`~.srtp.MAX_SSRCS` SSRCs kept; the least recently used is dropped)."""
        order = self._order.pop(packet.ssrc, None)
        if order is None:
            order = RtpReorderBuffer(clock=self._now, stats=self.stats, frames=_VIDEO_FRAMES)
        self._order[packet.ssrc] = order
        while len(self._order) > MAX_SSRCS:
            self._order.popitem(last=False)
        return [(r.packet, r.after_loss) for r in order.push(index, packet)]

    def _video(self, packet: RtpPacket, *, after_loss: bool) -> list[MediaFrame]:
        codec = _CODECS[packet.payload_type]
        depacketizer = self._depacketizers[codec]
        cut = depacketizer.cut_frames
        if after_loss:
            depacketizer.lose()
            self._waiting = True
            self._log("lost", "RTC video packets lost: waiting for the next keyframe")
        opened = self._opened(codec, packet)
        units = [] if opened is None else depacketizer.push(opened)
        self.stats.dropped_before_keyframe += depacketizer.cut_frames - cut
        return [f for unit in units if (f := self._frame(codec, unit)) is not None]

    def _opened(self, codec: VideoCodec, packet: RtpPacket) -> RtpPacket | None:
        """``packet`` with its parameter sets opened; None when one does not open."""
        if self._cipher is None:
            return packet
        try:
            payload = self._cipher.parameter_set(codec, packet.payload)
        except ProtocolError as err:
            self.stats.parameter_sets_failed += 1
            self._log("ps", "RTC parameter set dropped: %s", err)
            return None
        return replace(packet, payload=payload)

    def _frame(self, codec: VideoCodec, unit: AccessUnit) -> MediaFrame | None:
        data = unit.data
        head = list(_head(codec, data))
        remembered = self._h264_sets if codec is VideoCodec.H264 else None
        if remembered is not None:
            self._remember(codec, data, head, remembered)
        behind = self._last_ts is not None and _ticks(self._last_ts, unit.timestamp) <= 0
        if behind and not unit.keyframe:
            self.stats.frames_behind += 1
            return None
        if unit.keyframe:
            if remembered is None and _parameter_sets(codec, data) != set(_PARAMETER_SETS[codec]):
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

    @staticmethod
    def _remember(
        codec: VideoCodec, unit: bytes, head: list[tuple[int, int, int]], sets: _H264Sets
    ) -> None:
        """Keep the parameter sets in front of ``unit``'s first slice."""
        for _, nal in _sets_in(codec, unit, head):
            sets.keep(nal)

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
