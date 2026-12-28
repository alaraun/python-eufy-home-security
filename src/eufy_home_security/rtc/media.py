"""The media plane's pure parts: RTP and RTCP framing, H.264 and H.265 depacketizing,
the CALL's TURN relay and ICE candidate lines.

A live view over RTC runs on one ICE connection carrying plain RTP and RTCP (the SDP names
an SRTP key, but neither side applies SRTP): video (payload type 97 H.265, 99 H.264), its
forward error correction (45, 47; FlexFEC 125), audio (111, AAC in a slot the SDP labels
Opus), and the station's stream heartbeat (44). Commands travel as RTCP APP packets on the
same connection (:mod:`.rtcp_channel`) or over the data channel (:mod:`.data_channel`).
Declared (eufy app); see docs/protocol/rtc-signaling.md § Media plane.
"""

from __future__ import annotations

import logging
import struct
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from typing import Any, ClassVar, Final

from .._logging import LogThrottle, redact
from ..exceptions import ProtocolError

_LOGGER = logging.getLogger(__name__)

RTP_VERSION: Final = 2
RTP_HEADER_LEN: Final = 12
RTCP_APP: Final = 204
_RTCP_SENDER_REPORT: Final = 200

START_CODE: Final = b"\x00\x00\x00\x01"
#: The most RTP payload bytes one access unit may collect (a 4K H.265 keyframe fits with
#: room to spare); a larger one is dropped whole.
MAX_ACCESS_UNIT: Final = 4 * 1024 * 1024


class PayloadType(IntEnum):
    """RTP payload types of an RTC live view."""

    AUDIO = 111
    """AAC (LC or ELD) in a slot the SDP labels Opus."""
    H265 = 97
    H264 = 99
    FLEXFEC = 125
    RS_FEC_45 = 45
    RS_FEC_47 = 47
    """Reed-Solomon forward error correction of the video, on the video's SSRC: the eufy
    app's player takes both values alike. The packet's sequence number is the first one of
    the media packets it protects, so it has no place of its own in the video's order."""
    STREAM_HEARTBEAT = 44
    """The station's stream heartbeat, not media (declared, eufy app: its player takes
    payload type 44 as the heartbeat; verified on a HomeBase 3: 20-byte plain RTP with the
    marker bit, sequence number, timestamp and SSRC 0, about 3 per second)."""


FEC_PAYLOAD_TYPES: Final = frozenset(
    {PayloadType.FLEXFEC, PayloadType.RS_FEC_45, PayloadType.RS_FEC_47}
)
"""The payload types that carry forward error correction (the client rebuilds nothing)."""
MEDIA_PAYLOAD_TYPES: Final = frozenset(PayloadType) - {PayloadType.STREAM_HEARTBEAT}
"""The payload types that carry media."""


class CommandRoute(IntEnum):
    """How a command reaches the device over RTC (a handler's ``rtcSendRoute``)."""

    DATA_CHANNEL = 0
    """The data channel."""
    RTCP = 1
    """An RTCP APP packet on the media connection."""


@dataclass(frozen=True, slots=True)
class TurnServer:
    """The TURN relay the signaling server allocates for a call (CALL 100/200 ``turn``)."""

    host: str
    port: int
    username: str
    password: str

    @classmethod
    def from_json(cls, turn: Mapping[str, Any] | None) -> TurnServer | None:
        """The primary relay of a ``turn`` object (``turn_addr``, ``turn_port``,
        ``turn_user``, ``turn_password``), or ``None`` when one is missing. The app
        configures only this one; ``alt_turn_addr``/``alt_turn_port`` are unused."""
        if turn is None:
            return None
        host, port = turn.get("turn_addr"), turn.get("turn_port")
        user, password = turn.get("turn_user"), turn.get("turn_password")
        if not (isinstance(host, str) and host and isinstance(user, str) and user):
            return None
        if not isinstance(password, str) or not isinstance(port, int | str):
            return None
        try:
            return cls(host, int(port), user, password)
        except ValueError:
            return None

    def __repr__(self) -> str:
        return (
            f"TurnServer(host={self.host!r}, port={self.port}, username={redact(self.username)!r})"
        )


CANDIDATE_PREFIX: Final = "candidate:"


def candidate_body(line: str) -> str:
    """An ICE candidate line without its ``a=`` and ``candidate:`` prefixes (the
    device sends ``a=candidate:…``, the client ``candidate:…``)."""
    text = line.strip()
    text = text.removeprefix("a=")
    return text.removeprefix(CANDIDATE_PREFIX)


# ── RTP ──────────────────────────────────────────────────────────────────────


class RtpDrop(StrEnum):
    """Why a datagram does not read as an RTP packet."""

    SHORT = "short"
    """Shorter than an RTP header."""
    VERSION = "version"
    """Another RTP version."""
    EXTENSION = "extension"
    """A header extension cut short."""
    HEADER = "header"
    """Shorter than its own header (CSRCs, extension)."""
    PADDING = "padding"
    """Its padding is longer than its payload."""


_DROP_TEXT: Final = {
    RtpDrop.SHORT: "RTP packet shorter than an RTP header",
    RtpDrop.VERSION: "RTP packet of another version",
    RtpDrop.EXTENSION: "RTP header extension truncated",
    RtpDrop.HEADER: "RTP packet shorter than its header",
    RtpDrop.PADDING: "RTP packet shorter than its padding",
}


def drop_text(reason: RtpDrop) -> str:
    """The error text of a ``reason``."""
    return _DROP_TEXT[reason]


@dataclass(frozen=True, slots=True)
class RtpPacket:
    """One RTP packet (header extension and padding removed)."""

    payload_type: int
    marker: bool
    sequence: int
    timestamp: int
    ssrc: int
    payload: bytes

    @classmethod
    def parse(cls, data: bytes) -> RtpPacket:
        """Parse one RTP packet. Raises :class:`~.exceptions.ProtocolError` for another
        version or a header (CSRCs, extension, padding) longer than the packet."""
        packet = cls.read(data)
        if isinstance(packet, RtpDrop):
            raise ProtocolError(drop_text(packet))
        return packet

    @classmethod
    def read(cls, data: bytes) -> RtpPacket | RtpDrop:
        """:meth:`parse`, with the reason a packet does not read returned instead of
        raised."""
        if len(data) < RTP_HEADER_LEN:
            return RtpDrop.SHORT
        b0, b1, seq, ts, ssrc = struct.unpack_from("!BBHII", data, 0)
        if b0 >> 6 != RTP_VERSION:
            return RtpDrop.VERSION
        offset = RTP_HEADER_LEN + 4 * (b0 & 0x0F)
        if b0 & 0x10:
            if len(data) < offset + 4:
                return RtpDrop.EXTENSION
            words = struct.unpack_from("!H", data, offset + 2)[0]
            offset += 4 + 4 * words
        end = len(data)
        if offset > end:
            return RtpDrop.HEADER
        if b0 & 0x20:
            end -= data[-1]
            if offset > end:
                return RtpDrop.PADDING
        return cls(b1 & 0x7F, bool(b1 & 0x80), seq, ts, ssrc, data[offset:end])


def is_rtcp(data: bytes) -> bool:
    """Whether a muxed packet is RTCP (payload type byte 192..223, RFC 5761)."""
    return len(data) >= 2 and 192 <= data[1] <= 223


def sender_clocks(datagram: bytes) -> Iterator[tuple[int, int, int]]:
    """The SSRC, NTP time (64 bits, 32 of them the fraction) and RTP time of each sender report
    in a compound RTCP ``datagram`` (RFC 3550 § 6.4.1), up to its first malformed packet."""
    at = 0
    while at + 4 <= len(datagram) and datagram[at] >> 6 == RTP_VERSION:
        end = at + 4 * (int.from_bytes(datagram[at + 2 : at + 4]) + 1)
        if end > len(datagram):
            return
        if datagram[at + 1] == _RTCP_SENDER_REPORT and end - at >= 28:
            yield struct.unpack_from("!IQI", datagram, at + 4)
        at = end


# ── RTCP APP (commands over the media connection) ────────────────────────────


@dataclass(frozen=True, slots=True)
class RtcpApp:
    """An RTCP APP packet (RFC 3550 § 6.7)."""

    subtype: int
    ssrc: int
    name: bytes
    data: bytes

    def encode(self) -> bytes:
        """The packet, ``data`` zero-padded to whole words. Raises :class:`ValueError`
        for a name that is not four bytes or a subtype past five bits."""
        if len(self.name) != 4:
            raise ValueError("an RTCP APP name is four bytes")
        if not 0 <= self.subtype < 32:
            raise ValueError("an RTCP APP subtype is five bits")
        data = self.data + b"\0" * (-len(self.data) % 4)
        words = (8 + len(self.name) + len(data)) // 4 - 1
        return (
            struct.pack("!BBHI", 0x80 | self.subtype, RTCP_APP, words, self.ssrc) + self.name + data
        )

    @classmethod
    def parse(cls, packet: bytes) -> RtcpApp:
        """Parse an RTCP APP packet; ``data`` keeps its word padding. Raises
        :class:`~.exceptions.ProtocolError` for another packet type or a truncated one."""
        if len(packet) < 12 or packet[1] != RTCP_APP:
            raise ProtocolError("not an RTCP APP packet")
        b0, _, words, ssrc = struct.unpack_from("!BBHI", packet, 0)
        end = 4 * (words + 1)
        if end > len(packet):
            raise ProtocolError("RTCP APP packet truncated")
        return cls(b0 & 0x1F, ssrc, packet[8:12], packet[12:end])


# ── depacketizers ────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class AccessUnit:
    """One video frame in Annex B form (start code before every NAL unit)."""

    data: bytes
    timestamp: int
    keyframe: bool


class _Depacketizer:
    """Collects NAL units per RTP timestamp; a marker bit or a new timestamp ends
    the frame. A lost fragment drops the NAL unit it belonged to; a frame whose payloads
    pass :data:`MAX_ACCESS_UNIT` bytes is dropped, and so is a frame :meth:`lose` cuts
    (counted in :attr:`cut_frames`).

    The class constants are codec data: ``OPENERS`` are the NAL unit types only an access
    unit's first NAL unit has among those the device sends (a parameter set that leads the
    others, an access unit delimiter), ``KEY_TYPES`` the keyframe slice types."""

    OPENERS: ClassVar[frozenset[int]]
    KEY_TYPES: ClassVar[frozenset[int]]
    SINGLE: ClassVar[range]  # the types of a single NAL unit packet
    _HEADER: ClassVar[int]  # payload header bytes (the NAL unit header's size)
    _AGGREGATE: ClassVar[int]
    _FRAGMENT: ClassVar[int]
    _FU_TYPE: ClassVar[int]  # the type bits of a fragment's header

    def __init__(self) -> None:
        self._nals: list[bytes] = []
        self._timestamp: int | None = None
        self._cut = False
        self._lost: int | None = None
        self._cut_ts: int | None = None  # the RTP time of the frame lose() dropped
        self._cut_counted = False  # lose() counted the frame in progress
        self.cut_frames = 0
        """Frames dropped by a cut: the one in progress (unless it goes on from a whole NAL
        unit), and the next packet's."""
        self._fragment: bytearray | None = None
        self._next_seq: int | None = None
        self._size = 0
        self._overflow = False
        self._throttle = LogThrottle()

    def push(self, packet: RtpPacket) -> list[AccessUnit]:
        """Take one packet; returns the frames it completes (none, or one or two when a
        new timestamp ends the previous frame). A packet without a payload (padding) only
        takes its place in the sequence."""
        if not packet.payload:
            if packet.sequence == self._next_seq:
                self._next_seq = (packet.sequence + 1) & 0xFFFF
            return []
        if self._cut:
            self._cut = False
            if not self.begins_nal_unit(packet.payload):
                if packet.timestamp != self._cut_ts:
                    self.cut_frames += 1
                self._lost = packet.timestamp
            elif self._cut_counted and packet.timestamp == self._cut_ts:
                self.cut_frames -= 1  # the frame goes on, without its head
        if self._lost is not None:
            if packet.timestamp == self._lost:
                return []
            self._lost = None
        out: list[AccessUnit] = []
        if self._timestamp is not None and packet.timestamp != self._timestamp:
            out.extend(self._flush())
        if self._next_seq is not None and packet.sequence != self._next_seq:
            self._fragment = None
        self._next_seq = (packet.sequence + 1) & 0xFFFF
        self._timestamp = packet.timestamp
        self._size += len(packet.payload)
        if self._size > MAX_ACCESS_UNIT and not self._overflow:
            self._overflow = True
            self._nals, self._fragment = [], None
            if self._throttle.should_log("size"):
                _LOGGER.debug("RTC frame dropped: over %d bytes", MAX_ACCESS_UNIT)
        if not self._overflow:
            self._nals.extend(self._unpack(packet.payload))
        if packet.marker:
            out.extend(self._flush())
        return out

    def lose(self) -> None:
        """Packets were lost before the next one: drop the frame in progress, and the next
        packet's frame when that packet continues a NAL unit (its head is lost). A frame
        that goes on from a whole NAL unit is kept without its head, and not counted as cut:
        the receiver judges what is left."""
        self._cut = True
        self._cut_counted = self._timestamp is not None and not self._overflow
        if self._cut_counted:
            self.cut_frames += 1
        self._cut_ts = self._lost if self._timestamp is None else self._timestamp
        self._nals, self._timestamp, self._fragment, self._next_seq = [], None, None, None
        self._size = 0
        self._overflow = False

    @classmethod
    def opens_access_unit(cls, payload: bytes) -> bool:
        """Whether an RTP payload's first NAL unit (a single one, or the first of an
        aggregation; never a fragment) is of an ``OPENERS`` type."""
        first = cls._first_type(payload)
        return first is not None and first in cls.OPENERS

    @classmethod
    def begins_nal_unit(cls, payload: bytes) -> bool:
        """Whether an RTP payload begins a NAL unit: anything but a fragment without its
        start bit."""
        if cls._nal_type(payload) != cls._FRAGMENT:
            return True
        return len(payload) > cls._HEADER and bool(payload[cls._HEADER] & 0x80)

    @classmethod
    def reads_as_payload_header(cls, payload: bytes) -> bool:
        """Whether an RTP payload begins with a payload header this format takes: the
        forbidden bit clear, a single NAL unit (``SINGLE`` types), an aggregation or a
        fragmentation unit, and in H.265 layer 0 with a temporal id."""
        kind = cls._nal_type(payload)
        if kind is None or payload[0] & 0x80 or not cls._base_layer(payload):
            return False
        return kind in cls.SINGLE or kind in (cls._AGGREGATE, cls._FRAGMENT)

    @classmethod
    def begun_types(cls, payload: bytes) -> list[int]:
        """The types of the NAL units an RTP payload begins (none for a fragment's middle or
        end, and for a payload without a payload header of this format)."""
        if not cls.reads_as_payload_header(payload) or not cls.begins_nal_unit(payload):
            return []
        return cls._types(payload)

    @classmethod
    def _base_layer(cls, _payload: bytes) -> bool:
        return True

    @classmethod
    def carries_keyframe(cls, payload: bytes) -> bool:
        """Whether an RTP payload carries a keyframe slice, whole, aggregated or as a
        fragment."""
        return any(kind in cls.KEY_TYPES for kind in cls._types(payload))

    def _flush(self) -> list[AccessUnit]:
        nals, self._nals = self._nals, []
        ts, self._timestamp = self._timestamp, None
        self._fragment = None
        self._size = 0
        self._overflow = False
        if not nals or ts is None:
            return []
        keyframe = any(self._is_key(n) for n in nals)
        return [AccessUnit(b"".join(START_CODE + n for n in nals), ts, keyframe)]

    def _fragment_part(self, start: bool, end: bool, header: bytes, data: bytes) -> list[bytes]:
        if start:
            self._fragment = bytearray(header + data)
        elif self._fragment is not None:
            self._fragment += data
        if end and self._fragment is not None:
            nal, self._fragment = bytes(self._fragment), None
            return [nal]
        return []

    @staticmethod
    def _aggregated(payload: bytes, offset: int) -> Iterable[bytes]:
        while offset + 2 <= len(payload):
            size = struct.unpack_from("!H", payload, offset)[0]
            offset += 2
            if size == 0 or offset + size > len(payload):
                return
            yield payload[offset : offset + size]
            offset += size

    def _unpack(self, payload: bytes) -> list[bytes]:
        raise NotImplementedError

    @classmethod
    def _types(cls, payload: bytes) -> list[int]:
        """The NAL unit types a payload carries (a fragment's own type included)."""
        kind = cls._nal_type(payload)
        if kind == cls._AGGREGATE:
            nals = cls._aggregated(payload, cls._HEADER)
            return [k for nal in nals if (k := cls._nal_type(nal)) is not None]
        if kind == cls._FRAGMENT:
            return [payload[cls._HEADER] & cls._FU_TYPE] if len(payload) > cls._HEADER else []
        return [] if kind is None else [kind]

    @classmethod
    def _first_type(cls, payload: bytes) -> int | None:
        """The type of a payload's first NAL unit (an aggregation's first; a fragment's
        payload header type, which no opener has)."""
        kind = cls._nal_type(payload)
        if kind == cls._AGGREGATE:
            return next((cls._nal_type(nal) for nal in cls._aggregated(payload, cls._HEADER)), None)
        return kind

    @classmethod
    def _nal_type(cls, nal: bytes) -> int | None:
        raise NotImplementedError

    @classmethod
    def _is_key(cls, nal: bytes) -> bool:
        return cls._nal_type(nal) in cls.KEY_TYPES


class H264Depacketizer(_Depacketizer):
    """RFC 6184, packetization mode 1: single NAL units, STAP-A, FU-A."""

    STAP_A: Final = 24
    FU_A: Final = 28
    OPENERS = frozenset({7, 9})  # SPS, access unit delimiter
    KEY_TYPES = frozenset({5})  # IDR slice
    SINGLE = range(1, 24)
    _HEADER, _AGGREGATE, _FRAGMENT, _FU_TYPE = 1, STAP_A, FU_A, 0x1F

    def _unpack(self, payload: bytes) -> list[bytes]:
        if not payload:
            return []
        kind = payload[0] & 0x1F
        if kind == self.STAP_A:
            return list(self._aggregated(payload, 1))
        if kind == self.FU_A:
            if len(payload) < 2:
                return []
            fu = payload[1]
            header = bytes([(payload[0] & 0xE0) | (fu & 0x1F)])
            return self._fragment_part(bool(fu & 0x80), bool(fu & 0x40), header, payload[2:])
        return [payload]

    @classmethod
    def _nal_type(cls, nal: bytes) -> int | None:
        return nal[0] & 0x1F if nal else None


class H265Depacketizer(_Depacketizer):
    """RFC 7798 without DONL: single NAL units, aggregation packets, fragmentation
    units."""

    AP: Final = 48
    FU: Final = 49
    OPENERS = frozenset({32, 35})  # VPS, access unit delimiter
    KEY_TYPES = frozenset(range(16, 22))  # IRAP slices
    SINGLE = range(48)
    _HEADER, _AGGREGATE, _FRAGMENT, _FU_TYPE = 2, AP, FU, 0x3F

    def _unpack(self, payload: bytes) -> list[bytes]:
        if len(payload) < 2:
            return []
        kind = (payload[0] >> 1) & 0x3F
        if kind == self.AP:
            return list(self._aggregated(payload, 2))
        if kind == self.FU:
            if len(payload) < 3:
                return []
            fu = payload[2]
            header = bytes([(payload[0] & 0x81) | ((fu & 0x3F) << 1), payload[1]])
            return self._fragment_part(bool(fu & 0x80), bool(fu & 0x40), header, payload[3:])
        return [payload]

    @classmethod
    def _nal_type(cls, nal: bytes) -> int | None:
        return (nal[0] >> 1) & 0x3F if len(nal) >= 2 else None

    @classmethod
    def _base_layer(cls, payload: bytes) -> bool:
        """``nuh_layer_id`` 0 and ``nuh_temporal_id_plus1`` above 0."""
        return not payload[0] & 0x01 and not payload[1] >> 3 and bool(payload[1] & 0x07)
