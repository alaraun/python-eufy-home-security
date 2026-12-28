"""The media half of an RTC live call, as a device sends it: synthetic video and audio in plain RTP.

:class:`FakeRtcMediaSender` turns Annex-B access units into the datagrams a device sends on a
live call: plain RTP packets (single NAL units, or fragmentation units past the MTU), the
parameter sets and keyframes sealed with the call's in-frame key as the device seals them, and
every video frame and audio payload ended with the trailer the client asks for in its CALL.
Feed them to :class:`~eufy_home_security.rtc.live_media.RtcMediaReceiver`. The packetizer here
is written apart from the library's depacketizers. Synthetic content only.
"""

from __future__ import annotations

import asyncio
import contextlib
import struct
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..devices.rtc_routes import RtcCommandRoute
from ..exceptions import CommunicationError, ProtocolError
from ..p2p.media import VideoCodec
from ..p2p.messages import decode_json_payload
from ..p2p.xzyh import HEADER_LEN, Frame, FrameType, decode_frame, encode_frame
from ..rtc.command import decrypt_command_reply, is_sealed, media_key
from ..rtc.data_channel import DataMsgType, KcpDataChannel
from ..rtc.live_call import STREAM_NUMBER_FIRST, STREAM_NUMBER_LAST
from ..rtc.media import PayloadType, RtcpApp, is_rtcp
from ..rtc.rtcp_channel import (
    CLIENT_APP_NAME,
    CLIENT_APP_SUBTYPE,
    STATION_APP_NAME,
    STATION_APP_SUBTYPE,
    RtcpChannel,
)
from ..rtc.sdp import SdpInfo
from .rtc import is_client_heartbeat, station_heartbeats, wrong_link_header

MEDIA_KEY: Final = b"KKKKKKKKkkkkkkkk"
"""A synthetic in-frame content key (16 ASCII bytes, as a client's CALL names one)."""
MEDIA_IV: Final = b"IIIIIIiiiiii"
"""A synthetic in-frame IV (12 ASCII bytes)."""
VIDEO_SSRC: Final = 0x5EC0FFEE
DEVICE_AUDIO_SSRC: Final = 0x0A0D10
"""The device's audio SSRC, which its command-channel packets carry too."""
START_CODE: Final = b"\x00\x00\x00\x01"
START_LIVE: Final = 1003
"""The live open's command id (a 1350's ``cmd``)."""
START_SINGLE: Final = 1000
"""The 1700 live open's sub-command (its ``commandType``)."""
STOP_LIVE: Final = 1004
"""The live stop's command id (a bare frame type, or a 1350's ``cmd``)."""
START_TALK: Final = 1001
STOP_TALK: Final = 1002
"""The 1700 talkback start and stop (their ``commandType``)."""
STREAM_HEARTBEAT: Final = bytes.fromhex("80ac0000" + "00" * 8) + b"\x02" * 8
"""The stream heartbeat a HomeBase 3 sends on a live call: plain RTP of payload type 44
with the marker bit, sequence number, timestamp and SSRC 0, eight 0x02 bytes."""
TRAILER_TIME: Final = 1_800_000_000_000
"""The time in a frame's trailer (milliseconds)."""
FIRST_SLICE: Final = 0x88
"""A slice's first byte after its NAL header when the slice begins the picture (H.264
``first_mb_in_slice`` 0, H.265 ``first_slice_segment_in_pic_flag`` 1)."""

_PARAMETER_SETS: Final = {VideoCodec.HEVC: (32, 33, 34), VideoCodec.H264: (7, 8)}
_IDR: Final = {VideoCodec.HEVC: 19, VideoCodec.H264: 5}
_PAYLOAD_TYPE: Final = {VideoCodec.HEVC: PayloadType.H265, VideoCodec.H264: PayloadType.H264}
_FEC_TYPE: Final = {
    VideoCodec.HEVC: PayloadType.RS_FEC_47,
    VideoCodec.H264: PayloadType.RS_FEC_45,
}
"""The forward error correction payload type a HomeBase 3 sends beside each codec."""


def _kind(codec: VideoCodec, nal: bytes) -> int:
    return (nal[0] >> 1) & 0x3F if codec is VideoCodec.HEVC else nal[0] & 0x1F


def hevc_nal(kind: int, body: bytes) -> bytes:
    """An H.265 NAL unit of ``kind`` (layer 0, temporal id 1) with ``body``."""
    return bytes([kind << 1, 0x01]) + body


def h264_nal(kind: int, body: bytes) -> bytes:
    """An H.264 NAL unit of ``kind`` (nal_ref_idc 3) with ``body``."""
    return bytes([0x60 | kind]) + body


def exp_golomb(*values: int) -> bytes:
    """``values`` as unsigned Exp-Golomb codes (H.264 ue(v)), then a stop bit and zero bits
    to the byte's end."""
    bits = "".join("0" * ((v + 1).bit_length() - 1) + f"{v + 1:b}" for v in values) + "1"
    bits += "0" * (-len(bits) % 8)
    return int(bits, 2).to_bytes(len(bits) // 8, "big")


def h264_sps(sps_id: int = 0, body: bytes = b"sps" + bytes(range(1, 30))) -> bytes:
    """An H.264 SPS with ``sps_id`` (profile Baseline, level 3.1) and a synthetic rest."""
    return h264_nal(7, b"\x42\x00\x1f" + exp_golomb(sps_id) + body)


def h264_pps(
    pps_id: int = 0, sps_id: int = 0, body: bytes = b"pps" + bytes(range(30, 45))
) -> bytes:
    """An H.264 PPS with ``pps_id``, referencing SPS ``sps_id``, and a synthetic rest."""
    return h264_nal(8, exp_golomb(pps_id, sps_id) + body)


def h264_idr(pps_id: int = 0, size: int = 3000, seed: int = 0) -> bytes:
    """An H.264 IDR slice of ``size`` bytes that begins the picture (``first_mb_in_slice``
    0, an I slice) and references PPS ``pps_id``."""
    header = exp_golomb(0, 7, pps_id)
    return h264_nal(5, header + bytes((seed + i) % 251 + 1 for i in range(len(header), size)))


def keyframe(codec: VideoCodec, size: int = 3000, seed: int = 0) -> list[bytes]:
    """A synthetic keyframe's NAL units: parameter sets, then an IDR slice of ``size`` bytes
    that begins the picture (its first bit after the NAL header set); H.264 ids 0."""
    if codec is VideoCodec.H264:
        return [h264_sps(), h264_pps(), h264_idr(size=size, seed=seed)]
    fill = bytes([FIRST_SLICE]) + bytes((seed + i) % 251 + 1 for i in range(1, size))
    return [
        hevc_nal(32, b"vps" + bytes(range(1, 20))),
        hevc_nal(33, b"sps" + bytes(range(20, 50))),
        hevc_nal(34, b"pps" + bytes(range(50, 60))),
        hevc_nal(19, fill),
    ]


def delta_frame(codec: VideoCodec, size: int = 800, seed: int = 0) -> list[bytes]:
    """A synthetic non-key frame: one trailing (H.265 type 1) or non-IDR (H.264 type 1) slice."""
    fill = bytes((seed * 7 + i) % 251 + 1 for i in range(size))
    return [hevc_nal(1, fill) if codec is VideoCodec.HEVC else h264_nal(1, fill)]


def aac_frame(
    seed: int = 0, *, size: int = 200, rate_index: int = 8, channels: int = 1, profile: int = 1
) -> bytes:
    """A synthetic ADTS AAC frame of ``size`` bytes, header included: ``rate_index`` 8 is
    16 kHz, ``profile`` 1 AAC-LC. Its body is filler, not decodable audio."""
    header = bytes(
        [
            0xFF,
            0xF1,
            profile << 6 | rate_index << 2 | channels >> 2,
            (channels & 3) << 6 | size >> 11,
            size >> 3 & 0xFF,
            (size & 7) << 5 | 0x1F,
            0xFC,
        ]
    )
    return header + bytes((seed + i) % 256 for i in range(size - len(header)))


def annex_b(nals: Sequence[bytes]) -> bytes:
    """``nals`` joined with 4-byte start codes."""
    return b"".join(START_CODE + nal for nal in nals)


class FakeRtcMediaSender:
    """A device's media sender on one live call: video of one codec, and audio, each on an
    SSRC and a sequence of its own."""

    def __init__(
        self,
        codec: VideoCodec,
        *,
        key: bytes | None = MEDIA_KEY,
        iv: bytes = MEDIA_IV,
        ssrc: int = VIDEO_SSRC,
        mtu: int = 1200,
        sequence: int = 1000,
        extension: bytes = b"",
        trailer_channel: int | None = 0,
        trailer_time: int | None = TRAILER_TIME,
        audio_ssrc: int = DEVICE_AUDIO_SSRC,
    ) -> None:
        """``extension``, whole 32-bit words, goes in every packet as its RTP header
        extension; empty for none. Every access unit and audio payload ends with the
        trailer ``trailer_time`` (8 bytes little-endian; None leaves it out) and
        ``trailer_channel`` (one byte), added after sealing; no trailer when the channel is
        None (a client that does not ask for one)."""
        if len(extension) % 4:
            raise ValueError("an RTP header extension is whole 32-bit words")
        self.codec = codec
        self._aead = None if key is None else AESGCM(key)
        self._iv = iv
        self._extension = (
            struct.pack("!HH", 0xBEDE, len(extension) // 4) + extension if extension else b""
        )
        self._ssrc = ssrc
        self._mtu = mtu
        self._seq = sequence & 0xFFFF
        self._audio_ssrc = audio_ssrc
        self._audio_seq = 0
        time = b"" if trailer_time is None else struct.pack("<Q", trailer_time)
        self.trailer = b"" if trailer_channel is None else time + bytes([trailer_channel])
        """What ends every access unit and audio payload."""

    def packet(self, payload_type: int, payload: bytes, timestamp: int, *, marker: bool) -> bytes:
        """One RTP datagram of ``payload`` on the video's SSRC; its sequence number
        advances."""
        datagram = self._datagram(payload_type, payload, self._seq, timestamp, marker=marker)
        self._seq = (self._seq + 1) & 0xFFFF
        return datagram

    def fec_packet(
        self,
        protected: int,
        timestamp: int,
        *,
        payload_type: int | None = None,
        data: bytes = b"\xfe" * 100,
    ) -> bytes:
        """One forward error correction datagram (``payload_type``, the codec's when None)
        for the last ``protected`` packets sent: on the video's SSRC, under the first
        protected packet's sequence number (the sequence does not advance). Its payload is
        the counts of protected and correction packets, an index and synthetic ``data``."""
        first = (self._seq - protected) & 0xFFFF
        payload = struct.pack("!HHHH", protected, 1, 0, 0) + data
        kind = _FEC_TYPE[self.codec] if payload_type is None else payload_type
        return self._datagram(kind, payload, first, timestamp, marker=False)

    def audio_packet(self, frame: bytes, timestamp: int) -> bytes:
        """One audio datagram of the AAC ``frame``, sealed whole on an encrypted call, then
        :attr:`trailer`, on ``audio_ssrc`` and the audio's own sequence. ``timestamp`` is
        on the audio's 48 kHz clock."""
        sealed = frame if self._aead is None else self._aead.encrypt(self._iv, frame, None)
        sequence, self._audio_seq = self._audio_seq, (self._audio_seq + 1) & 0xFFFF
        return self._datagram(
            PayloadType.AUDIO,
            sealed + self.trailer,
            sequence,
            timestamp,
            marker=True,
            ssrc=self._audio_ssrc,
        )

    def _datagram(
        self,
        payload_type: int,
        payload: bytes,
        sequence: int,
        timestamp: int,
        *,
        marker: bool,
        ssrc: int | None = None,
    ) -> bytes:
        header = struct.pack(
            "!BBHII",
            0x90 if self._extension else 0x80,
            payload_type | (0x80 if marker else 0),
            sequence,
            timestamp & 0xFFFFFFFF,
            self._ssrc if ssrc is None else ssrc,
        )
        return header + self._extension + payload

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
        """The datagrams of one access unit at the 90 kHz ``timestamp``, :attr:`trailer`
        behind its last NAL unit; the marker bit on the last."""
        wire = self.wire_nals(nals)
        wire[-1] += self.trailer
        payloads = [p for nal in wire for p in self._fragments(nal)]
        pt = _PAYLOAD_TYPE[self.codec]
        return [
            self.packet(pt, p, timestamp, marker=i == len(payloads) - 1)
            for i, p in enumerate(payloads)
        ]


SENDER_REPORT_NTP: Final = 0xE9000001_40000000
"""The NTP time every sender report of the fake names."""


def sender_report(rtp_time: int, packets: int, octets: int, *, ssrc: int = VIDEO_SSRC) -> bytes:
    """An RTCP sender report without report blocks (RFC 3550 section 6.4.1)."""
    counts = (rtp_time & 0xFFFFFFFF, packets & 0xFFFFFFFF, octets & 0xFFFFFFFF)
    return struct.pack("!BBHIQIII", 0x80, 200, 6, ssrc, SENDER_REPORT_NTP, *counts)


def rtcp_packets(datagram: bytes) -> list[tuple[int, int, bytes]]:
    """The packets of a compound RTCP datagram: type, count or format, and the bytes after the
    4-byte header. Raises :class:`ValueError` for one that does not parse to its last byte."""
    out = []
    at = 0
    while at < len(datagram):
        first, kind, words = struct.unpack_from("!BBH", datagram, at)
        end = at + 4 + 4 * words
        if first & 0xE0 != 0x80 or end > len(datagram):
            raise ValueError("not a compound RTCP datagram")
        out.append((kind, first & 0x1F, datagram[at + 4 : end]))
        at = end
    return out


#: Frames between two keyframes of the fake's video.
KEYFRAME_EVERY: Final = 10
#: The RTP clock step of one frame (90 kHz, 30 fps).
FRAME_TICKS: Final = 3000
#: The RTP clock step of one audio frame (48 kHz, 1024 samples at 16 kHz).
AUDIO_FRAME_TICKS: Final = 3072
#: The audio's RTP time at the video's RTP time 0.
AUDIO_RTP_BASE: Final = 0x10000
_AUDIO_TICKS_PER_FRAME: Final = FRAME_TICKS * 48_000 // 90_000


@dataclass(eq=False, slots=True)
class _DeviceCall:
    """One call the fake device serves: the route it is, the ``sdp_info`` its key and IV come
    from, and how an answer goes back on it."""

    route: RtcCommandRoute
    client: SdpInfo | None
    ice: Any
    answer: Callable[[bytes], Awaitable[object]]


@dataclass(frozen=True, slots=True)
class HeardAudio:
    """One audio packet of the client as the device opened it."""

    sequence: int
    timestamp: int
    marker: bool
    frame: bytes


@dataclass(eq=False)
class FakeLiveDevice:
    """The device end of a live call, and of the station's data call: answers the live
    open and stop on the call's command route (RTCP APP, the command channel,
    sealed XZYH commands) or as COMMAND messages on the data call's data channel
    (:meth:`attach_data`), and streams synthetic video on the live call between them, each
    frame followed by a forward error correction packet, every packet with an RTP header
    extension. With ``audio`` it sends one :func:`aac_frame` per 64 ms of the video's time
    beside it, each ``audio_copies`` times. Each video and audio frame ends with the trailer
    when the client's ``sdp_info`` asks for it (:meth:`attach`): a time (none with
    ``trailer_timed`` False) and the open's header channel (0 for a 1350 open with ``solo``,
    a station that is its own camera; ``trailer_channel`` puts another there). ``trailer``
    False leaves it out whatever the client asks.

    It takes a command only in the eufy app's form: an XZYH frame whose header byte 0x0b
    is 0, whose byte 0x0e is a stream number (10 to 251) on a 1700 live open and 0 on any
    other, its body sealed under the key of the call it came on (clear with ``sealed`` False;
    a body-less command clear), and a 1350 body (or a 1700 body's ``data``) whose
    ``mChannel`` equals the header channel; a bare 1004's body is the header channel as
    u32. With ``routes`` (live command id: 1003
    or 1000 for an open, 1004 for a stop -> the call it must ride), a command on another
    call is refused. Anything refused is recorded in :attr:`refused` and not answered. A
    live open (1350 with ``cmd`` 1003, 1700 with ``commandType`` 1000) is answered with
    ``open_code`` (nothing with ``answer_open`` False: the transport acknowledges it
    only), then video runs until a live stop (1004, or 1350 with ``cmd`` 1004), which is
    answered with 0 (nothing with ``answer_stop`` False); the next open streams again.
    Answers are clear XZYH frames of the command's type, on the call the command came on:
    ``int32le`` code and 128 zero bytes.

    A talkback start (1005 with the header channel as u32, or 1700 with ``commandType`` 1001
    and no data) is answered with ``talk_code`` (nothing with ``answer_talk`` False), its stop
    (1006, 1002) with 0; both are recorded in :attr:`talks`. The client's audio in between is
    read as the bytes on the wire say and kept in :attr:`heard`; audio outside a talk, or not
    in the eufy app's form, is recorded in :attr:`refused`.
    """

    codec: VideoCodec = VideoCodec.H264
    key: bytes | None = None
    """The media key on every call, whatever the call names; None: each call's own (the
    ``client`` handed to :meth:`attach` / :meth:`attach_data`, else :data:`MEDIA_KEY`)."""
    iv: bytes | None = None
    """The same for the in-frame IV (:data:`MEDIA_IV`)."""
    open_code: int = 0
    answer_open: bool = True
    unanswered_opens: int = 0
    """Live opens, from the first on, that get the transport's acknowledgement only: no answer
    and no video."""
    video: bool = True
    """Whether an open starts the video."""
    audio: bool = False
    """Whether sound goes with the video."""
    audio_copies: int = 1
    answer_stop: bool = True
    frame_interval: float = 0.02
    keyframe_every: int = KEYFRAME_EVERY
    """Frames between two keyframes; 0: only the first frame and one per request."""
    lose: Callable[[int, int], bool] | None = None
    """Whether packet n of frame m (both from 0) gets lost on the way."""
    heartbeat_interval: float = 0.3
    """Seconds between two stream heartbeats, sent from the connection on (0: none)."""
    sender_report_interval: float = 0.5
    """Seconds between two sender reports, on the video and, with ``audio``, on the audio,
    from the video's start on (0: none)."""
    routes: dict[int, RtcCommandRoute] | None = None
    sealed: bool = True
    trailer: bool = True
    trailer_timed: bool = True
    trailer_channel: int | None = None
    solo: bool = False
    commands: list[tuple[int, int, bytes]] = field(default_factory=list)
    """Every command taken: (frame type, header channel, plaintext)."""
    flags: list[int] = field(default_factory=list)
    """Every command taken: its header byte 0x0e."""
    taken: list[tuple[RtcCommandRoute, int]] = field(default_factory=list)
    """Every command taken: (the call it came on, its live command id)."""
    refused: list[str] = field(default_factory=list)
    frames_sent: int = 0
    audio_sent: int = 0
    """Audio frames sent (a frame's copies count once)."""
    keyframes_sent: int = 0
    rtcp: list[bytes] = field(default_factory=list)
    """Every compound RTCP packet of the client but its commands, as received."""
    keyframe_requests: list[tuple[int, int]] = field(default_factory=list)
    """Every picture loss indication: (sender SSRC, media SSRC). One for the video's SSRC
    makes the next frame a keyframe."""
    talk_code: int = 0
    answer_talk: bool = True
    talks: list[tuple[RtcCommandRoute, int, int]] = field(default_factory=list)
    """The talkback commands that came on the live call or a data call of its own: (that call,
    1005/1006 or 1001/1002, channel). One on a station's data link is in
    :attr:`~.station.FakeStation.talkback_commands`."""
    heard: list[HeardAudio] = field(default_factory=list)
    """The client's audio packets, opened."""
    data_calls: int = 0
    """Data calls attached."""
    heartbeat_every: float | None = 2.0
    """Seconds between the station's HEARTBEAT messages on a data call; None: none."""
    heartbeats: int = 0
    """The client's heartbeats on the data calls; nothing answers them."""

    def __post_init__(self) -> None:
        self.opened = asyncio.Event()
        self.stopped = asyncio.Event()
        self._live: _DeviceCall | None = None
        """The newest live call: the video goes out on it."""
        self._channels: list[RtcpChannel | KcpDataChannel] = []
        self._tasks: set[asyncio.Task[None]] = set()
        self._video: asyncio.Task[None] | None = None
        self._shown_channel: int | None = None
        """The channel the frames of the newest open end with."""
        self._trailer_asked = True
        self._keyframe_asked = False
        self.talking = False
        """Whether the speaker is open: audio is taken."""

    def _key_of(self, call: _DeviceCall) -> bytes:
        named = MEDIA_KEY if call.client is None else call.client.content_key.encode()
        return named if self.key is None else self.key

    def _iv_of(self, call: _DeviceCall) -> bytes:
        named = MEDIA_IV if call.client is None else call.client.content_iv.encode()
        return named if self.iv is None else self.iv

    def attach(self, ice: Any, client: SdpInfo | None = None) -> None:
        """Serve the device end ``ice`` of a connected live call (an
        :class:`~eufy_home_security.rtc.ice.IceAgent`). ``client`` is the client's
        ``sdp_info`` of the CALL, with the key and IV the call uses; None: one that asks for
        frame trailers, keyed :data:`MEDIA_KEY` and :data:`MEDIA_IV`."""
        self._trailer_asked = client is None or client.frame_trailer

        async def send_frame(frame: bytes) -> None:
            await ice.send(
                RtcpApp(STATION_APP_SUBTYPE, DEVICE_AUDIO_SSRC, STATION_APP_NAME, frame).encode()
            )

        channel = RtcpChannel(send_frame, heartbeat_interval=0)
        self._channels.append(channel)
        self._live = _DeviceCall(RtcCommandRoute.LIVE_CALL, client, ice, channel.send_data)
        self._spawn(self._read(ice, channel, self._live))
        self._spawn(self._commands(channel, self._live))
        if self.heartbeat_interval > 0:
            self._spawn(self._heartbeats(ice))

    def attach_data(
        self, ice: Any, client: SdpInfo | None = None, *, prefixed: bool = False
    ) -> None:
        """Serve the device end ``ice`` of a connected data call: COMMAND messages on its
        data channel. ``client`` as for :meth:`attach`."""
        channel = KcpDataChannel(ice, prefixed=prefixed)

        async def answer(frame: bytes) -> None:
            await channel.send_message(frame, msg_type=DataMsgType.COMMAND)

        self._channels.append(channel)
        self.data_calls += 1
        call = _DeviceCall(RtcCommandRoute.DATA_CALL, client, ice, answer)
        self._spawn(self._read_data(channel, call, prefixed))
        self._spawn(station_heartbeats(channel, self.heartbeat_every))

    async def _read_data(self, channel: KcpDataChannel, call: _DeviceCall, prefixed: bool) -> None:
        with contextlib.suppress(CommunicationError):
            while True:
                message = await channel.recv_message()
                if problem := wrong_link_header(message, prefixed=prefixed):
                    self.refused.append(problem)
                elif is_client_heartbeat(message):
                    self.heartbeats += 1
                elif message.msg_type == DataMsgType.COMMAND:
                    self._take(message.payload, call)

    def _spawn(self, coro: Any) -> asyncio.Task[None]:
        task = asyncio.get_running_loop().create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return task

    async def close(self) -> None:
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.wait(self._tasks)
        for channel in self._channels:
            await channel.close()

    async def _heartbeats(self, ice: Any) -> None:
        with contextlib.suppress(CommunicationError):
            while True:
                await ice.send(STREAM_HEARTBEAT)
                await asyncio.sleep(self.heartbeat_interval)

    def _take_feedback(self, datagram: bytes) -> None:
        """Take a compound RTCP packet that begins with a receiver report (RFC 3550 6.1)."""
        self.rtcp.append(datagram)
        for kind, count, body in rtcp_packets(datagram):
            if (kind, count) == (206, 1):
                sender, media = struct.unpack("!II", body)
                self.keyframe_requests.append((sender, media))
                self._keyframe_asked |= media == VIDEO_SSRC

    def _hear(self, datagram: bytes, call: _DeviceCall) -> None:
        """Take an audio packet of the client: a 12-byte RTP header (no extension, no CSRC),
        payload type 111, on its audio SSRC, then one ADTS frame sealed whole."""
        first, kind, sequence, timestamp, ssrc = struct.unpack_from("!BBHII", datagram)
        want = None if call.client is None else call.client.audio_ssrc
        if first != 0x80 or kind & 0x7F != PayloadType.AUDIO or ssrc != (want or ssrc):
            self.refused.append(f"a packet {datagram[:12].hex()} is not the client's audio")
            return
        if not self.talking:
            self.refused.append("audio outside a talk")
            return
        aead = AESGCM(media_key(self._key_of(call)))
        try:
            frame = aead.decrypt(self._iv_of(call), datagram[12:], None)
        except InvalidTag:
            self.refused.append("audio not sealed under the call's key")
            return
        self.heard.append(HeardAudio(sequence, timestamp, bool(kind & 0x80), frame))

    def _take_talk(self, frame: Frame, plain: bytes, call: _DeviceCall) -> bool:
        """Take a talkback command; False for another one."""
        channel = frame.subheader[2]
        if frame.type in (FrameType.START_TALKBACK, FrameType.STOP_TALKBACK):
            command = int(frame.type)
            if plain != struct.pack("<I", channel):
                self.refused.append(f"talkback {command} body {plain.hex()}, header {channel}")
                return True
        elif frame.type == FrameType.DOORBELL_PAYLOAD:
            command = (decode_json_payload(plain) or {}).get("commandType", 0)
            if command not in (START_TALK, STOP_TALK):
                return False
        else:
            return False
        if frame.subheader[4] != 0:
            self.refused.append(f"talkback {command} header byte 0x0e {frame.subheader[4]}")
            return True
        self.talks.append((call.route, command, channel))
        starts = command in (FrameType.START_TALKBACK, START_TALK)
        code = self.talk_code if starts else 0
        self.talking = starts and self.answer_talk and code == 0
        if self.answer_talk:
            self._answer(frame.type, channel, code, call)
        return True

    async def _read(self, ice: Any, channel: RtcpChannel, call: _DeviceCall) -> None:
        with contextlib.suppress(CommunicationError):
            while True:
                datagram = await ice.recv()
                if not is_rtcp(datagram):
                    self._hear(datagram, call)
                    continue
                try:
                    app = RtcpApp.parse(datagram)
                except ProtocolError:
                    self._take_feedback(datagram)
                    continue
                if app.name == CLIENT_APP_NAME and app.subtype == CLIENT_APP_SUBTYPE:
                    channel.feed(app.data)

    async def _commands(self, channel: RtcpChannel, call: _DeviceCall) -> None:
        while True:
            self._take(await channel.recv_data(), call)

    def _open_command(self, data: bytes, call: _DeviceCall) -> tuple[Frame, bytes] | None:
        """The XZYH frame of an inbound command and its plaintext; None (recorded in
        :attr:`refused`) for one not in the app's form."""
        try:
            frame = decode_frame(data)
            if frame.subheader[1] != 0:
                self.refused.append(f"command header byte 0x0b {frame.subheader[1]}, not 0")
                return None
            if len(data) == HEADER_LEN:
                return frame, b""
            if is_sealed(data) is not self.sealed:
                self.refused.append(
                    f"a {'clear' if self.sealed else 'sealed'} command {frame.type}"
                )
                return None
            if not self.sealed:
                return frame, frame.payload
            return frame, decrypt_command_reply(media_key(self._key_of(call)), frame.payload)
        except ProtocolError as exc:
            self.refused.append(f"command not opened: {exc}")
            return None

    def _take(self, data: bytes, call: _DeviceCall) -> None:
        opened = self._open_command(data, call)
        if opened is not None:
            self._act(*opened, call)

    def take_from_station(
        self, frame: Frame, plain: bytes, answer: Callable[[bytes], Awaitable[object]]
    ) -> None:
        """Act on a live command the station's own data link carried, opened there as
        ``plain`` (a device that is its own station); ``answer`` sends a frame back on it."""
        self._act(frame, plain, _DeviceCall(RtcCommandRoute.DATA_CALL, None, None, answer))

    def _act(self, frame: Frame, plain: bytes, call: _DeviceCall) -> None:
        route = call.route
        if self._take_talk(frame, plain, call):
            return
        channel = frame.subheader[2]
        if frame.type == FrameType.CMD_TRANSFER:
            obj = decode_json_payload(plain) or {}
            if obj.get("mChannel", channel) != channel:
                self.refused.append(f"1350 body channel {obj.get('mChannel')}, header {channel}")
                return
            sub = obj.get("cmd")
        elif frame.type == FrameType.DOORBELL_PAYLOAD:
            obj = decode_json_payload(plain) or {}
            fields = obj.get("data")
            if not isinstance(fields, dict) or fields.get("mChannel") != channel:
                self.refused.append(f"1700 body channel, header {channel}")
                return
            sub = obj.get("commandType")
        elif frame.type == STOP_LIVE and len(plain) == 4:
            if struct.unpack("<I", plain)[0] != channel:
                self.refused.append(f"bare 1004 body channel, header {channel}")
                return
            sub = STOP_LIVE
        else:
            self.refused.append(f"command {frame.type} not a live command")
            return
        flag = frame.subheader[4]
        numbered = frame.type == FrameType.DOORBELL_PAYLOAD and sub == START_SINGLE
        if not (STREAM_NUMBER_FIRST <= flag <= STREAM_NUMBER_LAST) if numbered else flag != 0:
            self.refused.append(f"command {frame.type} header byte 0x0e {flag}")
            return
        want = None if self.routes is None or not isinstance(sub, int) else self.routes.get(sub)
        if want is not None and want is not route:
            self.refused.append(f"live command {sub} on the {route.value}, not the {want.value}")
            return
        self.commands.append((frame.type, channel, plain))
        self.flags.append(flag)
        if isinstance(sub, int):
            self.taken.append((route, sub))
        if sub in (START_LIVE, START_SINGLE):
            self.opened.set()
            if self.unanswered_opens > 0:
                self.unanswered_opens -= 1
                return
            if self.answer_open:
                self._answer(frame.type, channel, self.open_code, call)
            self._shown_channel = self._frame_channel(frame.type, channel)
            streaming = self._video is not None and not self._video.done()
            if self.open_code == 0 and self.video and not streaming:
                self._video = self._spawn(self._stream())
        elif sub == STOP_LIVE:
            if self._video is not None:
                self._video.cancel()
                self._video = None
            self.stopped.set()
            if self.answer_stop:
                self._answer(frame.type, channel, 0, call)
        else:
            self.refused.append(f"sub-command {sub} not a live command")

    def _answer(self, frame_type: int, channel: int, code: int, call: _DeviceCall) -> None:
        body = struct.pack("<i", code) + bytes(128)
        frame = encode_frame(frame_type, body, bytes([1, 0, channel & 0xFF, 0, 0, 0]))

        async def send() -> None:
            with contextlib.suppress(CommunicationError):
                await call.answer(frame)

        self._spawn(send())

    def _frame_channel(self, frame_type: int, channel: int) -> int | None:
        """The channel byte that ends the frames of an open ``frame_type`` with header
        channel ``channel``; None for no trailer."""
        if not (self.trailer and self._trailer_asked):
            return None
        if self.trailer_channel is not None:
            return self.trailer_channel
        return 0 if self.solo and frame_type == FrameType.CMD_TRANSFER else channel

    def _sender(self, call: _DeviceCall, frame_channel: int | None) -> FakeRtcMediaSender:
        return FakeRtcMediaSender(
            self.codec,
            key=media_key(self._key_of(call)),
            iv=self._iv_of(call),
            extension=bytes(8),
            trailer_channel=frame_channel,
            trailer_time=TRAILER_TIME if self.trailer_timed else None,
        )

    async def _stream(self) -> None:
        live = self._live
        if live is None:
            return
        frame_channel = self._shown_channel
        sender = self._sender(live, frame_channel)
        number = 0
        packets = octets = heard = 0
        report_at = asyncio.get_running_loop().time() + self.sender_report_interval
        with contextlib.suppress(CommunicationError):
            while True:
                newest = self._live or live
                if newest is not live or self._shown_channel != frame_channel:
                    live = newest  # a newer live call: its key, its camera, a new sequence
                    frame_channel = self._shown_channel
                    sender = self._sender(live, frame_channel)
                every = self.keyframe_every
                key = number % every == 0 if every else number == 0
                key = key or self._keyframe_asked
                self._keyframe_asked = False
                self.keyframes_sent += key
                make = keyframe if key else delta_frame
                nals = make(self.codec, seed=number)
                unit = sender.access_unit(nals, number * FRAME_TICKS)
                fec = sender.fec_packet(len(unit), number * FRAME_TICKS)
                for place, datagram in enumerate([*unit, fec]):
                    packets, octets = packets + 1, octets + len(datagram) - 12
                    if self.lose is None or not self.lose(number, place):
                        await live.ice.send(datagram)
                audio_time = number * _AUDIO_TICKS_PER_FRAME
                while self.audio and heard * AUDIO_FRAME_TICKS <= audio_time:
                    sound, at = aac_frame(heard), AUDIO_RTP_BASE + heard * AUDIO_FRAME_TICKS
                    for _ in range(self.audio_copies):
                        await live.ice.send(sender.audio_packet(sound, at))
                    heard += 1
                    self.audio_sent += 1
                now = asyncio.get_running_loop().time()
                if self.sender_report_interval > 0 and now >= report_at:
                    report_at = now + self.sender_report_interval
                    await live.ice.send(sender_report(number * FRAME_TICKS, packets, octets))
                    if self.audio:
                        now_at = AUDIO_RTP_BASE + audio_time
                        report = sender_report(now_at, heard, 0, ssrc=DEVICE_AUDIO_SSRC)
                        await live.ice.send(report)
                number += 1
                self.frames_sent = number
                await asyncio.sleep(self.frame_interval)
