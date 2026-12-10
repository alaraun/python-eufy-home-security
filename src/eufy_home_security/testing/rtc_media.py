"""The media half of an RTC live call, as a device sends it: synthetic video in SRTP.

:class:`FakeRtcMediaSender` turns Annex-B access units into the datagrams a device sends on a
live call: RTP packets (single NAL units, or fragmentation units past the MTU), the
parameter sets and keyframes sealed with the call's in-frame key as the device seals them,
and SRTP under the SDP template's constant key. Feed them to
:class:`~eufy_home_security.rtc.live_media.RtcMediaReceiver`. The packetizer here is written
apart from the library's depacketizers. Synthetic content only.
"""

from __future__ import annotations

import asyncio
import contextlib
import struct
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..exceptions import CommunicationError, ProtocolError
from ..p2p.media import VideoCodec
from ..p2p.messages import decode_json_payload
from ..p2p.xzyh import HEADER_LEN, FrameType, decode_frame, encode_frame
from ..rtc.command import decrypt_command_reply, is_sealed, media_key
from ..rtc.media import PayloadType, RtcpApp, is_rtcp
from ..rtc.rtcp_channel import APP_NAME, APP_SUBTYPE, RtcpChannel
from ..rtc.sdp import SDES_INLINE_KEY
from ..rtc.srtp import SrtpContext

MEDIA_KEY: Final = b"KKKKKKKKkkkkkkkk"
"""A synthetic in-frame content key (16 ASCII bytes, as in a device's answer)."""
MEDIA_IV: Final = b"IIIIIIiiiiii"
"""A synthetic in-frame IV (12 ASCII bytes)."""
VIDEO_SSRC: Final = 0x5EC0FFEE
START_CODE: Final = b"\x00\x00\x00\x01"
START_LIVE: Final = 1003
"""The live open's command id (a 1350's ``cmd``)."""
STOP_LIVE: Final = 1004
"""The live stop's command id (a bare frame type, or a 1350's ``cmd``)."""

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


#: The device's audio SSRC its command-channel packets carry.
DEVICE_AUDIO_SSRC: Final = 0x0A0D10
#: Frames between two keyframes of the fake's video.
KEYFRAME_EVERY: Final = 10
#: The RTP clock step of one frame (90 kHz, 30 fps).
FRAME_TICKS: Final = 3000


@dataclass(eq=False)
class FakeLiveDevice:
    """The device end of a live call: answers the live open and stop on the call's
    command route (``AZWC`` RTCP APP, the command channel, sealed XZYH commands) and
    streams synthetic video between them.

    It takes a command only in the eufy app's form: a DATA frame holding an XZYH frame
    whose header byte 0x0b is 0, its body sealed under the media key ``key`` (a body-less
    command clear), and a 1350 body whose ``mChannel`` equals the header channel; a bare
    1004's body is the header channel as u32. Anything else is recorded in
    :attr:`refused` and not answered. A live open (1350 with ``cmd`` 1003) is answered
    with ``open_code`` (nothing with ``answer_open`` False: the DATA is acknowledged
    only), then video runs until a live stop (1004, or 1350 with ``cmd`` 1004), which is
    answered with 0 (nothing with ``answer_stop`` False); the next open streams again.
    Answers are clear XZYH frames of the command's type: ``int32le`` code and 128 zero
    bytes.
    """

    codec: VideoCodec = VideoCodec.H264
    key: bytes = MEDIA_KEY
    iv: bytes = MEDIA_IV
    open_code: int = 0
    answer_open: bool = True
    answer_stop: bool = True
    frame_interval: float = 0.02
    commands: list[tuple[int, int, bytes]] = field(default_factory=list)
    """Every command taken: (frame type, header channel, plaintext)."""
    refused: list[str] = field(default_factory=list)
    frames_sent: int = 0

    def __post_init__(self) -> None:
        self.opened = asyncio.Event()
        self.stopped = asyncio.Event()
        self._ice: Any = None
        self._channel: RtcpChannel | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._video: asyncio.Task[None] | None = None

    def attach(self, ice: Any) -> None:
        """Serve the device end ``ice`` of a connected live call (an
        :class:`~eufy_home_security.rtc.ice.IceAgent`)."""
        self._ice = ice
        self._channel = RtcpChannel(self._send_frame, heartbeat_interval=0)
        self._spawn(self._read())
        self._spawn(self._commands())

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
        if self._channel is not None:
            await self._channel.close()

    async def _send_frame(self, frame: bytes) -> None:
        await self._ice.send(RtcpApp(APP_SUBTYPE, DEVICE_AUDIO_SSRC, APP_NAME, frame).encode())

    async def _read(self) -> None:
        with contextlib.suppress(CommunicationError):
            while True:
                datagram = await self._ice.recv()
                if not is_rtcp(datagram):
                    continue
                try:
                    app = RtcpApp.parse(datagram)
                except ProtocolError:
                    continue
                if app.name == APP_NAME and app.subtype == APP_SUBTYPE and self._channel:
                    self._channel.feed(app.data)

    async def _commands(self) -> None:
        channel = self._channel
        while channel is not None:
            self._take(await channel.recv_data())

    def _take(self, data: bytes) -> None:
        try:
            frame = decode_frame(data)
            if frame.subheader[1] != 0:
                self.refused.append(f"command header byte 0x0b {frame.subheader[1]}, not 0")
                return
            if len(data) == HEADER_LEN:
                plain = b""
            elif not is_sealed(data):
                self.refused.append(f"a clear command {frame.type}")
                return
            else:
                plain = decrypt_command_reply(media_key(self.key), frame.payload)
        except ProtocolError as exc:
            self.refused.append(f"command not opened: {exc}")
            return
        channel = frame.subheader[2]
        if frame.type == FrameType.CMD_TRANSFER:
            obj = decode_json_payload(plain) or {}
            if obj.get("mChannel", channel) != channel:
                self.refused.append(f"1350 body channel {obj.get('mChannel')}, header {channel}")
                return
            sub = obj.get("cmd")
        elif frame.type == STOP_LIVE and len(plain) == 4:
            if struct.unpack("<I", plain)[0] != channel:
                self.refused.append(f"bare 1004 body channel, header {channel}")
                return
            sub = STOP_LIVE
        else:
            self.refused.append(f"command {frame.type} not a live command")
            return
        self.commands.append((frame.type, channel, plain))
        if sub == START_LIVE:
            self.opened.set()
            if self.answer_open:
                self._answer(frame.type, channel, self.open_code)
            if self.open_code == 0 and self._video is None:
                self._video = self._spawn(self._stream())
        elif sub == STOP_LIVE:
            if self._video is not None:
                self._video.cancel()
                self._video = None
            self.stopped.set()
            if self.answer_stop:
                self._answer(frame.type, channel, 0)
        else:
            self.refused.append(f"1350 sub-command {sub} not a live command")

    def _answer(self, frame_type: int, channel: int, code: int) -> None:
        body = struct.pack("<i", code) + bytes(128)
        frame = encode_frame(frame_type, body, bytes([1, 0, channel & 0xFF, 0, 0, 0]))
        self._spawn(self._send_data(frame))

    async def _send_data(self, frame: bytes) -> None:
        if self._channel is not None:
            with contextlib.suppress(CommunicationError):
                await self._channel.send_data(frame)

    async def _stream(self) -> None:
        sender = FakeRtcMediaSender(self.codec, key=self.key, iv=self.iv)
        number = 0
        with contextlib.suppress(CommunicationError):
            while True:
                nals = (
                    keyframe(self.codec, seed=number)
                    if number % KEYFRAME_EVERY == 0
                    else delta_frame(self.codec, seed=number)
                )
                for datagram in sender.access_unit(nals, number * FRAME_TICKS):
                    await self._ice.send(datagram)
                number += 1
                self.frames_sent = number
                await asyncio.sleep(self.frame_interval)
