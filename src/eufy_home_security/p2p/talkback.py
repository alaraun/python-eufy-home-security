"""Send AAC-LC talkback on an open P2P live stream."""

from __future__ import annotations

import asyncio
import struct
from typing import TYPE_CHECKING

from ..exceptions import CommandRejectedError, DeviceTimeoutError, ProtocolError, UnsupportedError
from .messages import CMD_START_REALTIME_MEDIA
from .session import StationSession
from .xzyh import FrameType, encode_frame

if TYPE_CHECKING:
    from .session.core import Inbound
    from .session.media_stream import MediaStream

TALKBACK_RATE = 16_000
TALKBACK_SAMPLES = 1024
_FRAME_MS = TALKBACK_SAMPLES * 1000 // TALKBACK_RATE
_START = 1005
_STOP = 1006
_MEDIA_CHANNEL = 1


def _adts(aac: bytes) -> bytes:
    length = len(aac) + 7
    if not aac or length > 0x1FFF:
        raise ValueError("Expected one AAC-LC access unit")
    return (
        bytes(
            (
                0xFF,
                0xF1,
                0x60,
                0x40 | (length >> 11),
                (length >> 3) & 0xFF,
                ((length & 7) << 5) | 0x1F,
                0xFC,
            )
        )
        + aac
    )


class Talkback:
    """Write mono AAC-LC access units at 16 kHz while the live stream stays open."""

    def __init__(self, stream: MediaStream) -> None:
        session = stream._session
        if not isinstance(session, StationSession) or stream.command != CMD_START_REALTIME_MEDIA:
            raise UnsupportedError("Talkback requires a P2P live stream")
        self._stream = stream
        self._session = session
        self._transport = session._require_transport()
        self._sequence = 0
        self._pending: set[tuple[int, int]] = set()
        self._start_sent = False
        self._ready = False

    @property
    def active(self) -> bool:
        """Whether the station accepted talkback and the live stream still exists."""
        return self._ready and not self._stream.ended

    async def _async_start(self) -> None:
        await self._command(_START)
        self._ready = True

    async def _async_stop(self) -> None:
        self._ready = False
        for key in self._pending:
            self._transport._unacked.pop(key, None)
        self._pending.clear()
        if self._start_sent:
            self._start_sent = False
            await self._command(_STOP)

    def send(self, aac: bytes) -> None:
        """Send one raw AAC-LC access unit. The caller paces at one frame per 64 ms."""
        if not self.active:
            raise UnsupportedError("The talkback stream has ended")
        adts = _adts(aac)
        audio = struct.pack(
            "<IBBHQ", len(adts), 0, 0, self._sequence & 0xFFFF, self._sequence * _FRAME_MS
        )
        subheader = bytes((2, 0, self._stream.channel, 0, 0, 0))
        frame = encode_frame(FrameType.AUDIO_FRAME, audio + adts, subheader)
        self._pending.intersection_update(self._transport._unacked)
        index = self._transport.send_drw(_MEDIA_CHANNEL, frame)
        self._pending.add((_MEDIA_CHANNEL, index))
        self._sequence += 1

    async def _command(self, command: int) -> None:
        session = self._session
        channel = self._stream.channel

        def send() -> None:
            if session._require_transport() is not self._transport:
                raise UnsupportedError("The talkback session changed")
            if command == _START and self._stream.ended:
                raise UnsupportedError("The live stream has ended")
            session._send_secure(bytes(4), frame_type=command, dev_type=channel)
            if command == _START:
                self._start_sent = True

        def match(inbound: Inbound) -> int | None:
            if (
                inbound.channel == 0
                and inbound.type == command
                and session._receipt_names(inbound, channel)
            ):
                return inbound.receipt()
            return None

        try:
            async with asyncio.timeout(6), session._op("doorbell talkback"):
                result = await session._request(send, match, timeout=4, label=f"talkback {command}")
        except TimeoutError as err:
            raise DeviceTimeoutError("The station did not confirm talkback") from err
        if not isinstance(result, int):
            raise ProtocolError("Invalid talkback command receipt")
        if result != 0:
            if command == _START:
                self._start_sent = False
            raise CommandRejectedError(command, result, "talkback")
