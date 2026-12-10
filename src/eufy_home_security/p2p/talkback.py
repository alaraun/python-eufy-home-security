"""The paced speaker for an open full-duplex P2P talkback session."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from ..exceptions import UnsupportedError
from .media import MEDIA_CLOCK_HZ, build_talkback_audio
from .xzyh import FrameType, encode_frame

if TYPE_CHECKING:
    from ..devices.talkback import TalkbackFormat
    from .session.media_stream import MediaStream
    from .transport import PPPPTransport

_MEDIA_CHANNEL = 1


class TalkbackSpeaker:
    """Send raw AAC-LC access units using the format of the current live stream."""

    def __init__(
        self, stream: MediaStream, transport: PPPPTransport, audio_format: TalkbackFormat
    ) -> None:
        self._stream = stream
        self._transport = transport
        self._format = audio_format
        self._interval = audio_format.samples_per_frame / audio_format.sample_rate
        self._send_lock = asyncio.Lock()
        self._next_frame_at = 0.0
        self._sequence = 0
        self._closed = False

    @property
    def active(self) -> bool:
        """Whether the talkback context is open and its live stream still carries AAC-LC."""
        return not self._closed and self._stream.talkback_ready and self._transport.is_open

    @property
    def format(self) -> TalkbackFormat:
        """The encoder settings the caller uses to produce one access unit per send."""
        return self._format

    async def send(self, aac: bytes) -> None:
        """Send one raw access unit, waiting until the station is due the next frame."""
        async with self._send_lock:
            if not self.active:
                raise UnsupportedError("The talkback stream has ended")
            loop = asyncio.get_running_loop()
            remaining = self._next_frame_at - loop.time()
            if remaining > 0:
                await asyncio.sleep(remaining)
            if not self.active:
                raise UnsupportedError("The talkback stream has ended")
            audio = build_talkback_audio(
                aac,
                self._format,
                counter=self._sequence & 0xFFFF,
                timestamp_ms=int(self._sequence * self._interval * MEDIA_CLOCK_HZ) & 0xFFFFFFFF,
            )
            subheader = bytes((2, 0, self._stream.channel, 0, 0, 0))
            frame = encode_frame(FrameType.AUDIO_FRAME, audio, subheader)
            self._transport.send_drw(_MEDIA_CHANNEL, frame, owner=self)
            self._next_frame_at = loop.time() + self._interval
            self._sequence += 1

    def close(self) -> None:
        """Stop accepting frames and discard retries before the session sends stop."""
        self._closed = True
        self._transport.discard_drw(self)
