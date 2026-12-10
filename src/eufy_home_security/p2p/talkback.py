"""The paced speaker for an open full-duplex P2P talkback session."""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING

from .._logging import LogThrottle
from ..exceptions import UnsupportedError
from .media import ADTS_HEADER_LEN, MEDIA_CLOCK_HZ, build_talkback_audio
from .xzyh import FrameType, encode_frame

if TYPE_CHECKING:
    from ..devices.talkback import TalkbackFormat
    from .session.media_stream import MediaStream
    from .transport import PPPPTransport

_LOGGER = logging.getLogger(__name__)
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
        self._throttle = LogThrottle()
        self._next_frame_at: float | None = None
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
        """Send one raw AAC-LC access unit at the station's frame rate.

        Drop oversized access units. An empty access unit raises ValueError.
        """
        async with self._send_lock:
            if not self.active:
                raise UnsupportedError("The talkback stream has ended")
            adts_size = len(aac) + ADTS_HEADER_LEN
            if aac and adts_size > self._format.max_frame_bytes:
                if self._throttle.should_log("oversize"):
                    _LOGGER.debug(
                        "Dropping oversized talkback frame (%d bytes with ADTS, limit %d)",
                        adts_size,
                        self._format.max_frame_bytes,
                    )
                return
            now = asyncio.get_running_loop().time()
            due = self._next_frame_at
            # Keep the frame clock through late wakeups. Reset when a frame is an interval late.
            if due is None or now - due >= self._interval:
                due = now
            if due > now:
                await asyncio.sleep(due - now)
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
            self._next_frame_at = due + self._interval
            self._sequence += 1

    def close(self) -> None:
        """Stop accepting frames and discard retries before the session sends stop."""
        self._closed = True
        self._transport.discard_drw(self)
