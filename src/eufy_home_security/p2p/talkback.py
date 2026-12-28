"""The paced speaker for an open P2P talkback session (full or half duplex)."""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING

from .._logging import LogThrottle
from ..exceptions import UnsupportedError
from .media import ADTS_HEADER_LEN, MEDIA_CLOCK_HZ, build_talkback_audio
from .talk_lease import TALK_ENDED
from .xzyh import FrameType, encode_frame

if TYPE_CHECKING:
    from ..devices.talkback import Talkback, TalkbackFormat
    from .session.media_stream import MediaStream
    from .transport import PPPPTransport

_LOGGER = logging.getLogger(__name__)
_MEDIA_CHANNEL = 1
_ENDED = TALK_ENDED
_OPEN_LIVE_VIEW = "Open the live view before starting talkback"
_NO_AAC_LC = "Open the live view with AAC-LC audio before starting talkback"
_LIVE_AAC_ELD = "The live view's audio is AAC-ELD, which this library does not send"


def drops_frame(aac: bytes, audio_format: TalkbackFormat, throttle: LogThrottle) -> bool:
    """Whether a speaker leaves out the access unit ``aac``: not empty, and its frame (ADTS
    header included) outside the format's size limits. The drop is logged."""
    size = len(aac) + ADTS_HEADER_LEN
    if aac and size > audio_format.max_frame_bytes:
        if throttle.should_log("oversize"):
            _LOGGER.debug(
                "Dropping oversized talkback frame (%d bytes with ADTS, limit %d)",
                size,
                audio_format.max_frame_bytes,
            )
        return True
    if aac and size < audio_format.min_frame_bytes:
        if throttle.should_log("undersize"):
            _LOGGER.debug(
                "Dropping undersized talkback frame (%d bytes with ADTS, minimum %d)",
                size,
                audio_format.min_frame_bytes,
            )
        return True
    return False


class TalkbackSpeaker:
    """Send raw AAC-LC access units in a descriptor's format on the current live stream."""

    def __init__(
        self,
        stream: MediaStream,
        transport: PPPPTransport,
        audio_format: TalkbackFormat,
        *,
        talkback: Talkback,
    ) -> None:
        self._stream = stream
        self._transport = transport
        self._format = audio_format
        self._talkback = talkback
        self._interval = audio_format.samples_per_frame / audio_format.sample_rate
        self._send_lock = asyncio.Lock()
        self._throttle = LogThrottle()
        self._next_frame_at: float | None = None
        self._sequence = 0
        self._closed = False
        self._end_reason = _ENDED

    @property
    def active(self) -> bool:
        """Whether the talkback context is open, within its talk limit, and its live stream
        still suits the descriptor (:meth:`~.session.MediaStream.talkback_unready_reason`)."""
        return (
            not self._closed
            and self._transport.is_open
            and self._stream.talkback_unready_reason(self._talkback) is None
        )

    @property
    def format(self) -> TalkbackFormat:
        """The encoder settings the caller uses to produce one access unit per send."""
        return self._format

    async def send(self, aac: bytes) -> None:
        """Send one raw AAC-LC access unit at the station's frame rate.

        Drop an access unit whose frame (ADTS header included) is outside the format's
        size limits. An empty access unit raises ValueError; a speaker no longer
        :attr:`active` raises ``UnsupportedError`` (the stream ended, or the talk limit
        was reached).
        """
        async with self._send_lock:
            self._check_active()
            if drops_frame(aac, self._format, self._throttle):
                return
            now = asyncio.get_running_loop().time()
            due = self._next_frame_at
            # Keep the frame clock through late wakeups. Reset when a frame is an interval late.
            if due is None or now - due >= self._interval:
                due = now
            if due > now:
                await asyncio.sleep(due - now)
            self._check_active()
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

    def close(self, reason: str = _ENDED) -> None:
        """Stop accepting frames and discard retries before the session sends stop; a
        later :meth:`send` raises ``UnsupportedError`` with ``reason``."""
        if not self._closed:
            self._end_reason = reason
        self._closed = True
        self._transport.discard_drw(self)

    def _check_active(self) -> None:
        if not self.active:
            raise UnsupportedError(self._end_reason if self._closed else _ENDED)
