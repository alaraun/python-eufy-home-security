"""The XZYH frames of one message type of an RTC data channel.

The payloads of a station's COMMAND messages form one byte stream, those of its NOTIFY
messages another: a frame may span several messages, and one message may hold several
frames, or the end of one and the start of the next. A station that cuts a long answer
into messages is read so. Declared (eufy app).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Final

from ..p2p.xzyh import Frame, StreamDecoder

#: How long the rest of a frame is waited for, in seconds; then it is dropped with
#: everything that came behind it. Declared (eufy app).
FRAME_TIMEOUT: Final = 20.0


class FrameStream:
    """Reads one message type's payloads on one connection as a stream of frames (a new
    connection takes a new one). ``on_drop`` is called with the reason once per message
    that held bytes no frame starts at, and once per unfinished frame given up. It holds
    at most one frame of :data:`~..p2p.xzyh.MAX_FRAME_LEN`."""

    def __init__(self, on_drop: Callable[[str], None]) -> None:
        self._on_drop = on_drop
        self._decoder = StreamDecoder()
        self._messages = 0
        """Payloads since the decoder was made or reset, its chunk index (it counts in 16 bit)."""
        self._since: float | None = None
        """When the unfinished frame began, on the clock of ``now``; None without one."""

    def feed(self, payload: bytes, now: float) -> list[Frame]:
        """Add one message's ``payload``, received at ``now`` (seconds, monotonic); returns
        the frames it completes, in order. A frame still unfinished
        :data:`FRAME_TIMEOUT` after it began is dropped first."""
        decoder = self._decoder
        if self._since is not None and now - self._since >= FRAME_TIMEOUT:
            decoder.reset()
            self._messages = 0
            self._since = None
            self._on_drop(f"a frame was not finished within {FRAME_TIMEOUT:g}s")
        skipped = decoder.skipped
        frames = decoder.feed(self._messages, payload)
        self._messages += 1
        lost = decoder.skipped - skipped
        if lost:
            self._on_drop(f"{lost} bytes are no XZYH frame")
        if not decoder.unfinished:
            self._since = None
        elif frames or lost or self._since is None:
            self._since = now
        return frames


__all__ = ["FRAME_TIMEOUT", "FrameStream"]
