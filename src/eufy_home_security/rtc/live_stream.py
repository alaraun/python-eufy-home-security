"""A live view over an RTC media call, with the surface of a P2P live stream.

:class:`RtcLiveStream` reads one live call's ICE connection, hands RTCP packets to the
call's command channel and the rest to an :class:`~.live_media.RtcMediaReceiver`, sends the
client's reports and keyframe requests (:class:`~.media_feedback.MediaFeedback`), and is
iterated for :class:`~..p2p.media.MediaFrame` like
:class:`~..p2p.session.media_stream.MediaStream`: video from the first keyframe on and the
camera's AAC-LC audio between it, closed with :meth:`aclose` (or ``async with``), which
stops the call (the caller's ``stop``: the handler's live stop, then the hang-up) and closes
the connection. Iteration ends when the stream is closed or brings no video for
``idle_timeout`` after a frame; it raises :class:`~..exceptions.DeviceTimeoutError` when no
media (a packet of a media payload type, not the station's stream heartbeat) arrives within
``first_frame_timeout``, :class:`~..exceptions.ProtocolError` when media arrives but no
keyframe decodes in that time, and :class:`~..exceptions.CommunicationError` when the
connection is lost (after the frames already queued), or the error handed to
:meth:`~RtcLiveStream.abort`. A reader that lets ``queue_frames`` pile up loses video up to
the next keyframe (:attr:`dropped`) and audio (:attr:`audio_dropped`).
:meth:`~RtcLiveStream.keyframes` taps the video keyframes beside the reader (a live image of
an open view). Closing the stream logs the call's receive counts at INFO
(:meth:`~.live_media.ReceiverStats.summary`). Declared (eufy app); users report a picture
behind a HomeBase 3 (``docs/reference/hardware-verification.md``).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections import deque
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager
from types import TracebackType
from typing import TYPE_CHECKING, Final

from ..exceptions import (
    CommunicationError,
    DeviceTimeoutError,
    EufySecurityError,
    ProtocolError,
    UnsupportedError,
)
from ..p2p.media import LiveAudio, MediaFrame, MediaKind
from ..p2p.talkback import _OPEN_LIVE_VIEW
from ._tasks import cancel_and_reap, cancel_and_wait
from .ice import IceAgent, selected_pair_of
from .live_media import ReceiverStats, RtcMediaReceiver
from .media import is_rtcp
from .media_feedback import MediaFeedback

if TYPE_CHECKING:
    from ..devices.talkback import Talkback
    from .talkback import RtcTalkback, RtcTalkbackSpeaker

_LOGGER = logging.getLogger(__name__)

FIRST_FRAME_TIMEOUT: Final = 20.0
"""How long the first keyframe may take (the eufy app's wait for a live command)."""
IDLE_TIMEOUT: Final = 10.0
"""A stream without a video frame for this long after one has ended (library choice)."""
QUEUE_FRAMES: Final = 250
"""Video frames held for a slow reader before video is dropped to the next keyframe, and audio
frames (16 s) held apart from them before new ones are dropped."""
TAP_KEYFRAMES: Final = 8
"""Keyframes a :class:`KeyframeTap` holds for its reader; older ones are dropped."""


class KeyframeTap:
    """The video keyframes of an open :class:`RtcLiveStream` from the tap's start on,
    beside the stream's own reader (whose frames it leaves alone): a ``with`` block
    registers it, its end lets it go. Iteration ends when the stream closes or the tap is
    left, and raises :class:`~..exceptions.DeviceTimeoutError` when no keyframe arrives
    within ``timeout`` of each wait."""

    def __init__(self, stream: RtcLiveStream, timeout: float) -> None:
        self._stream = stream
        self._timeout = timeout
        self._frames: deque[MediaFrame] = deque(maxlen=TAP_KEYFRAMES)
        self._wake = asyncio.Event()
        self._left = False

    def put(self, frame: MediaFrame) -> None:
        self._frames.append(frame)
        self._wake.set()

    def wake(self) -> None:
        self._wake.set()

    def __enter__(self) -> KeyframeTap:
        self._stream._taps.add(self)
        return self

    def __exit__(
        self,
        _type: type[BaseException] | None,
        _value: BaseException | None,
        _tb: TracebackType | None,
    ) -> None:
        self._left = True
        self._stream._taps.discard(self)

    def __aiter__(self) -> KeyframeTap:
        return self

    async def __anext__(self) -> MediaFrame:
        deadline = asyncio.get_running_loop().time() + self._timeout
        while True:
            if self._left:
                raise StopAsyncIteration
            if self._frames:
                return self._frames.popleft()
            if self._stream.closed:
                raise StopAsyncIteration
            self._wake.clear()
            try:
                async with asyncio.timeout_at(deadline):
                    await self._wake.wait()
            except TimeoutError:
                raise DeviceTimeoutError(
                    f"no keyframe on the live call within {self._timeout:g}s"
                ) from None


class RtcLiveStream:
    """One open live view on an RTC media call (create it inside the running loop)."""

    fill_audio_gaps: Final = True
    """A :class:`~..p2p.broadcast.StreamBroadcast` fills gaps in the audio with silence: a
    consumer holds the picture for a declared track that gets no data."""

    def __init__(
        self,
        ice: IceAgent,
        receiver: RtcMediaReceiver,
        *,
        stop: Callable[[], Awaitable[None]],
        on_rtcp: Callable[[bytes], None] | None = None,
        first_frame_timeout: float = FIRST_FRAME_TIMEOUT,
        idle_timeout: float = IDLE_TIMEOUT,
        queue_frames: int = QUEUE_FRAMES,
        log_name: str = "RTC",
        channel: int | None = None,
        feedback: MediaFeedback | None = None,
    ) -> None:
        """``feedback`` sends the client's reports and keyframe requests on ``receiver``'s
        video until the stream ends, fails or is closed. ``log_name`` (the station) and
        ``channel`` (the camera's) name the call in the receive counts logged when it
        ends."""
        self._ice = ice
        self._receiver = receiver
        self._stop = stop
        self._on_rtcp = on_rtcp
        self._first_frame_timeout = first_frame_timeout
        self._idle_timeout = idle_timeout
        self._queue_frames = queue_frames
        self._frames: deque[MediaFrame] = deque()
        self._audio_queued = 0
        """How many of ``_frames`` are audio."""
        self._wake = asyncio.Event()
        self._opened_at = time.monotonic()
        self._last_frame: float | None = None
        self._log_name = log_name
        self._call_name = (
            "RTC live call" if channel is None else f"RTC live call on channel {channel}"
        )
        self._skipping = False
        self._error: EufySecurityError | None = None
        self._closed = False
        self._ended = False
        self._stopped = False
        self._aborted = False
        self.dropped = 0
        """Video frames dropped because the reader fell behind."""
        self.audio_dropped = 0
        """Audio frames dropped because the reader fell behind."""
        self._taps: set[KeyframeTap] = set()
        self._shown = asyncio.Event()
        """Set at the first video frame, or when the stream closed or failed."""
        self.talk: RtcTalkback | None = None
        """The call's speaker; None on a stream that offers none."""
        self._feedback = feedback
        loop = asyncio.get_running_loop()
        self._pump = loop.create_task(self._read())
        self._reports = None if feedback is None else loop.create_task(feedback.run())

    @property
    def closed(self) -> bool:
        """Whether the stream ended, failed or was closed; queued frames are still read."""
        return self._closed

    @property
    def ended(self) -> bool:
        """Whether the stream ended by itself (no video for ``idle_timeout``)."""
        return self._ended

    @property
    def aborted(self) -> bool:
        """Whether :meth:`abort` ended the stream before :meth:`aclose` did (its caller
        then skips the live stop)."""
        return self._aborted

    def on_connection_end(self, callback: Callable[[], None]) -> None:
        """Run ``callback`` once the call's connection is no longer read: it was lost, the
        station hung up, or the stream was closed."""
        self._pump.add_done_callback(lambda _task: callback())

    @property
    def end_frame(self) -> bool:
        """Always False: a live call sends no end frame."""
        return False

    @property
    def receive_stats(self) -> ReceiverStats:
        """What the call received so far (:class:`~.live_media.ReceiverStats`)."""
        return self._receiver.stats

    @property
    def selected_pair(self) -> tuple[str, str] | None:
        """The candidate types of the connection in use (:func:`~.ice.selected_pair_of`)."""
        return selected_pair_of(self._ice)

    @property
    def skipped(self) -> int:
        """Video frames dropped while waiting for a keyframe (before the first one, or
        after one that did not open)."""
        return self._receiver.stats.dropped_before_keyframe

    @property
    def showing(self) -> bool:
        """Whether the stream is open and received a picture."""
        return not self._closed and self._last_frame is not None

    @property
    def live_audio(self) -> LiveAudio | None:
        """The audio the call carries, as its latest packet shows it; None before one did."""
        return self._receiver.live_audio

    @property
    def talkback_ready(self) -> bool:
        """Whether a talk can start on this live view now."""
        return self.talk is not None and self.talk.unready_reason() is None

    def talkback_unready_reason(self, talkback: Talkback) -> str | None:
        """Why talkback with ``talkback`` cannot start on this live view now, or None; the same
        for either mode (:meth:`~.talkback.RtcTalkback.unready_reason`)."""
        return _OPEN_LIVE_VIEW if self.talk is None else self.talk.unready_reason()

    def async_talkback(self, talkback: Talkback) -> AbstractAsyncContextManager[RtcTalkbackSpeaker]:
        """Open the speaker on this live call for one talk
        (:meth:`~.talkback.RtcTalkback.open`)."""
        if self.talk is None:
            raise UnsupportedError(_OPEN_LIVE_VIEW)
        return self.talk.open(talkback)

    async def _read(self) -> None:
        while True:
            try:
                datagram = await self._ice.recv()
            except CommunicationError:
                if not self._closed:
                    self._fail(CommunicationError("RTC media connection lost"))
                return
            frames = self._receiver.feed(datagram)
            if is_rtcp(datagram):
                if self._feedback is not None:
                    self._feedback.rtcp(datagram)
                if self._on_rtcp is not None:
                    self._on_rtcp(datagram)
            elif self._feedback is not None:
                self._feedback.fed(frames=any(f.kind is MediaKind.VIDEO for f in frames))
            for frame in frames:
                self._queue(frame)

    def keyframes(self, timeout: float = FIRST_FRAME_TIMEOUT) -> KeyframeTap:
        """A tap on the video keyframes arriving from now on (use it as ``with``), each
        wait bounded by ``timeout``; see :class:`KeyframeTap`."""
        return KeyframeTap(self, timeout)

    async def wait_shown(self) -> None:
        """Wait for the stream's first frame (it stays queued for the reader). Raises
        :class:`~..exceptions.CommunicationError` when the stream ends before it."""
        await self._shown.wait()
        if self._last_frame is None:
            raise CommunicationError("the live call ended before its first picture")

    def opened(self) -> None:
        """The live open succeeded: the wait for the first frame starts now."""
        self._opened_at = time.monotonic()

    def _queue(self, frame: MediaFrame) -> None:
        if self._closed:
            return
        if frame.kind is MediaKind.AUDIO:
            if self._audio_queued >= self._queue_frames:
                self.audio_dropped += 1
                return
            self._audio_queued += 1
            self._frames.append(frame)
            self._wake.set()
            return
        if frame.is_keyframe:
            for tap in self._taps:
                tap.put(frame)
        if self._skipping and not frame.is_keyframe:
            self.dropped += 1
            return
        if len(self._frames) - self._audio_queued >= self._queue_frames:
            self.dropped += 1
            self._skipping = True
            return
        self._skipping = False
        self._frames.append(frame)
        self._last_frame = time.monotonic()
        self._shown.set()
        self._wake.set()

    def _fail(self, error: EufySecurityError) -> None:
        self._error = error
        self._closed = True
        self._end_reports()
        self._shown.set()
        self._wake.set()
        self._wake_taps()

    def _end_reports(self) -> None:
        if self._reports is not None:
            self._reports.cancel()

    def _wake_taps(self) -> None:
        for tap in self._taps:
            tap.wake()

    def __aiter__(self) -> RtcLiveStream:
        return self

    async def __anext__(self) -> MediaFrame:
        while True:
            if self._frames:
                frame = self._frames.popleft()
                self._audio_queued -= frame.kind is MediaKind.AUDIO
                return frame
            if self._error is not None:
                error, self._error = self._error, None
                await self.aclose()
                raise error
            if self._closed:
                raise StopAsyncIteration
            now = time.monotonic()
            if self._last_frame is None:
                remaining = self._opened_at + self._first_frame_timeout - now
            else:
                remaining = self._last_frame + self._idle_timeout - now
            if remaining <= 0:
                await self._timed_out()
                continue
            self._wake.clear()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), remaining)

    async def _timed_out(self) -> None:
        if self._last_frame is not None:
            self._ended = True
            await self.aclose()
            return
        if self._receiver.stats.media_packets:
            error: EufySecurityError = ProtocolError(
                f"RTC media arrived, but no keyframe decoded within {self._first_frame_timeout:g}s"
            )
        else:
            error = DeviceTimeoutError(f"no RTC media within {self._first_frame_timeout:g}s")
        self._fail(error)

    async def __aenter__(self) -> RtcLiveStream:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def abort(self, error: EufySecurityError) -> None:
        """End the stream with ``error``, which its reader gets next (unread frames are
        discarded; a stream that already failed keeps its own error), then close it as
        :meth:`aclose` does; a stream already closed by :meth:`aclose` only closes."""
        if not self._stopped:
            self._aborted = True
        if not self._closed:
            self._fail(error)
        await self.aclose()

    async def aclose(self) -> None:
        """Stop the call and close the connection (idempotent); unread frames are
        discarded. The stop runs while the connection is still read (its answer
        arrives there). A stop that fails is logged, not raised."""
        self._closed = True
        self._end_reports()
        self._frames.clear()
        self._audio_queued = 0
        self._shown.set()
        self._wake.set()
        self._wake_taps()
        if self._stopped:
            return
        self._stopped = True
        try:
            await self._stop()
        except EufySecurityError as err:
            _LOGGER.debug("RTC live stop failed: %s", err)
        finally:
            try:
                if self._reports is not None:
                    await cancel_and_reap(
                        [self._reports], _LOGGER, f"{self._log_name}: the RTC reports task"
                    )
                await cancel_and_wait(self._pump)
            finally:
                _LOGGER.info(
                    "%s: %s ended: %s",
                    self._log_name,
                    self._call_name,
                    self._receiver.stats.summary(),
                )
                await self._ice.close()
