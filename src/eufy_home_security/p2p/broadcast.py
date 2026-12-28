"""Share one camera's live stream between several viewers.

A live stream costs a station session and, on a battery camera, battery. Two browser
tabs on the same camera must therefore not open two streams: :class:`StreamBroadcast`
opens one, muxes it once, and fans the bytes out to every subscriber.

It also decides what to do when a subscriber cannot keep up. A slow reader must never
stall the camera — the station drops a stream whose frames are not acknowledged — so a
subscriber that falls behind loses data rather than holding everyone back.

A picture-size change mid-stream (a T8170 zoom from 2x to 2.5x, a go-to between presets
of different zoom) keeps the subscribers' stream by default (``on_resize="continue"``):
the video resumes at the next keyframe at the new size. The camera's opening resolution
ramp is carried the same way, so by default the stream starts at the first keyframe.
``on_resize="end"`` ends the subscribers' stream instead, optionally keeping the camera
open for ``resize_grace`` seconds so the consumer's reconnect needs no wake and no
settle; it waits for the ramp to finish (the settle window) before starting.

A video-codec change mid-stream always ends the subscribers' stream (a transport stream
declares its codec once) and keeps the camera open for at least
:data:`CODEC_CHANGE_GRACE` seconds when subscribers were attached, so the reconnect
starts at the new codec's keyframe without a new wake.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import math
import time
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime
from types import TracebackType
from typing import TYPE_CHECKING, Literal, Protocol, cast, get_args

from ..exceptions import (
    CaptureStoppedError,
    DeviceTimeoutError,
    UnsupportedError,
)
from .clip import ClipWriter, MediaClip, mux_frames
from .encoder import SETTLE_STANDALONE, SETTLE_STATION, StreamEncoder
from .media import LiveAudio, MediaFrame, MediaKind
from .talkback import _NO_AAC_LC, _OPEN_LIVE_VIEW

if TYPE_CHECKING:
    from ..devices.talkback import Talkback
    from ..rtc.talkback import RtcTalkbackSpeaker
    from .talkback import TalkbackSpeaker

_LOGGER = logging.getLogger(__name__)

__all__ = [
    "CAPTURE_QUEUE_FRAMES",
    "CAPTURE_START_TIMEOUT",
    "CODEC_CHANGE_GRACE",
    "DEFAULT_QUEUE_CHUNKS",
    "FrameStream",
    "ResizePolicy",
    "StreamBroadcast",
    "TalkbackStream",
]

#: How many muxed chunks a subscriber may fall behind before it is resynchronised.
#: A chunk is one frame, so this is a few seconds of video.
DEFAULT_QUEUE_CHUNKS = 120

#: Seconds the camera stream stays open after a codec change ended the subscribers'
#: stream (or ``resize_grace`` when longer), for their reconnect: longer than Home
#: Assistant's stream worker waits before its first restart (10 s).
CODEC_CHANGE_GRACE = 20.0

ResizePolicy = Literal["continue", "end"]
"""What a broadcast does when the picture size changes after the stream started."""


def out_size(size: tuple[int, int] | None) -> str:
    """``WxH`` for a log line."""
    return "unknown" if size is None else f"{size[0]}x{size[1]}"


class FrameStream(Protocol):
    """What a broadcast needs of a stream: iterate its frames, then close it.

    :class:`~.session.MediaStream` satisfies this. Stating it as a protocol keeps the
    broadcast testable without a station, and says plainly that nothing else about a
    stream is used but its speaker, when it offers one (:class:`TalkbackStream`), and
    ``fill_audio_gaps``, when it has that attribute set to True (a WebRTC live stream; a
    wrapper of one forwards it): gaps in its audio are then filled with silence.
    """

    def __aiter__(self) -> AsyncIterator[MediaFrame]: ...

    async def aclose(self) -> None: ...


class TalkbackStream(Protocol):
    """A stream that offers the camera's speaker: :class:`~.session.MediaStream`, a WebRTC
    live view (:class:`~..rtc.live_stream.RtcLiveStream`), or a
    wrapper that forwards these members to one. A wrapper without
    :meth:`talkback_unready_reason` offers full-duplex talkback only (its
    :attr:`talkback_ready`)."""

    @property
    def talkback_ready(self) -> bool: ...

    def talkback_unready_reason(self, talkback: Talkback) -> str | None: ...

    def async_talkback(
        self, talkback: Talkback
    ) -> AbstractAsyncContextManager[TalkbackSpeaker | RtcTalkbackSpeaker]: ...


def _speaker(stream: FrameStream | None) -> TalkbackStream | None:
    """``stream`` when it offers a speaker, else None."""
    return cast("TalkbackStream", stream) if hasattr(stream, "async_talkback") else None


def _unready_reason(stream: TalkbackStream, talkback: Talkback) -> str | None:
    reason_of = getattr(stream, "talkback_unready_reason", None)
    if reason_of is not None:
        return cast("str | None", reason_of(talkback))
    if talkback.push_to_talk:
        return "This live view offers full-duplex talkback only"
    return None if getattr(stream, "talkback_ready", False) else _NO_AAC_LC


def _fill_audio_gaps(stream: FrameStream | None) -> bool:
    """Whether ``stream`` asks for silence in its audio's gaps, not only before its audio."""
    return getattr(stream, "fill_audio_gaps", None) is True


class _Subscriber:
    """One reader's queue, and how far behind it has fallen."""

    __slots__ = ("dropped", "queue")

    def __init__(self, limit: int) -> None:
        self.queue: asyncio.Queue[bytes | None] = asyncio.Queue(maxsize=limit)
        self.dropped = 0


#: Frames a live capture may fall behind its writer before video is skipped to the next
#: keyframe (about a minute of 15 fps video with its audio).
CAPTURE_QUEUE_FRAMES = 2000
#: Seconds a live capture allows beyond its length for the camera to open and deliver.
CAPTURE_START_TIMEOUT = 30.0


class _Tap:
    """One live capture's copy of the camera's frames."""

    __slots__ = ("dropped", "need_keyframe", "queue", "started_at", "stopped")

    def __init__(self) -> None:
        self.queue: asyncio.Queue[MediaFrame | None] = asyncio.Queue(maxsize=CAPTURE_QUEUE_FRAMES)
        self.need_keyframe = False
        self.dropped = 0
        self.started_at: datetime | None = None
        """When the first keyframe reached the capture (UTC): the clip's first frame."""
        self.stopped = False
        """The capture's ``stop`` event was set: :meth:`frames` yields nothing more."""

    def stop(self) -> None:
        """End the capture at once; frames still queued are not written."""
        self.stopped = True
        self.end()

    async def stop_on(self, event: asyncio.Event) -> None:
        """:meth:`stop` once ``event`` is set."""
        await event.wait()
        self.stop()

    def offer(self, frame: MediaFrame) -> None:
        """Queue ``frame``; when full, skip video until the next keyframe."""
        is_video = frame.kind is MediaKind.VIDEO
        if is_video and self.need_keyframe and not frame.is_keyframe:
            self.dropped += 1
            return
        try:
            self.queue.put_nowait(frame)
        except asyncio.QueueFull:
            self.dropped += 1
            self.need_keyframe = self.need_keyframe or is_video
            return
        if is_video:
            self.need_keyframe = False
            if frame.is_keyframe and self.started_at is None:
                self.started_at = datetime.now(UTC)

    def end(self) -> None:
        """Tell the capture the stream is over, even with its queue full."""
        while True:
            try:
                self.queue.put_nowait(None)
                return
            except asyncio.QueueFull:
                self.queue.get_nowait()

    async def frames(self, deadline: float) -> AsyncIterator[MediaFrame]:
        """The queued frames until the stream ends or the loop clock reaches ``deadline``."""
        loop = asyncio.get_running_loop()
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                return
            try:
                async with asyncio.timeout(remaining):
                    frame = await self.queue.get()
            except TimeoutError:
                return
            if frame is None or self.stopped:
                return
            yield frame


class StreamBroadcast:
    """One muxed MPEG-TS stream, shared by any number of subscribers.

    The stream is opened by ``open_stream`` on the first subscriber and closed when the last one
    leaves, so a camera is only woken while someone is watching. A subscriber or capture that
    joins while that close (or the close at a grace's end, or :meth:`aclose`) runs starts the
    next stream, which the closing one leaves alone. A subscriber released by its stream's end
    reads that end however far behind it is, gets nothing of a later stream and does not hold
    one open. Subscribe with :meth:`subscribe`, which yields muxed TS bytes:

    ```python
    broadcast = StreamBroadcast(lambda: session.async_open_live(0))
    async for chunk in broadcast.subscribe():
        await response.write(chunk)
    ```

    Every subscriber receives :attr:`header` first — the tables and the opening keyframe
    — so one joining mid-stream can start decoding immediately instead of waiting for
    the next keyframe.

    ``on_resize`` (see :data:`ResizePolicy`): ``"continue"`` keeps the subscribers'
    stream across a picture-size change, including the camera's opening ramp, and
    starts at the first keyframe (settle 0). ``"end"`` ends it and sets
    :attr:`ended_by_resize`, and starts only once the size has held for the settle
    window (:data:`~.encoder.SETTLE_STATION` or :data:`~.encoder.SETTLE_STANDALONE`,
    by ``standalone``). An explicit ``settle`` wins in both cases. With ``"end"``,
    ``resize_grace`` > 0 keeps the camera stream open that many seconds with no
    subscriber, and a subscriber joining within it reuses the open stream. A battery
    camera stays awake for the grace time.

    A keyframe of another video codec ends the subscribers' stream under either policy
    and sets :attr:`ended_by_codec_change`; the camera stays open for
    :data:`CODEC_CHANGE_GRACE` (or ``resize_grace`` when longer) and a subscriber
    joining within it starts at that keyframe. A grace is kept only for subscribers
    attached at the change (or still awaited from an earlier one, at most two graces
    after the first change); with captures alone the camera closes when they return.

    ``fill_audio`` (with ``audio``) declares the AAC track at the start and carries
    silence until the camera's audio arrives, so a stream started before the first
    audio frame still has audio; a camera that sends none yields a silent track. On a
    WebRTC live stream the silence comes back while the camera's audio stays away.

    ``on_stream_closed`` is called with no arguments once per call of ``open_stream``,
    whichever transport the stream uses, on the event loop after that open failed or was
    cancelled or the stream it returned was closed. :attr:`running` is False by then and
    :attr:`error` says why, unless a new subscriber already started the next stream. When
    :meth:`aclose` or the last subscriber's leave stops the camera, the call has happened
    by the time that returns, also when another stop was already closing the stream. A
    subscribers' end that keeps the camera open for a reconnect does not call it. It is a
    plain callable: an awaitable it returns is not awaited (a coroutine is closed and a
    warning logged). An exception it raises is logged and does not affect the broadcast.
    """

    def __init__(
        self,
        open_stream: Callable[[], Awaitable[FrameStream]],
        *,
        audio: bool = True,
        settle: float | None = None,
        standalone: bool = False,
        queue_chunks: int = DEFAULT_QUEUE_CHUNKS,
        on_resize: ResizePolicy = "continue",
        resize_grace: float = 0.0,
        fill_audio: bool = True,
        name: str = "stream",
        on_stream_closed: Callable[[], None] | None = None,
    ) -> None:
        if on_resize not in get_args(ResizePolicy):
            msg = f"on_resize must be 'continue' or 'end', not {on_resize!r}"
            raise ValueError(msg)
        self._open_stream = open_stream
        self._audio = audio
        self._fill_audio = fill_audio
        # A followed stream carries the opening ramp and starts at once. An ending one
        # waits out the ramp, whose length is library knowledge: the two kinds ramp in
        # opposite directions. Pass ``standalone`` (``Station.is_standalone`` or
        # ``StationSession.standalone``); an explicit ``settle`` still wins.
        if settle is None:
            settle = (
                0.0
                if on_resize == "continue"
                else (SETTLE_STANDALONE if standalone else SETTLE_STATION)
            )
        self._settle: float = settle
        self._queue_chunks = max(1, queue_chunks)
        self._on_resize: ResizePolicy = on_resize
        self._resize_grace = max(0.0, resize_grace)
        self._name = name
        self._on_stream_closed: Callable[[], object] | None = on_stream_closed
        self._warned_awaitable_hook = False
        self._subscribers: set[_Subscriber] = set()
        self._released: set[_Subscriber] = set()  # told their stream ended, not yet left
        self._taps: set[_Tap] = set()
        self._stream: FrameStream | None = None
        self._encoder = self._new_encoder()
        self._pump: asyncio.Task[None] | None = None
        self._newest: object | None = None  # the last pump's token, also once it ended
        self._ending: set[asyncio.Task[None]] = set()
        self._started = asyncio.Event()
        self._error: Exception | None = None
        self._ended_by_resize = False
        self._ended_by_codec_change = False
        self._grace_until: float | None = None
        self._grace_cap = 0.0
        self._grace_handle: asyncio.TimerHandle | None = None

    # ── state ────────────────────────────────────────────────────────────────

    @property
    def subscribers(self) -> int:
        """How many readers the current stream has; one released by an end no longer counts."""
        return len(self._subscribers)

    @property
    def talkback_ready(self) -> bool:
        """Whether a subscribed live view offers a speaker (:class:`TalkbackStream`) and
        receives the AAC-LC audio full-duplex talkback needs; :meth:`talkback_unready_reason`
        decides for a descriptor (half duplex needs no live audio)."""
        stream = _speaker(self._stream)
        return bool(self._subscribers) and stream is not None and stream.talkback_ready

    @property
    def live_audio(self) -> LiveAudio | None:
        """The audio of the open camera stream (:attr:`~.session.MediaStream.live_audio`);
        None without one, before its first audio record, or for a stream that does not
        say."""
        return cast("LiveAudio | None", getattr(self._stream, "live_audio", None))

    def talkback_unready_reason(self, talkback: Talkback) -> str | None:
        """Why :meth:`async_talkback` with ``talkback`` cannot start now, or None: no
        subscribed live view, one that offers no speaker, or the stream's own reason
        (:meth:`~.session.MediaStream.talkback_unready_reason`). Sync, no I/O: poll it
        to enable a talk control."""
        stream = _speaker(self._stream)
        if stream is None or not self._subscribers:
            return _OPEN_LIVE_VIEW
        return _unready_reason(stream, talkback)

    @contextlib.asynccontextmanager
    async def async_talkback(
        self, talkback: Talkback
    ) -> AsyncIterator[TalkbackSpeaker | RtcTalkbackSpeaker]:
        """Use the current live view's speaker, guided by Station.talkback: one context
        is one talk (a press, in half duplex; see
        :meth:`~.session.StationSession.async_talkback`).

        Check Station.talkback_support first. Entering a talkback context never
        wakes a camera or opens a live view; it raises ``UnsupportedError`` with
        :meth:`talkback_unready_reason` while that names one.
        """
        stream = _speaker(self._stream)
        if stream is None or not self._subscribers:
            raise UnsupportedError(_OPEN_LIVE_VIEW)
        unready = _unready_reason(stream, talkback)
        if unready is not None:
            raise UnsupportedError(unready)
        async with stream.async_talkback(talkback) as speaker:
            yield speaker

    @property
    def running(self) -> bool:
        """Whether the camera stream is open."""
        return self._pump is not None and not self._pump.done()

    @property
    def settle(self) -> float:
        """The settle window in use, in seconds."""
        return self._settle

    @property
    def error(self) -> Exception | None:
        """Why the last stream ended, or ``None`` if it ended cleanly.

        A subscriber only ever sees its iteration end, because a failed or slow stream
        must never hang a reader. This says what happened, so a caller can tell a
        camera that could not be woken (:class:`~..exceptions.StationUnreachableError`)
        from one that simply stopped — the first is worth retrying and worth telling the
        user about, the second is not.

        Cleared when a new stream starts.
        """
        return self._error

    @property
    def ended_by_resize(self) -> bool:
        """Whether the subscribers' last stream ended at a picture-size change.

        Only with ``on_resize="end"``; :attr:`error` stays ``None`` for it. Cleared when
        a new stream starts or a subscriber joins the camera stream kept open for
        ``resize_grace``.
        """
        return self._ended_by_resize

    @property
    def ended_by_codec_change(self) -> bool:
        """Whether the subscribers' last stream ended at a video-codec change.

        Under either ``on_resize`` policy; :attr:`error` stays ``None`` for it. The camera
        stream stays open for :data:`CODEC_CHANGE_GRACE` (or ``resize_grace`` when
        longer), so a reconnect within it needs no new open. Cleared like
        :attr:`ended_by_resize`.
        """
        return self._ended_by_codec_change

    @property
    def resizes(self) -> int:
        """Picture-size changes the running stream followed (``on_resize="continue"``)."""
        return self._encoder.resizes

    @property
    def header(self) -> bytes:
        """Tables and the latest start keyframe, sent to each new subscriber.

        After a followed size change this is the keyframe at the new size.
        """
        return self._encoder.header

    @property
    def size(self) -> tuple[int, int] | None:
        """The frame size being streamed, once the stream has settled."""
        return self._encoder.size

    # ── lifecycle ────────────────────────────────────────────────────────────

    async def __aenter__(self) -> StreamBroadcast:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Stop the camera stream and release the subscribers and captures attached now.

        Waits for every stream being stopped when it is called, then once more for the
        streams another stop released during that wait, and returns: a stream stopped
        after that closes on its own, so viewers that keep leaving and rejoining cannot
        hold it. A subscriber or capture that joins while it waits starts the next stream,
        which stays open for it, as after the last leave. Cancelling the caller (a
        timeout) raises in the caller; the close goes on in the background.
        """
        self._end_grace()
        self._end_holders()
        self._release_pump()
        for _ in range(2):  # the second pass: streams another stop released meanwhile
            if self._ending:
                await asyncio.wait(set(self._ending))

    async def _close_stream(self, stream: FrameStream) -> None:
        """Close ``stream``, and forget it unless a later open has replaced it."""
        if self._stream is stream:
            self._stream = None
        with contextlib.suppress(Exception):
            await stream.aclose()

    def _finish_subscribers(self) -> None:
        """Tell every subscriber the stream is over, and detach it.

        The sentinel must arrive even when a reader's queue is full, or that reader
        waits forever on a stream that has already ended. A subscriber that is behind
        has lost data anyway, so its backlog is dropped to make room. A released
        subscriber gets nothing of a later stream (whose resync would drop the sentinel)
        and does not hold that stream open.
        """
        subscribers, self._subscribers = self._subscribers, set()
        self._released |= subscribers
        for sub in subscribers:
            try:
                sub.queue.put_nowait(None)
            except asyncio.QueueFull:
                self._drain(sub)
                with contextlib.suppress(asyncio.QueueFull):
                    sub.queue.put_nowait(None)

    # ── subscription ─────────────────────────────────────────────────────────

    async def subscribe(self) -> AsyncGenerator[bytes]:
        """Yield muxed TS bytes until the stream ends or the subscriber goes away.

        The first chunk is :attr:`header` when the stream has already started, so a late
        joiner can decode at once. Close the generator (or simply stop iterating) to
        unsubscribe; the camera is released when the last subscriber leaves.
        """
        sub = _Subscriber(self._queue_chunks)
        self._subscribers.add(sub)
        try:
            if self._grace_until is not None and self.running:
                # Joining the camera stream kept open after a resize or codec-change end.
                _LOGGER.debug("%s: a subscriber rejoined within the grace", self._name)
                self._rejoin()
            self._ensure_pump()
            header = self._encoder.header
            if header:
                yield header
            while True:
                chunk = await sub.queue.get()
                if chunk is None:
                    break
                yield chunk
        finally:
            released = sub in self._released
            self._subscribers.discard(sub)
            self._released.discard(sub)
            if sub.dropped:
                _LOGGER.debug(
                    "%s: subscriber fell behind and lost %d chunks", self._name, sub.dropped
                )
            # A released viewer waits for the close only as the last released one.
            others = self._subscribers or (released and self._released)
            if not others and not self._taps and not self._in_grace():
                # The last viewer left: stop the camera rather than keep it awake.
                await self._stop()

    @property
    def captures(self) -> int:
        """Live captures (:meth:`async_capture`) running."""
        return len(self._taps)

    async def async_capture(
        self,
        seconds: float,
        write: ClipWriter,
        *,
        start_timeout: float | None = None,
        stop: asyncio.Event | None = None,
    ) -> MediaClip:
        """Write ``seconds`` of the live stream, from its next keyframe, as one MPEG-TS clip.

        Opens the camera when nothing streams (a battery camera wakes) and holds it
        open like a subscriber until the clip is done, sharing the one camera stream
        with every viewer and other capture. The clip has its own muxer: the tables and
        a keyframe first, the camera's video (HEVC or H.264) and AAC untouched, a picture-size change
        carried at the next keyframe, its own timestamps whatever a viewer joined.
        ``seconds`` is camera time from that keyframe. ``write`` receives the bytes in
        order (see :mod:`~.clip`); a writer slower than the camera loses video to the
        next keyframe rather than stalling the stream.

        Setting ``stop`` ends the capture early at the next frame boundary (frames still
        queued for a slow writer are not written) and returns the clip with ``stopped``;
        it is ``complete``. A stop before the first keyframe raises
        :class:`~..exceptions.CaptureStoppedError`. The camera stays open while viewers
        or other captures hold it.

        A stream that ends, or stops delivering, before ``seconds`` returns what it got
        with ``ended_early``; the camera is given ``start_timeout`` (None:
        :data:`CAPTURE_START_TIMEOUT`, read at call time) beyond ``seconds``
        to deliver it all. Raises the open's error (:attr:`error`), or
        :class:`~..exceptions.DeviceTimeoutError` when no keyframe arrived, and
        ``ValueError`` for ``seconds`` that is not a positive finite number.
        """
        if not math.isfinite(seconds) or seconds <= 0:
            raise ValueError(f"seconds must be a positive number, not {seconds!r}")
        tap = _Tap()
        self._taps.add(tap)
        loop = asyncio.get_running_loop()
        watcher = None if stop is None else loop.create_task(tap.stop_on(stop))
        try:
            if self._grace_until is not None and self.running:
                self._rejoin()
            self._ensure_pump()
            extra = CAPTURE_START_TIMEOUT if start_timeout is None else start_timeout
            deadline = loop.time() + seconds + extra
            muxer, reached = await mux_frames(
                tap.frames(deadline), write, max_ms=round(seconds * 1000)
            )
        finally:
            if watcher is not None:
                watcher.cancel()
            self._taps.discard(tap)
            if not self._subscribers and not self._taps and not self._in_grace():
                await self._stop()
        if tap.dropped:
            _LOGGER.debug("%s: a capture fell behind and lost %d frames", self._name, tap.dropped)
        stopped = tap.stopped and not reached
        if not muxer.started:
            if stopped:
                raise CaptureStoppedError("the capture was stopped before its first keyframe")
            if self._error is not None:
                raise self._error
            raise DeviceTimeoutError("the live stream delivered no keyframe for the capture")
        if stopped:
            _LOGGER.debug("%s: a capture was stopped after %.1f s", self._name, muxer.duration_s)
        return muxer.clip(
            started_at=tap.started_at, ended_early=not reached and not stopped, stopped=stopped
        )

    async def _stop(self) -> None:
        """Stop the pump and the camera stream, leaving subscribers untouched.

        Waits for every pump still ending, also one another stop cancelled, so each has
        closed its stream and the close hook has run when this returns. A stream opened
        meanwhile for a new subscriber stays open.
        """
        self._release_pump()
        if self._ending:
            await asyncio.wait(set(self._ending))

    def _release_pump(self) -> None:
        """Cancel the pump and forget it, so the next join starts a new stream."""
        pump, self._pump = self._pump, None
        if pump is not None and not pump.done():
            pump.cancel()
            self._ending.add(pump)
            pump.add_done_callback(self._ending.discard)

    def _ensure_pump(self) -> None:
        """Start the camera stream if it is not already running.

        A broadcast is reusable: after the last viewer leaves and the stream closes, a
        new subscriber starts it again. That needs a **fresh encoder**, because the old
        one holds the previous stream's muxer, timestamps and header — replaying those
        to a new stream would hand a decoder continuity counters and a clock that do not
        match the frames that follow.
        """
        if self._pump is not None and not self._pump.done():
            return
        self._end_grace()
        self._encoder = self._new_encoder()
        self._started = asyncio.Event()
        self._error = None
        self._ended_by_resize = False
        self._ended_by_codec_change = False
        # The token is set before the task: an eager task's first step runs in create_task.
        self._newest = token = object()
        self._pump = asyncio.get_running_loop().create_task(self._run(token))

    def _new_encoder(
        self, *, settle: float | None = None, assume_audio: bool = False
    ) -> StreamEncoder:
        return StreamEncoder(
            audio=self._audio,
            settle=self._settle if settle is None else settle,
            follow_resize=self._on_resize == "continue",
            assume_audio=assume_audio,
            fill_audio=self._fill_audio,
            fill_audio_gaps=_fill_audio_gaps(self._stream),
        )

    # ── reconnect grace ──────────────────────────────────────────────────────

    def _in_grace(self) -> bool:
        return self._grace_until is not None and time.monotonic() < self._grace_until

    def _begin_grace(self, seconds: float) -> None:
        """Keep the camera stream open ``seconds`` for a reconnecting subscriber.

        A change while an earlier grace still waits keeps the later deadline, but never
        past the first change's deadline plus one grace: a camera that keeps changing
        with nobody back stays open at most two graces after the first change.
        """
        now = time.monotonic()
        until = now + seconds
        if self._grace_until is None:
            self._grace_cap = until + seconds
        else:
            until = min(max(until, self._grace_until), self._grace_cap)
        self._end_grace()
        self._grace_until = until
        self._grace_handle = asyncio.get_running_loop().call_later(until - now, self._grace_expired)

    def _rejoin(self) -> None:
        """A subscriber joined the camera stream kept open after an end."""
        self._end_grace()
        self._ended_by_resize = False
        self._ended_by_codec_change = False

    def _end_grace(self) -> None:
        self._grace_until = None
        handle, self._grace_handle = self._grace_handle, None
        if handle is not None:
            handle.cancel()

    def _grace_expired(self) -> None:
        self._grace_handle = None
        self._grace_until = None
        if self._subscribers or self._taps:
            return  # the last one to leave closes the camera
        _LOGGER.debug("%s: nobody rejoined within the grace; closing", self._name)
        self._release_pump()

    # ── the pump ─────────────────────────────────────────────────────────────

    async def _run(self, token: object) -> None:
        """Run one camera stream; report its close once the task has ended."""
        try:
            await self._pump_stream(token)
        finally:
            if (hook := self._on_stream_closed) is not None:
                # Runs after the task is done (``running`` False), before its awaiters resume.
                asyncio.get_running_loop().call_soon(self._stream_closed, hook)

    def _stream_closed(self, hook: Callable[[], object]) -> None:
        try:
            result = hook()
        except Exception:
            _LOGGER.exception("%s: on_stream_closed raised", self._name)
            return
        if inspect.isawaitable(result):
            if inspect.iscoroutine(result):
                result.close()
            if not self._warned_awaitable_hook:
                self._warned_awaitable_hook = True
                _LOGGER.warning(
                    "%s: on_stream_closed returned an awaitable, which is not awaited; "
                    "pass a plain callable",
                    self._name,
                )

    async def _pump_stream(self, token: object) -> None:
        """Read the camera, mux, and hand the bytes to every subscriber."""
        try:
            stream = await self._open_stream()
        except Exception as err:
            _LOGGER.debug("%s: could not open the camera stream: %s", self._name, err)
            if not self._superseded(token):
                self._error = err
                self._end_holders()
            return

        self._stream = stream
        self._encoder.fill_audio_gaps = _fill_audio_gaps(stream)  # made before the open
        try:
            async for frame in stream:
                for tap in self._taps:
                    tap.offer(frame)
                out = self._encoder.feed(frame)
                if out.resized or out.codec_changed:
                    # The subscribers' stream ends here (on_resize="end", or a new codec).
                    if not self._restart_at(frame, codec_changed=out.codec_changed):
                        break
                    continue
                if out.restarted:
                    _LOGGER.debug(
                        "%s: the camera changed resolution mid-stream; following at %s",
                        self._name,
                        out_size(self._encoder.size),
                    )
                if out.started:
                    self._started.set()
                if out.data:
                    self._publish(out.data)
        except asyncio.CancelledError:
            raise
        except Exception as err:
            _LOGGER.debug("%s: stream ended: %s", self._name, err)
            if not self._superseded(token):
                self._error = err
        finally:
            await self._close_stream(stream)
            if not self._superseded(token):
                self._end_holders()

    def _superseded(self, token: object) -> bool:
        """Whether an open started after the pump of ``token``, so :attr:`error` and the
        holders are the later one's.

        A stop releases the pump; a subscriber or capture that joins while the stopped
        pump still closes its stream starts the next one, and the ending pump must leave
        it attached, and :attr:`error` to it, also once that stream has ended.
        """
        return self._newest is not token

    def _end_holders(self) -> None:
        """Tell every subscriber and capture the stream is over."""
        self._finish_subscribers()
        self._end_taps()

    def _restart_at(self, frame: MediaFrame, *, codec_changed: bool) -> bool:
        """End the subscribers' stream at ``frame``; False when the camera closes too.

        With a grace the camera stream stays open and a fresh encoder starts at ``frame``
        (the keyframe of the new size or codec), so a reconnect needs no wake and no
        settle. The grace is armed only for subscribers present at the change or still
        awaited from an earlier one (see :meth:`_begin_grace`).
        """
        what = "video codec" if codec_changed else "resolution"
        log = _LOGGER.debug if codec_changed else _LOGGER.info
        if not self._subscribers and self._grace_until is None:
            # Nobody to reconnect (captures only): go on at ``frame`` without a grace;
            # the last capture to leave closes the camera.
            log("%s: the camera changed %s mid-stream; no viewer to restart", self._name, what)
            self._encoder = self._new_encoder(settle=0.0, assume_audio=self._encoder.has_audio)
            self._encoder.feed(frame)
            return True
        grace = max(self._resize_grace, CODEC_CHANGE_GRACE) if codec_changed else self._resize_grace
        if codec_changed:
            self._ended_by_codec_change = True
        else:
            self._ended_by_resize = True
        if grace <= 0:
            log("%s: the camera changed %s mid-stream; ending", self._name, what)
            return False
        log(
            "%s: the camera changed %s mid-stream; ending the subscribers' stream, "
            "camera kept open %.0f s",
            self._name,
            what,
            grace,
        )
        # The camera has settled already: start again at the first keyframe of the new
        # size or codec, with the audio decision carried over.
        self._encoder = self._new_encoder(settle=0.0, assume_audio=self._encoder.has_audio)
        self._begin_grace(grace)  # before the sentinels: leavers must not stop the camera
        self._finish_subscribers()
        self._encoder.feed(frame)
        return True

    def _end_taps(self) -> None:
        for tap in list(self._taps):
            tap.end()

    def _publish(self, chunk: bytes) -> None:
        """Hand one muxed chunk to every subscriber, dropping for those behind.

        A subscriber that cannot keep up must not stall the camera: the station stops
        sending when its frames are not read. A full queue is drained back to the
        header instead, so the reader resumes at a keyframe rather than mid-picture.
        """
        for sub in list(self._subscribers):
            try:
                sub.queue.put_nowait(chunk)
            except asyncio.QueueFull:
                sub.dropped += self._resync(sub)

    @staticmethod
    def _drain(sub: _Subscriber) -> int:
        """Empty a subscriber's queue; returns how many chunks were lost."""
        lost = 0
        while True:
            try:
                sub.queue.get_nowait()
            except asyncio.QueueEmpty:
                return lost
            lost += 1

    def _resync(self, sub: _Subscriber) -> int:
        """Empty a subscriber's queue and restart it at the header. Returns the loss."""
        lost = self._drain(sub)
        header = self._encoder.header
        if header:
            with contextlib.suppress(asyncio.QueueFull):
                sub.queue.put_nowait(header)
        return lost
