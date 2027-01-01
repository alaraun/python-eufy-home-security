"""One open camera stream of a station session (:class:`MediaStream`)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections import deque
from collections.abc import AsyncIterator, Callable, Iterator, Sequence
from contextlib import AbstractAsyncContextManager
from dataclasses import replace
from typing import TYPE_CHECKING, Protocol, Self, cast, runtime_checkable

from ..._logging import LogThrottle, Secret
from ...exceptions import (
    CommandNotAppliedError,
    CommunicationError,
    DeviceTimeoutError,
    EndToEndEncryptedError,
    EufySecurityError,
    PinProtectedKeyError,
    ProtocolError,
    UnsupportedError,
)
from ...models import E2EKeyType
from ..live_audio_log import LiveAudioLog
from ..media import (
    ANNEX_B_STARTS,
    KEYFRAME_MIN,
    KEYFRAME_RSA_LEN,
    SHAPE_HEAD_LEN,
    VIDEO_HEADER_LEN,
    LiveAudio,
    MediaDecoder,
    MediaFrame,
    MediaKind,
    MediaRecordShape,
    VideoCodec,
    VideoVariant,
    _ForeignKeyframeError,
    audio_record_label,
    drop_empty_nals,
    keyframe_layout_probe,
    live_audio_of,
    picture_codec,
    video_codec_label,
    video_header_ms,
    video_record_is_key,
    video_record_shape,
    video_variant,
)
from ..messages import CMD_START_REALTIME_MEDIA
from ..talkback import _LIVE_AAC_ELD, _NO_AAC_LC, _OPEN_LIVE_VIEW
from ..xzyh import MAX_FRAME_LEN, FrameType
from .recorder import CommandResult
from .stats import MEDIA_SHAPE_RECORDS, MediaCounters, count_capped
from .wake import WakeBackoff

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric import rsa

    from ...devices.talkback import Talkback
    from ..talkback import TalkbackSpeaker
    from .media_slot import MediaSlot
    from .recorder import Running, SessionRecorder

_LOGGER = logging.getLogger(__name__)

MEDIA_QUEUE_FRAMES = 250
"""Frames (video and audio together) held for a slow reader before new ones are dropped."""

MEDIA_PICTURE_BYTES = MAX_FRAME_LEN
"""The largest picture joined from several records; one that grows past it is dropped and
video resumes at the next keyframe. The largest keyframe measured has 402 kB."""

MEDIA_OTHER_CAMERA_FRAMES = 25
"""A live stream fails when this many frames of another camera arrive before its own."""

_HeldRecord = tuple[int, bytes, int | None, bytes | None]
"""A media record held for an end-to-end key: frame type, payload, camera, subheader."""

MEDIA_KEY_WAIT_BYTES = 32 * 1024 * 1024
"""Media bytes a recording holds while the cloud cipher key of its end-to-end encrypted
records is fetched (a station sends a short recording whole meanwhile), the frames still
queued when the fetch starts included; past it, records are dropped and video resumes at
a keyframe."""


def wrapped_key(payload: bytes) -> bytes | None:
    """The RSA-wrapped key bytes of a keyframe record, None when the body cannot hold one."""
    if len(payload) < VIDEO_HEADER_LEN:
        return None
    body = payload[VIDEO_HEADER_LEN : VIDEO_HEADER_LEN + KEYFRAME_RSA_LEN]
    data_len = int.from_bytes(payload[:4], "little")
    return body if data_len >= KEYFRAME_MIN and len(body) == KEYFRAME_RSA_LEN else None


@runtime_checkable
class LiveStream(Protocol):
    """A live view, whichever transport carries it: :class:`MediaStream` over P2P,
    :class:`~...rtc.live_stream.RtcLiveStream` over a WebRTC live call. Iterate it for
    :class:`~..media.MediaFrame` (codec named, video from a keyframe on), close it with
    :meth:`aclose` or ``async with``. ``dropped`` counts frames lost to a slow reader,
    ``skipped`` video frames dropped while waiting for a keyframe."""

    dropped: int

    @property
    def skipped(self) -> int: ...

    @property
    def closed(self) -> bool: ...

    @property
    def ended(self) -> bool: ...

    @property
    def end_frame(self) -> bool: ...

    def __aiter__(self) -> AsyncIterator[MediaFrame]: ...

    async def __anext__(self) -> MediaFrame: ...

    async def aclose(self) -> None: ...

    async def __aenter__(self) -> Self: ...

    async def __aexit__(self, *_exc: object) -> None: ...


class MediaStream:
    """One open camera stream: iterate it for :class:`~..media.MediaFrame`, close it to stop.

    Video and audio start at a keyframe, because the frames before one reference
    pictures the reader never saw. Each video frame is held until the next video record,
    as the app's player holds it: a record that does not start with a start code is the
    rest of that picture and is joined to it (a HomeBase 2 camera splits a large frame
    into several records); any other video record of the stream sends the held frame
    out. Empty NAL units are removed from the joined frame. A keyframe-flagged part joins
    a held keyframe only; after another frame it is a keyframe that did not decode. A part
    whose frame already went out (audio filled the hold) is dropped and video is skipped
    to the next keyframe, so no delivered video frame lacks a start code; so is a frame
    that grows past :data:`MEDIA_PICTURE_BYTES`. Audio arriving meanwhile is queued
    behind the held frame, and records dropped before decoding
    (another camera's, another stream's) leave it held, so a frame waits for the next
    decoded video record. When video is lost while a P-frame is held, the P-frame may
    miss its rest and is dropped with the video up to the next keyframe; a held keyframe
    is kept. A frame no video record follows is delivered when the stream ends, by the
    station's end-of-playback frame or at ``idle_timeout``, after which :attr:`ended` is
    True (:attr:`end_frame` tells which). When a slow reader lets
    :data:`MEDIA_QUEUE_FRAMES` pile up (more behind the records an end-to-end key fetch
    held, :attr:`_queue_bound`), video is dropped until the next keyframe
    (counted in :attr:`dropped`); after a keyframe that does not decode, a frame with no
    NAL unit or a part whose frame already went out, video is skipped to the next keyframe
    (counted in :attr:`skipped`), so whatever is delivered still decodes.
    The first keyframe that decodes pins the stream's wrapped key: a later keyframe
    wrapped differently belongs to another (earlier) stream and is dropped. Before that,
    a keyframe that does not decode under this stream's RSA key is dropped at DEBUG as
    another stream's; only when none decodes by ``first_frame_timeout`` is it a WARNING.

    Iteration ends when the stream is closed, when the station sends a recording's
    end-of-playback frame (``0x0402`` = 2, after the frames already queued), when a
    download's end-of-download frame (``0x0518``) came and no media followed for the
    session's drain gap, or when it stays quiet for ``idle_timeout`` after a frame (the
    fallback; the held frame and the frames already queued are delivered first). With a
    ``wait_timeout`` (a live stream) a stream quiet that long delivers its held frame and
    stays open, counted in :attr:`stalls`, until media resumes or ``idle_timeout``. It
    raises when the session is lost, when the station rejects the open, or when no
    keyframe decodes within ``first_frame_timeout``. Closing sends the stop command,
    which only a live stream has.
    """

    def __init__(
        self,
        session: StreamOwner,
        *,
        command: int,
        channel: int,
        decoder: MediaDecoder,
        stop_body: Callable[[], tuple[int, bytes]] | None,
        first_frame_timeout: float,
        idle_timeout: float,
        wait_timeout: float | None = None,
    ) -> None:
        self.command = command
        self.channel = channel
        self.dropped = 0
        """Frames discarded because the reader fell behind."""
        self.skipped = 0
        """Video frames discarded while waiting for a keyframe after one that did not
        decode, a frame with no NAL unit, a lost record or a part whose frame already went
        out (not reader lag)."""
        self.other_camera_frames = 0
        """Live frames discarded because they carried another camera's channel."""
        self.stalls = 0
        """Times the stream went quiet for ``wait_timeout`` after a frame (a live stream
        waiting for media), whether media resumed or the stream ended."""
        self._session = session
        self._decoder = decoder
        self._stop_body = stop_body
        self._first_frame_timeout = first_frame_timeout
        self._idle_timeout = idle_timeout
        self._wait_timeout = wait_timeout
        self._waiting_since: float | None = None
        """When the last record before the current wait arrived (None: not waiting)."""
        self._frames: deque[MediaFrame] = deque()
        self._wake = asyncio.Event()
        self._error: Exception | None = None
        self._closed = False
        self._kept_open = 0
        """Open :meth:`keep_open` scopes: while above 0 the session does not reclaim the
        stream."""
        self._ended = False
        self._end_frame = False
        self._opened_at = time.monotonic()
        self._last_rx: float | None = None
        """When the last media record arrived, decodable or not (liveness)."""
        self._need_keyframe = True
        self._lagging = False
        """Whether the current wait for a keyframe is the reader's lag (:attr:`dropped`)."""
        self._started = False
        self._live_audio: LiveAudio | None = None
        self._audio_log: LiveAudioLog | None = None
        """The debug log of a live view's audio; None on a recording."""
        if command == CMD_START_REALTIME_MEDIA:
            view = f"{session._log_name}: media (cmd {command} ch{channel})"
            self._audio_log = LiveAudioLog(_LOGGER, view)
        self._wrapped_key: bytes | None = None
        """The RSA-wrapped key of the first keyframe that decoded (pinned)."""
        self._foreign_keyframes = 0
        """Keyframes dropped before the first one because they did not decode for this
        stream's key."""
        self._open_index: int | None = None
        self._opening: Running | None = None
        """The open in the session's record of commands, until its first picture or its end."""
        self._open_frame_type: int | None = None
        """The frame type the open went out as (its receipt comes back as that type)."""
        self._throttle = LogThrottle()
        self._shapes: list[MediaRecordShape] = []
        """The first :data:`MEDIA_SHAPE_RECORDS` video records' shapes (diagnostics)."""
        session._media_counters.first_records = self._shapes
        self._head = b""
        self._probe = ""
        self._codec: VideoCodec | None = None
        """The codec the stream's last keyframe picture showed (:func:`~..media.picture_codec`),
        or its header named when the picture showed none and the header changed."""
        self._key_codec: VideoCodec | None = None
        """The codec the last keyframe went out as."""
        self._key_header: VideoCodec | None = None
        """The codec the last keyframe's video header named."""
        self._held: MediaFrame | None = None
        """The latest video frame, not yet queued: a continuation record may follow."""
        self._held_parts: list[bytes | bytearray] = []
        """The held frame's first record, then every later part of it in one buffer."""
        self._held_audio: list[MediaFrame] = []
        """Audio that arrived while a video frame was held, queued after it."""
        self._last_video_at: float | None = None
        """When the previous video record arrived (diagnostics)."""
        self._last_video_outcome: str | None = None
        """What the stream did with the previous video record (diagnostics)."""
        self._last_key_ms: int | None = None
        """The header time of the latest keyframe that decoded."""
        self._key_wait: list[_HeldRecord | None] | None = None
        """Records held while an end-to-end key is fetched, None where the hold overflowed
        and records were dropped (the list None: no fetch running)."""
        self._key_wait_bytes = 0
        self._e2e_failed: dict[int, EndToEndEncryptedError | CommunicationError] = {}
        """The ciphers whose key could not be had, and why: their records are dropped."""
        self._end_after_key = False
        """The station ended the recording while its key was fetched."""
        self._key_task: asyncio.Task[rsa.RSAPrivateKey] | None = None
        self._key_fetch_id = 0
        self._replaying = False
        """Held records are being decoded: they are queued whatever the queue holds."""
        self._backlog = 0
        """Frames a key-fetch replay queued that the reader may not have read yet (at most
        the queue's length at the latest read): the queue takes that many more
        (:attr:`_queue_bound`)."""

    @property
    def closed(self) -> bool:
        """Whether the stream has ended, failed or was closed; after its end or a failure,
        the frames already queued (the held last frame included) are still read."""
        return self._closed

    @property
    def ended(self) -> bool:
        """Whether the stream ended by itself: the station's end-of-playback frame or
        ``idle_timeout`` without a record. Frames read from then on were queued or held
        when it ended; a live stream has only its held last frame and the audio behind it
        then. False for a stream the client closed or that failed."""
        return self._ended

    @property
    def end_frame(self) -> bool:
        """Whether the station's end frame ended the stream: end of playback (0x0402) or
        end of download (0x0518); False when it went quiet for ``idle_timeout``, failed or
        was closed."""
        return self._end_frame

    @property
    def live_audio(self) -> LiveAudio | None:
        """The audio the stream carries, as its latest audio record shows it; None before
        one did (:func:`~..media.live_audio_of`)."""
        return self._live_audio

    @property
    def talkback_ready(self) -> bool:
        """Whether this open live stream receives AAC-LC audio, which full-duplex talkback
        needs (:meth:`talkback_unready_reason` decides for a descriptor)."""
        return self._receiving_live and self._live_audio is LiveAudio.AAC_LC

    @property
    def _receiving_live(self) -> bool:
        return self.command == CMD_START_REALTIME_MEDIA and not self.closed and self._started

    def talkback_unready_reason(self, talkback: Talkback) -> str | None:
        """Why talkback with ``talkback`` cannot start on this stream now, or None.

        Every mode needs the live view open and receiving pictures. Full duplex also needs
        AAC-LC live audio (:attr:`talkback_ready`); half duplex (``talkback.push_to_talk``)
        needs no live audio and refuses only live AAC-ELD, which the eufy app answers in
        AAC-ELD and the library does not send.
        """
        if not self._receiving_live:
            return _OPEN_LIVE_VIEW
        if not talkback.push_to_talk:
            return None if self._live_audio is LiveAudio.AAC_LC else _NO_AAC_LC
        return _LIVE_AAC_ELD if self._live_audio is LiveAudio.AAC_ELD else None

    def async_talkback(self, talkback: Talkback) -> AbstractAsyncContextManager[TalkbackSpeaker]:
        """Open the speaker on this stream's own session without opening another live view."""
        return self._session.async_talkback(self, talkback)

    def __aiter__(self) -> MediaStream:
        return self

    async def __anext__(self) -> MediaFrame:
        while True:
            if self._frames:
                frame = self._frames.popleft()
                # The backlog's extra room shrinks as the reader works through it.
                self._backlog = min(self._backlog, len(self._frames))
                return frame
            if self._error is not None:
                error, self._error = self._error, None
                raise error
            now = time.monotonic()
            if self._closed:
                raise StopAsyncIteration
            if not self._started:
                remaining = self._opened_at + self._first_frame_timeout - now
            else:
                last_rx = cast(float, self._last_rx)
                remaining = last_rx + self._idle_timeout - now
                if remaining > 0 and self._wait_timeout is not None and self._waiting_since is None:
                    wait_left = last_rx + self._wait_timeout - now
                    if wait_left <= 0:
                        self._wait_for_media(last_rx)
                        continue
                    remaining = min(remaining, wait_left)
            if remaining <= 0:
                if self._held is not None or self._waiting_since is not None:
                    # Quiet for the idle wait: nothing more can join the held frame.
                    _LOGGER.debug(
                        "media (cmd %d ch%d) quiet for %.1fs; %s",
                        self.command,
                        self.channel,
                        self._idle_timeout,
                        "delivering its last frame" if self._held is not None else "ended",
                    )
                    self._finish()
                    continue
                fetching = self._key_fetching
                opening, self._opening = self._opening, None
                await self.aclose()
                if self._started:
                    raise StopAsyncIteration
                if self._foreign_keyframes:
                    _LOGGER.warning(
                        "media (cmd %d ch%d): no keyframe decoded within %.0fs; "
                        "%d keyframe(s) not wrapped for this stream's key were dropped",
                        self.command,
                        self.channel,
                        self._first_frame_timeout,
                        self._foreign_keyframes,
                    )
                if fetching is not None:
                    timed_out: EufySecurityError = EndToEndEncryptedError(
                        f"the key of cipher {fetching} for the recording's end-to-end "
                        f"encryption was not fetched within {self._first_frame_timeout:g}s",
                        key_type=E2EKeyType.CIPHER,
                        key_id=fetching,
                    )
                elif self._last_rx is not None:
                    timed_out = ProtocolError(
                        f"media for command {self.command} arrived, but no keyframe decoded "
                        f"within {self._first_frame_timeout:.0f}s"
                    )
                else:
                    indices = [] if self._open_index is None else [self._open_index]
                    timed_out = self._session._unanswered_error(self.command, 0, indices)
                self._session._media_slot.count_failure(timed_out, self.channel)
                self._session._recorder.end(opening, timed_out)
                raise timed_out
            self._wake.clear()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), remaining)

    async def __aenter__(self) -> MediaStream:
        return self

    @contextlib.contextmanager
    def keep_open(self) -> Iterator[None]:
        """Keep the stream open while its reader does something else for a bounded time.

        Within the scope the session does not reclaim the stream as unread (:meth:`_expired`),
        so no stop goes out under a command the reader sends meanwhile. Frames past the queue's
        bound are still dropped. The reader closes the stream itself.
        """
        self._kept_open += 1
        try:
            yield
        finally:
            self._kept_open -= 1

    def _expired(self, now: float) -> bool:
        """Whether this stream should be released even though nobody is reading it.

        Two ways a stream ends up unread. Its own deadlines are evaluated in
        :meth:`__anext__`, so a stream nobody iterates never notices them — that covers
        a station that went quiet. A station that keeps sending is the other case: the
        queue fills, every frame is dropped, and the deadlines never fire because
        frames keep arriving. Both mean the slot is held for nothing. A stream inside
        :meth:`keep_open` is never expired.
        """
        if self._closed or self._kept_open:
            return False
        if len(self._frames) >= self._queue_bound and self.dropped:
            return True
        if not self._started:
            return now >= self._opened_at + self._first_frame_timeout
        return now >= cast(float, self._last_rx) + self._idle_timeout

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Stop the stream at the station and release the session (idempotent). Frames
        not read yet are discarded, also those its end left queued."""
        closing = not self._closed
        if closing:
            self._log_summary()
            self._closed = True
        self._frames.clear()
        self._held, self._held_parts = None, []
        self._held_audio = []
        self._key_wait = None
        if self._key_task is not None:
            self._key_task.cancel()
        self._wake.set()
        if closing:
            self._opened(asyncio.CancelledError())
            self._session._media_slot.detach(self)

    def _wait_for_media(self, last_rx: float) -> None:
        """Quiet for ``wait_timeout``: deliver the held frame (nothing joins it after the
        gap) and keep the stream open until ``idle_timeout``."""
        self._waiting_since = last_rx
        self.stalls += 1
        _LOGGER.debug(
            "media (cmd %d ch%d) quiet for %.1fs; waiting for media up to %.1fs more",
            self.command,
            self.channel,
            cast(float, self._wait_timeout),
            self._idle_timeout - cast(float, self._wait_timeout),
        )
        self._release_held()

    def _log_summary(self) -> None:
        """The stream's end-of-stream line, once: how long it ran, what it lost and which
        audio a live view received."""
        _LOGGER.debug(
            "%s: media (cmd %d ch%d) closed after %.1fs; %d frame(s) dropped for a slow "
            "reader, %d skipped waiting for a keyframe, %d quiet gap(s)%s",
            self._session._log_name,
            self.command,
            self.channel,
            time.monotonic() - self._opened_at,
            self.dropped,
            self.skipped,
            self.stalls,
            self._audio_summary(),
        )

    def _audio_summary(self) -> str:
        """The audio part of a live view's closing line, empty for a recording."""
        return "" if self._audio_log is None else f"; {self._audio_log.summary()}"

    def _feed(
        self,
        frame_type: int,
        payload: bytes,
        camera: int | None = None,
        subheader: bytes | None = None,
    ) -> None:
        if self._closed:
            return
        self._head = b""
        self._probe = ""
        is_video = frame_type == FrameType.VIDEO_FRAME
        now = time.monotonic()
        previous_at, previous = self._last_video_at, self._last_video_outcome
        if is_video:
            self._last_video_at = now
        outcome = self._take(frame_type, payload, camera, subheader)
        if not is_video:
            return
        self._last_video_outcome = outcome
        counters = self._session._media_counters
        rejected = outcome == "not_annex_b"
        if len(self._shapes) >= MEDIA_SHAPE_RECORDS and not rejected:
            return
        shape = video_record_shape(
            payload, subheader, outcome=outcome, head=self._head, probe=self._probe
        )
        if len(self._shapes) < MEDIA_SHAPE_RECORDS:
            self._shapes.append(shape)
        if rejected:
            since = None
            if self._last_key_ms is not None and len(payload) >= VIDEO_HEADER_LEN:
                since = video_header_ms(payload) - self._last_key_ms
            counters.keyframes_rejected += 1
            counters.rejected_keyframe = replace(
                shape,
                since_keyframe_ms=since,
                channel=self.channel,
                gap_ms=None if previous_at is None else round((now - previous_at) * 1000),
                previous_outcome=previous,
            )

    def _take(  # noqa: C901
        self,
        frame_type: int,
        payload: bytes,
        camera: int | None,
        subheader: bytes | None,
    ) -> str:
        """Queue the frame a media record carries, or drop it; returns what was done
        (:attr:`~..media.MediaRecordShape.outcome`)."""
        # Without a subheader the record's protection follows its keyframe flag.
        is_video = frame_type == FrameType.VIDEO_FRAME
        if (
            self.command == CMD_START_REALTIME_MEDIA
            and self._session.tags_live_camera
            and camera not in (None, self.channel)
        ):
            self._other_camera_frame(camera, is_video)
            return "other_camera"
        if self._audio_log is not None and frame_type == FrameType.AUDIO_FRAME:
            self._audio_log.came()
        received_at = self._last_rx = time.monotonic()
        if self._waiting_since is not None:
            _LOGGER.debug(
                "media (cmd %d ch%d) resumed after %.1fs quiet",
                self.command,
                self.channel,
                self._last_rx - self._waiting_since,
            )
            self._waiting_since = None
        if self._key_wait is not None:
            self._hold_for_key(frame_type, payload, camera, subheader)
            return "key_pending"
        variant = video_variant(subheader) if is_video and subheader else None
        if variant is VideoVariant.ECC and subheader:
            # A recording's version-9 record needs the user's PIN key, whatever was offered.
            pin = self._decoder.e2e_refusal(subheader)
            if pin is not None:
                self._refuse_video(pin, variant)
                return "undecodable"
        if variant is not None and not self._decoder.decodes(variant):
            self._undecodable_video(variant)
            return "undecodable"
        if variant is VideoVariant.E2E and subheader:
            refusal = self._decoder.e2e_refusal(subheader)
            if isinstance(refusal, PinProtectedKeyError):
                self._refuse_video(refusal, variant)
                return "undecodable"
            failed = None if refusal is None else self._e2e_failed.get(refusal.key_id)
            if failed is not None:
                self._need_keyframe = True  # the frames after it may reference it
                self._drop_held_pframe()
                self._refuse_video(failed, variant)
                return "undecodable"
            if refusal is not None:
                self._fetch_e2e_key(refusal.key_id)
                self._hold_for_key(frame_type, payload, camera, subheader)
                return "key_pending"
        # Decide what to drop before decoding: a keyframe unwrap and its copies are
        # the expensive part, and they are wasted on a frame that is thrown away.
        if len(self._frames) >= self._queue_bound and not self._replaying:
            if is_video and not self._need_keyframe:
                self._lagging = True
            if is_video:
                self._need_keyframe = True
                self._drop_held_pframe()
            if self._started:
                self.dropped += 1
                self._session._media_counters.dropped_for_reader += 1
            return "queue_full"
        is_key = is_video and video_record_is_key(payload, variant)
        # A sealed record without the keyframe flag is told only after its decrypt.
        sealed = variant in (VideoVariant.ECC, VideoVariant.E2E)
        if is_video and self._need_keyframe and not is_key and not sealed:
            self._skip_to_keyframe()
            return "waiting_keyframe"
        if not is_video and not self._started:
            return "waiting_keyframe"  # audio before the first picture: tracks out of step
        carries_key = is_key and variant in (None, VideoVariant.RSA_PREFIX)
        wrapped = wrapped_key(payload) if carries_key else None
        if wrapped is not None and self._wrapped_key not in (None, wrapped):
            # Another stream's keyframe. Dropping it leaves this stream's GOP intact,
            # so the need for a keyframe is not re-armed.
            if self._throttle.should_log("foreign-keyframe"):
                _LOGGER.debug("dropping a keyframe wrapped to another stream's key")
            return "foreign_key"
        outcome = "foreign_key"
        try:
            frame = self._decoder.decode(frame_type, payload, subheader)
            part = False
            if frame is not None and frame.kind is MediaKind.VIDEO:
                part = not frame.data.startswith(ANNEX_B_STARTS)
                if part and self._joins_held(frame):
                    return self._continue_held(frame)
                self._release_held()  # any other decoded video record ends the hold
            if part and frame is not None and frame.is_keyframe:
                outcome = "not_annex_b"
                self._head = frame.data[:SHAPE_HEAD_LEN]
                self._probe = keyframe_layout_probe(
                    self._decoder.aes_key, payload[VIDEO_HEADER_LEN:]
                )
                raise _ForeignKeyframeError("keyframe did not decrypt to Annex-B")
        except _ForeignKeyframeError as err:
            self._need_keyframe = True  # the P-frames after it would not decode
            self._lagging = False
            self._drop_held_pframe()  # nothing can join it while video waits for a keyframe
            if not self._started:
                # Nothing pinned yet: most likely a keyframe of the previous stream. A
                # stream that never decodes one is reported at the first-frame timeout.
                self._foreign_keyframes += 1
                if self._throttle.should_log("foreign-keyframe-unpinned"):
                    _LOGGER.debug(
                        "dropping a keyframe not wrapped for this stream's key "
                        "(before its first keyframe): %s",
                        err,
                    )
                return outcome
            # Past the pinned-key check, so wrapped like this stream's keyframes: corrupt.
            if self._throttle.should_log(("bad-media", frame_type)):
                _LOGGER.warning("undecodable media frame 0x%04x: %s", frame_type, err)
            return outcome
        except ProtocolError as err:
            if is_video:
                self._need_keyframe = True  # the P-frames after it would not decode
                self._lagging = False
                self._drop_held_pframe()
            if self._throttle.should_log(("bad-media", frame_type)):
                _LOGGER.warning("undecodable media frame 0x%04x: %s", frame_type, err)
            return "error"
        if frame_type == FrameType.AUDIO_FRAME:
            live = live_audio_of(subheader, payload, None if frame is None else frame.data)
            if live is not None:
                self._live_audio = live
                if self._audio_log is not None:
                    other = live is LiveAudio.OTHER
                    self._audio_log.read(
                        live,
                        delivered=frame is not None,
                        detail=audio_record_label(subheader, payload) if other else "",
                    )
        if frame is None:
            return "undecodable"
        self._head = frame.data[:SHAPE_HEAD_LEN]
        if frame.kind is MediaKind.VIDEO and self._need_keyframe and not frame.is_keyframe:
            self._skip_to_keyframe()
            return "waiting_keyframe"
        if part:
            self._drop_part()
            return "part_dropped"
        if frame.kind is MediaKind.VIDEO:
            checked = self._checked_video(frame)
            if checked is None:
                return "no_nal"
            frame = checked
        if (
            frame.kind is MediaKind.VIDEO
            and frame.codec is None
            and self._throttle.should_log("unknown-codec")
        ):
            _LOGGER.warning(
                "video header names codec %s, which the library does not know; "
                "a muxer that needs a codec assumes HEVC",
                video_codec_label(payload),
            )
        if frame.is_keyframe:
            if not self._started:
                _LOGGER.debug(
                    "first keyframe after %.1fs (cmd %d); stream AES key %s",
                    time.monotonic() - self._opened_at,
                    self.command,
                    Secret(self._decoder.aes_key),
                )
            self._need_keyframe = False
            self._lagging = False
            if not self._started:
                if self.command == CMD_START_REALTIME_MEDIA:
                    self._session._wake_backoff.failures.pop(self.channel, None)
                self._wake.set()  # the reader's deadline was the first-frame timeout
                self._opened(None)
            self._started = True
            if self._wrapped_key is None:
                self._wrapped_key = wrapped
        frame = replace(frame, received_at=received_at)
        if (
            frame.kind is MediaKind.AUDIO
            and self._held is not None
            and len(self._held_audio) < MEDIA_QUEUE_FRAMES
        ):
            self._held_audio.append(frame)  # a video record ends the hold, not audio
            return "frame"
        self._release_held()
        if frame.kind is MediaKind.VIDEO:
            self._held, self._held_parts = frame, [frame.data]
            if not frame.is_keyframe:
                return "frame"
            self._last_key_ms = frame.timestamp_ms
            return "keyframe"
        self._frames.append(frame)
        self._wake.set()
        return "frame"

    def _skip_to_keyframe(self) -> None:
        """Count a video frame dropped while the stream waits for a keyframe, as reader
        lag or as skipped after a frame that did not decode."""
        if not self._started:
            return
        counters = self._session._media_counters
        if self._lagging:
            self.dropped += 1
            counters.dropped_for_reader += 1
        else:
            self.skipped += 1
            counters.skipped_for_keyframe += 1

    def _joins_held(self, part: MediaFrame) -> bool:
        """Whether a video record that does not start with a start code is the rest of
        the held frame: one is held, no video was lost since, and a keyframe-flagged
        part follows a keyframe."""
        held = self._held
        return (
            held is not None
            and not self._need_keyframe
            and (held.is_keyframe or not part.is_keyframe)
        )

    def _continue_held(self, part: MediaFrame) -> str:
        """Join a record that does not start with a start code to the held frame: the
        rest of its picture. A picture that passes :data:`MEDIA_PICTURE_BYTES` with it is
        dropped, with the video up to the next keyframe. Returns the record's outcome."""
        counters = self._session._media_counters
        if part.is_keyframe:
            counters.keyframe_continuations += 1
        else:
            counters.pframes_without_start_code += 1
        if sum(map(len, self._held_parts)) + len(part.data) > MEDIA_PICTURE_BYTES:
            self._need_keyframe = True
            self._lagging = False
            self._drop_held()
            if self._throttle.should_log("picture-too-large"):
                _LOGGER.warning(
                    "media (cmd %d ch%d): dropping a picture of more than %d bytes; "
                    "video resumes at the next keyframe",
                    self.command,
                    self.channel,
                    MEDIA_PICTURE_BYTES,
                )
            return "part_dropped"
        if len(self._held_parts) == 1:
            self._held_parts.append(bytearray())
        self._held_parts[1] += part.data
        return "continuation"

    def _drop_held_pframe(self) -> None:
        """Drop a held P-frame when video is lost: the lost record may be its rest. A held
        keyframe is kept."""
        if self._held is not None and not self._held.is_keyframe:
            self._drop_held()

    def _drop_held(self) -> None:
        """Drop the held frame; the audio held behind it is queued."""
        self._held, self._held_parts = None, []
        self._frames.extend(self._held_audio)
        self._held_audio = []
        self._wake.set()
        self._skip_to_keyframe()

    def _drop_part(self) -> None:
        """Drop a non-keyframe record without a start code whose frame already went out,
        and skip video to the next keyframe: the frames after it reference its picture."""
        self._session._media_counters.pframes_without_start_code += 1
        self._need_keyframe = True
        self._skip_to_keyframe()
        if self._throttle.should_log("part-dropped"):
            _LOGGER.debug(
                "media (cmd %d ch%d): dropping a video record without a start code whose "
                "frame already went out",
                self.command,
                self.channel,
            )

    def _release_held(self) -> None:
        """Queue the held video frame, joined with its continuation parts and without
        empty NAL units, then the audio that arrived while it was held."""
        held = self._held
        if held is None:
            return
        self._held = None
        joined = b"".join(self._held_parts)
        self._held_parts = []
        data, empty = drop_empty_nals(joined)
        self._session._media_counters.empty_nals += empty
        if data is not held.data:
            held = replace(held, data=data)
        self._frames.append(held)
        self._frames.extend(self._held_audio)
        self._held_audio = []
        self._wake.set()

    @property
    def _queue_bound(self) -> int:
        """Frames the queue holds before records are dropped for a slow reader: the
        records a key-fetch replay queued wait ahead of :data:`MEDIA_QUEUE_FRAMES` more."""
        return MEDIA_QUEUE_FRAMES + self._backlog

    @property
    def _key_fetching(self) -> int | None:
        """The cipher whose key is being fetched (None: no fetch running)."""
        return self._key_fetch_id if self._key_task is not None else None

    @property
    def _key_pending(self) -> bool:
        """Whether records are held while an end-to-end key is fetched."""
        return self._key_wait is not None

    @property
    def _has_media(self) -> bool:
        """Whether the station's media for this stream has begun: a frame delivered, or
        records held for the key of an end-to-end encrypted recording."""
        return self._started or self._key_pending

    def _end(self) -> None:
        """The station says the recording is over: deliver what is queued, then stop."""
        if self._closed:
            return
        _LOGGER.debug(
            "media (cmd %d ch%d) ended by the station after %.1fs",
            self.command,
            self.channel,
            time.monotonic() - self._opened_at,
        )
        self._end_frame = True
        if self._key_pending:
            self._end_after_key = True  # the held records go first
            return
        self._finish()

    def _download_finished(self, settle: float) -> None:
        """The station has sent the whole download: end once no media has arrived for
        ``settle`` seconds, so frames still in flight are taken first."""
        _LOGGER.debug(
            "media (cmd %d ch%d) end-of-download frame after %.1fs; ending after %.1fs quiet",
            self.command,
            self.channel,
            time.monotonic() - self._opened_at,
            settle,
        )
        self._end_frame = True
        self._idle_timeout = min(self._idle_timeout, settle)
        self._wake.set()

    def _finish(self) -> None:
        """End the stream after the held frame and what is queued are delivered."""
        self._log_summary()
        if self._opening is not None:  # ended by the station before a picture
            self._opening.result = CommandResult.FAILED
            self._opened(None)
        self._release_held()
        self._ended = True
        self._closed = True
        self._wake.set()
        self._session._media_slot.detach(self)

    def _checked_video(self, frame: MediaFrame) -> MediaFrame | None:
        """``frame`` with the codec its picture shows; its empty NAL units are removed when
        the held frame is released. None (and video dropped to the next keyframe) when no
        NAL unit is left."""
        counters = self._session._media_counters
        data, empty = drop_empty_nals(frame.data)
        if not data:
            counters.empty_nals += empty
            counters.frames_without_nal += 1
            self._need_keyframe = True
            self._lagging = False
            if self._throttle.should_log("no-nal"):
                _LOGGER.debug(
                    "media (cmd %d ch%d): dropping a video frame with no NAL unit",
                    self.command,
                    self.channel,
                )
            return None
        if frame.is_keyframe:
            shown = picture_codec(data)
            if shown is not None and shown is not frame.codec:
                header = frame.codec.value if frame.codec is not None else "unknown"
                count_capped(counters.codec_overrides, f"{header}->{shown.value}")
                if self._throttle.should_log(("codec-override", shown)):
                    _LOGGER.debug(
                        "media (cmd %d ch%d): the video header names %s, the picture is %s; "
                        "muxing as %s",
                        self.command,
                        self.channel,
                        header,
                        shown.value,
                        shown.value,
                    )
            if shown is not None:
                self._codec = shown
                counters.codecs_by_channel[self.channel] = shown
            elif self._header_changed(frame):
                self._codec = frame.codec
            codec = self._codec or frame.codec
            previous = self._key_codec
            if codec is not None and previous is not None and codec is not previous:
                count_capped(counters.codec_changes, f"{previous.value}->{codec.value}")
                if self._throttle.should_log(("codec-change", codec)):
                    _LOGGER.debug(
                        "media (cmd %d ch%d): the video codec changed %s -> %s at %dx%d",
                        self.command,
                        self.channel,
                        previous.value,
                        codec.value,
                        frame.width,
                        frame.height,
                    )
            self._key_codec, self._key_header = codec, frame.codec
        elif self._header_changed(frame):
            # The next codec's frame, which its own picture cannot tell before that
            # codec's keyframe.
            codec = frame.codec
        else:
            codec = self._codec or frame.codec
        if codec is frame.codec:
            return frame
        return replace(frame, codec=codec)

    def _header_changed(self, frame: MediaFrame) -> bool:
        """Whether ``frame``'s header names another codec than the last keyframe's did."""
        return frame.codec is not None and self._key_header not in (None, frame.codec)

    def _undecodable_video(self, variant: VideoVariant) -> None:
        """Fail a stream whose video arrives in a protection its key does not decode;
        after its first keyframe, drop such records."""
        if variant is VideoVariant.E2E:
            reason = "which the app plays only from a recording"
        else:
            reason = (
                f"which a stream opened with an {self._decoder.key_type.value.upper()} key "
                "does not decode"
            )
        self._refuse_video(
            UnsupportedError(f"the station sends {variant.value} video, {reason}"), variant
        )

    def _refuse_video(
        self, error: UnsupportedError | CommunicationError, variant: VideoVariant
    ) -> None:
        """Fail the stream with ``error`` before its first keyframe; after it, drop the
        record (logged once per variant)."""
        if self._started:
            if self._throttle.should_log(("undecodable-video", variant)):
                _LOGGER.warning("dropping %s video records: %s", variant, error)
            return
        self._fail(error)
        self._session._media_slot.detach(self)

    def _hold_for_key(
        self, frame_type: int, payload: bytes, camera: int | None, subheader: bytes | None
    ) -> None:
        """Keep a record until the end-to-end key arrives; past
        :data:`MEDIA_KEY_WAIT_BYTES` (the frames queued when the fetch started included),
        drop it and every later one until the key arrives, then resume video at a keyframe."""
        held = self._key_wait
        if held is None or (held and held[-1] is None):
            return
        if self._key_wait_bytes + len(payload) > MEDIA_KEY_WAIT_BYTES:
            held.append(None)
            return
        self._key_wait_bytes += len(payload)
        held.append((frame_type, payload, camera, subheader))

    def _records_lost(self) -> None:
        """The hold dropped records here: while another key is fetched hold nothing more,
        else resume video at a keyframe."""
        if self._key_wait is not None:
            self._key_wait.append(None)
            return
        self._need_keyframe = True
        self._drop_held_pframe()

    def _fetch_e2e_key(self, key_id: int) -> None:
        """Fetch the cloud cipher ``key_id`` for the recording's end-to-end encrypted
        records, holding records until it arrives (:meth:`_key_fetched`)."""
        _LOGGER.debug(
            "%s: media (cmd %d ch%d) is end-to-end encrypted under cipher %d; fetching its key",
            self._session._log_name,
            self.command,
            self.channel,
            key_id,
        )
        # The frames still queued count against the cap: holds cannot stack up unread.
        self._key_wait = []
        self._key_wait_bytes = sum(len(frame.data) for frame in self._frames)
        self._key_fetch_id = key_id
        self._key_task = asyncio.get_running_loop().create_task(
            self._session._e2e_cipher_key(key_id)
        )
        self._key_task.add_done_callback(lambda task: self._key_fetched(key_id, task))

    def _key_fetched(self, key_id: int, task: asyncio.Task[rsa.RSAPrivateKey]) -> None:
        """Take the fetched key and replay the held records. A key that cannot be had
        fails a stream before its first keyframe; after it, the cipher's records are
        dropped and the others replayed."""
        self._key_task = None
        held, self._key_wait = self._key_wait, None
        if task.cancelled():
            return
        error = task.exception()  # retrieved even when the stream closed meanwhile
        if self._closed or held is None:
            return
        if error is not None:
            # A cloud failure stays the CommunicationError a fetch before the open raises
            # (a later open asks again); any other failure refuses the recording.
            if not isinstance(error, (EndToEndEncryptedError, CommunicationError)):
                error = EndToEndEncryptedError(
                    f"the key of cipher {key_id} for the recording's end-to-end "
                    f"encryption could not be fetched: {error}",
                    key_type=E2EKeyType.CIPHER,
                    key_id=key_id,
                )
                error.__cause__ = task.exception()
            self._e2e_failed[key_id] = error
            if not self._started:
                self._refuse_video(error, VideoVariant.E2E)
                return
        else:
            self._decoder.add_e2e_key(key_id, task.result())
        queued = len(self._frames)
        self._replaying = True  # nothing read them while they were held
        try:
            for record in held:
                if self.closed:  # a held record can fail the stream
                    return
                if record is None:
                    self._records_lost()
                else:
                    self._take(*record)
        finally:
            self._replaying = False
        self._backlog += len(self._frames) - queued
        if self._key_pending:
            return  # a held record named another cipher: its fetch runs now
        if self._end_after_key:
            self._finish()

    def _other_camera_frame(self, camera: int, is_video: bool) -> None:
        """Drop a live frame tagged with another camera; fail when that is all that comes."""
        self.other_camera_frames += 1
        if self._throttle.should_log("other-camera"):
            _LOGGER.debug(
                "%s: live media for channel %d arrived tagged channel %d; dropped",
                self._session._log_name,
                self.channel,
                camera,
            )
        if is_video and not self._started and self.other_camera_frames >= MEDIA_OTHER_CAMERA_FRAMES:
            self._fail(
                ProtocolError(
                    f"the station streams channel {camera}, not the requested channel "
                    f"{self.channel}"
                )
            )
            self._session._media_slot.detach(self)

    def _opened(self, error: BaseException | None) -> None:
        """Record how the open ended, once: with a picture (None) or ``error``."""
        opening, self._opening = self._opening, None
        if opening is not None:
            self._session._recorder.end(opening, error)

    def _fail(self, error: Exception) -> None:
        if self._closed:
            return
        self._opened(error)
        self._session._media_slot.count_failure(error, self.channel)
        _LOGGER.debug(
            "media (cmd %d ch%d) failed: %s%s",
            self.command,
            self.channel,
            error,
            self._audio_summary(),
        )
        self._closed = True
        self._error = error
        self._wake.set()


class StreamOwner(Protocol):
    """The station session members a :class:`MediaStream` uses."""

    _log_name: str
    _media_counters: MediaCounters
    _wake_backoff: WakeBackoff
    _media_slot: MediaSlot
    _recorder: SessionRecorder

    @property
    def tags_live_camera(self) -> bool: ...

    def async_talkback(
        self, stream: MediaStream, talkback: Talkback
    ) -> AbstractAsyncContextManager[TalkbackSpeaker]: ...

    def _unanswered_error(
        self, command: int, channel: int, indices: Sequence[int]
    ) -> CommandNotAppliedError | DeviceTimeoutError: ...

    async def _e2e_cipher_key(self, key_id: int) -> rsa.RSAPrivateKey: ...
