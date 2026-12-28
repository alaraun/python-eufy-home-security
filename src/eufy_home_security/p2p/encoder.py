"""Turn a live :class:`~.media.MediaFrame` sequence into a muxed MPEG-TS byte stream.

A camera's first seconds change resolution. Measured on real hardware:

* a HomeBase-attached camera opens at the sensor's full resolution and steps *down* to
  the configured streaming quality — 3840x2160 to 2304x1296 in about 0.6 s (no step at
  the 4K quality);
* a standalone battery camera does the opposite, climbing 1280x720 to 1920x1080 to
  2880x1616 over about 8.5 s, each step on a keyframe.

MPEG-TS carries no picture size: the size lives in the in-band VPS/SPS/PPS of each
keyframe. With ``follow_resize=True`` a size change needs only a keyframe at the new
size, so the stream can start at the first keyframe (``settle=0``) and carry the ramp.
Frames between a change and that keyframe reference pictures the decoder never had and
are dropped. With ``follow_resize=False`` :class:`StreamEncoder` waits for the size to
hold still for :attr:`~StreamEncoder.settle`, then starts on the next keyframe, and a
later size change is reported instead.

A camera can also change video codec mid-stream (a short opening picture group in one
codec, then the other). A transport stream declares its codec once, in the PMT, and no
consumer in use follows a change, so a keyframe of another codec spends the encoder
(:attr:`EncodedStream.codec_changed`) and frames of the new codec before it are dropped.
A recording's clip transferred with ``on_section`` goes on with a new encoder from that
keyframe, as a new section (:class:`~.clip.ClipSection`).

The PMT is written at the start and consumers pick their tracks from it once, so the
audio decision cannot wait for the camera's audio: ``fill_audio=True`` declares AAC at
the start and carries silent AAC frames until the camera's own audio arrives, and with
``fill_audio_gaps=True`` again when it stays away (see :class:`StreamEncoder`).
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass

from .._logging import LogThrottle
from .media import ANNEX_B_STARTS, MediaFrame, MediaKind, VideoCodec, ms_to_pts
from .mpegts import WRAP_THRESHOLD, TSMuxer

__all__ = [
    "DEFAULT_SETTLE",
    "SETTLE_STANDALONE",
    "SETTLE_STATION",
    "SILENT_AAC_FRAME",
    "EncodedStream",
    "StreamEncoder",
]

#: How long a frame size must hold before the stream starts, in seconds.
#:
#: The two kinds of camera ramp in opposite directions at the start of a stream, so
#: they need different windows: use :data:`SETTLE_STATION` for a camera behind a
#: station and :data:`SETTLE_STANDALONE` for a standalone (battery) camera.
#: :class:`~.broadcast.StreamBroadcast` picks the right one by itself.
DEFAULT_SETTLE = 6.0

SETTLE_STATION = 2.5
"""Settle window for a camera behind a station.

It opens at the sensor's full resolution and steps *down* to the configured streaming
quality within about 0.6 s.
"""

SETTLE_STANDALONE = 6.0
"""Settle window for a standalone (battery) camera.

It opens small and climbs — 1280x720, then 1920x1080, then its full size — taking about
10 s to settle, so it needs the longer window.
"""


SILENT_AAC_FRAME = bytes.fromhex("fff16040017ffc01182007")
"""One ADTS AAC-LC frame of silence, 16 kHz mono: the camera's audio format."""

SILENT_AAC_FRAME_MS = 64
"""Duration of :data:`SILENT_AAC_FRAME` (1024 samples at 16 kHz), in milliseconds."""

_FILL_MAX_CATCH_UP_MS = 1000
"""A video gap longer than this is not back-filled with silence frame by frame."""

_FILL_RESUME_MS = 1500
"""Without audio for more than this much video time the silence comes back (library choice): a
consumer holds the picture back for a declared track that gets no data."""

_FILL_RESUME_CATCH_UP_MS = 10_000
"""How far behind the video the audio may have ended for the silence to begin where it ended,
without a hole: audio behind its video, and a video that paused with it."""

_WRAP_MS = WRAP_THRESHOLD // ms_to_pts(1)
"""The muxer goes on at a step back this far from the start of the last frame."""

_LOGGER = logging.getLogger(__name__)

HEADER_MAX_BYTES = 8 * 1024 * 1024
"""Past this size :attr:`StreamEncoder.header` stops growing with the current picture
group and keeps its keyframe only (a 4K picture group is about 1 MB)."""


@dataclass(frozen=True, slots=True)
class EncodedStream:
    """What :meth:`StreamEncoder.feed` produced for one frame."""

    data: bytes = b""
    """Muxed TS bytes, empty while the stream is still settling."""
    started: bool = False
    """True on the frame that started the stream (``data`` holds its keyframe)."""
    resized: bool = False
    """True when the frame's size differs from the started stream's and the encoder
    does not follow size changes (``follow_resize=False``).

    Once this is reported the encoder is **spent**: it keeps reporting it and muxes no
    further bytes. The caller must build a new encoder (and reconnect its consumers) or
    stop.
    """
    codec_changed: bool = False
    """True when a keyframe's codec differs from the started stream's, whatever
    ``follow_resize`` says: the stream's PMT declares its codec once.

    Once this is reported the encoder is **spent**, like :attr:`resized`: nothing of the
    new codec is muxed and the caller must build a new encoder, which starts at that
    keyframe.
    """
    restarted: bool = False
    """True on the keyframe that resumes a followed stream at a new size (``data`` holds
    the tables and that keyframe, which start a new :attr:`StreamEncoder.header`)."""


class StreamEncoder:
    """Mux a camera's live frames into MPEG-TS once their size has settled.

    One instance per stream. PAT/PMT go out before every keyframe and every
    ``tables_every`` video frames. :attr:`header` is the current picture group: the
    tables, the latest keyframe and everything muxed since. A consumer that joins
    mid-stream gets it first and decodes every frame after it; the P-frames that follow a
    keyframe reference the frames before them, so the keyframe alone is not enough.

    ``follow_resize=True`` keeps a started stream across a size change: the muxer, its
    continuity counters and its clock carry on, video is dropped until the first keyframe
    at the new size, and that keyframe goes out behind fresh tables and becomes the new
    :attr:`header`. Audio keeps flowing through the gap. With ``follow_resize=False`` a
    size change spends the encoder (:attr:`EncodedStream.resized`).

    A keyframe of another codec spends the encoder under either setting
    (:attr:`EncodedStream.codec_changed`); a frame of another codec before such a keyframe
    is dropped. A frame that names no codec is taken as the stream's. A video frame that
    does not start with a start code is dropped and logged (throttled): the muxer carries
    Annex-B access units only (:meth:`~.mpegts.TSMuxer.video`).

    ``audio=True`` carries the camera's AAC. The PMT is written when the stream starts
    and consumers pick their tracks from it once, so the track must be declared then and
    fed from then on: a declared track with no data makes HA's stream worker fail with
    "Error muxing stream", and a track added by a later PMT version is ignored. Without
    ``fill_audio`` the track is declared only if audio arrived before the start (during
    the settle window). With ``fill_audio=True`` it is always declared, and a silent
    frame (:data:`SILENT_AAC_FRAME`) is muxed every 64 ms of video time until the
    camera's first audio frame; a camera that never sends audio yields a silent track.

    With ``fill_audio_gaps`` (and ``fill_audio``) the silence comes back once no audio
    arrived for 1.5 s of video time, from where the audio ended, and stops at the next audio
    frame. Audio from before the end of that silence is dropped, so no time is given twice:
    leave it off for a stream whose audio may arrive in bursts behind its video.

    ``table_version`` is the PMT version the stream declares (a clip's later section
    raises it, :class:`~.clip.ClipSection`).
    """

    __slots__ = (
        "_audio_seen",
        "_audio_to_ms",
        "_awaiting_keyframe",
        "_clock",
        "_codec_changed",
        "_fill_audio",
        "_fill_ms",
        "_follow_resize",
        "_gop",
        "_gop_bytes",
        "_heard",
        "_mux",
        "_quiet_ms",
        "_refilled",
        "_resizes",
        "_size",
        "_size_since",
        "_started",
        "_table_version",
        "_tables_every",
        "_throttle",
        "_video_seen",
        "_want_audio",
        "fill_audio_gaps",
        "settle",
    )

    def __init__(
        self,
        *,
        audio: bool = False,
        settle: float = DEFAULT_SETTLE,
        tables_every: int = 10,
        follow_resize: bool = False,
        assume_audio: bool = False,
        fill_audio: bool = False,
        fill_audio_gaps: bool = False,
        clock: Callable[[], float] = time.monotonic,
        table_version: int = 0,
    ) -> None:
        self.settle = settle
        self._table_version = table_version
        self._fill_audio = fill_audio
        self.fill_audio_gaps = fill_audio_gaps
        self._fill_ms: int | None = None
        # Where the audio track ends: the camera's audio, or the silence after it.
        self._audio_to_ms = 0
        # The video time at which audio was last heard; ``_heard``: since the last video frame.
        self._quiet_ms = 0
        self._heard = False
        # The silence came back after the camera's audio, which has not passed its end yet.
        self._refilled = False
        self._want_audio = audio
        # A camera already known to send audio (a restart of the same camera stream)
        # need not show it again inside the settle window.
        self._audio_seen = assume_audio
        self._tables_every = max(1, tables_every)
        self._follow_resize = follow_resize
        self._clock = clock
        self._mux: TSMuxer | None = None
        self._size: tuple[int, int] | None = None
        self._size_since = 0.0
        self._started = False
        self._awaiting_keyframe = False
        self._codec_changed = False
        self._resizes = 0
        self._video_seen = 0
        self._gop: list[bytes] = []
        self._gop_bytes = 0
        self._throttle = LogThrottle()

    @property
    def started(self) -> bool:
        """Whether the stream has settled and begun."""
        return self._started

    @property
    def size(self) -> tuple[int, int] | None:
        """The frame size being muxed, once the stream has started.

        A followed size change updates it at the resuming keyframe.
        """
        return self._size if self._started else None

    @property
    def has_audio(self) -> bool:
        """Whether the started stream declares an audio track."""
        return self._mux is not None and self._mux.has_audio

    @property
    def audio_seen(self) -> bool:
        """Whether the camera's own audio has arrived (or was assumed at construction)."""
        return self._audio_seen

    @property
    def codec(self) -> VideoCodec | None:
        """The video codec the started stream carries; None before it started."""
        return None if self._mux is None else self._mux.codec

    @property
    def resizes(self) -> int:
        """How many size changes this stream has followed."""
        return self._resizes

    @property
    def header(self) -> bytes:
        """The current picture group (tables, latest keyframe, what followed it), for a
        consumer that joins mid-stream; empty before the stream starts."""
        return b"".join(self._gop)

    def _note(self, data: bytes, *, keyframe: bool) -> bytes:
        """Keep ``data`` in the current picture group (a keyframe starts a new one)."""
        if keyframe:
            self._gop, self._gop_bytes = [data], len(data)
        elif data and self._gop and self._gop_bytes + len(data) <= HEADER_MAX_BYTES:
            self._gop.append(data)
            self._gop_bytes += len(data)
        return data

    def feed(self, frame: MediaFrame) -> EncodedStream:
        """Offer one frame; returns the bytes to send, if any.

        Audio is carried only once the video track has settled and only if this encoder
        was built with ``audio=True``: the PMT is written when the stream starts and a
        consumer will not re-read it, so a track cannot appear later.
        """
        if frame.kind is MediaKind.AUDIO:
            # Remember that this camera sends audio even before the stream starts: the
            # PMT is written at start and the decision cannot be revisited later.
            self._audio_seen = True
            self._fill_ms = None
            mux = self._mux
            if mux is None or not mux.has_audio:
                return EncodedStream()
            self._heard = True
            if self._refilled:
                behind_ms = self._audio_to_ms - frame.timestamp_ms
                if 0 < behind_ms < _WRAP_MS + SILENT_AAC_FRAME_MS:
                    return EncodedStream()  # the silence is past it
                self._refilled = False
            self._audio_to_ms = frame.timestamp_ms + SILENT_AAC_FRAME_MS
            return EncodedStream(data=self._note(mux.audio(frame.data, frame.pts), keyframe=False))

        if not frame.data.startswith(ANNEX_B_STARTS):
            if self._throttle.should_log("no-start-code"):
                _LOGGER.warning(
                    "dropping a video frame that does not start with a start code (%d bytes)",
                    len(frame.data),
                )
            return EncodedStream()

        now = self._clock()
        size = (frame.width, frame.height)

        if self._started:
            mux = self._mux
            if mux is None:  # pragma: no cover - started implies a muxer
                return EncodedStream()
            if self._codec_changed:
                return EncodedStream(codec_changed=True)
            if frame.codec is not None and frame.codec is not mux.codec:
                if not frame.is_keyframe:
                    # Another codec's frame has no reference here; the stream's may go on.
                    silence = self._silence(mux, frame.timestamp_ms)
                    return EncodedStream(data=self._note(silence, keyframe=False))
                self._codec_changed = True
                return EncodedStream(codec_changed=True)
            if size != self._size or self._awaiting_keyframe:
                if not self._follow_resize:
                    return EncodedStream(resized=True)
                silence = self._silence(mux, frame.timestamp_ms)
                if not frame.is_keyframe:
                    # References pictures the decoder never received: drop until the
                    # keyframe that carries the new size's parameter sets.
                    self._awaiting_keyframe = True
                    return EncodedStream(data=self._note(silence, keyframe=False))
                self._awaiting_keyframe = False
                if size != self._size:
                    self._size = size
                    self._resizes += 1
                self._note(silence, keyframe=False)
                data = self._note(self._encode(mux, frame), keyframe=True)
                return EncodedStream(data=silence + data, restarted=True)
            silence = self._note(self._silence(mux, frame.timestamp_ms), keyframe=False)
            data = self._note(self._encode(mux, frame), keyframe=frame.is_keyframe)
            return EncodedStream(data=silence + data)

        if size != self._size:
            self._size, self._size_since = size, now
        if now - self._size_since < self.settle or not frame.is_keyframe:
            return EncodedStream()

        # Settled, and this is a keyframe: start here. The audio track is declared if the
        # camera sent audio during the settle window, or with silence until it does.
        declare = self._want_audio and (self._audio_seen or self._fill_audio)
        mux = TSMuxer(frame.codec or VideoCodec.HEVC, audio=declare, version=self._table_version)
        self._mux = mux
        if declare and not self._audio_seen:
            self._fill_ms = frame.timestamp_ms
        self._audio_to_ms = self._quiet_ms = frame.timestamp_ms
        self._started = True
        data = self._note(self._encode(mux, frame), keyframe=True)
        return EncodedStream(data=data, started=True)

    def _silence(self, mux: TSMuxer, video_ms: int) -> bytes:
        """Silent AAC frames up to ``video_ms`` while the camera's audio has not begun, or
        stays away (``fill_audio_gaps``).

        Each frame ends at or before ``video_ms``; the camera's audio arrives no earlier
        than the video it accompanies, so the first real frame does not overlap them.
        """
        fill_ms, catch_up_ms = self._fill_ms, _FILL_MAX_CATCH_UP_MS
        if fill_ms is None:
            if not (self.fill_audio_gaps and self._fill_audio and mux.has_audio):
                return b""
            if not self._quiet(video_ms):
                return b""
            self._refilled = True
            fill_ms, catch_up_ms = self._audio_to_ms, _FILL_RESUME_CATCH_UP_MS
        if video_ms < fill_ms or video_ms - fill_ms > catch_up_ms:
            # A clock step or a long video gap: resume the silence from here.
            fill_ms = video_ms - SILENT_AAC_FRAME_MS
        out = b""
        while fill_ms + SILENT_AAC_FRAME_MS <= video_ms:
            out += mux.audio(SILENT_AAC_FRAME, ms_to_pts(fill_ms))
            fill_ms += SILENT_AAC_FRAME_MS
        self._fill_ms = self._audio_to_ms = fill_ms
        return out

    def _quiet(self, video_ms: int) -> bool:
        """Whether the camera's audio stays away: none arrived for :data:`_FILL_RESUME_MS`
        of video time, whatever its timestamps, and what did arrive has been passed."""
        if self._heard or video_ms < self._quiet_ms:
            self._heard, self._quiet_ms = False, video_ms
        if video_ms - self._quiet_ms <= _FILL_RESUME_MS:
            return False
        return not 0 < self._audio_to_ms - video_ms < _WRAP_MS

    def _encode(self, mux: TSMuxer, frame: MediaFrame) -> bytes:
        out = b""
        if frame.is_keyframe:
            self._video_seen = 0  # a keyframe goes out behind the tables
        if self._video_seen % self._tables_every == 0:
            out += mux.tables()
        self._video_seen += 1
        return out + mux.video(frame.data, frame.pts, keyframe=frame.is_keyframe)
