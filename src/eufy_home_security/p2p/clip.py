"""Mux a camera's media frames into one MPEG-TS clip, written out in chunks.

A clip is what a consumer stores as a video file: a stored recording downloaded off the
station's disk (:meth:`~eufy_home_security.station.Station.async_download_recording`)
or a stretch of a live stream (:meth:`~.broadcast.StreamBroadcast.async_capture`); a
recording played for a viewer (:meth:`~eufy_home_security.station.Station.async_play_recording`)
is muxed the same way. All come as :class:`~.media.MediaFrame` sequences; this module muxes
them with the same :class:`~.encoder.StreamEncoder` the live view uses (HEVC or H.264 and AAC
carried untouched, starting at the first keyframe, following a picture-size change) and hands
the bytes to the consumer's ``write`` coroutine in chunks of :data:`CLIP_CHUNK_BYTES` (a
playback: per frame).

A keyframe of another video codec ends the clip before it (``ended_early``: one clip, one
codec), unless the caller passes ``on_section``: then the clip goes on from that keyframe
as a new :class:`ClipSection`, as the eufy app's player switches its decoder there and its
download starts a new file. Each section is a transport stream of its own (its own tables,
the PMT version raised by one per section, continuity counters from 0) on the recording's
one clock; ``on_section`` is awaited with each section before its first byte, and
:attr:`MediaClip.sections` lists them all with their byte offsets.

Remuxing the TS into MP4 is the consumer's (Home Assistant has ffmpeg): a stream copy,
no decode.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final

from .encoder import StreamEncoder
from .media import MediaFrame, MediaKind, VideoCodec

__all__ = [
    "CLIP_CHUNK_BYTES",
    "CLIP_CONTENT_TYPE",
    "ClipSection",
    "ClipWriter",
    "IncompleteReason",
    "MediaClip",
    "SectionCallback",
]

#: The MIME type of a clip's bytes.
CLIP_CONTENT_TYPE: Final = "video/mp2t"
#: Muxed bytes are handed to ``write`` in chunks of at least this size (the last one smaller).
CLIP_CHUNK_BYTES: Final = 512 * 1024

type ClipWriter = Callable[[bytes], Awaitable[object]]
"""Receives a clip's muxed bytes in order; awaited before the next chunk is muxed."""


@dataclass(frozen=True, slots=True, kw_only=True)
class ClipSection:
    """One stretch of a clip in one video codec: a transport stream of its own.

    A recording whose codec changes midway has one section per codec run; most have one.
    """

    index: int
    """0 for the first section, then one more per codec change."""
    codec: VideoCodec
    """The video codec the section carries (its PMT declares it)."""
    width: int
    height: int
    """The size of the section's first keyframe."""
    byte_offset: int
    """Bytes of the clip ``write`` received before the section's first byte: split a
    stored clip here, or start a new demuxer here."""
    start_s: float
    """The section's first keyframe, in seconds of stream clock after the clip's first."""


type SectionCallback = Callable[[ClipSection], Awaitable[object]]
"""Told of each section before its first byte reaches ``write`` (bytes of the previous
section are all written by then); awaited."""


class IncompleteReason(StrEnum):
    """Why a clip is not whole (:attr:`MediaClip.incomplete_reason`)."""

    ENDED_EARLY = "ended_early"
    """Cut at a video-codec change (a capture, or a recording transferred without
    ``on_section``), or a live capture whose stream ended first."""
    MISSING_FRAMES = "missing_frames"
    """Fewer video frames than the history record counts."""
    NO_END_FRAME = "no_end_frame"
    """A download that went quiet for its idle wait without the station's
    end-of-download frame, with no frame count to show it whole."""


@dataclass(frozen=True, slots=True, kw_only=True)
class MediaClip:
    """What a clip download or capture wrote, and whether it is whole."""

    video_frames: int
    """Video frames written, the first a keyframe."""
    audio_frames: int
    """The camera's AAC frames written; the silence muxed before the first is not counted."""
    keyframes: int
    bytes_written: int
    duration_s: float
    """From the first to the last video frame written, by the camera's stream clock."""
    width: int
    height: int
    """The last video frame's size."""
    resizes: int
    """Picture-size changes the clip carries (a camera's opening ramp, a zoom)."""
    codec: VideoCodec | None = None
    """The video codec of the clip's first section (HEVC, or H.264 from a camera that
    sends it); None when no video was written. Pick the MP4 sample tag by each section's
    codec: ``hvc1`` for HEVC only (see ``docs/how-to/home-assistant.md``)."""
    sections: tuple[ClipSection, ...] = ()
    """The clip's sections in order (:class:`ClipSection`): one per video-codec run with
    ``on_section``, else one (the clip ends at a change); empty when no video was written."""
    started_at: datetime | None = None
    """When the first frame was recorded: a recording's history ``started_at``, a live
    capture's arrival time of its first keyframe (UTC); None when unknown."""
    device_sn: str | None = None
    record_id: int | None = None
    """The history record a download came from; None for a live capture."""
    expected_frames: int | None = None
    """A download's video frames by the history record (``frame_num``); None when unknown."""
    ended_early: bool = False
    """A live capture whose stream ended before the asked duration, or a clip cut at a
    video-codec change (a capture, or a recording transferred without ``on_section``)."""
    end_frame: bool | None = None
    """A download (1024): whether the station's end-of-download frame ended it (False: it
    went quiet for its idle wait). None for a clip with no such frame (a playback, a live
    capture)."""
    stopped: bool = False
    """A live capture ended by its ``stop`` event before the asked duration; it counts
    as complete."""
    content_type: str = CLIP_CONTENT_TYPE

    @property
    def incomplete_reason(self) -> IncompleteReason | None:
        """Why the clip is not whole, None when it is (:attr:`complete`)."""
        if self.ended_early:
            return IncompleteReason.ENDED_EARLY
        if self.expected_frames is not None:
            if self.video_frames < self.expected_frames:
                return IncompleteReason.MISSING_FRAMES
        elif self.end_frame is False:
            return IncompleteReason.NO_END_FRAME
        return None

    @property
    def complete(self) -> bool:
        """Whether the clip holds everything it should: a live capture's whole duration;
        a recording's every frame its record counts, or, with no count, a download the
        station's end-of-download frame ended."""
        return self.incomplete_reason is None


def _encoder(*, version: int = 0, audio_seen: bool = False) -> StreamEncoder:
    """A clip section's encoder; ``version`` is its PMT version."""
    return StreamEncoder(
        audio=True,
        settle=0.0,
        follow_resize=True,
        fill_audio=True,
        assume_audio=audio_seen,
        tables_every=100,
        table_version=version,
    )


class _ClipMuxer:
    """Feed frames, collect chunks; :meth:`flush` writes what is left.

    With ``on_section`` a keyframe of another codec opens a new section (a new encoder);
    without it the clip ends there (:attr:`codec_changed`).
    """

    def __init__(
        self,
        write: ClipWriter,
        *,
        chunk_bytes: int = CLIP_CHUNK_BYTES,
        on_section: SectionCallback | None = None,
    ) -> None:
        self._write = write
        self._chunk_bytes = chunk_bytes
        self._split = on_section is not None
        self._on_section = on_section
        self._encoder = _encoder()
        self._earlier_resizes = 0
        self._sections: list[ClipSection] = []
        self._pending = bytearray()
        self.video_frames = 0
        self.audio_frames = 0
        self.keyframes = 0
        self.bytes_written = 0
        self.first_ms: int | None = None
        self.last_ms: int | None = None
        self.width = 0
        self.height = 0
        self.codec_changed = False
        """A keyframe of another codec arrived: the clip ends before it."""

    @property
    def started(self) -> bool:
        return self._encoder.started

    @property
    def resizes(self) -> int:
        return self._earlier_resizes + self._encoder.resizes

    async def feed(self, frame: MediaFrame) -> None:
        out = self._encoder.feed(frame)
        if out.codec_changed and self._split:
            # The keyframe of the new codec starts the next section's encoder.
            self._earlier_resizes += self._encoder.resizes
            self._encoder = _encoder(
                version=len(self._sections), audio_seen=self._encoder.audio_seen
            )
            out = self._encoder.feed(frame)
        self.codec_changed = out.codec_changed
        if out.started:
            await self._open_section(frame)
        if not out.data:
            return
        if frame.kind is MediaKind.VIDEO:
            self.video_frames += 1
            self.keyframes += frame.is_keyframe
            if self.first_ms is None:
                self.first_ms = frame.timestamp_ms
            self.last_ms = frame.timestamp_ms
            self.width, self.height = frame.width, frame.height
        else:
            self.audio_frames += 1
        self._pending += out.data
        if len(self._pending) >= self._chunk_bytes:
            await self.flush()

    async def _open_section(self, keyframe: MediaFrame) -> None:
        """Record the section ``keyframe`` starts, once the previous one is written out."""
        await self.flush()
        codec = self._encoder.codec
        if codec is None:  # pragma: no cover - a started encoder has its codec
            return
        first = keyframe.timestamp_ms if self.first_ms is None else self.first_ms
        section = ClipSection(
            index=len(self._sections),
            codec=codec,
            width=keyframe.width,
            height=keyframe.height,
            byte_offset=self.bytes_written,
            start_s=max(0, keyframe.timestamp_ms - first) / 1000,
        )
        self._sections.append(section)
        if self._on_section is not None:
            await self._on_section(section)

    async def flush(self) -> None:
        if self._pending:
            chunk = bytes(self._pending)
            self._pending.clear()
            self.bytes_written += len(chunk)
            await self._write(chunk)

    @property
    def duration_s(self) -> float:
        if self.first_ms is None or self.last_ms is None:
            return 0.0
        return max(0, self.last_ms - self.first_ms) / 1000

    def clip(
        self,
        *,
        started_at: datetime | None = None,
        ended_early: bool = False,
        stopped: bool = False,
        end_frame: bool | None = None,
    ) -> MediaClip:
        return MediaClip(
            video_frames=self.video_frames,
            audio_frames=self.audio_frames,
            keyframes=self.keyframes,
            bytes_written=self.bytes_written,
            duration_s=self.duration_s,
            width=self.width,
            height=self.height,
            resizes=self.resizes,
            codec=self._sections[0].codec if self._sections else None,
            sections=tuple(self._sections),
            started_at=started_at,
            ended_early=ended_early or self.codec_changed,
            stopped=stopped,
            end_frame=end_frame,
        )


async def mux_frames(
    frames: AsyncIterator[MediaFrame],
    write: ClipWriter,
    *,
    max_ms: int | None = None,
    chunk_bytes: int = CLIP_CHUNK_BYTES,
    on_section: SectionCallback | None = None,
) -> tuple[_ClipMuxer, bool]:
    """Mux ``frames`` into ``write`` from the first keyframe on, in chunks of at least
    ``chunk_bytes`` (0: each frame's bytes as soon as it is muxed).

    With ``max_ms`` it stops at the first video frame that many milliseconds of stream
    clock after the first keyframe (that frame is not written). A keyframe of another
    codec opens a new section with ``on_section`` (awaited with every section before its
    first byte); without it the clip ends there, before that keyframe, and is
    ``ended_early``. Returns the muxer (its counters) and whether ``max_ms`` was reached;
    the rest is flushed either way.
    """
    muxer = _ClipMuxer(write, chunk_bytes=chunk_bytes, on_section=on_section)
    reached = False
    try:
        async for frame in frames:
            if (
                max_ms is not None
                and frame.kind is MediaKind.VIDEO
                and muxer.first_ms is not None
                and frame.timestamp_ms - muxer.first_ms >= max_ms
            ):
                reached = True
                break
            await muxer.feed(frame)
            if muxer.codec_changed:
                break
    finally:
        await muxer.flush()
    return muxer, reached
