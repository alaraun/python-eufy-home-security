"""Muxing frames into one MPEG-TS clip (captures, downloads and plays)."""

from __future__ import annotations

import dataclasses

import pytest

from eufy_home_security.p2p.clip import (
    CLIP_CHUNK_BYTES,
    ClipSection,
    IncompleteReason,
    MediaClip,
    mux_frames,
)
from eufy_home_security.p2p.media import MediaFrame, MediaKind, VideoCodec
from eufy_home_security.p2p.mpegts import AUDIO_PID, PMT_PID, TS_PACKET_LEN
from tests.p2p.codec_frames import coded, video_pes_payloads


async def _frames(frames: list[MediaFrame]):  # type: ignore[no-untyped-def]
    for frame in frames:
        yield frame


async def _clip(frames: list[MediaFrame]) -> tuple[bool, bool, VideoCodec | None]:
    async def write(chunk: bytes) -> None:
        pass

    muxer, _ = await mux_frames(_frames(frames), write)
    clip = muxer.clip()
    return clip.ended_early, clip.complete, clip.codec


async def test_a_clip_without_on_section_is_cut_at_a_codec_change() -> None:
    """Without ``on_section`` (a live capture, a recording transferred without it) a codec
    change ends the clip before it."""
    hevc, h264 = VideoCodec.HEVC, VideoCodec.H264
    frames = [coded(hevc, keyframe=True), coded(hevc, ms=1066), coded(h264, keyframe=True, ms=1133)]
    assert await _clip(frames) == (True, False, hevc)
    assert await _clip(frames[:2]) == (False, True, hevc), "one codec: complete"


def _pmts(ts: bytes) -> list[tuple[int, int]]:
    """``(version, video stream type)`` of each PMT packet in a muxed TS, in order."""
    out = []
    for at in range(0, len(ts), TS_PACKET_LEN):
        packet = ts[at : at + TS_PACKET_LEN]
        if ((packet[1] & 0x1F) << 8 | packet[2]) == PMT_PID:
            table = packet[5:]  # after the header and the pointer field
            out.append(((table[5] >> 1) & 0x1F, table[12]))
    return out


async def _ignore(_section: ClipSection) -> None:
    return None


_HEVC_KEY = coded(VideoCodec.HEVC, keyframe=True, ms=1000, size=(2688, 3040))
_SWITCHED = [
    _HEVC_KEY,
    coded(VideoCodec.HEVC, ms=1066, size=(2688, 3040)),
    coded(VideoCodec.H264, ms=1100, size=(960, 1080)),  # before its keyframe: dropped
    coded(VideoCodec.H264, keyframe=True, ms=1133, size=(960, 1080)),
    coded(VideoCodec.H264, ms=1200, size=(960, 1080)),
]


@pytest.mark.parametrize("chunk_bytes", [0, CLIP_CHUNK_BYTES])
async def test_a_recording_continues_past_a_codec_change_as_a_new_section(
    chunk_bytes: int,
) -> None:
    """A play (per frame) and a download (chunks) go on at the keyframe of the new codec;
    each section is announced before its first byte and starts a TS of its own."""
    seen: list[object] = []

    async def write(chunk: bytes) -> None:
        seen.append(chunk)

    async def on_section(section: ClipSection) -> None:
        seen.append(section)

    muxer, _ = await mux_frames(
        _frames(_SWITCHED), write, chunk_bytes=chunk_bytes, on_section=on_section
    )
    clip = muxer.clip()
    assert (clip.ended_early, clip.complete) == (False, True)
    assert (clip.video_frames, clip.keyframes, clip.codec) == (4, 2, VideoCodec.HEVC)
    assert (clip.width, clip.height) == (960, 1080), "the last frame's size"
    first, second = clip.sections
    assert first == ClipSection(
        index=0, codec=VideoCodec.HEVC, width=2688, height=3040, byte_offset=0, start_s=0.0
    )
    assert (second.index, second.codec, second.width, second.height) == (
        1,
        VideoCodec.H264,
        960,
        1080,
    )
    assert second.start_s == pytest.approx(0.133)
    sections = [item for item in seen if isinstance(item, ClipSection)]
    assert sections == [first, second]
    assert seen[0] == first, "announced before its first byte"
    at = seen.index(second)
    before = b"".join(item for item in seen[:at] if isinstance(item, bytes))
    after = b"".join(item for item in seen[at:] if isinstance(item, bytes))
    assert len(before) == second.byte_offset
    assert len(before) + len(after) == clip.bytes_written
    assert after[:TS_PACKET_LEN][1:3] == b"\x40\x00", "the section opens with a PAT"
    assert set(_pmts(before)) == {(0, 0x24)}, "HEVC, PMT version 0"
    assert set(_pmts(after)) == {(1, 0x1B)}, "H.264, PMT version 1"
    assert video_pes_payloads(before)[-1].endswith(b"hevc-p")
    units = video_pes_payloads(after)
    assert len(units) == 2, "the H.264 P-frame before its keyframe is dropped"
    assert (units[0].endswith(b"h264-key"), units[1].endswith(b"h264-p")) == (True, True)


async def test_each_further_codec_change_opens_another_section() -> None:
    """Sections count on; the size changes every section followed are summed."""
    hevc, h264 = VideoCodec.HEVC, VideoCodec.H264
    frames = [
        coded(hevc, keyframe=True),
        coded(hevc, keyframe=True, ms=1050, size=(1280, 720)),
        coded(h264, keyframe=True, ms=1100),
        coded(h264, keyframe=True, ms=1150, size=(640, 360)),
        coded(hevc, keyframe=True, ms=1200),
    ]
    chunks: list[bytes] = []

    async def write(chunk: bytes) -> None:
        chunks.append(chunk)

    muxer, _ = await mux_frames(_frames(frames), write, on_section=_ignore)
    clip = muxer.clip()
    assert [(s.index, s.codec) for s in clip.sections] == [(0, hevc), (1, h264), (2, hevc)]
    assert [s.start_s for s in clip.sections] == [0.0, 0.1, 0.2]
    assert _pmts(b"".join(chunks)) == [
        (0, 0x24),
        (0, 0x24),
        (1, 0x1B),
        (1, 0x1B),
        (2, 0x24),
    ], "tables before every keyframe"
    assert (clip.resizes, clip.complete) == (2, True)


async def test_a_single_codec_recording_is_one_section() -> None:
    """The common case is unchanged: one section, announced once, at byte 0."""
    hevc = VideoCodec.HEVC
    frames = [coded(hevc, keyframe=True), coded(hevc, ms=1040), coded(hevc, keyframe=True, ms=1080)]
    announced: list[ClipSection] = []

    async def write(_chunk: bytes) -> None:
        return None

    async def on_section(section: ClipSection) -> None:
        announced.append(section)

    muxer, _ = await mux_frames(_frames(frames), write, on_section=on_section)
    clip = muxer.clip()
    assert announced == list(clip.sections)
    assert [(s.index, s.codec, s.byte_offset) for s in clip.sections] == [(0, hevc, 0)]
    assert (clip.video_frames, clip.complete) == (3, True)


async def test_a_new_section_keeps_the_cameras_audio_track() -> None:
    """Audio seen before the change is declared in the new section and not filled with
    silence there."""
    hevc, h264 = VideoCodec.HEVC, VideoCodec.H264
    audio = MediaFrame(MediaKind.AUDIO, b"\xff\xf1camera-aac", timestamp_ms=1010)
    frames = [
        coded(hevc, keyframe=True),
        audio,
        coded(h264, keyframe=True, ms=2000),
        coded(h264, ms=2300),
    ]
    chunks: list[bytes] = []

    async def write(chunk: bytes) -> None:
        chunks.append(chunk)

    muxer, _ = await mux_frames(_frames(frames), write, on_section=_ignore, chunk_bytes=0)
    second = muxer.clip().sections[1]
    after = b"".join(chunks)[second.byte_offset :]
    packets = [after[o : o + TS_PACKET_LEN] for o in range(0, len(after), TS_PACKET_LEN)]
    pids = [((p[1] & 0x1F) << 8) | p[2] for p in packets]
    assert AUDIO_PID not in pids, "no silence fill: the camera's audio is known"
    pmt = packets[pids.index(PMT_PID)]
    assert pmt[5 + 17] == 0x0F, "the AAC track is declared"
    assert muxer.audio_frames == 1


async def test_a_play_writes_each_frame_and_a_download_writes_chunks() -> None:
    hevc = VideoCodec.HEVC
    frames = [coded(hevc, keyframe=True), coded(hevc, ms=1040), coded(hevc, ms=1080)]
    for chunk_bytes, writes in ((0, 3), (CLIP_CHUNK_BYTES, 1)):
        chunks: list[bytes] = []

        async def write(chunk: bytes, chunks: list[bytes] = chunks) -> None:
            chunks.append(chunk)

        muxer, _ = await mux_frames(_frames(frames), write, chunk_bytes=chunk_bytes)
        assert (len(chunks), muxer.video_frames) == (writes, 3), chunk_bytes


_WHOLE = MediaClip(
    video_frames=10,
    audio_frames=10,
    keyframes=2,
    bytes_written=1,
    duration_s=1.0,
    width=1,
    height=1,
    resizes=0,
)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({}, None),
        ({"end_frame": True}, None),
        ({"end_frame": False}, IncompleteReason.NO_END_FRAME),
        ({"end_frame": False, "expected_frames": 10}, None),
        ({"end_frame": True, "expected_frames": 11}, IncompleteReason.MISSING_FRAMES),
        ({"end_frame": False, "expected_frames": 11}, IncompleteReason.MISSING_FRAMES),
        ({"expected_frames": 9}, None),
        ({"ended_early": True, "expected_frames": 11}, IncompleteReason.ENDED_EARLY),
        ({"ended_early": True, "end_frame": True}, IncompleteReason.ENDED_EARLY),
    ],
)
def test_a_clip_names_why_it_is_not_whole(
    changes: dict[str, object], reason: IncompleteReason | None
) -> None:
    """A download without the station's end frame is whole only by the record's frame
    count; a count it falls short of, or a cut, is named first."""
    clip = dataclasses.replace(_WHOLE, **changes)  # type: ignore[arg-type]
    assert (clip.incomplete_reason, clip.complete) == (reason, reason is None)
