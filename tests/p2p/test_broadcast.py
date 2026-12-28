"""Sharing one camera stream between viewers: fanout, late joiners, slow readers."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Iterator
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest

from eufy_home_security.exceptions import StationUnreachableError, UnsupportedError
from eufy_home_security.p2p import broadcast as broadcast_module
from eufy_home_security.p2p.broadcast import ResizePolicy, StreamBroadcast
from eufy_home_security.p2p.encoder import SETTLE_STANDALONE, SETTLE_STATION, SILENT_AAC_FRAME
from eufy_home_security.p2p.media import MediaFrame, MediaKind, VideoCodec
from eufy_home_security.p2p.mpegts import PMT_PID, TS_PACKET_LEN
from eufy_home_security.p2p.session.media_stream import MediaStream
from eufy_home_security.rtc.live_stream import RtcLiveStream
from tests.p2p.codec_frames import SWITCHES, coded


def _ended_by_resize(broadcast: StreamBroadcast) -> bool:
    """Read the flag afresh: mypy keeps it narrowed from an earlier assert."""
    return broadcast.ended_by_resize


def video(*, keyframe: bool = False, ms: int = 1000, size: int = 40) -> MediaFrame:
    return MediaFrame(
        MediaKind.VIDEO,
        b"\x00\x00\x00\x01\x26\x01" + b"\xa5" * size,
        is_keyframe=keyframe,
        timestamp_ms=ms,
        codec=VideoCodec.HEVC,
        width=2304,
        height=1296,
    )


class FakeStream:
    """A MediaStream stand-in: yields the frames it is given, records its closing."""

    def __init__(self, frames: list[MediaFrame], *, hold: bool = False) -> None:
        self._frames = frames
        self._hold = hold
        self.closed = False

    async def aclose(self) -> None:
        self.closed = True

    def __aiter__(self) -> AsyncIterator[MediaFrame]:
        return self._iter()

    async def _iter(self) -> AsyncIterator[MediaFrame]:
        for frame in self._frames:
            await asyncio.sleep(0)
            yield frame
        while self._hold:  # pragma: no cover - only for the "still running" cases
            await asyncio.sleep(0.01)


def settled(count: int = 6) -> list[MediaFrame]:
    """Frames that settle immediately (settle=0) and then keep coming."""
    return [video(keyframe=True, ms=1000)] + [
        video(keyframe=i % 4 == 0, ms=1040 + i * 40) for i in range(count)
    ]


async def drain(broadcast: StreamBroadcast, limit: int) -> list[bytes]:
    out: list[bytes] = []
    async for chunk in broadcast.subscribe():
        out.append(chunk)
        if len(out) >= limit:
            break
    return out


async def test_the_camera_opens_once_for_many_subscribers() -> None:
    """Two viewers on one camera must not cost two station sessions."""
    opens = 0

    async def open_stream() -> FakeStream:
        nonlocal opens
        opens += 1
        return FakeStream(settled(40), hold=True)

    broadcast = StreamBroadcast(open_stream, settle=0.0, name="test")
    first = broadcast.subscribe()
    second = broadcast.subscribe()
    try:
        assert await asyncio.wait_for(anext(first), 3)
        assert await asyncio.wait_for(anext(second), 3)
        assert broadcast.subscribers == 2, "both viewers are attached at once"
        assert opens == 1, "one camera stream, however many viewers"
    finally:
        await first.aclose()
        await second.aclose()
        await broadcast.aclose()


async def test_a_late_joiner_gets_the_header_first() -> None:
    """Without the tables and a keyframe, a late joiner cannot decode anything."""
    broadcast = StreamBroadcast(lambda: _as_stream(settled(30), hold=True), settle=0.0, name="test")
    warmup = asyncio.create_task(drain(broadcast, 4))
    await asyncio.sleep(0.05)
    assert broadcast.header, "the stream has started"

    chunks = await drain(broadcast, 1)
    assert chunks[0] == broadcast.header
    assert chunks[0][0] == 0x47
    warmup.cancel()
    await asyncio.gather(warmup, return_exceptions=True)
    await broadcast.aclose()


async def test_the_stream_closes_when_the_last_subscriber_leaves() -> None:
    """A live stream holds a station session and drains a battery camera."""
    stream = FakeStream(settled(40), hold=True)
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, name="test")
    await drain(broadcast, 2)
    await asyncio.sleep(0.05)
    assert stream.closed, "nobody is watching, so the camera is released"
    assert broadcast.subscribers == 0
    assert not broadcast.running


async def test_a_slow_subscriber_is_resynced_not_allowed_to_stall_the_camera() -> None:
    """The station stops sending when frames are not read, so a slow reader must lose.

    The queue is capped: a reader that falls behind has its backlog dropped and is
    restarted at the header, rather than being allowed to grow without bound or hold
    the camera back.
    """
    stream = FakeStream(settled(60), hold=True)
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, queue_chunks=3, name="test")

    agen = broadcast.subscribe()
    header = await anext(agen)
    assert header == broadcast.header
    await asyncio.sleep(0.2)  # let the pump run far ahead of this reader

    # The backlog was capped rather than growing to the 60 frames produced.
    queued = next(iter(broadcast._subscribers)).queue
    assert queued.qsize() <= 3

    # And what the reader receives next is still well-formed TS.
    chunk = await asyncio.wait_for(anext(agen), 3)
    assert chunk
    assert len(chunk) % TS_PACKET_LEN == 0
    assert chunk[0] == 0x47

    await agen.aclose()
    await broadcast.aclose()


async def test_a_resynced_subscriber_restarts_at_the_header() -> None:
    """After dropping, a reader must resume at a keyframe, not mid-picture."""
    stream = FakeStream(settled(60), hold=True)
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, queue_chunks=2, name="test")
    agen = broadcast.subscribe()
    await anext(agen)
    await asyncio.sleep(0.2)
    # The next chunk after a resync is the header: the current picture group so far.
    following = await anext(agen)
    assert broadcast.header.startswith(following)
    await agen.aclose()
    await broadcast.aclose()


async def test_subscribers_are_released_when_the_stream_ends() -> None:
    """A finite stream must end the iteration, not hang the reader."""
    broadcast = StreamBroadcast(lambda: _as_stream(settled(4)), settle=0.0, name="test")
    chunks = [chunk async for chunk in broadcast.subscribe()]
    assert chunks
    assert not broadcast.running


async def test_a_failed_open_releases_the_subscriber() -> None:
    async def failing() -> FakeStream:
        raise RuntimeError("camera is asleep")

    broadcast = StreamBroadcast(failing, settle=0.0, name="test")
    chunks = [chunk async for chunk in broadcast.subscribe()]
    assert chunks == []


def resized(*, keyframe: bool = True, ms: int = 1120) -> MediaFrame:
    return MediaFrame(
        MediaKind.VIDEO,
        b"\x00\x00\x00\x01\x26\x01payload",
        is_keyframe=keyframe,
        timestamp_ms=ms,
        codec=VideoCodec.HEVC,
        width=1920,
        height=1080,
    )


def _resize_run() -> list[MediaFrame]:
    # settle=0: the first keyframe starts the stream.
    return [
        video(keyframe=True, ms=1000),
        video(keyframe=True, ms=1040),
        video(keyframe=False, ms=1080),
        resized(keyframe=False, ms=1120),
        resized(keyframe=True, ms=1160),
        resized(keyframe=False, ms=1200),
    ]


async def test_a_resolution_change_is_followed_by_default() -> None:
    broadcast = StreamBroadcast(
        lambda: _as_stream(_resize_run()), settle=0.0, fill_audio=False, name="test"
    )
    chunks = [chunk async for chunk in broadcast.subscribe()]
    assert len(chunks) == 5, "header (start keyframe), keyframe, P, resumed keyframe, P"
    assert broadcast.header == b"".join(chunks[3:]), "the resumed keyframe starts the header"
    assert broadcast.resizes == 1
    assert not broadcast.ended_by_resize
    assert broadcast.error is None


async def test_a_resolution_change_ends_the_stream_when_asked() -> None:
    broadcast = StreamBroadcast(
        lambda: _as_stream(_resize_run()), settle=0.0, on_resize="end", name="test"
    )
    chunks = [chunk async for chunk in broadcast.subscribe()]
    assert chunks, "the frames before the change were delivered"
    assert broadcast.ended_by_resize
    assert broadcast.error is None
    assert not broadcast.running


async def test_a_clean_end_is_not_a_resize_end() -> None:
    broadcast = StreamBroadcast(
        lambda: _as_stream(settled(4)), settle=0.0, on_resize="end", name="test"
    )
    assert [chunk async for chunk in broadcast.subscribe()]
    assert not broadcast.ended_by_resize


async def test_a_resize_grace_keeps_the_camera_open_for_a_reconnect() -> None:
    frames = [*_resize_run(), *(resized(keyframe=i % 4 == 0, ms=1240 + 40 * i) for i in range(8))]
    stream = FakeStream(frames, hold=True)
    opens = 0

    async def open_stream() -> FakeStream:
        nonlocal opens
        opens += 1
        return stream

    broadcast = StreamBroadcast(
        open_stream, settle=0.0, on_resize="end", resize_grace=5.0, name="test"
    )
    first = [chunk async for chunk in broadcast.subscribe()]
    assert first
    assert broadcast.ended_by_resize
    assert broadcast.running, "the camera stays open through the grace time"
    assert not stream.closed
    second = await asyncio.wait_for(drain(broadcast, 2), 2)
    assert broadcast.header.startswith(second[0]), "the reconnect starts at the new size's keyframe"
    assert opens == 1, "no second open, so no wake"
    assert not _ended_by_resize(broadcast), "a new subscriber clears it"
    await broadcast.aclose()
    assert stream.closed


async def test_the_camera_closes_when_nobody_returns_within_the_grace() -> None:
    stream = FakeStream(_resize_run(), hold=True)
    broadcast = StreamBroadcast(
        lambda: _wrap(stream), settle=0.0, on_resize="end", resize_grace=0.05, name="test"
    )
    assert [chunk async for chunk in broadcast.subscribe()]
    assert broadcast.running
    await asyncio.sleep(0.2)
    assert stream.closed
    assert not broadcast.running


async def test_an_unknown_resize_policy_is_rejected() -> None:
    with pytest.raises(ValueError, match="on_resize"):
        StreamBroadcast(lambda: _as_stream([]), on_resize="restart")  # type: ignore[arg-type]


async def test_a_subscriber_with_a_full_queue_is_still_released_at_the_end() -> None:
    """The end-of-stream sentinel must reach a reader whose queue is full.

    Otherwise a slow reader waits forever on a stream that has already ended — which,
    behind an HTTP handler, is a connection that never closes.
    """
    broadcast = StreamBroadcast(
        lambda: _as_stream(settled(40)), settle=0.0, queue_chunks=2, name="test"
    )
    agen = broadcast.subscribe()
    await anext(agen)
    await asyncio.sleep(0.2)  # the pump finishes and the reader's queue fills

    async def drain() -> int:
        seen = 0
        async for _chunk in agen:
            seen += 1
        return seen

    seen = await asyncio.wait_for(drain(), 3)
    assert seen >= 0, "the iteration ended rather than hanging"
    await broadcast.aclose()


async def _ends_within(gen: AsyncIterator[bytes], bound: float) -> bool:
    """Whether ``gen`` reaches its end within ``bound`` seconds."""
    try:
        async with asyncio.timeout(bound):
            async for _chunk in gen:
                pass
    except TimeoutError:
        return False
    return True


async def _released_behind(
    how: str,
) -> tuple[StreamBroadcast, AsyncIterator[bytes], list[FakeStream]]:
    """A broadcast whose first stream ended (``how``: ``aclose`` or its own end) with a
    viewer that has not read it, its queue full; the streams it opened."""
    streams: list[FakeStream] = []

    async def open_stream() -> FakeStream:
        own_end = how == "own end" and not streams
        streams.append(FakeStream(settled(40 if own_end else 400), hold=not own_end))
        return streams[-1]

    broadcast = StreamBroadcast(open_stream, settle=0.0, queue_chunks=2, name="test")
    behind = broadcast.subscribe()
    assert await asyncio.wait_for(anext(behind), 3)
    await asyncio.sleep(0.05)  # its queue fills
    if how == "aclose":
        await asyncio.wait_for(broadcast.aclose(), 2)
    await _until_closed(streams[0], 2)
    return broadcast, behind, streams


@pytest.mark.parametrize("how", ["aclose", "own end"])
async def test_a_released_viewer_behind_on_reads_does_not_run_on_into_the_next_stream(
    how: str,
) -> None:
    """A viewer whose stream ended keeps its end when a joiner's next stream fills its
    queue: it ends rather than being resynced into the next stream."""
    broadcast, behind, streams = await _released_behind(how)
    async with contextlib.aclosing(broadcast.subscribe()) as joiner:
        assert await asyncio.wait_for(anext(joiner), 3)
        await asyncio.sleep(0.05)  # the next stream publishes
        assert await _ends_within(behind, 0.5), "its stream ended, yet it streams the next one"
        assert await asyncio.wait_for(anext(joiner), 1), "the joiner streams on"
    await broadcast.aclose()
    assert len(streams) == 2


@pytest.mark.parametrize("joiner", ["viewer", "capture"])
async def test_a_released_viewer_that_has_not_read_its_end_does_not_hold_the_next_stream(
    joiner: str,
) -> None:
    """Only the running stream's viewers and captures hold it: the joiner's end closes it
    while a viewer released from the previous stream has not read its end yet."""
    broadcast, behind, streams = await _released_behind("aclose")
    if joiner == "viewer":
        async with contextlib.aclosing(broadcast.subscribe()) as viewer:
            assert await asyncio.wait_for(anext(viewer), 3)
            assert broadcast.subscribers == 1, "the joiner only"
    else:
        clip = await asyncio.wait_for(broadcast.async_capture(0.1, _discard), 3)
        assert clip.complete
    assert streams[1].closed, "the next stream's last holder left"
    assert not broadcast.running
    assert await _ends_within(behind, 0.5)


async def _discard(_chunk: bytes) -> None:
    pass


async def test_a_viewer_ended_by_a_resize_is_no_live_view_while_it_reads_its_end() -> None:
    """A viewer whose stream a resize ended, its end not read yet, is offered no speaker and
    does not keep the camera open past the reconnect grace."""
    stream = _SpeakerStream(_resize_run(), hold=True)
    broadcast = StreamBroadcast(
        lambda: _wrap(stream), settle=0.0, on_resize="end", resize_grace=0.1, name="test"
    )
    viewer = broadcast.subscribe()
    assert await asyncio.wait_for(anext(viewer), 3)
    async with asyncio.timeout(2):
        while not broadcast.ended_by_resize:
            await asyncio.sleep(0.005)
    assert broadcast.running, "kept open for a reconnect"
    assert not broadcast.talkback_ready, "its stream ended"
    talk: Any = _FULL
    assert broadcast.talkback_unready_reason(talk) == "Open the live view before starting talkback"
    with pytest.raises(UnsupportedError, match="Open the live view"):
        async with broadcast.async_talkback(talk):
            pytest.fail("talkback offered on a live view whose stream ended")
    await _until_closed(stream, 1)  # the viewer has not read its end
    assert await _ends_within(viewer, 0.5)
    assert not broadcast.running, "nobody rejoined within the grace"


async def test_a_viewer_released_at_a_resize_gets_no_second_grace_past_its_own() -> None:
    """A capture holds the camera past the grace of a resize; at a second resize the viewer
    released at the first, its end not read yet, arms no grace: the capture's stop closes
    the camera."""
    wide = [replace(video(keyframe=i % 3 == 0, ms=2000 + i * 40), width=1600) for i in range(10)]
    paced = [(0.0, f) for f in settled(7)] + [(0.03, f) for f in wide]
    paced += [(0.01, video(keyframe=i % 3 == 0, ms=3000 + i * 40)) for i in range(400)]
    stream = PacedStream(paced)
    broadcast = StreamBroadcast(
        lambda: _wrap(stream),
        settle=0.0,
        queue_chunks=2,
        on_resize="end",
        resize_grace=0.1,
        name="test",
    )
    viewer = broadcast.subscribe()
    assert await asyncio.wait_for(anext(viewer), 3)
    stop = asyncio.Event()
    capture = asyncio.create_task(broadcast.async_capture(30.0, _discard, stop=stop))
    async with asyncio.timeout(3):
        for width in (1600, 2304):  # the first resize, then the second past its grace
            while broadcast.size is None or broadcast.size[0] != width:
                await asyncio.sleep(0.005)
    assert not capture.done(), "the capture holds the camera"
    stop.set()
    clip = await asyncio.wait_for(capture, 3)
    assert clip.stopped
    assert not broadcast.running, "the capture was the last holder"
    assert await _ends_within(viewer, 0.5)


async def test_a_followed_stream_starts_at_once_and_an_ending_one_waits_out_the_ramp() -> None:
    """``on_resize="continue"`` carries the opening ramp, so it needs no settle window.

    ``"end"`` would end at the first ramp step, so it waits for the size to hold; which
    window a camera needs is library knowledge (the two kinds ramp in opposite
    directions), picked by ``standalone``.
    """
    assert StreamBroadcast(lambda: _as_stream([]), name="test").settle == 0.0
    assert StreamBroadcast(lambda: _as_stream([]), standalone=True, name="test").settle == 0.0

    station = StreamBroadcast(lambda: _as_stream([]), on_resize="end", name="test")
    assert station.settle == SETTLE_STATION
    battery = StreamBroadcast(lambda: _as_stream([]), on_resize="end", standalone=True, name="test")
    assert battery.settle == SETTLE_STANDALONE
    assert SETTLE_STANDALONE > SETTLE_STATION

    explicit = StreamBroadcast(lambda: _as_stream([]), settle=1.0, standalone=True, name="test")
    assert explicit.settle == 1.0, "an explicit value still wins"


async def test_the_default_stream_starts_at_the_first_keyframe_with_an_audio_track() -> None:
    """No audio has arrived at the first keyframe; the track is declared and filled."""
    broadcast = StreamBroadcast(lambda: _as_stream(settled(8)), name="test")
    chunks = [chunk async for chunk in broadcast.subscribe()]
    assert chunks[0].startswith(b"\x47")  # the tables, then the start keyframe
    assert b"\x0f\xe1\x01" in chunks[0], "ADTS AAC on the audio PID in the PMT"
    assert any(b"\xff\xf1" in chunk for chunk in chunks[1:]), "silent AAC carried"


async def test_the_error_says_why_a_stream_never_started() -> None:
    """A subscriber only sees its iteration end; the caller needs the reason.

    "Could not reach the camera, try again" is a different message from a stream that
    simply stopped, and only the first deserves a retry.
    """

    async def failing() -> FakeStream:
        msg = "camera is asleep"
        raise StationUnreachableError(msg)

    broadcast = StreamBroadcast(failing, settle=0.0, name="test")
    assert broadcast.error is None
    chunks = [chunk async for chunk in broadcast.subscribe()]
    assert not chunks, "a stream that never opened delivers nothing"
    failed_with = broadcast.error
    assert isinstance(failed_with, StationUnreachableError)


async def test_a_clean_run_reports_no_error() -> None:
    broadcast = StreamBroadcast(lambda: _as_stream(settled(4)), settle=0.0, name="test")
    delivered = [chunk async for chunk in broadcast.subscribe()]
    assert delivered, "the run really did deliver frames"
    assert broadcast.error is None


class _Breaking(FakeStream):
    """A stream that raises ``failure`` after its frames."""

    def __init__(self, frames: list[MediaFrame], failure: Exception) -> None:
        super().__init__(frames)
        self.failure = failure

    async def _iter(self) -> AsyncIterator[MediaFrame]:
        async for frame in super()._iter():
            yield frame
        raise self.failure


async def test_the_error_says_why_a_running_stream_ended() -> None:
    failure = StationUnreachableError("the camera went away")
    stream = _Breaking(settled(4), failure)
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, name="test")
    delivered = [chunk async for chunk in broadcast.subscribe()]
    assert delivered, "the stream ran before it failed"
    assert broadcast.error is failure
    assert stream.closed


async def _as_stream(frames: list[MediaFrame], *, hold: bool = False) -> FakeStream:
    return FakeStream(frames, hold=hold)


async def _wrap(stream: FakeStream) -> FakeStream:
    return stream


pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize("where", ["writing", "waiting"])
async def test_a_cancelled_viewer_closes_the_camera_stream(where: str) -> None:
    """A viewer task cancelled mid-stream (a web server cancelling the request of a
    client that went away) still stops the camera when it was the last subscriber,
    whether it was cancelled in its own write or while waiting for the next chunk."""
    streams: list[FakeStream] = []

    async def open_stream() -> FakeStream:
        streams.append(FakeStream(settled(4), hold=True))
        return streams[-1]

    broadcast = StreamBroadcast(open_stream, settle=0.0, name="test")
    got_chunk = asyncio.Event()
    stall = asyncio.Event()

    async def viewer() -> None:
        async with contextlib.aclosing(broadcast.subscribe()) as stream:
            async for _chunk in stream:
                got_chunk.set()
                if where == "writing":
                    await stall.wait()  # a write to a client that stopped reading

    task = asyncio.create_task(viewer())
    try:
        await asyncio.wait_for(got_chunk.wait(), 3)
        await asyncio.sleep(0.05)  # "waiting": the 4 frames are out, the queue is empty
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert streams[0].closed
        assert not broadcast.running
        assert broadcast.subscribers == 0
    finally:
        await broadcast.aclose()


_STREAM_TYPES = {VideoCodec.HEVC: 0x24, VideoCodec.H264: 0x1B}


def _codec_switch(old: VideoCodec, new: VideoCodec) -> list[MediaFrame]:
    """An opening picture group in ``old``, then ``new`` at another size."""
    return [
        coded(old, keyframe=True, ms=1000),
        coded(old, ms=1066),
        coded(new, ms=1133, size=(640, 920)),  # before the new codec's keyframe
        coded(new, keyframe=True, ms=1200, size=(640, 920)),
        coded(new, ms=1266, size=(640, 920)),
    ]


def _pmt_stream_types(ts: bytes) -> set[int]:
    """Every elementary stream type the PMTs in ``ts`` declare."""
    types = set()
    for o in range(0, len(ts), TS_PACKET_LEN):
        pkt = ts[o : o + TS_PACKET_LEN]
        if ((pkt[1] & 0x1F) << 8) | pkt[2] != PMT_PID or not pkt[1] & 0x40:
            continue
        p = 5 + pkt[4]
        end = p + 3 + (((pkt[p + 1] & 0x0F) << 8) | pkt[p + 2]) - 4
        q = p + 12 + (((pkt[p + 10] & 0x0F) << 8) | pkt[p + 11])
        while q < end:
            types.add(pkt[q])
            q += 5 + (((pkt[q + 3] & 0x0F) << 8) | pkt[q + 4])
    return types


def _ended_by_codec_change(broadcast: StreamBroadcast) -> bool:
    return broadcast.ended_by_codec_change


@pytest.mark.parametrize("on_resize", ["continue", "end"])
@pytest.mark.parametrize(("old", "new"), SWITCHES)
async def test_a_codec_change_restarts_the_viewers_stream_on_the_open_camera(
    old: VideoCodec, new: VideoCodec, on_resize: ResizePolicy
) -> None:
    stream = FakeStream(_codec_switch(old, new), hold=True)
    opens = 0

    async def open_stream() -> FakeStream:
        nonlocal opens
        opens += 1
        return stream

    broadcast = StreamBroadcast(
        open_stream, settle=0.0, on_resize=on_resize, fill_audio=False, name="test"
    )
    first = b"".join([chunk async for chunk in broadcast.subscribe()])
    assert _pmt_stream_types(first) == {_STREAM_TYPES[old]}
    assert new.value.encode() + b"-" not in first, "nothing of the new codec under the old PMT"
    assert broadcast.ended_by_codec_change
    assert (broadcast.ended_by_resize, broadcast.error) == (False, None)
    assert broadcast.running, "the camera stays open for the reconnect"
    assert not stream.closed
    second = (await asyncio.wait_for(drain(broadcast, 1), 2))[0]
    assert opens == 1, "no second open, so no wake"
    assert _pmt_stream_types(second) == {_STREAM_TYPES[new]}
    assert second.find(new.value.encode() + b"-key") > 0, "starts at the new codec's keyframe"
    assert old.value.encode() + b"-" not in second, "no picture of the old codec is replayed"
    assert not _ended_by_codec_change(broadcast), "a rejoining subscriber clears it"
    await broadcast.aclose()
    assert stream.closed


async def test_the_camera_closes_when_nobody_returns_after_a_codec_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(broadcast_module, "CODEC_CHANGE_GRACE", 0.05)
    stream = FakeStream(_codec_switch(VideoCodec.HEVC, VideoCodec.H264), hold=True)
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, fill_audio=False, name="test")
    assert [chunk async for chunk in broadcast.subscribe()]
    assert broadcast.running
    await asyncio.sleep(0.2)
    assert stream.closed
    assert not broadcast.running


async def test_a_longer_resize_grace_also_holds_a_codec_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(broadcast_module, "CODEC_CHANGE_GRACE", 0.05)
    stream = FakeStream(_codec_switch(VideoCodec.HEVC, VideoCodec.H264), hold=True)
    broadcast = StreamBroadcast(
        lambda: _wrap(stream), settle=0.0, resize_grace=5.0, fill_audio=False, name="test"
    )
    assert [chunk async for chunk in broadcast.subscribe()]
    await asyncio.sleep(0.2)
    assert broadcast.running
    await broadcast.aclose()


async def test_without_a_grace_a_codec_change_closes_the_camera_until_the_next_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(broadcast_module, "CODEC_CHANGE_GRACE", 0.0)
    streams = [FakeStream(_codec_switch(VideoCodec.HEVC, VideoCodec.H264)), FakeStream(settled(4))]

    async def open_stream() -> FakeStream:
        return streams.pop(0)

    broadcast = StreamBroadcast(open_stream, settle=0.0, fill_audio=False, name="test")
    assert [chunk async for chunk in broadcast.subscribe()]
    assert broadcast.ended_by_codec_change
    assert not broadcast.running
    assert [chunk async for chunk in broadcast.subscribe()]
    assert not _ended_by_codec_change(broadcast), "a new stream clears it"


class PacedStream(FakeStream):
    """Yields each frame after its delay (seconds), then holds open until closed."""

    def __init__(self, paced: list[tuple[float, MediaFrame]]) -> None:
        super().__init__([frame for _, frame in paced], hold=True)
        self._delays = [delay for delay, _ in paced]

    async def _iter(self) -> AsyncIterator[MediaFrame]:
        for delay, frame in zip(self._delays, self._frames, strict=True):
            await asyncio.sleep(delay)
            yield frame
        while not self.closed:
            await asyncio.sleep(0.01)


async def _until_closed(stream: FakeStream, timeout: float) -> None:
    async with asyncio.timeout(timeout):
        while not stream.closed:
            await asyncio.sleep(0.01)


async def test_a_second_change_before_the_rejoin_keeps_the_later_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(broadcast_module, "CODEC_CHANGE_GRACE", 0.5)
    hevc, h264 = VideoCodec.HEVC, VideoCodec.H264
    stream = PacedStream(
        [
            (0.0, coded(hevc, keyframe=True, ms=1000)),
            (0.0, coded(hevc, ms=1066)),
            (0.0, coded(h264, keyframe=True, ms=1133, size=(640, 920))),
            (0.3, coded(hevc, keyframe=True, ms=1200)),
        ]
    )
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, fill_audio=False, name="test")
    loop = asyncio.get_running_loop()
    assert [chunk async for chunk in broadcast.subscribe()]
    changed = loop.time()
    await asyncio.sleep(changed + 0.65 - loop.time())
    assert broadcast.running, "the first change's deadline passed; the second one's holds"
    await _until_closed(stream, 1.0)
    assert loop.time() - changed >= 0.75


async def test_a_flapping_camera_with_nobody_back_closes_two_graces_after_the_first_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(broadcast_module, "CODEC_CHANGE_GRACE", 0.3)
    codecs = [VideoCodec.HEVC, VideoCodec.H264]
    stream = PacedStream(
        [
            (0.0, coded(VideoCodec.HEVC, keyframe=True, ms=1000)),
            *(
                (0.05, coded(codecs[(i + 1) % 2], keyframe=True, ms=1066 + i * 66))
                for i in range(60)
            ),
        ]
    )
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, fill_audio=False, name="test")
    loop = asyncio.get_running_loop()
    assert [chunk async for chunk in broadcast.subscribe()]
    changed = loop.time()
    await asyncio.sleep(0.45)
    assert broadcast.running, "later changes extend the grace"
    await _until_closed(stream, 1.0)
    assert loop.time() - changed < 1.2, "closed at the bound, while the camera still flaps"


async def test_a_resize_with_a_shorter_grace_keeps_the_codec_change_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(broadcast_module, "CODEC_CHANGE_GRACE", 0.5)
    stream = PacedStream(
        [
            (0.0, coded(VideoCodec.HEVC, keyframe=True, ms=1000)),
            (0.0, coded(VideoCodec.H264, keyframe=True, ms=1066, size=(640, 920))),
            (0.1, coded(VideoCodec.H264, keyframe=True, ms=1133)),
        ]
    )
    broadcast = StreamBroadcast(
        lambda: _wrap(stream),
        settle=0.0,
        on_resize="end",
        resize_grace=0.05,
        fill_audio=False,
        name="test",
    )
    loop = asyncio.get_running_loop()
    assert [chunk async for chunk in broadcast.subscribe()]
    changed = loop.time()
    await asyncio.sleep(0.35)
    assert broadcast.running
    assert _ended_by_resize(broadcast), "the resize happened"
    await _until_closed(stream, 1.0)
    assert loop.time() - changed >= 0.45


class _CloseLog:
    """An ``on_stream_closed`` hook recording the stream and broadcast state per call."""

    def __init__(self, streams: list[FakeStream]) -> None:
        self.streams = streams
        self.broadcast: StreamBroadcast | None = None
        self.calls: list[tuple[bool, bool, Exception | None]] = []

    def __call__(self) -> None:
        assert self.broadcast is not None
        closed = bool(self.streams) and self.streams[-1].closed
        self.calls.append((closed, self.broadcast.running, self.broadcast.error))


def _hooked(open_stream: Any, log: _CloseLog, **kwargs: Any) -> StreamBroadcast:
    broadcast = StreamBroadcast(
        open_stream, settle=0.0, on_stream_closed=log, name="test", **kwargs
    )
    log.broadcast = broadcast
    return broadcast


async def _calls(log: _CloseLog, count: int) -> None:
    async with asyncio.timeout(2):
        while len(log.calls) < count:
            await asyncio.sleep(0.01)


async def test_the_close_hook_runs_once_per_stream_after_the_camera_closed() -> None:
    """Called after the stream's close, with ``running`` already False, before the last
    subscriber's leave returns; once per open, and never without an open."""
    streams: list[FakeStream] = []

    async def open_stream() -> FakeStream:
        streams.append(FakeStream(settled(40), hold=True))
        return streams[-1]

    log = _CloseLog(streams)
    broadcast = _hooked(open_stream, log)
    await broadcast.aclose()
    assert log.calls == [], "nothing opened, nothing to report"
    for opened in (1, 2):
        async with contextlib.aclosing(broadcast.subscribe()) as live:
            assert await asyncio.wait_for(anext(live), 3)
            assert len(log.calls) == opened - 1, "not while the camera streams"
        assert len(streams) == opened
        assert log.calls == [(True, False, None)] * opened
    await broadcast.aclose()
    assert len(log.calls) == 2, "a closed broadcast reports no stream twice"


async def test_the_close_hook_runs_after_a_failed_open() -> None:
    failure = StationUnreachableError("camera is asleep")

    async def failing() -> FakeStream:
        raise failure

    log = _CloseLog([])
    broadcast = _hooked(failing, log)
    assert [chunk async for chunk in broadcast.subscribe()] == []
    await _calls(log, 1)
    await asyncio.sleep(0.05)
    assert log.calls == [(False, False, failure)], "once, with the open's error to read"


async def test_the_close_hook_runs_after_a_cancelled_open() -> None:
    """The open is cancelled when its only viewer leaves first: no stream to close, and the
    hook still tells the consumer the open is over."""
    entered = asyncio.Event()
    cancelled: list[bool] = []

    async def stuck() -> FakeStream:
        entered.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.append(True)
            raise
        raise AssertionError  # pragma: no cover

    log = _CloseLog([])
    broadcast = _hooked(stuck, log)
    reader = asyncio.create_task(anext(broadcast.subscribe()))
    await asyncio.wait_for(entered.wait(), 2)
    reader.cancel()
    with pytest.raises(asyncio.CancelledError):
        await reader
    assert cancelled == [True]
    assert log.calls == [(False, False, None)]
    await broadcast.aclose()
    assert len(log.calls) == 1


async def test_the_close_hook_waits_for_the_camera_kept_open_for_a_reconnect() -> None:
    """A resize end with a grace ends the subscribers' stream, not the camera's: the hook
    runs when the camera closes after the grace."""
    stream = FakeStream(_resize_run(), hold=True)
    log = _CloseLog([stream])
    broadcast = _hooked(lambda: _wrap(stream), log, on_resize="end", resize_grace=0.5)
    assert [chunk async for chunk in broadcast.subscribe()]
    await asyncio.sleep(0.02)
    assert broadcast.running
    assert log.calls == [], "the camera is still open for a reconnect"
    await _calls(log, 1)
    assert log.calls == [(True, False, None)]


async def test_a_raising_close_hook_is_logged_and_the_broadcast_goes_on(
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls = 0

    def hook() -> None:
        nonlocal calls
        calls += 1
        raise RuntimeError("consumer bug")

    stream = FakeStream(settled(4))
    broadcast = StreamBroadcast(
        lambda: _wrap(stream), settle=0.0, on_stream_closed=hook, name="test"
    )
    with caplog.at_level(logging.DEBUG):
        assert [chunk async for chunk in broadcast.subscribe()]
        async with asyncio.timeout(2):
            while not calls:
                await asyncio.sleep(0.01)
    assert stream.closed
    assert not broadcast.running
    records = [r for r in caplog.records if r.exc_info and "on_stream_closed" in r.getMessage()]
    assert [r.name for r in records] == [broadcast_module.__name__], "logged once, here"
    assert not [r for r in caplog.records if r.name == "asyncio"]
    stream.closed = False
    assert [chunk async for chunk in broadcast.subscribe()], "the next viewer still streams"
    async with asyncio.timeout(2):
        while calls < 2:
            await asyncio.sleep(0.01)


class _SlowClose(FakeStream):
    """A stream whose close takes ``delay`` seconds; ``closing`` is set when it begins."""

    def __init__(self, frames: list[MediaFrame], *, delay: float, hold: bool = True) -> None:
        super().__init__(frames, hold=hold)
        self.delay = delay
        self.closing = asyncio.Event()

    async def aclose(self) -> None:
        self.closing.set()
        await asyncio.sleep(self.delay)
        self.closed = True


async def test_aclose_joining_the_last_leaves_close_returns_after_the_hook() -> None:
    """``aclose`` while the last viewer's leave is still closing the camera waits for that
    close: the hook has run when it returns."""
    order: list[str] = []
    stream = _SlowClose(settled(40), delay=0.2)
    broadcast = StreamBroadcast(
        lambda: _wrap(stream), settle=0.0, on_stream_closed=lambda: order.append("hook")
    )
    live = broadcast.subscribe()
    assert await asyncio.wait_for(anext(live), 3)
    leave = asyncio.create_task(live.aclose())
    await asyncio.wait_for(stream.closing.wait(), 2)
    await broadcast.aclose()
    order.append("aclose returned")
    await leave
    assert stream.closed
    assert order == ["hook", "aclose returned"]
    assert not broadcast._ending, "no ended pump is kept"


async def test_aclose_during_the_grace_expirys_close_returns_after_the_hook() -> None:
    """``aclose`` while the camera kept open for a reconnect is closing at the grace's end
    waits for that close: the hook has run when it returns."""
    order: list[str] = []
    stream = _SlowClose(_resize_run(), delay=0.2)
    broadcast = StreamBroadcast(
        lambda: _wrap(stream),
        settle=0.0,
        on_resize="end",
        resize_grace=0.05,
        on_stream_closed=lambda: order.append("hook"),
    )
    assert [chunk async for chunk in broadcast.subscribe()]
    await asyncio.wait_for(stream.closing.wait(), 2)
    assert not order, "the grace's close is still running"
    await broadcast.aclose()
    order.append("aclose returned")
    assert stream.closed
    assert order == ["hook", "aclose returned"]


async def test_aclose_under_a_timeout_raises_and_the_close_goes_on() -> None:
    """A caller's timeout ends its wait for a slow close; the close and the hook still
    complete in the background."""
    order: list[str] = []
    stream = _SlowClose(settled(40), delay=0.3)
    broadcast = StreamBroadcast(
        lambda: _wrap(stream), settle=0.0, on_stream_closed=lambda: order.append("hook")
    )
    async with (
        contextlib.aclosing(broadcast.subscribe()) as live,
        contextlib.aclosing(broadcast.subscribe()) as other,
    ):
        assert await asyncio.wait_for(anext(live), 3)
        assert await asyncio.wait_for(anext(other), 3)
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.05):
                await broadcast.aclose()
        async with asyncio.timeout(1):
            async for _ in live:  # released: ends without waiting, ``other`` is attached
                pass
        assert not stream.closed, "released before the close finished"
    await _until_closed(stream, 2)
    async with asyncio.timeout(2):
        while not order:
            await asyncio.sleep(0.01)
    assert order == ["hook"]


async def test_aclose_after_a_timed_out_aclose_waits_for_the_close() -> None:
    """A second ``aclose`` after one that timed out (a consumer finishing the close in the
    background) returns once the close and the hook are done."""
    order: list[str] = []
    stream = _SlowClose(settled(40), delay=0.3)
    broadcast = StreamBroadcast(
        lambda: _wrap(stream), settle=0.0, on_stream_closed=lambda: order.append("hook")
    )
    async with contextlib.aclosing(broadcast.subscribe()) as live:
        assert await asyncio.wait_for(anext(live), 3)
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.05):
                await broadcast.aclose()
        await broadcast.aclose()
        order.append("aclose returned")
    assert stream.closed
    assert order == ["hook", "aclose returned"]


async def test_a_cancel_while_the_last_leave_waits_for_the_close_reaches_the_viewer() -> None:
    """A viewer cancelled while its leave waits for a slow camera close ends cancelled
    (the cancel is not swallowed); the close and the hook still complete."""
    order: list[str] = []
    stream = _SlowClose(settled(40), delay=0.3)
    broadcast = StreamBroadcast(
        lambda: _wrap(stream), settle=0.0, on_stream_closed=lambda: order.append("hook")
    )

    async def viewer() -> None:
        async with contextlib.aclosing(broadcast.subscribe()) as live:
            async for _ in live:
                break
        order.append("viewer went on")

    task = asyncio.create_task(viewer())
    await asyncio.wait_for(stream.closing.wait(), 3)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await _until_closed(stream, 2)
    async with asyncio.timeout(2):
        while not order:
            await asyncio.sleep(0.01)
    assert order == ["hook"]


async def test_a_cancel_while_the_last_capture_waits_for_the_close_reaches_the_caller() -> None:
    """A capture cancelled while its end waits for a slow camera close ends cancelled
    (the cancel is not swallowed); the close and the hook still complete."""
    order: list[str] = []
    stream = _SlowClose(settled(40), delay=0.3)
    broadcast = StreamBroadcast(
        lambda: _wrap(stream), settle=0.0, on_stream_closed=lambda: order.append("hook")
    )
    stop = asyncio.Event()

    async def write(chunk: bytes) -> None:
        pass

    async def capture() -> None:
        await broadcast.async_capture(10.0, write, stop=stop)
        order.append("capture went on")

    task = asyncio.create_task(capture())
    async with asyncio.timeout(3):
        while not broadcast.header:
            await asyncio.sleep(0.01)
    stop.set()
    await asyncio.wait_for(stream.closing.wait(), 3)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await _until_closed(stream, 2)
    async with asyncio.timeout(2):
        while not order:
            await asyncio.sleep(0.01)
    assert order == ["hook"]


class _Gated(FakeStream):
    """A stream that holds its frames until ``go`` is set."""

    def __init__(self, frames: list[MediaFrame]) -> None:
        super().__init__(frames, hold=True)
        self.go = asyncio.Event()

    async def _iter(self) -> AsyncIterator[MediaFrame]:
        await self.go.wait()
        async for frame in super()._iter():
            yield frame


async def test_a_viewer_joining_while_the_camera_closes_gets_the_next_stream() -> None:
    """The closing stream ends only its own viewers: one that joins during the close is
    served by the next open, whose stream the leave leaves open; the hook runs per open."""
    closing = _SlowClose(settled(40), delay=0.2)
    following = _Gated(settled(40))
    opened: list[FakeStream] = []
    hooks: list[int] = []

    async def open_stream() -> FakeStream:
        opened.append(following if opened else closing)
        return opened[-1]

    broadcast = StreamBroadcast(
        open_stream, settle=0.0, on_stream_closed=lambda: hooks.append(len(opened)), name="test"
    )
    first = broadcast.subscribe()
    assert await asyncio.wait_for(anext(first), 3)
    leave = asyncio.create_task(first.aclose())
    await asyncio.wait_for(closing.closing.wait(), 2)
    async with contextlib.aclosing(broadcast.subscribe()) as second:
        reader = asyncio.create_task(anext(second))
        await leave
        assert closing.closed
        following.go.set()
        assert await asyncio.wait_for(reader, 3), "the next stream's data, not its end"
        assert opened == [closing, following]
        assert broadcast.running
        assert not following.closed, "the leave closes only the stream it stopped"
        assert hooks == [2], "the closed stream's hook only"
    await broadcast.aclose()
    await _until_closed(following, 1)
    assert len(hooks) == 2


class _AbandonedOpen:
    """An opener whose first open waits until cancelled, then fails 0.1 s later
    (``abandoned`` is set as it begins to); every later open returns ``following``."""

    def __init__(self, following: FakeStream) -> None:
        self.following = following
        self.opens = 0
        self.entered, self.abandoned = asyncio.Event(), asyncio.Event()

    async def __call__(self) -> FakeStream:
        self.opens += 1
        if self.opens == 1:
            self.entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                self.abandoned.set()
                await asyncio.sleep(0.1)
                raise StationUnreachableError("the open was abandoned") from None
        return self.following

    async def abandon(self, broadcast: StreamBroadcast) -> asyncio.Task[bytes]:
        """Start the first open for a viewer, cancel the viewer; return its task."""
        first = asyncio.create_task(anext(broadcast.subscribe()))
        await asyncio.wait_for(self.entered.wait(), 2)
        first.cancel()
        await asyncio.wait_for(self.abandoned.wait(), 2)
        return first


async def test_an_open_failing_after_its_viewer_left_leaves_the_next_viewer_streaming() -> None:
    """An open that fails while it is being cancelled has no viewer left: the viewer that
    joined meanwhile keeps the next stream, and :attr:`error` stays the next stream's."""
    following = _Gated(settled(40))
    opener = _AbandonedOpen(following)
    broadcast = StreamBroadcast(opener, settle=0.0, name="test")
    first = await opener.abandon(broadcast)
    async with contextlib.aclosing(broadcast.subscribe()) as second:
        reader = asyncio.create_task(anext(second))
        with pytest.raises(asyncio.CancelledError):
            await first
        following.go.set()
        assert await asyncio.wait_for(reader, 3), "the next stream's data, not its end"
        assert opener.opens == 2
        assert broadcast.error is None, "the abandoned open's error is no stream's"
    await broadcast.aclose()


async def test_an_open_failing_after_the_next_stream_failed_keeps_that_error() -> None:
    """The next stream ends with its own error before the abandoned open fails:
    :attr:`error` stays the next stream's."""
    own = StationUnreachableError("went away")
    following = _Breaking(settled(4), own)
    opener = _AbandonedOpen(following)
    broadcast = StreamBroadcast(opener, settle=0.0, name="test")
    first = await opener.abandon(broadcast)
    delivered = [chunk async for chunk in broadcast.subscribe()]
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(first, 2)
    assert delivered
    assert opener.opens == 2
    assert following.closed
    assert broadcast.error is own


@contextlib.contextmanager
def _eager_tasks() -> Iterator[None]:
    """Run new tasks eagerly on the test's loop: a task's first step runs in create_task."""
    loop = asyncio.get_running_loop()
    old = loop.get_task_factory()
    loop.set_task_factory(asyncio.eager_task_factory)
    try:
        yield
    finally:
        loop.set_task_factory(old)


@pytest.mark.parametrize("reopen", [False, True], ids=["first-open", "reopen"])
async def test_an_open_failing_at_once_under_eager_tasks_releases_its_viewer(
    reopen: bool,
) -> None:
    """Under an eager task factory the stream's open starts inside the join: one that
    raises before it suspends still ends its viewer and sets :attr:`error`."""
    failure = StationUnreachableError("asleep")
    opens: list[int] = []
    hooks: list[int] = []

    async def open_stream() -> FakeStream:
        opens.append(1)
        if reopen and len(opens) == 1:
            return FakeStream(settled(4))
        raise failure

    broadcast = StreamBroadcast(
        open_stream, settle=0.0, on_stream_closed=lambda: hooks.append(1), name="test"
    )
    with _eager_tasks():
        if reopen:
            assert [chunk async for chunk in broadcast.subscribe()]
        async with asyncio.timeout(1):
            assert [chunk async for chunk in broadcast.subscribe()] == []
    assert broadcast.error is failure
    await asyncio.sleep(0)
    assert len(hooks) == len(opens) == 1 + reopen, "one hook per open"


class _SlowStop(FakeStream):
    """A stream whose reader takes ``delay`` seconds to stop when cancelled, then raises
    ``fail`` instead of the cancel when given; ``stopping`` is set when it begins."""

    def __init__(
        self, frames: list[MediaFrame], *, delay: float, fail: Exception | None = None
    ) -> None:
        super().__init__(frames, hold=True)
        self.delay = delay
        self.fail = fail
        self.stopping = asyncio.Event()

    async def _iter(self) -> AsyncIterator[MediaFrame]:
        try:
            async for frame in super()._iter():
                yield frame
        except asyncio.CancelledError:
            self.stopping.set()
            await asyncio.sleep(self.delay)
            if self.fail is not None:
                raise self.fail from None
            raise


async def test_a_stream_still_stopping_leaves_the_next_stream_to_the_viewer_who_joined() -> None:
    """The last leave's stream takes a moment to stop reading: a viewer joining meanwhile
    keeps the next open's stream, open and offering its speaker, after the old one closed."""
    stopping = _SlowStop(settled(40), delay=0.1)
    following = _SpeakerStream(settled(40), hold=True)
    opened: list[FakeStream] = []

    async def open_stream() -> FakeStream:
        opened.append(following if opened else stopping)
        return opened[-1]

    broadcast = StreamBroadcast(open_stream, settle=0.0, name="test")
    first = broadcast.subscribe()
    assert await asyncio.wait_for(anext(first), 3)
    leave = asyncio.create_task(first.aclose())
    await asyncio.wait_for(stopping.stopping.wait(), 2)
    async with contextlib.aclosing(broadcast.subscribe()) as second:
        assert await asyncio.wait_for(anext(second), 3)
        await leave
        assert stopping.closed
        assert opened == [stopping, following]
        assert not following.closed, "the old stream's end closes only itself"
        assert broadcast.talkback_ready, "the next stream's speaker stays in use"
    await broadcast.aclose()


async def test_a_stream_failing_as_it_stops_leaves_error_to_the_next_stream() -> None:
    """A stream that turns its cancel into an error after its viewer left: the viewer who
    joined meanwhile streams on, and :attr:`error` stays the next stream's."""
    stopping = _SlowStop(settled(40), delay=0.1, fail=StationUnreachableError("gave up"))
    following = FakeStream(settled(40), hold=True)
    opened: list[FakeStream] = []

    async def open_stream() -> FakeStream:
        opened.append(following if opened else stopping)
        return opened[-1]

    broadcast = StreamBroadcast(open_stream, settle=0.0, name="test")
    first = broadcast.subscribe()
    assert await asyncio.wait_for(anext(first), 3)
    leave = asyncio.create_task(first.aclose())
    await asyncio.wait_for(stopping.stopping.wait(), 2)
    async with contextlib.aclosing(broadcast.subscribe()) as second:
        assert await asyncio.wait_for(anext(second), 3)
        await leave
        assert stopping.closed
        assert broadcast.running
        assert broadcast.error is None, "the stopped stream's error is no stream's"
    await broadcast.aclose()


async def test_a_stream_failing_as_it_stops_with_nobody_back_reports_its_error() -> None:
    """A stream that turns its cancel into an error after the last viewer left, with no
    viewer joining meanwhile: :attr:`error` is that error."""
    failure = StationUnreachableError("gave up")
    stream = _SlowStop(settled(40), delay=0.05, fail=failure)
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, name="test")
    first = broadcast.subscribe()
    assert await asyncio.wait_for(anext(first), 3)
    await first.aclose()
    assert stream.closed
    assert broadcast.error is failure


async def test_a_stream_failing_as_it_stops_after_the_next_one_failed_keeps_that_error() -> None:
    """The next stream ends with its own error before the older one, still stopping, raises:
    :attr:`error` stays the next stream's."""
    late, own = StationUnreachableError("gave up"), StationUnreachableError("went away")
    stopping = _SlowStop(settled(40), delay=0.1, fail=late)
    following = _Breaking(settled(4), own)
    opened: list[FakeStream] = []

    async def open_stream() -> FakeStream:
        opened.append(following if opened else stopping)
        return opened[-1]

    broadcast = StreamBroadcast(open_stream, settle=0.0, name="test")
    first = broadcast.subscribe()
    assert await asyncio.wait_for(anext(first), 3)
    leave = asyncio.create_task(first.aclose())
    await asyncio.wait_for(stopping.stopping.wait(), 2)
    delivered = [chunk async for chunk in broadcast.subscribe()]
    await asyncio.wait_for(leave, 2)
    assert delivered
    assert stopping.closed
    assert following.closed
    assert broadcast.error is own


async def test_a_stream_failing_as_it_stops_after_the_next_one_stopped_reports_no_error() -> None:
    """The next stream stops cleanly at its viewer's leave before the older one, still
    stopping, raises: :attr:`error` stays clear, as the last stream ended cleanly."""
    stopping = _SlowStop(settled(40), delay=0.1, fail=StationUnreachableError("gave up"))
    following = FakeStream(settled(40), hold=True)
    opened: list[FakeStream] = []

    async def open_stream() -> FakeStream:
        opened.append(following if opened else stopping)
        return opened[-1]

    broadcast = StreamBroadcast(open_stream, settle=0.0, name="test")
    first = broadcast.subscribe()
    assert await asyncio.wait_for(anext(first), 3)
    leave = asyncio.create_task(first.aclose())
    await asyncio.wait_for(stopping.stopping.wait(), 2)
    async with contextlib.aclosing(broadcast.subscribe()) as second:
        assert await asyncio.wait_for(anext(second), 3)
    await asyncio.wait_for(leave, 2)
    assert stopping.closed
    assert following.closed
    assert broadcast.error is None, "the older stream's error is no stream's"


async def test_a_viewer_joining_as_the_grace_expires_gets_the_next_stream() -> None:
    """A join that runs right after the grace expired finds the kept stream released and
    starts the next one, instead of attaching to the closing stream and getting its end."""
    kept = FakeStream(_resize_run(), hold=True)
    following = FakeStream(settled(40), hold=True)
    opened: list[FakeStream] = []
    hooks: list[int] = []

    async def open_stream() -> FakeStream:
        opened.append(following if opened else kept)
        return opened[-1]

    broadcast = StreamBroadcast(
        open_stream,
        settle=0.0,
        on_resize="end",
        resize_grace=5.0,
        on_stream_closed=lambda: hooks.append(1),
        name="test",
    )
    assert [chunk async for chunk in broadcast.subscribe()]
    assert broadcast._grace_handle is not None
    async with contextlib.aclosing(broadcast.subscribe()) as joiner:

        async def two_chunks() -> list[bytes]:
            return [await anext(joiner), await anext(joiner)]

        reader = asyncio.create_task(two_chunks())  # runs before anything the expiry queues
        broadcast._grace_handle.cancel()
        broadcast._grace_expired()
        assert all(await asyncio.wait_for(reader, 3)), "the next stream's data, not an end"
        await _until_closed(kept, 1)
        assert opened == [kept, following]
        assert broadcast.running
        assert not following.closed
    await broadcast.aclose()
    await _until_closed(following, 1)
    assert len(hooks) == 2, "once per open"


async def test_a_viewer_aclose_released_in_a_grace_waits_for_the_close_as_it_leaves() -> None:
    """``aclose`` ends a reconnect grace: a viewer still attached when it is called (its
    stream ended at a resize) is the last to leave, and its leave waits for the close."""
    kept = _SlowClose(_resize_run(), delay=0.2)
    order: list[str] = []
    broadcast = StreamBroadcast(
        lambda: _wrap(kept),
        settle=0.0,
        on_resize="end",
        resize_grace=0.3,
        on_stream_closed=lambda: order.append("hook"),
        name="test",
    )
    viewer = broadcast.subscribe()
    assert await asyncio.wait_for(anext(viewer), 3)
    async with asyncio.timeout(2):
        while broadcast._grace_handle is None:
            await asyncio.sleep(0.005)
    closer = asyncio.create_task(broadcast.aclose())
    await asyncio.sleep(0)
    await asyncio.wait_for(_chunks(viewer), 2)
    order.append("leave returned")
    await asyncio.wait_for(closer, 1)
    assert kept.closed
    assert order == ["hook", "leave returned"], "the leave waits for the close"
    await asyncio.sleep(0.35)  # past the grace
    assert order == ["hook", "leave returned"], "the grace's expiry closes nothing"


async def test_a_viewer_joining_while_aclose_waits_gets_the_next_stream() -> None:
    """``aclose`` releases the viewers attached when it is called and waits for that close
    only: a viewer joining meanwhile starts the next stream, which stays open for it."""
    closing = _SlowClose(settled(40), delay=0.2)
    following = _Gated(settled(40))
    opened: list[FakeStream] = []
    order: list[str] = []

    async def open_stream() -> FakeStream:
        opened.append(following if opened else closing)
        return opened[-1]

    broadcast = StreamBroadcast(
        open_stream, settle=0.0, on_stream_closed=lambda: order.append("hook"), name="test"
    )
    first = broadcast.subscribe()
    assert await asyncio.wait_for(anext(first), 3)
    closer = asyncio.create_task(broadcast.aclose())
    await asyncio.wait_for(closing.closing.wait(), 2)
    async with contextlib.aclosing(broadcast.subscribe()) as joiner:
        reader = asyncio.create_task(anext(joiner))
        await asyncio.wait_for(closer, 1)
        order.append("aclose returned")
        assert closing.closed
        assert order == ["hook", "aclose returned"], "the closed stream's hook only"
        await asyncio.wait_for(_chunks(first), 1)  # the viewer attached at the call is released
        following.go.set()
        assert await asyncio.wait_for(reader, 3), "the next stream's data, not its end"
        assert opened == [closing, following]
        assert broadcast.running
        assert not following.closed, "aclose leaves the joiner's stream to it"
    await _until_closed(following, 1)
    assert order == ["hook", "aclose returned", "hook"], "the last leave closes it"


async def test_viewers_that_resubscribe_at_once_cannot_hold_aclose() -> None:
    """Two viewers that subscribe again as soon as their stream ends: ``aclose`` returns
    after the one close it waits for, and their next stream opens once."""
    opened: list[FakeStream] = []

    async def open_stream() -> FakeStream:
        opened.append(_SlowClose(settled(40), delay=0.2))
        return opened[-1]

    broadcast = StreamBroadcast(open_stream, settle=0.0, name="test")
    stop = asyncio.Event()

    async def viewer() -> None:
        while not stop.is_set():
            async for _ in broadcast.subscribe():
                pass

    viewers = [asyncio.create_task(viewer()) for _ in range(2)]
    try:
        async with asyncio.timeout(2):
            while broadcast.subscribers < 2 or not broadcast.header:
                await asyncio.sleep(0.01)
        async with asyncio.timeout(1):
            await broadcast.aclose()
        assert opened[0].closed
        assert len(opened) == 2, "one stream opened for the viewers during aclose"
        assert broadcast.running, "the viewers keep the next stream"
    finally:
        stop.set()
        for task in viewers:
            task.cancel()
        await asyncio.gather(*viewers, return_exceptions=True)
    await broadcast.aclose()
    assert all(stream.closed for stream in opened)


@pytest.mark.parametrize("consumers", [3, 4])
async def test_viewers_that_leave_and_rejoin_at_once_cannot_hold_aclose(consumers: int) -> None:
    """Viewers that each read a chunk or give up, leave and subscribe again at once keep
    opening and stopping streams: ``aclose`` still returns."""
    opened: list[FakeStream] = []

    async def open_stream() -> FakeStream:
        await asyncio.sleep(0.02)
        opened.append(_SlowClose(settled(400), delay=0.05))
        return opened[-1]

    broadcast = StreamBroadcast(open_stream, settle=0.0, name="test")
    stop = asyncio.Event()

    async def viewer() -> None:
        while not stop.is_set():
            async with contextlib.aclosing(broadcast.subscribe()) as live:
                with contextlib.suppress(TimeoutError, StopAsyncIteration):
                    async with asyncio.timeout(0.03):
                        await anext(live)
            await asyncio.sleep(0)  # a join on a started stream does not suspend

    viewers = [asyncio.create_task(viewer()) for _ in range(consumers)]
    try:
        async with asyncio.timeout(2):
            while len(opened) < 3:
                await asyncio.sleep(0.01)
        async with asyncio.timeout(1):
            await broadcast.aclose()
    finally:
        stop.set()
        for task in viewers:
            task.cancel()
        await asyncio.gather(*viewers, return_exceptions=True)
    await broadcast.aclose()
    assert all(stream.closed for stream in opened)


class _HeldClose(_SlowClose):
    """A stream whose close waits for ``go``."""

    def __init__(self, frames: list[MediaFrame]) -> None:
        super().__init__(frames, delay=0.0)
        self.go = asyncio.Event()

    async def aclose(self) -> None:
        self.closing.set()
        await self.go.wait()
        self.closed = True


async def test_aclose_leaves_a_stream_stopped_during_its_second_wait_to_its_own_close() -> None:
    """``aclose`` waits for the streams being stopped at its call, then once for those
    another leave stopped during that wait, and returns: a stream stopped during the
    second wait closes after it."""
    held = _HeldClose(settled(40))
    streams = [_SlowClose(settled(40), delay=0.1), _SlowClose(settled(40), delay=0.3), held]
    opened: list[FakeStream] = []

    async def open_stream() -> FakeStream:
        opened.append(streams[len(opened)])
        return opened[-1]

    broadcast = StreamBroadcast(open_stream, settle=0.0, name="test")
    first = broadcast.subscribe()
    assert await asyncio.wait_for(anext(first), 3)
    closer = asyncio.create_task(broadcast.aclose())
    first_left = asyncio.create_task(_chunks(first))
    await asyncio.wait_for(streams[0].closing.wait(), 1)
    await asyncio.sleep(0)
    assert broadcast.subscribers == 0, "the released viewer has left"
    joiner = broadcast.subscribe()
    assert await asyncio.wait_for(anext(joiner), 2)
    joiner_left = asyncio.create_task(joiner.aclose())  # stops the joiner's stream
    await asyncio.wait_for(streams[1].closing.wait(), 1)
    await _until_closed(streams[0], 1)
    await asyncio.sleep(0.02)  # aclose wakes for its second wait
    assert not closer.done()
    assert [stream.closed for stream in opened] == [True, False]
    late = broadcast.subscribe()
    assert await asyncio.wait_for(anext(late), 2)
    late_left = asyncio.create_task(late.aclose())  # stops the late viewer's stream
    await asyncio.wait_for(held.closing.wait(), 1)
    await asyncio.wait_for(closer, 1)
    assert [stream.closed for stream in opened] == [True, True, False], "two waits, no third"
    held.go.set()
    await asyncio.wait_for(asyncio.gather(first_left, joiner_left, late_left), 1)
    assert opened == streams
    assert held.closed
    assert not broadcast.running


async def test_aclose_waits_for_a_stream_a_viewer_opened_and_left_during_it() -> None:
    """A viewer that joins while ``aclose`` waits for the last leave's close and leaves
    before that close ends stops its own stream: ``aclose`` returns once that stream has
    closed too, with its hook run."""
    streams = [_SlowClose(settled(40), delay=0.2), _SlowClose(settled(40), delay=0.4)]
    opened: list[FakeStream] = []
    order: list[str] = []

    async def open_stream() -> FakeStream:
        opened.append(streams[len(opened)])
        return opened[-1]

    broadcast = StreamBroadcast(
        open_stream, settle=0.0, on_stream_closed=lambda: order.append("hook"), name="test"
    )
    first = broadcast.subscribe()
    assert await asyncio.wait_for(anext(first), 3)
    first_leave = asyncio.create_task(first.aclose())
    await asyncio.wait_for(streams[0].closing.wait(), 2)
    closer = asyncio.create_task(broadcast.aclose())
    await asyncio.sleep(0)  # aclose waits for the leave's close
    joiner = broadcast.subscribe()
    assert await asyncio.wait_for(anext(joiner), 2), "the next stream's data"
    joiner_leave = asyncio.create_task(joiner.aclose())
    await asyncio.wait_for(streams[1].closing.wait(), 1)
    assert not streams[0].closed, "the joiner left before the first close ended"
    await asyncio.wait_for(closer, 2)
    order.append("aclose returned")
    assert opened == streams
    assert not broadcast.running
    assert all(stream.closed for stream in streams)
    assert order == ["hook", "hook", "aclose returned"]
    await asyncio.wait_for(asyncio.gather(first_leave, joiner_leave), 1)


async def _chunks(gen: AsyncIterator[bytes]) -> list[bytes]:
    return [chunk async for chunk in gen]


async def test_a_stream_that_ends_finishes_its_close_before_its_viewers_are_released() -> None:
    """The viewers' end follows the stream's close: their leave does not cut it short."""
    stream = _SlowClose(settled(4), delay=0.1, hold=False)
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, name="test")
    assert [chunk async for chunk in broadcast.subscribe()]
    assert stream.closed, "the close ran to its end"


async def test_an_async_close_hook_is_not_awaited_and_warned_about_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A hook returning a coroutine gets it closed (no never-awaited warning) and one
    warning per broadcast, however many streams close."""
    ran: list[int] = []
    returned: list[Any] = []

    async def body() -> None:
        ran.append(1)  # pragma: no cover - never awaited

    def hook() -> Any:
        returned.append(body())
        return returned[-1]

    stream = FakeStream(settled(4))
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, on_stream_closed=hook)
    with caplog.at_level(logging.DEBUG):
        for count in (1, 2):
            stream.closed = False
            assert [chunk async for chunk in broadcast.subscribe()]
            async with asyncio.timeout(2):
                while len(returned) < count:
                    await asyncio.sleep(0.01)
    assert ran == []
    assert all(coro.cr_frame is None for coro in returned), "each coroutine was closed"
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert [r.name for r in warnings] == [broadcast_module.__name__]
    assert "on_stream_closed returned an awaitable" in warnings[0].getMessage()


async def test_without_a_close_hook_a_stream_end_logs_nothing_about_it(
    caplog: pytest.LogCaptureFixture,
) -> None:
    stream = FakeStream(settled(4))
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, name="test")
    with caplog.at_level(logging.DEBUG):
        assert [chunk async for chunk in broadcast.subscribe()]
        await asyncio.sleep(0.05)
    assert stream.closed
    assert not [r for r in caplog.records if "on_stream_closed" in r.getMessage()]


class _SpeakerStream(FakeStream):
    """A stream offering a speaker: ``talkback_ready`` and ``async_talkback``."""

    talkback_ready = True

    @contextlib.asynccontextmanager
    async def async_talkback(self, talkback: object) -> AsyncIterator[object]:
        yield ("speaker", talkback)


class _ReadyOnly(FakeStream):
    talkback_ready = True


class _NotReady(_SpeakerStream):
    """A speaker without its own readiness per descriptor, not ready."""

    talkback_ready = False


class _Forwarding:
    """A consumer's wrapper: forwards every attribute but iteration and close."""

    def __init__(self, stream: FakeStream) -> None:
        self._stream = stream

    def __getattr__(self, name: str) -> Any:
        return getattr(self._stream, name)

    def __aiter__(self) -> AsyncIterator[MediaFrame]:
        return self._stream.__aiter__()

    async def aclose(self) -> None:
        await self._stream.aclose()


_FULL = SimpleNamespace(push_to_talk=False)
_HALF = SimpleNamespace(push_to_talk=True)


class _ReasonStream(_SpeakerStream):
    """A speaker that names its own readiness per descriptor, as a MediaStream does."""

    talkback_ready = False
    live_audio = "aac_eld"

    def talkback_unready_reason(self, talkback: Any) -> str | None:
        return None if talkback.push_to_talk else "needs AAC-LC"


@pytest.mark.parametrize(
    ("make", "talk", "reason"),
    [
        (lambda: _SpeakerStream(settled(40), hold=True), _FULL, None),
        (lambda: _Forwarding(_SpeakerStream(settled(40), hold=True)), _FULL, None),
        (lambda: _ReadyOnly(settled(40), hold=True), _FULL, "Open the live view"),
        (lambda: FakeStream(settled(40), hold=True), _FULL, "Open the live view"),
        (lambda: _NotReady(settled(40), hold=True), _FULL, "AAC-LC"),
        (lambda: _SpeakerStream(settled(40), hold=True), _HALF, "full-duplex talkback only"),
        (lambda: _ReasonStream(settled(40), hold=True), _HALF, None),
        (lambda: _ReasonStream(settled(40), hold=True), _FULL, "needs AAC-LC"),
    ],
    ids=[
        "speaker",
        "forwarded",
        "no-speaker",
        "plain",
        "two-members-not-ready",
        "two-members-half-duplex",
        "own-reason-ready",
        "own-reason-unready",
    ],
)
async def test_talkback_uses_any_stream_that_offers_a_speaker(
    make: Any, talk: Any, reason: str | None
) -> None:
    """Talkback checks what the stream offers, not its type, so a wrapper forwarding the
    speaker works; a stream without its own readiness per descriptor offers full duplex
    only."""
    stream = make()
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, name="test")
    assert broadcast.talkback_unready_reason(talk) == "Open the live view before starting talkback"
    async with contextlib.aclosing(broadcast.subscribe()) as live:
        assert await asyncio.wait_for(anext(live), 3)
        unready = broadcast.talkback_unready_reason(talk)
        if reason is None:
            assert unready is None
            async with broadcast.async_talkback(talk) as speaker:
                got: object = speaker
                assert got == ("speaker", talk), "the stream's own speaker"
        else:
            assert reason in (unready or "")
            with pytest.raises(UnsupportedError, match=reason):
                async with broadcast.async_talkback(talk):
                    pytest.fail("talkback opened on a stream not ready for it")
    await broadcast.aclose()


@pytest.mark.parametrize(
    ("make", "ready", "audio"),
    [
        (lambda: _SpeakerStream(settled(40), hold=True), True, None),
        (lambda: _ReadyOnly(settled(40), hold=True), False, None),
        (lambda: _ReasonStream(settled(40), hold=True), False, "aac_eld"),
    ],
    ids=["speaker", "no-speaker", "own-reason"],
)
async def test_talkback_ready_and_live_audio_follow_the_subscribed_stream(
    make: Any, ready: bool, audio: str | None
) -> None:
    stream = make()
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, name="test")
    assert (broadcast.talkback_ready, broadcast.live_audio) == (False, None)
    async with contextlib.aclosing(broadcast.subscribe()) as live:
        assert await asyncio.wait_for(anext(live), 3)
        assert (broadcast.talkback_ready, broadcast.live_audio) == (ready, audio)
    await broadcast.aclose()


async def test_a_closed_streams_speaker_is_not_offered_while_the_next_one_opens() -> None:
    """A viewer waiting for the next open has no speaker: the closed stream's is gone."""
    first = _SpeakerStream(settled(4))
    entered = asyncio.Event()
    calls = 0

    async def open_stream() -> FakeStream:
        nonlocal calls
        calls += 1
        if calls == 1:
            return first
        entered.set()
        await asyncio.Event().wait()
        raise AssertionError  # pragma: no cover

    broadcast = StreamBroadcast(open_stream, settle=0.0, name="test")
    assert [chunk async for chunk in broadcast.subscribe()]
    assert first.closed
    async with contextlib.aclosing(broadcast.subscribe()) as live:
        reader = asyncio.create_task(anext(live))
        await asyncio.wait_for(entered.wait(), 2)
        assert broadcast.subscribers == 1
        assert not broadcast.talkback_ready, "the closed stream's speaker is gone"
        reader.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await reader
    await broadcast.aclose()


class _SlowSpeaker(_SpeakerStream):
    """A speaker stream whose close takes 0.2 s; ``closing`` is set when it begins."""

    def __init__(self) -> None:
        super().__init__(settled(40), hold=True)
        self.closing = asyncio.Event()

    async def aclose(self) -> None:
        self.closing.set()
        await asyncio.sleep(0.2)
        self.closed = True


async def test_a_closing_streams_speaker_is_not_offered_while_it_closes() -> None:
    """A viewer joining while the last leave still closes a speaker stream, its own open
    pending, gets no speaker from the stream being closed."""
    first = _SlowSpeaker()
    entered = asyncio.Event()
    calls = 0

    async def open_stream() -> FakeStream:
        nonlocal calls
        calls += 1
        if calls == 1:
            return first
        entered.set()
        await asyncio.Event().wait()
        raise AssertionError  # pragma: no cover

    broadcast = StreamBroadcast(open_stream, settle=0.0, name="test")
    viewer = broadcast.subscribe()
    assert await asyncio.wait_for(anext(viewer), 3)
    leave = asyncio.create_task(viewer.aclose())
    await asyncio.wait_for(first.closing.wait(), 2)
    async with contextlib.aclosing(broadcast.subscribe()) as live:
        reader = asyncio.create_task(anext(live))
        await asyncio.wait_for(entered.wait(), 2)
        assert not first.closed, "still closing"
        assert not broadcast.talkback_ready, "the closing stream's speaker is not offered"
        talk: Any = _FULL
        assert broadcast.talkback_unready_reason(talk) == (
            "Open the live view before starting talkback"
        )
        reader.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await reader
    await asyncio.wait_for(leave, 2)
    await broadcast.aclose()


# ── silence in a gap of the camera's audio ───────────────────────────────────


class _FillsGaps(FakeStream):
    """A stream that asks for silence in its audio's gaps, as a WebRTC live stream does."""

    fill_audio_gaps: Any = True


def with_a_gap(*, codec: VideoCodec = VideoCodec.HEVC, start: int = 1000) -> list[MediaFrame]:
    """10 s of video whose audio stays away for the 4 s in the middle."""
    frames: list[MediaFrame] = []
    for n in range(250):
        ms = start + n * 40
        frames.append(replace(video(keyframe=n % 25 == 0, ms=ms), codec=codec))
        if not 3000 <= ms - start < 7000:
            frames.append(MediaFrame(MediaKind.AUDIO, b"\xff\xf1" + b"\x5a" * 60, timestamp_ms=ms))
    return frames


async def _silent_frames(broadcast: StreamBroadcast) -> int:
    """Read the stream to its end; the silent frames after the camera's first audio."""
    data = b"".join([chunk async for chunk in broadcast.subscribe()])
    return data[data.index(b"\x5a" * 60) :].count(SILENT_AAC_FRAME)


async def test_only_a_webrtc_live_stream_asks_for_silence_in_gaps() -> None:
    assert RtcLiveStream.fill_audio_gaps is True
    assert not hasattr(MediaStream, "fill_audio_gaps")


@pytest.mark.parametrize(("asks", "silent"), [(True, 62), (False, 0), (None, 0), (object(), 0)])
async def test_a_gap_is_filled_for_the_stream_that_asks(asks: object, silent: int) -> None:
    stream = _FillsGaps(with_a_gap())
    stream.fill_audio_gaps = asks
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, queue_chunks=5000)
    assert await _silent_frames(broadcast) == silent


async def test_the_next_stream_of_a_broadcast_decides_for_itself() -> None:
    """A camera whose live view changes its transport between two opens."""
    streams = [_FillsGaps(with_a_gap()), FakeStream(with_a_gap()), _FillsGaps(with_a_gap())]
    broadcast = StreamBroadcast(lambda: _wrap(streams.pop(0)), settle=0.0, queue_chunks=5000)
    assert [await _silent_frames(broadcast) for _ in range(3)] == [62, 0, 62]


async def test_a_stream_opened_while_the_last_one_ends_decides_for_itself() -> None:
    streams = [_FillsGaps(settled(40), hold=True), FakeStream(with_a_gap())]
    broadcast = StreamBroadcast(lambda: _wrap(streams.pop(0)), settle=0.0, queue_chunks=5000)
    first = broadcast.subscribe()
    await anext(first)
    async with asyncio.timeout(5):
        _, silent = await asyncio.gather(broadcast.aclose(), _silent_frames(broadcast))
    assert (silent, streams) == (0, [])
    await first.aclose()


@pytest.mark.parametrize(("kind", "silent"), [(_FillsGaps, 62), (FakeStream, 0)])
async def test_the_fill_goes_on_after_a_codec_change(kind: type[FakeStream], silent: int) -> None:
    first = with_a_gap()[:100]
    stream = kind([*first, *with_a_gap(codec=VideoCodec.H264, start=20_000)])
    broadcast = StreamBroadcast(lambda: _wrap(stream), settle=0.0, queue_chunks=5000)
    async for _ in broadcast.subscribe():
        pass
    assert broadcast.ended_by_codec_change
    assert await _silent_frames(broadcast) == silent


async def test_a_capture_keeps_the_gap() -> None:
    """A clip is a file: nothing waits for its audio."""
    broadcast = StreamBroadcast(lambda: _wrap(_FillsGaps(with_a_gap())), settle=0.0)
    data = bytearray()

    async def write(chunk: bytes) -> None:
        data.extend(chunk)

    clip = await broadcast.async_capture(9, write)
    assert SILENT_AAC_FRAME not in data
    assert clip.audio_frames == 125
