"""``rtc/live_stream.py``: a live view over an RTC media call, as a stream object."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any, cast

import pytest

from eufy_home_security.exceptions import CommunicationError, DeviceTimeoutError, ProtocolError
from eufy_home_security.p2p.media import MediaKind, VideoCodec
from eufy_home_security.rtc.frame_crypto import MediaCipher
from eufy_home_security.rtc.live_media import RtcMediaReceiver
from eufy_home_security.rtc.live_stream import RtcLiveStream
from eufy_home_security.rtc.media import RtcpApp
from eufy_home_security.testing.rtc import PipeIce
from eufy_home_security.testing.rtc_media import (
    MEDIA_IV,
    MEDIA_KEY,
    STREAM_HEARTBEAT,
    VIDEO_SSRC,
    FakeRtcMediaSender,
    aac_frame,
    annex_b,
    delta_frame,
    keyframe,
)


class Stops:
    def __init__(self, *, fail: bool = False) -> None:
        self.count = 0
        self.fail = fail

    async def __call__(self) -> None:
        self.count += 1
        if self.fail:
            raise CommunicationError("hang-up not sent")


def pair() -> tuple[PipeIce, PipeIce]:
    client, device = PipeIce(), PipeIce()
    client.peer, device.peer = device, client
    return client, device


def stream(
    ice: PipeIce,
    stop: Callable[[], Awaitable[None]],
    *,
    first: float = 2.0,
    idle: float = 2.0,
    queue: int = 250,
    log_name: str = "station",
    channel: int | None = None,
) -> RtcLiveStream:
    receiver = RtcMediaReceiver(MediaCipher(MEDIA_KEY, MEDIA_IV), trailer_channel=0)
    return RtcLiveStream(
        ice,
        receiver,
        stop=stop,
        first_frame_timeout=first,
        idle_timeout=idle,
        queue_frames=queue,
        log_name=log_name,
        channel=channel,
    )


async def send(device: PipeIce, datagrams: list[bytes]) -> None:
    for d in datagrams:
        await device.send(d)


async def test_the_wait_for_the_first_frame_starts_over_once_the_open_succeeded() -> None:
    client, _device = pair()
    live = stream(client, Stops(), first=0.4)
    try:
        await asyncio.sleep(0.3)
        live.opened()
        began = time.monotonic()
        with pytest.raises(DeviceTimeoutError):
            await anext(live)
        assert time.monotonic() - began >= 0.38
    finally:
        await live.aclose()


async def test_a_failed_reports_task_does_not_leave_the_close() -> None:
    class Failing:
        async def run(self) -> None:
            raise ValueError("report")

    client, _device = pair()
    stop = Stops()
    receiver = RtcMediaReceiver(MediaCipher(MEDIA_KEY, MEDIA_IV), trailer_channel=0)
    live = RtcLiveStream(client, receiver, stop=stop, feedback=cast(Any, Failing()))
    await asyncio.sleep(0)
    await live.aclose()
    assert live._ice is client
    assert client.closed


async def test_frames_arrive_with_the_codec_keyframe_first_and_stop_hangs_up() -> None:
    client, device = pair()
    stop = Stops()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    key, after = keyframe(VideoCodec.H264), delta_frame(VideoCodec.H264)
    async with asyncio.timeout(5):
        live = stream(client, stop)
        await send(device, tx.access_unit(delta_frame(VideoCodec.H264, seed=9), 0))
        await send(device, tx.access_unit(key, 3000) + tx.access_unit(after, 6000))
        frames = [await anext(live), await anext(live)]
        await live.aclose()
        await live.aclose()
    assert [(f.kind, f.codec, f.is_keyframe) for f in frames] == [
        (MediaKind.VIDEO, VideoCodec.H264, True),
        (MediaKind.VIDEO, VideoCodec.H264, False),
    ]
    assert [f.data for f in frames] == [annex_b(key), annex_b(after)]
    assert stop.count == 1
    assert client.closed
    assert live.closed
    assert not live.ended
    assert not live.end_frame


async def test_the_context_manager_stops_the_call() -> None:
    client, device = pair()
    stop = Stops()
    tx = FakeRtcMediaSender(VideoCodec.HEVC)
    async with asyncio.timeout(5):
        async with stream(client, stop) as live:
            await send(device, tx.access_unit(keyframe(VideoCodec.HEVC), 0))
            frame = await anext(live)
    assert frame.codec is VideoCodec.HEVC
    assert stop.count == 1


async def test_iteration_ends_after_close_and_a_failing_hangup_is_not_raised() -> None:
    client, device = pair()
    stop = Stops(fail=True)
    live = stream(client, stop)
    tx = FakeRtcMediaSender(VideoCodec.H264)
    await send(device, tx.access_unit(keyframe(VideoCodec.H264), 0))
    await asyncio.sleep(0.05)
    await live.aclose()
    assert stop.count == 1
    with pytest.raises(StopAsyncIteration):
        await anext(live)


@pytest.mark.parametrize("before", ["open", "closed", "failed"])
async def test_an_aborted_stream_raises_the_error_next_and_stops_once(before: str) -> None:
    """Abort hands its error to the reader (queued frames dropped) and closes; a stream
    that failed unread keeps its own error and still counts as aborted (no stop of its
    own ran yet); on a stream already closed it only closes."""
    client, device = pair()
    stop = Stops()
    live = stream(client, stop)
    tx = FakeRtcMediaSender(VideoCodec.H264)
    await send(device, tx.access_unit(keyframe(VideoCodec.H264), 0))
    await asyncio.sleep(0.05)
    if before == "closed":
        await live.aclose()
    elif before == "failed":
        await device.close()
        await asyncio.sleep(0.05)
        assert live.closed  # failed, not yet read nor stopped
        assert stop.count == 0
    await live.abort(CommunicationError("hung up"))
    assert live.aborted is (before != "closed")
    assert live.closed
    assert client.closed
    assert stop.count == 1
    if before == "closed":
        with pytest.raises(StopAsyncIteration):
            await anext(live)
    else:
        with pytest.raises(CommunicationError) as caught:
            await anext(live)
        assert str(caught.value) == ("hung up" if before == "open" else "RTC media connection lost")


async def test_no_media_within_the_first_frame_wait_is_a_timeout() -> None:
    client, _device = pair()
    stop = Stops()
    live = stream(client, stop, first=0.05)
    async with asyncio.timeout(1):
        with pytest.raises(DeviceTimeoutError, match="no RTC media"):
            await anext(live)
    assert live.closed
    assert stop.count == 1


async def test_media_without_a_keyframe_is_a_protocol_error() -> None:
    client, device = pair()
    stop = Stops()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    live = stream(client, stop, first=0.2)
    async with asyncio.timeout(1):
        await send(device, tx.access_unit(delta_frame(VideoCodec.H264), 0))
        with pytest.raises(ProtocolError, match="no keyframe"):
            await anext(live)
    assert stop.count == 1


async def test_heartbeats_alone_are_no_media() -> None:
    """The station's stream heartbeat arrives from the call's start; without media the
    stream ends as one that got nothing."""
    client, device = pair()
    live = stream(client, Stops(), first=0.2)
    async with asyncio.timeout(1):
        await send(device, [STREAM_HEARTBEAT] * 3)
        with pytest.raises(DeviceTimeoutError, match="no RTC media"):
            await anext(live)
    assert live.receive_stats.heartbeats == 3


async def test_video_under_another_key_is_media_that_decodes_no_keyframe() -> None:
    client, device = pair()
    tx = FakeRtcMediaSender(VideoCodec.H264, key=b"0123456789abcdef")
    live = stream(client, Stops(), first=0.2)
    async with asyncio.timeout(1):
        await send(device, tx.access_unit(keyframe(VideoCodec.H264), 0))
        with pytest.raises(ProtocolError, match="no keyframe"):
            await anext(live)


async def test_the_end_of_a_call_logs_its_receive_counts_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client, device = pair()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    live = stream(client, Stops(), log_name="T8030***0001")
    with caplog.at_level(logging.INFO, logger="eufy_home_security.rtc.live_stream"):
        async with asyncio.timeout(5):
            await send(device, [STREAM_HEARTBEAT, *tx.access_unit(keyframe(VideoCodec.H264), 0)])
            assert (await anext(live)).is_keyframe
            await device.send(RtcpApp(0, 7, b"AZWC", b"\0" * 20).encode())
            await asyncio.sleep(0.05)
            await live.aclose()
            await live.aclose()
    lines = [r for r in caplog.records if r.name == "eufy_home_security.rtc.live_stream"]
    assert [(r.levelno, r.getMessage()) for r in lines] == [
        (
            logging.INFO,
            f"T8030***0001: RTC live call ended: {live.receive_stats.summary()}; audio: none",
        )
    ]
    assert live.receive_stats.rtcp == 1
    assert str(VIDEO_SSRC) not in lines[0].getMessage()


def ended_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if r.name == "eufy_home_security.rtc.live_stream" and r.levelno == logging.INFO
    ]


async def test_a_call_whose_stop_fails_after_no_media_logs_its_counts_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client, device = pair()
    stop = Stops(fail=True)
    live = stream(client, stop, first=0.2)
    with caplog.at_level(logging.INFO, logger="eufy_home_security.rtc.live_stream"):
        async with asyncio.timeout(1):
            await send(device, [STREAM_HEARTBEAT])
            with pytest.raises(DeviceTimeoutError, match="no RTC media"):
                await anext(live)
            await live.aclose()
    assert stop.count == 1
    assert ended_lines(caplog) == [
        f"station: RTC live call ended: {live.receive_stats.summary()}; audio: none"
    ]
    assert "1 heartbeats" in ended_lines(caplog)[0]


async def test_a_close_cancelled_during_the_stop_logs_the_counts_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client, device = pair()
    entered, held = asyncio.Event(), asyncio.Event()

    async def held_stop() -> None:
        entered.set()
        await held.wait()

    live = stream(client, held_stop, first=0.2)
    with caplog.at_level(logging.INFO, logger="eufy_home_security.rtc.live_stream"):
        async with asyncio.timeout(1):
            await send(device, [STREAM_HEARTBEAT])
            await asyncio.sleep(0.05)
            closing = asyncio.create_task(live.aclose())
            await entered.wait()
            closing.cancel()
            with pytest.raises(asyncio.CancelledError):
                await closing
            await live.aclose()
    assert ended_lines(caplog) == [
        f"station: RTC live call ended: {live.receive_stats.summary()}; audio: none"
    ]
    assert client.closed


async def test_the_end_line_names_channel_0(caplog: pytest.LogCaptureFixture) -> None:
    client, _device = pair()
    live = stream(client, Stops(), channel=0)
    with caplog.at_level(logging.INFO, logger="eufy_home_security.rtc.live_stream"):
        async with asyncio.timeout(1):
            await live.aclose()
    expected = (
        f"station: RTC live call on channel 0 ended: {live.receive_stats.summary()}; audio: none"
    )
    assert ended_lines(caplog) == [expected]


async def test_the_audio_lines_name_the_station_and_the_channel(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client, device = pair()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    live = stream(client, Stops(), log_name="T8030***0001", channel=3)
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.rtc"):
        async with asyncio.timeout(1):
            await send(device, tx.access_unit(keyframe(VideoCodec.H264), 0))
            await send(device, [tx.audio_packet(aac_frame(), 0)])
            assert [(await anext(live)).kind for _ in range(2)] == [
                MediaKind.VIDEO,
                MediaKind.AUDIO,
            ]
            await live.aclose()
    assert "T8030***0001: RTC live call on channel 3 audio is AAC-LC: delivered" in caplog.messages
    assert ended_lines(caplog)[0].endswith("; audio: 1 AAC-LC")


async def test_a_quiet_stream_ends() -> None:
    client, device = pair()
    stop = Stops()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    live = stream(client, stop, idle=0.1)
    async with asyncio.timeout(1):
        await send(device, tx.access_unit(keyframe(VideoCodec.H264), 0))
        assert (await anext(live)).is_keyframe
        with pytest.raises(StopAsyncIteration):
            await anext(live)
    assert live.ended
    assert stop.count == 1


async def test_a_lost_connection_raises_after_the_queued_frames() -> None:
    client, device = pair()
    stop = Stops()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    live = stream(client, stop)
    async with asyncio.timeout(5):
        await send(device, tx.access_unit(keyframe(VideoCodec.H264), 0))
        await asyncio.sleep(0.05)
        await device.close()
        assert (await anext(live)).is_keyframe
        with pytest.raises(CommunicationError, match="RTC media connection"):
            await anext(live)
    assert live.closed
    assert stop.count == 1


async def test_a_full_queue_drops_video_until_the_next_keyframe() -> None:
    client, device = pair()
    stop = Stops()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    live = stream(client, stop, queue=2)
    async with asyncio.timeout(5):
        await send(device, tx.access_unit(keyframe(VideoCodec.H264), 0))
        for n in range(4):
            await send(device, tx.access_unit(delta_frame(VideoCodec.H264, seed=n), 3000 * (n + 1)))
        await send(device, tx.access_unit(keyframe(VideoCodec.H264, seed=5), 30_000))
        await asyncio.sleep(0.05)
        first = [await anext(live), await anext(live)]
        await send(device, tx.access_unit(delta_frame(VideoCodec.H264, seed=7), 33_000))
        await send(device, tx.access_unit(keyframe(VideoCodec.H264, seed=8), 36_000))
        later = await anext(live)
        await send(device, tx.access_unit(delta_frame(VideoCodec.H264, seed=9), 39_000))
        resumed = await anext(live)
        await live.aclose()
    assert [f.is_keyframe for f in first] == [True, False]
    assert later.is_keyframe
    assert not resumed.is_keyframe
    assert live.dropped >= 3


async def test_audio_comes_between_the_video_frames() -> None:
    client, device = pair()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    live = stream(client, Stops())
    async with asyncio.timeout(5):
        await send(device, [tx.audio_packet(aac_frame(1), 0)])
        await send(device, tx.access_unit(keyframe(VideoCodec.H264), 0))
        await send(device, [tx.audio_packet(aac_frame(2), 3072)])
        await send(device, tx.access_unit(delta_frame(VideoCodec.H264), 3000))
        frames = [await anext(live) for _ in range(3)]
        await live.aclose()
    assert [f.kind for f in frames] == [MediaKind.VIDEO, MediaKind.AUDIO, MediaKind.VIDEO]
    assert frames[1].data == aac_frame(2)


async def test_audio_wakes_a_waiting_reader() -> None:
    client, device = pair()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    live = stream(client, Stops(), idle=5.0)
    async with asyncio.timeout(2):
        await send(device, tx.access_unit(keyframe(VideoCodec.H264), 0))
        await anext(live)
        waiting = asyncio.ensure_future(anext(live))
        await asyncio.sleep(0.02)
        await send(device, [tx.audio_packet(aac_frame(), 0)])
        assert (await waiting).kind is MediaKind.AUDIO
        await live.aclose()


async def test_audio_alone_does_not_keep_a_stream_open() -> None:
    client, device = pair()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    live = stream(client, Stops(), idle=0.3)
    await send(device, tx.access_unit(keyframe(VideoCodec.H264), 0))

    async def sound() -> None:
        for n in range(200):
            await send(device, [tx.audio_packet(aac_frame(n), 2400 * n)])
            await asyncio.sleep(0.05)

    talking = asyncio.create_task(sound())
    began = time.monotonic()
    try:
        async with asyncio.timeout(3):
            kinds = [f.kind async for f in live]
    finally:
        talking.cancel()
        await live.aclose()
    assert live.ended
    assert 0.25 <= time.monotonic() - began < 1.2
    assert kinds.count(MediaKind.VIDEO) == 1
    assert MediaKind.AUDIO in kinds


async def test_audio_and_video_queue_apart() -> None:
    """A slow reader loses no picture to the sound, and no sound to the pictures."""
    client, device = pair()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    live = stream(client, Stops(), queue=2)
    picture, sound = MediaKind.VIDEO, MediaKind.AUDIO

    async def play(first: int) -> None:
        await send(
            device, [tx.audio_packet(aac_frame(n), 3072 * n) for n in range(first, first + 4)]
        )
        for n in range(first + 1, first + 4):
            await send(device, tx.access_unit(delta_frame(VideoCodec.H264), 5760 * n))
        await asyncio.sleep(0.05)

    async with asyncio.timeout(5):
        await send(device, tx.access_unit(keyframe(VideoCodec.H264), 0))
        await play(0)
        assert (live.audio_dropped, live.dropped) == (2, 2)
        kinds = [(await anext(live)).kind for _ in range(4)]
        assert kinds == [picture, sound, sound, picture]
        await send(device, tx.access_unit(keyframe(VideoCodec.H264), 5760 * 4))
        await play(4)
        assert (live.audio_dropped, live.dropped) == (4, 4)
        kinds = [(await anext(live)).kind for _ in range(4)]
        assert kinds == [picture, sound, sound, picture]
        await live.aclose()


async def test_the_feedback_counts_no_audio_as_a_frame() -> None:
    """Else a picture that stands would ask for no keyframe while the sound goes on."""

    class Watcher:
        def __init__(self) -> None:
            self.seen: list[bool] = []

        def fed(self, *, frames: bool) -> None:
            self.seen.append(frames)

        async def run(self) -> None:
            await asyncio.Event().wait()

    client, device = pair()
    watcher = Watcher()
    receiver = RtcMediaReceiver(None, trailer_channel=0)
    live = RtcLiveStream(client, receiver, stop=Stops(), feedback=cast(Any, watcher))
    tx = FakeRtcMediaSender(VideoCodec.H264, key=None)
    async with asyncio.timeout(5):
        unit = tx.access_unit(keyframe(VideoCodec.H264, size=20), 0)
        await send(device, [*unit, tx.audio_packet(aac_frame(1), 0)])
        frames = [await anext(live), await anext(live)]
        await live.aclose()
    assert [f.kind for f in frames] == [MediaKind.VIDEO, MediaKind.AUDIO]
    assert watcher.seen == [False] * (len(unit) - 1) + [True, False]


async def test_rtcp_reaches_its_handler() -> None:
    client, device = pair()
    seen: list[bytes] = []
    got = asyncio.Event()

    def on_rtcp(packet: bytes) -> None:
        seen.append(packet)
        got.set()

    receiver = RtcMediaReceiver(None, trailer_channel=0)
    live = RtcLiveStream(client, receiver, stop=Stops(), on_rtcp=on_rtcp)
    packet = RtcpApp(0, 7, b"AZWC", b"body").encode()
    async with asyncio.timeout(5):
        await device.send(packet)
        await got.wait()
        await live.aclose()
    assert seen == [packet]


async def test_rtcp_alone_is_no_media() -> None:
    client, device = pair()
    s = stream(client, Stops(), first=0.3)
    try:
        await device.send(RtcpApp(0, 7, b"AZWC", b"\0" * 20).encode())
        with pytest.raises(DeviceTimeoutError):
            await anext(s)
    finally:
        await s.aclose()


async def test_a_stream_whose_stop_closes_the_connection_ends_cleanly() -> None:
    client, _device = pair()

    async def stop() -> None:
        await client.close()
        await asyncio.sleep(0.01)  # the pump sees the closed connection

    s = RtcLiveStream(client, RtcMediaReceiver(None, trailer_channel=0), stop=stop)
    await asyncio.sleep(0)
    await s.aclose()
    with pytest.raises(StopAsyncIteration):
        await anext(s)


async def test_a_cancel_of_the_closer_during_aclose_reaches_it() -> None:
    client, _device = pair()
    closer: asyncio.Task[None] | None = None

    async def stop() -> None:
        assert closer is not None
        asyncio.get_running_loop().call_soon(closer.cancel)  # lands while the pump ends

    s = RtcLiveStream(client, RtcMediaReceiver(None, trailer_channel=0), stop=stop)
    await asyncio.sleep(0)
    closer = asyncio.get_running_loop().create_task(s.aclose())
    await asyncio.wait({closer})
    assert client.closed
    assert closer.cancelled()


async def test_a_keyframe_tap_sees_the_keyframes_from_now_on_beside_the_reader() -> None:
    """A tap gets the stream's video keyframes that arrive while it is open, and the
    reader still gets every frame; leaving the tap lets it go."""
    client, device = pair()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    async with asyncio.timeout(5):
        live = stream(client, Stops())
        await send(device, tx.access_unit(keyframe(VideoCodec.H264, seed=1), 0))
        await anext(live)
        with live.keyframes() as tap:
            await send(device, tx.access_unit(delta_frame(VideoCodec.H264), 3000))
            await send(device, tx.access_unit(keyframe(VideoCodec.H264, seed=2), 6000))
            tapped = await anext(tap)
        assert not live._taps
        await send(device, tx.access_unit(keyframe(VideoCodec.H264, seed=3), 9000))
        read = [await anext(live) for _ in range(3)]
        with pytest.raises(StopAsyncIteration):
            await anext(tap)
        await live.aclose()
    assert tapped.data == annex_b(keyframe(VideoCodec.H264, seed=2))
    assert [f.data for f in read] == [
        annex_b(delta_frame(VideoCodec.H264)),
        annex_b(keyframe(VideoCodec.H264, seed=2)),
        annex_b(keyframe(VideoCodec.H264, seed=3)),
    ]


async def test_a_keyframe_tap_sees_keyframes_the_reader_falls_behind_on() -> None:
    client, device = pair()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    async with asyncio.timeout(5):
        live = stream(client, Stops(), queue=1)
        with live.keyframes() as tap:
            await send(device, tx.access_unit(keyframe(VideoCodec.H264, seed=1), 0))
            await send(device, tx.access_unit(keyframe(VideoCodec.H264, seed=2), 3000))
            tapped = [await anext(tap), await anext(tap)]
        await live.aclose()
    assert [f.data for f in tapped] == [
        annex_b(keyframe(VideoCodec.H264, seed=1)),
        annex_b(keyframe(VideoCodec.H264, seed=2)),
    ]
    assert live.dropped == 1


@pytest.mark.parametrize("end", ["closed", "lost"])
async def test_a_keyframe_tap_ends_with_its_stream(end: str) -> None:
    client, device = pair()
    live = stream(client, Stops())
    async with asyncio.timeout(5):
        with live.keyframes() as tap:
            waiting = asyncio.ensure_future(anext(tap))
            await asyncio.sleep(0.01)
            if end == "closed":
                await live.aclose()
            else:
                await device.close()
            with pytest.raises(StopAsyncIteration):
                await waiting
        await live.aclose()


async def test_a_left_keyframe_tap_ends_with_keyframes_still_queued() -> None:
    client, device = pair()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    live = stream(client, Stops())
    async with asyncio.timeout(5):
        with live.keyframes() as tap:
            await send(device, tx.access_unit(keyframe(VideoCodec.H264, seed=1), 0))
            while not tap._frames:
                await asyncio.sleep(0.01)
        with pytest.raises(StopAsyncIteration):
            await anext(tap)
        await live.aclose()


async def test_a_keyframe_tap_gets_no_keyframe_arriving_after_the_close() -> None:
    """A keyframe that arrives while the close's live stop runs (the connection is still
    read) does not reach a tap: iteration ends with the close."""
    client, device = pair()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    stopping, release = asyncio.Event(), asyncio.Event()

    async def stop() -> None:
        stopping.set()
        await release.wait()

    live = RtcLiveStream(
        client,
        RtcMediaReceiver(MediaCipher(MEDIA_KEY, MEDIA_IV), trailer_channel=0),
        stop=stop,
    )
    async with asyncio.timeout(5):
        with live.keyframes() as tap:
            closing = asyncio.ensure_future(live.aclose())
            await stopping.wait()
            await send(device, tx.access_unit(keyframe(VideoCodec.H264, seed=1), 0))
            await asyncio.sleep(0.05)  # the pump reads it while the stop runs
            with pytest.raises(StopAsyncIteration):
                await anext(tap)
        release.set()
        await closing


async def test_a_keyframe_tap_without_a_keyframe_in_time_is_a_timeout() -> None:
    client, device = pair()
    tx = FakeRtcMediaSender(VideoCodec.H264)
    live = stream(client, Stops())
    async with asyncio.timeout(2):
        with live.keyframes(timeout=0.1) as tap:
            await send(device, tx.access_unit(delta_frame(VideoCodec.H264), 0))
            with pytest.raises(DeviceTimeoutError, match="no keyframe"):
                await anext(tap)
        await live.aclose()
