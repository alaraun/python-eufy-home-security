"""``rtc/live_audio.py``: a live call's audio, as frames on the video's clock."""

from __future__ import annotations

import asyncio
import struct
from itertools import pairwise

import pytest

from eufy_home_security.p2p.broadcast import StreamBroadcast
from eufy_home_security.p2p.encoder import SILENT_AAC_FRAME
from eufy_home_security.p2p.media import LiveAudio, MediaFrame, MediaKind, VideoCodec
from eufy_home_security.p2p.mpegts import AUDIO_PID, TS_PACKET_LEN
from eufy_home_security.rtc.frame_crypto import MediaCipher
from eufy_home_security.rtc.live_audio import MAX_STEPS, audio_framing, playable_frame
from eufy_home_security.rtc.live_call import start_live
from eufy_home_security.rtc.live_media import RtcMediaReceiver
from eufy_home_security.rtc.live_stream import RtcLiveStream
from eufy_home_security.testing.rtc_media import (
    DEVICE_AUDIO_SSRC,
    MEDIA_IV,
    MEDIA_KEY,
    VIDEO_SSRC,
    FakeLiveDevice,
    FakeRtcMediaSender,
    aac_frame,
    delta_frame,
    keyframe,
)

from .test_live_call import OPEN, STOP
from .test_media_call import IV, KEY, StubSignaling, offer, open_call, pair

CODEC = VideoCodec.H264
STEP = 3072
"""One audio frame on the audio's RTP clock (64 ms)."""
BASE = 0x20000
"""The audio's RTP time at the call's first picture."""
NTP = 0xE900_0000 << 32


class Call:
    """A device's sender, the receiver under test and the time between them."""

    def __init__(self, *, key: bytes | None = MEDIA_KEY) -> None:
        self.now = 50.0
        self.tx = FakeRtcMediaSender(CODEC, key=key)
        cipher = None if key is None else MediaCipher(key, MEDIA_IV)
        self.rx = RtcMediaReceiver(cipher, trailer_channel=0, clock=lambda: self.now)
        self.stats = self.rx.stats

    def feed(self, *datagrams: bytes) -> list[MediaFrame]:
        return [frame for d in datagrams for frame in self.rx.feed(d)]

    def picture(self, ms: int, *, key: bool = False, tx: FakeRtcMediaSender | None = None) -> None:
        """A whole video frame at ``ms`` of the video's clock."""
        make = keyframe if key else delta_frame
        self.feed(*(tx or self.tx).access_unit(make(CODEC, seed=ms % 97), 90 * ms))

    def sound(
        self, at: int, seed: int | None = None, *, tx: FakeRtcMediaSender | None = None
    ) -> list[int]:
        """The times of what an audio packet at RTP time ``at`` delivers."""
        frame = aac_frame(at // 480 if seed is None else seed)
        return [f.timestamp_ms for f in self.feed((tx or self.tx).audio_packet(frame, at))]

    def report(self, ssrc: int, rtp: int, seconds: float) -> None:
        """A sender report: ``ssrc``'s RTP time ``rtp`` was ``seconds`` on the device's clock."""
        ntp = NTP + int(seconds * (1 << 32))
        self.feed(struct.pack("!BBHIQIII", 0x80, 200, 6, ssrc, ntp, rtp & 0xFFFFFFFF, 0, 0))


def started(*, key: bytes | None = MEDIA_KEY) -> Call:
    call = Call(key=key)
    call.picture(0, key=True)
    return call


# ── what is delivered ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("payload", "framing"),
    [
        (bytes.fromhex("fff16040017ffc"), LiveAudio.AAC_LC),
        (b"\xff\xf0" + bytes(5), LiveAudio.AAC_LC),
        (b"\xff\xef" + bytes(5), LiveAudio.AAC_ELD),
        (b"\x8c\xf1" + bytes(40), LiveAudio.AAC_ELD),
        (bytes.fromhex("fff16040017f"), None),
        (b"", None),
    ],
)
def test_the_framing_of_received_audio(payload: bytes, framing: LiveAudio | None) -> None:
    assert audio_framing(payload) is framing


@pytest.mark.parametrize("key", [MEDIA_KEY, None], ids=["sealed", "clear"])
def test_a_frame_comes_out_as_a_p2p_stream_gives_it(key: bytes | None) -> None:
    call = started(key=key)
    (frame,) = call.feed(call.tx.audio_packet(aac_frame(5), BASE))
    assert frame == MediaFrame(MediaKind.AUDIO, aac_frame(5), timestamp_ms=0)
    assert not frame.is_keyframe
    assert (call.stats.audio_frames, call.stats.frames) == (1, 1)
    assert call.stats.audio_format == "16000 Hz x1"


def test_the_encoders_silence_is_the_format_that_is_delivered() -> None:
    """A consumer's track goes from the encoder's silence to the camera's audio."""
    assert playable_frame(SILENT_AAC_FRAME) == SILENT_AAC_FRAME


@pytest.mark.parametrize(
    "payload",
    [
        aac_frame(rate_index=3),
        aac_frame(channels=2),
        aac_frame(channels=5),
        aac_frame(profile=0),
        aac_frame()[:-1],
        aac_frame(size=7),
    ],
    ids=["48kHz", "stereo", "5-channels", "main-profile", "cut-short", "header-only"],
)
def test_adts_a_consumers_track_cannot_carry_is_counted_and_dropped(payload: bytes) -> None:
    call = started()
    assert call.feed(call.tx.audio_packet(payload, BASE)) == []
    assert (call.stats.audio_adts, call.stats.audio_unsupported) == (1, 1)
    assert call.stats.audio_frames == 0


def test_the_format_counted_is_the_first_one() -> None:
    call = started()
    call.feed(call.tx.audio_packet(aac_frame(rate_index=3, channels=2), BASE))
    call.sound(BASE + STEP)
    assert call.stats.audio_format == "48000 Hz x2"


def test_a_reserved_rate_index_has_no_rate() -> None:
    call = started()
    assert call.feed(call.tx.audio_packet(aac_frame(rate_index=15), BASE)) == []
    assert call.stats.audio_format == "unknown rate x1"


def test_bytes_behind_the_adts_frame_are_left_out() -> None:
    call = started()
    (frame,) = call.feed(call.tx.audio_packet(aac_frame(1) + b"rest", BASE))
    assert frame.data == aac_frame(1)


def test_audio_that_is_not_adts_is_counted_and_dropped() -> None:
    call = started()
    assert call.feed(call.tx.audio_packet(b"\x8c" + bytes(200), BASE)) == []
    stats = call.stats
    assert (stats.audio, stats.audio_adts, stats.audio_unsupported) == (1, 0, 0)
    assert stats.audio_frames == 0


# ── copies, late packets, losses ─────────────────────────────────────────────


@pytest.mark.parametrize("apart", [0, 480], ids=["same-time", "10-ms-apart"])
def test_copies_of_a_frame_are_delivered_once(apart: int) -> None:
    call = started()
    shown = []
    for n in range(3):
        for copy in range(6):
            shown += call.sound(BASE + n * STEP + copy * apart, seed=n)
    assert shown == [0, 64, 128]
    assert call.stats.audio_copies == 15
    assert call.stats.audio_late == 0


def test_the_same_bytes_a_frame_later_are_another_frame() -> None:
    call = started()
    assert call.sound(BASE, seed=1) + call.sound(BASE + STEP, seed=1) == [0, 64]
    assert call.stats.audio_copies == 0


def test_a_late_frame_is_dropped_and_a_lost_one_leaves_its_gap() -> None:
    call = started()
    assert call.sound(BASE) == [0]
    assert call.sound(BASE + 3 * STEP) == [192]
    assert call.sound(BASE + 2 * STEP) == []
    assert call.sound(BASE + 4 * STEP) == [256]
    assert call.stats.audio_late == 1


def test_another_frame_at_the_same_time_is_late() -> None:
    call = started()
    call.sound(BASE, seed=1)
    assert call.sound(BASE, seed=2) == []
    assert (call.stats.audio_late, call.stats.audio_copies) == (1, 0)


@pytest.mark.parametrize("step", [480, 1024, 1536])
def test_no_more_audio_comes_out_than_fits_the_time(step: int) -> None:
    """Different frames closer than their own duration: one more than fits, at most."""
    call = started()
    shown = []
    for n in range(300):
        call.picture(5000 + n * step // 48)
        shown += call.sound(BASE + n * step, seed=n)
    fits = 300 * step // STEP
    assert fits <= len(shown) <= fits + 2
    assert call.stats.audio_late == 300 - len(shown)


@pytest.mark.parametrize(("back", "shown"), [(STEP, [64]), (STEP + 48, [])])
def test_a_frame_may_overlap_the_audio_before_it_by_one_frame(back: int, shown: list[int]) -> None:
    """Two frames at 0 and 1 ms end at 128 ms: the next one begins at 64 ms or later."""
    call = started()
    assert call.sound(BASE, seed=1) + call.sound(BASE + 48, seed=2) == [0, 1]
    assert call.sound(BASE + 2 * STEP - back, seed=3) == shown


def test_the_rtp_clock_wraps() -> None:
    call = started()
    first = (1 << 32) - STEP
    assert [t for n in range(3) for t in call.sound(first + n * STEP)] == [0, 64, 128]


# ── the video's clock ────────────────────────────────────────────────────────


def test_no_audio_before_the_first_picture() -> None:
    call = Call()
    assert call.sound(BASE) == []
    call.picture(0)
    assert call.sound(BASE + STEP) == []
    assert call.stats.audio_unplaced == 2
    call.picture(500, key=True)
    assert call.sound(BASE + 2 * STEP) == [0]


def test_audio_begins_where_the_video_is_and_runs_by_its_own_steps() -> None:
    """The arrival of each packet does not move it: the steps stay 64 ms."""
    call = started()
    call.picture(400)
    assert call.sound(BASE) == [400]
    call.picture(433)
    assert call.sound(BASE + STEP) == [464]
    call.picture(766)
    assert call.sound(BASE + 2 * STEP) == [528]


def test_the_place_is_the_newest_video_packets_not_the_last_frames() -> None:
    """While the picture waits for a keyframe its packets still tell the time."""
    call = started()
    call.sound(BASE)
    call.tx.access_unit(delta_frame(CODEC), 0)  # lost on the way
    call.now += 1.0
    for ms in range(2000, 3000, 33):
        call.picture(ms)
        call.now += 0.033
    assert call.stats.frames == 1
    other = FakeRtcMediaSender(CODEC, audio_ssrc=7)
    (at,) = call.sound(BASE, tx=other)
    assert at >= 2900


@pytest.mark.parametrize(
    ("jump", "shown"),
    [(-100 * STEP, 640), (100 * STEP, 640), (1 << 31, 640), (4 * STEP, 832)],
    ids=["back", "forward", "far", "a-loss"],
)
def test_a_clock_that_jumps_goes_on_at_the_videos_time(jump: int, shown: int) -> None:
    call = started()
    for n in range(10):
        call.picture(n * 64)
        assert call.sound(BASE + n * STEP) == [n * 64]
    call.picture(640)
    assert call.sound(BASE + 9 * STEP + jump) == [shown]
    assert call.stats.audio_restarts == (shown == 640)
    call.picture(704)
    assert call.sound(BASE + 10 * STEP + jump) == [shown + 64]


@pytest.mark.parametrize(("behind", "shown"), [(500, 64), (501, 565)])
def test_audio_is_put_back_once_it_is_half_a_second_off(behind: int, shown: int) -> None:
    call = started()
    call.sound(BASE)
    call.picture(64 + behind)
    assert call.sound(BASE + STEP) == [shown]


def test_another_ssrc_begins_at_the_videos_time() -> None:
    call = started()
    assert call.sound(BASE) == [0]
    call.picture(300)
    other = FakeRtcMediaSender(CODEC, audio_ssrc=DEVICE_AUDIO_SSRC + 1)
    assert call.sound(BASE + 9600, tx=other) == [300]
    assert call.sound(BASE + 9600 + STEP, tx=other) == [364]
    assert call.stats.audio_restarts == 1
    assert call.stats.audio_steps == {"3072": 1}


def test_audio_ahead_of_a_restarted_video_waits_for_it() -> None:
    """The video's clock goes on 1 ms after its last frame whatever time passed; the audio
    never runs back, so it is dropped until the video reaches it."""
    call = started()
    for n in range(20):
        call.sound(BASE + n * STEP)
        call.now += 0.064
    call.picture(-90_000, key=True, tx=FakeRtcMediaSender(CODEC, ssrc=VIDEO_SSRC + 1))
    assert call.stats.clock_restarts == 1
    assert call.sound(BASE + 20 * STEP) == []
    assert call.stats.audio_late == 1


def test_audio_goes_on_for_a_second_without_video() -> None:
    """By its own steps; the video that comes back finds it where it would have been."""
    call = started()
    shown = []
    for n in range(100):
        shown += call.sound(BASE + n * STEP)
        call.now += 0.064
    assert shown == [n * 64 for n in range(16)]
    assert call.stats.audio_unplaced == 84
    call.picture(6400)
    assert call.sound(BASE + 100 * STEP) == [6400]
    assert call.stats.audio_restarts == 0


def test_a_restart_after_a_long_stall_costs_a_second_of_audio() -> None:
    call = started()
    for n in range(100):
        call.sound(BASE + n * STEP)
        call.now += 0.064
    other = FakeRtcMediaSender(CODEC, ssrc=VIDEO_SSRC + 1)
    shown = []
    for n in range(100, 130):
        call.picture((n - 100) * 64 - 90_000, key=n == 100, tx=other)
        shown.append(call.sound(BASE + n * STEP))
        call.now += 0.064
    assert [n for n, at in enumerate(shown) if not at] == list(range(15))


def test_another_videos_packets_do_not_keep_the_audio_going() -> None:
    call = started()
    call.sound(BASE)
    other = FakeRtcMediaSender(CODEC, ssrc=VIDEO_SSRC + 1, key=bytes(16))
    call.picture(0, key=True, tx=other)  # does not open: its video is not shown
    for n in range(1, 40):
        call.now += 0.064
        call.feed(*other.access_unit(delta_frame(CODEC), 90 * 64 * n))
        call.sound(BASE + n * STEP)
    assert (call.stats.frames, call.stats.audio_frames) == (1, 16)


def test_a_clock_that_jumps_while_no_video_comes_is_not_followed() -> None:
    """Else every later frame is behind the one that jumped."""
    call = started()
    assert call.sound(BASE) == [0]
    call.now += 0.7
    assert call.sound(BASE + 1000 * STEP) == []
    call.picture(764)
    assert call.sound(BASE + 1001 * STEP) == [764]


def test_packets_of_a_video_not_shown_yet_do_not_move_the_audio() -> None:
    call = started()
    call.sound(BASE)
    other = FakeRtcMediaSender(CODEC, ssrc=VIDEO_SSRC + 1)
    call.feed(*other.access_unit(delta_frame(CODEC), 90 * 5000))
    assert call.sound(BASE + STEP) == [64]
    call.picture(20_000, tx=FakeRtcMediaSender(CODEC, sequence=9))
    assert call.stats.frames == 1
    assert call.sound(BASE + 2 * STEP) == [128]


# ── sender reports ───────────────────────────────────────────────────────────


def test_sender_reports_put_the_audio_where_it_was_recorded() -> None:
    call = started()
    call.picture(1000)
    call.report(VIDEO_SSRC, 90 * 1000, 10.0)
    call.report(DEVICE_AUDIO_SSRC, BASE, 9.8)
    assert call.sound(BASE) == [800]
    assert call.sound(BASE + STEP) == [864]
    assert call.stats.audio_offset_ms == -136


def test_reports_that_come_later_move_the_audio_once() -> None:
    call = started()
    call.picture(1000)
    assert call.sound(BASE) == [1000]
    call.report(VIDEO_SSRC, 90 * 1000, 10.0)
    assert call.sound(BASE + STEP) == [1064]
    call.report(DEVICE_AUDIO_SSRC, BASE + 2 * STEP, 10.328)
    assert call.sound(BASE + 2 * STEP) == [1328]
    assert call.sound(BASE + 3 * STEP) == [1392]
    assert call.stats.audio_restarts == 1


@pytest.mark.parametrize(("off", "shown"), [(0.050, 64), (0.052, 116)])
def test_a_small_difference_between_reports_keeps_the_steps_even(off: float, shown: int) -> None:
    call = started()
    call.report(VIDEO_SSRC, 0, 10.0)
    call.report(DEVICE_AUDIO_SSRC, BASE, 10.0)
    assert call.sound(BASE) == [0]
    call.report(DEVICE_AUDIO_SSRC, BASE, 10.0 + off)
    assert call.sound(BASE + STEP) == [shown]


@pytest.mark.parametrize(("off", "shown"), [(1.0, 1000), (1.1, 0), (9.0, 0), (-9.0, 0), (3e8, 0)])
def test_reports_of_two_clocks_are_not_used(off: float, shown: int) -> None:
    call = started()
    call.report(VIDEO_SSRC, 0, 10.0)
    call.report(DEVICE_AUDIO_SSRC, BASE, 10.0 + off)
    assert call.sound(BASE) == [shown]


@pytest.mark.parametrize(
    ("first", "then", "shown"),
    [(0.9, 1.5, [1564]), (0.9, 1.6, []), (1.2, 1.2, [64]), (1.6, 0.9, [964])],
    ids=["kept", "left", "never-taken", "taken-later"],
)
def test_reports_in_use_are_kept_a_little_past_their_bound(
    first: float, then: float, shown: list[int]
) -> None:
    call = started()
    call.report(VIDEO_SSRC, 0, 10.0)
    call.report(DEVICE_AUDIO_SSRC, BASE, 10.0 + first)
    call.sound(BASE)
    call.picture(64)
    call.report(DEVICE_AUDIO_SSRC, BASE, 10.0 + then)
    assert call.sound(BASE + STEP) == shown


def test_reports_once_left_are_taken_again_at_the_smaller_bound() -> None:
    call = started()
    call.picture(5000)
    call.report(VIDEO_SSRC, 90 * 5000, 10.0)
    shown = []
    for n, off in enumerate([-0.9, -1.6, -1.2]):
        call.report(DEVICE_AUDIO_SSRC, BASE, 10.0 + off)
        shown += call.sound(BASE + n * STEP)
    assert shown == [4100, 5000, 5064]


def test_another_ssrcs_reports_begin_at_the_smaller_bound() -> None:
    call = started()
    call.report(VIDEO_SSRC, 0, 10.0)
    call.report(DEVICE_AUDIO_SSRC, BASE, 10.0)
    assert call.sound(BASE) == [0]
    call.picture(100)
    call.report(7, BASE, 11.3)
    assert call.sound(BASE, tx=FakeRtcMediaSender(CODEC, audio_ssrc=7)) == [100]


@pytest.mark.parametrize("off", [10.0, 1.5, 1.2, 1.0, -1.0, -1.5, -10.0])
def test_reports_near_a_bound_do_not_move_the_audio_to_and_fro(off: float) -> None:
    call = started()
    shown: list[int] = []
    video = 0
    for n in range(300):
        at = n * 64
        while video <= at:
            call.picture(video + 1)
            video += 67
        call.now = 50 + at / 1000
        if n % 16 == 0:
            call.report(VIDEO_SSRC, 90 * at, 100 + at / 1000)
            call.report(DEVICE_AUDIO_SSRC, BASE + 48 * at, 100 + at / 1000 + off)
        shown += call.sound(BASE + n * STEP, seed=n)
    assert len(shown) >= 280
    assert call.stats.audio_restarts <= 1


def test_a_report_from_before_the_audios_clock_jumped_is_not_used() -> None:
    call = started()
    call.report(VIDEO_SSRC, 0, 10.0)
    call.report(DEVICE_AUDIO_SSRC, BASE, 10.0)
    assert call.sound(BASE) == [0]
    call.picture(64)
    assert call.sound(BASE + STEP + 5 * 48_000) == [64]


def test_a_report_without_a_time_is_not_used() -> None:
    call = started()
    call.report(VIDEO_SSRC, 0, 0.5)
    empty = struct.pack("!BBHIQIII", 0x80, 200, 6, DEVICE_AUDIO_SSRC, 0, BASE, 0, 0)
    call.feed(empty)
    assert call.sound(BASE) == [0]
    assert call.stats.audio_offset_ms is None


def test_audio_recorded_before_the_first_picture_is_dropped() -> None:
    call = started()
    call.report(VIDEO_SSRC, 0, 10.0)
    call.report(DEVICE_AUDIO_SSRC, BASE, 9.9)
    assert call.sound(BASE) == []
    assert call.sound(BASE + STEP) == []
    assert call.sound(BASE + 2 * STEP) == [28]
    assert call.stats.audio_unplaced == 2


def test_a_restart_of_the_videos_clock_makes_its_reports_stale() -> None:
    call = started()
    call.picture(5000)
    call.report(VIDEO_SSRC, 90 * 5000, 10.0)
    call.report(DEVICE_AUDIO_SSRC, BASE, 10.0)
    assert call.sound(BASE) == [5000]
    call.picture(4500, key=True)
    assert call.stats.clock_restarts == 1
    assert call.sound(BASE + STEP) == [5064]


# ── counts ───────────────────────────────────────────────────────────────────


def test_the_steps_between_packets_are_counted_and_bounded() -> None:
    call = started()
    at = BASE
    for step in [0, 0, 480, 480, 480, *range(1000, 1000 + MAX_STEPS + 5)]:
        at += step
        call.sound(at)
    steps = call.stats.audio_steps
    assert (steps["0"], steps["480"], steps["1000"]) == (1, 3, 1)
    assert len(steps) == MAX_STEPS


def test_the_summary_names_the_audio() -> None:
    call = started()
    call.sound(BASE)
    call.sound(BASE + STEP)
    line = call.stats.summary()
    assert "audio 2, audio_adts 2, audio_format 16000 Hz x1, audio_frames 2" in line
    assert "; audio steps 3072:1" in line
    assert "audio steps" not in started().stats.summary()


# ── on a live call ───────────────────────────────────────────────────────────


async def view(device: FakeLiveDevice) -> RtcLiveStream:
    client, end = pair()
    call = await open_call(StubSignaling(offer()), client, content_key=KEY, content_iv=IV)
    device.attach(end, call.offer)
    return await start_live(
        call, channel=3, heartbeat_interval=0, open_command=OPEN, stop_command=STOP
    )


@pytest.mark.parametrize("copies", [1, 7])
@pytest.mark.parametrize("reports", [0, 0.1], ids=["by-arrival", "by-reports"])
async def test_a_live_view_has_sound_beside_its_picture(copies: int, reports: float) -> None:
    device = FakeLiveDevice(CODEC, audio=True, audio_copies=copies, sender_report_interval=reports)
    try:
        async with asyncio.timeout(10):
            stream = await view(device)
            frames = [await anext(stream) for _ in range(40)]
            await stream.aclose()
    finally:
        await device.close()
    sound = [f for f in frames if f.kind is MediaKind.AUDIO]
    picture = [f for f in frames if f.kind is MediaKind.VIDEO]
    assert frames[0].is_keyframe
    assert [f.data for f in sound] == [aac_frame(n) for n in range(len(sound))]
    times = [f.timestamp_ms for f in sound]
    assert [b - a for a, b in pairwise(times)] == [64] * (len(sound) - 1)
    assert abs(times[-1] - picture[-1].timestamp_ms) <= 100
    stats = stream.receive_stats
    assert stats.audio_copies == (copies - 1) * stats.audio_frames
    assert (stats.audio_offset_ms is None) == (reports == 0)


async def test_the_sound_reaches_a_broadcasts_audio_track() -> None:
    """With the arguments of a consumer that declares the track from the start."""
    device = FakeLiveDevice(CODEC, audio=True)
    broadcast = StreamBroadcast(lambda: view(device), audio=True, settle=0.0)
    data = bytearray()
    try:
        async with asyncio.timeout(10):
            async for chunk in broadcast.subscribe():
                data += chunk
                if aac_frame(6)[:100] in data:
                    break
    finally:
        await broadcast.aclose()
        await device.close()
    packets = [bytes(data[i : i + TS_PACKET_LEN]) for i in range(0, len(data), TS_PACKET_LEN)]
    track = b"".join(p for p in packets if (p[1] & 0x1F) << 8 | p[2] == AUDIO_PID and p[1] & 0x40)
    assert all(aac_frame(n)[:100] in track for n in range(2, 7))
