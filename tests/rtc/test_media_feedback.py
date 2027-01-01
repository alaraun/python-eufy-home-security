"""``rtc/media_feedback.py``: the keyframe requests and receiver reports of a live call."""

from __future__ import annotations

import asyncio
import random
from typing import Any

import pytest

from eufy_home_security.exceptions import CommunicationError
from eufy_home_security.p2p.media import MediaFrame, VideoCodec
from eufy_home_security.rtc import media_feedback as mod
from eufy_home_security.rtc.frame_crypto import MediaCipher
from eufy_home_security.rtc.live_call import start_live
from eufy_home_security.rtc.live_media import RtcMediaReceiver
from eufy_home_security.rtc.media import RtpPacket
from eufy_home_security.rtc.media_feedback import (
    MediaFeedback,
    Reception,
    picture_loss,
    receiver_report,
    reference_time,
    sender_reports,
)
from eufy_home_security.testing.rtc_media import (
    MEDIA_IV,
    MEDIA_KEY,
    SENDER_REPORT_NTP,
    STREAM_HEARTBEAT,
    VIDEO_SSRC,
    FakeLiveDevice,
    FakeRtcMediaSender,
    delta_frame,
    h264_idr,
    keyframe,
    rtcp_packets,
)

from .test_live_call import OPEN, STOP
from .test_media_call import IV, KEY, StubSignaling, offer, open_call, pair

H264 = VideoCodec.H264


# ── wire forms ────────────────────────────────────────────────────────────────


def test_a_picture_loss_indication_on_the_wire() -> None:
    assert picture_loss(0x5EC0FFEE).hex() == "81ce0002000000015ec0ffee"


def test_a_reference_time_on_the_wire() -> None:
    """1 January 1970 is 2208988800 s (0x83aa7e80) after the NTP epoch."""
    assert reference_time(1.5).hex() == "80cf0004000000010400000283aa7e8180000000"


def test_a_receiver_report_on_the_wire() -> None:
    """Packets 65534 to 3 without 65535 and 1: 2 of 6 lost, the highest number past a wrap."""
    reception = Reception()
    for sequence in (65534, 0, 2, 3):
        reception.packet(sequence, 0, 10.0)
    block = reception.block(0x5EC0FFEE, (0x00014000, 9.5), 10.0)
    assert receiver_report([block]).hex() == (
        "81c90007" "00000001"
        "5ec0ffee" "55000002" "00010003" "00000000" "00014000" "00008000"
    )  # fmt: skip
    assert receiver_report([]).hex() == "80c9000100000001"


def test_sender_reports_are_read_from_a_compound_packet() -> None:
    first = bytes.fromhex("80c800065ec0ffeee900000140000000000000000000000100000002")
    source = bytes.fromhex("81ca00025ec0ffee00000000")
    second = bytes.fromhex("80c80006000a0d100000000300050000" + "00" * 12)
    found = [(0x5EC0FFEE, 0x00014000), (0x000A0D10, 0x00030005)]
    assert list(sender_reports(first + source + second)) == found
    assert list(sender_reports(first + second[:-1])) == found[:1]
    assert list(sender_reports(b"\x00" + first)) == []
    assert list(sender_reports(bytes.fromhex("80c800015ec0ffee"))) == []


# ── reception ─────────────────────────────────────────────────────────────────


def fields(block: bytes) -> tuple[int, int, int, int]:
    """The fraction lost, packets lost, highest sequence number and jitter of a block."""
    lost, highest, jitter = (int.from_bytes(block[a : a + 4]) for a in (4, 8, 12))
    return block[4], lost & 0xFFFFFF, highest, jitter


def test_the_fraction_lost_counts_from_the_last_report_and_the_total_does_not() -> None:
    reception = Reception()
    for sequence in (100, 101, 103):
        reception.packet(sequence, 0, 0.0)
    assert fields(reception.block(1, None, 0.0))[:3] == (255 // 4, 1, 103)
    for sequence in (104, 105):
        reception.packet(sequence, 0, 0.0)
    assert fields(reception.block(1, None, 0.0))[:3] == (0, 1, 105)
    assert fields(reception.block(1, None, 0.0))[:3] == (0, 1, 105)
    reception.packet(107, 0, 0.0)
    assert fields(reception.block(1, None, 0.0))[:3] == (255 // 2, 2, 107)


def test_a_late_packet_is_not_lost_and_a_duplicate_makes_no_negative_count() -> None:
    reception = Reception()
    for sequence in (100, 102, 101, 102, 102):
        reception.packet(sequence, 0, 0.0)
    assert fields(reception.block(1, None, 0.0))[:3] == (0, 0, 102)


def test_a_stray_packet_moves_nothing_and_a_restart_goes_on_from_it() -> None:
    reception = Reception()
    for sequence in (100, 101, 9000, 102):
        reception.packet(sequence, 0, 0.0)
    assert fields(reception.block(1, None, 0.0))[:3] == (0, 0, 102)
    for sequence in (9000, 9001, 9002):
        reception.packet(sequence, 0, 0.0)
    assert fields(reception.block(1, None, 0.0))[:3] == (0, 0, 9002)


def test_a_stray_packet_counts_as_one_received() -> None:
    reception = Reception()
    for sequence in (100, 104, 9000, 105):
        reception.packet(sequence, 0, 0.0)
    assert fields(reception.block(1, None, 0.0))[1:3] == (2, 105)


def test_a_gap_up_to_the_jump_bound_is_a_loss() -> None:
    reception = Reception()
    reception.packet(100, 0, 0.0)
    reception.packet(100 + mod.MAX_SEQUENCE_JUMP, 0, 0.0)
    assert fields(reception.block(1, None, 0.0))[1:3] == (mod.MAX_SEQUENCE_JUMP - 1, 550)


def test_the_jitter_is_a_sixteenth_of_each_transit_difference() -> None:
    """Frames 3000 ticks apart that come 3000 and then 4600 ticks apart: 1600 / 16; the
    packets of one frame and a clock that jumped do not count."""
    reception = Reception()
    reception.packet(1, 0xFFFFFFFF, 0.0)
    reception.packet(2, 2999, 3000 / 90000)
    assert fields(reception.block(1, None, 0.0))[3] == 0
    reception.packet(3, 5999, 7600 / 90000)
    reception.packet(4, 5999, 7900 / 90000)
    assert fields(reception.block(1, None, 0.0))[3] == 100
    reception.packet(5, 5999 + 90000 * 9, 7900 / 90000)
    assert fields(reception.block(1, None, 0.0))[3] == 100


# ── when a keyframe is asked for ──────────────────────────────────────────────


class Bench:
    """A receiver and its feedback on a clock the test moves."""

    def __init__(self, codec: VideoCodec = H264) -> None:
        self.now = 1000.0
        self.receiver = RtcMediaReceiver(None, trailer_channel=None, clock=lambda: self.now)
        self.sent: list[bytes] = []
        self.feedback = MediaFeedback(
            self._send, self.receiver, clock=lambda: self.now, wall_clock=lambda: 0.0
        )
        self.sender = FakeRtcMediaSender(codec, key=None, trailer_channel=None)
        self.codec = codec
        self.frame = 0

    async def _send(self, datagram: bytes) -> None:
        self.sent.append(datagram)

    def feed(self, *datagrams: bytes) -> list[MediaFrame]:
        out = []
        for datagram in datagrams:
            frames = self.receiver.feed(datagram)
            self.feedback.fed(frames=bool(frames))
            out += frames
        return out

    def unit(self, *, key: bool = False, nals: list[bytes] | None = None) -> list[bytes]:
        self.frame += 1
        make = keyframe if key else delta_frame
        return self.sender.access_unit(nals or make(self.codec), self.frame * 3000)

    def ask(self, after: float = 0.0) -> bool:
        self.now += after
        ssrc = self.feedback.take_request(self.now)
        assert ssrc in (None, VIDEO_SSRC)
        return ssrc is not None


#: A keyframe whose parameter sets the call never sent.
NO_SETS = {VideoCodec.HEVC: keyframe(VideoCodec.HEVC)[-1:], H264: [h264_idr(pps_id=5)]}


def playing(codec: VideoCodec = H264) -> Bench:
    """A picture runs, its keyframe a second ago."""
    bench = Bench(codec)
    assert bench.feed(*bench.unit(key=True))
    bench.now += 1
    assert bench.feed(*bench.unit())
    return bench


def lose_a_packet(bench: Bench) -> None:
    """A delta frame is lost, and the next packets outwait the reorder window."""
    bench.unit()
    assert not bench.feed(*bench.unit())
    bench.now += 0.15
    assert not bench.feed(*bench.unit())
    assert bench.receiver.waiting


def test_a_loss_asks_at_once_and_again_every_200_ms_until_a_keyframe() -> None:
    bench = playing()
    assert not bench.ask()
    lose_a_packet(bench)
    assert bench.ask()
    assert not bench.ask()
    assert not bench.ask(0.19)
    assert bench.ask(0.02)
    assert bench.feed(*bench.unit(key=True))
    assert not bench.ask(0.21)


def test_a_loss_the_next_keyframe_already_mends_asks_for_nothing() -> None:
    bench = playing()
    bench.unit()
    assert bench.feed(*bench.unit(), *bench.unit(key=True))
    assert not bench.ask()


@pytest.mark.parametrize("codec", list(VideoCodec))
def test_a_keyframe_without_its_parameter_sets_asks_at_once(codec: VideoCodec) -> None:
    bench = playing(codec)
    assert not bench.feed(*bench.unit(nals=NO_SETS[codec]))
    assert bench.ask()


def test_a_second_break_within_200_ms_asks_no_second_time_at_once() -> None:
    bench = playing()
    bench.feed(*bench.unit(nals=NO_SETS[H264]))
    assert bench.ask()
    bench.now += 0.15
    bench.feed(*bench.unit(nals=NO_SETS[H264]))
    assert not bench.ask()
    bench.now += 0.06
    bench.feed(*bench.unit(nals=NO_SETS[H264]))
    assert bench.ask()


def test_a_keyframe_that_does_not_open_asks_at_once() -> None:
    now = [0.0]
    cipher = MediaCipher.from_text(MEDIA_KEY.decode(), MEDIA_IV.decode())
    receiver = RtcMediaReceiver(cipher, trailer_channel=None, clock=lambda: now[0])
    sent: list[bytes] = []

    async def send(datagram: bytes) -> None:
        sent.append(datagram)

    feedback = MediaFeedback(send, receiver, clock=lambda: now[0])
    sender = FakeRtcMediaSender(H264, key=b"another key 16 b", trailer_channel=None)
    for datagram in sender.access_unit(keyframe(H264), 0):
        feedback.fed(frames=bool(receiver.feed(datagram)))
    assert receiver.stats.frames == 0
    assert feedback.take_request(0.0) == VIDEO_SSRC


def test_a_frame_refused_for_its_trailer_asks_at_once() -> None:
    receiver = RtcMediaReceiver(None, trailer_channel=3, clock=lambda: 0.0)

    async def send(_datagram: bytes) -> None:
        return None

    feedback = MediaFeedback(send, receiver, clock=lambda: 0.0)
    sender = FakeRtcMediaSender(H264, key=None, trailer_channel=4)
    for datagram in sender.access_unit(keyframe(H264), 0):
        feedback.fed(frames=bool(receiver.feed(datagram)))
    assert receiver.stats.trailers_mismatched == 1
    assert feedback.take_request(0.0) == VIDEO_SSRC


async def test_a_break_sends_the_request_without_waiting_for_a_timer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mod, "REPORT_INTERVAL", 100.0)
    bench = playing()
    task = asyncio.ensure_future(bench.feedback.run())
    try:
        await asyncio.sleep(0.02)
        assert len(bench.sent) == 1  # the first report
        bench.sent.clear()
        bench.feed(*bench.unit(nals=NO_SETS[H264]))
        await asyncio.sleep(0.05)
        assert [[p[0] for p in rtcp_packets(sent)] for sent in bench.sent] == [[201, 206, 206, 207]]
    finally:
        task.cancel()


def test_a_call_that_begins_with_delta_frames_asks_after_200_ms() -> None:
    bench = Bench()
    bench.feed(*bench.unit())
    assert not bench.ask()
    assert not bench.ask(0.19)
    bench.feed(*bench.unit())
    assert bench.ask(0.02)


def test_nothing_is_asked_before_the_first_video_packet_or_after_5_s_without_one() -> None:
    bench = Bench()
    bench.feed(STREAM_HEARTBEAT)
    assert not bench.ask(1)
    bench.feed(*bench.unit())
    assert bench.ask(4.9)
    assert not bench.ask(0.2)


def test_nothing_is_asked_while_a_keyframe_arrives() -> None:
    bench = Bench()
    unit = bench.unit(key=True)
    bench.now += 0.3
    bench.feed(*unit[:-1])
    assert not bench.ask(0.19)
    assert bench.ask(0.21)  # its last packet never came


def test_a_picture_without_a_new_frame_asks_after_3_s() -> None:
    """Packets come, but no frame ends."""
    bench = playing()
    bench.now += 2.8
    head = bench.sender.access_unit([delta_frame(H264, size=3000)[0]], 90000)[0]
    bench.feed(head)
    assert not bench.ask(0.1)
    assert bench.ask(0.11)
    assert not bench.ask(2.9)


# ── what goes out ─────────────────────────────────────────────────────────────


def test_the_compound_packet_is_report_request_reference_time() -> None:
    bench = playing()
    bench.feedback.rtcp(bytes.fromhex("80c800065ec0ffeee900000140000000000000000000000100000002"))
    bench.now += 0.25
    report, request, estimate, reference = rtcp_packets(
        bench.feedback.compound(bench.now, VIDEO_SSRC)
    )
    assert (report[:2], request[:2], reference[:2]) == ((201, 1), (206, 1), (207, 0))
    assert estimate[:2] == (206, 15)
    assert estimate[2][16:] == VIDEO_SSRC.to_bytes(4)
    assert report[2][4:8] == VIDEO_SSRC.to_bytes(4)
    assert report[2][20:28].hex() == "0001400000004000"  # the report's time, 0.25 s ago
    kinds = [p[:2] for p in rtcp_packets(bench.feedback.compound(bench.now, None))]
    assert kinds == [(201, 1), (206, 15), (207, 0)]


def test_the_bandwidth_estimate_names_the_bitrate_and_the_video() -> None:
    """draft-alvestrand-rmcat-remb-03 section 2.2: 6 bits of exponent, 18 of mantissa."""
    packet = mod.bandwidth_estimate([VIDEO_SSRC, 7], 20_000_000)
    assert packet[:4].hex() == "8fce0006"
    assert packet[4:16] == mod.FEEDBACK_SSRC.to_bytes(4) + bytes(4) + b"REMB"
    word = int.from_bytes(packet[16:20])
    assert word >> 24 == 2
    assert (word & 0x3FFFF) << (word >> 18 & 0x3F) == 20_000_000
    assert packet[20:] == VIDEO_SSRC.to_bytes(4) + (7).to_bytes(4)
    assert mod.bandwidth_estimate([], 5_000)[16:].hex() == "00001388"  # no exponent needed


def test_the_bandwidth_estimate_goes_out_before_the_first_video() -> None:
    """It then names no SSRC: the sender's is not known yet."""
    bench = Bench()
    report, estimate, reference = rtcp_packets(bench.feedback.compound(bench.now, None))
    assert (report[:2], estimate[:2], reference[:2]) == ((201, 0), (206, 15), (207, 0))
    assert estimate[2][-4:].hex() == "001e625a"


def test_lost_packets_halve_the_bandwidth_estimate_down_to_the_floor() -> None:
    bench = playing()
    assert bench.feedback.estimate(bench.now) == 20_000_000
    lose_a_packet(bench)
    word = int.from_bytes(rtcp_packets(bench.feedback.compound(bench.now, None))[1][2][12:16])
    assert (word & 0x3FFFF) << (word >> 18 & 0x3F) == 10_000_000
    bench.receiver.stats.lost += 5
    assert bench.feedback.estimate(bench.now + 0.4) == 10_000_000  # sent before it could know
    assert bench.feedback.estimate(bench.now + 9) == 10_000_000  # no loss since: it stays
    bench.receiver.stats.lost += 1
    assert bench.feedback.estimate(bench.now + 9.1) == 5_000_000
    bench.receiver.stats.lost += 1
    assert bench.feedback.estimate(bench.now + 9.7) == 2_500_000  # 0.6 s later: lowered again
    named = []
    for second in range(11, 14):
        bench.receiver.stats.lost += 1
        named.append(bench.feedback.estimate(bench.now + second))
    assert named == [1_250_000, 1_250_000, 1_250_000]


def test_the_bandwidth_estimate_rises_again_after_10_s_without_a_loss() -> None:
    bench = playing()
    lose_a_packet(bench)
    assert bench.feedback.estimate(bench.now) == 10_000_000
    bench.receiver.stats.lost += 1
    named = [bench.feedback.estimate(bench.now + s) for s in (1, 10.9, 11.1, 21, 21.2, 40)]
    assert named == [5_000_000, 5_000_000, 10_000_000, 10_000_000, 20_000_000, 20_000_000]


def test_a_silent_ssrc_leaves_the_report_after_8_s() -> None:
    bench = playing()
    assert rtcp_packets(bench.feedback.compound(bench.now + 7.9, None))[0][1] == 1
    report, estimate, _ = rtcp_packets(bench.feedback.compound(bench.now + 8, None))
    assert (report[1], estimate[2][16:]) == (0, b"")


def test_forward_error_correction_is_no_video_of_the_report() -> None:
    """A correction packet repeats the first number of the packets it protects."""
    bench = playing()
    unit = bench.unit()
    bench.feed(*unit, bench.sender.fec_packet(len(unit), 0), STREAM_HEARTBEAT)
    report = rtcp_packets(bench.feedback.compound(bench.now, None))[0]
    assert fields(report[2][4:])[:2] == (0, 0)


def test_the_ssrcs_kept_are_bounded() -> None:
    bench = Bench()
    for ssrc in range(40):
        sender = FakeRtcMediaSender(H264, key=None, trailer_channel=None, ssrc=ssrc)
        bench.feed(*sender.access_unit(delta_frame(H264), 0))
        bench.feedback.rtcp(b"\x80\xc8\x00\x06" + ssrc.to_bytes(4) + bytes(20))
    report = rtcp_packets(bench.feedback.compound(bench.now, None))[0]
    assert report[1] == 16
    assert report[2][-24:-20] == (39).to_bytes(4)
    assert len(bench.feedback._sender_reports) == 16


async def test_reports_go_out_at_once_and_often_until_video_then_at_random_waits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert (mod.EARLY_INTERVAL, mod.REPORT_INTERVAL) == (0.1, 1.0)
    assert (mod.KEYFRAME_WAIT, mod.FRAME_WAIT) == (0.2, 3.0)
    monkeypatch.setattr(mod, "REPORT_INTERVAL", 0.2)
    monkeypatch.setattr(mod, "KEYFRAME_WAIT", 10.0)
    loop = asyncio.get_running_loop()
    at: list[float] = []
    spread: list[tuple[float, float]] = []

    async def send(_datagram: bytes) -> None:
        at.append(loop.time())

    class Spread(random.Random):
        def uniform(self, a: float, b: float) -> float:
            spread.append((a, b))
            return b

    receiver = RtcMediaReceiver(None, trailer_channel=None)
    feedback = MediaFeedback(send, receiver, rng=Spread())
    began = loop.time()
    task = loop.create_task(feedback.run())
    await asyncio.sleep(0.15)
    assert spread == []
    sender = FakeRtcMediaSender(H264, key=None, trailer_channel=None, ssrc=VIDEO_SSRC)
    for packet in sender.access_unit(delta_frame(H264), 0):
        read = RtpPacket.read(packet)
        assert isinstance(read, RtpPacket)
        feedback.video(read, True)
    await asyncio.sleep(0.4)
    task.cancel()
    assert [round(t - began, 1) for t in at] == [0.0, 0.1, 0.2, 0.5]
    assert spread == [(0.5, 1.5)] * 2
    assert receiver.stats.reports_sent == 4
    assert receiver.stats.keyframes_requested == 0


async def test_the_frequent_reports_end_when_no_video_comes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert mod.EARLY_PERIOD == 20.0
    monkeypatch.setattr(mod, "EARLY_PERIOD", 0.25)
    monkeypatch.setattr(mod, "KEYFRAME_WAIT", 10.0)
    loop = asyncio.get_running_loop()
    at: list[float] = []

    async def send(_datagram: bytes) -> None:
        at.append(loop.time())

    feedback = MediaFeedback(send, RtcMediaReceiver(None, trailer_channel=None))
    began = loop.time()
    task = loop.create_task(feedback.run())
    await asyncio.sleep(0.7)
    task.cancel()
    # The report at 0.3 s is past the period: the next one waits 0.5 to 1.5 s.
    assert [round(t - began, 1) for t in at] == [0.0, 0.1, 0.2, 0.3]


async def test_a_failed_send_does_not_end_the_feedback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mod, "EARLY_INTERVAL", 0.02)
    tries: list[int] = []

    async def send(_datagram: bytes) -> None:
        tries.append(1)
        raise CommunicationError("gone") if len(tries) % 2 else OSError("full")

    receiver = RtcMediaReceiver(None, trailer_channel=None)
    task = asyncio.ensure_future(MediaFeedback(send, receiver).run())
    await asyncio.sleep(0.2)
    assert not task.done()
    task.cancel()
    assert len(tries) > 2
    assert receiver.stats.reports_sent == 0


# ── on a live call ────────────────────────────────────────────────────────────


async def view(device: FakeLiveDevice) -> tuple[Any, Any]:
    client, end = pair()
    call = await open_call(StubSignaling(offer()), client, content_key=KEY, content_iv=IV)
    device.attach(end, call.offer)
    stream = await start_live(
        call, channel=3, heartbeat_interval=0, open_command=OPEN, stop_command=STOP
    )
    return stream, client


@pytest.mark.parametrize("codec", list(VideoCodec))
async def test_the_picture_goes_on_after_a_loss(codec: VideoCodec) -> None:
    """The device sends no keyframe by itself: without a request the picture stands."""
    device = FakeLiveDevice(codec, keyframe_every=0, lose=lambda frame, packet: frame == 5)
    try:
        async with asyncio.timeout(5):
            stream, _client = await view(device)
            frames = [await anext(stream) for _ in range(12)]
            await stream.aclose()
    finally:
        await device.close()
    assert [f.is_keyframe for f in frames[:6]] == [True, False, False, False, False, True]
    assert device.keyframe_requests == [(1, VIDEO_SSRC)]
    assert stream.receive_stats.keyframes_requested == 1
    assert stream.receive_stats.lost > 0


async def test_a_call_without_loss_reports_and_asks_for_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mod, "REPORT_INTERVAL", 0.2)
    device = FakeLiveDevice(sender_report_interval=0.1)
    try:
        async with asyncio.timeout(5):
            stream, _client = await view(device)
            while not device.rtcp or rtcp_packets(device.rtcp[-1])[0][2][20:24] in (b"", bytes(4)):
                await anext(stream)
            await stream.aclose()
    finally:
        await device.close()
    assert device.keyframe_requests == []
    report, estimate, reference = rtcp_packets(device.rtcp[-1])
    assert (report[:2], estimate[:2], reference[:2]) == ((201, 1), (206, 15), (207, 0))
    assert fields(report[2][4:])[:2] == (0, 0)
    assert report[2][20:24] == (SENDER_REPORT_NTP >> 16 & 0xFFFFFFFF).to_bytes(4)
    assert stream.receive_stats.sender_reports > 0


@pytest.mark.parametrize("how", ["close", "lost"])
async def test_no_feedback_after_the_stream_ended(how: str) -> None:
    device = FakeLiveDevice(answer_stop=False)
    client, end = pair()
    call = await open_call(StubSignaling(offer()), client, content_key=KEY, content_iv=IV)
    device.attach(end, call.offer)
    try:
        async with asyncio.timeout(8):
            stream = await start_live(
                call,
                channel=3,
                heartbeat_interval=0,
                open_command=OPEN,
                stop_command=STOP,
                stop_timeout=1.0,
            )
            await anext(stream)
            seen = len(device.rtcp)
            if how == "close":
                await stream.aclose()  # waits 1 s for the stop's answer on the open call
            else:
                stream._fail(CommunicationError("lost"))
                await asyncio.sleep(1)
            assert len(device.rtcp) == seen
            assert stream._reports is not None
            assert stream._reports.done()
            await stream.aclose()
    finally:
        await device.close()


def test_a_restart_behind_losses_not_yet_reported_keeps_the_fraction_in_its_byte() -> None:
    reception = Reception()
    for sequence in (100, 111, 9000, 9001):
        reception.packet(sequence, 0, 0.0)
    assert fields(reception.block(1, None, 0.0))[:3] == (255, 10, 9001)
    reception.packet(9002, 0, 0.0)
    assert fields(reception.block(1, None, 0.0))[:3] == (0, 10, 9002)


async def test_a_running_picture_asks_for_no_keyframe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mod, "FRAME_WAIT", 0.3)
    device = FakeLiveDevice(keyframe_every=0)
    try:
        async with asyncio.timeout(5):
            stream, _client = await view(device)
            while device.frames_sent < 50:
                await anext(stream)
            await stream.aclose()
    finally:
        await device.close()
    assert device.keyframe_requests == []


def test_the_newest_sender_report_is_named_and_without_one_its_time_and_age_are_0() -> None:
    bench = playing()
    report = rtcp_packets(bench.feedback.compound(bench.now, None))[0]
    assert report[2][20:28] == bytes(8)
    for time in ("e900000140000000", "e900000240000000"):
        bench.feedback.rtcp(bytes.fromhex("80c800065ec0ffee" + time + "00" * 12))
        bench.now += 0.5
    report = rtcp_packets(bench.feedback.compound(bench.now, None))[0]
    assert report[2][20:28].hex() == "0002400000008000"
