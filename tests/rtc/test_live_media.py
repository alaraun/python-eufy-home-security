"""``rtc/live_media.py``: a live call's RTP datagrams to the frames a P2P stream yields."""

from __future__ import annotations

import json
import logging
import struct
from typing import Any

import pytest

from eufy_home_security.p2p.media import LiveAudio, MediaFrame, MediaKind, VideoCodec
from eufy_home_security.rtc.frame_crypto import TRAILER_LEN, MediaCipher
from eufy_home_security.rtc.live_media import (
    MAX_GROUPS,
    PARAMETER_SET_SCAN,
    PacketGroup,
    RtcMediaReceiver,
)
from eufy_home_security.rtc.media import PayloadType, RtcpApp, RtpPacket
from eufy_home_security.rtc.reorder import (
    MAX_DROPOUT,
    MAX_MISORDER,
    MAX_SSRCS,
    REORDER_WINDOW,
)
from eufy_home_security.testing.rtc_media import (
    FIRST_SLICE,
    MEDIA_IV,
    MEDIA_KEY,
    STREAM_HEARTBEAT,
    TRAILER_TIME,
    VIDEO_SSRC,
    FakeRtcMediaSender,
    aac_frame,
    annex_b,
    delta_frame,
    exp_golomb,
    h264_idr,
    h264_nal,
    h264_pps,
    h264_sps,
    hevc_nal,
    keyframe,
)

CODECS = [VideoCodec.HEVC, VideoCodec.H264]


class Clock:
    """A clock that moves only when a test moves it (a reorder gap never times out alone)."""

    def __init__(self) -> None:
        self.now = 50.0

    def __call__(self) -> float:
        return self.now


def receiver(
    *,
    key: bytes | None = MEDIA_KEY,
    clock: Clock | None = None,
    trailer_channel: int | None = 0,
) -> RtcMediaReceiver:
    cipher = None if key is None else MediaCipher(key, MEDIA_IV)
    return RtcMediaReceiver(cipher, trailer_channel=trailer_channel, clock=clock or Clock())


def feed(rx: RtcMediaReceiver, datagrams: list[bytes]) -> list[MediaFrame]:
    return [frame for d in datagrams for frame in rx.feed(d)]


def flipped(datagram: bytes, *, trailer: bytes = b"") -> bytes:
    """``datagram`` with the last byte in front of its ``trailer`` changed (a sealed unit's
    tag no longer verifies)."""
    body = datagram.removesuffix(trailer)
    return body[:-1] + bytes([body[-1] ^ 1]) + trailer


def sei_nal(codec: VideoCodec, body: bytes = b"\x05\x01\x00\x80") -> bytes:
    """A supplemental enhancement information NAL unit."""
    return hevc_nal(39, body) if codec is VideoCodec.HEVC else h264_nal(6, body)


def aud(codec: VideoCodec) -> bytes:
    """An access unit delimiter: a frame led by one opens an access unit."""
    return hevc_nal(35, b"\x50") if codec is VideoCodec.HEVC else h264_nal(9, b"\xf0")


@pytest.mark.parametrize("head_lost", [False, True], ids=["whole", "head-lost"])
@pytest.mark.parametrize("codec", CODECS)
def test_frames_open_with_their_codec_from_the_first_keyframe(
    codec: VideoCodec, head_lost: bool
) -> None:
    """The frame before the first keyframe is counted as dropped, also when its first
    packet is missing (the cut drops it before it is a frame)."""
    tx, rx = FakeRtcMediaSender(codec), receiver()
    before = tx.access_unit(delta_frame(codec, size=3000, seed=1), 0)
    assert len(before) > 2
    key = keyframe(codec, size=5000)
    after = delta_frame(codec, seed=2)
    frames = feed(
        rx,
        before[head_lost:] + tx.access_unit(key, 3000) + tx.access_unit(after, 6000),
    )
    assert [f.is_keyframe for f in frames] == [True, False]
    assert all(f.kind is MediaKind.VIDEO and f.codec is codec for f in frames)
    assert frames[0].data == annex_b(key)
    assert frames[1].data == annex_b(after)
    assert frames[1].timestamp_ms - frames[0].timestamp_ms == 3000 // 90
    assert rx.stats.dropped_before_keyframe == 1


@pytest.mark.parametrize("codec", CODECS)
def test_a_clear_call_needs_no_cipher(codec: VideoCodec) -> None:
    tx, rx = FakeRtcMediaSender(codec, key=None), receiver(key=None)
    key = keyframe(codec)
    assert [f.data for f in feed(rx, tx.access_unit(key, 0))] == [annex_b(key)]


def test_a_keyframe_under_another_key_is_dropped_with_what_follows_until_the_next() -> None:
    codec = VideoCodec.H264
    good = FakeRtcMediaSender(codec)
    bad = FakeRtcMediaSender(codec, key=b"0123456789abcdef", ssrc=VIDEO_SSRC + 1)
    rx = receiver()
    first = feed(rx, good.access_unit(keyframe(codec, seed=1), 0))
    assert len(first) == 1
    # Parameter sets under the wrong key fail, so this keyframe is lost (the bad sender
    # shares nothing with the good one).
    lost = feed(rx, bad.access_unit(keyframe(codec, seed=2), 3000))
    assert lost == []
    assert rx.stats.parameter_sets_failed == 2
    assert feed(rx, good.access_unit(delta_frame(codec), 6000)) == []
    again = feed(rx, good.access_unit(keyframe(codec, seed=3), 9000))
    assert [f.is_keyframe for f in again] == [True]


def test_a_keyframe_whose_tag_fails_drops_the_frames_until_the_next_keyframe() -> None:
    codec = VideoCodec.HEVC
    tx, rx = FakeRtcMediaSender(codec), receiver()
    feed(rx, tx.access_unit(keyframe(codec, seed=1), 0))
    datagrams = tx.access_unit(keyframe(codec, seed=2), 3000)
    datagrams[-1] = flipped(datagrams[-1], trailer=tx.trailer)
    assert feed(rx, datagrams) == []
    assert rx.stats.keyframes_failed == 1
    assert rx.stats.parameter_sets_failed == 0
    assert feed(rx, tx.access_unit(delta_frame(codec), 6000)) == []
    assert [f.is_keyframe for f in feed(rx, tx.access_unit(keyframe(codec, seed=3), 9000))] == [
        True
    ]


@pytest.mark.parametrize("codec", CODECS)
def test_a_parameter_set_that_does_not_open_drops_its_keyframe(codec: VideoCodec) -> None:
    tx, rx = FakeRtcMediaSender(codec), receiver()
    nals = keyframe(codec)
    datagrams = tx.access_unit(nals, 0)
    datagrams[0] = flipped(datagrams[0])
    assert feed(rx, datagrams) == []
    assert (rx.stats.parameter_sets_failed, rx.stats.keyframes_incomplete) == (1, 1)


@pytest.mark.parametrize(("codec", "delivered"), [(VideoCodec.HEVC, 1), (VideoCodec.H264, 2)])
def test_a_frame_a_loss_cuts_is_counted_when_the_next_parameter_set_fails(
    codec: VideoCodec, delivered: int
) -> None:
    """The frame in progress at a loss is counted as dropped also when the packet after
    the gap is a parameter set that does not open. The keyframe it belongs to is dropped
    in H.265; in H.264 the SPS seen before takes its place."""
    tx, rx = FakeRtcMediaSender(codec), receiver()
    first = tx.access_unit(keyframe(codec, seed=0), 0)
    cut = tx.access_unit(delta_frame(codec, size=3000, seed=1), 3000)[:-1]
    key = tx.access_unit(keyframe(codec, seed=2), 6000)
    key[0] = flipped(key[0])
    assert len(feed(rx, first + cut + key)) == delivered
    stats = rx.stats
    assert (stats.lost, stats.parameter_sets_failed) == (1, 1)
    assert (stats.keyframes_incomplete, stats.dropped_before_keyframe) == (2 - delivered, 1)


@pytest.mark.parametrize(
    ("codec", "missing"),
    [(VideoCodec.HEVC, {0}), (VideoCodec.H264, {0, 1}), (VideoCodec.H264, {1})],
    ids=["hevc-no-vps", "h264-idr-only", "h264-no-pps"],
)
def test_a_keyframe_without_all_parameter_sets_is_dropped(
    codec: VideoCodec, missing: set[int]
) -> None:
    """An H.265 keyframe needs its VPS, SPS and PPS in the frame, an H.264 one an SPS and a
    PPS seen by then: a call's first keyframe without them (parameter sets sent out of
    band) is dropped once the start hold ends, and the next complete one is delivered."""
    clock = Clock()
    tx, rx = FakeRtcMediaSender(codec), receiver(clock=clock)
    nals = keyframe(codec)
    without = [nal for n, nal in enumerate(nals) if n not in missing]
    assert feed(rx, tx.access_unit(without, 0)) == []
    clock.now += REORDER_WINDOW
    assert [f.data for f in feed(rx, tx.access_unit(nals, 3000))] == [annex_b(nals)]
    assert (rx.stats.keyframes_incomplete, rx.stats.lost) == (1, 0)


def test_hevc_parameter_sets_count_only_in_the_first_kib() -> None:
    codec = VideoCodec.HEVC
    tx, rx = FakeRtcMediaSender(codec, key=None), receiver(key=None)
    sei = sei_nal(codec, b"s" * (PARAMETER_SET_SCAN - 8))
    nals = keyframe(codec)
    late = [nals[0], sei, *nals[1:]]
    assert annex_b(late).index(annex_b(nals[1:2])) + 4 >= PARAMETER_SET_SCAN
    assert feed(rx, tx.access_unit(late, 0)) == []
    assert rx.stats.keyframes_incomplete == 1
    early = [*nals[:3], sei, nals[3]]
    assert [f.data for f in feed(rx, tx.access_unit(early, 3000))] == [annex_b(early)]


def test_h264_parameter_sets_count_anywhere_before_the_first_slice() -> None:
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec, key=None), receiver(key=None)
    nals = keyframe(codec)
    late = [sei_nal(codec, b"s" * PARAMETER_SET_SCAN), *nals]
    assert [f.data for f in feed(rx, tx.access_unit(late, 0))] == [annex_b(late)]


def sets_once(
    codec: VideoCodec, frames: int, *, key: bytes | None = MEDIA_KEY, lose: int | None = None
) -> tuple[RtcMediaReceiver, list[MediaFrame]]:
    """``frames`` frames 3000 ticks apart, a keyframe every sixth; only the first keyframe
    carries parameter sets. Frame ``lose`` loses its last packet."""
    clock = Clock()
    tx = FakeRtcMediaSender(codec, key=key)
    rx = receiver(key=key, clock=clock)
    sets = len(keyframe(codec)) - 1
    out = []
    for n in range(frames):
        if n % 6:
            nals = delta_frame(codec, size=3000, seed=n)
        else:
            nals = keyframe(codec, size=4000, seed=n)[0 if n == 0 else sets :]
        unit = tx.access_unit(nals, 3000 * n)
        out += feed(rx, unit[:-1] if n == lose else unit)
        clock.now += 1.0  # past the window: a gap is given up at the next packet
    return rx, out


@pytest.mark.parametrize("key", [MEDIA_KEY, None], ids=["sealed", "clear"])
@pytest.mark.parametrize("lose", [None, 8], ids=["whole", "loss"])
def test_h264_parameter_sets_sent_once_serve_every_later_keyframe(
    key: bytes | None, lose: int | None
) -> None:
    """An H.264 keyframe without an SPS and a PPS gets the last ones the call sent put in
    front, also after a loss: every keyframe is delivered whole."""
    codec = VideoCodec.H264
    rx, frames = sets_once(codec, 18, key=key, lose=lose)
    delivered = [n for n in range(18) if lose is None or not lose <= n < 12]
    assert [(f.is_keyframe, f.timestamp_ms) for f in frames] == [
        (n % 6 == 0, 3000 * n // 90) for n in delivered
    ]
    keys = [(f.data, n) for f, n in zip(frames, delivered, strict=True) if f.is_keyframe]
    assert [n for _, n in keys] == [0, 6, 12]
    for data, n in keys:
        assert data == annex_b(keyframe(codec, size=4000, seed=n))
    assert (rx.stats.keyframes_incomplete, rx.stats.lost) == (0, int(lose is not None))
    assert rx.stats.dropped_before_keyframe == (0 if lose is None else 4)


def test_hevc_keyframes_need_their_own_parameter_sets() -> None:
    """An H.265 keyframe is judged on its own sets: those of an earlier keyframe do not
    count."""
    rx, frames = sets_once(VideoCodec.HEVC, 18)
    assert [f.timestamp_ms for f in frames] == [3000 * n // 90 for n in range(6)]
    assert (rx.stats.keyframes_incomplete, rx.stats.dropped_before_keyframe) == (2, 10)


@pytest.mark.parametrize(
    ("later", "expected"),
    [
        ([5], [7, 8, 5]),
        ([9, 5], [9, 7, 8, 5]),
        ([6, 5], [6, 7, 8, 5]),
        ([-7, 5], [-7, 8, 5]),
        ([-8, 5], [7, -8, 5]),
    ],
    ids=["idr-only", "delimiter-led", "sei-led", "own-sps", "own-pps"],
)
def test_remembered_h264_parameter_sets_go_before_the_first_slice(
    later: list[int], expected: list[int]
) -> None:
    """The sets a keyframe lacks go in front of its first slice (an SPS also before its own
    PPS), after a delimiter or an SEI; a set the keyframe carries is kept and remembered
    (replacing the one of its id)."""
    codec = VideoCodec.H264
    first = keyframe(codec, size=500, seed=1)
    idr = first[2]
    nal = {
        7: first[0],
        8: first[1],
        -7: h264_sps(0, b"sps2" + bytes(range(1, 30))),
        -8: h264_pps(0, 0, b"pps2" + bytes(range(30, 45))),
        9: aud(codec),
        6: sei_nal(codec),
        5: idr,
    }
    tx, rx = FakeRtcMediaSender(codec), receiver()
    sent = [
        tx.access_unit(first, 0),
        tx.access_unit([nal[k] for k in later], 3000),
        tx.access_unit([idr], 6000),
    ]
    frames = feed(rx, [d for unit in sent for d in unit])
    remembered = [nal[-7] if -7 in later else first[0], nal[-8] if -8 in later else first[1]]
    assert [f.data for f in frames] == [
        annex_b(first),
        annex_b([nal[k] for k in expected]),
        annex_b([*remembered, idr]),
    ]


def test_h264_parameter_sets_outside_a_keyframe_are_remembered() -> None:
    """Sets carried by a frame of their own, or in front of a delta frame, serve the next
    keyframe, without the frame's trailer; the last one of an id wins."""
    codec = VideoCodec.H264
    first = keyframe(codec, size=500, seed=1)
    sps2 = h264_sps(0, b"sps2" + bytes(range(1, 30)))
    pps2 = h264_pps(0, 0, b"pps2" + bytes(range(30, 45)))
    tx, rx = FakeRtcMediaSender(codec, key=None), receiver(key=None)
    sent = [
        tx.access_unit(first, 0),
        tx.access_unit([sps2, *delta_frame(codec)], 3000),
        tx.access_unit([pps2], 6000),
        tx.access_unit([first[2]], 9000),
    ]
    frames = feed(rx, [d for unit in sent for d in unit])
    assert frames[-1].data == annex_b([sps2, pps2, first[2]])
    assert frames[-1].is_keyframe


def test_h264_sets_remembered_behind_the_last_frame_serve_the_restarted_stream() -> None:
    """Sets that come as their own frame behind the last frame's RTP time (a sender's
    restart) are remembered although the frame is dropped: the keyframe that restarts the
    clock gets them, not the sets of before."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec, key=None), receiver(key=None)
    before = [tx.access_unit(keyframe(codec, size=500), 0)] + [
        tx.access_unit(delta_frame(codec, seed=n), 3000 * n) for n in range(1, 4)
    ]
    sps2 = h264_sps(0, b"sps2" + bytes(range(1, 30)))
    pps2 = h264_pps(0, 0, b"pps2" + bytes(range(30, 45)))
    idr = h264_idr(size=500, seed=5)
    sent = [*before, tx.access_unit([sps2, pps2], 1500), tx.access_unit([idr], 4500)]
    frames = feed(rx, [d for unit in sent for d in unit])
    assert len(frames) == 5
    assert frames[-1].is_keyframe
    assert frames[-1].data == annex_b([sps2, pps2, idr])
    assert (rx.stats.frames_behind, rx.stats.clock_restarts) == (1, 1)


TWO_PPS = [h264_sps(0), h264_pps(0, 0), h264_pps(1, 0)]
TWO_SPS = [h264_sps(0), h264_sps(1), h264_pps(0, 0), h264_pps(1, 1)]


@pytest.mark.parametrize("key", [MEDIA_KEY, None], ids=["sealed", "clear"])
@pytest.mark.parametrize(
    ("first", "own", "pps_id", "expected"),
    [
        (TWO_PPS, [], 0, [TWO_PPS[0], TWO_PPS[1]]),
        (TWO_PPS, [], 1, [TWO_PPS[0], TWO_PPS[2]]),
        (TWO_SPS, [], 0, [TWO_SPS[0], TWO_SPS[2]]),
        (TWO_SPS, [], 1, [TWO_SPS[1], TWO_SPS[3]]),
        (TWO_PPS, [TWO_PPS[2]], 0, [TWO_PPS[0], TWO_PPS[2], TWO_PPS[1]]),
        (TWO_SPS, [TWO_SPS[1]], 0, [TWO_SPS[1], TWO_SPS[0], TWO_SPS[2]]),
    ],
    ids=["two-pps-0", "two-pps-1", "two-sps-0", "two-sps-1", "own-pps-1", "own-sps-1"],
)
def test_an_h264_keyframe_gets_the_sets_its_first_slice_references(
    key: bytes | None, first: list[bytes], own: list[bytes], pps_id: int, expected: list[bytes]
) -> None:
    """Sets are remembered by id: a keyframe gets the PPS its first slice names and the
    SPS that PPS names, not the last of each type; a set it carries of another id does not
    stand in for them (the missing ones go before its first slice, an SPS before any PPS)."""
    codec = VideoCodec.H264
    opening = [*first, h264_idr(size=500)]
    idr = h264_idr(pps_id, size=500, seed=3)
    tx, rx = FakeRtcMediaSender(codec, key=key), receiver(key=key)
    sent = [tx.access_unit(opening, 0), tx.access_unit([*own, idr], 3000)]
    frames = feed(rx, [d for unit in sent for d in unit])
    assert [f.data for f in frames] == [annex_b(opening), annex_b([*expected, idr])]


@pytest.mark.parametrize(
    ("sets", "pps_id"),
    [([], 2), ([h264_pps(3, 4)], 3)],
    ids=["pps-not-received", "its-sps-not-received"],
)
def test_an_h264_keyframe_whose_referenced_sets_were_not_received_is_dropped(
    sets: list[bytes], pps_id: int
) -> None:
    """A keyframe whose slice names a PPS never received, or a PPS whose SPS was never
    received, is dropped with the frames after it until the next keyframe."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec), receiver()
    sent = [
        tx.access_unit(keyframe(codec, size=500), 0),
        tx.access_unit([*sets, h264_idr(pps_id, size=500, seed=1)], 3000),
        tx.access_unit(delta_frame(codec), 6000),
        tx.access_unit([h264_idr(size=500, seed=2)], 9000),
    ]
    frames = feed(rx, [d for unit in sent for d in unit])
    assert [f.timestamp_ms for f in frames] == [0, 100]
    assert (rx.stats.keyframes_incomplete, rx.stats.dropped_before_keyframe) == (1, 1)


@pytest.mark.parametrize(
    ("sps_id", "pps_id", "kept"),
    [(31, 255, True), (32, 0, False), (0, 256, False)],
    ids=["largest", "sps-32", "pps-256"],
)
def test_h264_set_ids_are_bounded(sps_id: int, pps_id: int, kept: bool) -> None:
    """SPS ids run to 31 and PPS ids to 255: a set with a larger id is not remembered."""
    codec = VideoCodec.H264
    sps, pps = h264_sps(sps_id), h264_pps(pps_id, sps_id)
    idr = h264_idr(pps_id, size=500, seed=1)
    first = keyframe(codec, size=500)
    tx, rx = FakeRtcMediaSender(codec, key=None), receiver(key=None)
    sent = [
        tx.access_unit(first, 0),
        tx.access_unit([sps, pps], 1500),
        tx.access_unit([idr], 3000),
    ]
    frames = feed(rx, [d for unit in sent for d in unit])
    assert [f.data for f in frames] == [
        annex_b(first),
        annex_b([sps, pps]),
        *([annex_b([sps, pps, idr])] if kept else []),
    ]
    assert rx.stats.keyframes_incomplete == int(not kept)


@pytest.mark.parametrize(
    "idr",
    [
        h264_nal(5, bytes([FIRST_SLICE]) + bytes(40)),
        h264_nal(5, bytes([FIRST_SLICE, 0x01])),
    ],
    ids=["no-stop-bit", "cut-short"],
)
def test_an_h264_keyframe_whose_slice_header_does_not_parse_is_dropped(idr: bytes) -> None:
    """A first slice whose PPS id does not parse names no sets: the keyframe is dropped."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec, key=None), receiver(key=None)
    sent = [
        tx.access_unit(keyframe(codec, size=500), 0),
        tx.access_unit([idr], 3000),
        tx.access_unit([h264_idr(size=500, seed=2)], 6000),
    ]
    frames = feed(rx, [d for unit in sent for d in unit])
    assert [f.timestamp_ms for f in frames] == [0, 66]
    assert rx.stats.keyframes_incomplete == 1


@pytest.mark.parametrize(
    "bad",
    [h264_nal(7, b"\x42\x00\x1f"), h264_nal(7, b"\x42\x00\x1f" + bytes(30)), h264_nal(8, b"")],
    ids=["sps-without-id", "sps-id-without-stop", "pps-empty"],
)
def test_an_h264_set_that_does_not_parse_is_not_remembered(bad: bytes) -> None:
    """A set whose ids do not parse is passed on but not remembered: the sets of before
    stay."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec, key=None), receiver(key=None)
    first = keyframe(codec, size=500)
    idr = h264_idr(size=500, seed=2)
    sent = [
        tx.access_unit(first, 0),
        tx.access_unit([bad, *delta_frame(codec)], 3000),
        tx.access_unit([idr], 6000),
    ]
    frames = feed(rx, [d for unit in sent for d in unit])
    assert [f.data for f in frames] == [
        annex_b(first),
        annex_b([bad, *delta_frame(codec)]),
        annex_b([*first[:2], idr]),
    ]


@pytest.mark.parametrize("kind", [7, 8], ids=["sps", "pps"])
@pytest.mark.parametrize(("size", "kept"), [(1024, True), (1025, False)], ids=["1-kib", "over"])
def test_an_h264_set_larger_than_the_bound_is_not_remembered(
    kind: int, size: int, kept: bool
) -> None:
    """A set over 1 KiB is passed on but not remembered, like one that does not parse: the
    sets of before stay."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec, key=None), receiver(key=None)
    first = keyframe(codec, size=500)
    ids = h264_sps(0, b"") if kind == 7 else h264_pps(0, 0, b"")
    big = ids + bytes(i % 251 + 1 for i in range(size - len(ids)))
    idr = h264_idr(size=500, seed=2)
    sent = [
        tx.access_unit(first, 0),
        tx.access_unit([big, *delta_frame(codec)], 3000),
        tx.access_unit([idr], 6000),
    ]
    frames = feed(rx, [d for unit in sent for d in unit])
    assert len(big) == size
    assert frames[1].data == annex_b([big, *delta_frame(codec)])
    sets = list(first[:2])
    if kept:
        sets[kind - 7] = big
    assert frames[-1].data == annex_b([*sets, idr])


def test_an_h264_keyframe_whose_frame_num_runs_past_the_id_bytes_is_delivered() -> None:
    """Only a slice header's first three values are read: an IDR whose zero ``frame_num``
    bits run to the end of the bytes ids are read from gets the remembered sets."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec, key=None), receiver(key=None)
    first = keyframe(codec, size=500)
    # first_mb_in_slice 0, slice_type 7, pps_id 0, 16 zero bits of frame_num, idr_pic_id 0
    idr = h264_nal(5, bytes([0b1_0001000, 0b1_0000000, 0, 0b01_000000]) + bytes(range(1, 200)))
    sent = [tx.access_unit(first, 0), tx.access_unit([idr], 3000)]
    frames = feed(rx, [d for unit in sent for d in unit])
    assert [f.data for f in frames] == [annex_b(first), annex_b([*first[:2], idr])]


def test_an_h264_id_that_ends_at_the_last_byte_parses() -> None:
    """A PPS whose ids fill its one byte exactly (no stop bit) is remembered."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec, key=None), receiver(key=None)
    first = keyframe(codec, size=500)
    sps7, pps = h264_sps(7), h264_nal(8, bytes([0b1_0001000]))  # PPS 0 naming SPS 7
    idr = h264_idr(size=500, seed=2)
    sent = [
        tx.access_unit(first, 0),
        tx.access_unit([sps7, pps], 3000),
        tx.access_unit([idr], 6000),
    ]
    frames = feed(rx, [d for unit in sent for d in unit])
    assert frames[-1].data == annex_b([sps7, pps, idr])


def not_first(codec: VideoCodec, size: int) -> bytes:
    """An IDR slice that does not begin the picture (its first bit after the header clear;
    in H.264 ``first_mb_in_slice`` 1, naming PPS 0)."""
    if codec is VideoCodec.H264:
        header = exp_golomb(1, 7, 0)
        return h264_nal(5, header + bytes(i % 251 + 1 for i in range(len(header), size)))
    return hevc_nal(19, bytes([0x40]) + bytes(i % 251 + 1 for i in range(1, size)))


@pytest.mark.parametrize("key", [MEDIA_KEY, None], ids=["sealed", "clear"])
@pytest.mark.parametrize("codec", CODECS)
def test_a_keyframe_whose_first_slice_does_not_begin_the_picture_is_dropped(
    codec: VideoCodec, key: bytes | None
) -> None:
    """A keyframe whose first slice is not the picture's first (H.264
    ``first_mb_in_slice`` not 0, H.265 ``first_slice_segment_in_pic_flag`` 0) is dropped
    with the frames after it until the next keyframe."""
    tx, rx = FakeRtcMediaSender(codec, key=key), receiver(key=key)
    nals = keyframe(codec, size=500)
    headless = [*nals[:-1], not_first(codec, 500)]
    sent = [
        tx.access_unit(nals, 0),
        tx.access_unit(headless, 3000),
        tx.access_unit(delta_frame(codec), 6000),
        tx.access_unit(nals, 9000),
    ]
    frames = feed(rx, [d for unit in sent for d in unit])
    assert [f.timestamp_ms for f in frames] == [0, 100]
    assert (rx.stats.keyframes_incomplete, rx.stats.dropped_before_keyframe) == (1, 1)


@pytest.mark.parametrize("codec", CODECS)
def test_a_keyframe_whose_first_slice_is_lost_behind_a_gap_is_dropped(codec: VideoCodec) -> None:
    """A two-slice keyframe whose packets up to its second slice are lost (the gap ends
    a frame, the next packet begins a NAL unit) is not delivered headless."""
    clock = Clock()
    tx = FakeRtcMediaSender(codec, key=None)
    two = [*keyframe(codec, size=3000, seed=2), not_first(codec, 500)]
    units = [
        tx.access_unit(keyframe(codec, size=500), 0),
        tx.access_unit(delta_frame(codec, seed=1), 3000),
        tx.access_unit(two, 6000),
        tx.access_unit(delta_frame(codec, seed=3), 9000),
        tx.access_unit(keyframe(codec, size=500, seed=4), 12000),
    ]
    assert len(units[2]) > 3
    rx = receiver(key=None, clock=clock)
    frames = []
    for n, unit in enumerate(units):
        frames += feed(rx, unit[-1:] if n == 2 else unit)
        clock.now += 1.0
    assert [(f.is_keyframe, f.timestamp_ms) for f in frames] == [
        (True, 0),
        (False, 33),
        (True, 133),
    ]
    assert (rx.stats.lost, rx.stats.keyframes_incomplete) == (len(units[2]) - 1, 1)


def test_packets_that_do_not_read_or_are_not_video_are_counted_and_dropped() -> None:
    codec = VideoCodec.HEVC
    tx, rx = FakeRtcMediaSender(codec), receiver()
    audio = tx.audio_packet(b"aac", 0)
    fec = [tx.packet(kind, b"fec", 0, marker=True) for kind in (45, 47, 125)]
    other = tx.packet(0, b"pcmu", 0, marker=True)
    rtcp = RtcpApp(0, 1, b"AZWC", b"data").encode()
    assert feed(rx, [audio, *fec, other, rtcp, b""]) == []
    stats = rx.stats
    assert (stats.audio, stats.fec, stats.other, stats.rtcp) == (1, 3, 1, 1)
    assert stats.dropped == {"short": 1}


@pytest.mark.parametrize("codec", CODECS)
def test_error_correction_takes_no_place_in_the_videos_order(codec: VideoCodec) -> None:
    """The station's packets as they come: a header extension on each, and after a frame
    correction packets under the sequence number of its first packet. None counts as late,
    reordered or lost, also across a wrap of the number."""
    tx = FakeRtcMediaSender(codec, sequence=0xFFFE, extension=bytes(8))
    rx = receiver()
    units = [keyframe(codec, seed=1), delta_frame(codec, size=3000), keyframe(codec, seed=2)]
    wire: list[bytes] = []
    for n, nals in enumerate(units):
        unit = tx.access_unit(nals, 3000 * n)
        fec = [tx.fec_packet(len(unit), 3000 * n, payload_type=kind) for kind in (45, 47)]
        wire += [unit[0], fec[0], *unit[1:], fec[1]]
    assert [f.data for f in feed(rx, wire)] == [annex_b(nals) for nals in units]
    assert (rx.stats.late, rx.stats.reordered, rx.stats.lost, rx.stats.fec) == (0, 0, 0, 6)


@pytest.mark.parametrize("codec", CODECS)
def test_a_padding_packet_inside_a_frame_keeps_the_frame_whole(codec: VideoCodec) -> None:
    """A video packet without a payload takes its sequence number and nothing else, also
    when its timestamp and marker bit would end the frame."""
    tx, rx = FakeRtcMediaSender(codec), receiver()
    kind = PayloadType.H265 if codec is VideoCodec.HEVC else PayloadType.H264
    key = tx.access_unit(keyframe(codec), 3000)
    sent = FakeRtcMediaSender(codec, key=None, sequence=1000)
    payloads = [RtpPacket.parse(d) for d in key]
    wire = [sent.packet(kind, p.payload, 3000, marker=p.marker) for p in payloads[:-1]]
    wire.append(sent.packet(kind, b"", 0, marker=True))
    wire.append(sent.packet(kind, payloads[-1].payload, 3000, marker=True))
    assert [f.data for f in feed(rx, wire)] == [annex_b(keyframe(codec))]
    assert rx.stats.lost == 0


@pytest.mark.parametrize(
    ("frame", "adts"),
    [
        (b"\xff\xf1\x60\x40\x02\x1f\xfc", 1),
        (b"\xff\xf0\x60\x40\x02\x1f\xfcaac", 1),
        (b"\xff\xf1\x60\x40\x02\x1f", 0),  # shorter than an ADTS header
        (b"\xff\xef\x60\x40\x02\x1f\xfc", 0),
        (b"\xfe\xf1\x60\x40\x02\x1f\xfc", 0),
        (b"", 0),
    ],
)
@pytest.mark.parametrize("key", [MEDIA_KEY, None], ids=["sealed", "clear"])
def test_audio_is_counted_by_its_framing(frame: bytes, adts: int, key: bytes | None) -> None:
    tx, rx = FakeRtcMediaSender(VideoCodec.H264, key=key), receiver(key=key)
    assert rx.feed(tx.audio_packet(frame, 0)) == []
    assert (rx.stats.audio, rx.stats.audio_failed, rx.stats.audio_adts) == (1, 0, adts)


def test_the_live_audio_is_what_the_latest_opened_payload_shows() -> None:
    tx, rx = FakeRtcMediaSender(VideoCodec.H264), receiver()
    other_key = FakeRtcMediaSender(VideoCodec.H264, key=b"0123456789abcdef")
    lc, eld = b"\xff\xf1" + bytes(40), b"\x8c\x01" + bytes(40)
    seen: list[LiveAudio | None] = [rx.live_audio]
    for sender, payload in ((tx, lc), (tx, b"\xff"), (other_key, eld), (tx, eld), (tx, lc)):
        rx.feed(sender.audio_packet(payload, 0))
        seen.append(rx.live_audio)
    lc_, eld_ = LiveAudio.AAC_LC, LiveAudio.AAC_ELD
    assert seen == [None, lc_, lc_, lc_, eld_, lc_]


def test_the_audio_kind_is_logged_once_and_at_a_change(caplog: pytest.LogCaptureFixture) -> None:
    """AAC-LC in another format than the one delivered is named with its format."""
    tx, rx = FakeRtcMediaSender(VideoCodec.H264), receiver()
    lc, eld = aac_frame(), b"\x8c\x01" + bytes(40)
    stereo = aac_frame(rate_index=3, channels=2)
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.rtc.live_media"):
        feed(rx, [tx.audio_packet(lc, 0), tx.audio_packet(lc, 3072)])
        assert caplog.messages == []  # no picture yet: nothing is handed on
        feed(rx, tx.access_unit(keyframe(VideoCodec.H264), 0))
        for payload in (lc, eld, stereo):
            feed(rx, [tx.audio_packet(payload, 0), tx.audio_packet(payload, 3072)])
        feed(rx, [tx.audio_packet(b"\xff", 6144)])  # too short to tell
    silent = "not delivered, the view stays silent while the camera sends it"
    assert caplog.messages == [
        "RTC live call audio is AAC-LC: delivered",
        f"RTC live call audio is AAC-ELD: {silent}",
        f"RTC live call audio is AAC-LC (48000 Hz x2): {silent}",
    ]
    assert rx.audio_log.summary() == (
        "audio: 2 AAC-LC, 2 AAC-ELD (not delivered), 2 AAC-LC (not delivered), 3 dropped"
    )


def test_audio_that_does_not_open_is_counted_and_logged_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    tx, rx = FakeRtcMediaSender(VideoCodec.H264, key=None), receiver()
    adts = b"\xff\xf1" + bytes(40)
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.rtc.live_media"):
        feed(rx, [tx.audio_packet(adts, 0), tx.audio_packet(adts, 960), tx.audio_packet(b"", 0)])
    assert (rx.stats.audio, rx.stats.audio_failed, rx.stats.audio_adts) == (3, 3, 0)
    assert [r.getMessage() for r in caplog.records] == [
        "RTC audio not opened: RTC audio failed authentication"
    ]
    assert rx.audio_log.summary() == "audio: 3 dropped"


def test_a_parameter_set_that_does_not_open_is_logged_with_its_type_and_size(
    caplog: pytest.LogCaptureFixture,
) -> None:
    tx, rx = FakeRtcMediaSender(VideoCodec.HEVC, key=b"0123456789abcdef"), receiver()
    nals = [hevc_nal(32, bytes(20))]
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.rtc.live_media"):
        feed(rx, tx.access_unit(nals, 0))
    assert [r.getMessage() for r in caplog.records] == [
        "RTC parameter set dropped: RTC parameter set failed authentication (NAL type 32, 47 bytes)"
    ]


# ── the frame trailer ────────────────────────────────────────────────────────

TIMES = pytest.mark.parametrize(
    "time", [TRAILER_TIME, TRAILER_TIME // 1000, None], ids=["ms", "s", "channel-only"]
)


@pytest.mark.parametrize("channel", [0, 1, 2, 255])
@TIMES
@pytest.mark.parametrize("codec", CODECS)
def test_every_frame_is_delivered_without_its_trailer(
    codec: VideoCodec, time: int | None, channel: int
) -> None:
    """Key and delta frames byte for byte as the encoder made them, whatever the trailer's
    form and channel; the byte 1 behind the time's two zero bytes begins no NAL unit."""
    tx = FakeRtcMediaSender(codec, trailer_channel=channel, trailer_time=time)
    rx = receiver(trailer_channel=channel)
    units = [keyframe(codec), delta_frame(codec, seed=1), delta_frame(codec, size=3000, seed=2)]
    sent = [d for n, nals in enumerate(units) for d in tx.access_unit(nals, 3000 * n)]
    assert [f.data for f in feed(rx, sent)] == [annex_b(nals) for nals in units]
    assert rx.stats.trailers_mismatched == 0


@pytest.mark.parametrize("last", [1, 5, 8, 9, 10], ids=lambda n: f"{n}-in-the-last")
@pytest.mark.parametrize("codec", CODECS)
def test_a_trailer_split_over_two_fragments_or_alone_in_the_last_is_taken_off(
    codec: VideoCodec, last: int
) -> None:
    """The last fragment of a keyframe and of a delta frame carries ``last`` bytes: a part
    of the trailer, the trailer alone, or a byte of the frame too."""
    tx, rx = FakeRtcMediaSender(codec, mtu=300), receiver()
    room = 300 - 3
    size = 4 * room - len(tx.trailer) + last  # payload bytes in front of the trailer
    header = 2 if codec is VideoCodec.HEVC else 1
    tag = 16
    # A slice of n bytes behind its NAL header; H.264's size counts its header bytes in.
    units = [keyframe(codec, size=size - tag), delta_frame(codec, size=size)]
    frames = []
    for n, nals in enumerate(units):
        datagrams = tx.access_unit(nals, 3000 * n)
        assert len(datagrams[-1]) == 12 + header + 1 + last
        frames += feed(rx, datagrams)
    assert [f.data for f in frames] == [annex_b(nals) for nals in units]


@pytest.mark.parametrize("key", [MEDIA_KEY, None], ids=["sealed", "clear"])
@pytest.mark.parametrize("wrong", ["keyframe", "delta"])
@pytest.mark.parametrize("codec", CODECS)
def test_a_frame_of_another_channel_is_dropped_with_what_follows_until_the_next_keyframe(
    codec: VideoCodec, wrong: str, key: bytes | None, caplog: pytest.LogCaptureFixture
) -> None:
    tx = FakeRtcMediaSender(codec, key=key, trailer_channel=2)
    rx = receiver(key=key, trailer_channel=2)
    own = tx.trailer

    def frame(nals: list[bytes], n: int, channel: int = 2) -> list[MediaFrame]:
        tx.trailer = own[:-1] + bytes([channel])
        return feed(rx, tx.access_unit(nals, 3000 * n))

    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.rtc.live_media"):
        assert len(frame(keyframe(codec), 0)) == 1
        nals = keyframe(codec, seed=1) if wrong == "keyframe" else delta_frame(codec, seed=1)
        assert frame(nals, 1, channel=5) == []
        assert frame(delta_frame(codec, seed=2), 2) == []
    assert (rx.stats.trailers_mismatched, rx.stats.dropped_before_keyframe) == (1, 1)
    assert rx.stats.keyframes_failed == 0
    assert [r.getMessage() for r in caplog.records] == [
        "RTC video frame dropped: its trailer names channel 5, not 2"
    ]
    assert [f.data for f in frame(keyframe(codec, seed=3), 3)] == [annex_b(keyframe(codec, seed=3))]


def test_the_trailer_of_a_frame_dropped_while_waiting_is_not_judged() -> None:
    """A delta frame before the first keyframe is dropped for that reason alone."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec, trailer_channel=5), receiver()
    assert feed(rx, tx.access_unit([aud(codec), *delta_frame(codec)], 0)) == []
    assert (rx.stats.trailers_mismatched, rx.stats.dropped_before_keyframe) == (0, 1)


def test_an_hevc_keyframe_without_its_sets_is_dropped_before_its_trailer_is_judged() -> None:
    codec = VideoCodec.HEVC
    tx, rx = FakeRtcMediaSender(codec, trailer_channel=5), receiver()
    vps, *_, idr = keyframe(codec)
    assert feed(rx, tx.access_unit([vps, idr], 0)) == []
    assert (rx.stats.keyframes_incomplete, rx.stats.trailers_mismatched) == (1, 0)


def test_a_late_frame_of_another_channel_still_makes_the_view_wait() -> None:
    """The trailer is judged before the frame's time."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec), receiver()
    assert len(feed(rx, tx.access_unit(keyframe(codec), 9000))) == 1
    own, tx.trailer = tx.trailer, b"\x05"
    assert feed(rx, tx.access_unit(delta_frame(codec), 3000)) == []
    tx.trailer = own
    assert feed(rx, tx.access_unit(delta_frame(codec), 12000)) == []
    stats = rx.stats
    assert (stats.trailers_mismatched, stats.frames_behind) == (1, 0)
    assert stats.dropped_before_keyframe == 1


def test_h264_sets_of_a_frame_of_another_channel_are_remembered() -> None:
    """The eufy app takes parameter sets from their packets, before a frame's trailer."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec, trailer_channel=5), receiver()
    nals = keyframe(codec, size=500)
    assert feed(rx, tx.access_unit(nals, 0)) == []
    tx.trailer = b"\x00"
    assert [f.data for f in feed(rx, tx.access_unit(nals[2:], 3000))] == [annex_b(nals)]


def test_a_frame_shorter_than_a_timed_trailer_loses_its_channel_byte() -> None:
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec, trailer_time=None), receiver()
    feed(rx, tx.access_unit(keyframe(codec), 0))
    small = [h264_nal(1, b"\x9a")]
    assert len(annex_b(small)) + 1 < TRAILER_LEN
    assert [f.data for f in feed(rx, tx.access_unit(small, 3000))] == [annex_b(small)]


@pytest.mark.parametrize("codec", CODECS)
def test_a_call_that_asked_for_no_trailer_takes_its_frames_whole(codec: VideoCodec) -> None:
    """Also a frame that happens to end like a trailer."""
    tx, rx = FakeRtcMediaSender(codec, trailer_channel=None), receiver(trailer_channel=None)
    delta = delta_frame(codec)
    units = [keyframe(codec), [delta[0] + struct.pack("<Q", TRAILER_TIME) + b"\x00"]]
    sent = [d for n, nals in enumerate(units) for d in tx.access_unit(nals, 3000 * n)]
    assert [f.data for f in feed(rx, sent)] == [annex_b(nals) for nals in units]
    feed(rx, [tx.audio_packet(b"\xff\xf1" + bytes(5), 0)])
    assert (rx.stats.audio_adts, rx.stats.audio_failed) == (1, 0)
    assert (rx.stats.trailers_timed, rx.stats.trailers_plain) == (0, 0)


def test_the_trailers_time_is_judged_by_the_wall_clock() -> None:
    """At a wall clock of 0 a time 100 years on is the last one taken for a time."""
    codec = VideoCodec.H264
    century = 100 * 365 * 86_400 * 1000
    for time, extra in ((century, b""), (century + 1, struct.pack("<Q", century + 1))):
        tx = FakeRtcMediaSender(codec, key=None, trailer_time=time)
        rx = RtcMediaReceiver(None, trailer_channel=0, wall_clock=lambda: 0.0)
        nals = keyframe(codec)
        assert [f.data for f in feed(rx, tx.access_unit(nals, 0))] == [annex_b(nals) + extra]


@TIMES
@pytest.mark.parametrize("key", [MEDIA_KEY, None], ids=["sealed", "clear"])
def test_audio_is_opened_and_judged_without_its_trailer(
    key: bytes | None, time: int | None
) -> None:
    """Six bytes that begin like an ADTS header are none, whatever the trailer adds; a
    payload of another channel, or without a byte, is refused before it is opened."""
    tx = FakeRtcMediaSender(VideoCodec.H264, key=key, trailer_channel=2, trailer_time=time)
    rx = receiver(key=key, trailer_channel=2)
    feed(rx, [tx.audio_packet(b"\xff\xf1\x60\x40\x02\x1f\xfc", 0)])
    feed(rx, [tx.audio_packet(b"\xff\xf1\x60\x40\x02\x1f", 960)])
    stats = rx.stats
    assert (stats.audio, stats.audio_failed, stats.audio_adts) == (2, 0, 1)
    tx.trailer = tx.trailer[:-1] + b"\x05"
    feed(rx, [tx.audio_packet(b"\xff\xf1\x60\x40\x02\x1f\xfc", 1920)])
    empty = FakeRtcMediaSender(VideoCodec.H264, key=None, trailer_channel=None)
    feed(rx, [empty.audio_packet(b"", 2880)])
    assert (stats.audio, stats.audio_failed, stats.audio_adts) == (4, 0, 1)
    assert stats.trailers_mismatched == 2


def test_a_doorbells_call_of_one_keyframe_and_ten_delta_frames_decodes_whole() -> None:
    """A user's call by its receive counts: H.264, an SEI in front of the IDR slice and of
    six of ten delta frames, a header extension on every packet."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec, mtu=1100, extension=bytes(8)), receiver()
    sps, pps, idr = keyframe(codec, size=5000)
    units = [[sps, pps, sei_nal(codec), idr]]
    for n in range(10):
        lead = [sei_nal(codec)] if n < 6 else []
        units.append([*lead, *delta_frame(codec, size=900, seed=n)])
    sent = [d for n, nals in enumerate(units) for d in tx.access_unit(nals, 6000 * n)]
    assert [f.data for f in feed(rx, sent)] == [annex_b(nals) for nals in units]
    stats = rx.stats
    assert stats.groups["pt99 ssrc#1"].nal_types == {"7": 1, "8": 1, "6": 7, "5": 1, "1": 10}
    assert (stats.keyframes_failed, stats.dropped_before_keyframe) == (0, 0)


def test_the_timestamp_unwraps_past_32_bits() -> None:
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec), receiver()
    start = 0xFFFFFFFF - 4500
    frames = feed(
        rx,
        tx.access_unit(keyframe(codec), start)
        + tx.access_unit(delta_frame(codec), start + 9000)
        + tx.access_unit(delta_frame(codec, seed=1), start + 18000),
    )
    assert [f.timestamp_ms for f in frames] == [0, 100, 200]


@pytest.mark.parametrize("codec", CODECS)
def test_a_frame_not_after_the_last_one_is_dropped(codec: VideoCodec) -> None:
    """In sequence order but behind (or at) the last frame's RTP time: dropped."""
    tx, rx = FakeRtcMediaSender(codec), receiver()
    frames = feed(
        rx,
        tx.access_unit(keyframe(codec), 90_000)
        + tx.access_unit(delta_frame(codec), 99_000)
        + tx.access_unit(delta_frame(codec, seed=1), 94_500)
        + tx.access_unit(delta_frame(codec, seed=2), 99_000)
        + tx.access_unit(delta_frame(codec, seed=3), 108_000),
    )
    assert [f.timestamp_ms for f in frames] == [0, 100, 200]
    assert rx.stats.frames_behind == 2


@pytest.mark.parametrize("new_ssrc", [False, True], ids=["same-ssrc", "new-ssrc"])
@pytest.mark.parametrize("codec", CODECS)
def test_a_keyframe_behind_the_last_frame_restarts_the_clock(
    codec: VideoCodec, new_ssrc: bool
) -> None:
    """A sender whose RTP time jumps back (a restart, a new SSRC with a lower base) resumes
    at its next keyframe, 1 ms after the last delivered frame; frames behind before it are
    dropped."""
    tx, rx = FakeRtcMediaSender(codec), receiver()
    before = feed(
        rx, tx.access_unit(keyframe(codec), 90_000) + tx.access_unit(delta_frame(codec), 99_000)
    )
    if new_ssrc:
        tx = FakeRtcMediaSender(codec, ssrc=VIDEO_SSRC + 1, sequence=40)
    after = feed(
        rx,
        tx.access_unit([aud(codec), *delta_frame(codec, seed=1)], 4_500)
        + tx.access_unit(keyframe(codec, seed=1), 9_000)
        + tx.access_unit(delta_frame(codec, seed=2), 12_000),
    )
    assert [(f.is_keyframe, f.timestamp_ms) for f in before + after] == [
        (True, 0),
        (False, 100),
        (True, 101),
        (False, 134),
    ]
    assert after[0].data == annex_b(keyframe(codec, seed=1))
    assert (rx.stats.frames_behind, rx.stats.clock_restarts) == (1, 1)


def test_a_keyframe_behind_that_does_not_open_leaves_the_clock() -> None:
    """A lost keyframe behind the last frame restarts nothing: the frames after it stay
    behind and are dropped until a keyframe opens."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec), receiver()
    bad = FakeRtcMediaSender(codec, key=b"0123456789abcdef", ssrc=VIDEO_SSRC + 1)
    feed(rx, tx.access_unit(keyframe(codec), 90_000))
    assert feed(rx, bad.access_unit(keyframe(codec, seed=1), 9_000)) == []
    assert feed(rx, tx.access_unit(delta_frame(codec), 12_000)) == []
    again = feed(rx, tx.access_unit(keyframe(codec, seed=2), 15_000))
    assert [(f.is_keyframe, f.timestamp_ms) for f in again] == [(True, 1)]
    assert (rx.stats.frames_behind, rx.stats.clock_restarts) == (1, 1)


@pytest.mark.parametrize("codec", CODECS)
def test_duplicate_packets_are_dropped_and_reordered_ones_put_back(codec: VideoCodec) -> None:
    """A packet already taken is not depacketized again; one that arrives after a later
    packet is put back in place: every frame once, in order."""
    tx = FakeRtcMediaSender(codec)
    units = [tx.access_unit(keyframe(codec), 0)] + [
        tx.access_unit(delta_frame(codec, 500, i), 3000 * (i + 1)) for i in range(4)
    ]
    flat = [d for unit in units for d in unit]
    late, next_ = flat.index(units[2][0]), flat.index(units[3][0])
    wire = [*flat[:late], flat[late - 1], flat[next_], flat[late], flat[late], *flat[next_ + 1 :]]
    rx = receiver()
    assert [f.timestamp_ms for f in feed(rx, wire)] == [0, 33, 66, 100, 133]
    assert (rx.stats.late, rx.stats.reordered, rx.stats.lost) == (2, 1, 0)


def gop(
    tx: FakeRtcMediaSender, start: int, deltas: int, delta_size: int = 800
) -> list[list[bytes]]:
    """A keyframe at frame ``start`` and ``deltas`` frames after it, 3000 ticks apart."""
    codec = tx.codec
    return [tx.access_unit(keyframe(codec, size=4000, seed=start), 3000 * start)] + [
        tx.access_unit(delta_frame(codec, delta_size, start + i), 3000 * (start + i))
        for i in range(1, deltas + 1)
    ]


@pytest.mark.parametrize("codec", CODECS)
@pytest.mark.parametrize("shift", [1, 2, 5])
def test_packets_reordered_on_the_path_give_the_frames_sent(codec: VideoCodec, shift: int) -> None:
    """Each packet ``shift`` places late (keyframe fragments included): the same frames as
    the packets in order."""
    tx = FakeRtcMediaSender(codec)
    flat = [d for unit in gop(tx, 0, 6) for d in unit]
    assert len(flat) > 8  # the keyframe is fragmented
    wire = list(flat)
    for at in range(1, len(flat) - shift, shift + 2):
        wire.insert(at + shift, wire.pop(at))
    assert sorted(wire) == sorted(flat)
    assert wire != flat
    rx = receiver()
    frames = feed(rx, wire)
    assert [(f.is_keyframe, f.timestamp_ms) for f in frames] == [(True, 0)] + [
        (False, 33 * i + i // 3) for i in range(1, 7)
    ]
    assert frames[0].data == annex_b(keyframe(codec, size=4000, seed=0))
    assert rx.stats.reordered > 0
    assert (rx.stats.late, rx.stats.lost) == (0, 0)


@pytest.mark.parametrize(
    ("codec", "cut", "delivered", "incomplete", "dropped"),
    [
        *[
            (codec, cut, [0, 3, 4, 5, 6, 7], 0, 2)  # 1 cut (in progress), 2 waits
            for codec in CODECS
            for cut in ("delta-first", "delta-tail")
        ],
        (VideoCodec.HEVC, "keyframe-first", [0, 1, 2, 6, 7], 1, 2),  # 3 without its VPS
        (VideoCodec.HEVC, "keyframe-head", [0, 1, 2, 6, 7], 1, 2),  # 3's rest without sets
        (VideoCodec.H264, "keyframe-first", list(range(8)), 0, 0),  # SPS remembered
        (VideoCodec.H264, "keyframe-head", list(range(8)), 0, 0),  # PPS remembered
        *[(codec, "keyframe-tail", [0, 1, 2, 6, 7], 0, 3) for codec in CODECS],  # 3 cut
    ],
)
def test_a_lost_packet_drops_its_frame_and_waits_for_the_next_keyframe(
    codec: VideoCodec, cut: str, delivered: list[int], incomplete: int, dropped: int
) -> None:
    """A gap not filled within the reorder window loses the frame it cuts and the frames
    after it up to the next keyframe, which delivers again whole. A keyframe that loses
    only parameter sets in front of its first slice is delivered when they are remembered
    (H.264). Each dropped frame is counted once."""
    clock = Clock()
    tx = FakeRtcMediaSender(codec)
    units = gop(tx, 0, 2, 3000) + gop(tx, 3, 2, 3000) + gop(tx, 6, 1, 3000)  # keys: 0, 3, 6
    assert len(units[1]) > 2
    lost = {
        "delta-first": units[1][0],
        "delta-tail": units[1][-1],
        "keyframe-first": units[3][0],
        "keyframe-head": units[3][1],
        "keyframe-tail": units[3][-1],
    }
    rx = receiver(clock=clock)
    frames = []
    for unit in units:
        frames += feed(rx, [d for d in unit if d is not lost[cut]])
        clock.now += 1.0  # past the window: a gap is given up at the next packet
    assert [(f.is_keyframe, f.timestamp_ms) for f in frames] == [
        (n % 3 == 0, 3000 * n // 90) for n in delivered
    ]
    for f, n in zip(frames, delivered, strict=True):
        if f.is_keyframe:
            assert f.data == annex_b(keyframe(codec, size=4000, seed=n))
    stats = rx.stats
    assert (stats.lost, stats.late, stats.keyframes_incomplete) == (1, 0, incomplete)
    assert stats.dropped_before_keyframe == dropped


@pytest.mark.parametrize("codec", CODECS)
def test_the_first_packets_swapped_give_an_intact_first_keyframe(codec: VideoCodec) -> None:
    """A packet behind the SSRC's first one is taken while the first does not open an
    access unit: the call's first keyframe is delivered whole, with no wait."""
    tx = FakeRtcMediaSender(codec)
    flat = [d for unit in gop(tx, 0, 2) + gop(tx, 3, 1) for d in unit]
    frames = feed(receiver(), [flat[1], flat[0], *flat[2:]])
    assert [(f.is_keyframe, f.timestamp_ms) for f in frames] == [
        (True, 0),
        (False, 33),
        (False, 66),
        (True, 100),
        (False, 133),
    ]
    assert frames[0].data == annex_b(keyframe(codec, size=4000, seed=0))


@pytest.mark.parametrize("codec", CODECS)
def test_a_first_keyframe_without_its_first_packet_is_not_delivered(codec: VideoCodec) -> None:
    """A call whose first packet never arrives starts at the next complete keyframe; the
    cut one (no parameter sets in front) is dropped."""
    tx = FakeRtcMediaSender(codec)
    flat = [d for unit in gop(tx, 0, 2) + gop(tx, 3, 1) for d in unit]
    rx = receiver()
    frames = feed(rx, flat[1:])
    assert [(f.is_keyframe, f.timestamp_ms) for f in frames] == [(True, 0), (False, 33)]
    assert frames[0].data == annex_b(keyframe(codec, size=4000, seed=3))
    assert (rx.stats.keyframes_incomplete, rx.stats.late, rx.stats.lost) == (1, 0, 0)


def led_keyframe(codec: VideoCodec, lead: str, seed: int) -> list[bytes]:
    """A keyframe whose first NAL unit is an SEI (``sei``) or its PPS (``pps``)."""
    nals = keyframe(codec, size=4000, seed=seed)
    if lead == "sei":
        return [sei_nal(codec), *nals]
    return [nals[1], nals[0], *nals[2:]]


FRAME_GAP = 1 / 32  # seconds between two frames' arrivals (exact in binary)


def live(
    codec: VideoCodec, lead: str, frames: int, *, lose: int | None = None
) -> tuple[RtcMediaReceiver, list[MediaFrame]]:
    """``frames`` frames, a keyframe of ``lead`` every third, arriving ``FRAME_GAP`` apart;
    frame ``lose`` never arrives."""
    clock = Clock()
    tx = FakeRtcMediaSender(codec, key=None)
    rx = receiver(key=None, clock=clock)
    out = []
    for n in range(frames):
        nals = led_keyframe(codec, lead, n) if n % 3 == 0 else delta_frame(codec, seed=n)
        unit = tx.access_unit(nals, 3000 * n)
        if n != lose:
            out += feed(rx, unit)
        clock.now += FRAME_GAP
    return rx, out


@pytest.mark.parametrize(
    ("codec", "lead"),
    [(VideoCodec.HEVC, "sei"), (VideoCodec.H264, "sei"), (VideoCodec.H264, "pps")],
)
def test_a_first_keyframe_led_by_another_nal_unit_is_delivered_after_the_hold(
    codec: VideoCodec, lead: str
) -> None:
    """A keyframe whose first NAL unit opens no access unit ends the start hold at the
    reorder window and is delivered: the call starts at its first keyframe."""
    assert FRAME_GAP * 3 < REORDER_WINDOW < FRAME_GAP * 4
    rx, frames = live(codec, lead, 7)
    assert [(f.is_keyframe, f.timestamp_ms) for f in frames] == [
        (n % 3 == 0, 3000 * n // 90) for n in range(7)
    ]
    assert frames[0].data == annex_b(led_keyframe(codec, lead, 0))
    assert (rx.stats.dropped_before_keyframe, rx.stats.keyframes_incomplete) == (0, 0)


@pytest.mark.parametrize("codec", CODECS)
def test_a_keyframe_led_by_an_sei_survives_a_loss_before_it(codec: VideoCodec) -> None:
    """The gap before it is given up at the window; the keyframe begins with a whole NAL
    unit and carries its parameter sets, so it is delivered."""
    rx, frames = live(codec, "sei", 11, lose=5)  # frame 10 arrives past the window
    assert [(f.is_keyframe, f.timestamp_ms) for f in frames] == [
        (n % 3 == 0, 3000 * n // 90) for n in (0, 1, 2, 3, 4, 6, 7, 8, 9, 10)
    ]
    assert frames[5].data == annex_b(led_keyframe(codec, "sei", 6))
    assert (rx.stats.lost, rx.stats.dropped_before_keyframe) == (1, 0)


@pytest.mark.parametrize("codec", CODECS)
def test_a_complete_keyframe_behind_a_gap_is_delivered_at_once(codec: VideoCodec) -> None:
    """Without waiting the reorder window: the frames behind the lost one are of no use
    before the keyframe, and the keyframe needs none of them."""
    tx = FakeRtcMediaSender(codec)
    units = gop(tx, 0, 2) + gop(tx, 3, 1)
    rx = receiver()  # the clock stands still: no window passes
    frames = feed(rx, [d for unit in units for d in unit if d is not units[2][0]])
    assert [(f.is_keyframe, f.timestamp_ms) for f in frames] == [
        (True, 0),
        (False, 33),
        (True, 100),
        (False, 133),
    ]
    assert frames[2].data == annex_b(keyframe(codec, size=4000, seed=3))
    assert rx.stats.lost == 1


@pytest.mark.parametrize("led", [False, True], ids=["slice-first", "delimiter-first"])
@pytest.mark.parametrize("codec", CODECS)
def test_a_lost_packet_is_waited_for_within_the_window(codec: VideoCodec, led: bool) -> None:
    """A gap that fills before the window ends loses nothing; frames behind it are held,
    also a complete frame that opens an access unit (only a keyframe goes out at once)."""
    clock = Clock()
    tx = FakeRtcMediaSender(codec, key=None)
    head = [aud(codec)] if led else []
    units = [tx.access_unit(keyframe(codec), 0)] + [
        tx.access_unit([*head, *delta_frame(codec, seed=n)], 3000 * n) for n in range(1, 5)
    ]
    flat = [d for unit in units for d in unit]
    rx = receiver(key=None, clock=clock)
    missing = flat.index(units[3][-1])  # frame 3's slice
    first = feed(rx, flat[:missing] + flat[missing + 1 :])
    assert [f.timestamp_ms for f in first] == [0, 33, 66]
    clock.now += 0.05
    assert [f.timestamp_ms for f in feed(rx, [flat[missing]])] == [100, 133]
    assert (rx.stats.lost, rx.stats.reordered) == (0, 1)


def test_a_gap_is_given_up_by_the_receivers_clock() -> None:
    """The window runs on the clock the receiver was given."""
    clock = Clock()
    tx = FakeRtcMediaSender(VideoCodec.H264, key=None)
    units = gop(tx, 0, 4)
    rx = receiver(key=None, clock=clock)
    assert len(feed(rx, units[0] + units[1] + units[3])) == 2  # frame 2 missing
    clock.now += REORDER_WINDOW
    assert feed(rx, units[4]) == []  # behind the given-up gap: waits for a keyframe
    assert (rx.stats.lost, rx.stats.dropped_before_keyframe) == (1, 2)


@pytest.mark.parametrize("codec", CODECS)
def test_a_keyframe_after_a_cut_frame_carries_nothing_of_it(codec: VideoCodec) -> None:
    clock = Clock()
    tx = FakeRtcMediaSender(codec)
    units = [tx.access_unit(keyframe(codec, size=4000, seed=n), 3000 * n) for n in range(3)]
    units.append(tx.access_unit(delta_frame(codec), 9000))  # its arrival gives the gap up
    rx = receiver(clock=clock)
    frames = []
    for unit in units:
        frames += feed(rx, [d for d in unit if d is not units[1][-1]])
        clock.now += 1.0
    assert [f.data for f in frames] == [
        annex_b(keyframe(codec, size=4000, seed=0)),
        annex_b(keyframe(codec, size=4000, seed=2)),
        annex_b(delta_frame(codec)),
    ]


def test_the_order_is_kept_for_the_most_recent_ssrcs_only() -> None:
    """At most ``MAX_SSRCS`` video SSRCs are ordered; the least recently used goes first."""
    codec = VideoCodec.H264
    senders = [FakeRtcMediaSender(codec, ssrc=VIDEO_SSRC + n) for n in range(MAX_SSRCS + 2)]
    rx = receiver()
    for n, tx in enumerate(senders):
        feed(rx, tx.access_unit(keyframe(codec, seed=n), 3000 * n))
        feed(rx, senders[0].access_unit(delta_frame(codec, seed=n), 3000 * n + 1))
        if n == 0:
            first = rx._order[VIDEO_SSRC]
    assert len(rx._order) == MAX_SSRCS
    assert rx._order[VIDEO_SSRC] is first  # used last of all: kept throughout
    assert VIDEO_SSRC + 1 not in rx._order
    assert VIDEO_SSRC + MAX_SSRCS + 1 in rx._order


def view(
    codec: VideoCodec,
    *,
    strays: tuple[int, ...] = (),
    restart: tuple[int, int] | None = None,
) -> tuple[RtcMediaReceiver, list[int]]:
    """The numbers of the frames a view of 40 delivers, 1/16 s apart, a keyframe every tenth.
    Before frame 15 one packet arrives for each of ``strays``, that far ahead of the next
    number; at frame ``restart[0]`` the sender goes on from number ``restart[1]``."""
    clock = Clock()
    rx, first = receiver(clock=clock), 30_000
    tx = FakeRtcMediaSender(codec, sequence=first)
    sent, shown = 0, []
    for n in range(40):
        clock.now += 1 / 16
        for ahead in strays if n == 15 else ():
            stray = FakeRtcMediaSender(codec, sequence=first + sent + ahead)
            feed(rx, stray.access_unit(delta_frame(codec, size=50), 4500 * n))
        if restart is not None and n == restart[0]:
            tx = FakeRtcMediaSender(codec, sequence=restart[1])
        nals = keyframe(codec, seed=n) if n % 10 == 0 else delta_frame(codec, seed=n)
        unit = tx.access_unit(nals, 4500 * n)
        sent += len(unit)
        shown += [n] * len(feed(rx, unit))
    return rx, shown


@pytest.mark.parametrize("ahead", [MAX_MISORDER + 50, 2900, 3100, 30_000, -2000])
@pytest.mark.parametrize("codec", CODECS)
def test_one_stray_packet_far_from_the_others_does_not_end_the_view(
    codec: VideoCodec, ahead: int
) -> None:
    """One up to ``MAX_DROPOUT`` ahead is taken: once the gap before it is given up (at frame
    17), the frames up to the next keyframe are lost. Any other costs nothing."""
    rx, shown = view(codec, strays=(ahead,))
    taken = 0 < ahead <= MAX_DROPOUT
    assert shown == [n for n in range(40) if not (taken and 17 < n < 20)]
    assert rx.stats.order_restarts == int(taken)


@pytest.mark.parametrize("codec", CODECS)
def test_two_stray_packets_in_a_row_cost_the_frames_up_to_the_next_keyframe(
    codec: VideoCodec,
) -> None:
    """They restart the order, and the sender's next two packets restart it back."""
    rx, shown = view(codec, strays=(30_000, 30_001))
    assert shown == [*range(15), *range(20, 40)]
    assert rx.stats.order_restarts == 2


@pytest.mark.parametrize("number", [100, 25_000, 45_000])
@pytest.mark.parametrize("at", [15, 20], ids=["at-delta", "at-keyframe"])
@pytest.mark.parametrize("codec", CODECS)
def test_a_sender_that_restarts_its_numbering_resumes_at_the_next_keyframe(
    codec: VideoCodec, at: int, number: int
) -> None:
    """Also when the restart begins with that keyframe: its first packet is not lost."""
    rx, shown = view(codec, restart=(at, number))
    assert shown == [n for n in range(40) if not at <= n < 20]
    assert (rx.stats.order_restarts, rx.stats.late) == (1, 0)


def test_audio_packets_are_counted_without_waiting_for_order() -> None:
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec), receiver()
    audio = [tx.audio_packet(b"aac", 960 * i) for i in range(4)]
    assert feed(rx, [audio[0], audio[3], audio[2]]) == []
    assert rx.stats.audio == 3
    assert (rx.stats.late, rx.stats.reordered, rx.stats.lost) == (0, 0, 0)


@pytest.mark.parametrize("codec", CODECS)
def test_audio_between_the_video_packets_takes_no_place_in_their_order(codec: VideoCodec) -> None:
    tx, rx = FakeRtcMediaSender(codec), receiver()
    wire: list[bytes] = []
    for n in range(4):
        for d in tx.access_unit(keyframe(codec) if n == 0 else delta_frame(codec), 3000 * n):
            wire += [d, tx.audio_packet(b"aac", 960 * len(wire))]
    assert [f.timestamp_ms for f in feed(rx, wire)] == [0, 33, 66, 100]
    assert (rx.stats.audio, rx.stats.late, rx.stats.lost) == (len(wire) // 2, 0, 0)


@pytest.mark.parametrize("codec", CODECS)
def test_packets_across_a_sequence_wrap_stay_in_order(codec: VideoCodec) -> None:
    tx, rx = FakeRtcMediaSender(codec, sequence=0xFFFE), receiver()
    first = tx.access_unit(keyframe(codec), 0)
    assert len(first) > 2  # the keyframe's packets cross the wrap
    later = [tx.access_unit(delta_frame(codec, seed=i), 3000 * (i + 1)) for i in range(2)]
    wire = first + later[0] + [first[1]] + later[1]  # a packet from before the wrap, late
    assert [f.timestamp_ms for f in feed(rx, wire)] == [0, 33, 66]
    assert rx.stats.late == 1


def test_a_keyframe_without_an_idr_w_radl_passes_clear_and_ends_the_wait() -> None:
    """A CRA keyframe (no IDR the cipher opens) is delivered as received."""
    codec = VideoCodec.HEVC
    tx, rx = FakeRtcMediaSender(codec), receiver()
    nals = [*keyframe(codec)[:3], hevc_nal(21, bytes([FIRST_SLICE]) + b"cra" * 300)]
    clear = FakeRtcMediaSender(codec, key=None)
    # Parameter sets sealed, the CRA clear.
    payloads = [*tx.wire_nals(nals[:3]), nals[3] + tx.trailer]
    datagrams = [
        clear.packet(PayloadType.H265, p, 0, marker=i == len(payloads) - 1)
        for i, p in enumerate(payloads)
    ]
    frames = feed(rx, datagrams + clear.access_unit(delta_frame(codec), 3000))
    assert [(f.is_keyframe, f.data) for f in frames] == [
        (True, annex_b(nals)),
        (False, annex_b(delta_frame(codec))),
    ]
    assert rx.stats.keyframes_failed == 0


def test_large_frames_cross_several_packets_in_both_codecs() -> None:
    for codec in CODECS:
        tx, rx = FakeRtcMediaSender(codec, mtu=300), receiver()
        nals = keyframe(codec, size=4000)
        datagrams = tx.access_unit(nals, 0)
        assert len(datagrams) > 10
        assert [f.data for f in feed(rx, datagrams)] == [annex_b(nals)]


@pytest.mark.parametrize("key", [MEDIA_KEY, None], ids=["sealed", "clear"])
@pytest.mark.parametrize("codec", CODECS)
def test_a_two_slice_keyframe_is_delivered_whole(codec: VideoCodec, key: bytes | None) -> None:
    """Sealed, both slices open as one unit; the second slice, which does not begin the
    picture, is not taken for the first."""
    tx, rx = FakeRtcMediaSender(codec, key=key), receiver(key=key)
    nals = [*keyframe(codec, size=900), not_first(codec, 480)]
    assert [f.data for f in feed(rx, tx.access_unit(nals, 0))] == [annex_b(nals)]


@pytest.mark.parametrize("codec", CODECS)
def test_a_keyframe_whose_first_slice_is_only_its_header_is_dropped(codec: VideoCodec) -> None:
    tx, rx = FakeRtcMediaSender(codec, key=None), receiver(key=None)
    nals = keyframe(codec)
    bare = [*nals[:-1], nals[-1][: 2 if codec is VideoCodec.HEVC else 1]]
    assert feed(rx, tx.access_unit(bare, 0)) == []
    assert rx.stats.keyframes_incomplete == 1
    assert len(feed(rx, tx.access_unit(nals, 3000))) == 1


def test_a_packet_shorter_than_its_padding_is_dropped() -> None:
    header = struct.pack("!BBHII", 0xA0, PayloadType.H264, 1, 0, 1)
    rx = receiver()
    assert rx.feed(header + b"\x01\x02\xff") == []
    assert rx.stats.dropped == {"padding": 1}


def test_the_stations_stream_heartbeat_is_counted_and_not_dropped() -> None:
    """Payload type 44, with or without the marker bit: no drop, no media."""
    rx = receiver()
    unmarked = STREAM_HEARTBEAT[:1] + b"\x2c" + STREAM_HEARTBEAT[2:]
    bare = STREAM_HEARTBEAT[:12]  # an RTP header alone
    assert feed(rx, [STREAM_HEARTBEAT, STREAM_HEARTBEAT, unmarked, bare]) == []
    assert rx.stats.dropped == {}
    assert (rx.stats.heartbeats, rx.stats.media_packets) == (4, 0)


def test_media_packets_count_by_payload_type_whether_they_read_or_not() -> None:
    """Video, audio and FEC count as media; the heartbeat, RTCP and another type do not."""
    tx = FakeRtcMediaSender(VideoCodec.H264)
    rx = receiver()
    media = [
        *tx.access_unit(keyframe(VideoCodec.H264), 0),
        tx.audio_packet(b"aac", 0),
        *(tx.packet(kind, b"fec", 0, marker=True) for kind in (45, 47, 125)),
        struct.pack("!BBHII", 0x90, PayloadType.H265, 1, 0, 1),  # its extension is missing
    ]
    rtcp = RtcpApp(0, 1, b"AZWC", b"data").encode()
    feed(rx, [*media, STREAM_HEARTBEAT, rtcp, tx.packet(0, b"pcmu", 0, marker=True)])
    assert rx.stats.media_packets == len(media)


def test_each_drop_reason_is_logged_once_per_call(caplog: pytest.LogCaptureFixture) -> None:
    def header(first: int) -> bytes:
        return struct.pack("!BBHII", first, PayloadType.H264, 1, 0, 1)

    drops = [
        b"\x80" * 5,
        header(0x40) + bytes(20),
        header(0x90) + bytes(3),
        header(0x8F) + bytes(4),
        header(0xA0) + b"\x01\xff",
    ]
    rx = receiver()
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.rtc.live_media"):
        feed(rx, drops * 2)
    assert [r.getMessage() for r in caplog.records] == [
        "RTC media packet dropped: RTP packet shorter than an RTP header (payload type ?, 5 bytes)",
        "RTC media packet dropped: RTP packet of another version (payload type ?, 32 bytes)",
        "RTC media packet dropped: RTP header extension truncated (payload type 99, 15 bytes)",
        "RTC media packet dropped: RTP packet shorter than its header (payload type 99, 16 bytes)",
        "RTC media packet dropped: RTP packet shorter than its padding (payload type 99, 14 bytes)",
    ]
    assert rx.stats.dropped == {
        "short": 2,
        "version": 2,
        "extension": 2,
        "header": 2,
        "padding": 2,
    }


def test_receive_counts_go_by_payload_type_and_ssrc_in_arrival_order() -> None:
    """A video payload that reads as a NAL header of its codec is counted, with the NAL
    units begun by type (a fragmented one once); garbage reads as none; one SSRC with
    two payload types keeps its place; the heartbeat is its own group."""
    h264 = FakeRtcMediaSender(VideoCodec.H264, key=None)
    h265 = FakeRtcMediaSender(VideoCodec.HEVC, key=None, ssrc=0x1002)
    garbage = FakeRtcMediaSender(VideoCodec.H264, ssrc=0x1003)
    video_264 = h264.access_unit(keyframe(VideoCodec.H264, size=3000), 0)
    fec = [h264.fec_packet(len(video_264), 0)]
    audio = [h264.audio_packet(b"aac", 0)]
    video_265 = h265.access_unit(keyframe(VideoCodec.HEVC, size=3000), 3000)
    junk = [garbage.packet(PayloadType.H264, b"\xff" * n, 0, marker=False) for n in (40, 90)]
    rx = receiver(key=None)
    datagrams = [*video_264, *fec, *audio, *video_265, *junk, STREAM_HEARTBEAT]
    assert len(feed(rx, datagrams)) == 2

    def group(datagrams: list[bytes], **kwargs: Any) -> PacketGroup:
        low, high = min(map(len, datagrams)), max(map(len, datagrams))
        return PacketGroup(packets=len(datagrams), min_size=low, max_size=high, **kwargs)

    assert rx.stats.groups == {
        "pt99 ssrc#1": group(
            video_264, nal_headers=len(video_264), nal_types={"7": 1, "8": 1, "5": 1}
        ),
        "pt45 ssrc#1": group(fec),
        "pt111 ssrc#2": group(audio),
        "pt97 ssrc#3": group(
            video_265,
            nal_headers=len(video_265),
            nal_types={"32": 1, "33": 1, "34": 1, "19": 1},
        ),
        "pt99 ssrc#4": group(junk),
        "pt44 ssrc#5": group([STREAM_HEARTBEAT]),
    }


def test_a_packet_without_a_readable_header_counts_in_its_own_group() -> None:
    rx = receiver()
    feed(rx, [b"\x80\x63", b"\x40" + b"\x00" * 30])
    assert rx.stats.groups == {
        "unread": PacketGroup(
            packets=2, dropped={"short": 1, "version": 1}, min_size=2, max_size=31
        )
    }


def test_groups_past_the_bound_count_together() -> None:
    rx = receiver()
    for ssrc in range(MAX_GROUPS + 3):
        feed(
            rx,
            [FakeRtcMediaSender(VideoCodec.H264, ssrc=ssrc).packet(99, b"\x41p", 0, marker=True)],
        )
    assert len(rx.stats.groups) == MAX_GROUPS + 1
    assert rx.stats.groups["other"].packets == 3
    assert rx.stats.groups["other"].nal_headers == 3


def test_the_summary_names_counts_and_groups_but_no_ssrc() -> None:
    tx = FakeRtcMediaSender(VideoCodec.H264, key=None)
    rx = receiver(key=None)
    unit = tx.access_unit(keyframe(VideoCodec.H264, size=20), 0)
    truncated = struct.pack("!BBHII", 0x90, PayloadType.H264, 1, 0, VIDEO_SSRC)
    feed(rx, [*unit, tx.fec_packet(3, 0), truncated, STREAM_HEARTBEAT])
    high = max(map(len, unit))
    assert rx.stats.summary() == (
        "read as clear, 6 packets, 5 media, 1 heartbeats, 1 frames, fec 1, trailers_timed 1; "
        "dropped extension 1; "
        f"pt99 ssrc#1: 4 packets, dropped extension 1, 3 with a NAL header, "
        f"NAL types 5:1 7:1 8:1, 12-{high} bytes; "
        "pt45 ssrc#1: 1 packets, 120-120 bytes; "
        "pt44 ssrc#2: 1 packets, 20-20 bytes"
    )
    assert str(VIDEO_SSRC) not in rx.stats.summary()
    assert f"{VIDEO_SSRC:x}" not in rx.stats.summary()


@pytest.mark.parametrize(
    ("sent", "read", "expected"),
    [
        (MEDIA_KEY, None, "read as clear, 5 packets, 5 media, 0 heartbeats, 0 frames, "),
        (None, MEDIA_KEY, "read as sealed, 5 packets, 5 media, 0 heartbeats, 0 frames, "),
    ],
    ids=["sealed-read-as-clear", "clear-read-as-sealed"],
)
def test_the_counts_say_how_the_call_was_read(
    sent: bytes | None, read: bytes | None, expected: str
) -> None:
    """A call sealed otherwise than it is read shows in the counts: a sealed one read as clear
    loses its keyframes as incomplete with no packet lost, a clear one read as sealed fails
    its parameter sets (long enough to hold a tag) and audio."""
    codec = VideoCodec.HEVC
    tx, rx = FakeRtcMediaSender(codec, key=sent), receiver(key=read)
    feed(rx, [*tx.access_unit(keyframe(codec, size=500), 0), tx.audio_packet(b"aac", 0)])
    stats = rx.stats
    assert stats.summary().startswith(expected)
    assert stats.summary().count("sealed") == int(read is not None)
    assert stats.as_dict()["sealed"] is (read is not None)
    failed = 0 if read is None else 1
    assert (stats.parameter_sets_failed, stats.audio_failed) == (2 * failed, failed)
    assert (stats.keyframes_incomplete, stats.lost) == (1, 0)


def test_trailers_are_counted_by_form_with_the_last_unexpected_channel() -> None:
    """Video frames and audio payloads together, audio also on its own when refused."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec, trailer_channel=2), receiver(trailer_channel=2)
    timed, stats = tx.trailer, rx.stats
    feed(rx, [*tx.access_unit(keyframe(codec), 0), tx.audio_packet(b"aac", 0)])
    assert (stats.trailers_timed, stats.trailers_plain) == (2, 0)
    tx.trailer = b"\x02"
    feed(rx, [*tx.access_unit(delta_frame(codec), 3000), tx.audio_packet(b"aac", 960)])
    assert (stats.trailers_timed, stats.trailers_plain) == (2, 2)
    assert (stats.trailer_channel, stats.trailer_channel_seen) == (2, None)
    assert "trailers_timed 2, trailers_plain 2; " in stats.summary()
    assert "trailer channel" not in stats.summary()
    tx.trailer = timed[:-1] + b"\x07"
    feed(rx, tx.access_unit(delta_frame(codec), 6000))
    tx.trailer = timed[:-1] + b"\x00"
    feed(rx, [tx.audio_packet(b"aac", 1920)])
    assert (stats.trailers_mismatched, stats.audio_mismatched) == (2, 1)
    assert (stats.trailers_timed, stats.trailers_plain) == (2, 2)
    assert (stats.trailer_channel, stats.trailer_channel_seen) == (2, 0)
    assert "audio_mismatched 1, " in stats.summary()
    assert "trailers_mismatched 2, " in stats.summary()
    assert "last trailer channel 0, not 2" in stats.summary()


def test_a_frame_dropped_while_waiting_counts_no_trailer() -> None:
    tx, rx = FakeRtcMediaSender(VideoCodec.H264, key=None), receiver(key=None)
    feed(rx, tx.access_unit([aud(VideoCodec.H264), *delta_frame(VideoCodec.H264)], 0))
    assert (rx.stats.trailers_timed, rx.stats.dropped_before_keyframe) == (0, 1)


@pytest.mark.parametrize("codec", CODECS)
@pytest.mark.parametrize("expected", ["9", "1", "0", "none"])
def test_the_first_keyframe_that_does_not_open_says_where_its_tag_verifies(
    codec: VideoCodec, expected: str
) -> None:
    """The bytes behind the tag, measured once per call: a trailer whose time is not
    plausible (only the channel byte comes off), a channel byte behind bytes that read as a
    time (a far-off wall clock takes all for one), no trailer on a frame that ends with the
    channel by chance, a broken tag. The frame stays dropped."""
    shapes: dict[str, dict[str, int | None]] = {
        "9": {"trailer_time": 1 << 63},
        "1": {"trailer_time": None},
        "0": {"trailer_channel": None},
        "none": {},
    }
    tx = FakeRtcMediaSender(codec, **shapes[expected])  # type: ignore[arg-type]
    unit = tx.access_unit(keyframe(codec), 0)
    if expected == "none":
        unit[-1] = flipped(unit[-1], trailer=tx.trailer)
    rx = RtcMediaReceiver(
        MediaCipher(MEDIA_KEY, MEDIA_IV),
        trailer_channel=unit[-1][-1],
        clock=Clock(),
        wall_clock=lambda: 1e18 if expected == "1" else 0.0,
    )
    assert feed(rx, unit) == []
    stats = rx.stats
    assert (stats.keyframes_failed, stats.bytes_after_tag) == (1, expected)
    assert f"bytes_after_tag {expected}" in stats.summary()
    tx.trailer = unit[-1][-1:]
    broken = tx.access_unit(keyframe(codec, seed=1), 3000)
    broken[-1] = flipped(broken[-1], trailer=tx.trailer)
    assert feed(rx, broken) == []
    assert (stats.keyframes_failed, stats.bytes_after_tag) == (2, expected)


@pytest.mark.parametrize(
    ("key", "channel", "expected"),
    [(MEDIA_KEY, 5, "9"), (MEDIA_KEY, None, "0"), (None, 5, None)],
    ids=["another-channel", "no-trailer", "clear"],
)
def test_a_keyframe_refused_for_its_trailer_says_where_its_tag_verifies(
    key: bytes | None, channel: int | None, expected: str | None
) -> None:
    """A trailer of another channel and a frame without one read apart; a delta frame
    refused before it is not measured."""
    codec = VideoCodec.H264
    tx = FakeRtcMediaSender(codec, key=key)
    unit = keyframe(codec)
    expects = 0
    if channel is None:
        tx.trailer = b""
        expects = tx.access_unit(unit, 0)[-1][-1] ^ 1
    rx = receiver(key=key, trailer_channel=expects)
    if channel is not None:
        assert len(feed(rx, tx.access_unit(unit, 0))) == 1
        tx.trailer = tx.trailer[:-1] + bytes([channel])
        assert feed(rx, tx.access_unit(delta_frame(codec), 3000)) == []
        assert rx.stats.bytes_after_tag is None
    assert feed(rx, tx.access_unit(unit, 6000)) == []
    assert (rx.stats.keyframes_failed, rx.stats.bytes_after_tag) == (0, expected)


def test_a_call_whose_keyframes_open_measures_no_tag() -> None:
    tx, rx = FakeRtcMediaSender(VideoCodec.H264), receiver()
    assert len(feed(rx, tx.access_unit(keyframe(VideoCodec.H264), 0))) == 1
    assert rx.stats.bytes_after_tag is None
    assert "bytes_after_tag" not in rx.stats.summary()


def test_parameter_sets_count_as_opened_or_as_too_short_to_be_sealed() -> None:
    """On a sealed call only: a clear one opens none. A slice is neither."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec), receiver()
    feed(rx, tx.access_unit(keyframe(codec), 0))
    short = [h264_sps(0, b""), h264_pps(0, 0, b""), *delta_frame(codec)]
    tx._aead = None
    feed(rx, tx.access_unit(short, 3000))
    stats = rx.stats
    assert (stats.parameter_sets_opened, stats.parameter_sets_short) == (2, 2)
    assert stats.parameter_sets_failed == 0
    clear = receiver(key=None)
    feed(clear, FakeRtcMediaSender(codec, key=None).access_unit(short, 0))
    assert (clear.stats.parameter_sets_opened, clear.stats.parameter_sets_short) == (0, 0)


def test_the_time_from_the_first_to_the_last_video_packet_is_counted() -> None:
    """Audio, error correction and heartbeats do not count."""
    codec, clock = VideoCodec.H264, Clock()
    tx, rx = FakeRtcMediaSender(codec), receiver(clock=clock)
    feed(rx, [tx.audio_packet(b"aac", 0)])
    clock.now += 2.0
    feed(rx, tx.access_unit(keyframe(codec), 0))
    assert rx.stats.video_span_ms == 0
    for n in (1, 2):
        clock.now += 0.75
        feed(rx, tx.access_unit(delta_frame(codec, seed=n), 3000 * n))
    clock.now += 5.0
    feed(rx, [tx.audio_packet(b"aac", 960), tx.fec_packet(1, 6000), STREAM_HEARTBEAT])
    assert rx.stats.video_span_ms == 1500
    assert "video_span_ms 1500" in rx.stats.summary()


def test_the_stats_are_json_safe_and_hold_no_payload_or_ssrc() -> None:
    tx = FakeRtcMediaSender(VideoCodec.H264, key=None)
    rx = receiver(key=None)
    feed(rx, tx.access_unit(keyframe(VideoCodec.H264), 0))
    record = rx.stats.as_dict()
    text = json.dumps(record)
    assert record["frames"] == 1
    assert record["groups"]["pt99 ssrc#1"]["nal_types"] == {"7": 1, "8": 1, "5": 1}
    assert (record["trailers_timed"], record["trailer_channel"]) == (1, 0)
    assert (record["trailer_channel_seen"], record["bytes_after_tag"]) == (None, None)
    assert str(VIDEO_SSRC) not in text


def test_a_refused_frame_and_a_refused_audio_payload_are_each_logged_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec, trailer_channel=5), receiver()
    with caplog.at_level(logging.DEBUG, logger="eufy_home_security.rtc.live_media"):
        for n in range(3):
            video = tx.access_unit(keyframe(codec, seed=n), 3000 * n)
            feed(rx, [*video, tx.audio_packet(b"aac", n)])
    assert [r.getMessage() for r in caplog.records] == [
        "RTC video frame dropped: its trailer names channel 5, not 0",
        "RTC audio payload dropped: its trailer names channel 5, not 0",
    ]


@pytest.mark.parametrize("sets", [True, False], ids=["with-sets", "slice-alone"])
def test_a_keyframe_whose_slice_header_goes_with_the_trailer_is_dropped(sets: bool) -> None:
    """A clear keyframe so short that its last 9 bytes, read as a time and the channel, hold
    its slice's NAL header."""
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec, key=None), receiver(key=None)
    assert len(feed(rx, tx.access_unit(keyframe(codec), 0))) == 1
    tx.trailer = b""
    nals = [*(keyframe(codec)[:2] if sets else []), h264_nal(5, bytes(4))]
    assert feed(rx, tx.access_unit(nals, 3000)) == []
    assert rx.stats.keyframes_incomplete == 1


def test_audio_refused_for_its_trailer_is_counted_as_dropped() -> None:
    tx, rx = FakeRtcMediaSender(VideoCodec.H264), receiver(trailer_channel=5)
    feed(rx, [tx.audio_packet(aac_frame(), 0)])
    assert rx.stats.audio_mismatched == 1
    assert rx.audio_log.summary() == "audio: 1 dropped"
