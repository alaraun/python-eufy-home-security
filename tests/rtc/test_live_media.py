"""``rtc/live_media.py``: a live call's SRTP datagrams to the frames a P2P stream yields."""

from __future__ import annotations

import struct

import pytest

from eufy_home_security.p2p.media import MediaFrame, MediaKind, VideoCodec
from eufy_home_security.rtc.frame_crypto import MediaCipher
from eufy_home_security.rtc.live_media import PARAMETER_SET_SCAN, RtcMediaReceiver
from eufy_home_security.rtc.media import PayloadType, RtcpApp
from eufy_home_security.rtc.sdp import SDES_INLINE_KEY
from eufy_home_security.rtc.srtp import SrtpContext
from eufy_home_security.testing.rtc_media import (
    MEDIA_IV,
    MEDIA_KEY,
    VIDEO_SSRC,
    FakeRtcMediaSender,
    annex_b,
    delta_frame,
    hevc_nal,
    keyframe,
)

CODECS = [VideoCodec.HEVC, VideoCodec.H264]


def receiver(*, key: bytes | None = MEDIA_KEY) -> RtcMediaReceiver:
    cipher = None if key is None else MediaCipher(key, MEDIA_IV)
    return RtcMediaReceiver(SrtpContext.from_inline(SDES_INLINE_KEY), cipher)


def feed(rx: RtcMediaReceiver, datagrams: list[bytes]) -> list[MediaFrame]:
    return [frame for d in datagrams for frame in rx.feed(d)]


@pytest.mark.parametrize("codec", CODECS)
def test_frames_open_with_their_codec_from_the_first_keyframe(codec: VideoCodec) -> None:
    tx, rx = FakeRtcMediaSender(codec), receiver()
    before = delta_frame(codec, seed=1)
    key = keyframe(codec, size=5000)
    after = delta_frame(codec, seed=2)
    frames = feed(
        rx,
        tx.access_unit(before, 0) + tx.access_unit(key, 3000) + tx.access_unit(after, 6000),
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
    # shares nothing with the good one but the SRTP key).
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
    # Flip the in-frame tag's last byte under a valid SRTP seal.
    rtp = bytearray(SrtpContext.from_inline(SDES_INLINE_KEY).unprotect(datagrams[-1]))
    rtp[-1] ^= 1
    datagrams[-1] = SrtpContext.from_inline(SDES_INLINE_KEY).protect(bytes(rtp))
    assert feed(rx, datagrams) == []
    assert rx.stats.keyframes_failed == 1
    assert rx.stats.parameter_sets_failed == 0
    assert feed(rx, tx.access_unit(delta_frame(codec), 6000)) == []
    assert [f.is_keyframe for f in feed(rx, tx.access_unit(keyframe(codec, seed=3), 9000))] == [
        True
    ]


def test_a_parameter_set_that_does_not_open_is_left_out() -> None:
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec), receiver()
    nals = keyframe(codec)
    datagrams = tx.access_unit(nals, 0)
    rtp = bytearray(SrtpContext.from_inline(SDES_INLINE_KEY).unprotect(datagrams[0]))
    rtp[-1] ^= 1
    datagrams[0] = SrtpContext.from_inline(SDES_INLINE_KEY).protect(bytes(rtp))
    assert [f.data for f in feed(rx, datagrams)] == [annex_b(nals[1:])]
    assert rx.stats.parameter_sets_failed == 1


def test_an_hevc_keyframe_without_all_parameter_sets_is_dropped() -> None:
    codec = VideoCodec.HEVC
    tx, rx = FakeRtcMediaSender(codec), receiver()
    nals = keyframe(codec)
    without_vps = nals[1:]
    assert feed(rx, tx.access_unit(without_vps, 0)) == []
    assert rx.stats.keyframes_incomplete == 1
    assert len(feed(rx, tx.access_unit(nals, 3000))) == 1


def test_hevc_parameter_sets_count_only_in_the_first_kib() -> None:
    codec = VideoCodec.HEVC
    tx, rx = FakeRtcMediaSender(codec), receiver()
    sei = hevc_nal(39, b"s" * (PARAMETER_SET_SCAN - 8))
    nals = keyframe(codec)
    late = [nals[0], sei, *nals[1:]]
    assert annex_b(late).index(annex_b(nals[1:2])) + 4 >= PARAMETER_SET_SCAN
    assert feed(rx, tx.access_unit(late, 0)) == []
    assert rx.stats.keyframes_incomplete == 1
    early = [*nals[:3], sei, nals[3]]
    assert [f.data for f in feed(rx, tx.access_unit(early, 3000))] == [annex_b(early)]


def test_an_h264_keyframe_needs_no_parameter_set_check() -> None:
    codec = VideoCodec.H264
    tx, rx = FakeRtcMediaSender(codec), receiver()
    nals = keyframe(codec)
    assert [f.data for f in feed(rx, tx.access_unit(nals[2:], 0))] == [annex_b(nals[2:])]


def test_packets_that_do_not_authenticate_or_are_not_video_are_counted_and_dropped() -> None:
    codec = VideoCodec.HEVC
    tx, rx = FakeRtcMediaSender(codec), receiver()
    forged = bytearray(tx.access_unit(delta_frame(codec), 0)[0])
    forged[-1] ^= 1
    audio = tx.packet(PayloadType.AUDIO, b"aac", 0, marker=True)
    fec = tx.packet(PayloadType.FLEXFEC, b"fec", 0, marker=True)
    other = tx.packet(0, b"pcmu", 0, marker=True)
    rtcp = RtcpApp(0, 1, b"AZWC", b"data").encode()
    assert feed(rx, [bytes(forged), audio, fec, other, rtcp, b""]) == []
    stats = rx.stats
    assert (stats.unauthenticated, stats.audio, stats.other, stats.rtcp) == (2, 1, 2, 1)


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
        tx.access_unit(delta_frame(codec, seed=1), 4_500)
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
def test_duplicate_and_late_packets_are_dropped(codec: VideoCodec) -> None:
    """A packet no newer than the last of its SSRC is lost, not depacketized again: no
    frame twice, none behind the last."""
    tx = FakeRtcMediaSender(codec)
    units = [tx.access_unit(keyframe(codec), 0)] + [
        tx.access_unit(delta_frame(codec, 500, i), 3000 * (i + 1)) for i in range(4)
    ]
    flat = [d for unit in units for d in unit]
    late, next_ = flat.index(units[2][0]), flat.index(units[3][0])
    wire = [*flat[:late], flat[late - 1], flat[next_], flat[late], flat[late], *flat[next_ + 1 :]]
    rx = receiver()
    assert [f.timestamp_ms for f in feed(rx, wire)] == [0, 33, 100, 133]
    assert rx.stats.late == 3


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
    nals = [*keyframe(codec)[:3], hevc_nal(21, b"cra" * 300)]
    clear = FakeRtcMediaSender(codec, key=None)
    payloads = [*tx.wire_nals(nals[:3]), nals[3]]  # parameter sets sealed, the CRA clear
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


def test_a_two_slice_keyframe_opens_as_one_unit() -> None:
    codec = VideoCodec.HEVC
    tx, rx = FakeRtcMediaSender(codec), receiver()
    nals = [*keyframe(codec, size=900), hevc_nal(19, b"second slice" * 40)]
    assert [f.data for f in feed(rx, tx.access_unit(nals, 0))] == [annex_b(nals)]


def test_a_truncated_rtp_payload_after_srtp_is_malformed() -> None:
    """An authenticated packet whose padding claims more than it holds."""
    srtp = SrtpContext.from_inline(SDES_INLINE_KEY)
    header = struct.pack("!BBHII", 0xA0, PayloadType.H264, 1, 0, 1)
    rx = receiver()
    assert rx.feed(srtp.protect(header + b"\x01\x02\xff")) == []
    assert rx.stats.malformed == 1
