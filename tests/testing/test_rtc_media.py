"""``testing/rtc_media.py``: the fake device's live-call datagrams, checked by hand."""

from __future__ import annotations

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from eufy_home_security.p2p.media import VideoCodec
from eufy_home_security.rtc.media import PayloadType, RtpPacket
from eufy_home_security.rtc.sdp import SDES_INLINE_KEY
from eufy_home_security.rtc.srtp import SrtpContext
from eufy_home_security.testing.rtc_media import (
    MEDIA_IV,
    MEDIA_KEY,
    VIDEO_SSRC,
    FakeRtcMediaSender,
    annex_b,
    h264_nal,
    keyframe,
)


def opened(datagrams: list[bytes]) -> list[RtpPacket]:
    srtp = SrtpContext.from_inline(SDES_INLINE_KEY)
    return [RtpPacket.parse(srtp.unprotect(d)) for d in datagrams]


def test_an_h264_keyframe_on_the_wire() -> None:
    tx = FakeRtcMediaSender(VideoCodec.H264, mtu=500)
    nals = keyframe(VideoCodec.H264, size=1200)
    packets = opened(tx.access_unit(nals, 1234))
    assert {p.payload_type for p in packets} == {PayloadType.H264}
    assert {p.ssrc for p in packets} == {VIDEO_SSRC}
    assert {p.timestamp for p in packets} == {1234}
    assert [p.marker for p in packets] == [False] * (len(packets) - 1) + [True]
    assert [p.sequence for p in packets] == list(range(1000, 1000 + len(packets)))
    sps, pps, *fus = (p.payload for p in packets)
    aead = AESGCM(MEDIA_KEY)
    assert sps[:2] == nals[0][:2]
    assert aead.decrypt(MEDIA_IV, sps[2:], None) == nals[0][2:]
    assert aead.decrypt(MEDIA_IV, pps[2:], None) == nals[1][2:]
    # FU-A: indicator keeps NRI with type 28; the header carries start/end and type 5.
    assert all(f[0] == 0x60 | 28 for f in fus)
    assert [f[1] for f in fus] == [0x80 | 5] + [5] * (len(fus) - 2) + [0x40 | 5]
    sealed = bytes([nals[2][0]]) + b"".join(f[2:] for f in fus)
    assert sealed[:2] == nals[2][:2]
    assert aead.decrypt(MEDIA_IV, sealed[2:], None) == nals[2][2:]


def test_an_hevc_fragment_header() -> None:
    tx = FakeRtcMediaSender(VideoCodec.HEVC, key=None, mtu=200)
    nal = bytes([19 << 1, 0x01]) + b"x" * 500
    fus = [p.payload for p in opened(tx.access_unit([nal], 0))]
    assert all(f[:2] == bytes([49 << 1, 0x01]) for f in fus)
    assert [f[2] for f in fus] == [0x80 | 19] + [19] * (len(fus) - 2) + [0x40 | 19]
    assert nal[:2] + b"".join(f[3:] for f in fus) == nal


def test_a_clear_call_sends_the_units_as_they_are() -> None:
    tx = FakeRtcMediaSender(VideoCodec.H264, key=None)
    nals = [h264_nal(7, b"sps"), h264_nal(1, b"slice")]
    assert [p.payload for p in opened(tx.access_unit(nals, 0))] == nals


def test_the_slices_after_the_first_idr_ride_inside_its_seal() -> None:
    tx = FakeRtcMediaSender(VideoCodec.H264)
    second = h264_nal(5, b"second")
    nals = [*keyframe(VideoCodec.H264, size=100), second]
    payloads = [p.payload for p in opened(tx.access_unit(nals, 0))]
    assert len(payloads) == 3
    opened_idr = AESGCM(MEDIA_KEY).decrypt(MEDIA_IV, payloads[2][2:], None)
    assert payloads[2][:2] + opened_idr == annex_b(nals[2:])[4:]
