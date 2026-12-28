"""``testing/rtc_media.py``: the fake device's live-call datagrams, checked by hand."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from eufy_home_security.p2p.media import VideoCodec
from eufy_home_security.rtc.media import PayloadType, RtpPacket
from eufy_home_security.testing.rtc_media import (
    DEVICE_AUDIO_SSRC,
    MEDIA_IV,
    MEDIA_KEY,
    VIDEO_SSRC,
    FakeRtcMediaSender,
    aac_frame,
    annex_b,
    exp_golomb,
    h264_idr,
    h264_nal,
    h264_pps,
    h264_sps,
    keyframe,
)

TRAILER = bytes.fromhex("00505c18a3010000") + b"\x00"
"""The default trailer: 1 800 000 000 000 ms little-endian, channel 0."""


def opened(datagrams: list[bytes]) -> list[RtpPacket]:
    return [RtpPacket.parse(d) for d in datagrams]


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
    assert sealed[-9:] == TRAILER  # behind the tag
    assert aead.decrypt(MEDIA_IV, sealed[2:-9], None) == nals[2][2:]


def test_an_hevc_fragment_header() -> None:
    tx = FakeRtcMediaSender(VideoCodec.HEVC, key=None, mtu=200)
    nal = bytes([19 << 1, 0x01]) + b"x" * 500
    fus = [p.payload for p in opened(tx.access_unit([nal], 0))]
    assert all(f[:2] == bytes([49 << 1, 0x01]) for f in fus)
    assert [f[2] for f in fus] == [0x80 | 19] + [19] * (len(fus) - 2) + [0x40 | 19]
    assert nal[:2] + b"".join(f[3:] for f in fus) == nal + TRAILER


def test_a_clear_call_sends_the_units_as_they_are() -> None:
    tx = FakeRtcMediaSender(VideoCodec.H264, key=None)
    nals = [h264_nal(7, b"sps"), h264_nal(1, b"slice")]
    assert [p.payload for p in opened(tx.access_unit(nals, 0))] == [nals[0], nals[1] + TRAILER]


@pytest.mark.parametrize(
    ("options", "trailer"),
    [
        ({"trailer_channel": 7}, TRAILER[:-1] + b"\x07"),
        ({"trailer_channel": 7, "trailer_time": None}, b"\x07"),
        ({"trailer_time": 1}, b"\x01" + bytes(8)),
        ({"trailer_channel": None}, b""),
    ],
    ids=["channel", "one-byte", "time", "none"],
)
def test_the_trailer_ends_each_frame_and_audio_payload(
    options: dict[str, int | None], trailer: bytes
) -> None:
    tx = FakeRtcMediaSender(VideoCodec.H264, key=None, **options)  # type: ignore[arg-type]
    unit = [h264_nal(9, b"\xf0"), h264_nal(1, b"slice")]
    wire = [*tx.access_unit(unit, 0), tx.audio_packet(b"aac", 0)]
    assert [p.payload for p in opened(wire)] == [unit[0], unit[1] + trailer, b"aac" + trailer]


def test_the_slices_after_the_first_idr_ride_inside_its_seal() -> None:
    tx = FakeRtcMediaSender(VideoCodec.H264)
    second = h264_nal(5, b"second")
    nals = [*keyframe(VideoCodec.H264, size=100), second]
    payloads = [p.payload for p in opened(tx.access_unit(nals, 0))]
    assert len(payloads) == 3
    opened_idr = AESGCM(MEDIA_KEY).decrypt(MEDIA_IV, payloads[2][2:-9], None)
    assert payloads[2][:2] + opened_idr == annex_b(nals[2:])[4:]


def test_a_fec_packet_repeats_the_first_protected_sequence_number() -> None:
    tx = FakeRtcMediaSender(VideoCodec.HEVC, sequence=0xFFFF)
    unit = tx.access_unit(keyframe(VideoCodec.HEVC, size=100), 7)
    fec = tx.fec_packet(len(unit), 7)
    after = tx.packet(PayloadType.H265, b"\x02\x01x", 8, marker=True)
    assert (len(unit), fec[:4]) == (4, b"\x80\x2f\xff\xff")
    assert fec[4:12] == unit[0][4:12]  # the frame's timestamp and SSRC
    assert fec[12:20] == b"\x00\x04\x00\x01\x00\x00\x00\x00"
    assert RtpPacket.parse(after).sequence == 3


def test_an_audio_frame_is_sealed_whole() -> None:
    packet = RtpPacket.parse(FakeRtcMediaSender(VideoCodec.H264).audio_packet(b"aac frame", 960))
    assert (packet.payload_type, packet.marker) == (PayloadType.AUDIO, True)
    assert packet.payload[-9:] == TRAILER
    assert AESGCM(MEDIA_KEY).decrypt(MEDIA_IV, packet.payload[:-9], None) == b"aac frame"


def test_an_adts_header_by_hand() -> None:
    """Sync, MPEG-4 without CRC; AAC-LC, 16 kHz; mono; 200 bytes; one block."""
    assert aac_frame(3)[:9] == bytes.fromhex("fff16040191ffc0304")
    assert len(aac_frame(3)) == 200


def test_audio_has_its_own_ssrc_and_sequence() -> None:
    tx = FakeRtcMediaSender(VideoCodec.H264, key=None)
    video = [tx.access_unit([h264_nal(1, b"slice")], 0)[0]]
    audio = [tx.audio_packet(b"aac", 0), tx.audio_packet(b"aac", 960)]
    video += tx.access_unit([h264_nal(1, b"slice")], 3000)
    assert [(p.ssrc, p.sequence) for p in opened([*video, *audio])] == [
        (VIDEO_SSRC, 1000),
        (VIDEO_SSRC, 1001),
        (DEVICE_AUDIO_SSRC, 0),
        (DEVICE_AUDIO_SSRC, 1),
    ]


def test_a_header_extension_goes_in_every_packet() -> None:
    tx = FakeRtcMediaSender(VideoCodec.H264, key=None, extension=b"\1\2\3\4\5\6\7\x08")
    [wire] = tx.access_unit([h264_nal(1, b"slice")], 0)
    assert wire[0] == 0x90
    assert wire[12:24] == b"\xbe\xde\x00\x02\1\2\3\4\5\6\7\x08"
    assert RtpPacket.parse(wire).payload == h264_nal(1, b"slice") + TRAILER
    with pytest.raises(ValueError, match="32-bit"):
        FakeRtcMediaSender(VideoCodec.H264, extension=b"abc")


def test_h264_ids_are_exp_golomb_coded_by_hand() -> None:
    """ue(v): 0 is ``1``, 7 is ``0001000``, 255 is eight zeros and ``100000000``; a stop bit
    and zero bits fill the last byte."""
    assert exp_golomb(0, 7, 0) == bytes([0b10001000, 0b11000000])
    assert exp_golomb(255) == bytes([0b00000000, 0b10000000, 0b01000000])
    assert h264_sps(1)[:5] == bytes([0x67, 0x42, 0x00, 0x1F, 0b01010000])
    assert h264_pps(2, 1)[:2] == bytes([0x68, 0b01101010])
    idr = h264_idr(3, size=10)
    assert (len(idr), idr[:3]) == (11, bytes([0x65, 0b10001000, 0b00100100]))
