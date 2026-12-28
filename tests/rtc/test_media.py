"""``rtc/media.py``: RTP parsing, RTCP APP, H.264 and H.265 depacketizing, the TURN
relay and candidate lines."""

from __future__ import annotations

import struct
from typing import Any

import pytest

from eufy_home_security.exceptions import ProtocolError
from eufy_home_security.rtc import media
from eufy_home_security.rtc.media import (
    MAX_ACCESS_UNIT,
    START_CODE,
    AccessUnit,
    H264Depacketizer,
    H265Depacketizer,
    PayloadType,
    RtcpApp,
    RtpDrop,
    RtpPacket,
    TurnServer,
    candidate_body,
    drop_text,
    is_rtcp,
    sender_clocks,
)


def rtp(
    payload: bytes,
    *,
    seq: int = 1,
    ts: int = 9000,
    marker: bool = False,
    pt: int = PayloadType.H264,
    csrc: int = 0,
    ext: bytes | None = None,
    pad: int = 0,
) -> bytes:
    b0 = 0x80 | csrc | (0x10 if ext is not None else 0) | (0x20 if pad else 0)
    data = (
        struct.pack("!BBHII", b0, (0x80 if marker else 0) | pt, seq, ts, 0x1234)
        + b"\0\0\0\0" * csrc
    )
    if ext is not None:
        data += struct.pack("!HH", 0xBEDE, len(ext) // 4) + ext
    data += payload
    if pad:
        data += b"\0" * (pad - 1) + bytes([pad])
    return data


def test_rtp_header_with_csrc_extension_and_padding() -> None:
    packet = RtpPacket.parse(rtp(b"nal", seq=7, marker=True, csrc=1, ext=b"\1\2\3\4", pad=3))
    assert (packet.payload_type, packet.marker, packet.sequence, packet.timestamp) == (
        PayloadType.H264,
        True,
        7,
        9000,
    )
    assert packet.payload == b"nal"


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"\x80" * 11, RtpDrop.SHORT),
        (b"\x40" + bytes(11), RtpDrop.VERSION),
        (rtp(b"", ext=b"")[:15], RtpDrop.EXTENSION),
        (rtp(b"", ext=bytes(4))[:19], RtpDrop.HEADER),
        (rtp(b"", csrc=2)[:19], RtpDrop.HEADER),
        (rtp(b"", pad=1)[:12] + b"\x02", RtpDrop.PADDING),
    ],
)
def test_a_malformed_rtp_packet_is_refused_with_its_reason(data: bytes, reason: RtpDrop) -> None:
    assert RtpPacket.read(data) is reason
    with pytest.raises(ProtocolError, match=drop_text(reason)):
        RtpPacket.parse(data)


@pytest.mark.parametrize("data", [rtp(b""), rtp(b"", ext=b""), rtp(b"", csrc=1), rtp(b"", pad=2)])
def test_a_packet_of_headers_and_padding_alone_reads(data: bytes) -> None:
    packet = RtpPacket.read(data)
    assert isinstance(packet, RtpPacket)
    assert packet.payload == b""


def test_rtcp_is_told_apart_from_rtp() -> None:
    assert is_rtcp(RtcpApp(1, 5, b"EUFY", b"x").encode())
    assert not is_rtcp(rtp(b"x"))


def test_rtcp_app_round_trips_with_word_padding() -> None:
    app = RtcpApp(3, 0xABCD, b"EUFY", b"12345")
    data = app.encode()
    assert len(data) % 4 == 0
    assert data[1] == 204
    assert data[0] == 0x83
    assert struct.unpack_from("!H", data, 2)[0] == len(data) // 4 - 1
    parsed = RtcpApp.parse(data)
    assert (parsed.subtype, parsed.ssrc, parsed.name) == (3, 0xABCD, b"EUFY")
    assert parsed.data.rstrip(b"\0") == b"12345"


@pytest.mark.parametrize(
    ("name", "subtype", "message"), [(b"EUF", 0, "four bytes"), (b"EUFY", 32, "five bits")]
)
def test_rtcp_app_refuses_bad_fields(name: bytes, subtype: int, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        RtcpApp(subtype, 1, name, b"").encode()


def test_rtcp_app_parse_refuses_other_packets() -> None:
    with pytest.raises(ProtocolError):
        RtcpApp.parse(bytes([0x80, 200]) + bytes(10))


# ── H.264 ────────────────────────────────────────────────────────────────────

SPS, PPS, IDR, SLICE = b"\x67spsdata", b"\x68pps", b"\x65" + b"I" * 20, b"\x41pframe"


def _stap_a(*nals: bytes) -> bytes:
    return b"\x18" + b"".join(struct.pack("!H", len(n)) + n for n in nals)


def _fu_a(nal: bytes, size: int) -> list[bytes]:
    head, body = nal[0], nal[1:]
    parts = [body[i : i + size] for i in range(0, len(body), size)]
    out = []
    for i, part in enumerate(parts):
        fu = (head & 0x1F) | (0x80 if i == 0 else 0) | (0x40 if i == len(parts) - 1 else 0)
        out.append(bytes([(head & 0xE0) | 28, fu]) + part)
    return out


def test_h264_stap_a_and_fu_a_make_one_keyframe() -> None:
    dep = H264Depacketizer()
    out = dep.push(RtpPacket.parse(rtp(_stap_a(SPS, PPS), seq=1)))
    fragments = _fu_a(IDR, 7)
    for i, frag in enumerate(fragments):
        out += dep.push(RtpPacket.parse(rtp(frag, seq=2 + i, marker=i == len(fragments) - 1)))
    assert len(out) == 1
    assert out[0].keyframe
    assert out[0].data == START_CODE + SPS + START_CODE + PPS + START_CODE + IDR


def test_h264_an_idr_slice_alone_is_a_keyframe() -> None:
    out = H264Depacketizer().push(RtpPacket.parse(rtp(IDR, marker=True)))
    assert [u.keyframe for u in out] == [True]


def test_h264_a_new_timestamp_ends_a_frame_without_marker() -> None:
    dep = H264Depacketizer()
    assert dep.push(RtpPacket.parse(rtp(SLICE, seq=1, ts=1))) == []
    out = dep.push(RtpPacket.parse(rtp(SLICE, seq=2, ts=2, marker=True)))
    assert [(u.timestamp, u.keyframe) for u in out] == [(1, False), (2, False)]


def test_h264_a_lost_fragment_drops_its_nal_unit() -> None:
    dep = H264Depacketizer()
    fragments = _fu_a(IDR, 5)
    dep.push(RtpPacket.parse(rtp(fragments[0], seq=1)))
    out = dep.push(RtpPacket.parse(rtp(fragments[-1], seq=9, marker=True)))
    assert out == []


# ── H.265 ────────────────────────────────────────────────────────────────────

VPS, HSPS, HPPS = b"\x40\x01vps", b"\x42\x01sps", b"\x44\x01pps"
HIDR = b"\x26\x01" + b"K" * 30  # type 19 IDR_W_RADL
HTRAIL = b"\x02\x01trail"


def _ap(*nals: bytes) -> bytes:
    return bytes([48 << 1, 1]) + b"".join(struct.pack("!H", len(n)) + n for n in nals)


def _fu(nal: bytes, size: int) -> list[bytes]:
    kind = (nal[0] >> 1) & 0x3F
    body = nal[2:]
    parts = [body[i : i + size] for i in range(0, len(body), size)]
    out = []
    for i, part in enumerate(parts):
        fu = kind | (0x80 if i == 0 else 0) | (0x40 if i == len(parts) - 1 else 0)
        out.append(bytes([(nal[0] & 0x81) | (49 << 1), nal[1], fu]) + part)
    return out


def test_h265_aggregation_and_fragments_make_one_keyframe() -> None:
    dep = H265Depacketizer()
    out = dep.push(RtpPacket.parse(rtp(_ap(VPS, HSPS, HPPS), pt=PayloadType.H265, seq=10)))
    fragments = _fu(HIDR, 8)
    for i, frag in enumerate(fragments):
        out += dep.push(
            RtpPacket.parse(
                rtp(frag, pt=PayloadType.H265, seq=11 + i, marker=i == len(fragments) - 1)
            )
        )
    assert len(out) == 1
    assert out[0].keyframe
    assert out[0].data == b"".join(START_CODE + n for n in (VPS, HSPS, HPPS, HIDR))


def test_h265_trailing_picture_is_not_a_keyframe() -> None:
    out = H265Depacketizer().push(RtpPacket.parse(rtp(HTRAIL, pt=PayloadType.H265, marker=True)))
    assert len(out) == 1
    assert not out[0].keyframe
    assert out[0].data == START_CODE + HTRAIL


def test_a_sequence_wrap_is_not_a_loss() -> None:
    dep = H265Depacketizer()
    fragments = _fu(HIDR, 16)
    dep.push(RtpPacket.parse(rtp(fragments[0], pt=PayloadType.H265, seq=0xFFFF)))
    out = dep.push(RtpPacket.parse(rtp(fragments[1], pt=PayloadType.H265, seq=0, marker=True)))
    assert len(out) == 1
    assert out[0].keyframe


def test_turn_server_reads_the_primary_relay() -> None:
    turn = {
        "turn_addr": "198.51.100.9",
        "turn_port": "3478",
        "turn_user": "turnlogin",
        "turn_password": "secret",
        "alt_turn_addr": "198.51.100.10",
        "alt_turn_port": 3479,
    }
    server = TurnServer.from_json(turn)
    assert server == TurnServer("198.51.100.9", 3478, "turnlogin", "secret")
    assert "secret" not in repr(server)
    assert "turnlogin" not in repr(server)


@pytest.mark.parametrize(
    "turn",
    [
        None,
        {},
        {"turn_addr": "", "turn_port": 3478, "turn_user": "u", "turn_password": "p"},
        {"turn_addr": "h", "turn_port": 3478, "turn_user": "", "turn_password": "p"},
        {"turn_addr": "h", "turn_port": 3478, "turn_user": "u"},
        {"turn_addr": "h", "turn_port": None, "turn_user": "u", "turn_password": "p"},
        {"turn_addr": "h", "turn_port": "x", "turn_user": "u", "turn_password": "p"},
    ],
)
def test_turn_server_is_none_when_a_field_is_missing(turn: dict[str, Any] | None) -> None:
    assert TurnServer.from_json(turn) is None


@pytest.mark.parametrize(
    "line",
    [
        "a=candidate:1 1 UDP 2122317823 192.0.2.5 46963 typ host",
        "candidate:1 1 UDP 2122317823 192.0.2.5 46963 typ host",
        " 1 1 UDP 2122317823 192.0.2.5 46963 typ host\r\n",
    ],
)
def test_candidate_body_strips_both_prefixes(line: str) -> None:
    assert candidate_body(line) == "1 1 UDP 2122317823 192.0.2.5 46963 typ host"


@pytest.mark.parametrize(("second", "rtcp"), [(191, False), (192, True), (223, True), (224, False)])
def test_rtcp_is_the_rfc_5761_range(second: int, rtcp: bool) -> None:
    assert is_rtcp(bytes([0x80, second])) is rtcp
    assert not is_rtcp(bytes([0x80]))


def test_rtcp_app_parse_refuses_a_truncated_packet() -> None:
    data = RtcpApp(0, 1, b"AZWC", b"12345678").encode()
    with pytest.raises(ProtocolError, match="truncated"):
        RtcpApp.parse(data[:-4])
    assert RtcpApp.parse(data).data == b"12345678"


def test_rtp_header_extension_words_are_skipped() -> None:
    packet = RtpPacket.parse(rtp(b"payload", ext=b"\1\2\3\4\5\6\7\x08"))
    assert packet.payload == b"payload"


def test_h264_single_nal_units_of_one_timestamp_join_one_frame() -> None:
    dep = H264Depacketizer()
    assert dep.push(RtpPacket.parse(rtp(SPS, seq=1))) == []
    out = dep.push(RtpPacket.parse(rtp(SLICE, seq=2, marker=True)))
    assert [(u.data, u.keyframe) for u in out] == [(START_CODE + SPS + START_CODE + SLICE, False)]


def test_a_gap_inside_a_fragmented_nal_drops_only_that_nal() -> None:
    dep = H264Depacketizer()
    fragments = _fu_a(IDR, 5)
    dep.push(RtpPacket.parse(rtp(SPS, seq=1)))
    dep.push(RtpPacket.parse(rtp(fragments[0], seq=2)))
    out = dep.push(RtpPacket.parse(rtp(SLICE, seq=4, marker=True)))
    assert [u.data for u in out] == [START_CODE + SPS + START_CODE + SLICE]


def test_an_aggregate_stops_at_a_bad_length() -> None:
    dep = H265Depacketizer()
    payload = _ap(VPS) + struct.pack("!H", 200) + b"short"
    out = dep.push(RtpPacket.parse(rtp(payload, pt=PayloadType.H265, marker=True)))
    assert [u.data for u in out] == [START_CODE + VPS]


@pytest.mark.parametrize(("kind", "key"), [(15, False), (16, True), (21, True), (22, False)])
def test_h265_keyframes_are_the_irap_types(kind: int, key: bool) -> None:
    nal = bytes([kind << 1, 1]) + b"x"
    out = H265Depacketizer().push(RtpPacket.parse(rtp(nal, pt=PayloadType.H265, marker=True)))
    assert out[0].keyframe is key


def test_short_payloads_yield_nothing() -> None:
    assert H264Depacketizer().push(RtpPacket.parse(rtp(b"", marker=True))) == []
    assert H264Depacketizer().push(RtpPacket.parse(rtp(b"\x1c", marker=True))) == []
    h265 = H265Depacketizer()
    assert h265.push(RtpPacket.parse(rtp(b"\x62\x01", pt=PayloadType.H265, marker=True))) == []


def test_h265_fragments_keep_the_layer_bit_of_the_payload_header() -> None:
    nal = bytes([HIDR[0] | 1, 1]) + b"L" * 20  # LayerId's high bit set
    fragments = _fu(nal, 8)
    dep = H265Depacketizer()
    out: list[AccessUnit] = []
    for i, frag in enumerate(fragments):
        last = i == len(fragments) - 1
        out += dep.push(RtpPacket.parse(rtp(frag, pt=PayloadType.H265, seq=i, marker=last)))
    assert out[0].data == START_CODE + nal


def test_an_aggregate_stops_at_a_zero_length() -> None:
    payload = _stap_a(SPS) + b"\x00\x00" + struct.pack("!H", 3) + b"\x68ab"
    out = H264Depacketizer().push(RtpPacket.parse(rtp(payload, marker=True)))
    assert [u.data for u in out] == [START_CODE + SPS]


def test_an_access_unit_over_the_bound_is_dropped_and_the_next_one_kept() -> None:
    dep = H265Depacketizer()
    chunk = b"\x02\x01" + b"z" * 60_000
    packets = MAX_ACCESS_UNIT // len(chunk) + 2
    out = []
    for seq in range(1, packets + 1):
        out += dep.push(RtpPacket.parse(rtp(chunk, seq=seq, ts=1000, pt=PayloadType.H265)))
    out += dep.push(
        RtpPacket.parse(rtp(HTRAIL, seq=packets + 1, ts=1000, pt=PayloadType.H265, marker=True))
    )
    assert out == []
    kept = dep.push(
        RtpPacket.parse(rtp(HTRAIL, seq=packets + 2, ts=2000, pt=PayloadType.H265, marker=True))
    )
    assert [unit.data for unit in kept] == [START_CODE + HTRAIL]


def test_an_access_unit_at_the_bound_is_kept() -> None:
    dep = H265Depacketizer()
    nal = b"\x02\x01" + b"z" * (MAX_ACCESS_UNIT - 2)
    [unit] = dep.push(RtpPacket.parse(rtp(nal, ts=1000, pt=PayloadType.H265, marker=True)))
    assert unit.data == START_CODE + nal


def test_an_over_bound_frame_ended_by_a_new_timestamp_is_dropped_too() -> None:
    dep = H265Depacketizer()
    big = b"\x02\x01" + b"z" * MAX_ACCESS_UNIT
    assert dep.push(RtpPacket.parse(rtp(big, seq=1, ts=1000, pt=PayloadType.H265))) == []
    out = dep.push(RtpPacket.parse(rtp(HTRAIL, seq=2, ts=2000, pt=PayloadType.H265, marker=True)))
    assert [unit.data for unit in out] == [START_CODE + HTRAIL]


# ── access-unit bounds and a cut (lose) ──────────────────────────────────────


@pytest.mark.parametrize(
    ("payload", "opens", "key"),
    [
        (SPS, True, False),
        (b"\x09\xf0", True, False),  # access unit delimiter
        (PPS, False, False),
        (SLICE, False, False),
        (IDR, False, True),
        (_stap_a(SPS, PPS), True, False),
        (_stap_a(PPS, IDR), False, True),
        (_fu_a(SPS + b"x" * 20, 8)[0], False, False),  # a fragment opens nothing
        (_fu_a(IDR, 8)[0], False, True),  # the start bit set
        (_fu_a(IDR, 8)[-1], False, True),  # the end bit set
        (b"\x7c\x85", False, True),  # a fragment header, no data
        (b"\x7c", False, False),
        (b"", False, False),
    ],
    ids=[
        *("sps", "aud", "pps", "slice", "idr", "stap-sps", "stap-pps-idr", "fu-sps"),
        *("fu-idr-start", "fu-idr-end", "fu-header-only", "fu-cut", "empty"),
    ],
)
def test_h264_access_unit_openers_and_keyframe_packets(
    payload: bytes, opens: bool, key: bool
) -> None:
    """SPS or AUD first (single NAL unit or first of a STAP-A) opens an access unit; an IDR
    slice, whole, aggregated or fragmented, makes a keyframe packet."""
    assert H264Depacketizer.opens_access_unit(payload) is opens
    assert H264Depacketizer.carries_keyframe(payload) is key


@pytest.mark.parametrize(
    ("payload", "opens", "key"),
    [
        (VPS, True, False),
        (b"\x46\x01\x50", True, False),  # access unit delimiter (35)
        (HSPS, False, False),
        (HTRAIL, False, False),
        (HIDR, False, True),
        (_ap(VPS, HSPS, HPPS), True, False),
        (_ap(HPPS, HIDR), False, True),
        (_fu(VPS + b"x" * 20, 8)[0], False, False),
        (_fu(HIDR, 8)[0], False, True),
        (b"\x62\x01\x93", False, True),  # a fragment header, no data
        (b"\x62\x01", False, False),
        (b"\x40", False, False),
    ],
    ids=[
        *("vps", "aud", "sps", "trail", "idr", "ap-vps", "ap-pps-idr", "fu-vps"),
        *("fu-idr-start", "fu-header-only", "fu-cut", "short"),
    ],
)
def test_h265_access_unit_openers_and_keyframe_packets(
    payload: bytes, opens: bool, key: bool
) -> None:
    """VPS or AUD first (single NAL unit or first of an aggregation) opens an access unit;
    an IRAP slice in any packet form makes a keyframe packet."""
    assert H265Depacketizer.opens_access_unit(payload) is opens
    assert H265Depacketizer.carries_keyframe(payload) is key


@pytest.mark.parametrize(
    ("depacketizer", "payload", "begins"),
    [
        (H264Depacketizer, SPS, True),
        (H264Depacketizer, PPS, True),
        (H264Depacketizer, b"\x06\x05\x01", True),  # SEI
        (H264Depacketizer, _stap_a(PPS, IDR), True),
        (H264Depacketizer, _fu_a(IDR, 8)[0], True),  # the start bit set
        (H264Depacketizer, _fu_a(IDR, 8)[1], False),
        (H264Depacketizer, _fu_a(IDR, 8)[-1], False),  # the end bit set
        (H264Depacketizer, b"\x7c", False),  # no fragment header
        (H265Depacketizer, VPS, True),
        (H265Depacketizer, b"\x4e\x01\x05", True),  # SEI (39)
        (H265Depacketizer, _ap(HPPS, HIDR), True),
        (H265Depacketizer, _fu(HIDR, 8)[0], True),
        (H265Depacketizer, _fu(HIDR, 8)[1], False),
        (H265Depacketizer, _fu(HIDR, 8)[-1], False),
        (H265Depacketizer, b"\x62\x01", False),
    ],
    ids=[
        *("sps", "pps", "sei", "stap", "fu-start", "fu-middle", "fu-end", "fu-cut"),
        *("h265-vps", "h265-sei", "h265-ap", "h265-fu-start", "h265-fu-middle"),
        *("h265-fu-end", "h265-fu-cut"),
    ],
)
def test_a_packet_begins_a_nal_unit_unless_it_continues_a_fragment(
    depacketizer: type[H264Depacketizer | H265Depacketizer], payload: bytes, begins: bool
) -> None:
    assert depacketizer.begins_nal_unit(payload) is begins


@pytest.mark.parametrize(
    ("depacketizer", "payload", "reads"),
    [
        (H264Depacketizer, SPS, True),
        (H264Depacketizer, IDR, True),
        (H264Depacketizer, SLICE, True),
        (H264Depacketizer, _stap_a(PPS, IDR), True),
        (H264Depacketizer, _fu_a(IDR, 8)[0], True),
        (H264Depacketizer, b"\xe7sps", False),  # forbidden bit set
        (H264Depacketizer, b"\x60", False),  # type 0
        (H264Depacketizer, b"\x79\x00", False),  # STAP-B (25)
        (H264Depacketizer, b"\x7d\x85", False),  # FU-B (29)
        (H264Depacketizer, b"", False),
        (H265Depacketizer, VPS, True),
        (H265Depacketizer, HIDR, True),
        (H265Depacketizer, HTRAIL, True),
        (H265Depacketizer, _ap(HPPS, HIDR), True),
        (H265Depacketizer, _fu(HIDR, 8)[0], True),
        (H265Depacketizer, b"\xc0\x01", False),  # forbidden bit set
        (H265Depacketizer, b"\x40\x09", False),  # layer 1
        (H265Depacketizer, b"\x41\x01", False),  # layer 32
        (H265Depacketizer, b"\x40\x00", False),  # temporal id plus one 0
        (H265Depacketizer, b"\x64\x01", False),  # PACI (50)
        (H265Depacketizer, b"\x40", False),
    ],
    ids=[
        *("sps", "idr", "slice", "stap-a", "fu-a", "forbidden", "type-0", "stap-b", "fu-b"),
        *("empty", "h265-vps", "h265-idr", "h265-trail", "h265-ap", "h265-fu"),
        *("h265-forbidden", "h265-layer", "h265-layer-32", "h265-tid", "h265-paci"),
        "h265-short",
    ],
)
def test_a_payload_reads_as_a_payload_header_of_its_codec(
    depacketizer: type[H264Depacketizer | H265Depacketizer], payload: bytes, reads: bool
) -> None:
    """A single NAL unit, an aggregation or a fragmentation unit header the depacketizer
    takes: forbidden bit clear, an H.265 header of layer 0 with a temporal id."""
    assert depacketizer.reads_as_payload_header(payload) is reads


@pytest.mark.parametrize(
    ("depacketizer", "payload", "types"),
    [
        (H264Depacketizer, SPS, [7]),
        (H264Depacketizer, _stap_a(SPS, PPS), [7, 8]),
        (H264Depacketizer, _fu_a(IDR, 8)[0], [5]),
        (H264Depacketizer, _fu_a(IDR, 8)[1], []),
        (H264Depacketizer, b"\xe7sps", []),
        (H265Depacketizer, _ap(VPS, HSPS), [32, 33]),
        (H265Depacketizer, _fu(HIDR, 8)[0], [19]),
        (H265Depacketizer, _fu(HIDR, 8)[1], []),
        (H265Depacketizer, b"\x40\x09", []),
        (H265Depacketizer, b"", []),
    ],
)
def test_the_nal_units_a_payload_begins(
    depacketizer: type[H264Depacketizer | H265Depacketizer], payload: bytes, types: list[int]
) -> None:
    assert depacketizer.begun_types(payload) == types


def test_an_empty_payload_only_takes_its_sequence_number() -> None:
    """In place, a fragmented NAL unit goes on over it; out of place, the unit is lost."""
    first, last = _fu_a(IDR, len(IDR) // 2 + 1)
    for empty, units in ((2, 1), (7, 0)):
        dep = H264Depacketizer()
        assert dep.push(RtpPacket.parse(rtp(first, seq=1))) == []
        assert dep.push(RtpPacket.parse(rtp(b"", seq=empty, ts=1, marker=True))) == []
        assert len(dep.push(RtpPacket.parse(rtp(last, seq=empty + 1, marker=True)))) == units


def _h264(payload: bytes, seq: int, ts: int, *, marker: bool = False) -> RtpPacket:
    return RtpPacket.parse(rtp(payload, seq=seq, ts=ts, marker=marker))


def test_after_a_cut_a_frame_whose_first_packet_continues_a_nal_unit_is_dropped() -> None:
    """The first packet after :meth:`lose` keeps its frame when it begins a NAL unit, of
    any type (the receiver judges a keyframe's parameter sets); a frame whose first packet
    is a fragment's middle or end lost its head and is dropped whole."""
    dep = H264Depacketizer()
    middle, tail = _fu_a(IDR, 8)[1:]
    dep.lose()
    assert dep.push(_h264(middle, 1, 10)) == []
    assert dep.push(_h264(tail, 2, 10, marker=True)) == []
    out = dep.push(_h264(SLICE, 3, 20, marker=True))  # the next frame is taken again
    assert [u.timestamp for u in out] == [20]
    # Only the cut frame's own packets are dropped: its RTP time again later is taken.
    assert [u.timestamp for u in dep.push(_h264(SLICE, 4, 10, marker=True))] == [10]
    dep.lose()
    out = dep.push(_h264(PPS, 5, 30)) + dep.push(_h264(IDR, 6, 30, marker=True))
    assert [(u.timestamp, u.data) for u in out] == [(30, START_CODE + PPS + START_CODE + IDR)]


def test_a_cut_drops_the_frame_in_progress_and_the_rest_of_it() -> None:
    dep = H264Depacketizer()
    head, middle, tail = _fu_a(IDR, 8)
    assert dep.push(_h264(SPS, 1, 10)) + dep.push(_h264(head, 2, 10)) == []
    dep.lose()
    assert dep.push(_h264(middle, 4, 10)) == []
    assert dep.push(_h264(tail, 5, 10, marker=True)) == []
    assert [u.timestamp for u in dep.push(_h264(SLICE, 6, 20, marker=True))] == [20]


def test_a_cut_counts_each_frame_it_drops_once() -> None:
    """The frame in progress at :meth:`lose`, and the next packet's frame when that packet
    continues a NAL unit; the rest of an already counted frame is not counted again."""
    dep = H264Depacketizer()
    head, middle, tail = _fu_a(IDR, 8)
    dep.lose()  # nothing in progress
    assert dep.cut_frames == 0
    dep.push(_h264(head, 1, 10))
    dep.lose()
    assert dep.cut_frames == 1
    dep.push(_h264(middle, 3, 10))  # the same frame
    dep.lose()  # a second gap inside the frame being dropped
    dep.push(_h264(middle, 5, 10))
    assert dep.cut_frames == 1
    dep.push(_h264(tail, 6, 10, marker=True))
    dep.lose()
    dep.push(_h264(middle, 8, 20))
    dep.push(_h264(tail, 9, 20, marker=True))
    assert dep.cut_frames == 2
    assert [u.timestamp for u in dep.push(_h264(SLICE, 10, 30, marker=True))] == [30]
    assert dep.cut_frames == 2


def test_a_frame_that_goes_on_from_a_whole_nal_unit_after_a_cut_is_not_counted() -> None:
    """The frame in progress at :meth:`lose` goes on without its head when the next packet
    begins a NAL unit at its RTP time; it is not counted as cut (the receiver judges what
    is left). A frame a cut skips stays counted."""
    dep = H264Depacketizer()
    head, middle, _ = _fu_a(IDR, 8)
    dep.push(_h264(SPS, 1, 10))
    dep.lose()
    assert dep.cut_frames == 1
    assert [(u.timestamp, u.data) for u in dep.push(_h264(IDR, 3, 10, marker=True))] == [
        (10, START_CODE + IDR)
    ]
    assert dep.cut_frames == 0
    dep.lose()  # nothing in progress
    dep.push(_h264(middle, 5, 20))  # frame 20 lost its head: skipped
    assert dep.cut_frames == 1
    dep.lose()  # a second gap inside the skipped frame
    assert dep.push(_h264(head, 7, 20)) == []
    assert dep.cut_frames == 1
    dep.push(_h264(SPS, 8, 30))
    dep.lose()
    assert [u.timestamp for u in dep.push(_h264(SLICE, 10, 40, marker=True))] == [40]
    assert dep.cut_frames == 2


def test_padding_right_after_a_cut_leaves_the_cut_to_the_next_packet() -> None:
    """An empty packet begins no frame: the one after it, a fragment's middle, still loses its
    frame."""
    dep = H264Depacketizer()
    dep.lose()
    packets = [
        _h264(b"", 7, 3000),
        _h264(b"\x7c\x05rest", 8, 3000),
        _h264(b"\x61tail", 9, 3000, marker=True),
    ]
    assert [unit for packet in packets for unit in dep.push(packet)] == []
    assert dep.cut_frames == 1


def test_a_cut_ends_a_fragment_in_progress() -> None:
    """An end fragment after a cut never completes the NAL unit begun before it."""
    dep = H264Depacketizer()
    head, *_, tail = _fu_a(IDR, 5)
    dep.push(_h264(head, 1, 10))
    dep.lose()
    out = dep.push(_h264(SPS, 2, 20)) + dep.push(_h264(tail, 3, 20, marker=True))
    assert [u.data for u in out] == [START_CODE + SPS]


@pytest.mark.parametrize("overflowed", [False, True], ids=["large-partial", "overflowed"])
def test_a_cut_resets_the_size_bound(monkeypatch: pytest.MonkeyPatch, overflowed: bool) -> None:
    """The frame after a cut counts its own bytes only: a partial frame near the bound, or
    one already over it, does not drop it."""
    monkeypatch.setattr(media, "MAX_ACCESS_UNIT", 64)
    dep = H264Depacketizer()
    dep.push(_h264(b"\x41" + b"p" * (70 if overflowed else 40), 1, 10))
    dep.lose()
    assert dep.cut_frames == (0 if overflowed else 1)  # an overflowed frame was dropped already
    frame = b"\x09\xf0", b"\x41" + b"q" * 40
    out = dep.push(_h264(frame[0], 2, 20)) + dep.push(_h264(frame[1], 3, 20, marker=True))
    assert [u.data for u in out] == [START_CODE + frame[0] + START_CODE + frame[1]]


def test_sender_clocks_are_read_from_a_compound_packet() -> None:
    first = bytes.fromhex("80c800065ec0ffeee900000140000000000000070000000100000002")
    source = bytes.fromhex("81ca00025ec0ffee00000000")
    source += bytes.fromhex("81c900075ec0ffee" + "11" * 24)  # a receiver report
    second = bytes.fromhex("80c80006000a0d100000000300050000ffffffff" + "00" * 8)
    found = [(0x5EC0FFEE, 0xE9000001_40000000, 7), (0x000A0D10, 0x00000003_00050000, 0xFFFFFFFF)]
    assert list(sender_clocks(first + source + second)) == found
    assert list(sender_clocks(first + second[:-1])) == found[:1]
    assert list(sender_clocks(b"\x00" + first)) == []
    assert list(sender_clocks(bytes.fromhex("80c800015ec0ffee"))) == []
