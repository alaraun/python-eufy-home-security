"""``rtc/frame_crypto.py``: the in-frame AES-GCM of a live call's parameter sets,
keyframes and audio.

Vectors are built here with AES-GCM directly, independent of the module under test.
"""

from __future__ import annotations

import struct

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from eufy_home_security.exceptions import ProtocolError
from eufy_home_security.p2p.media import VideoCodec
from eufy_home_security.rtc.frame_crypto import (
    IDR_SEARCH_LIMIT_H264,
    MIN_SEALED_KEYFRAME,
    MediaCipher,
    strip_trailer,
)

KEY = b"KKKKKKKKkkkkkkkk"
IV = b"IIIIIIiiiiii"
SC = b"\x00\x00\x00\x01"

VPS = bytes([0x40, 0x01]) + bytes(range(1, 24))
SPS_265 = bytes([0x42, 0x01]) + bytes(range(30, 60))
PPS_265 = bytes([0x44, 0x01]) + bytes(range(70, 90))
IDR_265 = bytes([0x26, 0x01]) + bytes(range(100, 200)) * 3
SPS_264 = bytes([0x67, 0x64]) + bytes(range(1, 30))
PPS_264 = bytes([0x68, 0xEE]) + bytes(range(40, 60))
IDR_264 = bytes([0x65, 0x88]) + bytes(range(100, 200)) * 3


def seal(data: bytes) -> bytes:
    return AESGCM(KEY).encrypt(IV, data, None)


def sealed_ps(nal: bytes) -> bytes:
    """A parameter set as the device sends it: two bytes clear, then ciphertext and tag."""
    return nal[:2] + seal(nal[2:])


def sealed_unit(unit: bytes, idr_at: int) -> bytes:
    """An access unit whose first IDR starts at ``idr_at``: clear up to two bytes past it."""
    return unit[: idr_at + 2] + seal(unit[idr_at + 2 :])


@pytest.mark.parametrize(
    ("codec", "nal"),
    [
        (VideoCodec.HEVC, VPS),
        (VideoCodec.HEVC, SPS_265),
        (VideoCodec.HEVC, PPS_265),
        (VideoCodec.H264, SPS_264),
        (VideoCodec.H264, PPS_264),
    ],
    ids=["vps", "sps265", "pps265", "sps264", "pps264"],
)
def test_a_parameter_set_opens(codec: VideoCodec, nal: bytes) -> None:
    assert MediaCipher(KEY, IV).parameter_set(codec, sealed_ps(nal)) == nal


@pytest.mark.parametrize(
    ("codec", "payload"),
    [
        (VideoCodec.HEVC, IDR_265),
        (VideoCodec.HEVC, bytes([0x02, 0x01]) + b"p" * 40),
        (VideoCodec.H264, IDR_264),
        (VideoCodec.H264, bytes([0x41, 0x9A]) + b"p" * 40),
        (VideoCodec.H264, b""),
    ],
    ids=["idr265", "trail265", "idr264", "slice264", "empty"],
)
def test_other_payloads_pass_unchanged(codec: VideoCodec, payload: bytes) -> None:
    assert MediaCipher(KEY, IV).parameter_set(codec, payload) == payload


@pytest.mark.parametrize(
    ("codec", "header", "size", "opened"),
    [
        (VideoCodec.H264, b"\x67\x64", 18, False),
        (VideoCodec.H264, b"\x67\x64", 19, True),
        (VideoCodec.HEVC, b"\x42\x01", 17, False),
        (VideoCodec.HEVC, b"\x42\x01", 18, True),
    ],
)
def test_a_parameter_set_too_short_to_carry_a_tag_passes(
    codec: VideoCodec, header: bytes, size: int, opened: bool
) -> None:
    """H.264 needs more than 18 bytes, H.265 at least 18 (two clear bytes and the tag)."""
    nal = header + b"x" * (size - 18)
    wire = header + seal(nal[2:]) if opened else header + b"t" * (size - 2)
    assert len(wire) == size
    result = MediaCipher(KEY, IV).parameter_set(codec, wire)
    assert result == (nal if opened else wire)


def test_a_parameter_set_under_another_key_is_refused() -> None:
    other = MediaCipher(b"0123456789abcdef", IV)
    with pytest.raises(ProtocolError, match="parameter set"):
        other.parameter_set(VideoCodec.HEVC, sealed_ps(SPS_265))


def test_an_hevc_keyframe_opens_from_its_first_idr_to_the_end() -> None:
    clear = SC + VPS + SC + SPS_265 + SC + PPS_265 + SC + IDR_265
    idr_at = clear.index(SC + IDR_265) + 4
    assert MediaCipher(KEY, IV).keyframe(VideoCodec.HEVC, sealed_unit(clear, idr_at)) == clear


def test_a_two_slice_keyframe_is_one_message_even_with_a_start_code_in_the_ciphertext() -> None:
    second = bytes([0x26, 0x01]) + b"z" * 50
    head = SC + VPS + SC + SPS_265 + SC + PPS_265 + SC
    idr_at = len(head)
    body = bytearray(IDR_265[2:] + SC + second)
    # The keystream is the same for every frame (constant IV): pick plaintext bytes that
    # encrypt to a 3-byte start code in the middle of the first slice.
    stream = seal(bytes(len(body)))[: len(body)]
    for k, want in enumerate(b"\x00\x00\x01", start=40):
        body[k] = stream[k] ^ want
    unit = head + IDR_265[:2] + bytes(body)
    wire = sealed_unit(unit, idr_at)
    assert b"\x00\x00\x01" in wire[idr_at + 2 + 40 : idr_at + 2 + 43]
    assert MediaCipher(KEY, IV).keyframe(VideoCodec.HEVC, wire) == unit


def test_an_h264_keyframe_keeps_two_bytes_of_its_idr_clear() -> None:
    clear = SC + SPS_264 + SC + PPS_264 + SC + IDR_264
    idr_at = clear.index(SC + IDR_264) + 4
    wire = sealed_unit(clear, idr_at)
    assert wire[idr_at : idr_at + 2] == b"\x65\x88"
    assert MediaCipher(KEY, IV).keyframe(VideoCodec.H264, wire) == clear


@pytest.mark.parametrize(
    ("before", "found"),
    [
        ([IDR_SEARCH_LIMIT_H264 - 1], True),
        ([IDR_SEARCH_LIMIT_H264], False),
        ([IDR_SEARCH_LIMIT_H264 + 400], False),
        ([], True),
    ],
    ids=["below", "at", "past", "none"],
)
def test_an_h264_idr_is_found_behind_a_nal_unit_that_starts_below_the_search_limit(
    before: list[int], found: bool
) -> None:
    """The search ends at the first NAL header at or past the limit, and an IDR there still
    counts: only one behind another NAL unit that starts there is not found, and its keyframe
    passes as received."""
    clear = SC + SPS_264
    for header in before:  # an SEI whose header is at this offset
        clear = SC + b"\x06" + b"s" * (header - 9) + SC + b"\x06\x05\x01"
        assert clear.index(SC + b"\x06\x05") + 4 == header
    clear += b"s" * (IDR_SEARCH_LIMIT_H264 + 500 - len(clear)) + SC + IDR_264
    idr_at = clear.index(SC + IDR_264) + 4
    assert idr_at > IDR_SEARCH_LIMIT_H264
    wire = sealed_unit(clear, idr_at)
    assert MediaCipher(KEY, IV).keyframe(VideoCodec.H264, wire) == (clear if found else wire)


def test_an_hevc_idr_is_found_anywhere() -> None:
    sei = SC + bytes([39 << 1, 1]) + b"s" * IDR_SEARCH_LIMIT_H264
    clear = SC + VPS + sei + sei + SC + IDR_265
    wire = sealed_unit(clear, clear.index(SC + IDR_265) + 4)
    assert MediaCipher(KEY, IV).keyframe(VideoCodec.HEVC, wire) == clear


def test_only_idr_w_radl_is_an_hevc_idr() -> None:
    """A CRA (21) or IDR_N_LP (20) keyframe has no IDR the cipher opens: it passes as it
    was received."""
    for kind in (20, 21):
        clear = SC + VPS + SC + bytes([kind << 1, 0x01]) + b"c" * 40
        assert MediaCipher(KEY, IV).keyframe(VideoCodec.HEVC, clear) == clear


def test_a_keyframe_with_a_bad_tag_is_refused() -> None:
    clear = SC + SPS_264 + SC + IDR_264
    idr_at = clear.index(SC + IDR_264) + 4
    wire = bytearray(sealed_unit(clear, idr_at))
    wire[-1] ^= 1
    with pytest.raises(ProtocolError, match="keyframe"):
        MediaCipher(KEY, IV).keyframe(VideoCodec.H264, bytes(wire))


def test_a_keyframe_too_short_for_a_tag_is_refused() -> None:
    with pytest.raises(ProtocolError, match="shorter than its tag"):
        MediaCipher(KEY, IV).keyframe(VideoCodec.H264, SC + b"\x65\x88" + b"t" * 15)


def test_a_keyframe_under_17_bytes_passes_as_received() -> None:
    unit = SC + b"\x65\x88" + b"t" * 10
    assert len(unit) == MIN_SEALED_KEYFRAME - 1
    assert MediaCipher(KEY, IV).keyframe(VideoCodec.H264, unit) == unit
    with pytest.raises(ProtocolError, match="shorter than its tag"):
        MediaCipher(KEY, IV).keyframe(VideoCodec.H264, unit + b"t")


@pytest.mark.parametrize("extra", [9, 1, 0])
def test_bytes_after_the_tag_are_measured(extra: int) -> None:
    clear = SC + SPS_264 + SC + IDR_264
    wire = sealed_unit(clear, clear.index(SC + IDR_264) + 4) + b"t" * extra
    assert MediaCipher(KEY, IV).bytes_after_tag(VideoCodec.H264, wire) == extra
    assert MediaCipher(b"0123456789abcdef", IV).bytes_after_tag(VideoCodec.H264, wire) is None


def test_a_keyframe_that_is_passed_and_not_opened_has_no_measured_tag() -> None:
    """Too short to be opened, or without an IDR slice the cipher opens."""
    cipher = MediaCipher(KEY, IV)
    assert cipher.bytes_after_tag(VideoCodec.H264, SC + b"\x65\x88" + b"t" * 12) is None
    assert cipher.bytes_after_tag(VideoCodec.HEVC, SC + bytes([42, 1]) + b"c" * 40) is None


def test_an_audio_payload_opens_whole() -> None:
    cipher = MediaCipher(KEY, IV)
    assert cipher.audio(seal(b"\xff\xf1aac")) == b"\xff\xf1aac"
    assert cipher.audio(seal(b"")) == b""
    with pytest.raises(ProtocolError, match="authentication"):
        cipher.audio(seal(b"aac")[:-1] + b"\0")
    with pytest.raises(ProtocolError, match="shorter than its tag"):
        cipher.audio(bytes(15))


def test_from_text_takes_the_answer_strings() -> None:
    cipher = MediaCipher.from_text(KEY.decode(), IV.decode())
    assert cipher.parameter_set(VideoCodec.HEVC, sealed_ps(VPS)) == VPS


def _opens(cipher: MediaCipher, key: bytes, iv: bytes) -> bool:
    sealed = AESGCM(key).encrypt(iv, VPS[2:], None)
    return cipher.parameter_set(VideoCodec.HEVC, VPS[:2] + sealed) == VPS


@pytest.mark.parametrize(
    ("key", "iv", "used_key", "used_iv"),
    [
        ("k" * 16 + "longer", "v" * 12, b"k" * 16, b"v" * 12),
        ("k" * 16 + "\x00tail", "v" * 8 + "\x00tail", b"k" * 16, b"v" * 8),
        ("é" * 8, "v" * 20, "é".encode() * 8, b"v" * 20),
        ("k" * 16, "v" * 70, b"k" * 16, b"v" * 63),
        ("é" * 10, "é" * 40, "é".encode() * 8, ("é" * 40).encode()[:63]),
    ],
    ids=["long-key", "nul-cut", "utf-8", "iv-cut-to-63", "cut-by-bytes"],
)
def test_from_text_takes_the_first_16_key_bytes_and_the_iv_up_to_63(
    key: str, iv: str, used_key: bytes, used_iv: bytes
) -> None:
    """As the eufy app keys the in-frame cipher: the key text and the IV text read as C
    strings (up to the first NUL, UTF-8), the key's first 16 bytes, the IV's first 63."""
    assert _opens(MediaCipher.from_text(key, iv), used_key, used_iv)


@pytest.mark.parametrize(
    ("key", "iv"),
    [("k" * 15, "v" * 12), ("k" * 15 + "\x00" + "k" * 8, "v" * 12), ("k" * 16, "v" * 7)],
    ids=["short-key", "short-key-up-to-nul", "short-iv"],
)
def test_from_text_refuses_a_key_under_16_or_an_iv_under_8_bytes(key: str, iv: str) -> None:
    with pytest.raises(ValueError, match="16-byte key and an 8- to 63-byte IV"):
        MediaCipher.from_text(key, iv)


@pytest.mark.parametrize(
    ("key", "iv"),
    [(b"k" * 15, IV), (b"k" * 17, IV), (KEY, b"v" * 7), (KEY, b"v" * 64)],
    ids=["key-15", "key-17", "iv-7", "iv-64"],
)
def test_the_cipher_takes_a_16_byte_key_and_an_iv_of_8_to_63_bytes(key: bytes, iv: bytes) -> None:
    with pytest.raises(ValueError, match="16-byte key and an 8- to 63-byte IV"):
        MediaCipher(key, iv)
    assert _opens(MediaCipher(KEY, b"v" * 8), KEY, b"v" * 8)
    assert _opens(MediaCipher(KEY, b"v" * 63), KEY, b"v" * 63)


NOW = 1_800_000_000.75
"""A client clock (seconds); the trailer's time is judged on whole seconds."""
CENTURY = 100 * 365 * 86_400


def timed(value: int, channel: int) -> bytes:
    return struct.pack("<Q", value) + bytes([channel])


@pytest.mark.parametrize("channel", [0, 1, 2, 255])
@pytest.mark.parametrize(
    ("value", "stripped"),
    [
        (int(NOW * 1000), 9),
        (int(NOW), 9),
        (0, 9),
        ((int(NOW) + CENTURY) * 1000, 9),
        ((int(NOW) + CENTURY) * 1000 + 1, 1),
        ((1 << 64) - 1, 1),
    ],
    ids=["ms", "s", "zero", "last-ms", "past-the-last-ms", "top-bit"],
)
def test_a_trailer_is_a_plausible_time_and_the_channel_or_the_channel_alone(
    channel: int, value: int, stripped: int
) -> None:
    """The time counts when it is at most 100 years ahead in milliseconds, which every time
    in seconds is; else the 8 bytes belong to the frame."""
    frame = b"frame" + timed(value, channel)
    assert strip_trailer(frame, channel, NOW) == frame[:-stripped]


def test_the_time_is_judged_on_whole_seconds() -> None:
    frame = b"frame" + timed(int((NOW + CENTURY) * 1000), 0)
    assert strip_trailer(frame, 0, NOW) == frame[:-1]


@pytest.mark.parametrize("seen", [0, 2, 255])
def test_a_trailer_of_another_channel_is_refused(seen: int) -> None:
    assert strip_trailer(b"frame" + timed(int(NOW * 1000), seen), 1, NOW) is None


@pytest.mark.parametrize(
    ("data", "stripped"),
    [(b"", None), (b"\0", b""), (bytes(8), bytes(7)), (bytes(9), b"")],
    ids=["empty", "channel-only", "one-short-of-a-time", "trailer-only"],
)
def test_data_shorter_than_a_timed_trailer_loses_the_channel_byte(
    data: bytes, stripped: bytes | None
) -> None:
    assert strip_trailer(data, 0, NOW) == stripped
