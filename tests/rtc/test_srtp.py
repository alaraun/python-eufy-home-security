"""``rtc/srtp.py``: SRTP (AES_CM_128_HMAC_SHA1_80) key derivation, protect and unprotect."""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from eufy_home_security.exceptions import ProtocolError
from eufy_home_security.rtc.sdp import SDES_INLINE_KEY
from eufy_home_security.rtc.srtp import (
    AUTH_TAG_LEN,
    MAX_SSRCS,
    SessionKeys,
    SrtpContext,
    SrtpDrop,
    derive_session_keys,
    drop_text,
)

# RFC 3711 appendix B.3.
_MASTER_KEY = bytes.fromhex("E1F97A0D3E018BE0D64FA32C06DE4139")
_MASTER_SALT = bytes.fromhex("0EC675AD498AFEEBB6960B3AABE6")


def rtp(payload: bytes, *, seq: int = 1, ts: int = 1000, ssrc: int = 0x11223344) -> bytes:
    return struct.pack("!BBHII", 0x80, 99, seq, ts, ssrc) + payload


def test_key_derivation_matches_rfc_3711_b3() -> None:
    keys = derive_session_keys(_MASTER_KEY, _MASTER_SALT)
    assert keys.cipher_key == bytes.fromhex("C61E7A93744F39EE10734AFE3FF7A087")
    assert keys.cipher_salt == bytes.fromhex("30CBBC08863D8C85D49DB34A9AE1")
    assert keys.auth_key == bytes.fromhex("CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4")


def test_keystream_matches_rfc_3711_b2() -> None:
    """Session key, salt and a zero packet index give the RFC's AES-CM keystream."""
    keys = SessionKeys(
        cipher_key=bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C"),
        cipher_salt=bytes.fromhex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD"),
        auth_key=b"",
    )
    stream = keys.keystream(ssrc=0, index=0, length=48)
    assert stream == bytes.fromhex(
        "E03EAD0935C95E80E166B16DD92B4EB4"
        "D23513162B02D0F72A43A2FE4A5F97AB"
        "41E95B3BB0A2E8DD477901E4FCA894C0"
    )


def test_from_inline_takes_the_template_key() -> None:
    master = base64.b64decode(SDES_INLINE_KEY)
    assert len(master) == 30
    a = SrtpContext.from_inline(SDES_INLINE_KEY)
    b = SrtpContext(master[:16], master[16:])
    packet = rtp(b"payload")
    assert a.protect(packet) == b.protect(packet)


@pytest.mark.parametrize("bad", ["", "AAAA", "!!!not base64!!!"])
def test_from_inline_refuses_a_key_of_another_size(bad: str) -> None:
    with pytest.raises(ValueError, match="30-byte"):
        SrtpContext.from_inline(bad)


def test_protect_encrypts_the_payload_and_appends_the_tag() -> None:
    sender = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    packet = rtp(b"\x00" * 32, seq=7, ssrc=5)
    wire = sender.protect(packet)
    assert len(wire) == len(packet) + AUTH_TAG_LEN
    assert wire[:12] == packet[:12]
    keys = derive_session_keys(_MASTER_KEY, _MASTER_SALT)
    # IV = (salt << 16) ^ (ssrc << 64) ^ (index << 16), index = seq with a zero ROC.
    iv = int.from_bytes(keys.cipher_salt, "big") << 16
    iv ^= 5 << 64
    iv ^= 7 << 16
    enc = Cipher(algorithms.AES(keys.cipher_key), modes.CTR(iv.to_bytes(16, "big"))).encryptor()
    assert wire[12:-AUTH_TAG_LEN] == enc.update(b"\x00" * 32)


def test_round_trip_across_a_sequence_wrap() -> None:
    sender = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    receiver = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    for n in range(6):
        seq = (0xFFFD + n) & 0xFFFF
        packet = rtp(bytes([n]) * 20, seq=seq)
        assert receiver.unprotect(sender.protect(packet)) == packet


def test_a_late_packet_from_before_the_wrap_still_opens() -> None:
    sender = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    receiver = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    old = sender.protect(rtp(b"old", seq=0xFFFF))
    receiver.unprotect(sender.protect(rtp(b"a", seq=0xFFFE)))
    new = sender.protect(rtp(b"new", seq=0x0001))
    assert receiver.unprotect(new) == rtp(b"new", seq=0x0001)
    assert receiver.unprotect(old) == rtp(b"old", seq=0xFFFF)


def test_a_flipped_byte_is_refused_and_leaves_the_rollover_alone() -> None:
    sender = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    receiver = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    receiver.unprotect(sender.protect(rtp(b"x", seq=0xFFFF)))
    forged = bytearray(sender.protect(rtp(b"y", seq=0x0002)))
    forged[13] ^= 1
    with pytest.raises(ProtocolError, match="authentication"):
        receiver.unprotect(bytes(forged))
    # A packet that did not authenticate moved no state: the next one past the wrap opens.
    assert receiver.unprotect(sender.protect(rtp(b"z", seq=0x0003))) == rtp(b"z", seq=0x0003)


def test_another_key_is_refused() -> None:
    sender = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    receiver = SrtpContext.from_inline(SDES_INLINE_KEY)
    with pytest.raises(ProtocolError, match="authentication"):
        receiver.unprotect(sender.protect(rtp(b"x")))


@pytest.mark.parametrize(
    ("packet", "reason"),
    [
        (b"", SrtpDrop.SHORT),
        (b"\x80" * (12 + AUTH_TAG_LEN - 1), SrtpDrop.SHORT),
        (struct.pack("!BBHII", 0x40, 99, 1, 1, 1) + b"\x00" * 20, SrtpDrop.VERSION),
        # CSRC count 15 claims 60 header bytes the packet lacks.
        (struct.pack("!BBHII", 0x8F, 99, 1, 1, 1) + b"\x00" * 20, SrtpDrop.HEADER),
        # An extension bit with no room for the extension's own header.
        (struct.pack("!BBHII", 0x90, 99, 1, 1, 1) + b"\x00" * 12, SrtpDrop.EXTENSION),
    ],
    ids=["empty", "short", "version", "header", "extension"],
)
def test_malformed_packets_are_refused_with_their_reason(packet: bytes, reason: SrtpDrop) -> None:
    """:meth:`open` names the reason, :meth:`receive` and :meth:`protect` raise it."""
    assert SrtpContext(_MASTER_KEY, _MASTER_SALT).open(packet) is reason
    with pytest.raises(ProtocolError, match=drop_text(reason)):
        SrtpContext(_MASTER_KEY, _MASTER_SALT).unprotect(packet)
    with pytest.raises(ProtocolError, match=drop_text(reason)):
        SrtpContext(_MASTER_KEY, _MASTER_SALT).protect(packet[:-AUTH_TAG_LEN] or packet)


def test_open_returns_the_packet_receive_returns_or_the_failed_tag() -> None:
    sender = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    wire = sender.protect(rtp(b"x", seq=7))
    receiver = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    assert receiver.open(rtp(b"plain payload, no tag")) is SrtpDrop.AUTH
    assert receiver.open(rtp(b"") + bytes(AUTH_TAG_LEN)) is SrtpDrop.AUTH  # a header and a tag
    assert receiver.open(wire) == (rtp(b"x", seq=7), True, 7)


def test_the_tag_covers_the_rollover_counter() -> None:
    sender = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    sender.protect(rtp(b"a", seq=0xFFFF))
    wire = sender.protect(rtp(b"b", seq=0x0000))
    keys = derive_session_keys(_MASTER_KEY, _MASTER_SALT)
    mac = hmac.new(keys.auth_key, wire[:-AUTH_TAG_LEN] + (1).to_bytes(4, "big"), hashlib.sha1)
    assert wire[-AUTH_TAG_LEN:] == mac.digest()[:AUTH_TAG_LEN]


def test_a_late_packet_does_not_move_the_rollover_back() -> None:
    """After a late packet from the previous cycle, a packet half a cycle on still opens."""
    sender = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    receiver = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    wires = {seq: sender.protect(rtp(b"p", seq=seq)) for seq in (0x0001, 0x7000, 0xC001)}
    wires |= {seq: sender.protect(rtp(b"q", seq=seq)) for seq in (0x0010, 0x4000, 0x4001)}
    for seq in (0x0001, 0x7000, 0xC001, 0x0010, 0x4000, 0xC001):
        receiver.unprotect(wires[seq])
    assert receiver.unprotect(wires[0x4001]) == rtp(b"q", seq=0x4001)


@pytest.mark.parametrize(("key", "salt"), [(_MASTER_KEY[:15], _MASTER_SALT), (_MASTER_KEY, b"")])
def test_a_master_key_or_salt_of_another_size_is_refused(key: bytes, salt: bytes) -> None:
    with pytest.raises(ValueError, match="16 bytes and its salt 14"):
        SrtpContext(key, salt)


def test_protect_refuses_a_packet_shorter_than_its_header() -> None:
    with pytest.raises(ProtocolError):
        SrtpContext(_MASTER_KEY, _MASTER_SALT).protect(b"\x80\x63")


def test_header_extension_stays_clear() -> None:
    # One CSRC, then a one-word extension.
    ext = (
        struct.pack("!BBHII", 0x91, 99, 9, 1, 1)
        + b"CSRC"
        + struct.pack("!HH", 0xBEDE, 1)
        + b"\x01\x02\x03\x04"
    )
    packet = ext + b"secret payload"
    wire = SrtpContext(_MASTER_KEY, _MASTER_SALT).protect(packet)
    assert wire[: len(ext)] == ext
    assert b"secret" not in wire
    assert SrtpContext(_MASTER_KEY, _MASTER_SALT).unprotect(wire) == packet


def test_receive_says_whether_a_packet_is_the_newest_of_its_ssrc() -> None:
    """Newest by the extended index (rollover counter and sequence number), per SSRC: a
    duplicate and a late packet still open but are not the newest, also across a wrap."""
    sender = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    receiver = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    wires = {seq: sender.protect(rtp(bytes([seq & 0xFF]), seq=seq)) for seq in (0xFFFE, 0xFFFF)}
    wires |= {seq: sender.protect(rtp(bytes([seq]), seq=seq)) for seq in (0x0000, 0x0001)}
    other = SrtpContext(_MASTER_KEY, _MASTER_SALT).protect(rtp(b"o", seq=5, ssrc=7))
    order = [0xFFFE, 0x0000, 0xFFFF, 0x0000, 0x0001]
    seen = [(receiver.receive(wires[seq])[1:], seq) for seq in order]
    assert seen == [
        ((True, 0xFFFE), 0xFFFE),
        ((True, 0x10000), 0x0000),
        ((False, 0xFFFF), 0xFFFF),
        ((False, 0x10000), 0x0000),
        ((True, 0x10001), 1),
    ]  # (newest, extended index)
    assert receiver.receive(other) == (rtp(b"o", seq=5, ssrc=7), True, 5)
    assert receiver.receive(wires[0xFFFF]).rtp == rtp(b"\xff", seq=0xFFFF)


def test_ssrc_state_is_bounded() -> None:
    sender = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    receiver = SrtpContext(_MASTER_KEY, _MASTER_SALT)
    for ssrc in range(MAX_SSRCS + 5):
        receiver.unprotect(sender.protect(rtp(b"p", ssrc=ssrc)))
    assert len(receiver.tracked_ssrcs) == MAX_SSRCS
    assert 0 not in receiver.tracked_ssrcs
    assert MAX_SSRCS + 4 in receiver.tracked_ssrcs
