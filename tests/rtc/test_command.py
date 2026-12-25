"""``rtc/command.py``: command and notification AES-128-GCM, against known answers.

Known answers for the wire scheme; keys and frames are synthetic.
"""

from __future__ import annotations

import struct

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from eufy_home_security.exceptions import ProtocolError
from eufy_home_security.p2p.crypto import GCM_AAD
from eufy_home_security.p2p.xzyh import HEADER_LEN, encode_frame
from eufy_home_security.rtc.command import (
    CommandCipher,
    decrypt_command_reply,
    decrypt_notification,
    encrypt_command,
    is_sealed,
    media_key,
)

KEY = b"0123456789abcdef"
IV = bytes(range(12))
FRAME = encode_frame(0x0514, b'{"cmd":1350}', b"\x00" * 6)


def test_encrypt_command_builds_the_wrapper() -> None:
    packet = encrypt_command(KEY, FRAME, 7, iv=IV)
    assert packet.hex() == (
        "585a594814052c0000000a0000010000"  # XZYH header: version 10, encrypted, len 0x2c
        "00f3d76a4df309002cb0a72bb9c8e912"  # GCM tag
        "000102030405060708090a0b"  # IV
        "07000000"  # command counter (little-endian)
        "861da7707a560107db133767"  # ciphertext of the 12-byte body
    )


def test_the_header_marks_the_encrypted_length() -> None:
    body = FRAME[HEADER_LEN:]
    packet = encrypt_command(KEY, FRAME, 0, iv=IV)
    assert packet[0x0A] == 10  # version byte
    assert packet[0x0D] == 1  # encrypted flag
    assert struct.unpack_from("<I", packet, 0x06)[0] == len(body) + 0x20  # tag+iv+counter+ct


def test_command_body_round_trips_under_the_media_key() -> None:
    body = FRAME[HEADER_LEN:]
    packet = encrypt_command(KEY, FRAME, 3, iv=IV)
    tag, nonce, counter, ciphertext = packet[16:32], packet[32:44], packet[44:48], packet[48:]
    assert struct.unpack("<I", counter)[0] == 3
    assert AESGCM(KEY).decrypt(nonce, ciphertext + tag, GCM_AAD) == body


def test_encrypt_command_rejects_a_short_frame() -> None:
    with pytest.raises(ValueError, match="shorter than its header"):
        encrypt_command(KEY, b"\x00" * 8, 0)


def test_encrypt_command_rejects_a_wrong_iv() -> None:
    with pytest.raises(ValueError, match="not 12 bytes"):
        encrypt_command(KEY, FRAME, 0, iv=bytes(11))


def test_a_fresh_iv_is_drawn_per_command() -> None:
    first, second = encrypt_command(KEY, FRAME, 0), encrypt_command(KEY, FRAME, 0)
    assert first[32:44] != second[32:44]


def test_is_sealed_reads_the_version_byte() -> None:
    assert is_sealed(encrypt_command(KEY, FRAME, 0, iv=IV))
    assert not is_sealed(FRAME)
    assert not is_sealed(encrypt_command(KEY, FRAME, 0, iv=IV)[:15])


def test_decrypt_notification_opens_the_payload() -> None:
    plaintext = b'{"notify":true}\x00'
    sealed = AESGCM(KEY).encrypt(IV, plaintext, GCM_AAD)
    payload = sealed[-16:] + IV + sealed[:-16]  # tag | iv | ciphertext
    assert decrypt_notification(KEY, payload) == plaintext


def test_decrypt_notification_falls_back_to_the_previous_key() -> None:
    old, new = b"k" * 16, b"n" * 16
    sealed = AESGCM(old).encrypt(IV, b"body", GCM_AAD)
    payload = sealed[-16:] + IV + sealed[:-16]
    assert decrypt_notification(new, payload, previous_key=old) == b"body"


def test_decrypt_notification_rejects_a_forged_payload() -> None:
    payload = b"\x00" * 40
    with pytest.raises(ProtocolError, match="did not authenticate"):
        decrypt_notification(KEY, payload)


def test_decrypt_notification_rejects_a_short_payload() -> None:
    with pytest.raises(ProtocolError, match="too short"):
        decrypt_notification(KEY, b"\x00" * 27)
    with pytest.raises(ProtocolError, match="did not authenticate"):
        decrypt_notification(KEY, b"\x00" * 28)


def test_command_cipher_advances_the_counter() -> None:
    cipher = CommandCipher("0123456789abcdef")
    first = cipher.encrypt(FRAME, iv=IV)
    second = cipher.encrypt(FRAME, iv=IV)
    assert struct.unpack("<I", first[44:48])[0] == 0
    assert struct.unpack("<I", second[44:48])[0] == 1


@pytest.mark.parametrize("empty_between", [False, True])
def test_the_next_calls_cipher_opens_what_the_last_key_sealed(empty_between: bool) -> None:
    """The last key that was not empty: a call with an empty key in between drops none."""
    cipher = CommandCipher("k" * 16)
    sealed = AESGCM(b"k" * 16).encrypt(IV, b"x", GCM_AAD)
    payload = sealed[-16:] + IV + sealed[:-16]
    if empty_between:
        cipher = cipher.next_call("")
        assert cipher.decrypt_notification(payload) == b"x"
    cipher = cipher.next_call("n" * 16)
    assert cipher.decrypt_notification(payload) == b"x"
    # ... and commands are sealed with the new one.
    packet = cipher.encrypt(FRAME, iv=IV)
    assert decrypt_command_reply(b"n" * 16, packet[HEADER_LEN:]) == FRAME[HEADER_LEN:]


def test_command_cipher_starts_with_a_previous_key() -> None:
    sealed = AESGCM(b"o" * 16).encrypt(IV, b"x", GCM_AAD)
    payload = sealed[-16:] + IV + sealed[:-16]
    assert CommandCipher(KEY, previous_key="o" * 16).decrypt_notification(payload) == b"x"


def test_a_short_media_key_is_padded_with_zero_bytes() -> None:
    assert media_key("tooshort") == b"tooshort" + bytes(8)
    assert media_key(b"k" * 15) == b"k" * 15 + bytes(1)
    sealed = AESGCM(b"short" + bytes(11)).encrypt(IV, b"x", GCM_AAD)
    assert CommandCipher("short").decrypt_notification(sealed[-16:] + IV + sealed[:-16]) == b"x"


def test_the_media_key_ends_at_the_first_nul() -> None:
    assert media_key("0123\x00456789abcdefXYZ") == b"0123" + bytes(12)
    assert media_key(b"0123456789abcdef\x00") == KEY


@pytest.mark.parametrize("key", ["", "\x000123456789abcdef", b"\x00"])
def test_an_empty_media_key_is_refused(key: str | bytes) -> None:
    with pytest.raises(ProtocolError, match="empty"):
        media_key(key)


@pytest.mark.parametrize("key", ["", "\x000123456789abcdef", b"\x00"])
def test_an_empty_call_key_refuses_only_the_seal(key: str | bytes) -> None:
    """As the eufy app: the cipher of an empty call key is made, a command sealed under it
    is refused, and nothing it would open authenticates."""
    cipher = CommandCipher(key)
    with pytest.raises(ProtocolError, match="call key is empty"):
        cipher.encrypt(FRAME, iv=IV)
    sealed = encrypt_command(KEY, FRAME, 0, iv=IV)[HEADER_LEN:]
    with pytest.raises(ProtocolError, match="did not authenticate"):
        cipher.decrypt_reply(sealed)
    assert cipher.next_call(KEY).decrypt_reply(sealed) == FRAME[HEADER_LEN:]
    assert CommandCipher(KEY, previous_key=key).decrypt_reply(sealed) == FRAME[HEADER_LEN:]


def test_the_media_key_is_the_first_16_bytes() -> None:
    assert media_key("0123456789abcdefXYZ") == KEY
    assert media_key(KEY) == KEY


def test_the_media_key_is_the_first_16_bytes_of_the_texts_utf_8() -> None:
    assert media_key("é" * 10) == ("é" * 10).encode()[:16]
    assert media_key("é" * 5) == ("é" * 5).encode() + bytes(6)


def test_decrypt_command_reply_opens_the_command_wrapper() -> None:
    body = FRAME[HEADER_LEN:]
    wrapper = encrypt_command(KEY, FRAME, 9, iv=IV)[HEADER_LEN:]  # tag | iv | counter | ct
    assert decrypt_command_reply(KEY, wrapper) == body
    assert CommandCipher(KEY).decrypt_reply(wrapper) == body


def test_decrypt_command_reply_falls_back_to_the_previous_key() -> None:
    wrapper = encrypt_command(KEY, FRAME, 0, iv=IV)[HEADER_LEN:]
    assert decrypt_command_reply(b"x" * 16, wrapper, previous_key=KEY) == FRAME[HEADER_LEN:]


def test_decrypt_command_reply_rejects_a_short_payload() -> None:
    with pytest.raises(ProtocolError, match="too short"):
        decrypt_command_reply(KEY, b"\x00" * 31)
    with pytest.raises(ProtocolError, match="did not authenticate"):
        decrypt_command_reply(KEY, b"\x00" * 32)


def test_decrypt_command_reply_rejects_a_bad_tag() -> None:
    wrapper = bytearray(encrypt_command(KEY, FRAME, 0, iv=IV)[HEADER_LEN:])
    wrapper[0] ^= 1
    with pytest.raises(ProtocolError, match="did not authenticate"):
        decrypt_command_reply(KEY, bytes(wrapper))


def test_a_header_only_frame_can_be_sealed() -> None:
    packet = encrypt_command(KEY, FRAME[:HEADER_LEN], 0, iv=IV)
    assert is_sealed(packet[:HEADER_LEN])
