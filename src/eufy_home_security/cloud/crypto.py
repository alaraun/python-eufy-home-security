"""MegaCrypto primitives: pure functions, no I/O.

The eufy_mega envelope, in one paragraph. A key exchange sends a fresh P-256
public key, AES-128-CBC'd under a static *preset* key, and gets the server's
public key back the same way; ECDH over the pair gives a 64-hex ``shared_key``.
From then on the pair ``(key_ident, shared_key)`` is the transport identity:
request and response bodies are ``base64(IV16 ‖ AES-128-CBC-PKCS7(json))`` under
``shared_key[:32]`` (hex-decoded, 16 bytes), and every request carries
``x-signature = HMAC-SHA256(key, ts + "+" + nonce + "+" + body)``, keyed with the
ASCII of ``shared_key[:32]`` (or of the preset, for the exchange itself).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass, field
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ..exceptions import ProtocolError
from .const import LOCK_KEY_ECC, LOGIN_SERVER_PUBLIC_KEY

_IV_LEN = 16
_P256_UNCOMPRESSED_HEX_LEN = 130


def new_key_ident() -> str:
    """A random 32-hex value: a fresh ``x-key-ident`` or ``x-request-once``."""
    return secrets.token_hex(16)


def x_signature(key: str, ts: str, nonce: str, body: str | None = None) -> str:
    """``HMAC-SHA256(key_ascii, ts+"+"+nonce[+"+"+body])``, lowercase hex."""
    parts = [ts, nonce] if body is None else [ts, nonce, body]
    return hmac.new(key.encode(), "+".join(parts).encode(), hashlib.sha256).hexdigest()


def gtoken(user_id: str) -> str:
    """The ``gtoken`` header: lowercase MD5 of the user id (an identifier, not a secret)."""
    return hashlib.md5(user_id.encode(), usedforsecurity=False).hexdigest()


def _aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes, block_bits: int = 128) -> bytes:
    padder = padding.PKCS7(block_bits).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(padded) + enc.finalize()


def _aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(ciphertext) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def _encrypt_iv_prefixed(plaintext: str, key: bytes) -> str:
    iv = os.urandom(_IV_LEN)
    return base64.b64encode(iv + _aes_cbc_encrypt(plaintext.encode(), key, iv)).decode()


def _decrypt_iv_prefixed(blob_b64: str, key: bytes) -> str:
    try:
        blob = base64.b64decode(blob_b64, validate=True)
        if len(blob) <= _IV_LEN or (len(blob) - _IV_LEN) % _IV_LEN:
            raise ValueError("ciphertext is not whole AES blocks")
        return _aes_cbc_decrypt(blob[_IV_LEN:], key, blob[:_IV_LEN]).decode()
    except (ValueError, binascii.Error, UnicodeDecodeError) as exc:
        raise ProtocolError(f"cannot decrypt MegaCrypto body: {exc}") from exc


def preset_encrypt(plaintext: str, preset_key_hex: str) -> str:
    """Encrypt under a static preset key (key-exchange bootstrap)."""
    return _encrypt_iv_prefixed(plaintext, bytes.fromhex(preset_key_hex))


def preset_decrypt(blob_b64: str, preset_key_hex: str) -> str:
    """Inverse of :func:`preset_encrypt`; :class:`ProtocolError` on bad input."""
    return _decrypt_iv_prefixed(blob_b64, bytes.fromhex(preset_key_hex))


def signing_key(shared_key_hex: str) -> str:
    """The HMAC key of an established identity: the first 32 hex chars, as ASCII."""
    return shared_key_hex[:32]


def body_encrypt(plaintext: str, shared_key_hex: str) -> str:
    """Encrypt a request body under an established identity."""
    return _encrypt_iv_prefixed(plaintext, bytes.fromhex(shared_key_hex[:32]))


def body_decrypt(blob_b64: str, shared_key_hex: str) -> str:
    """Decrypt a response ``data`` field; :class:`ProtocolError` on bad input."""
    return _decrypt_iv_prefixed(blob_b64, bytes.fromhex(shared_key_hex[:32]))


def public_key_hex(private_key: ec.EllipticCurvePrivateKey) -> str:
    """Uncompressed SEC1 point of the key's public half, hex (130 chars)."""
    return (
        private_key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint).hex()
    )


def private_key_hex(private_key: ec.EllipticCurvePrivateKey) -> str:
    """The private scalar, 64 hex chars (for debug logging only)."""
    return f"{private_key.private_numbers().private_value:064x}"


def load_public_key(point_hex: str) -> ec.EllipticCurvePublicKey:
    """Parse an uncompressed P-256 point; :class:`ProtocolError` if it is not one."""
    if len(point_hex) != _P256_UNCOMPRESSED_HEX_LEN or not point_hex.lower().startswith("04"):
        raise ProtocolError("key exchange: server public key is not an uncompressed P-256 point")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), bytes.fromhex(point_hex)
        )
    except ValueError as exc:
        raise ProtocolError(f"key exchange: invalid server public key: {exc}") from exc


def lock_public_key(text: str, key_type: int) -> bytes:
    """A lock's public key of ``key_type`` from the cloud's hex: ``X || Y`` for
    :data:`~.const.LOCK_KEY_ECC`, else a SEC1 point. :class:`ProtocolError` when it is no
    hex or no P-256 point."""
    try:
        key = bytes.fromhex(text)
    except ValueError:
        raise ProtocolError("the lock's public key is not hex") from None
    point = b"\x04" + key if key_type == LOCK_KEY_ECC else key
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
    except ValueError:
        raise ProtocolError("the lock's public key is not a P-256 point") from None
    return key


@dataclass(frozen=True, slots=True)
class KeyExchange:
    """Client half of one key exchange, before the server has answered."""

    key_ident: str
    private_key: ec.EllipticCurvePrivateKey
    client_public_key: str
    """The preset-encrypted public key: both the body field and the signed value."""


def start_key_exchange(preset_key_hex: str) -> KeyExchange:
    """Mint a key ident and a P-256 key pair, and encrypt the public half."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    return KeyExchange(
        key_ident=new_key_ident(),
        private_key=private_key,
        client_public_key=preset_encrypt(public_key_hex(private_key), preset_key_hex),
    )


def finish_key_exchange(
    exchange: KeyExchange, server_public_key_enc: str, preset_key_hex: str
) -> str:
    """Derive the 64-hex ``shared_key`` from the server's encrypted public key."""
    server_point = preset_decrypt(server_public_key_enc, preset_key_hex)
    server_key = load_public_key(server_point)
    return exchange.private_key.exchange(ec.ECDH(), server_key).hex()


@dataclass(frozen=True, slots=True)
class LoginPassword:
    encrypted: str = field(repr=False)
    client_public_key: str
    secret: bytes = field(repr=False)
    """The ECDH secret the password was wrapped under (kept for debug logging)."""
    sha256_first: bool = False
    """Whether the wrapped text is the password's SHA-256 (:func:`login_password_text`)."""


# Java's ``String.trim()``: every character up to U+0020 at either end.
_TRIMMED: Final = "".join(chr(c) for c in range(0x21))


def login_password_text(password: str, *, sha256_first: bool = False) -> str:
    """The text a login wraps: ``password`` as given, or with ``sha256_first`` the
    lower-case hex SHA-256 of its UTF-8 bytes once the characters up to U+0020 at
    either end are removed (an account whose e-mail check answers ``enc_text: sha2``,
    as the eufy app hashes it; docs/protocol/cloud.md § Login).
    """
    if not sha256_first:
        return password
    return hashlib.sha256(password.strip(_TRIMMED).encode()).hexdigest()


def encrypt_login_password(
    password: str, server_public_key_hex: str | None = None, *, sha256_first: bool = False
) -> LoginPassword:
    """ECDH-wrap the account password for ``/passport/login`` against the login server
    key (:data:`~.const.LOGIN_SERVER_PUBLIC_KEY` unless ``server_public_key_hex``);
    ``sha256_first`` wraps its SHA-256 instead (:func:`login_password_text`).

    ``AES-CBC(key=secret, iv=secret[:16])`` over the password, padded **PKCS7 at
    256 bits** — the key size, not the 16-byte AES block. That is not a typo, and it
    must not be "corrected": it reads like a bug (a 32-byte pad block yields pad bytes
    of 17-32, which a standard 16-byte unpad rejects), but logins succeed through
    exactly this. Whether the server pads at 32 or is merely lenient cannot be told
    apart at a sane price — a few failed logins lock the account for 24 h — so the block
    size that logs in stays. Change it only against a capture of the app's own login
    body.
    """
    private_key = ec.generate_private_key(ec.SECP256R1())
    server_key = load_public_key(server_public_key_hex or LOGIN_SERVER_PUBLIC_KEY)
    secret = private_key.exchange(ec.ECDH(), server_key)
    return rewrap_login_password(
        password, public_key_hex(private_key), secret, sha256_first=sha256_first
    )


def rewrap_login_password(
    password: str, client_public_key: str, secret: bytes, *, sha256_first: bool = False
) -> LoginPassword:
    """Wrap ``password`` under an earlier wrap's ECDH ``secret`` and client public key,
    as :func:`encrypt_login_password` does: the same password and ``sha256_first`` give
    the same ciphertext."""
    text = login_password_text(password, sha256_first=sha256_first)
    ciphertext = _aes_cbc_encrypt(text.encode(), secret, secret[:16], block_bits=256)
    return LoginPassword(
        encrypted=base64.b64encode(ciphertext).decode(),
        client_public_key=client_public_key,
        secret=secret,
        sha256_first=sha256_first,
    )


_INVITE_SALT_LEN = 16
_INVITE_NONCE_LEN = 12
_INVITE_TAG_LEN = 16
_INVITE_KDF_ROUNDS = 100_000


def _invite_key(code: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", code.encode(), salt, _INVITE_KDF_ROUNDS, dklen=32)


def invite_code_opens(code: str, sealed: str) -> bool:
    """Whether ``code`` opens an invitation's ``encrypted_data``, as the eufy app checks
    the code an inviter shares: ``base64(salt16 ‖ nonce12 ‖ AES-256-GCM(text) ‖ tag16)``
    under ``PBKDF2-HMAC-SHA256(code, salt, 100000)``, opened to a non-empty text.
    Whitespace and missing padding in the base64 are tolerated, as the app's decoder does.

    CPU-bound (100 000 PBKDF2 rounds, up to a few tenths of a second on a small host):
    call it off the event loop.
    """
    compact = "".join(sealed.split())
    try:
        blob = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
    except (ValueError, binascii.Error):
        return False
    salt = blob[:_INVITE_SALT_LEN]
    nonce = blob[_INVITE_SALT_LEN : _INVITE_SALT_LEN + _INVITE_NONCE_LEN]
    body = blob[_INVITE_SALT_LEN + _INVITE_NONCE_LEN :]
    try:
        text = AESGCM(_invite_key(code, salt)).decrypt(nonce, body, None)
    except (InvalidTag, ValueError):
        return False
    return bool(text)


def invite_seal(code: str, text: str) -> str:
    """``text`` sealed under ``code`` as an invitation's ``encrypted_data`` (the
    inverse of :func:`invite_code_opens`)."""
    salt = os.urandom(_INVITE_SALT_LEN)
    nonce = os.urandom(_INVITE_NONCE_LEN)
    body = AESGCM(_invite_key(code, salt)).encrypt(nonce, text.encode(), None)
    return base64.b64encode(salt + nonce + body).decode()
