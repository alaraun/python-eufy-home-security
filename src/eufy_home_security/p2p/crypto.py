"""Session crypto for the P2P command channel.

Four schemes live here:

* **AES-128-ECB** under the static serial key — the legacy scalar command path,
  and how the station wraps CONN_INIT and every ECB base->app notify.
* **AES-256-GCM** under the 32-byte session key — the modern command channel.
  app->base frames carry ``tag(16) ‖ nonce(12) ‖ seq_u32le(4) ‖ ciphertext``;
  base->app frames omit the 4-byte seq. AAD is the fixed ``b"eufy security"``.
  Both directions use the one session key; only the layouts differ (the seq).
* **ECIES** (P-256 + a custom HMAC-SHA256 KDF) — unwraps the session key from
  the CONN_INIT frame. The blob is ``eph_pub(33) ‖ iv(16) ‖ ct(16·k) ‖ tag(32)``
  and its true length is found by the HMAC tag; the ECDH is computed once.
* **RSA-1024** (PKCS#1 v1.5) — the other CONN_INIT, selected by its version byte:
  it carries a 16-character AES-128 key, and the session runs AES-128-ECB under it.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import struct
from collections.abc import Iterable
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..exceptions import (
    CipherUnusableError,
    HandshakeError,
    ProtocolError,
    UnsupportedConnInitError,
)

#: Fixed GCM additional-authenticated-data.
GCM_AAD = b"eufy security"
#: The app->base plaintext seq counter's initial value.
GCM_SEQ_START = 0x01020304

_ECIES_INFO = b"ECIES"
_ECIES_MIN_LEN = 33 + 16 + 16 + 32  # eph + iv + one ct block + tag
#: The ECIES blob of a version-8 CONN_INIT: eph + iv + three ct blocks + tag. Its tag
#: covers exactly these bytes; what follows is the ECB padding tail.
CONN_INIT_ECIES_LEN = 33 + 16 + 48 + 32


# ── AES-128-ECB (static key) ──────────────────────────────────────────────────


def _check_key(key: bytes) -> None:
    if len(key) != 16:
        raise ProtocolError(f"AES-128 key must be 16 bytes, got {len(key)}")


def ecb_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """AES-128-ECB, zero-padded up to a 16-byte boundary."""
    _check_key(key)
    pad = (-len(plaintext)) % 16
    padded = plaintext + b"\x00" * pad
    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # noqa: S305 (protocol)
    return enc.update(padded) + enc.finalize()


def ecb_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    """AES-128-ECB: decrypt the block-aligned prefix, append any partial tail as-is."""
    _check_key(key)
    aligned = (len(ciphertext) // 16) * 16
    if aligned == 0:
        return ciphertext
    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()  # noqa: S305 (protocol)
    return dec.update(ciphertext[:aligned]) + dec.finalize() + ciphertext[aligned:]


# ── AES-256-GCM (session key) ─────────────────────────────────────────────────

#: The session key is 32 bytes (AES-256), any byte values.
SESSION_KEY_LEN = 32


def _check_session_key(key: bytes) -> None:
    # AESGCM would also accept a 16/24-byte key; the protocol never uses one.
    if len(key) != SESSION_KEY_LEN:
        raise ProtocolError(f"GCM session key must be {SESSION_KEY_LEN} bytes, got {len(key)}")


def gcm_encrypt_command(session_key: bytes, plaintext: bytes, *, nonce: bytes, seq: int) -> bytes:
    """Build an app->base command frame: ``tag(16) ‖ nonce(12) ‖ seq_u32le ‖ ct``."""
    _check_session_key(session_key)
    if len(nonce) != 12:
        raise ProtocolError(f"GCM nonce must be 12 bytes, got {len(nonce)}")
    ct_and_tag = AESGCM(session_key).encrypt(nonce, plaintext, GCM_AAD)
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    return tag + nonce + struct.pack("<I", seq & 0xFFFFFFFF) + ct


def gcm_decrypt_command(session_key: bytes, payload: bytes) -> bytes:
    """Decrypt an app->base command frame (``tag ‖ nonce ‖ seq ‖ ct``)."""
    _check_session_key(session_key)
    if len(payload) < 32:
        raise ProtocolError("GCM command frame shorter than its header")
    nonce, tag, ct = payload[16:28], payload[0:16], payload[32:]
    try:
        return AESGCM(session_key).decrypt(nonce, ct + tag, GCM_AAD)
    except InvalidTag as exc:
        raise ProtocolError("GCM command authentication failed") from exc


def gcm_decrypt_broadcast(session_key: bytes, payload: bytes) -> bytes:
    """Decrypt a base->app frame (``tag ‖ nonce ‖ ct``, no seq)."""
    _check_session_key(session_key)
    if len(payload) < 28:
        raise ProtocolError("GCM broadcast frame shorter than its header")
    nonce, tag, ct = payload[16:28], payload[0:16], payload[28:]
    try:
        return AESGCM(session_key).decrypt(nonce, ct + tag, GCM_AAD)
    except InvalidTag as exc:
        raise ProtocolError("GCM broadcast authentication failed") from exc


# ── ECIES (CONN_INIT session-key unwrap) ──────────────────────────────────────


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _kdf(shared: bytes, outlen: int = 48) -> bytes:
    """The custom HMAC-SHA256 feedback KDF from ``kdf_func`` (info = ``b"ECIES"``)."""
    feedback = _hmac(shared, _ECIES_INFO)
    out = _hmac(shared, feedback + _ECIES_INFO)
    while len(out) < outlen:
        feedback = _hmac(shared, feedback)
        out += _hmac(shared, feedback + _ECIES_INFO)
    return out[:outlen]


def _pkcs7_unpad(data: bytes) -> bytes:
    """Strip PKCS#7 padding, validating every pad byte (raises :class:`ProtocolError`)."""
    pad = data[-1] if data else 0
    if not 1 <= pad <= 16 or len(data) < pad or data[-pad:] != bytes([pad]) * pad:
        raise ProtocolError("ECIES plaintext has invalid PKCS#7 padding")
    return data[:-pad]


def _pkcs7_pad(data: bytes) -> bytes:
    pad = 16 - (len(data) % 16)
    return data + bytes([pad]) * pad


def ecc_private_key_from_hex(value: str) -> ec.EllipticCurvePrivateKey:
    """Owner cipher's P-256 private key, or a typed error before a media request."""
    text = value.strip().removeprefix("0x")
    if not text:
        raise CipherUnusableError("recording media requires a non-empty ECC cipher key")
    try:
        return ec.derive_private_key(int(text, 16), ec.SECP256R1())
    except (ValueError, TypeError) as exc:
        raise CipherUnusableError("recording media requires a valid ECC cipher key") from exc


def _ecies_keys(blob: bytes, ecc_private_key_hex: str) -> tuple[bytes, bytes]:
    """The AES and HMAC keys of an ECIES blob under ``ecc_private_key_hex``.

    Raises :class:`ProtocolError` when the blob is too short, or the key or the blob's
    ephemeral public key does not parse.
    """
    if len(blob) < 33:
        raise ProtocolError("ECIES blob too short to hold an ephemeral public key")
    try:
        priv = ec.derive_private_key(int(ecc_private_key_hex, 16), ec.SECP256R1())
        eph_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), blob[0:33])
        shared = priv.exchange(ec.ECDH(), eph_pub)
    except (ValueError, TypeError) as exc:
        raise ProtocolError(f"ECIES ECDH failed: {exc}") from exc
    km = _kdf(shared, 48)
    return km[0:16], km[16:48]


def _tag_matches(hmac_key: bytes, blob: bytes, length: int) -> bool:
    """Whether the HMAC tag of the blob's first ``length`` bytes checks out."""
    return hmac.compare_digest(_hmac(hmac_key, blob[33 : length - 32]), blob[length - 32 : length])


def ecies_decrypt(blob: bytes, ecc_private_key_hex: str, blob_len: int | None = None) -> bytes:
    """Unwrap an ECIES blob to its plaintext.

    The ECDH secret depends only on the ephemeral public key at the front, so it
    is computed once; the blob's true length (it may carry an ECB over-read tail)
    is found by trying candidate lengths against the HMAC tag.
    """
    aes_key, hmac_key = _ecies_keys(blob, ecc_private_key_hex)

    # Without a declared length, try every candidate whose ciphertext is a whole number
    # of AES blocks — no other length can match, and stepping by the block size cuts the
    # search by 16x. The HMAC is computed over the candidate's prefix, so the whole
    # search is still quadratic in the blob: callers must bound the input as well (the
    # CONN_INIT matcher does, see CONN_INIT_MAX_LEN).
    if blob_len is not None:
        candidates: Iterable[int] = (blob_len,)
    else:
        candidates = range(_ECIES_MIN_LEN, len(blob) + 1, 16)
    for length in candidates:
        if length < _ECIES_MIN_LEN or length > len(blob):
            continue
        iv, ct = blob[33:49], blob[49 : length - 32]
        if len(ct) < 16 or len(ct) % 16:
            continue
        if not _tag_matches(hmac_key, blob, length):
            continue
        dec = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).decryptor()
        return _pkcs7_unpad(dec.update(ct) + dec.finalize())
    raise ProtocolError("ECIES decrypt failed (no candidate length matched the HMAC tag)")


def ecies_encrypt(
    plaintext: bytes,
    public_key: ec.EllipticCurvePublicKey,
    *,
    iv: bytes | None = None,
    ephemeral: ec.EllipticCurvePrivateKey | None = None,
) -> bytes:
    """Inverse of :func:`ecies_decrypt`; also wraps lock command keys (docs/protocol/locks.md).

    ``iv`` and the ``ephemeral`` key are random unless given (tests pin them).
    """
    if iv is None:
        iv = os.urandom(16)
    if len(iv) != 16:
        raise ProtocolError(f"ECIES IV must be 16 bytes, got {len(iv)}")
    eph_priv = ephemeral if ephemeral is not None else ec.generate_private_key(ec.SECP256R1())
    shared = eph_priv.exchange(ec.ECDH(), public_key)
    km = _kdf(shared, 48)
    aes_key, hmac_key = km[0:16], km[16:48]
    enc = Cipher(algorithms.AES(aes_key), modes.CBC(iv)).encryptor()
    ct = enc.update(_pkcs7_pad(plaintext)) + enc.finalize()
    eph_pub = eph_priv.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint
    )
    tag = _hmac(hmac_key, iv + ct)
    return eph_pub + iv + ct + tag


CONN_INIT_ECC_VERSION = 8
"""The CONN_INIT reply version (subheader byte 0) of the ECIES handshake and its GCM
session; the eufy app takes any other version as the RSA handshake."""
CONN_INIT_RSA_BLOB_LEN = 128
"""RSA-1024 ciphertext bytes the app decrypts after the cipher id."""
CONN_INIT_NO_CIPHER = 0
"""The cipher id of an RSA CONN_INIT that carries no session key: the app fetches no key.
Its commands then go under the static key (encryption type 1) to a model of
:data:`STATIC_KEY_FALLBACK_MODELS`, in clear (type 0) to any other."""
STATIC_KEY_FALLBACK_MODELS = ("T8001", "T8002", "T8010", "T8030", "T8021", "T8025")
"""Serial prefixes the app sends commands to under the static key while it holds no
session key; every other model gets them in clear."""
AES_SESSION_KEY_LEN = 16
"""Length of the RSA handshake's session key: 16 ASCII characters, an AES-128 key."""
FRAME_PLAIN = 0
"""Subheader byte 3 (encryption type) of a frame whose payload is not encrypted."""
FRAME_STATIC_ECB = 1
"""Encryption type of an AES-128-ECB frame under the static key."""
FRAME_SESSION_ECB = 2
"""Encryption type of an AES-128-ECB frame under the RSA handshake's session key (the
static key before it)."""


def frame_encryption(subheader: bytes) -> int | None:
    """A frame's encryption type (subheader byte 3), or None when the subheader has none."""
    return subheader[3] if len(subheader) > 3 else None


@dataclass(frozen=True, slots=True)
class ConnInit:
    """A station's CONN_INIT (0x044C) reply, decrypted as the eufy app does.

    ``version`` is subheader byte 0: :data:`CONN_INIT_ECC_VERSION` selects the ECIES
    handshake, any other the RSA one. ``body`` is what follows the cipher id.
    """

    version: int
    cipher_id: int
    body: bytes

    @property
    def rsa(self) -> bool:
        """Whether this reply carries the RSA handshake (an AES-128-ECB session)."""
        return self.version != CONN_INIT_ECC_VERSION


def parse_conn_init(payload: bytes, subheader: bytes, static_key: bytes) -> ConnInit:
    """The version, cipher id and key material of a CONN_INIT reply.

    Encryption type 0 (subheader byte 3) is clear; any other is AES-128-ECB under the
    static key over whole blocks, the payload zero-filled to the last one. The reply is read
    at any length, as the eufy app reads it. Raises :class:`UnsupportedConnInitError` for a
    payload without a whole cipher id, :class:`HandshakeError` for one that does not decrypt.
    """
    if len(subheader) < 4:
        raise HandshakeError("CONN_INIT reply without a subheader")
    encryption = subheader[3]
    if len(payload) < 4:
        raise UnsupportedConnInitError(
            f"CONN_INIT reply of {len(payload)} bytes holds no cipher id",
            length=len(payload),
            version=subheader[0],
            encryption=encryption,
        )
    if encryption == FRAME_PLAIN:
        plain = payload
    else:
        try:
            plain = ecb_decrypt(static_key, payload + bytes(-len(payload) % 16))
        except ProtocolError as exc:
            raise HandshakeError(f"CONN_INIT ECB decrypt failed: {exc}") from exc
    return ConnInit(subheader[0], struct.unpack_from("<I", plain, 0)[0], plain[4:])


def session_key_from_conn_init(conn_init: ConnInit, ecc_private_key_hex: str) -> bytes:
    """The 32-byte GCM session key of an ECIES CONN_INIT, unwrapped with the
    ``ecc_private_key`` of the cipher it names.

    The blob is the first :data:`CONN_INIT_ECIES_LEN` bytes of the body. The key is used
    as-is: a HomeBase 3 sends printable bytes, other stations need not.
    Any failure raises :class:`HandshakeError` (the usual cause is a cipher key that no
    longer matches the station).
    """
    try:
        key = ecies_decrypt(conn_init.body, ecc_private_key_hex, blob_len=CONN_INIT_ECIES_LEN)
    except ProtocolError as exc:
        raise HandshakeError(f"CONN_INIT ECIES unwrap failed: {exc}") from exc
    if len(key) != SESSION_KEY_LEN:
        raise HandshakeError(
            f"CONN_INIT unwrapped a {len(key)}-byte key, expected {SESSION_KEY_LEN}"
        )
    return key


def conn_init_tag_matches(conn_init: ConnInit, ecc_private_key_hex: str) -> bool:
    """Whether ``ecc_private_key_hex`` passes the HMAC tag check of an ECIES CONN_INIT's
    key blob (its first :data:`CONN_INIT_ECIES_LEN` bytes): False means the station
    wrapped its session key to another key.

    Raises :class:`ProtocolError` when the key or the blob's ephemeral public key does not
    parse, or the body is shorter than the blob.
    """
    if len(conn_init.body) < CONN_INIT_ECIES_LEN:
        raise ProtocolError("CONN_INIT body shorter than its ECIES key blob")
    _aes, hmac_key = _ecies_keys(conn_init.body, ecc_private_key_hex)
    return _tag_matches(hmac_key, conn_init.body, CONN_INIT_ECIES_LEN)


def opens_conn_init(conn_init: ConnInit, ecc_private_key_hex: str) -> bool:
    """:func:`conn_init_tag_matches`, False also where that raises (nothing to compare)."""
    try:
        return conn_init_tag_matches(conn_init, ecc_private_key_hex)
    except ProtocolError:
        return False


def load_rsa_private_key(text: str) -> rsa.RSAPrivateKey:
    """An RSA private key from the cloud's ``private_key``: base64 DER, with or without
    PEM armour and line breaks (the app strips both and reads PKCS#8).

    Raises :class:`CipherUnusableError` when the bytes do not parse as an RSA key: the
    cloud serves them unchanged on every fetch (it lowercases the base64 on some
    accounts, which is unrecoverable), so re-fetching cannot cure it.
    """
    body = "".join(
        line.strip() for line in text.splitlines() if line.strip() and "-----" not in line
    )
    try:
        der = base64.b64decode(body, validate=True)
        key = serialization.load_der_private_key(der, password=None)
    except (ValueError, TypeError, binascii.Error) as exc:
        raise CipherUnusableError(
            f"the cipher's RSA private key does not parse: {exc}", reason="rsa_unparsable"
        ) from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CipherUnusableError("the cipher's private key is not an RSA key", reason="not_rsa")
    return key


def aes_key_from_conn_init(conn_init: ConnInit, rsa_private_key: str) -> bytes:
    """The 16-byte AES-128 session key of an RSA CONN_INIT.

    RSA PKCS#1 v1.5 over the :data:`CONN_INIT_RSA_BLOB_LEN` bytes after the cipher id,
    with the cipher's RSA ``private_key``; the key is the first 16 characters of the
    plaintext, up to its first NUL. Any failure raises
    :class:`HandshakeError`, a wrong key included.
    """
    blob = conn_init.body[:CONN_INIT_RSA_BLOB_LEN]
    if len(blob) != CONN_INIT_RSA_BLOB_LEN:
        raise HandshakeError(f"RSA CONN_INIT carries {len(blob)} key bytes, not 128")
    key = load_rsa_private_key(rsa_private_key)
    try:
        plain = key.decrypt(blob, padding.PKCS1v15())
    except ValueError as exc:
        raise HandshakeError(f"CONN_INIT RSA decrypt failed: {exc}") from exc
    session = plain.split(b"\x00", 1)[0][:AES_SESSION_KEY_LEN]
    # A wrong key decrypts to noise rather than failing (PKCS#1 implicit rejection);
    # the station's key is 16 printable characters.
    if len(session) != AES_SESSION_KEY_LEN or not all(32 <= b < 127 for b in session):
        raise HandshakeError("CONN_INIT RSA plaintext holds no 16-character key")
    return session
