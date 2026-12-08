"""The CONN_INIT reply in every length and form: a short RSA reply runs the session under
the static key, a form that cannot carry a key fails typed at once, an oversized one is
refused with its shape logged, and every reply's shape reaches the stats."""

from __future__ import annotations

import logging
import struct
import time
from collections.abc import AsyncIterator

import pytest
from cryptography.hazmat.primitives.asymmetric import padding

import eufy_home_security.p2p.session as session_module
from eufy_home_security.exceptions import (
    HandshakeError,
    StationUnreachableError,
    UnsupportedConnInitError,
    UnsupportedError,
)
from eufy_home_security.p2p.crypto import (
    CONN_INIT_ECC_VERSION,
    CONN_INIT_RSA_BLOB_LEN,
    FRAME_PLAIN,
    FRAME_STATIC_ECB,
    ecb_encrypt,
    ecies_encrypt,
)
from eufy_home_security.p2p.did import static_key
from eufy_home_security.p2p.session import (
    CommandOutcome,
    MemoryKeyRefreshLatch,
    P2PCredentials,
    StationSession,
)
from eufy_home_security.p2p.session.stats import ConnInitShape
from eufy_home_security.testing import SYNTHETIC, FakeStation
from tests.p2p.test_session import DOORBELL_SN, RsaProvider, make_rsa_session

CIPHER = 40


def _cipher(cipher_id: int = CIPHER) -> bytes:
    return struct.pack("<I", cipher_id)


@pytest.fixture
async def station() -> AsyncIterator[FakeStation]:
    fake = FakeStation()
    await fake.start()
    yield fake
    fake.stop()


@pytest.fixture
def short_handshake(monkeypatch: pytest.MonkeyPatch) -> None:
    """A handshake wait short enough that a test waiting it out stays fast."""
    monkeypatch.setattr(session_module, "HANDSHAKE_TIMEOUT", 0.6)


def _records(caplog: pytest.LogCaptureFixture, text: str) -> list[logging.LogRecord]:
    return [r for r in caplog.records if text in r.getMessage()]


@pytest.mark.parametrize(
    ("body_len", "encryption"),
    [
        (0, FRAME_PLAIN),
        (32, FRAME_PLAIN),
        (CONN_INIT_RSA_BLOB_LEN - 1, FRAME_PLAIN),
        (0, FRAME_STATIC_ECB),
        (32, FRAME_STATIC_ECB),
    ],
    ids=["clear-0", "clear-32", "clear-127", "ecb-0", "ecb-32"],
)
@pytest.mark.parametrize(
    "model",
    [(DOORBELL_SN, FRAME_PLAIN), (SYNTHETIC.station_sn, FRAME_STATIC_ECB)],
    ids=["other-model", "static-key-model"],
)
@pytest.mark.usefixtures("short_handshake")
async def test_an_rsa_reply_without_a_full_key_block_runs_under_the_static_key(
    station: FakeStation,
    caplog: pytest.LogCaptureFixture,
    body_len: int,
    encryption: int,
    model: tuple[str, int],
) -> None:
    """A version-1 reply whose bytes after the cipher id are fewer than one RSA block (a
    T8506 sends 36 bytes in clear) carries no session key: as in the eufy app the
    session runs under the static key at once, the cipher's credentials loaded with
    keys optional and never re-fetched, and commands go out as the model's static-key
    fallback says."""
    caplog.set_level(logging.DEBUG, logger=session_module.__name__)
    serial, sent = model
    station.serial = serial
    station.static_key = static_key(serial, station.did)
    station.static_key_session = True
    station.cipher_id = CIPHER
    station.conn_init_encryption = encryption
    station.answer_encryption = FRAME_STATIC_ECB
    station.reply_to_settings = True
    filler = bytes(range(0x41, 0x41 + body_len)) if body_len <= 64 else bytes([0x5A]) * body_len
    payload = _cipher() + filler
    if encryption != FRAME_PLAIN:
        payload = ecb_encrypt(station.static_key, payload + bytes(-len(payload) % 16))
    station.conn_init_payload = payload
    provider = RsaProvider(station)
    latch = MemoryKeyRefreshLatch()
    session = StationSession(
        serial, provider, host="127.0.0.1", port=station.discovery_port, key_refresh=latch
    )
    station.conn_init_version = 1
    try:
        started = time.monotonic()
        await session.async_connect()
        elapsed = time.monotonic() - started
        assert session.static_key_session
        outcome = await session.async_send_command(
            1277, channel=0, payload={"night_sion": 1, "channel": 0}
        )
        stats = session.stats()
    finally:
        await session.async_close()
    assert elapsed < session_module.HANDSHAKE_TIMEOUT
    assert outcome is CommandOutcome.APPLIED
    assert station.client_encryptions == {sent}
    assert (station.conn_inits, stats.handshake_failures) == (1, 0)
    assert provider.calls == [False]
    assert provider.options == [{"keys_optional": True}]
    assert latch.retry_blocked_for() == 0.0
    assert (stats.cipher_id, stats.conn_init_version) == (CIPHER, 1)
    assert stats.conn_init_reply == ConnInitShape(
        length=len(payload),
        version=1,
        encryption=encryption,
        cipher_id=CIPHER if encryption == FRAME_PLAIN else None,
    )
    shape = f"CONN_INIT reply ({len(payload)} bytes, version 1, encryption {encryption})"
    assert _records(caplog, shape)
    infos = _records(caplog, "holds no RSA key block")
    assert [r.levelno for r in infos] == [logging.INFO]
    assert f"({len(payload)} bytes)" in infos[0].getMessage()
    if body_len:
        assert filler.hex() not in caplog.text


async def test_an_ecb_reply_short_of_a_key_block_as_received_runs_under_the_static_key(
    station: FakeStation,
) -> None:
    """An ECB reply is judged by the bytes received: 130 bytes hold 126 after the cipher
    id, no RSA block, although its zero-filled last block decrypts to 140. As in the eufy
    app the session runs under the static key: no RSA unwrap, no re-fetch, no stale-key
    latch."""
    station.static_key_session = True
    station.cipher_id = CIPHER
    station.conn_init_encryption = FRAME_STATIC_ECB
    plain = _cipher() + bytes([0x5A]) * (CONN_INIT_RSA_BLOB_LEN - 2)
    payload = ecb_encrypt(station.static_key, plain + bytes(-len(plain) % 16))[: len(plain)]
    assert len(payload) == 130
    station.conn_init_payload = payload
    provider = RsaProvider(station)
    latch = MemoryKeyRefreshLatch()
    session = make_rsa_session(station, provider, key_refresh=latch)
    try:
        await session.async_connect()
        assert session.static_key_session
        stats = session.stats()
    finally:
        await session.async_close()
    assert provider.calls == [False]
    assert provider.options == [{"keys_optional": True}]
    assert latch.retry_blocked_for() == 0.0
    assert stats.handshake_failures == 0


async def test_a_repeated_short_rsa_reply_is_reported_once_at_info(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """Each reconnect to a station sending the same short reply takes the static key
    again; the INFO line comes once, the later ones at DEBUG."""
    caplog.set_level(logging.DEBUG, logger=session_module.__name__)
    station.static_key_session = True
    station.cipher_id = CIPHER
    station.conn_init_payload = _cipher() + bytes(32)
    session = make_rsa_session(station)
    try:
        for _ in range(2):
            await session.async_connect()
            assert session.static_key_session
            session._teardown("test reconnect")
    finally:
        await session.async_close()
    levels = [r.levelno for r in _records(caplog, "holds no RSA key block")]
    assert levels == [logging.INFO, logging.DEBUG]


async def test_an_rsa_reply_with_exactly_one_key_block_unwraps_the_key(
    station: FakeStation,
) -> None:
    """Exactly 128 bytes after the cipher id are a whole RSA block: the key is unwrapped
    (no static-key session)."""
    blob = station.rsa_cipher_key.public_key().encrypt(station.rsa_key, padding.PKCS1v15())
    assert len(blob) == CONN_INIT_RSA_BLOB_LEN
    station.conn_init_payload = _cipher(station.cipher_id) + blob
    session = make_rsa_session(station)
    try:
        await session.async_connect()
        assert session.rsa_session
        assert not session.static_key_session
    finally:
        await session.async_close()


async def test_an_ecies_reply_with_exactly_one_blob_unwraps_the_key(
    station: FakeStation,
) -> None:
    """A version-8 reply holding exactly the 129-byte ECIES blob after the cipher id (here
    in clear) is unwrapped as usual."""
    blob = ecies_encrypt(station.session_key, station.ecc_private_key.public_key())
    station.conn_init_payload = _cipher(station.cipher_id) + blob
    station.conn_init_version = CONN_INIT_ECC_VERSION

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn, provider, host="127.0.0.1", port=station.discovery_port
    )
    try:
        await session.async_connect()
        assert session.connected
        assert not session.rsa_session
    finally:
        await session.async_close()


@pytest.mark.parametrize(
    ("version", "payload", "cipher_id"),
    [
        (CONN_INIT_ECC_VERSION, _cipher() + bytes(128), CIPHER),
        (CONN_INIT_ECC_VERSION, _cipher(), CIPHER),
        (1, b"\x28\x00\x00", None),
        (1, b"", None),
    ],
    ids=["ecies-one-byte-short", "ecies-no-blob", "rsa-no-cipher-id", "empty"],
)
async def test_a_reply_that_cannot_carry_a_key_fails_typed_at_once(
    station: FakeStation,
    short_handshake: None,
    version: int,
    payload: bytes,
    cipher_id: int | None,
) -> None:
    """A version-8 reply shorter than the ECIES blob, or a reply without a whole cipher id,
    raises :class:`UnsupportedConnInitError` at once: no credential load, no re-fetch, no
    stale-key latch, one handshake failure counted, its shape kept for the diagnostics."""
    station.conn_init_version = version
    station.conn_init_payload = payload
    calls: list[bool] = []

    async def provider(*, refresh: bool, cipher_id: int | None = None, **_: bool) -> P2PCredentials:
        calls.append(refresh)
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    latch = MemoryKeyRefreshLatch()
    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        key_refresh=latch,
    )
    try:
        started = time.monotonic()
        with pytest.raises(UnsupportedConnInitError) as caught:
            await session.async_connect()
        elapsed = time.monotonic() - started
        stats = session.stats()
        assert not session.connected
    finally:
        await session.async_close()
    err = caught.value
    assert isinstance(err, HandshakeError)
    assert isinstance(err, UnsupportedError)
    assert (err.length, err.version, err.encryption) == (len(payload), version, FRAME_PLAIN)
    assert f"{len(payload)} bytes" in str(err)
    assert elapsed < session_module.HANDSHAKE_TIMEOUT
    assert calls == []
    assert latch.retry_blocked_for() == 0.0
    assert (station.conn_inits, stats.handshake_failures) == (1, 1)
    assert stats.conn_init_reply == ConnInitShape(len(payload), version, FRAME_PLAIN, cipher_id)


async def test_an_oversized_reply_is_refused_with_its_shape_logged(
    station: FakeStation,
    short_handshake: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A reply longer than ``CONN_INIT_MAX_LEN`` is not taken: its shape (length,
    version, encryption, cipher id when clear; no payload bytes) is logged and kept, and
    the handshake waits out its timeout as before."""
    caplog.set_level(logging.DEBUG, logger=session_module.__name__)
    monkeypatch.setattr(session_module, "CONN_INIT_MAX_LEN", 200)
    filler = bytes([0x5A]) * 197
    station.conn_init_payload = _cipher() + filler
    session = make_rsa_session(station)
    try:
        with pytest.raises(StationUnreachableError):
            await session.async_connect()
        stats = session.stats()
    finally:
        await session.async_close()
    assert stats.conn_init_reply == ConnInitShape(201, 1, FRAME_PLAIN, CIPHER)
    refused = _records(caplog, "CONN_INIT reply refused")
    assert len(refused) == 1
    line = refused[0].getMessage()
    assert all(t in line for t in ("201 bytes", "version 1", "encryption 0", "cipher 40", "200"))
    assert filler.hex() not in caplog.text
    assert stats.handshake_failures == 1


async def test_a_reply_of_the_largest_length_is_taken(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``CONN_INIT_MAX_LEN`` bytes are still taken (here a reply naming no cipher)."""
    monkeypatch.setattr(session_module, "CONN_INIT_MAX_LEN", 200)
    station.static_key_session = True
    station.cipher_id = 0
    station.conn_init_payload = _cipher(0) + bytes(196)
    session = make_rsa_session(station)
    try:
        await session.async_connect()
        assert session.static_key_session
        assert session.stats().conn_init_reply == ConnInitShape(200, 1, FRAME_PLAIN, 0)
    finally:
        await session.async_close()


def test_no_reply_leaves_no_shape() -> None:
    """Before any CONN_INIT reply the stats hold no shape."""
    session = StationSession(SYNTHETIC.station_sn, RsaProvider(FakeStation()))
    assert session.stats().conn_init_reply is None
