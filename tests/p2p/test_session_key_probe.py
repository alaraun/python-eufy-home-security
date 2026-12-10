"""A rejected ECIES key: the session tries the other ECC keys the client holds against the
same CONN_INIT reply and reports which cipher id opens it, without using that key."""

from __future__ import annotations

import dataclasses
import logging
import struct
from collections.abc import AsyncIterator, Iterator, Sequence
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

import eufy_home_security.p2p.session.link as link_module
from eufy_home_security.events import ConnectionChanged, DisconnectCause, Event
from eufy_home_security.exceptions import KeyRejectedCause, KeyRejectedError
from eufy_home_security.p2p.crypto import (
    CONN_INIT_ECC_VERSION,
    CONN_INIT_ECIES_LEN,
    FRAME_STATIC_ECB,
    conn_init_tag_matches,
    ecb_encrypt,
)
from eufy_home_security.p2p.session import (
    MemoryKeyRefreshLatch,
    P2PCredentials,
    StationSession,
)
from eufy_home_security.p2p.session.stats import KeyProbe
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import FakeStation

NAMED = 42
"""The cipher the station names in its CONN_INIT."""
OTHER = 77
"""Another cipher id of the account, under which the station's own key is held."""
SPARE = 90


def _hex(key: ec.EllipticCurvePrivateKey) -> str:
    return f"{key.private_numbers().private_value:064x}"


def _new_key() -> str:
    return _hex(ec.generate_private_key(ec.SECP256R1()))


class _NamedKey:
    """Serves ``key`` for the named cipher on every fetch, refreshed or not."""

    def __init__(self, key: str) -> None:
        self.key = key
        self.calls: list[bool] = []

    async def __call__(self, *, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        self.calls.append(refresh)
        return P2PCredentials(SYNTHETIC.account_id, "user", self.key, cipher_id=NAMED)


class _Held:
    """The held-keys provider: the client's ECC keys by cipher id; counts its reads."""

    def __init__(self, keys: Sequence[tuple[int, str]]) -> None:
        self.keys = list(keys)
        self.reads = 0

    def __call__(self) -> list[tuple[int, str]]:
        self.reads += 1
        return list(self.keys)


@pytest.fixture
async def station() -> AsyncIterator[FakeStation]:
    fake = FakeStation(cipher_id=NAMED)
    await fake.start()
    yield fake
    fake.stop()


def _session(station: FakeStation, provider: Any, held: _Held | None) -> StationSession:
    return StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        key_refresh=MemoryKeyRefreshLatch(),
        held_keys=held,
    )


async def test_a_reply_wrapped_to_another_ids_key_names_that_id(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    named_key = _new_key()
    # The match comes before another key: the probe stops at it.
    held = _Held([(NAMED, named_key), (OTHER, station.ecc_private_key_hex), (SPARE, _new_key())])
    provider = _NamedKey(named_key)
    session = _session(station, provider, held)
    try:
        with pytest.raises(KeyRejectedError, match="re-fetched cipher key too") as err:
            await session.async_connect()
        assert not session.connected  # reported only: the session does not use that key
        assert err.value.cause is KeyRejectedCause.KEY_UNDER_OTHER_ID
        assert (err.value.cipher_id, err.value.matching_cipher_id) == (NAMED, OTHER)
        assert session.stats().key_probe == KeyProbe(
            cipher_id=NAMED, other_keys_tried=1, matching_cipher_id=OTHER
        )
        assert provider.calls == [False, True]  # no fetch beyond the one re-fetch
        assert held.reads == 1
        assert any(
            r.levelno == logging.DEBUG and f"cipher {OTHER} opens it" in r.getMessage()
            for r in caplog.records
        )

        # Latched: the next attempt fetches nothing and reports the same finding.
        with pytest.raises(KeyRejectedError, match="already re-fetched") as again:
            await session.async_connect()
        assert provider.calls == [False, True, False]
        assert again.value.cause is KeyRejectedCause.KEY_UNDER_OTHER_ID
        assert again.value.matching_cipher_id == OTHER
        assert held.reads == 2
    finally:
        await session.async_close()


async def test_no_held_key_opens_the_reply(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    named_key, spare = _new_key(), _new_key()
    held = _Held([(NAMED, named_key), (SPARE, spare)])
    provider = _NamedKey(named_key)
    session = _session(station, provider, held)
    try:
        with pytest.raises(KeyRejectedError) as err:
            await session.async_connect()
    finally:
        await session.async_close()
    assert err.value.cause is KeyRejectedCause.KEY_MISMATCH
    assert (err.value.cipher_id, err.value.matching_cipher_id) == (NAMED, None)
    assert err.value.other_keys_tried == 1
    assert session.stats().key_probe == KeyProbe(
        cipher_id=NAMED, other_keys_tried=1, matching_cipher_id=None
    )
    assert provider.calls == [False, True]
    assert any("none of 1 other held key opens it" in r.getMessage() for r in caplog.records)
    secrets = [named_key, spare, station.ecc_private_key_hex]
    logged = "\n".join(r.getMessage() for r in caplog.records)
    for secret in secrets:
        for form in (secret, secret.upper(), secret[:16], secret[-16:]):
            assert form not in logged


async def test_an_earlier_copy_of_the_named_cipher_has_its_own_cause(
    station: FakeStation,
) -> None:
    """Another station's cached copy of the named cipher holds the key the device still
    wraps to, while the re-fetch brings a new one."""
    refetched = _new_key()
    held = _Held([(NAMED, refetched), (NAMED, station.ecc_private_key_hex)])
    session = _session(station, _NamedKey(refetched), held)
    try:
        with pytest.raises(KeyRejectedError) as err:
            await session.async_connect()
    finally:
        await session.async_close()
    assert err.value.cause is KeyRejectedCause.EARLIER_KEY_COPY
    assert (err.value.cipher_id, err.value.matching_cipher_id) == (NAMED, NAMED)
    probe = session.stats().key_probe
    assert probe == KeyProbe(cipher_id=NAMED, other_keys_tried=1, matching_cipher_id=NAMED)
    assert probe.cause is KeyRejectedCause.EARLIER_KEY_COPY


def _chain(err: BaseException) -> Iterator[BaseException]:
    """``err`` and every exception reachable through ``__cause__`` / ``__context__``."""
    seen: list[BaseException] = []
    todo: list[BaseException | None] = [err]
    while todo:
        exc = todo.pop()
        if exc is None or any(exc is s for s in seen):
            continue
        seen.append(exc)
        todo += [exc.__cause__, exc.__context__]
    yield from seen


class _FirstWithoutEcc:
    """Serves the cipher's RSA key but no ECC key, then ``key`` on the forced re-fetch."""

    def __init__(self, key: str, rsa_key: str) -> None:
        self.key = key
        self.rsa_key = rsa_key

    async def __call__(self, *, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(
            SYNTHETIC.account_id,
            "user",
            self.key if refresh else "",
            cipher_id=NAMED,
            rsa_private_key=self.rsa_key,
        )


@pytest.mark.parametrize("first_fetch", ["named key", "no ECC key"])
async def test_no_key_in_the_error_chain_or_the_stats(
    station: FakeStation, first_fetch: str
) -> None:
    """The rejected reply is kept (public bytes, outside the stats); no key, nor a slice of
    one, nor the credentials, is reachable from the error, its chain or the stats: on the
    re-fetch and on the latched retry, also when the first fetch had no ECC key."""
    refetched, spare = _new_key(), _new_key()
    rsa_key = station.rsa_private_key_pem
    held = _Held([(NAMED, refetched), (SPARE, spare), (OTHER, station.ecc_private_key_hex)])
    provider = (
        _NamedKey(refetched) if first_fetch == "named key" else _FirstWithoutEcc(refetched, rsa_key)
    )
    session = _session(station, provider, held)
    try:
        with pytest.raises(KeyRejectedError) as err:
            await session.async_connect()
        with pytest.raises(KeyRejectedError, match="already re-fetched") as latched:
            await session.async_connect()
    finally:
        await session.async_close()
    reply = session.rejected_conn_init
    assert reply is not None
    assert reply.cipher_id == NAMED
    assert conn_init_tag_matches(reply, station.ecc_private_key_hex)
    stats = session.stats()
    assert reply.body.hex() not in repr(stats)
    rsa_body = "".join(line for line in rsa_key.splitlines() if "-----" not in line)
    forms = [rsa_body[:16], rsa_body[100:116], rsa_body[-16:]]
    for secret in (refetched, spare, station.ecc_private_key_hex):
        forms += [secret, secret.upper(), secret[:16], secret[-16:], secret[24:40]]
    for error in (err.value, latched.value):
        chain = list(_chain(error))
        assert len(chain) >= 2  # the tag failure or the missing key is in the chain
        texts = [str(error), repr(error), repr(stats), repr(dataclasses.asdict(stats))]
        texts += [repr(vars(exc)) for exc in chain]
        for exc in chain:
            assert not any(isinstance(v, P2PCredentials) for v in vars(exc).values())
        for form in forms:
            for text in texts:
                assert form not in text


async def test_the_rejected_reply_is_kept_after_a_later_successful_handshake(
    station: FakeStation,
) -> None:
    latch = MemoryKeyRefreshLatch()
    named_key = _new_key()
    provider = _NamedKey(named_key)
    held = _Held([(NAMED, named_key), (OTHER, station.ecc_private_key_hex)])
    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        key_refresh=latch,
        held_keys=held,
    )
    try:
        with pytest.raises(KeyRejectedError):
            await session.async_connect()
        reply, probe = session.rejected_conn_init, session.stats().key_probe
        assert reply is not None
        assert probe is not None
        provider.key = station.ecc_private_key_hex  # the cloud serves the station's key
        await latch.async_accepted()
        await session.async_connect()
        assert session.connected
        assert session.rejected_conn_init is reply
        assert session.stats().key_probe == probe
    finally:
        await session.async_close()


async def test_a_repeated_finding_is_logged_once(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    named_key = _new_key()
    held = _Held([(NAMED, named_key), (OTHER, station.ecc_private_key_hex)])
    session = _session(station, _NamedKey(named_key), held)
    try:
        for _ in range(2):  # the re-fetch, then the latched retry
            with pytest.raises(KeyRejectedError):
                await session.async_connect()
    finally:
        await session.async_close()
    assert held.reads == 2
    lines = [r for r in caplog.records if "fails the CONN_INIT tag check" in r.getMessage()]
    assert len(lines) == 1


async def test_a_changed_finding_is_logged_within_the_throttle_window(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    named_key = _new_key()
    held = _Held([(NAMED, named_key)])
    session = _session(station, _NamedKey(named_key), held)

    def lines() -> list[str]:
        return [
            r.getMessage()
            for r in caplog.records
            if "fails the CONN_INIT tag check" in r.getMessage()
        ]

    try:
        with pytest.raises(KeyRejectedError) as err:
            await session.async_connect()
        assert err.value.cause is KeyRejectedCause.KEY_MISMATCH
        held.keys.append((OTHER, station.ecc_private_key_hex))
        with pytest.raises(KeyRejectedError) as err:  # the latched retry: a new finding
            await session.async_connect()
        assert err.value.cause is KeyRejectedCause.KEY_UNDER_OTHER_ID
        assert len(lines()) == 2
        assert f"cipher {OTHER} opens it" in lines()[1]
        with pytest.raises(KeyRejectedError):  # the same finding again
            await session.async_connect()
    finally:
        await session.async_close()
    assert held.reads == 3
    assert len(lines()) == 2


async def test_another_key_finding_in_one_outage_is_reported_again() -> None:
    session = StationSession(
        SYNTHETIC.station_sn,
        _NamedKey(_new_key()),
        host="127.0.0.1",
        port=9,
        key_refresh=MemoryKeyRefreshLatch(),
    )
    events: list[Event] = []
    session.subscribe(events.append)

    def rejected(cause: KeyRejectedCause) -> KeyRejectedError:
        return KeyRejectedError("rejected", cause=cause, cipher_id=NAMED, other_keys_tried=1)

    mismatch = rejected(KeyRejectedCause.KEY_MISMATCH)
    other_id = rejected(KeyRejectedCause.KEY_UNDER_OTHER_ID)
    try:
        session._report_failure(mismatch)
        session._report_failure(rejected(KeyRejectedCause.KEY_MISMATCH))  # the same finding
        session._report_failure(other_id)
    finally:
        await session.async_close()
    changes = [e for e in events if isinstance(e, ConnectionChanged)]
    assert [e.cause for e in changes] == [DisconnectCause.KEY_REJECTED] * 2
    assert [e.error for e in changes] == [mismatch, other_id]


async def test_without_a_held_keys_provider_the_cause_is_still_typed(
    station: FakeStation,
) -> None:
    session = _session(station, _NamedKey(_new_key()), None)
    try:
        with pytest.raises(KeyRejectedError) as err:
            await session.async_connect()
    finally:
        await session.async_close()
    assert err.value.cause is KeyRejectedCause.KEY_MISMATCH
    assert err.value.other_keys_tried == 0
    assert session.stats().key_probe == KeyProbe(
        cipher_id=NAMED, other_keys_tried=0, matching_cipher_id=None
    )


async def test_the_probe_stops_at_its_limit(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(link_module, "KEY_PROBE_LIMIT", 2)
    named_key = _new_key()
    held = _Held(
        [(NAMED, named_key), (1, _new_key()), (2, _new_key()), (OTHER, station.ecc_private_key_hex)]
    )
    session = _session(station, _NamedKey(named_key), held)
    try:
        with pytest.raises(KeyRejectedError) as err:
            await session.async_connect()
    finally:
        await session.async_close()
    assert err.value.cause is KeyRejectedCause.KEY_MISMATCH
    assert err.value.other_keys_tried == 2


async def test_a_held_key_that_does_not_parse_is_skipped(station: FakeStation) -> None:
    named_key = _new_key()
    held = _Held(
        [
            (NAMED, named_key),
            (SPARE, "not hex"),
            (SPARE + 1, "-1"),
            (OTHER, station.ecc_private_key_hex),
        ]
    )
    session = _session(station, _NamedKey(named_key), held)
    try:
        with pytest.raises(KeyRejectedError) as err:
            await session.async_connect()
    finally:
        await session.async_close()
    assert err.value.matching_cipher_id == OTHER
    assert err.value.other_keys_tried == 3


async def test_the_rejected_key_held_under_another_id_is_not_tried_again(
    station: FakeStation,
) -> None:
    named_key = _new_key()
    held = _Held([(NAMED, named_key), (SPARE, "0x" + named_key.upper())])
    session = _session(station, _NamedKey(named_key), held)
    try:
        with pytest.raises(KeyRejectedError) as err:
            await session.async_connect()
    finally:
        await session.async_close()
    assert err.value.other_keys_tried == 0


async def test_the_probe_never_runs_when_the_named_key_works(station: FakeStation) -> None:
    held = _Held([(OTHER, _new_key())])
    stale = _NamedKey(_new_key())

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        if refresh:  # the re-fetch brings the station's key
            stale.key = station.ecc_private_key_hex
        return await stale(refresh=refresh, cipher_id=cipher_id)

    session = _session(station, provider, held)
    try:
        await session.async_connect()
        assert session.connected
    finally:
        await session.async_close()
    assert stale.calls == [False, True]
    assert held.reads == 0
    assert session.stats().key_probe is None


def _bad_point_reply(station: FakeStation) -> None:
    """A version-8 reply whose ECIES blob starts with no valid curve point."""
    blob = b"\x05" + bytes(CONN_INIT_ECIES_LEN - 1)
    station.conn_init_payload = ecb_encrypt(
        SYNTHETIC.static_key, struct.pack("<I", NAMED) + blob + bytes(11)
    )
    station.conn_init_version = CONN_INIT_ECC_VERSION
    station.conn_init_encryption = FRAME_STATIC_ECB


def _short_session_key(station: FakeStation) -> None:
    """A reply that passes the tag check but carries a 40-byte key."""
    station.session_key = bytes(range(40))


@pytest.mark.parametrize("shape", [_bad_point_reply, _short_session_key])
async def test_the_probe_never_runs_on_a_failure_other_than_the_tag(
    station: FakeStation, shape: Any
) -> None:
    shape(station)
    held = _Held([(OTHER, station.ecc_private_key_hex)])
    session = _session(station, _NamedKey(station.ecc_private_key_hex), held)
    try:
        with pytest.raises(KeyRejectedError) as err:
            await session.async_connect()
    finally:
        await session.async_close()
    assert err.value.cause is KeyRejectedCause.UNWRAP_FAILED
    assert (err.value.matching_cipher_id, err.value.other_keys_tried) == (None, None)
    assert held.reads == 0
    assert session.stats().key_probe is None


async def test_a_short_lived_session_checks_the_same_held_keys(station: FakeStation) -> None:
    held = _Held([])
    session = _session(station, _NamedKey(_new_key()), held)
    short = session._short_lived_session()
    try:
        with pytest.raises(KeyRejectedError):
            await short.async_connect()
    finally:
        await short.async_close()
        await session.async_close()
    assert held.reads == 1


def test_the_cause_defaults_to_unwrap_failed() -> None:
    err = KeyRejectedError("rejected")
    assert err.cause is KeyRejectedCause.UNWRAP_FAILED
    assert (err.cipher_id, err.matching_cipher_id, err.other_keys_tried) == (None, None, None)
