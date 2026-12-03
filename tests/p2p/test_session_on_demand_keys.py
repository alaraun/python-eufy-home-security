"""An on-demand station's key failure: recorded and reported like a held station's, while a
station that is asleep or out of reach stays silent."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Any

import pytest

import eufy_home_security.p2p.session as session_module
from eufy_home_security.events import ConnectionChanged, DisconnectCause, Event
from eufy_home_security.exceptions import (
    CipherKeyMissingError,
    CipherUnavailableError,
    CipherUnusableError,
    CloudError,
    EmptyResponseError,
    EufySecurityError,
    HandshakeError,
    KeyRejectedError,
    RefreshCooldownError,
    StationUnreachableError,
)
from eufy_home_security.p2p.session import (
    CredentialProvider,
    MemoryKeyRefreshLatch,
    P2PCredentials,
    StationSession,
)
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import FakeStation
from tests.p2p.test_session import Provider


@pytest.fixture
async def station() -> AsyncIterator[FakeStation]:
    fake = FakeStation()
    await fake.start()
    yield fake
    fake.stop()


def _session(
    station: FakeStation, provider: CredentialProvider, *, on_demand: bool = True, **kwargs: Any
) -> tuple[StationSession, list[Event]]:
    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        on_demand=on_demand,
        key_refresh=MemoryKeyRefreshLatch(),
        **kwargs,
    )
    events: list[Event] = []
    session.subscribe(events.append)
    return session, events


def _changes(events: list[Event]) -> list[tuple[bool, DisconnectCause | None]]:
    return [(e.connected, e.cause) for e in events if isinstance(e, ConnectionChanged)]


def _wrong_keys(station: FakeStation) -> Provider:
    """Hands out a key the station rejects, re-fetched or not."""
    provider = Provider(station, stale_key=FakeStation().ecc_private_key_hex)
    provider.station = FakeStation()
    return provider


async def _no_ecc_key(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
    return P2PCredentials(SYNTHETIC.account_id, "user", "")


def _raising(error: EufySecurityError) -> CredentialProvider:
    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        raise error

    return provider


def _unavailable() -> CipherUnavailableError:
    return CipherUnavailableError(
        "no key", cipher_id=7, owner_source="member.admin_user_id", retry_after=60.0
    )


def _key_missing() -> CipherKeyMissingError:
    return CipherKeyMissingError("no key in the record", cipher_id=7, retry_after=60.0)


class _CloudKeyOutage:
    """Raises ``error`` on every fetch while ``failing``, then serves the station's key."""

    def __init__(self, station: FakeStation, error: EufySecurityError) -> None:
        self.inner = Provider(station)
        self.error = error
        self.failing = True

    async def __call__(self, *, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        if self.failing:
            raise self.error
        return await self.inner(refresh=refresh, cipher_id=cipher_id)


def _cooldown_on_refetch(station: FakeStation) -> CredentialProvider:
    """Hands out a key the station rejects; its re-fetch is refused by the cooldown."""
    wrong = _wrong_keys(station)

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        if refresh:
            raise RefreshCooldownError("refused", retry_after=60.0)
        return await wrong(refresh=refresh, cipher_id=cipher_id)

    return provider


async def test_a_rejected_key_is_recorded_and_reported_once_per_outage(
    station: FakeStation,
) -> None:
    session, events = _session(station, _wrong_keys(station))
    try:
        with pytest.raises(KeyRejectedError) as first:
            await session.async_connect()
        recorded = session.last_error
        with pytest.raises(KeyRejectedError, match="already re-fetched") as second:
            await session.async_connect()  # latched: the same outage
    finally:
        await session.async_close()
    assert recorded is first.value
    assert session.last_error is second.value
    down = [e for e in events if isinstance(e, ConnectionChanged)]
    assert [(e.connected, e.cause, e.error) for e in down] == [
        (False, DisconnectCause.KEY_REJECTED, first.value)
    ]
    assert down[0].error is first.value


@pytest.mark.parametrize(
    ("provider", "error_type", "cause"),
    [
        pytest.param(_no_ecc_key, CipherUnusableError, DisconnectCause.KEY_UNUSABLE, id="unusable"),
        pytest.param(
            _raising(_unavailable()),
            CipherUnavailableError,
            DisconnectCause.CREDENTIALS_UNAVAILABLE,
            id="cipher-unavailable",
        ),
        pytest.param(
            _raising(_key_missing()),
            CipherKeyMissingError,
            DisconnectCause.CREDENTIALS_UNAVAILABLE,
            id="cipher-key-missing",
        ),
    ],
)
async def test_every_key_class_is_recorded_and_reported(
    station: FakeStation,
    provider: CredentialProvider,
    error_type: type[EufySecurityError],
    cause: DisconnectCause,
) -> None:
    session, events = _session(station, provider)
    try:
        with pytest.raises(error_type) as err:
            await session.async_connect()
        recorded = session.last_error
        with pytest.raises(error_type):
            await session.async_connect()
    finally:
        await session.async_close()
    assert recorded is err.value
    down = [e for e in events if isinstance(e, ConnectionChanged)]
    assert [(e.connected, e.cause) for e in down] == [(False, cause)]
    assert down[0].error is err.value


async def test_a_plain_handshake_error_counts_as_a_key_failure(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The handshake class itself, not only its two named subclasses."""
    error = HandshakeError("the re-fetched credentials are for another cipher too")

    async def failing() -> None:
        raise error

    session, events = _session(station, Provider(station))
    monkeypatch.setattr(session._link, "connect", failing)
    try:
        with pytest.raises(HandshakeError):
            await session.async_connect()
    finally:
        await session.async_close()
    assert session.last_error is error
    assert _changes(events) == [(False, DisconnectCause.KEY_REJECTED)]


async def test_a_cloud_problem_keeps_the_error_on_last_error_only(station: FakeStation) -> None:
    """On a client-built session the cloud error goes out as a CloudProblem: the event
    carries none, and ``last_error`` names the cipher for the consumer's repair."""
    error = _unavailable()
    session, events = _session(station, _raising(error), cloud_problems_reported=True)
    try:
        with pytest.raises(CipherUnavailableError):
            await session.async_connect()
    finally:
        await session.async_close()
    assert session.last_error is error
    down = [e for e in events if isinstance(e, ConnectionChanged)]
    assert [(e.cause, e.error) for e in down] == [(DisconnectCause.CREDENTIALS_UNAVAILABLE, None)]


@pytest.mark.parametrize(
    ("failure", "error_type"),
    [
        pytest.param("asleep", StationUnreachableError, id="asleep"),
        pytest.param(CloudError("the cloud did not answer"), CloudError, id="cloud-outage"),
        pytest.param(EmptyResponseError(0, "no data"), EmptyResponseError, id="empty-response"),
        pytest.param("cooldown", RefreshCooldownError, id="refresh-cooldown"),
    ],
)
async def test_a_failure_that_is_no_key_failure_stays_silent(
    station: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    failure: str | EufySecurityError,
    error_type: type[EufySecurityError],
) -> None:
    """A sleeping or unreachable camera is normal, and a cloud outage, an empty cloud answer
    that names no cipher and a re-fetch held back by the cooldown are no key problem."""
    monkeypatch.setattr(session_module, "DISCOVERY_ATTEMPTS", 1)
    monkeypatch.setattr(session_module, "DISCOVERY_TIMEOUT", 0.3)
    provider: CredentialProvider
    if isinstance(failure, EufySecurityError):
        provider = _raising(failure)
    elif failure == "cooldown":
        provider = _cooldown_on_refetch(station)
    else:
        station.ignore_searches = 10**6  # never answers discovery
        provider = Provider(station)
    session, events = _session(station, provider)
    try:
        with pytest.raises(EufySecurityError) as err:
            await session.async_connect()
    finally:
        await session.async_close()
    assert type(err.value) is error_type
    assert session.last_error is None
    assert _changes(events) == []


async def test_the_next_handshake_ends_the_outage_and_a_new_one_is_reported(
    station: FakeStation,
) -> None:
    """The handshake that takes the key clears the failure and announces the session (an
    on-demand station's state read may never come), so the next failure is reported."""
    provider = _wrong_keys(station)
    session, events = _session(station, provider)
    try:
        with pytest.raises(KeyRejectedError):
            await session.async_connect()
        await session._p2p._key_refresh.async_accepted()  # the consumer's reset
        provider.station = station  # the re-fetched key is the right one
        await session.async_connect()
        recovered = (session.last_error, session.announced)
        session._teardown("idle", cause=DisconnectCause.IDLE)
        provider.station = FakeStation()  # rejected again: a new outage
        with pytest.raises(KeyRejectedError):
            await session.async_connect()
    finally:
        await session.async_close()
    assert recovered == (None, True)
    assert _changes(events) == [
        (False, DisconnectCause.KEY_REJECTED),
        (True, None),
        (False, DisconnectCause.IDLE),
        (False, DisconnectCause.KEY_REJECTED),
    ]


@pytest.mark.parametrize("error", [_unavailable(), _key_missing()], ids=["unavailable", "missing"])
async def test_the_next_handshake_ends_a_cloud_key_outage(
    station: FakeStation, error: EufySecurityError
) -> None:
    """A cipher the cloud held no key for clears and announces like a rejected key."""
    provider = _CloudKeyOutage(station, error)
    session, events = _session(station, provider)
    try:
        with pytest.raises(type(error)):
            await session.async_connect()
        failed = session.last_error
        provider.failing = False  # the cloud serves the key again
        await session.async_connect()
        recovered = (session.last_error, session.connected, session.announced)
    finally:
        await session.async_close()
    assert failed is error
    assert recovered == (None, True, True)
    assert _changes(events)[:2] == [
        (False, DisconnectCause.CREDENTIALS_UNAVAILABLE),
        (True, None),
    ]


async def test_a_close_during_the_recovering_handshake_announces_nothing(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The closed session is torn down before the key failure is cleared and announced."""
    provider = _CloudKeyOutage(station, _unavailable())
    session, events = _session(station, provider)
    with pytest.raises(CipherUnavailableError):
        await session.async_connect()
    failed = session.last_error
    provider.failing = False
    shaken, release = asyncio.Event(), asyncio.Event()
    handshake = session._link.connect

    async def held() -> None:
        await handshake()
        shaken.set()
        await release.wait()

    monkeypatch.setattr(session._link, "connect", held)
    task = asyncio.create_task(session.async_connect())
    try:
        async with asyncio.timeout(5):
            await shaken.wait()
        await session.async_close()
        closed_at = len(events)
    finally:
        release.set()
    with pytest.raises(StationUnreachableError, match="session closed"):
        async with asyncio.timeout(5):
            await task
    assert _changes(events[:closed_at]) == [(False, DisconnectCause.CREDENTIALS_UNAVAILABLE)]
    assert _changes(events[closed_at:]) == []
    assert session.last_error is failed


async def test_a_key_failure_after_close_is_not_reported(station: FakeStation) -> None:
    """A connect still fetching the key when the session closes reports nothing after it."""
    wrong = _wrong_keys(station)
    entered, release = asyncio.Event(), asyncio.Event()

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        if not refresh:
            entered.set()
            async with asyncio.timeout(5):
                await release.wait()
        return await wrong(refresh=refresh, cipher_id=cipher_id)

    session, events = _session(station, provider)
    task = asyncio.create_task(session.async_connect())
    try:
        async with asyncio.timeout(5):
            await entered.wait()
        await session.async_close()
        closed_at = len(events)
    finally:
        release.set()
    with pytest.raises(EufySecurityError):
        async with asyncio.timeout(10):
            await task
    assert closed_at == 0
    assert _changes(events) == []
    assert session.last_error is None


async def test_a_handshake_without_a_key_outage_announces_nothing(station: FakeStation) -> None:
    """The answered state read announces an on-demand session, not the handshake."""
    session, events = _session(station, Provider(station))
    try:
        await session.async_connect()
        assert (session.connected, session.announced) == (True, False)
    finally:
        await session.async_close()
    assert _changes(events) == []


async def test_a_held_stations_connect_leaves_reporting_to_its_supervisor(
    station: FakeStation,
) -> None:
    """A held station's start and supervisor report its failures; a bare connect does not."""
    session, events = _session(station, _wrong_keys(station), on_demand=False)
    try:
        with pytest.raises(KeyRejectedError):
            await session.async_connect()
    finally:
        await session.async_close()
    assert session.last_error is None
    assert _changes(events) == []


@pytest.mark.parametrize("on_demand", [False, True])
async def test_a_handshake_clears_a_key_failure_but_not_another_error(
    station: FakeStation, on_demand: bool
) -> None:
    """The handshake proves the key, not that the station answers: an unreachable error
    waits for the answered read. A held station announces only after that read."""
    session, events = _session(station, Provider(station), on_demand=on_demand)
    try:
        unreachable = StationUnreachableError("the station did not answer")
        session._report_failure(unreachable)
        await session.async_connect()
        kept = session.last_error
        session._teardown("reconnect")
        session._report_failure(KeyRejectedError("rejected"))
        await session.async_connect()
        cleared = session.last_error
        announced = session.announced
    finally:
        await session.async_close()
    assert kept is unreachable
    assert cleared is None
    assert announced is on_demand
    expected: list[tuple[bool, DisconnectCause | None]] = [
        (False, DisconnectCause.UNREACHABLE),
        (False, DisconnectCause.KEY_REJECTED),
    ]
    if on_demand:
        expected.append((True, None))
    assert _changes(events)[: len(expected)] == expected
