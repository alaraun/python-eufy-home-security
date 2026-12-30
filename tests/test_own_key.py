"""A station that had a session key of its own and later connects without one: one warning."""

from __future__ import annotations

import asyncio
import logging
import struct
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any

import pytest

from eufy_home_security import storage as storage_module
from eufy_home_security._logging import redact_serial
from eufy_home_security.client import EufySecurity
from eufy_home_security.cloud import const
from eufy_home_security.exceptions import CommunicationError, RefreshCooldownError
from eufy_home_security.inclusion import Reach
from eufy_home_security.p2p import session as session_module
from eufy_home_security.p2p.crypto import CONN_INIT_ECC_VERSION
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.p2p.session import link as link_module
from eufy_home_security.p2p.session.keys import SessionKeys
from eufy_home_security.p2p.transport import PPPPTransport
from eufy_home_security.storage import (
    CACHE_VERSION,
    MemoryStore,
    SessionCache,
    async_forget_account,
)
from eufy_home_security.testing import (
    SYNTHETIC,
    FakeCloud,
    FakeStation,
    build_eufy_security,
    warm_store,
)

SERIAL = SYNTHETIC.station_sn


@pytest.fixture(autouse=True)
def quick_reconnects(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_module, "RECONNECT_BACKOFF", (0.05,))


@pytest.fixture
async def fake() -> AsyncIterator[FakeStation]:
    station = FakeStation()
    await station.start()
    yield station
    station.stop()


def gcm(fake: FakeStation) -> None:
    """The station answers with a GCM session key."""
    fake.conn_init_version = CONN_INIT_ECC_VERSION
    fake.static_key_session, fake.conn_init_payload = False, None
    fake.cipher_id = const.CIPHER_ID_P2P


def rsa(fake: FakeStation) -> None:
    """The station answers with an RSA session key of its own."""
    gcm(fake)
    fake.conn_init_version = 1


def wrapped_static_key(fake: FakeStation) -> None:
    rsa(fake)
    fake.static_key_session = True


def no_cipher(fake: FakeStation) -> None:
    wrapped_static_key(fake)
    fake.cipher_id = 0


def short_block(fake: FakeStation) -> None:
    wrapped_static_key(fake)
    fake.conn_init_payload = struct.pack("<I", fake.cipher_id) + bytes(32)


def not_served(fake: FakeStation) -> None:
    """A cipher the cloud below holds no key of."""
    wrapped_static_key(fake)
    fake.cipher_id = 1


def cloud_of(fake: FakeStation, *, rsa_key: bool = True) -> FakeCloud:
    cloud = FakeCloud.for_stations(fake)
    cloud.cipher_ids_held = {const.CIPHER_ID_P2P}
    if rsa_key:
        cloud.rsa_cipher_keys = {fake.serial: fake.rsa_private_key_pem}
    return cloud


@asynccontextmanager
async def running(
    fake: FakeStation, cloud: FakeCloud, store: MemoryStore
) -> AsyncIterator[tuple[EufySecurity, StationSession]]:
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=store,
        cloud=cloud,
        stations={fake.serial: fake},
        include={fake.serial: Reach.LOCAL},
    )
    try:
        await eufy.async_discover()
        await eufy.async_start(push=False)
        session = eufy.stations[fake.serial].session
        await announced(session)
        yield eufy, session
    finally:
        await eufy.async_close()


async def announced(session: StationSession) -> None:
    async with asyncio.timeout(10):
        while not session.announced:
            await asyncio.sleep(0.01)


async def reconnect(session: StationSession) -> None:
    session._teardown("test reconnect")
    await announced(session)


def warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if r.levelno == logging.WARNING and "key of its own" in r.getMessage()
    ]


def marker(store: MemoryStore) -> object:
    assert store.data is not None
    return store.data["stations"][SERIAL].get("had_own_key")


@pytest.mark.parametrize(
    ("own", "drop"),
    [
        (gcm, wrapped_static_key),
        (gcm, no_cipher),
        (gcm, short_block),
        (gcm, not_served),
        (rsa, no_cipher),
    ],
)
async def test_a_station_that_lost_its_own_key_is_warned_about_once(
    fake: FakeStation,
    caplog: pytest.LogCaptureFixture,
    own: Callable[[FakeStation], None],
    drop: Callable[[FakeStation], None],
) -> None:
    """One warning over the reconnects of a run, one more after an own key in between and
    one more after a restart on the same store."""
    cloud = cloud_of(fake)
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    own(fake)
    async with running(fake, cloud, store) as (_, session):
        assert (session.own_key, session.stats().own_key_lost) == (True, False)
        drop(fake)
        for _ in range(2):
            await reconnect(session)
            assert (session.own_key, session.stats().own_key_lost) == (False, True)
            assert len(warnings(caplog)) == 1
        own(fake)
        await reconnect(session)
        assert (session.own_key, session.stats().own_key_lost) == (True, False)
        drop(fake)
        await reconnect(session)
        assert len(warnings(caplog)) == 2
    assert marker(store) is True
    async with running(fake, cloud, store) as (_, session):
        await reconnect(session)
        assert session.stats().own_key_lost
    lines = warnings(caplog)
    assert len(lines) == 3
    assert all(line.startswith(f"{redact_serial(SERIAL)}: ") for line in lines)
    assert SERIAL not in "".join(lines)


async def test_a_station_that_never_had_its_own_key_is_not_warned_about(
    fake: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    cloud = cloud_of(fake)
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    no_cipher(fake)
    for _ in range(2):
        async with running(fake, cloud, store) as (_, session):
            await reconnect(session)
            assert (session.own_key, session.stats().own_key_lost) == (False, False)
    assert warnings(caplog) == []
    assert marker(store) is None


async def test_a_change_to_an_rsa_key_of_its_own_is_no_loss(
    fake: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    cloud = cloud_of(fake)
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    async with running(fake, cloud, store) as (_, session):
        rsa(fake)
        await reconnect(session)
        assert session.rsa_session
        assert (session.own_key, session.stats().own_key_lost) == (True, False)
    assert warnings(caplog) == []


async def test_a_cloud_that_gave_no_answer_is_no_lost_key(
    fake: FakeStation, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The fetch of the missing RSA key fails and its cooldown refuses the next one: the
    session runs under the static key and nothing is warned, also not while the link skips
    the re-fetch. Once the cloud answers that it has none, the warning comes."""
    cloud = cloud_of(fake, rsa_key=False)
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    async with running(fake, cloud, store) as (_, session):
        # The owner's device list, then the cipher itself.
        cloud.call_errors = [CommunicationError("no route"), CommunicationError("no route")]
        wrapped_static_key(fake)
        for _ in range(2):
            await reconnect(session)
            assert session.static_key_session
            assert (session.own_key, session.stats().own_key_lost) == (None, False)
        assert cloud.call_errors == []
        assert warnings(caplog) == []
        asked = len(cloud.cipher_ids_requested)
        monkeypatch.setattr(const, "FORCED_REFRESH_COOLDOWN", 0.0)
        monkeypatch.setattr(link_module, "FORCED_REFRESH_COOLDOWN", 0.0)
        await reconnect(session)
        assert len(cloud.cipher_ids_requested) == asked + 1
        assert (session.own_key, session.stats().own_key_lost) == (False, True)
        assert len(warnings(caplog)) == 1


async def test_a_refused_refetch_counts_for_its_own_connect_only(fake: FakeStation) -> None:
    """After a connect whose re-fetch the cooldown refused: one that names no cipher has no
    key to ask for, and one whose held key is rejected and re-fetched as none was answered."""
    held: str | None = None
    refused = True

    async def provider(
        *, refresh: bool, cipher_id: int | None = None, keys_optional: bool = False
    ) -> P2PCredentials:
        if refresh and refused:
            raise RefreshCooldownError("cipher refresh on cooldown", retry_after=60.0)
        return P2PCredentials(
            SYNTHETIC.account_id, "user", "", rsa_private_key=None if refresh else held
        )

    rsa(fake)
    session = StationSession(SERIAL, provider, host="127.0.0.1", port=fake.discovery_port)
    try:
        await session.async_connect()
        assert (session.static_key_session, session.own_key) == (True, None)
        session._teardown("test reconnect")
        assert (session.connected, session.own_key) == (False, None)
        no_cipher(fake)  # nothing to ask the cloud for
        await session.async_connect()
        assert (session.static_key_session, session.own_key) == (True, False)
        session._teardown("test reconnect")
        rsa(fake)
        held, refused = FakeStation().rsa_private_key_pem, False  # unwraps noise
        await session.async_connect()
        assert (session.static_key_session, session.own_key) == (True, False)
    finally:
        await session.async_close()


async def test_the_warning_changes_nothing_that_is_sent(
    fake: FakeStation, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same start and command with and without the marker: the same frames to the
    station, byte for byte, and the same cloud requests."""
    sent: list[tuple[int, bytes]] = []
    send_drw = PPPPTransport.send_drw

    def recording(transport: PPPPTransport, channel: int, data: bytes, **kwargs: Any) -> int:
        sent.append((channel, data))
        return send_drw(transport, channel, data, **kwargs)

    monkeypatch.setattr(PPPPTransport, "send_drw", recording)
    clock = SimpleNamespace(monotonic=time.monotonic, time=lambda: 1_700_000_000.0)
    monkeypatch.setattr(session_module, "time", clock)  # a command names its time
    no_cipher(fake)
    fake.reply_to_settings = True
    runs = []
    for had in (False, True):
        cloud = cloud_of(fake)
        store = warm_store(email=SYNTHETIC.email, cloud=cloud)
        assert store.data is not None
        if had:
            store.data["stations"][SERIAL]["had_own_key"] = True
        sent.clear()
        async with running(fake, cloud, store) as (_, session):
            await session.async_send_command(
                1277, channel=0, payload={"night_sion": 1, "channel": 0}
            )
            assert session.stats().own_key_lost is had
            runs.append((list(sent), list(cloud.calls)))
        assert len(warnings(caplog)) == had
    assert runs[0] == runs[1]
    assert len(runs[0][0]) >= 3  # the handshake, the parameter read, the command


async def test_the_marker_is_saved_only_when_it_is_news(
    fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    cloud = cloud_of(fake)
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    async with running(fake, cloud, store) as (eufy, session):
        saves: list[None] = []
        monkeypatch.setattr(eufy.cache, "schedule_save", lambda: saves.append(None))
        await reconnect(session)
        assert saves == []
        del eufy.cache.station(SERIAL)["had_own_key"]
        await reconnect(session)
        assert len(saves) == 1


def test_no_link_and_a_link_without_p2p_keys_say_nothing() -> None:
    """The keys of a WebRTC link are never set, as those of a P2P session without a link."""
    assert SessionKeys(SERIAL).own_key is None


@pytest.mark.parametrize("stored", [None, 1, "true", [True]])
async def test_only_a_stored_true_counts(stored: object) -> None:
    store = MemoryStore(
        {
            "version": CACHE_VERSION,
            "account": SYNTHETIC.email,
            "stations": {SERIAL: {"cipher_id": 40, "had_own_key": stored}},
        }
    )
    cache = SessionCache(store, SYNTHETIC.email)
    await cache.async_load()
    assert cache.had_own_key(SERIAL) is False
    assert cache.note_own_key(SERIAL)
    assert not cache.note_own_key(SERIAL)
    assert cache.had_own_key(SERIAL) is True


@pytest.mark.parametrize("gone", ["forgotten", "layout", "account"])
async def test_the_marker_goes_with_the_station_keys(
    monkeypatch: pytest.MonkeyPatch, gone: str
) -> None:
    store = MemoryStore()
    cache = SessionCache(store, SYNTHETIC.email)
    await cache.async_load()
    cache.note_own_key(SERIAL)
    await cache.async_save()
    if gone == "forgotten":
        await async_forget_account(store)
    elif gone == "layout":
        monkeypatch.setattr(storage_module, "CACHE_VERSION", CACHE_VERSION + 1)
    later = SessionCache(store, "other@example.com" if gone == "account" else SYNTHETIC.email)
    await later.async_load()
    assert later.had_own_key(SERIAL) is False


async def test_a_new_owner_keeps_the_marker() -> None:
    """It tells about the station, not about who owns it."""
    cache = SessionCache(MemoryStore(), SYNTHETIC.email)
    await cache.async_load()
    cache.note_own_key(SERIAL)
    cache.set_station_account_id(SERIAL, "another owner")
    cache.drop_link_path(SERIAL)
    assert cache.had_own_key(SERIAL) is True
