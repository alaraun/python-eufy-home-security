"""The opt-in key override: a station whose named cipher's key does not open its CONN_INIT
reply runs on the key of the same owner that does, once the consumer asked for it."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator, Coroutine, Iterator
from dataclasses import asdict, dataclass, field, replace
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

import eufy_home_security.p2p.session as session_module
from eufy_home_security import EufySecurity, KeyOverride, KeyOverrideError, KeyOverrideRefusal
from eufy_home_security.cloud import const
from eufy_home_security.events import ConnectionChanged, Event
from eufy_home_security.exceptions import (
    KeyRejectedCause,
    KeyRejectedError,
    NoCachedSessionError,
    RateLimitedError,
    StationUnreachableError,
    StorageError,
)
from eufy_home_security.p2p.crypto import CONN_INIT_ECC_VERSION
from eufy_home_security.p2p.key_override import StoredKeyOverride
from eufy_home_security.p2p.session.link import P2PLink
from eufy_home_security.storage import MemoryStore, SessionCache
from eufy_home_security.testing import SYNTHETIC, FakeCloud, build_eufy_security, warm_store
from eufy_home_security.testing.station import FakeStation

SN = SYNTHETIC.station_sn
NAMED = 42
USED = 77
OTHER_OWNER = "f" * 40
OVERRIDE = KeyOverride(named_cipher_id=NAMED, used_cipher_id=USED)
SWEEP = list(const.CIPHER_ID_SWEEP)


def _new_key() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    return f"{key.private_numbers().private_value:064x}"


@dataclass
class Rig:
    """One station whose key eufy files under :data:`USED` while it names :data:`NAMED`."""

    fake: FakeStation
    cloud: FakeCloud
    store: MemoryStore
    clients: list[EufySecurity] = field(default_factory=list)

    async def start(self) -> tuple[EufySecurity, Exception | None]:
        """A client on the store, started; the station's start error."""
        eufy = build_eufy_security(
            email=SYNTHETIC.email, store=self.store, cloud=self.cloud, stations={SN: self.fake}
        )
        self.clients.append(eufy)
        await eufy.async_discover()
        return eufy, (await eufy.async_start(push=False)).get(SN)

    async def enabled(self) -> EufySecurity:
        """A client whose station was rejected and connects through the override."""
        eufy, error = await self.start()
        assert isinstance(error, KeyRejectedError)
        assert await eufy.async_enable_key_override(SN) == OVERRIDE
        await _session(eufy).async_connect()
        return eufy

    async def reconnect(self, eufy: EufySecurity) -> None:
        """A new handshake of the client's session."""
        session = _session(eufy)
        session._teardown("test")
        await session.async_connect()

    def saved(self) -> Any:
        """The override entry of the stored document."""
        assert self.store.data is not None
        return self.store.data["stations"][SN].get("key_override")

    def ciphers(self) -> list[int]:
        """The cipher ids asked since the last call."""
        asked = list(self.cloud.cipher_ids_requested)
        self.cloud.cipher_ids_requested.clear()
        return asked


def _session(eufy: EufySecurity) -> Any:
    return eufy.stations[SN].session


async def _disk_full(_data: dict[str, Any]) -> None:
    raise StorageError("disk full")


async def _unsaved(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, call: Coroutine[Any, Any, Any], ends: str
) -> None:
    """Run ``call``, whose save fails (``ends`` "error") or is cancelled ("cancel")."""
    saving = asyncio.Event()

    async def save(data: dict[str, Any]) -> None:
        saving.set()
        if ends == "cancel":
            await asyncio.Event().wait()
        await _disk_full(data)

    with monkeypatch.context() as patched:
        patched.setattr(rig.store, "async_save", save)
        task = asyncio.create_task(call)
        async with asyncio.timeout(5):
            await saving.wait()
        if ends == "cancel":
            task.cancel()
        with pytest.raises(StorageError if ends == "error" else asyncio.CancelledError):
            await task


@pytest.fixture
async def rig(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Rig]:
    # No background retry: each test decides when the station handshakes again.
    monkeypatch.setattr(session_module, "RECONNECT_BACKOFF", (600.0,))
    fake = FakeStation(cipher_id=NAMED)
    await fake.start()
    cloud = FakeCloud.for_stations(fake)
    cloud.misfile_key(fake, USED)
    rig = Rig(fake, cloud, warm_store(email=SYNTHETIC.email, cloud=cloud))
    yield rig
    for eufy in rig.clients:
        await eufy.async_close()
    fake.stop()


def _drops(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        r.getMessage()
        for r in caplog.records
        if r.levelno == logging.INFO and "key override dropped" in r.getMessage()
    ]


# ── the opt-in ───────────────────────────────────────────────────────────────


async def test_an_enabled_override_connects_the_station_and_outlives_a_restart(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    eufy, error = await rig.start()
    assert isinstance(error, KeyRejectedError)
    assert error.cause is KeyRejectedCause.KEY_MISMATCH
    assert rig.ciphers() == [NAMED, NAMED]  # the fetch and the one re-fetch
    assert eufy.key_override(SN) is None
    assert eufy.cache.key_refresh_outstanding(SN) is not None

    assert await eufy.async_enable_key_override(SN) == OVERRIDE
    assert rig.ciphers() == SWEEP  # one request
    assert eufy.key_override(SN) == OVERRIDE
    assert eufy.cache.key_refresh_outstanding(SN) is None
    assert rig.saved()["named"] == NAMED

    session = _session(eufy)
    await session.async_connect()
    await session.async_get_params()  # the session key works both ways
    assert session.stats().key_override == OVERRIDE
    assert session.stats().cipher_id == NAMED
    assert session.stats().key_refreshes == 1  # the one before the override
    assert rig.ciphers() == []
    await eufy.async_close()

    restarted, error = await rig.start()
    assert error is None
    assert _session(restarted).stats().key_override == OVERRIDE
    assert restarted.key_override(SN) == OVERRIDE
    assert rig.ciphers() == []  # neither key is asked for again

    stored = [r for r in caplog.records if "key override stored" in r.getMessage()]
    assert [r.levelno for r in stored] == [logging.INFO]
    used = [r for r in caplog.records if "the key override opens it" in r.getMessage()]
    assert {r.levelno for r in used} == {logging.DEBUG}
    assert len(used) == 2
    assert _drops(caplog) == []
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert rig.fake.ecc_private_key_hex not in logged
    assert SN not in logged


async def test_without_the_opt_in_a_matching_held_key_is_only_reported(rig: Rig) -> None:
    eufy, _error = await rig.start()
    eufy.cache.set_cipher_key(SN, USED, rig.fake.ecc_private_key_hex)
    rig.ciphers()
    with pytest.raises(KeyRejectedError) as err:
        await _session(eufy).async_connect()
    assert err.value.cause is KeyRejectedCause.KEY_UNDER_OTHER_ID
    assert err.value.matching_cipher_id == USED
    assert not _session(eufy).connected
    assert _session(eufy).stats().key_override is None
    assert rig.saved() is None
    assert rig.ciphers() == []


async def test_a_held_key_of_the_same_owner_needs_no_request(rig: Rig) -> None:
    eufy, _error = await rig.start()
    eufy.cache.set_cipher_key(SYNTHETIC.camera_sn, USED, rig.fake.ecc_private_key_hex)
    eufy.cache.set_station_account_id(SYNTHETIC.camera_sn, SYNTHETIC.account_id)
    rig.ciphers()
    assert await eufy.async_enable_key_override(SN) == OVERRIDE
    assert rig.ciphers() == []


@pytest.mark.parametrize("owner", [OTHER_OWNER, None])
async def test_a_held_key_of_another_or_an_unknown_owner_is_not_taken(
    rig: Rig, owner: str | None
) -> None:
    eufy, _error = await rig.start()
    rig.cloud.cipher_records.pop(USED)
    eufy.cache.set_cipher_key(SYNTHETIC.camera_sn, USED, rig.fake.ecc_private_key_hex)
    if owner is not None:
        eufy.cache.set_station_account_id(SYNTHETIC.camera_sn, owner)
    rig.ciphers()
    with pytest.raises(KeyOverrideError) as err:
        await eufy.async_enable_key_override(SN)
    assert err.value.reason is KeyOverrideRefusal.NO_MATCHING_KEY
    assert (err.value.cipher_id, err.value.device_sn) == (NAMED, SN)
    assert rig.ciphers() == SWEEP
    assert rig.saved() is None


async def test_an_earlier_copy_of_the_named_ciphers_key_is_a_match(rig: Rig) -> None:
    eufy, _error = await rig.start()
    eufy.cache.set_cipher_key(SYNTHETIC.camera_sn, NAMED, rig.fake.ecc_private_key_hex)
    eufy.cache.set_station_account_id(SYNTHETIC.camera_sn, SYNTHETIC.account_id)
    override = await eufy.async_enable_key_override(SN)
    assert override == KeyOverride(named_cipher_id=NAMED, used_cipher_id=NAMED)
    await _session(eufy).async_connect()
    assert _session(eufy).stats().key_override == override


async def test_enabling_twice_at_once_sends_one_sweep(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    eufy, _error = await rig.start()
    sweep = eufy.cloud.async_list_ciphers

    async def slow(*args: Any, **kwargs: Any) -> Any:
        await asyncio.sleep(0.01)  # the second call arrives during the first one's request
        return await sweep(*args, **kwargs)

    monkeypatch.setattr(eufy.cloud, "async_list_ciphers", slow)
    rig.ciphers()
    results = await asyncio.gather(*(eufy.async_enable_key_override(SN) for _ in range(2)))
    assert results == [OVERRIDE, OVERRIDE]
    assert rig.ciphers() == SWEEP
    # Also after a restart, with no rejected reply held.
    await eufy.async_close()
    restarted, _error = await rig.start()
    assert await restarted.async_enable_key_override(SN) == OVERRIDE
    assert rig.ciphers() == []
    assert len([r for r in caplog.records if "key override stored" in r.getMessage()]) == 1


@pytest.mark.parametrize("ends", ["error", "cancel"])
async def test_an_enable_that_cannot_save_stores_nothing(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, ends: str
) -> None:
    eufy, _error = await rig.start()
    await _unsaved(rig, monkeypatch, eufy.async_enable_key_override(SN), ends)
    assert eufy.key_override(SN) is None
    assert rig.saved() is None
    assert await eufy.async_enable_key_override(SN) == OVERRIDE
    assert rig.saved()["used"] == USED


async def test_a_repeated_enable_that_cannot_save_keeps_the_stored_override(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    eufy = await rig.enabled()
    await _unsaved(rig, monkeypatch, eufy.async_enable_key_override(SN), "error")
    assert eufy.key_override(SN) == OVERRIDE


async def test_a_stored_override_is_found_before_the_client_loaded_its_cache(rig: Rig) -> None:
    await (await rig.enabled()).async_close()
    for call, expected in (
        ("async_enable_key_override", OVERRIDE),
        ("async_remove_key_override", True),
    ):
        eufy = build_eufy_security(
            email=SYNTHETIC.email, store=rig.store, cloud=rig.cloud, stations={SN: rig.fake}
        )
        rig.clients.append(eufy)
        assert await getattr(eufy, call)(SN) == expected
    assert rig.saved() is None


# ── the refusals ─────────────────────────────────────────────────────────────


async def _refused(eufy: EufySecurity, serial: str = SN) -> KeyOverrideError:
    with pytest.raises(KeyOverrideError) as err:
        await eufy.async_enable_key_override(serial)
    assert eufy.key_override(serial) is None
    assert serial not in str(err.value)
    return err.value


async def test_no_rejected_reply_no_override(rig: Rig) -> None:
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=rig.store, cloud=rig.cloud, stations={SN: rig.fake}
    )
    rig.clients.append(eufy)
    await eufy.async_discover()  # not started: nothing answered yet
    for serial in (SN, SYNTHETIC.camera_sn):
        refused = await _refused(eufy, serial)
        assert refused.reason is KeyOverrideRefusal.NO_REJECTED_REPLY
        assert refused.cipher_id is None
    assert rig.ciphers() == []


async def test_an_rsa_station_gets_no_override(rig: Rig) -> None:
    eufy, _error = await rig.start()  # an ECIES rejection is held
    rig.ciphers()
    rig.fake.conn_init_version = 1
    await _session(eufy).async_connect()
    rig.ciphers()
    assert (await _refused(eufy)).reason is KeyOverrideRefusal.NOT_ECIES
    assert rig.ciphers() == []


async def test_a_station_connected_since_needs_no_override(rig: Rig) -> None:
    eufy, _error = await rig.start()
    eufy.cache.set_cipher_key(SN, NAMED, rig.fake.ecc_private_key_hex)
    await _session(eufy).async_connect()
    eufy.cache.set_cipher_key(SN, NAMED, _new_key())
    rig.ciphers()
    refused = await _refused(eufy)
    assert (refused.reason, refused.cipher_id) == (KeyOverrideRefusal.NAMED_KEY_WORKS, NAMED)
    assert rig.ciphers() == []


@pytest.mark.parametrize("where", ["held", "served"])
async def test_a_named_key_that_opens_the_reply_needs_no_override(rig: Rig, where: str) -> None:
    eufy, _error = await rig.start()
    good = rig.fake.ecc_private_key_hex
    if where == "held":
        eufy.cache.set_cipher_key(SN, NAMED, good)
    else:
        rig.cloud.cipher_records[NAMED] = {"ecc_private_key": good}
        rig.cloud.cipher_records[3] = {"ecc_private_key": good}  # listed before it
    rig.ciphers()
    refused = await _refused(eufy)
    assert (refused.reason, refused.cipher_id) == (KeyOverrideRefusal.NAMED_KEY_WORKS, NAMED)
    assert rig.ciphers() == ([] if where == "held" else SWEEP)


async def test_records_without_a_usable_key_are_skipped(rig: Rig) -> None:
    rig.cloud.cipher_records |= {1: {"private_key": "x"}, 2: {"ecc_private_key": "not hex"}}
    eufy, _error = await rig.start()
    assert await eufy.async_enable_key_override(SN) == OVERRIDE


async def test_a_failed_sweep_stores_nothing_and_keeps_the_latch(rig: Rig) -> None:
    eufy, _error = await rig.start()
    rig.cloud.call_errors.append(RateLimitedError("throttled", retry_after=60.0, code=26145))
    with pytest.raises(RateLimitedError):
        await eufy.async_enable_key_override(SN)
    assert rig.saved() is None
    assert eufy.cache.key_refresh_outstanding(SN) is not None


async def test_the_sweep_never_logs_in(rig: Rig) -> None:
    eufy, _error = await rig.start()
    rig.cloud.call_errors.append(FakeCloud.refusal(401, 401))  # the session has ended
    rig.cloud.calls.clear()
    with pytest.raises(NoCachedSessionError):
        await eufy.async_enable_key_override(SN)
    assert "login" not in rig.cloud.calls
    assert rig.saved() is None


async def test_a_station_that_connects_during_the_sweep_gets_no_override(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    eufy, _error = await rig.start()
    sweep = eufy.cloud.async_list_ciphers

    async def slow(*args: Any, **kwargs: Any) -> Any:
        records = await sweep(*args, **kwargs)
        _session(eufy)._p2p_link._rejection_open = False  # a handshake succeeded meanwhile
        return records

    monkeypatch.setattr(eufy.cloud, "async_list_ciphers", slow)
    assert (await _refused(eufy)).reason is KeyOverrideRefusal.NAMED_KEY_WORKS


async def test_a_station_rejected_again_after_its_key_worked_can_be_overridden(rig: Rig) -> None:
    eufy, _error = await rig.start()
    eufy.cache.set_cipher_key(SN, NAMED, rig.fake.ecc_private_key_hex)
    await _session(eufy).async_connect()
    eufy.cache.set_cipher_key(SN, NAMED, _new_key())
    eufy.cache.station(SN)["refresh_attempts"].clear()
    with pytest.raises(KeyRejectedError):
        await rig.reconnect(eufy)
    assert await eufy.async_enable_key_override(SN) == OVERRIDE


# ── at a handshake ───────────────────────────────────────────────────────────


async def test_a_working_named_key_is_used_and_ends_the_override(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    eufy = await rig.enabled()
    eufy.cache.set_cipher_key(SN, NAMED, rig.fake.ecc_private_key_hex)
    rig.ciphers()
    await rig.reconnect(eufy)
    assert _session(eufy).stats().key_override is None
    assert _session(eufy)._require_p2p_creds().cipher_id == NAMED
    assert eufy.key_override(SN) is None
    assert rig.saved() is None
    assert rig.ciphers() == []
    assert len(_drops(caplog)) == 1
    assert "the named cipher's key opens the session" in _drops(caplog)[0]


async def test_a_failing_override_is_dropped_and_the_named_key_fetched_again(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    eufy = await rig.enabled()
    eufy.cache.station(SN)["refresh_attempts"].clear()  # past the re-fetch cooldown
    rig.fake.ecc_private_key = ec.generate_private_key(ec.SECP256R1())  # bound again
    rig.ciphers()
    with pytest.raises(KeyRejectedError) as err:
        await rig.reconnect(eufy)
    assert err.value.cause is KeyRejectedCause.KEY_MISMATCH
    assert rig.ciphers() == [NAMED]  # one re-fetch of the named key, as without an override
    assert _session(eufy).stats().key_override is None
    assert rig.saved() is None
    assert len(_drops(caplog)) == 1
    assert f"cipher {USED}'s key does not open the reply" in _drops(caplog)[0]
    # The rejection stands: the consumer may offer the override again.
    assert (await _refused(eufy)).reason is KeyOverrideRefusal.NO_MATCHING_KEY


async def test_a_station_naming_another_cipher_ends_the_override(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    eufy = await rig.enabled()
    # The new id's key fails too, so only the changed id keeps the override from use.
    rig.cloud.cipher_records[55] = {"ecc_private_key": _new_key()}
    eufy.cache.station(SN)["refresh_attempts"].clear()
    rig.fake.cipher_id = 55
    rig.ciphers()
    with pytest.raises(KeyRejectedError):
        await rig.reconnect(eufy)
    assert rig.ciphers() == [55, 55]
    assert rig.saved() is None
    assert len(_drops(caplog)) == 1
    assert "the station names cipher 55" in _drops(caplog)[0]


async def test_an_rsa_reply_naming_another_cipher_ends_the_override(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    eufy = await rig.enabled()
    rig.fake.conn_init_version = 1
    rig.fake.cipher_id = 55
    await rig.reconnect(eufy)
    assert rig.saved() is None
    assert "the station names cipher 55" in _drops(caplog)[0]
    assert SN not in _drops(caplog)[0]


async def test_a_corrected_named_record_is_fetched_only_after_the_override_is_removed(
    rig: Rig,
) -> None:
    eufy = await rig.enabled()
    rig.cloud.cipher_records[NAMED] = {"ecc_private_key": rig.fake.ecc_private_key_hex}
    eufy.cache.station(SN)["refresh_attempts"].clear()
    rig.ciphers()
    await rig.reconnect(eufy)
    assert _session(eufy).stats().key_override == OVERRIDE
    assert rig.ciphers() == []
    await eufy.async_remove_key_override(SN)
    await rig.reconnect(eufy)
    assert _session(eufy).stats().key_override is None
    assert rig.ciphers() == [NAMED]


async def test_an_override_of_another_owner_is_dropped(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    eufy = await rig.enabled()
    eufy.cache.station(SN)["refresh_attempts"].clear()
    eufy.cache.set_station_account_id(SN, OTHER_OWNER)
    with pytest.raises(KeyRejectedError):
        await rig.reconnect(eufy)
    assert rig.saved() is None
    assert len(_drops(caplog)) == 1
    assert "another owner" in _drops(caplog)[0]


async def test_an_rsa_reply_naming_the_same_cipher_leaves_the_override(rig: Rig) -> None:
    eufy = await rig.enabled()
    rig.fake.conn_init_version = 1
    await rig.reconnect(eufy)
    assert _session(eufy).rsa_session
    assert _session(eufy).stats().key_override is None
    assert eufy.key_override(SN) == OVERRIDE
    rig.fake.conn_init_version = CONN_INIT_ECC_VERSION
    await rig.reconnect(eufy)
    assert _session(eufy).stats().key_override == OVERRIDE


async def test_a_reply_without_a_32_byte_key_ends_the_override(rig: Rig) -> None:
    """The override's key passes the tag check, but the reply carries no session key."""
    eufy = await rig.enabled()
    eufy.cache.station(SN)["refresh_attempts"].clear()
    rig.fake.session_key = bytes(range(40))
    with pytest.raises(KeyRejectedError):
        await rig.reconnect(eufy)
    assert rig.saved() is None


async def test_a_short_lived_session_uses_the_override(rig: Rig) -> None:
    rig.cloud.cipher_records[NAMED]["private_key"] = "synthetic-rsa-42"
    eufy = await rig.enabled()
    short = _session(eufy)._short_lived_session()
    try:
        await short.async_connect()
        assert short.stats().key_override == OVERRIDE
        creds = short._require_p2p_creds()
        assert creds.cipher_id == USED
        assert creds.ecc_private_key == rig.fake.ecc_private_key_hex  # what native media reads
        assert creds.rsa_private_key is None
        assert creds.account_id == SYNTHETIC.account_id
    finally:
        await short.async_close()


async def test_two_sessions_drop_a_failing_override_once(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    eufy = await rig.enabled()
    rig.fake.ecc_private_key = ec.generate_private_key(ec.SECP256R1())
    session = _session(eufy)
    short = session._short_lived_session()
    session._teardown("test")
    try:
        results = await asyncio.gather(
            session.async_connect(), short.async_connect(), return_exceptions=True
        )
    finally:
        await short.async_close()
    assert all(isinstance(r, Exception) for r in results)
    assert len(_drops(caplog)) == 1


async def test_a_drop_leaves_an_override_stored_meanwhile(rig: Rig) -> None:
    eufy = await rig.enabled()
    tried = eufy.cache.key_override(SN)
    assert tried is not None
    newer = replace(tried, ecc_private_key=_new_key())
    eufy.cache.set_key_override(SN, newer)
    await _session(eufy)._p2p_link._key_override.async_drop(tried, "late")
    assert eufy.cache.key_override(SN) == newer


async def test_a_failed_save_of_a_drop_does_not_fail_the_handshake(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    eufy = await rig.enabled()
    eufy.cache.set_cipher_key(SN, NAMED, rig.fake.ecc_private_key_hex)
    with monkeypatch.context() as patched:
        patched.setattr(rig.store, "async_save", _disk_full)
        await rig.reconnect(eufy)
    assert _session(eufy).connected
    assert eufy.key_override(SN) is None
    assert any("session cache not saved" in r.getMessage() for r in caplog.records)


async def test_a_recording_key_is_the_one_its_record_names(rig: Rig) -> None:
    """The override is kept apart from the cached ciphers: a recording under the
    override's cipher id still gets that record's RSA key from the cloud."""
    rig.cloud.cipher_records[USED]["private_key"] = "synthetic-rsa-77"
    rig.cloud.cipher_records[NAMED]["private_key"] = "synthetic-rsa-42"
    eufy = await rig.enabled()
    keys = _session(eufy)._e2e_keys
    assert await keys(USED) == "synthetic-rsa-77"
    assert await keys(NAMED) == "synthetic-rsa-42"


async def test_the_override_ends_the_outage_of_the_rejection(rig: Rig) -> None:
    eufy, _error = await rig.start()
    events: list[Event] = []
    eufy.subscribe(events.append)
    await eufy.async_enable_key_override(SN)
    await _session(eufy).async_connect()
    await _session(eufy).async_get_params()
    assert [e.connected for e in events if isinstance(e, ConnectionChanged)] == [True]
    assert eufy.stations[SN].last_error is None


async def test_an_override_for_another_cipher_is_not_tried(rig: Rig) -> None:
    """One stored while the credentials loaded, for a cipher this reply does not name."""
    eufy = await rig.enabled()
    link = _session(eufy)._p2p_link
    reply, creds = link.open_key_rejection, _session(eufy)._require_p2p_creds()
    assert (await link._open_with_override(reply, creds)) is not None
    assert (await link._open_with_override(replace(reply, cipher_id=55), creds)) is None
    assert eufy.key_override(SN) == OVERRIDE


async def test_a_link_lost_after_the_override_opened_leaves_the_rejection_open(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A client whose only handshake opened with the override and lost its link then."""
    eufy = await rig.enabled()
    await eufy.async_close()
    opened = P2PLink._open_with_override

    async def lossy(self: P2PLink, *args: Any) -> Any:
        result = await opened(self, *args)
        self._session._teardown("lost")
        return result

    with monkeypatch.context() as patched:
        patched.setattr(P2PLink, "_open_with_override", lossy)
        restarted, error = await rig.start()
    assert isinstance(error, StationUnreachableError)
    await restarted.async_remove_key_override(SN)
    assert await restarted.async_enable_key_override(SN) == OVERRIDE


# ── removing and showing it ──────────────────────────────────────────────────


async def test_a_removed_override_leaves_the_session_up_until_the_next_handshake(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    eufy = await rig.enabled()
    assert await eufy.async_remove_key_override(SN) is True
    assert rig.saved() is None
    assert _session(eufy).connected
    assert await eufy.async_remove_key_override(SN) is False
    assert await eufy.async_remove_key_override(SYNTHETIC.camera_sn) is False
    assert len(_drops(caplog)) == 1
    eufy.cache.station(SN)["refresh_attempts"].clear()
    with pytest.raises(KeyRejectedError):
        await rig.reconnect(eufy)


@pytest.mark.parametrize("ends", ["error", "cancel"])
async def test_a_remove_that_cannot_save_can_be_repeated(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, ends: str
) -> None:
    eufy = await rig.enabled()
    await _unsaved(rig, monkeypatch, eufy.async_remove_key_override(SN), ends)
    assert eufy.key_override(SN) == OVERRIDE
    assert await eufy.async_remove_key_override(SN) is True
    assert rig.saved() is None


async def test_a_call_that_cannot_save_logs_no_override_change(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    eufy, _error = await rig.start()
    await _unsaved(rig, monkeypatch, eufy.async_enable_key_override(SN), "error")
    assert "key override stored" not in caplog.text
    await eufy.async_enable_key_override(SN)
    assert "key override stored" in caplog.text
    await _unsaved(rig, monkeypatch, eufy.async_remove_key_override(SN), "error")
    assert _drops(caplog) == []


async def test_removing_a_malformed_entry_that_cannot_be_saved_raises_the_storage_error(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    eufy, _error = await rig.start()
    eufy.cache.station(SN)["key_override"] = "malformed"
    await _unsaved(rig, monkeypatch, eufy.async_remove_key_override(SN), "error")


async def test_a_remove_during_an_enable_takes_the_override_out(
    rig: Rig, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    eufy, _error = await rig.start()
    sweep = eufy.cloud.async_list_ciphers
    asked, answer = asyncio.Event(), asyncio.Event()

    async def held(*args: Any, **kwargs: Any) -> Any:
        asked.set()
        await answer.wait()
        return await sweep(*args, **kwargs)

    monkeypatch.setattr(eufy.cloud, "async_list_ciphers", held)
    enable = asyncio.create_task(eufy.async_enable_key_override(SN))
    await asked.wait()
    remove = asyncio.create_task(eufy.async_remove_key_override(SN))
    await asyncio.sleep(0)
    answer.set()
    assert await enable == OVERRIDE
    assert await remove is True
    assert rig.saved() is None
    assert SN not in "\n".join(_drops(caplog))


def _forms(secret: str) -> Iterator[str]:
    yield from (secret, secret[:16], secret[-16:])


@pytest.mark.parametrize("restart", [False, True])
async def test_a_removed_override_can_be_enabled_again_at_once(rig: Rig, restart: bool) -> None:
    eufy = await rig.enabled()
    if restart:
        await eufy.async_close()
        eufy, _error = await rig.start()
    await eufy.async_remove_key_override(SN)
    assert await eufy.async_enable_key_override(SN) == OVERRIDE


async def test_diagnostics_show_the_cipher_ids_and_no_key(rig: Rig) -> None:
    eufy, _error = await rig.start()

    async def shown() -> tuple[Any, Any, str]:
        summary = await eufy.async_cache_summary()
        report = (await eufy.async_account_report()).as_dict()
        device = next(d for d in report["devices"] if d["named_cipher_id"] == NAMED)
        stats = asdict(_session(eufy).stats())
        text = json.dumps([summary, report, stats]) + repr(eufy.cache.key_override(SN))
        return summary["stations"]["T8030***2345"], device, text

    station, device, _text = await shown()
    assert (station["key_override"], device["override_cipher_id"]) == (None, None)
    await eufy.async_enable_key_override(SN)
    await _session(eufy).async_connect()
    station, device, text = await shown()
    assert station["key_override"] == {"named_cipher_id": NAMED, "used_cipher_id": USED}
    assert device["override_cipher_id"] == USED
    for form in (*_forms(rig.fake.ecc_private_key_hex), SYNTHETIC.account_id, SN):
        assert form not in text


# ── the stored entry ─────────────────────────────────────────────────────────

_GOOD = {"named": NAMED, "used": USED, "key": "ab" * 32, "account_id": SYNTHETIC.account_id}


@pytest.mark.parametrize(
    "entry",
    [
        None,
        "42",
        [],
        {},
        *({k: v for k, v in _GOOD.items() if k != missing} for missing in _GOOD),
        _GOOD | {"named": "42"},
        _GOOD | {"named": True},
        _GOOD | {"used": 7.5},
        _GOOD | {"key": ""},
        _GOOD | {"key": 5},
        _GOOD | {"account_id": ""},
        _GOOD | {"account_id": 7},
    ],
)
async def test_a_malformed_entry_reads_as_no_override(rig: Rig, entry: object) -> None:
    assert rig.store.data is not None
    rig.store.data["stations"][SN]["key_override"] = entry
    cache = SessionCache(rig.store, SYNTHETIC.email)
    await cache.async_load()
    assert cache.key_override(SN) is None  # as loaded, before a handshake could drop it
    eufy, error = await rig.start()
    assert isinstance(error, KeyRejectedError)
    assert eufy.key_override(SN) is None
    assert await eufy.async_enable_key_override(SN) == OVERRIDE


async def test_a_stored_entry_loads(rig: Rig) -> None:
    assert rig.store.data is not None
    rig.store.data["stations"][SN]["key_override"] = _GOOD | {"named": 0}
    eufy = build_eufy_security(email=SYNTHETIC.email, store=rig.store, cloud=rig.cloud)
    rig.clients.append(eufy)
    await eufy.cache.async_load()
    assert eufy.cache.key_override(SN) == StoredKeyOverride(
        override=KeyOverride(named_cipher_id=0, used_cipher_id=USED),
        account_id=SYNTHETIC.account_id,
        ecc_private_key="ab" * 32,
    )


def test_misfile_key_refuses_the_named_cipher() -> None:
    cloud = FakeCloud()
    station = FakeStation(cipher_id=5)
    with pytest.raises(ValueError, match="names that cipher itself"):
        cloud.misfile_key(station, 5)
