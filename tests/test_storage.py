from __future__ import annotations

import asyncio
import hashlib
import json
import stat
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import aiohttp
import pytest
from aioresponses import aioresponses

from eufy_home_security import storage
from eufy_home_security.cloud.api import EufyCloudApi
from eufy_home_security.cloud.const import KEY_REFRESH_SLOW_RETRY
from eufy_home_security.cloud.models import CACHED_DEVICE_FIELDS, device_cache_entry
from eufy_home_security.exceptions import LoginLimitedError, StorageError
from eufy_home_security.p2p.transport import ConnectPath
from eufy_home_security.storage import (
    CACHE_VERSION,
    JsonFileStore,
    MemoryStore,
    SessionCache,
    Store,
    async_cached_account,
    async_forget_account,
)
from eufy_home_security.testing import SYNTHETIC
from tests.json_depth import past_the_bound


async def test_file_store_roundtrip_is_private(tmp_path: Path) -> None:
    store = JsonFileStore(tmp_path / "sub" / "cache.json")
    assert await store.async_load() is None
    await store.async_save({"a": 1})
    assert await store.async_load() == {"a": 1}
    assert stat.S_IMODE((tmp_path / "sub" / "cache.json").stat().st_mode) == 0o600


def test_stores_satisfy_protocol(tmp_path: Path) -> None:
    assert isinstance(MemoryStore(), Store)
    assert isinstance(JsonFileStore(tmp_path / "x.json"), Store)


async def test_cache_scopes_everything_but_openudid_to_the_account() -> None:
    store = MemoryStore()
    cache = SessionCache(store, "User@Example.com")
    await cache.async_load()
    udid = cache.openudid
    assert len(udid) == 16
    cache.set_cipher_key("T8030P2000012345", 40, "ab" * 32)
    cache.set_station_account_id("T8030P2000012345", "owner")
    await cache.async_save()

    same = SessionCache(store, "user@example.com")
    await same.async_load()
    assert same.cipher_key("T8030P2000012345", 40) == "ab" * 32
    assert same.station_account_id("T8030P2000012345") == "owner"

    other = SessionCache(store, "someone-else@example.com")
    await other.async_load()
    assert other.openudid == udid
    assert other.cipher_key("T8030P2000012345", 40) is None


async def test_ecc_cipher_keys_lists_every_stations_keys_once_by_cipher_id() -> None:
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    assert cache.ecc_cipher_keys() == []
    cache.set_cipher_key(SYNTHETIC.station_sn, 42, "cd" * 32)
    cache.set_cipher_key(SYNTHETIC.station_sn, 7, "ab" * 32)
    cache.set_cipher_key(SYNTHETIC.camera_sn, 42, "cd" * 32)  # the same record again
    cache.set_cipher_key(SYNTHETIC.camera_sn, 9, "ef" * 32)
    cache.set_rsa_cipher_key(SYNTHETIC.camera_sn, 11, "rsa text")  # no ECC key
    cache.station(SYNTHETIC.camera_sn)["ciphers"].update({"bad": "aa" * 32, "13": ""})
    cache.station(SYNTHETIC.homebase2_station_sn)["ciphers"] = ["not", "a", "table"]
    assert cache.ecc_cipher_keys() == [(7, "ab" * 32), (9, "ef" * 32), (42, "cd" * 32)]


async def test_ecc_cipher_keys_come_sorted_by_cipher_id_whatever_the_cache_order() -> None:
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    for cipher_id in range(30, 6, -2):  # 12 ids, descending, over two stations
        serial = SYNTHETIC.station_sn if cipher_id % 4 else SYNTHETIC.camera_sn
        cache.set_cipher_key(serial, cipher_id, f"{cipher_id:064x}")
    ids = [cipher_id for cipher_id, _key in cache.ecc_cipher_keys()]
    assert len(ids) == 12
    assert ids == sorted(ids)


async def test_refresh_stamps_are_per_kind_and_per_station() -> None:
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    assert cache.seconds_since_refresh("cipher", "T8030P2000012345") is None
    assert cache.station_serials() == []  # reading a stamp creates no station entry
    cache.note_refresh("cipher", "T8030P2000012345")
    since = cache.seconds_since_refresh("cipher", "T8030P2000012345")
    assert since is not None
    assert since < 5
    assert cache.seconds_since_refresh("cipher", "T8030P2000067890") is None
    assert cache.seconds_since_refresh("owner") is None  # each kind is throttled on its own
    assert "refresh_attempts" not in cache.redacted_summary()["sections"]  # nor a section
    cache.note_refresh("owner")
    assert cache.seconds_since_refresh("owner") is not None


async def test_key_refresh_latch_is_per_station_and_persists() -> None:
    store = MemoryStore()
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    assert cache.key_refresh_outstanding("T8030P2000012345") is None
    assert not cache.clear_key_refresh("T8030P2000012345")
    cache.note_key_refresh("T8030P2000012345")
    cache.set_cipher_key("T8030P2000067890", 40, "ab" * 32)
    await cache.async_save()

    reloaded = SessionCache(store, "user@example.com")
    await reloaded.async_load()
    assert reloaded.station_serials() == ["T8030P2000012345", "T8030P2000067890"]
    assert reloaded.key_refresh_outstanding("T8030P2000012345") is not None
    assert reloaded.key_refresh_outstanding("T8030P2000067890") is None
    assert reloaded.clear_key_refresh("T8030P2000012345")
    assert reloaded.key_refresh_outstanding("T8030P2000012345") is None


async def test_a_station_entry_with_a_key_the_cache_does_not_read_still_loads() -> None:
    """A per-station key no reader knows (``session_key_state``, written by an earlier
    build) changes nothing: the entry loads and the summary does not name it."""
    store = MemoryStore()
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    cache.set_cipher_key("T8030P2000012345", 40, "ab" * 32)
    cache.station("T8030P2000012345")["session_key_state"] = True
    await cache.async_save()

    reloaded = SessionCache(store, "user@example.com")
    await reloaded.async_load()
    assert reloaded.cipher_key("T8030P2000012345", 40) == "ab" * 32
    summary = reloaded.redacted_summary()["stations"]["T8030***2345"]
    assert summary["cipher_cached"] is True
    assert "session_key_state" not in summary


async def test_a_station_link_path_persists_and_reports_a_change() -> None:
    store = MemoryStore()
    cache = SessionCache(store, SYNTHETIC.email)
    await cache.async_load()
    serial = SYNTHETIC.station_sn
    assert cache.link_path(serial) is None
    assert serial not in cache.station_serials()  # a read creates no entry
    assert cache.set_link_path(serial, ConnectPath.RENDEZVOUS)
    assert not cache.set_link_path(serial, ConnectPath.RENDEZVOUS)  # unchanged
    await cache.async_save()

    reloaded = SessionCache(store, SYNTHETIC.email)
    await reloaded.async_load()
    assert reloaded.link_path(serial) is ConnectPath.RENDEZVOUS
    assert reloaded.set_link_path(serial, ConnectPath.LAN)
    assert reloaded.link_path(serial) is ConnectPath.LAN
    assert reloaded.drop_link_path(serial)
    assert not reloaded.drop_link_path(serial)
    assert reloaded.link_path(serial) is None


async def test_a_blocked_lan_reply_is_kept_with_the_link_path() -> None:
    store = MemoryStore()
    cache = SessionCache(store, SYNTHETIC.email)
    await cache.async_load()
    serial = SYNTHETIC.station_sn
    assert cache.lan_reply_blocked(serial) is False
    assert cache.set_link_path(serial, ConnectPath.LAN, lan_reply_blocked=True)
    assert not cache.set_link_path(serial, ConnectPath.LAN, lan_reply_blocked=True)
    await cache.async_save()

    reloaded = SessionCache(store, SYNTHETIC.email)
    await reloaded.async_load()
    assert reloaded.lan_reply_blocked(serial) is True
    assert reloaded.set_link_path(serial, ConnectPath.LAN)  # the flag alone changed
    assert reloaded.lan_reply_blocked(serial) is False
    assert reloaded.set_link_path(serial, ConnectPath.LAN, lan_reply_blocked=True)
    assert reloaded.drop_link_path(serial)
    assert reloaded.lan_reply_blocked(serial) is False
    assert not reloaded.drop_link_path(serial)


@pytest.mark.parametrize("path", [None, "relay"])
async def test_a_lone_blocked_lan_reply_reads_as_unset_and_is_dropped(path: str | None) -> None:
    """A stored ``true`` without a known link path beside it (a hand-edited or later
    cache) counts for nothing, and dropping the link path removes it as a change."""
    cache = SessionCache(MemoryStore(), SYNTHETIC.email)
    await cache.async_load()
    serial = SYNTHETIC.station_sn
    entry = cache.station(serial)
    entry["lan_reply_blocked"] = True
    if path is not None:
        entry["link_path"] = path
    assert cache.lan_reply_blocked(serial) is False
    assert cache.drop_link_path(serial)
    assert "lan_reply_blocked" not in entry
    assert not cache.drop_link_path(serial)


@pytest.mark.parametrize("stored", [None, 1, "true", [True]])
async def test_a_blocked_lan_reply_reads_only_true_as_set(stored: object) -> None:
    store = MemoryStore()
    cache = SessionCache(store, SYNTHETIC.email)
    await cache.async_load()
    cache.station(SYNTHETIC.station_sn)["lan_reply_blocked"] = stored
    assert cache.lan_reply_blocked(SYNTHETIC.station_sn) is False


@pytest.mark.parametrize("stored", [None, "relay", 1, "", ["lan"]])
async def test_a_missing_or_unknown_link_path_reads_as_none(stored: object) -> None:
    """A cache written before the link path was kept, or by a later build that knows
    other paths, loads as it is; only a known path is read."""
    serial = SYNTHETIC.station_sn
    entry: dict[str, object] = {"cipher_id": 40}
    if stored is not None:
        entry["link_path"] = stored
    store = MemoryStore(
        {
            "version": CACHE_VERSION,
            "account": SYNTHETIC.email,
            "stations": {serial: entry},
        }
    )
    cache = SessionCache(store, SYNTHETIC.email)
    await cache.async_load()
    assert cache.link_path(serial) is None
    assert cache.station_named_cipher_id(serial) == 40  # the rest of the entry is kept
    assert cache.set_link_path(serial, ConnectPath.LAN)  # an unknown value is replaced


async def test_key_refresh_slow_retry_window() -> None:
    serial = "T8030P2000012345"
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    assert cache.key_refresh_slow_retry_left(serial) == 0.0  # no latch
    cache.note_key_refresh(serial)
    assert cache.key_refresh_slow_retry_left(serial) == pytest.approx(KEY_REFRESH_SLOW_RETRY, abs=5)
    cache.station(serial)["key_refresh"] = time.time() - KEY_REFRESH_SLOW_RETRY - 1
    assert cache.key_refresh_slow_retry_left(serial) == 0.0  # the slow lane is open
    cache.station(serial)["key_refresh"] = time.time() + 10 * KEY_REFRESH_SLOW_RETRY
    assert cache.key_refresh_slow_retry_left(serial) == KEY_REFRESH_SLOW_RETRY  # clock jumped


async def test_hold_off_is_never_shortened_and_ignores_impossible_times() -> None:
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    assert cache.held_off_for("requests", longest=86400) is None
    cache.hold_off("requests", 3600)
    cache.hold_off("requests", 60)  # a shorter one does not replace it
    left = cache.held_off_for("requests", longest=86400)
    assert left is not None
    assert 3590 < left <= 3600
    assert cache.held_off_for("login", longest=86400) is None  # each kind on its own
    cache.section("throttle")["login"] = time.time() + 10 * 86400  # the clock jumped back
    assert cache.held_off_for("login", longest=86400) is None


async def test_login_attempts_persist_and_leave_the_window() -> None:
    store = MemoryStore()
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    cache.section("throttle")["logins"] = {"eu": [time.time() - 7200, "junk"]}
    cache.note_login(3600, "eu")
    await cache.async_save()
    reloaded = SessionCache(store, "user@example.com")
    await reloaded.async_load()
    assert len(reloaded.recent_logins(3600, "eu")) == 1
    assert len(reloaded.section("throttle")["logins"]["eu"]) == 1  # the old one was dropped


async def test_login_attempts_and_login_hold_offs_count_per_region() -> None:
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    cache.note_login(3600, "eu")
    cache.note_login(3600, "eu")
    cache.note_login(3600, "us")
    assert (len(cache.recent_logins(3600, "eu")), len(cache.recent_logins(3600, "us"))) == (2, 1)
    assert len(cache.recent_logins(3600)) == 3  # every region
    cache.hold_off("login", 600, region="us")
    assert cache.held_off_for("login", longest=86400, region="eu") is None
    assert cache.held_off_for("login", longest=86400, region="us") is not None


async def test_a_single_stored_login_record_counts_for_every_region() -> None:
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    now = time.time()
    cache.section("throttle").update({"logins": [now - 60], "login": now + 600})
    for region in ("eu", "us"):
        assert cache.recent_logins(3600, region) == [now - 60]
        assert cache.held_off_for("login", longest=86400, region=region) is not None
    cache.note_login(3600, "eu")
    assert len(cache.recent_logins(3600, "us")) == 1  # kept for the other region
    assert len(cache.recent_logins(3600, "eu")) == 2


async def test_future_login_stamps_neither_count_nor_persist() -> None:
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    recent = time.time() - 60
    cache.section("throttle")["logins"] = {"eu": [recent, time.time() + 10 * 86400]}  # clock
    assert cache.recent_logins(3600, "eu") == [recent]
    cache.note_login(3600, "eu")
    stored = cache.section("throttle")["logins"]["eu"]
    assert len(stored) == 2
    assert stored[0] == recent
    assert stored[1] <= time.time()


#: Extra-country install ids, kept wherever ``openudid`` is.
_INSTALL_IDS = {"eu:CH": "fedcba9876543210"}


async def test_a_version_change_keeps_the_password_throttle_and_install_identity() -> None:
    store = MemoryStore(
        {
            "version": CACHE_VERSION + 1,
            "account": "user@example.com",
            "openudid": "0123456789abcdef",
            "password": "secret",
            "throttle": {"logins": [1.0]},
            "cloud": {"auth_token": "old", "install_ids": _INSTALL_IDS},
            "devices": [{"device_sn": "T8030P2000012345"}],
        }
    )
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    assert cache.password == "secret"
    assert cache.section("throttle") == {"logins": [1.0]}
    assert cache.openudid == "0123456789abcdef"
    assert cache.section("cloud") == {"install_ids": _INSTALL_IDS}
    assert cache.cached_devices() is None

    other = SessionCache(store, "someone-else@example.com")
    await other.async_load()
    assert other.password is None  # never another account's password
    assert other.section("throttle") == {}
    assert other.openudid == "0123456789abcdef"
    assert other.section("cloud") == {"install_ids": _INSTALL_IDS}


@pytest.mark.parametrize(
    ("cloud", "region"),
    [
        ({"region": "us", "mega_domain": "mega-eu-pr.eufy.com"}, "us"),  # the login's region
        ({"mega_domain": "mega-us-pr.eufy.com"}, "us"),
        ({"region": "xx"}, "eu"),
    ],
)
async def test_version_1_moves_its_session_under_its_region(
    cloud: dict[str, str], region: str
) -> None:
    session = {"auth_token": "t", "key_ident": "k", "shared_key": "s", "expires_at": 9e9}
    store = MemoryStore(
        {
            "version": 1,
            "account": SYNTHETIC.email,
            "password": "secret",
            "cloud": {**session, **cloud},
            "devices": [{"device_sn": SYNTHETIC.station_sn}],
            "stations": {SYNTHETIC.station_sn: {"account_id": "owner"}},
        }
    )
    cache = SessionCache(store, SYNTHETIC.email)
    await cache.async_load()
    stored = cache.cloud_sessions()[region]
    assert {key: stored[key] for key in session} == session
    assert set(cache.cloud_sessions()) == {region}
    assert cache.cached_devices() == [{"device_sn": SYNTHETIC.station_sn, "cloud_region": region}]
    assert cache.section("cloud")["listed"] == {region: {"devices": 1, "at": None}}
    assert cache.station_account_id(SYNTHETIC.station_sn) == "owner"
    assert cache.password == "secret"


async def test_version_1_without_devices_drops_the_empty_list() -> None:
    store = MemoryStore(
        {"version": 1, "account": SYNTHETIC.email, "cloud": {"auth_token": "t"}, "devices": []}
    )
    cache = SessionCache(store, SYNTHETIC.email)
    await cache.async_load()
    assert cache.cached_devices() is None  # the next fetch asks every region once
    assert "listed" not in cache.section("cloud")


async def test_the_replaced_latch_survives_a_cache_version_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = MemoryStore()
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    cache.set_replaced()
    cache.section("cloud")["auth_token"] = "t"
    await cache.async_save()

    monkeypatch.setattr(storage, "CACHE_VERSION", CACHE_VERSION + 1)
    upgraded = SessionCache(store, "user@example.com")
    await upgraded.async_load()
    assert upgraded.replaced_at is not None
    assert upgraded.section("cloud") == {}


def _populated_document() -> dict[str, Any]:
    return {
        "version": CACHE_VERSION,
        "account": SYNTHETIC.email,
        "openudid": "0123456789abcdef",
        "password": "secret",
        "cloud": {
            "auth_token": "t",
            "key_ident": "k",
            "shared_key": "s",
            "install_ids": _INSTALL_IDS,
        },
        "replaced": {"at": 1},
        "push": {"fcm": {"token": "x"}},
        "stations": {SYNTHETIC.station_sn: {"account_id": "owner", "ciphers": {"40": "ab"}}},
        "devices": [{"device_sn": SYNTHETIC.station_sn}],
        "refresh_attempts": {"owner": 1.0},
        "throttle": {"login": time.time() + 3600, "logins": [time.time() - 60]},
    }


@pytest.mark.parametrize("keep_install_identity", [True, False])
async def test_forget_account_keeps_only_the_throttle_state(keep_install_identity: bool) -> None:
    doc = _populated_document()
    store = MemoryStore(doc)
    await async_forget_account(store, keep_install_identity=keep_install_identity)
    expected = {key: doc[key] for key in ("version", "account", "throttle")}
    if keep_install_identity:
        expected["openudid"] = doc["openudid"]
        expected["cloud"] = {"install_ids": _INSTALL_IDS}
    assert store.data == expected

    empty = MemoryStore()
    await async_forget_account(empty)
    assert empty.data is None  # nothing stored: nothing written


async def test_a_forgotten_account_still_honours_the_login_hold_off() -> None:
    store = MemoryStore(_populated_document())
    await async_forget_account(store)
    cache = SessionCache(store, SYNTHETIC.email)
    await cache.async_load()
    with aioresponses() as mock:
        async with aiohttp.ClientSession() as session:
            api = EufyCloudApi(session, cache, SYNTHETIC.email, "secret")
            with pytest.raises(LoginLimitedError):
                await api.async_login()
        assert not mock.requests


async def test_cached_account_is_the_email_of_the_stored_session() -> None:
    store = MemoryStore()
    assert await async_cached_account(store) is None
    cache = SessionCache(store, "User@Example.com")
    await cache.async_load()
    await cache.async_save()
    assert await async_cached_account(store) == "user@example.com"
    await store.async_save({"version": 0, "account": "user@example.com"})
    assert await async_cached_account(store) is None  # an older layout is not trusted
    await store.async_save({"version": 1, "account": "user@example.com"})
    assert await async_cached_account(store) == "user@example.com"  # migrated on load


@pytest.mark.parametrize(
    "content",
    [b"", past_the_bound({"version": 1}).encode(), b'{"version": "\xff"}'],
    ids=["empty", "deep", "not-utf-8"],  # empty, as after a crash mid-write without fsync
)
async def test_corrupt_cache_file_is_moved_aside(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "cache.json"
    path.write_bytes(content)
    assert await JsonFileStore(path).async_load() is None
    assert (tmp_path / "cache.json.corrupt").exists()
    assert not path.exists()


def _assert_names_the_file_once(err: StorageError, path: Path) -> None:
    """The error names the cache file once, then the OS's reason; the OSError is its cause."""
    cause = err.__cause__
    assert isinstance(cause, OSError)
    assert str(err).count(str(path)) == 1
    assert str(err).endswith(f": {cause.strerror}")


async def test_a_cache_file_that_cannot_be_read_is_a_storage_error(tmp_path: Path) -> None:
    path = tmp_path / "cache.json"
    path.mkdir()  # reading it fails as a permission or disk error would
    with pytest.raises(StorageError, match="could not be read") as caught:
        await JsonFileStore(path).async_load()
    _assert_names_the_file_once(caught.value, path)


async def test_a_damaged_cache_file_that_cannot_be_moved_aside_is_a_storage_error(
    tmp_path: Path,
) -> None:
    path = tmp_path / "cache.json"
    path.write_text("{")
    (tmp_path / "cache.json.corrupt").mkdir()
    (tmp_path / "cache.json.corrupt" / "x").write_text("")  # a target os.replace refuses
    with pytest.raises(StorageError, match="could not be moved aside") as caught:
        await JsonFileStore(path).async_load()
    _assert_names_the_file_once(caught.value, path)
    assert path.read_text() == "{"


def _unwritable(tmp_path: Path, where: str) -> Path:
    """A cache path the store cannot write: the path is a non-empty directory, or its
    parent directory is a file."""
    if where == "target":
        (tmp_path / "cache.json" / "x").mkdir(parents=True)
        return tmp_path / "cache.json"
    (tmp_path / "parent").write_text("")
    return tmp_path / "parent" / "cache.json"


def _temp_files(tmp_path: Path) -> list[Path]:
    """The store's temp files left anywhere under ``tmp_path``."""
    return list(tmp_path.rglob(".cache.json.*"))


@pytest.mark.parametrize("where", ["target", "parent"])
async def test_a_cache_file_that_cannot_be_written_is_a_storage_error(
    tmp_path: Path, where: str
) -> None:
    path = _unwritable(tmp_path, where)
    with pytest.raises(StorageError, match="could not be written") as caught:
        await JsonFileStore(path).async_save({"a": 1})
    _assert_names_the_file_once(caught.value, path)
    assert _temp_files(tmp_path) == []


async def test_a_scheduled_save_logs_a_storage_error_once_without_a_traceback(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = tmp_path / "cache.json"
    cache = SessionCache(JsonFileStore(path), "user@example.com")
    await cache.async_load()
    (path / "x").mkdir(parents=True)  # the file's place is taken by a directory
    cache.schedule_save(0)
    async with asyncio.timeout(5):  # a worker thread writes; it can be done before the loop runs
        while cache._pending_save is not None or cache._saving:
            await asyncio.sleep(0)
    records = [r for r in caplog.records if "session cache not saved" in r.getMessage()]
    assert len(records) == 1
    assert "could not be written" in records[0].getMessage()
    assert records[0].exc_info is None


async def test_save_hands_the_store_a_snapshot() -> None:
    saved: list[dict[str, Any]] = []

    class RecordingStore(MemoryStore):
        async def async_save(self, data: dict[str, Any]) -> None:
            saved.append(data)

    cache = SessionCache(RecordingStore(), "user@example.com")
    await cache.async_load()
    cache.section("cloud")["auth_token"] = "t1"
    await cache.async_save()
    cache.section("cloud")["auth_token"] = "t2"  # a mutation after (or during) the write
    assert saved[0]["cloud"]["auth_token"] == "t1"


class _CountingStore(MemoryStore):
    def __init__(self, *, fail: bool = False) -> None:
        super().__init__()
        self.saves = 0
        self.fail = fail

    async def async_save(self, data: dict[str, Any]) -> None:
        self.saves += 1
        if self.fail:
            raise OSError("disk full")
        await super().async_save(data)


async def test_a_scheduled_save_is_coalesced_and_written_later() -> None:
    store = _CountingStore()
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    cache.section("push")["seen_spans"] = {"a": 1}
    cache.schedule_save(0.01)
    cache.schedule_save(0.01)
    await asyncio.sleep(0)
    assert store.saves == 0
    await asyncio.sleep(0.05)
    assert store.saves == 1
    assert store.data is not None
    assert store.data["push"]["seen_spans"] == {"a": 1}


async def test_an_immediate_save_covers_a_pending_scheduled_one() -> None:
    store = _CountingStore()
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    cache.schedule_save(0.01)
    await cache.async_save()
    await asyncio.sleep(0.03)
    assert store.saves == 1
    assert not cache.cancel_scheduled_save()
    cache.schedule_save(0)  # a cancelled save does not block the next schedule
    await asyncio.sleep(0.01)
    assert store.saves == 2


async def test_a_dropped_scheduled_save_leaves_no_task() -> None:
    """Whoever saves or closes and then ends its event loop leaves nothing running."""
    cache = SessionCache(_CountingStore(), "user@example.com")
    await cache.async_load()
    cache.schedule_save(3600)
    cache.schedule_save(1800)  # replaces the later one
    await cache.async_save()
    cache.schedule_save(3600)
    assert cache.cancel_scheduled_save()
    assert asyncio.all_tasks() == {asyncio.current_task()}


async def test_a_due_save_writes_at_once_or_can_be_dropped() -> None:
    """No gap between a scheduled save's time and its write in which a close misses it."""
    store = _CountingStore()
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    seen: list[tuple[bool, int]] = []
    cache.schedule_save(0)
    asyncio.get_running_loop().call_later(
        0, lambda: seen.append((cache.cancel_scheduled_save(), store.saves))
    )
    await asyncio.sleep(0.01)
    [(dropped, saves)] = seen
    assert dropped is not bool(saves)
    assert store.saves == saves


async def test_a_replaced_scheduled_save_writes_nothing_of_its_own() -> None:
    store = _CountingStore()
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    cache.schedule_save(0.02)
    cache.schedule_save(0)  # replaces it
    await asyncio.sleep(0.05)
    assert store.saves == 1


async def test_the_earliest_scheduled_save_counts() -> None:
    store = _CountingStore()
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    cache.schedule_save(3600)
    cache.schedule_save(0)
    cache.schedule_save(3600)
    await asyncio.sleep(0.01)
    assert store.saves == 1
    assert not cache.cancel_scheduled_save()


@pytest.mark.parametrize("scheduled", [False, True])
@pytest.mark.parametrize("cancelled", [False, True], ids=["failed", "cancelled"])
async def test_a_save_that_did_not_write_leaves_the_scheduled_one_due(
    scheduled: bool, cancelled: bool
) -> None:
    """What a scheduled save was waiting for is not lost with the save that took it over."""
    gate = asyncio.Event()

    class Store(MemoryStore):
        async def async_save(self, data: dict[str, Any]) -> None:
            await gate.wait()
            raise OSError("disk full")

    cache = SessionCache(Store(), "user@example.com")
    await cache.async_load()
    if scheduled:
        cache.schedule_save(3600)
    save = asyncio.create_task(cache.async_save())
    await asyncio.sleep(0)
    if cancelled:
        save.cancel()
    gate.set()
    with pytest.raises(asyncio.CancelledError if cancelled else OSError):
        await save
    assert cache.cancel_scheduled_save() is scheduled


async def test_a_failed_scheduled_save_is_logged_not_raised(
    caplog: pytest.LogCaptureFixture,
) -> None:
    cache = SessionCache(_CountingStore(fail=True), "user@example.com")
    await cache.async_load()
    cache.schedule_save(0)
    await asyncio.sleep(0.01)
    assert "session cache not saved" in caplog.text
    assert not cache.cancel_scheduled_save()  # tried once, not for ever


class _GatedStore(_CountingStore):
    """Each write waits for ``gate``; ``started`` counts the writes begun."""

    def __init__(self, *, fail: bool = False) -> None:
        super().__init__(fail=fail)
        self.gate = asyncio.Event()
        self.started = 0

    async def async_save(self, data: dict[str, Any]) -> None:
        self.started += 1
        await self.gate.wait()
        await super().async_save(data)


async def _loaded(store: Store) -> SessionCache:
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    return cache


async def test_a_closed_cache_writes_nothing_until_it_is_reopened() -> None:
    store = _CountingStore()
    cache = await _loaded(store)
    cache.schedule_save(3600)
    await cache.async_close()
    assert (store.saves, cache.closed) == (1, True)
    assert not cache.cancel_scheduled_save()
    cache.schedule_save(3600)
    assert not cache.cancel_scheduled_save()
    with pytest.raises(StorageError):
        await cache.async_save()
    await cache.async_close()
    assert store.saves == 1

    await cache.async_reopen()
    await cache.async_save()
    cache.schedule_save(0)
    await asyncio.sleep(0.01)
    assert store.saves == 3
    await cache.async_close()
    assert store.saves == 4


async def test_a_close_waits_for_a_save_under_way_and_refuses_those_behind_it() -> None:
    store = _GatedStore()
    cache = await _loaded(store)
    before = asyncio.create_task(cache.async_save())
    await asyncio.sleep(0)
    closes = [asyncio.create_task(cache.async_close()) for _ in range(2)]
    await asyncio.sleep(0)
    behind = asyncio.create_task(cache.async_save())
    await asyncio.sleep(0.01)
    assert store.started == 1
    assert not any(task.done() for task in (before, *closes, behind))
    store.gate.set()
    await asyncio.gather(before, *closes)
    with pytest.raises(StorageError):
        await behind
    assert store.saves == 2


@pytest.mark.parametrize("cut", ["failed", "cancelled"])
async def test_a_second_close_writes_what_the_first_could_not(cut: str) -> None:
    store = _GatedStore(fail=cut == "failed")
    cache = await _loaded(store)
    closing = asyncio.create_task(cache.async_close())
    await asyncio.sleep(0)
    if cut == "cancelled":
        closing.cancel()
    store.gate.set()
    with pytest.raises(OSError if cut == "failed" else asyncio.CancelledError):
        await closing
    with pytest.raises(StorageError, match="closed"):
        await cache.async_save()
    store.fail = False
    assert store.data is None
    await cache.async_close()
    assert store.data is not None


async def test_closing_a_cache_never_loaded_writes_nothing() -> None:
    store = _CountingStore()
    cache = SessionCache(store, "user@example.com")
    await cache.async_close()
    with pytest.raises(StorageError):
        await cache.async_save()
    assert store.saves == 0


async def test_a_call_begun_during_the_last_save_does_not_reopen_the_cache() -> None:
    store = _GatedStore()
    cache = await _loaded(store)
    closing = asyncio.create_task(cache.async_close())
    await asyncio.sleep(0)
    await cache.async_reopen()
    store.gate.set()
    await closing
    assert cache.closed
    assert store.saves == 1
    await cache.async_reopen()
    assert not cache.closed


async def test_save_before_load_merges_over_the_stored_document() -> None:
    store = MemoryStore(
        {
            "version": CACHE_VERSION,
            "account": "user@example.com",
            "openudid": "0011223344556677",
            "cloud": {"auth_token": "kept", "region": "eu"},
            "devices": [{"device_sn": "x"}],
        }
    )
    cache = SessionCache(store, "user@example.com")
    assert cache.openudid != "0011223344556677"  # unloaded: a fresh value was minted
    cache.section("cloud")["region"] = "us"
    await cache.async_save()
    assert cache.loaded
    assert store.data is not None
    assert store.data["openudid"] == "0011223344556677"  # the stored identity wins
    assert store.data["cloud"] == {"auth_token": "kept", "region": "us"}
    assert store.data["devices"] == [{"device_sn": "x"}]
    assert json.loads(json.dumps(store.data)) == store.data


def test_station_cipher_id_defaults_and_validation() -> None:
    cache = SessionCache(MemoryStore(), "test@test.com")
    assert cache.station_cipher_id("T123") == 40
    assert cache.station_named_cipher_id("T123") is None

    cache.set_station_cipher_id("T123", 98)
    assert (cache.station_cipher_id("T123"), cache.station_named_cipher_id("T123")) == (98, 98)

    for invalid in ("invalid", True):
        cache.station("T123")["cipher_id"] = invalid
        assert cache.station_cipher_id("T123") == 40
        assert cache.station_named_cipher_id("T123") is None


async def test_session_cache_presets_roundtrip() -> None:
    store = MemoryStore()
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()

    assert cache.presets("T8030", "T8160") is None

    slots: list[dict[str, Any]] = [
        {"index": 1, "enable": 1, "zoom": 1, "isdefault": 0},
        {"index": 2, "enable": 0, "zoom": 2.0, "isdefault": 1},
    ]
    cache.set_presets("T8030", "T8160", slots)
    assert cache.presets("T8030", "T8160") == slots

    await cache.async_save()

    cache2 = SessionCache(store, "user@example.com")
    await cache2.async_load()
    assert cache2.presets("T8030", "T8160") == slots


async def test_stored_devices_hold_only_what_the_library_reads() -> None:
    hub = {
        "device_sn": SYNTHETIC.station_sn,
        "device_type": 18,
        "device_name": "HomeBase",
        "member": {"admin_user_id": SYNTHETIC.account_id, "email": SYNTHETIC.email},
        "wifi_mac": "00:00:5E:00:53:01",
        "params": [{"param_type": 1101, "param_value": "87", "update_time": 1}],
    }
    on_demand = {
        "device_sn": "T8170P2000012345",
        "device_type": 48,
        "device_name": "SoloCam",
        "bt_mac": "00:00:5E:00:53:02",
        "params": [{"param_type": 1101, "param_value": "87", "update_time": 1}],
    }
    slim_hub = {
        "device_sn": SYNTHETIC.station_sn,
        "device_type": 18,
        "device_name": "HomeBase",
        "member": {"admin_user_id": SYNTHETIC.account_id},
    }
    slim_on_demand = {
        "device_sn": "T8170P2000012345",
        "device_type": 48,
        "device_name": "SoloCam",
        "params": [{"param_type": 1101, "param_value": "87", "update_time": 1}],
    }
    # Stored entries with fields outside the allowlist are reduced on load …
    store = MemoryStore(
        {"version": CACHE_VERSION, "account": "user@example.com", "devices": [hub, on_demand]}
    )
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    assert cache.cached_devices() == [slim_hub, slim_on_demand]
    await cache.async_save()
    assert store.data is not None
    assert store.data["devices"] == [slim_hub, slim_on_demand]
    assert SYNTHETIC.email not in json.dumps(store.data["devices"])
    # … and a fresh list the same way; the params snapshot stays only for on-demand devices.
    cache.set_devices([on_demand, hub])
    assert cache.cached_devices() == [slim_on_demand, slim_hub]


async def test_kept_parameters_are_reduced_to_the_parameter_fields_on_load() -> None:
    lock_sn = "T85L0P2000000001"
    kept = lock_param(6000, "4", 1.0) | {"member_email": SYNTHETIC.email, "extra": 1}
    store = MemoryStore(
        {
            "version": CACHE_VERSION,
            "account": "user@example.com",
            "devices": [{"device_sn": lock_sn, "device_type": 201, "kept_params": [kept, "x"]}],
        }
    )
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    assert cache.cached_devices() == [
        {"device_sn": lock_sn, "device_type": 201, "params": [lock_param(6000, "4", 1.0)]}
    ]


async def test_dropping_kept_parameters_covers_every_entry_of_the_serial() -> None:
    lock_sn = "T85L0P2000000001"
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    twice = {"device_sn": lock_sn, "device_type": 201}
    cache.set_devices([twice, dict(twice)])  # a serial listed twice
    assert cache.set_device_param(lock_sn, 6000, "4", 1.0)  # kept on its first entry
    assert cache.drop_device_params(lock_sn)
    assert cache.cached_devices() == [twice, twice]


def test_the_previous_releases_loader_drops_the_kept_parameters() -> None:
    """A store with kept parameters read by the previous release: its loader reduces each
    entry with ``device_cache_entry`` (an allowlist this branch leaves unchanged), which keeps
    no ``kept_params``, so that release reads the entry as before (no lock state)."""
    assert storage.KEPT_PARAMS_KEY not in CACHED_DEVICE_FIELDS
    entry = {"device_sn": "T85L0P2000000001", "device_type": 201}
    with_kept = entry | {storage.KEPT_PARAMS_KEY: [lock_param(6000, "4", 1.0)]}
    assert device_cache_entry(with_kept, keep_params=False) == entry


def lock_param(param_id: int, value: str, at: float | None) -> dict[str, Any]:
    return {"param_type": param_id, "param_value": value} | (
        {} if at is None else {"update_time": at}
    )


@pytest.mark.parametrize(
    "fetched",
    [
        pytest.param({}, id="no-params"),
        pytest.param({"params": []}, id="empty-params"),
        pytest.param({"params": [lock_param(1912, "3", 9.0)]}, id="other-params-only"),
    ],
)
async def test_a_fetched_entry_without_the_kept_parameter_keeps_it(
    fetched: dict[str, Any],
) -> None:
    lock_sn = "T85L0P2000000001"
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    cache.set_devices([{"device_sn": lock_sn, "device_type": 201}])
    assert cache.set_device_param(lock_sn, 6000, "4", 1.0)
    cache.set_devices([{"device_sn": lock_sn, "device_type": 201} | fetched])
    assert cache.cached_devices() == [
        {"device_sn": lock_sn, "device_type": 201, "params": [lock_param(6000, "4", 1.0)]}
    ]


@pytest.mark.parametrize(
    ("kept_at", "fetched_at", "kept"),
    [
        pytest.param(1.0, "2", True, id="string-fetched-is-undated"),
        pytest.param(1.0, [2], True, id="list-fetched-is-undated"),
        pytest.param(1.0, True, True, id="bool-fetched-is-undated"),
        pytest.param("1", 2.0, False, id="string-kept-is-undated"),
        pytest.param([1], 2.0, False, id="list-kept-is-undated"),
        pytest.param("1", [2], False, id="both-undated"),
        pytest.param(2.0, 2, False, id="equal-dated"),
    ],
)
async def test_a_malformed_update_time_reads_as_undated(
    kept_at: object, fetched_at: object, kept: bool
) -> None:
    """Both sides' ``update_time`` is read as the epoch seconds the rest of the library reads
    (a non-number is undated): an undated fetched copy never replaces a dated kept state, a
    dated one replaces an undated or older one, two undated ones the fetched one; nothing
    raises out of the fetch."""
    lock_sn = "T85L0P2000000001"
    old = {"param_type": 6000, "param_value": "4", "update_time": kept_at}
    store = MemoryStore(
        {
            "version": CACHE_VERSION,
            "account": "user@example.com",
            "devices": [{"device_sn": lock_sn, "device_type": 201, "kept_params": [old]}],
        }
    )
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    new = {"param_type": 6000, "param_value": "3", "update_time": fetched_at}
    cache.set_devices([{"device_sn": lock_sn, "device_type": 201, "params": [new]}])
    (entry,) = cache.cached_devices() or []
    assert entry["params"] == [old if kept else new]


_JSON_VALUES = [None, True, 0, 1.5, "6000", [6000], {"a": 1}, 10**400, float("nan"), float("inf")]
_KEPT = {"param_type": 6000, "param_value": "4", "update_time": 5.0}


@pytest.mark.parametrize(
    "value", _JSON_VALUES, ids=lambda v: "huge-int" if v == 10**400 else repr(v)
)
@pytest.mark.parametrize(
    "slot",
    [
        "device_sn",
        "param_type",
        "update_time",
        "kept_param_type",
        "kept_update_time",
        "stored_device_sn",
    ],
)
async def test_no_json_value_raises_out_of_a_fetched_lists_merge(slot: str, value: object) -> None:
    """Whatever JSON value a fetched entry or a stored kept parameter carries in the fields
    the merge reads, the fetch stores the list and the cache reads it back."""
    lock_sn = "T85L0P2000000001"
    kept = _KEPT | ({"param_type": value} if slot == "kept_param_type" else {})
    kept |= {"update_time": value} if slot == "kept_update_time" else {}
    stored = value if slot == "stored_device_sn" else lock_sn
    store = MemoryStore(
        {
            "version": CACHE_VERSION,
            "account": "user@example.com",
            "devices": [{"device_sn": stored, "device_type": 201, "kept_params": [kept]}],
        }
    )
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    param: dict[str, Any] = {"param_type": 6000, "param_value": "3", "update_time": 9.0}
    if slot in ("param_type", "update_time"):
        param[slot] = value
    entry: dict[str, Any] = {"device_sn": lock_sn, "device_type": 201, "params": [param]}
    if slot == "device_sn":
        entry["device_sn"] = value
    cache.set_devices([entry])
    (listed,) = cache.cached_devices() or []
    assert listed["device_type"] == 201


async def test_an_own_parameter_with_no_integer_id_stays_beside_a_kept_one() -> None:
    """An on-demand device's own parameter snapshot keeps a parameter whose id is no
    integer as it came; a kept parameter replaces only its own id."""
    solo = "T8170P2000012345"
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    odd = {"param_type": [1101], "param_value": "x"}
    own = [odd, lock_param(1101, "87", 1.0)]
    cache.set_devices([{"device_sn": solo, "device_type": 48, "params": own}])
    assert cache.set_device_param(solo, 1101, "90", 5.0)
    (entry,) = cache.cached_devices() or []
    assert entry["params"] == [odd, lock_param(1101, "90", 5.0)]


def _kept_store(serial: str, kept: list[dict[str, object]], device_type: int = 201) -> MemoryStore:
    return MemoryStore(
        {
            "version": CACHE_VERSION,
            "account": "user@example.com",
            "devices": [{"device_sn": serial, "device_type": device_type, "kept_params": kept}],
        }
    )


async def test_a_kept_parameter_with_no_integer_id_hides_no_own_one() -> None:
    """A kept parameter whose id is no integer replaces nothing: an own parameter without
    an integer id stays in the cached view."""
    solo = "T8170P2000012345"
    odd_kept = {"param_type": [1], "param_value": "x", "update_time": 5.0}
    cache = SessionCache(_kept_store(solo, [_KEPT, odd_kept], 48), "user@example.com")
    await cache.async_load()
    own = {"param_type": "x", "param_value": "y"}
    cache.set_devices([{"device_sn": solo, "device_type": 48, "params": [own]}])
    (entry,) = cache.cached_devices() or []
    assert own in entry["params"]


async def test_a_digit_text_parameter_id_is_no_parameter_id() -> None:
    """A fetched parameter whose id is digit text does not count as the kept integer id,
    however new it is."""
    lock_sn = "T85L0P2000000001"
    cache = SessionCache(_kept_store(lock_sn, [_KEPT]), "user@example.com")
    await cache.async_load()
    fetched = {"param_type": "6000", "param_value": "3", "update_time": 9.0}
    cache.set_devices([{"device_sn": lock_sn, "device_type": 201, "params": [fetched]}])
    (entry,) = cache.cached_devices() or []
    assert _KEPT in entry["params"]


async def test_a_bool_parameter_id_is_no_parameter_id() -> None:
    lock_sn = "T85L0P2000000001"
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    cache.set_devices([{"device_sn": lock_sn, "device_type": 201}])
    assert cache.set_device_param(lock_sn, 1, "4", 1.0)
    fetched = {"param_type": True, "param_value": "3", "update_time": 9.0}
    cache.set_devices([{"device_sn": lock_sn, "device_type": 201, "params": [fetched]}])
    (entry,) = cache.cached_devices() or []
    assert entry["params"] == [lock_param(1, "4", 1.0)]


@pytest.mark.parametrize("serial", [[1], {"a": 1}, None, 5], ids=repr)
async def test_an_entry_whose_serial_is_no_text_is_stored_as_it_came(serial: object) -> None:
    """As the cache always stored it: the entry is kept (``CloudDevice`` reads its serial as
    text), and it takes no kept parameters."""
    store = MemoryStore()
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    cache.set_devices([{"device_sn": "T85L0P2000000001", "device_type": 201}])
    assert cache.set_device_param("T85L0P2000000001", 6000, "4", 1.0)
    cache.set_devices([{"device_sn": serial, "device_type": 201}])
    assert cache.cached_devices() == [{"device_sn": serial, "device_type": 201}]


@pytest.mark.parametrize(
    ("kept_at", "fetched_at", "kept"),
    [
        pytest.param(float("nan"), 1.0, False, id="nan-kept-is-undated"),
        pytest.param(float("inf"), 1.0, False, id="infinite-kept-is-undated"),
        pytest.param(5.0, 10**400, True, id="overflowing-fetched-is-undated"),
        pytest.param(5.0, float("nan"), True, id="nan-fetched-is-undated"),
    ],
)
async def test_a_non_finite_update_time_reads_as_undated(
    kept_at: object, fetched_at: object, kept: bool
) -> None:
    lock_sn = "T85L0P2000000001"
    old = _KEPT | {"update_time": kept_at}
    store = MemoryStore(
        {
            "version": CACHE_VERSION,
            "account": "user@example.com",
            "devices": [{"device_sn": lock_sn, "device_type": 201, "kept_params": [old]}],
        }
    )
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    new = {"param_type": 6000, "param_value": "3", "update_time": fetched_at}
    cache.set_devices([{"device_sn": lock_sn, "device_type": 201, "params": [new]}])
    (entry,) = cache.cached_devices() or []
    assert entry["params"][0]["param_value"] == ("4" if kept else "3")


@pytest.mark.parametrize(
    "at", [float("nan"), float("inf"), 10**400], ids=["nan", "inf", "huge-int"]
)
async def test_a_stored_stamp_that_is_no_finite_time_reads_as_none(at: object) -> None:
    store = MemoryStore(
        {"version": CACHE_VERSION, "account": "user@example.com", "replaced": {"at": at}}
    )
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    assert cache.replaced_at is None


async def test_a_kept_parameter_rides_on_its_cached_entry_while_it_is_listed() -> None:
    """A parameter the client keeps for a cached device (a lock's state) is stored with its
    entry (only the parameter fields), survives a reload, reads as one of the entry's
    parameters (replacing the list's own of that id), and stays across fetched lists while
    the device is listed, the newer of it and the list's own."""
    lock_sn = "T85L0P2000000001"
    store = MemoryStore()
    cache = SessionCache(store, "user@example.com")
    await cache.async_load()
    assert not cache.set_device_param(lock_sn, 6000, "4", 1.0)  # no cached list yet
    cache.set_devices(
        [{"device_sn": lock_sn, "device_type": 201, "params": [{"param_type": 6000}]}]
    )
    assert cache.cached_devices() == [{"device_sn": lock_sn, "device_type": 201}]
    assert cache.set_device_param(lock_sn, 6000, "4", 1700000000.0)
    assert not cache.set_device_param(lock_sn, 6000, "4", 1700000000.0)  # unchanged
    assert not cache.set_device_param("T85L0P2000000002", 6000, "4", None)  # not listed
    assert not cache.set_device_param(lock_sn, 6000, "3", 1699999999.0)  # older than the kept
    assert cache.set_device_param(lock_sn, 6000, "3", 1700000000.0)  # as old, another value
    assert cache.set_device_param(lock_sn, 6000, "4", None)
    assert cache.set_device_param(lock_sn, 6000, "3", None)
    assert cache.set_device_param(lock_sn, 1912, "4", 2.0)
    await cache.async_save()
    reloaded = SessionCache(store, "user@example.com")
    await reloaded.async_load()
    assert reloaded.cached_devices() == [
        {
            "device_sn": lock_sn,
            "device_type": 201,
            "params": [
                {"param_type": 6000, "param_value": "3"},
                {"param_type": 1912, "param_value": "4", "update_time": 2.0},
            ],
        }
    ]
    # A fetched list keeps them for a device still listed, each replaced by the list's own
    # when that is at least as new; a device no longer listed loses them.
    fetched = [
        {"device_sn": lock_sn, "device_type": 201, "params": [lock_param(6000, "4", None)]},
    ]
    reloaded.set_devices(fetched)  # undated over undated: the list's
    assert reloaded.cached_devices() == [
        {
            "device_sn": lock_sn,
            "device_type": 201,
            "params": [lock_param(6000, "4", None), lock_param(1912, "4", 2.0)],
        }
    ]
    fetched[0]["params"] = [lock_param(1912, "3", 1.0), lock_param(6000, "3", 9.0)]
    reloaded.set_devices(fetched)  # older than the kept 1912; dated over undated 6000
    assert reloaded.cached_devices() == [
        {
            "device_sn": lock_sn,
            "device_type": 201,
            "params": [lock_param(6000, "3", 9.0), lock_param(1912, "4", 2.0)],
        }
    ]
    fetched[0]["params"] = [lock_param(1912, "7", 2.0), lock_param(6000, "4", None)]
    reloaded.set_devices(fetched)  # as new: the list's; undated never over dated
    assert reloaded.cached_devices() == [
        {
            "device_sn": lock_sn,
            "device_type": 201,
            "params": [lock_param(6000, "3", 9.0), lock_param(1912, "7", 2.0)],
        }
    ]
    fetched[0]["params"] = [{"param_type": 1912, "update_time": 99.0}]
    reloaded.set_devices(fetched)  # a parameter without a value replaces nothing
    assert reloaded.cached_devices() == [
        {
            "device_sn": lock_sn,
            "device_type": 201,
            "params": [lock_param(6000, "3", 9.0), lock_param(1912, "7", 2.0)],
        }
    ]
    assert not reloaded.drop_device_params("T85L0P2000000002")  # keeps none
    assert reloaded.drop_device_params(lock_sn)
    assert not reloaded.drop_device_params(lock_sn)
    assert reloaded.cached_devices() == [{"device_sn": lock_sn, "device_type": 201}]
    reloaded.set_devices([{"device_sn": "T85L0P2000000002", "device_type": 201}])
    reloaded.set_devices([{"device_sn": lock_sn, "device_type": 201}])
    assert reloaded.cached_devices() == [{"device_sn": lock_sn, "device_type": 201}]
    solo = "T8170P2000012345"  # an on-demand device: the entry keeps its own params
    own = [{"param_type": 1101, "param_value": "87"}, {"param_type": 1224, "param_value": "1"}]
    reloaded.set_devices([{"device_sn": solo, "device_type": 48, "params": own}])
    assert reloaded.set_device_param(solo, 1101, "90", 5.0)
    assert reloaded.cached_devices() == [
        {
            "device_sn": solo,
            "device_type": 48,
            "params": [own[1], {"param_type": 1101, "param_value": "90", "update_time": 5.0}],
        }
    ]
    solo = "T8170P2000012346"
    own = [lock_param(1101, "87", 9.0)]
    reloaded.set_devices([{"device_sn": solo, "device_type": 48, "params": own}])
    assert not reloaded.set_device_param(solo, 1101, "90", 5.0)  # older than the entry's own
    assert reloaded.set_device_param(solo, 1224, "1", 5.0)  # another parameter


@pytest.mark.parametrize(
    ("err", "reason"),
    [
        (PermissionError(13, "Permission denied", "/x"), "Permission denied"),
        (OSError("disk gone"), "disk gone"),
        (OSError(), "OSError"),
        (OSError(5, ""), "[Errno 5] "),
    ],
)
def test_a_storage_error_always_names_a_reason(err: OSError, reason: str) -> None:
    assert storage._reason(err) == reason


@pytest.mark.parametrize("carrier", ["listed", "kept"])
@pytest.mark.parametrize(
    ("value", "at", "known_before", "copied", "written"),
    [
        ("3", 90.0, 100.5, False, True),
        ("3", 90.0, 100.5, True, True),
        ("3", 90.0, 100.0, False, False),
        ("3", 90.0, 0.0, False, False),
        ("4", 90.0, 100.5, False, False),
        ("4", 110.0, 110.5, False, True),
        ("4", 110.0, 110.5, True, False),
        ("3", 110.0, 110.5, True, True),
    ],
    ids=[
        "known",
        "known-copy",
        "not-known",
        "says-nothing-known",
        "same-value-older",
        "same-value-newer",
        "same-value-copy",
        "newer-copy",
    ],
)
async def test_a_reading_replaces_a_later_dated_value_it_was_taken_knowing(
    *, carrier: str, value: str, at: float, known_before: float, copied: bool, written: bool
) -> None:
    """The entry carries "4" dated 100 s."""
    solo = "T8170P2000012346"
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    listed = [lock_param(6000, "4", 100.0)] if carrier == "listed" else []
    cache.set_devices([{"device_sn": solo, "device_type": 48, "params": listed}])
    if carrier == "kept":
        assert cache.set_device_param(solo, 6000, "4", 100.0)
    done = cache.set_device_param(solo, 6000, value, at, known_before=known_before, copied=copied)
    assert done is written
    (entry,) = cache.cached_devices() or []
    assert entry["params"] == [lock_param(6000, *((value, at) if written else ("4", 100.0)))]


async def test_a_value_the_list_gives_as_a_number_is_the_same_value() -> None:
    """An older time of the same state does not replace the later one."""
    solo = "T8170P2000012346"
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    listed = [{"param_type": 6000, "param_value": 4, "update_time": 100}]
    cache.set_devices([{"device_sn": solo, "device_type": 48, "params": listed}])
    assert not cache.set_device_param(solo, 6000, "4", 90.0, known_before=100.5)
    (entry,) = cache.cached_devices() or []
    assert [p["update_time"] for p in entry["params"]] == [100]


@pytest.mark.parametrize("carried", [None, [{"param_type": 6000, "param_value": "4"}]])
async def test_a_copy_of_the_list_is_not_kept_over_an_undated_or_a_missing_value(
    carried: list[dict[str, Any]] | None,
) -> None:
    solo = "T8170P2000012346"
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    cache.set_devices([{"device_sn": solo, "device_type": 48, "params": carried or []}])
    assert not cache.set_device_param(solo, 6000, "3", 90.0, known_before=100.0, copied=True)
    (entry,) = cache.cached_devices() or []
    assert entry.get("params", []) == (carried or [])


@pytest.mark.parametrize("carrier", ["listed", "kept"])
@pytest.mark.parametrize(("ahead", "refused"), [(-1.0, True), (0.0, True), (1.0, False)])
async def test_a_carried_time_ahead_of_the_clock_keeps_no_reading_out(
    monkeypatch: pytest.MonkeyPatch, carrier: str, ahead: float, refused: bool
) -> None:
    """A reading older than the one the entry carries (the list's own or the kept one) is
    refused up to a carried time of now; one dated after now refuses nothing."""
    now, solo = 1_700_000_100.0, "T8170P2000012346"
    monkeypatch.setattr(storage, "time", SimpleNamespace(time=lambda: now))
    cache = SessionCache(MemoryStore(), "user@example.com")
    await cache.async_load()
    listed = [lock_param(1101, "87", now + ahead)] if carrier == "listed" else []
    cache.set_devices([{"device_sn": solo, "device_type": 48, "params": listed}])
    if carrier == "kept":
        assert cache.set_device_param(solo, 1101, "87", now + ahead)
    assert cache.set_device_param(solo, 1101, "90", now - 5) is not refused
    (entry,) = cache.cached_devices() or []
    assert [p["param_value"] for p in entry["params"]] == ["87" if refused else "90"]


# ── refused passwords ────────────────────────────────────────────────────────


async def test_a_refused_password_is_stored_as_a_slow_salted_hash() -> None:
    """One salt per document, so that a password is hashed once however many are refused."""
    documents = []
    for _ in range(2):
        store = MemoryStore()
        cache = SessionCache(store, SYNTHETIC.email)
        await cache.async_load()
        for password in ("one", "two", "one"):
            await cache.async_refuse_password(password)
        await cache.async_save()
        assert store.data is not None
        documents.append(store.data["refused_passwords"].split("$"))
    (salt, one, two), (other_salt, *_) = documents
    assert len(salt) == 32
    assert salt != other_salt
    for password, stored in (("one", one), ("two", two)):
        slow = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 600_000)
        assert stored == slow.hex()


async def test_a_given_password_is_hashed_once_and_off_the_event_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    threads: list[int] = []

    def slow(*_args: object) -> bytes:
        threads.append(threading.get_ident())
        return b"hash"

    monkeypatch.setattr(hashlib, "pbkdf2_hmac", slow)
    store = MemoryStore()
    cache = SessionCache(store, SYNTHETIC.email)
    cache.given_password = "given"
    await cache.async_load()
    assert not cache.password_refused("given")
    assert threads == []  # none was refused
    await cache.async_refuse_password("other")
    await cache.async_save()
    after_restart = SessionCache(store, SYNTHETIC.email)
    after_restart.given_password = "another"  # a password hashed in this process stays so
    await after_restart.async_load()
    assert len(threads) == 3
    for held, given in ((cache, "given"), (after_restart, "another")):
        assert [held.password_refused(given) for _ in range(3)] == [True] * 3
        assert not held.password_refused("")
    assert len(threads) == 3
    assert threading.get_ident() not in threads


@pytest.mark.parametrize("stored", [None, "", "salt", 5, ["salt"], {"a": 1}])
async def test_a_record_of_refused_passwords_it_cannot_read_refuses_none(stored: object) -> None:
    doc = {"version": CACHE_VERSION, "account": SYNTHETIC.email, "refused_passwords": stored}
    cache = SessionCache(MemoryStore(doc), SYNTHETIC.email)
    cache.given_password = "one"
    await cache.async_load()
    assert not cache.password_refused("one")
    await cache.async_refuse_password("one")
    assert cache.password_refused("one")


async def test_a_password_with_a_byte_that_is_no_text_can_be_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(storage, "HASH_ROUNDS", 1)
    cache = SessionCache(MemoryStore(), SYNTHETIC.email)
    cache.given_password = "caf\udce9"
    await cache.async_refuse_password("another")
    await cache.async_save()
    await cache.async_load()
    assert not cache.password_refused("caf\udce9")
    await cache.async_refuse_password("caf\udce9")
    assert cache.password_refused("caf\udce9")
    assert not cache.password_refused("caf")


async def test_refused_passwords_stay_with_the_account(monkeypatch: pytest.MonkeyPatch) -> None:
    """Over a change of the layout, not for another account nor once it is forgotten."""
    monkeypatch.setattr(storage, "HASH_ROUNDS", 1)
    store = MemoryStore()
    cache = SessionCache(store, SYNTHETIC.email)
    await cache.async_refuse_password("one")
    await cache.async_save()
    assert store.data is not None
    old_layout = MemoryStore({**store.data, "version": CACHE_VERSION + 1})
    for held, account, refused in (
        (old_layout, SYNTHETIC.email, True),
        (store, "other@example.com", False),
    ):
        cache = SessionCache(held, account)
        await cache.async_load()
        assert cache.password_refused("one") is refused
    await async_forget_account(store)
    assert "refused_passwords" not in store.data
