"""A closed client writes nothing more to its store, whatever call was still running."""

from __future__ import annotations

import asyncio
import contextlib
import copy
from collections.abc import AsyncIterator, Awaitable, Callable
from types import SimpleNamespace
from typing import Any

import pytest

from eufy_home_security import EufySecurity, async_forget_account
from eufy_home_security.exceptions import EufySecurityError, NoCachedSessionError, StorageError
from eufy_home_security.testing import SYNTHETIC

from .countries import SERIALS, Account, country_account


@pytest.fixture
async def account(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Account]:
    async with country_account(monkeypatch) as ready:
        await ready.set_up("EE")
        yield ready


class Held:
    """Holds the first request to ``endpoint`` until ``release``."""

    def __init__(self, account: Account, endpoint: str) -> None:
        self.entered, self.release = asyncio.Event(), asyncio.Event()
        self._endpoint = endpoint
        account.mega.call_hook = self._hook

    def _hook(self, endpoint: str) -> Awaitable[object] | None:
        if endpoint != self._endpoint or self.entered.is_set():
            return None
        self.entered.set()
        return self.release.wait()


def _logins(account: Account) -> int:
    return len(account.doc["throttle"].get("logins", {}).get("eu", []))


async def _late(call: asyncio.Task[Any], held: Held) -> BaseException | None:
    """Let ``call`` go on; the error it ends with."""
    held.release.set()
    await asyncio.wait({call})
    return call.exception()


async def _closed_during_a_login(
    account: Account, endpoint: str = "login"
) -> tuple[asyncio.Task[None], Held]:
    """A forced login held at ``endpoint`` while its client is closed: its task."""
    eufy = (await account.start("EE")).eufy
    held = Held(account, endpoint)
    login = asyncio.create_task(eufy.async_login(force=True))
    await held.entered.wait()
    await eufy.async_close()
    return login, held


async def test_a_login_answered_after_the_close_brings_no_forgotten_account_back(
    account: Account,
) -> None:
    async with asyncio.timeout(5):
        login, held = await _closed_during_a_login(account)
        await async_forget_account(account.store)
        forgotten = copy.deepcopy(account.doc)
        error = await _late(login, held)
    assert account.mega.abs == ["EE"]
    assert account.doc == forgotten
    assert isinstance(error, StorageError)
    assert "closed meanwhile; nothing was saved" in str(error)
    assert "password" not in forgotten
    assert _logins(account) == 1  # counted before it was sent


async def test_a_login_answered_after_a_reload_leaves_the_new_client_its_store(
    account: Account,
) -> None:
    """The late login ends the session the new client uses (one per install id): that
    client logs in once more by itself, and both logins are in the budget."""
    async with asyncio.timeout(5):
        login, held = await _closed_during_a_login(account)
        new = (await account.start("EE")).eufy
        new.cache.set_cipher_key(SERIALS["EE"], 40, "ab" * 32)
        await new.cache.async_save()
        saved = copy.deepcopy(account.doc)
        error = await _late(login, held)
        assert account.doc == saved
        assert isinstance(error, StorageError)

        assert account.mega.abs == ["EE"]
        await new.async_discover(refresh=True)
        assert new.device_list_source == "fetched"
        await new.async_close()
    assert account.mega.abs == ["EE", "EE"]
    assert _logins(account) == 2
    assert account.doc["stations"][SERIALS["EE"]]["ciphers"] == {"40": "ab" * 32}
    session = account.cloud["sessions"]["eu"]
    assert session["auth_token"].endswith("-EE-3")  # set-up, the late one, the new client's


async def test_a_login_not_sent_before_the_close_is_not_sent_after_it(account: Account) -> None:
    """It could not be counted in the login budget."""
    async with asyncio.timeout(5):
        login, held = await _closed_during_a_login(account, "exchange")
        saved = copy.deepcopy(account.doc)
        error = await _late(login, held)
    assert account.mega.abs == []
    assert account.doc == saved
    assert isinstance(error, StorageError)
    assert _logins(account) == 0


async def test_a_list_answered_after_the_close_is_not_saved(account: Account) -> None:
    eufy = (await account.start("EE")).eufy
    held = Held(account, "devices")
    async with asyncio.timeout(5):
        listing = asyncio.create_task(eufy.async_discover(refresh=True))
        await held.entered.wait()
        await eufy.async_close()
        await async_forget_account(account.store)
        forgotten = copy.deepcopy(account.doc)
        error = await _late(listing, held)
    assert account.doc == forgotten
    assert isinstance(error, StorageError)
    assert eufy.stations == {}


async def _login(eufy: EufySecurity) -> None:
    await eufy.async_login(force=True)


async def _reauthenticate(eufy: EufySecurity) -> None:
    await eufy.async_reauthenticate(SYNTHETIC.password)


async def _discover(eufy: EufySecurity) -> None:
    assert len(await eufy.async_discover(refresh=True)) == 1


async def _refresh(eufy: EufySecurity) -> None:
    await eufy.async_discover()
    await eufy.async_close()
    await eufy.async_refresh_cloud_state()


async def _probe(eufy: EufySecurity) -> None:
    await eufy.async_probe_cloud_session()


async def _reset(eufy: EufySecurity) -> None:
    await eufy.async_reset_key_refresh()


async def _firmware(eufy: EufySecurity) -> None:
    await eufy.async_firmware_updates(refresh=True)


@pytest.mark.parametrize(
    "call", [_login, _reauthenticate, _discover, _refresh, _probe, _reset, _firmware]
)
async def test_a_call_begun_after_the_close_uses_the_client_on(
    account: Account, call: Callable[[EufySecurity], Awaitable[None]]
) -> None:
    eufy = (await account.start("EE")).eufy
    await eufy.async_close()
    account.store.data = None
    await call(eufy)
    assert account.doc["password"] == SYNTHETIC.password  # it saved
    account.store.data = None
    await eufy.async_close()
    assert account.doc["password"] == SYNTHETIC.password  # and so does its next close


async def test_a_look_at_a_closed_client_does_not_let_a_running_call_save(
    account: Account,
) -> None:
    eufy = (await account.start("EE")).eufy
    held = Held(account, "login")
    async with asyncio.timeout(5):
        login = asyncio.create_task(eufy.async_login(force=True))
        await held.entered.wait()
        await eufy.async_close()
        saved = copy.deepcopy(account.doc)
        await eufy.async_cloud_status()
        await eufy.async_cache_summary()
        with pytest.raises(NoCachedSessionError, match="the client is closed"):
            await eufy.async_try_countries(["CH"])
        error = await _late(login, held)
    assert account.doc == saved
    assert isinstance(error, StorageError)


async def test_what_a_closed_clients_station_still_asks_saves_nothing(account: Account) -> None:
    """A session's key, wake, identity and recording key lookups, and a write's fresh record."""
    serial = SERIALS["EE"]
    eufy = (await account.start("EE")).eufy
    device: Any = SimpleNamespace(device_sn=serial, rendezvous_servers=("192.0.2.1",))
    lookups: list[Callable[[], Awaitable[object]]] = [
        lambda: eufy._credential_provider(serial)(refresh=False, cipher_id=41),
        eufy._wake_provider(device),
        eufy._identity_provider(serial),
        lambda: eufy._e2e_key_provider(serial)(41),
        lambda: eufy._read_station_record(serial),
    ]
    await eufy.async_close()
    await async_forget_account(account.store)
    forgotten = copy.deepcopy(account.doc)
    for lookup in lookups:
        with contextlib.suppress(EufySecurityError):
            await lookup()
        assert account.doc == forgotten
        assert eufy.cache.closed


async def test_a_call_begun_during_the_last_save_does_not_open_the_cache_again(
    account: Account, monkeypatch: pytest.MonkeyPatch
) -> None:
    eufy = (await account.start("EE")).eufy
    writing, written = asyncio.Event(), asyncio.Event()
    save = account.store.async_save

    async def slow(data: dict[str, Any]) -> None:
        writing.set()
        await written.wait()
        await save(data)

    monkeypatch.setattr(account.store, "async_save", slow)
    held = Held(account, "login")
    async with asyncio.timeout(5):
        closing = asyncio.create_task(eufy.async_close())
        await writing.wait()
        login = asyncio.create_task(eufy.async_login(force=True))
        await asyncio.sleep(0)
        written.set()
        await closing
        await async_forget_account(account.store)
        forgotten = copy.deepcopy(account.doc)
        error = await _late(login, held)
    assert account.doc == forgotten
    assert isinstance(error, StorageError)
