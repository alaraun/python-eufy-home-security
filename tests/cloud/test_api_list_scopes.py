"""The login scopes a device-list fetch covers, and the fetch that may not log in."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

import aiohttp
import pytest

from eufy_home_security.cloud.api import EufyCloudApi
from eufy_home_security.cloud.models import CloudDevice, DeviceListScopes
from eufy_home_security.exceptions import (
    CommunicationError,
    EufySecurityError,
    NoCachedSessionError,
    SessionReplacedError,
)
from eufy_home_security.storage import MemoryStore, SessionCache
from eufy_home_security.testing import SYNTHETIC, FakeCloud, camera_device, station_device

GARAGE = "T8030P2000054321"


def _ended() -> EufySecurityError:
    """The cloud's answer to a session it no longer accepts."""
    return FakeCloud.refusal(401, 401, "token expired")


class Account:
    """An account with devices under two regions (``eu``: the home, ``us``: the garage) after
    its first list."""

    def __init__(self, **options: Any) -> None:
        self.cloud = FakeCloud(
            devices=[station_device(), camera_device()],
            region_devices={"us": [station_device(GARAGE, name="Garage")]},
        )
        self.options = options
        self.cache = SessionCache(MemoryStore(), SYNTHETIC.email)
        self.api = self.new_api()

    def new_api(self, **options: Any) -> EufyCloudApi:
        def no_http() -> aiohttp.ClientSession:
            raise AssertionError("no request leaves the fake")

        return self.cloud.make_api(
            no_http, self.cache, SYNTHETIC.email, SYNTHETIC.password, **{**self.options, **options}
        )

    async def start(self) -> None:
        await self.cache.async_load()
        await self.api.async_get_devices()
        self.cloud.calls.clear()

    def drop_session(self, scope: str) -> None:
        """``scope`` holds no session, in a client started after that."""
        del self.cache.section("cloud")["sessions"][scope]
        self.api = self.new_api()

    def rename(self) -> None:
        """Both stations' names from the cloud's next answer on."""
        self.cloud.devices[0]["device_name"] = "New home"
        self.cloud.region_devices["us"][0]["device_name"] = "New garage"


def _names(devices: Sequence[CloudDevice]) -> dict[str | None, str]:
    return {d.region: d.name for d in devices if d.is_station}


async def test_a_fetched_list_names_the_scopes_it_covers() -> None:
    account = Account()
    before = account.api.device_list_scopes
    assert before is None
    await account.start()
    assert account.api.device_list_scopes == DeviceListScopes(answered=("eu", "us"))
    account.cloud.region_devices.clear()
    await account.api.async_fetch_devices()  # now "us" lists nothing
    assert account.api.device_list_scopes == DeviceListScopes(answered=("eu", "us"))
    await account.api.async_fetch_devices()
    scopes = account.api.device_list_scopes
    assert scopes == DeviceListScopes(answered=("eu",), suspended=("us",))
    assert (scopes.complete, scopes.left_out) == (True, ())


async def test_a_fetch_without_a_login_leaves_out_a_scope_without_a_session() -> None:
    account = Account()
    await account.start()
    account.drop_session("us")
    account.rename()
    devices = await account.api.async_get_devices(refresh=True, login=False)
    assert account.cloud.calls == ["devices", "houses"]
    assert _names(devices) == {"eu": "New home", "us": "Garage"}
    scopes = account.api.device_list_scopes
    assert scopes == DeviceListScopes(answered=("eu",), not_asked=("us",))
    assert (scopes.complete, scopes.left_out) == (False, ("us",))
    assert account.api.device_list_source == "fetched"
    assert {d["device_sn"] for d in account.cache.cached_devices() or []} == {
        SYNTHETIC.station_sn,
        SYNTHETIC.camera_sn,
        GARAGE,
    }


async def test_a_fetch_without_a_login_does_not_renew_a_session_the_cloud_ended() -> None:
    account = Account()
    await account.start()
    account.rename()
    account.cloud.call_errors = [_ended()]
    devices = await account.api.async_fetch_devices(login=False)
    assert not [c for c in account.cloud.calls if c.startswith("login")]
    assert _names(devices) == {"eu": "Home Base", "us": "New garage"}
    scopes = account.api.device_list_scopes
    assert scopes == DeviceListScopes(answered=("us",), failed=("eu",))
    assert (scopes.complete, scopes.left_out) == (False, ("eu",))
    account.cloud.call_errors = [_ended()]
    await account.api.async_fetch_devices()
    assert [c for c in account.cloud.calls if c.startswith("login")] == ["login"]
    assert account.api.device_list_scopes == DeviceListScopes(answered=("eu", "us"))


@pytest.mark.parametrize("request_no", [1, 2, 3], ids=["account list", "houses", "a house"])
async def test_no_request_of_a_fetch_without_a_login_renews_the_session(
    monkeypatch: pytest.MonkeyPatch, request_no: int
) -> None:
    account = Account(region="eu")
    account.cloud.houses = [{"house_id": "house-1", "house_name": "Home"}]
    await account.start()
    answer, asked = account.cloud._answer, 0

    async def ended(path: str, payload: Mapping[str, Any]) -> Any:
        nonlocal asked
        asked += 1
        if asked == request_no:
            account.cloud.call_errors = [_ended()]
        return await answer(path, payload)

    monkeypatch.setattr(account.cloud, "_answer", ended)
    with pytest.raises(NoCachedSessionError):
        await account.api.async_fetch_devices(login=False)
    assert account.cloud.calls == ["devices", "houses", "house:house-1"][:request_no]


@pytest.mark.parametrize("held", [True, False], ids=["ended", "none"])
async def test_a_fetch_without_a_login_raises_when_no_scope_answers(held: bool) -> None:
    account = Account(region="eu")
    await account.start()
    account.rename()
    if held:
        account.cloud.call_errors = [_ended()]
    else:
        account.drop_session("eu")
    with pytest.raises(NoCachedSessionError, match="for eu; not logging in"):
        await account.api.async_get_devices(refresh=True, login=False)
    assert account.cloud.calls == (["devices"] if held else [])
    assert (account.cache.cached_devices() or [])[0]["device_name"] == "Home Base"


async def test_a_fetch_without_a_login_says_the_session_was_taken_over() -> None:
    account = Account()
    await account.start()
    account.cache.set_replaced()
    account.drop_session("eu")
    account.drop_session("us")
    with pytest.raises(SessionReplacedError):
        await account.api.async_fetch_devices(login=False)


async def test_a_fetch_without_a_login_looks_up_no_country(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An extra country whose lookup had failed gets no scope and no login from it; the list
    names it as not asked."""
    account = Account(country="DE")
    account.cloud.country_regions = {"DE": "eu", "CH": "eu"}
    await account.start()
    account.api = account.new_api(country=["DE", "CH"])
    looked_up: list[str] = []
    home = account.api._lookup_home_region

    async def noted(country: str) -> str | None:
        looked_up.append(country)
        return await home(country)

    monkeypatch.setattr(account.api, "_lookup_home_region", noted)
    await account.api.async_fetch_devices(login=False)
    assert looked_up == []
    assert account.cloud.calls == ["devices", "houses"]
    assert account.api.device_list_scopes == DeviceListScopes(answered=("eu",), not_asked=("CH",))
    await account.api.async_fetch_devices()
    assert "CH" in looked_up
    assert [c for c in account.cloud.calls if c.startswith("login")] == ["login@eu:CH"]


async def test_an_unanswered_fetch_without_a_login_falls_back_to_the_cached_list() -> None:
    account = Account()
    await account.start()
    before = account.api.device_list_scopes
    account.cloud.call_errors = [CommunicationError("no answer")]
    devices = await account.api.async_get_devices(refresh=True, login=False)
    assert _names(devices) == {"eu": "Home Base", "us": "Garage"}
    assert account.api.device_list_source == "fallback"
    assert account.api.device_list_scopes is before


async def test_an_answer_wins_over_what_a_left_out_scope_listed_last(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A station that moved to the scope that answers is that scope's, and no double listing."""
    account = Account()
    await account.start()
    account.cloud.region_devices["us"].append(station_device(name="Moved"))
    account.drop_session("eu")
    caplog.clear()
    devices = await account.api.async_fetch_devices(login=False)
    moved = [d for d in devices if d.device_sn == SYNTHETIC.station_sn]
    assert [(d.region, d.name) for d in moved] == [("us", "Moved")]
    assert "is listed by" not in caplog.text
