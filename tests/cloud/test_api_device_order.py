"""The order of the device lists the cloud client returns: a list has the number it was stored
under, and each login scope's part of it is the answer asked for last."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any

import aiohttp
import pytest

from eufy_home_security.cloud.api import EufyCloudApi
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.exceptions import CommunicationError, StorageError
from eufy_home_security.storage import MemoryStore, SessionCache
from eufy_home_security.testing import SYNTHETIC, camera_device, station_device
from tests.held_cloud import HeldCloud

GARAGE = "T8030P2000054321"


class SlowStore(MemoryStore):
    """A store whose writes wait while ``open`` is not set, and fail while ``broken``."""

    def __init__(self) -> None:
        super().__init__()
        self.broken = False
        self.open = asyncio.Event()
        self.open.set()

    async def async_save(self, data: dict[str, Any]) -> None:
        await self.open.wait()
        if self.broken:
            raise StorageError("disk full")
        await super().async_save(data)


async def _client(**kwargs: Any) -> tuple[HeldCloud, SlowStore, SessionCache, EufyCloudApi]:
    """A client after its first list."""

    def no_http() -> aiohttp.ClientSession:
        raise AssertionError("no request leaves the fake")

    cloud = HeldCloud(devices=[station_device(), camera_device()], **kwargs)
    store = SlowStore()
    cache = SessionCache(store, SYNTHETIC.email)
    await cache.async_load()
    api = cloud.make_api(no_http, cache, SYNTHETIC.email, SYNTHETIC.password)
    await api.async_get_devices()
    assert api.device_list_order == 1
    return cloud, store, cache, api


async def test_overlapping_fetches_return_each_its_own_order() -> None:
    """Also when the cached list was replaced again before the first one was saved."""
    cloud, store, cache, api = await _client()

    def cached_name() -> str:
        return str((cache.cached_devices() or [])[1]["device_name"])

    async def fetch() -> tuple[int, str]:
        devices = await api.async_get_devices(refresh=True)
        return api.device_list_order, devices[1].name

    store.open.clear()
    async with asyncio.timeout(10):
        cloud.devices[1]["device_name"] = "Side"
        first = asyncio.create_task(fetch())
        while cached_name() != "Side":
            await asyncio.sleep(0)
        cloud.devices[1]["device_name"] = "Back"
        second = asyncio.create_task(fetch())
        while cached_name() != "Back":
            await asyncio.sleep(0)
        store.open.set()
        assert [await first, await second] == [(2, "Side"), (3, "Back")]


@pytest.mark.parametrize("source", ["cache", "fallback", "unsent"])
async def test_a_list_read_from_the_cache_has_the_order_it_was_cached_under(source: str) -> None:
    """Also one whose own fetch raised after it was cached: the store refused it."""
    cloud, store, _, api = await _client()
    if source == "unsent":
        cloud.devices = []
    store.broken = True
    with pytest.raises(StorageError):
        await api.async_get_devices(refresh=True)
    store.broken = False
    if source == "fallback":
        cloud.call_errors.append(CommunicationError("no answer"))
    await api.async_get_devices(refresh=source != "cache")
    assert (api.device_list_source, api.device_list_order) == (source, 2)


def _names(devices: Sequence[CloudDevice]) -> list[str]:
    return [d.name for d in devices]


async def test_an_answer_asked_for_first_does_not_replace_a_later_one() -> None:
    """However late it comes: neither in the list returned nor in the cached one."""
    cloud, _, cache, api = await _client()
    async with asyncio.timeout(10):
        cloud.devices[1]["device_name"] = "Side"
        held = cloud.hold()
        first = asyncio.create_task(api.async_get_devices(refresh=True))
        await held.read.wait()
        cloud.devices[1]["device_name"] = "Back"
        later = await api.async_get_devices(refresh=True)
        held.release()
        earlier = await first
    assert _names(earlier) == _names(later) == ["Home Base", "Back"]
    assert (cache.cached_devices() or [])[1]["device_name"] == "Back"


async def test_the_later_answer_counts_per_login_scope() -> None:
    """Of two overlapping lists, the later one asked before the earlier one's second scope: each
    scope shows what was asked of it last."""
    cloud, _, cache, api = await _client(region_devices={"us": [station_device(GARAGE)]})
    async with asyncio.timeout(10):
        cloud.devices[1]["device_name"] = "Side"
        held = cloud.hold()
        first = asyncio.create_task(api.async_get_devices(refresh=True))
        await held.read.wait()
        cloud.devices[1]["device_name"] = "Back"
        await api.async_get_devices(refresh=True)
        cloud.region_devices["us"][0]["device_name"] = "Shed"
        held.release()
        earlier = await first
    assert _names(earlier) == ["Home Base", "Back", "Shed"]
    cached = [d["device_name"] for d in cache.cached_devices() or []]
    assert cached == ["Home Base", "Back", "Shed"]


async def test_a_later_request_that_failed_leaves_the_earlier_answer() -> None:
    cloud, _, _, api = await _client()
    async with asyncio.timeout(10):
        cloud.devices[1]["device_name"] = "Side"
        held = cloud.hold()
        first = asyncio.create_task(api.async_get_devices(refresh=True))
        await held.read.wait()
        cloud.call_errors.append(CommunicationError("no answer"))
        await api.async_get_devices(refresh=True)
        assert api.device_list_source == "fallback"
        held.release()
        assert _names(await first) == ["Home Base", "Side"]


async def test_a_scope_that_lists_nothing_in_the_later_answer_stays_suspended() -> None:
    cloud, _, _, api = await _client()
    async with asyncio.timeout(10):
        held = cloud.hold()
        first = asyncio.create_task(api.async_get_devices(refresh=True))
        await held.read.wait()
        cloud.devices = []
        await api.async_get_devices(refresh=True)
        held.release()
        assert await first == []
    assert "eu" in api.suspended_regions()
