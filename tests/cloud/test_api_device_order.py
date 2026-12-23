"""The order of the device lists the cloud client returns: a list has the number it was stored
under."""

from __future__ import annotations

import asyncio
from typing import Any

import aiohttp
import pytest

from eufy_home_security.cloud.api import EufyCloudApi
from eufy_home_security.exceptions import CommunicationError, StorageError
from eufy_home_security.storage import MemoryStore, SessionCache
from eufy_home_security.testing import SYNTHETIC, FakeCloud, camera_device, station_device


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


async def _client() -> tuple[FakeCloud, SlowStore, SessionCache, EufyCloudApi]:
    """A client after its first list."""

    def no_http() -> aiohttp.ClientSession:
        raise AssertionError("no request leaves the fake")

    cloud, store = FakeCloud(devices=[station_device(), camera_device()]), SlowStore()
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
