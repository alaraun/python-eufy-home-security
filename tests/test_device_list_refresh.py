"""What a fetched device list tells the consumer: the event of every list applied, the lists the
session probe fetches, and the refresh that may not log in."""

from __future__ import annotations

from typing import Any

import pytest

from eufy_home_security.client import EufySecurity
from eufy_home_security.events import (
    DeviceListFetched,
    DevicesChanged,
    Event,
    StationsChanged,
)
from eufy_home_security.exceptions import CommunicationError, NoCachedSessionError
from eufy_home_security.testing import (
    SYNTHETIC,
    FakeCloud,
    build_eufy_security,
    camera_device,
    station_device,
    warm_store,
)

HOME, CAMERA = SYNTHETIC.station_sn, SYNTHETIC.camera_sn
GARAGE = "T8030P2000054321"
MAC = "02:00:00:00:00:01"


class Home:
    """A client on a fake cloud with a warm store. ``events`` pairs each event with the camera's
    address and name in ``listed_devices`` when it came."""

    def __init__(self, **regions: list[dict[str, Any]]) -> None:
        camera = {**camera_device(), "wifi_mac": MAC}
        self.cloud = FakeCloud(devices=[station_device(), camera], region_devices=regions)
        store = warm_store(email=SYNTHETIC.email, cloud=self.cloud)
        self.eufy: EufySecurity = build_eufy_security(
            email=SYNTHETIC.email, store=store, cloud=self.cloud
        )
        self.events: list[tuple[Event, str | None, str]] = []
        self.eufy.subscribe(self._on)

    def _on(self, event: Event) -> None:
        listed = self.eufy.listed_devices.get(CAMERA)
        if listed is not None:
            self.events.append((event, listed.mac_address, listed.name))

    def kinds(self) -> list[type[Event]]:
        return [type(e) for e, _, _ in self.events]

    def change(self) -> None:
        """The camera's name and firmware from the cloud's next answer on."""
        self.cloud.devices[1].update(device_name="Back", main_sw_version="9.0.0.0")

    async def fetch(self, how: str) -> Any:
        if how == "discover":
            return await self.eufy.async_discover(refresh=True)
        if how == "refresh":
            return await self.eufy.async_refresh_cloud_state()
        return await self.eufy.async_probe_cloud_session()


FETCHES = ["discover", "refresh", "probe"]


@pytest.mark.parametrize("how", FETCHES)
async def test_a_fetched_list_is_told_although_nothing_changed(how: str) -> None:
    """The cached list has no network address, a fetched one has."""
    home = Home()
    await home.eufy.async_discover()
    assert home.eufy.device_list_source == "cache"
    assert home.events == []
    assert home.eufy.listed_devices[CAMERA].mac_address is None
    await home.fetch(how)
    assert home.events == [(DeviceListFetched(), MAC, home.eufy.listed_devices[CAMERA].name)]
    await home.eufy.async_close()


@pytest.mark.parametrize("how", FETCHES)
async def test_a_fetched_list_is_told_before_what_changed_in_it(how: str) -> None:
    """With the new list in place already."""
    home = Home()
    await home.eufy.async_discover()
    home.change()
    home.cloud.devices.append(station_device(GARAGE, name="Garage"))
    await home.fetch(how)
    assert home.events[:2] == [
        (DeviceListFetched(), MAC, "Back"),
        (DevicesChanged(station_sn=HOME, firmware=(CAMERA,)), MAC, "Back"),
    ]
    assert home.kinds()[2:] == ([StationsChanged] if how == "discover" else [])
    await home.eufy.async_close()


@pytest.mark.parametrize("how", ["discover", "refresh"])
async def test_a_cached_list_in_place_of_a_fetched_one_is_not_told(how: str) -> None:
    home = Home()
    await home.eufy.async_discover()
    home.cloud.call_errors.append(CommunicationError("no answer"))
    await home.fetch(how)
    assert home.eufy.device_list_source == "fallback"
    assert home.events == []
    await home.eufy.async_close()


async def test_a_probe_before_the_first_discovery_builds_nothing() -> None:
    home = Home()
    await home.eufy.async_probe_cloud_session()
    assert (home.eufy.stations, dict(home.eufy.listed_devices)) == ({}, {})
    assert [s.serial for s in await home.eufy.async_discover()] == [HOME]
    assert set(home.eufy.listed_devices) == {HOME, CAMERA}
    await home.eufy.async_close()


async def test_a_probe_the_cloud_does_not_answer_leaves_the_list_as_it_was() -> None:
    home = Home()
    await home.eufy.async_discover()
    home.change()
    home.cloud.call_errors.append(CommunicationError("no answer"))
    with pytest.raises(CommunicationError):
        await home.eufy.async_probe_cloud_session()
    assert home.events == []
    assert home.eufy.listed_devices[CAMERA].name != "Back"
    await home.eufy.async_close()


async def test_a_refresh_without_a_login_keeps_the_devices_of_a_scope_without_a_session() -> None:
    """Their stations keep their records, and nothing says they are gone."""
    home = Home(us=[station_device(GARAGE, name="Garage")])
    await home.eufy.async_discover()
    del home.eufy.cache.section("cloud")["sessions"]["us"]
    home.change()
    home.cloud.region_devices["us"] = []
    home.cloud.calls.clear()
    await home.eufy.async_refresh_cloud_state(login=False)
    assert home.cloud.calls == ["devices", "houses"]
    assert [e for e, _, _ in home.events] == [
        DeviceListFetched(left_out=("us",)),
        DevicesChanged(station_sn=HOME, firmware=(CAMERA,)),
    ]
    scopes = home.eufy.device_list_scopes
    assert scopes is not None
    assert (scopes.answered, scopes.not_asked) == (("eu",), ("us",))
    assert home.eufy.listed_devices[GARAGE].name == "Garage"
    assert [s.serial for s in await home.eufy.async_discover()] == [HOME, GARAGE]
    await home.eufy.async_close()


async def test_a_scope_left_out_keeps_the_address_of_its_answer_in_this_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = Home(us=[{**station_device(GARAGE, name="Garage"), "wifi_mac": MAC}])
    await home.eufy.async_discover(refresh=True)
    monkeypatch.setattr(home.eufy.cloud, "regions_with_session", lambda: ["eu"])
    await home.eufy.async_refresh_cloud_state(login=False)
    assert home.events[-1][0] == DeviceListFetched(left_out=("us",))
    assert home.eufy.listed_devices[GARAGE].mac_address == MAC
    await home.eufy.async_close()


async def test_a_refresh_without_a_login_and_without_a_session_changes_nothing() -> None:
    home = Home()
    await home.eufy.async_discover()
    assert home.eufy.device_list_scopes is None
    home.eufy.cache.section("cloud")["sessions"].clear()
    home.eufy.cloud._identities.clear()
    home.change()
    home.cloud.calls.clear()
    with pytest.raises(NoCachedSessionError):
        await home.eufy.async_refresh_cloud_state(login=False)
    assert home.cloud.calls == []
    assert DeviceListFetched not in home.kinds()
    assert home.eufy.listed_devices[CAMERA].name != "Back"
    await home.eufy.async_refresh_cloud_state()
    assert home.eufy.listed_devices[CAMERA].name == "Back"
    await home.eufy.async_close()
