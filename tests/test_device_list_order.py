"""Overlapping device lists: of two that a discovery or a cloud-state refresh obtained, the one
obtained or asked for first is never applied over the other."""

from __future__ import annotations

import asyncio
import itertools
import threading
from collections.abc import AsyncIterator, Sequence
from typing import Any
from unittest.mock import AsyncMock

import pytest

from eufy_home_security import client as client_module
from eufy_home_security.client import EufySecurity
from eufy_home_security.cloud import const
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.events import DeviceListFetched, DevicesChanged, Event, StationsChanged
from eufy_home_security.exceptions import CommunicationError, SessionReplacedError, StorageError
from eufy_home_security.identity import StationClaims
from eufy_home_security.p2p.transport import ConnectPath
from eufy_home_security.testing import (
    SYNTHETIC,
    build_eufy_security,
    camera_device,
    station_device,
    warm_store,
)
from tests.held_cloud import HeldCloud

HOME, CAMERA = SYNTHETIC.station_sn, SYNTHETIC.camera_sn
NEW_CAMERA = "T8160P2000067891"
GARAGE = "T8030P2000054321"
LOCK = "T85L0P2000000001"


def wifi_lock(*, firmware: str = "1.0.0.0", online: bool = True) -> dict[str, Any]:
    """A Wi-Fi lock on its own, which no station serves."""
    return {
        "device_sn": LOCK,
        "device_type": 201,
        "device_new_pn": "T85L0",
        "parent_sn": LOCK,
        "device_name": "Door",
        "main_sw_version": firmware,
        "params": [{"param_type": 1140, "param_value": str(int(online))}],
    }


class Gate:
    """Holds one call in its worker thread: ``reached`` once it is there."""

    def __init__(self) -> None:
        self.reached = asyncio.Event()
        self._open = threading.Event()
        self._loop = asyncio.get_running_loop()

    def release(self) -> None:
        self._open.set()

    def wait(self) -> None:
        self._loop.call_soon_threadsafe(self.reached.set)
        assert self._open.wait(10)


class Waits:
    """The model-data loads between a device list and its application: ``locks`` (which devices
    MQTT serves, a discovery's first) and ``settings`` (every list's)."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self._held: dict[str, list[Gate]] = {"locks": [], "settings": []}
        self._all: list[Gate] = []
        self._patch(monkeypatch, "locks", "mqtt_devices")
        self._patch(monkeypatch, "settings", "_load_settings")

    def _patch(self, monkeypatch: pytest.MonkeyPatch, what: str, name: str) -> None:
        real, held = getattr(client_module, name), self._held[what]

        def gated(devices: Sequence[CloudDevice]) -> Any:
            if held:
                held.pop(0).wait()
            return real(devices)

        monkeypatch.setattr(client_module, name, gated)

    def hold(self, what: str = "settings") -> Gate:
        """Hold the next load of ``what``."""
        gate = Gate()
        self._held[what].append(gate)
        self._all.append(gate)
        return gate

    def release_all(self) -> None:
        for gate in self._all:
            gate.release()


@pytest.fixture
async def waits(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Waits]:
    held = Waits(monkeypatch)
    yield held
    held.release_all()


class Home:
    """A client on a :class:`HeldCloud` with a warm store, and its events."""

    def __init__(self, *devices: dict[str, Any], **kwargs: Any) -> None:
        self.cloud = HeldCloud(devices=list(devices) or [station_device(), camera_device()])
        email = kwargs.pop("email", SYNTHETIC.email)
        store = warm_store(email=email, cloud=self.cloud)
        self.eufy: EufySecurity = build_eufy_security(
            email=email, store=store, cloud=self.cloud, **kwargs
        )
        self.events: list[Event] = []
        self.eufy.subscribe(self.events.append)

    def rename(self, name: str, *, firmware: str = "2.0.0.0") -> None:
        """The camera's name and firmware from the cloud's next answer on."""
        entry = next(d for d in self.cloud.devices if d["device_sn"] == CAMERA)
        entry.update(device_name=name, main_sw_version=firmware)

    def names(self) -> set[str]:
        """The camera's name in every place the client keeps its record."""
        eufy = self.eufy
        paired = [d.name for d in eufy.stations[HOME].sub_devices if d.device_sn == CAMERA]
        return {eufy.listed_devices[CAMERA].name, *paired}

    def changes(self) -> list[Event]:
        return [e for e in self.events if isinstance(e, DevicesChanged | StationsChanged)]

    async def call(self, how: str) -> Any:
        if how == "refresh":
            return await self.eufy.async_refresh_cloud_state()
        return await self.eufy.async_discover(refresh=True)

    def start(self, how: str) -> asyncio.Task[Any]:
        return asyncio.create_task(self.call(how), name=how)


async def within[T](task: asyncio.Task[T]) -> T:
    async with asyncio.timeout(10):
        return await task


async def reached(event: asyncio.Event) -> None:
    async with asyncio.timeout(10):
        await event.wait()


async def cancel(task: asyncio.Task[Any]) -> None:
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


CALLS = ["discover", "refresh"]


@pytest.mark.parametrize("newer", CALLS)
@pytest.mark.parametrize("older", CALLS)
async def test_a_list_obtained_earlier_is_not_applied_over_a_newer_one(
    waits: Waits, older: str, newer: str
) -> None:
    """Every pair of the two calls that apply a list; the changes are reported once."""
    home = Home()
    await home.eufy.async_discover()
    held = waits.hold()
    first = home.start(older)
    await reached(held.reached)
    home.rename("Back")
    home.cloud.devices.append(camera_device(NEW_CAMERA, channel=1, name="Yard"))
    await home.call(newer)
    held.release()
    answer = await within(first)
    assert home.names() == {"Back"}
    assert [d.device_sn for d in home.eufy.stations[HOME].sub_devices] == [CAMERA, NEW_CAMERA]
    assert NEW_CAMERA in home.eufy.listed_devices
    assert home.changes() == [
        DevicesChanged(station_sn=HOME, added=(NEW_CAMERA,), firmware=(CAMERA,))
    ]
    assert answer == (0 if older == "refresh" else [home.eufy.stations[HOME]])
    await home.eufy.async_close()


@pytest.mark.parametrize("newer", CALLS)
@pytest.mark.parametrize("older", CALLS)
async def test_a_list_asked_for_earlier_and_answered_last_changes_nothing(
    older: str, newer: str
) -> None:
    home = Home()
    await home.eufy.async_discover()
    held = home.cloud.hold()
    first = home.start(older)
    await reached(held.read)
    home.rename("Back")
    await home.call(newer)
    changes = home.changes()
    assert changes == [DevicesChanged(station_sn=HOME, firmware=(CAMERA,))]
    held.release()
    await within(first)
    assert home.names() == {"Back"}
    assert home.changes() == changes
    await home.eufy.async_close()


@pytest.mark.parametrize("older", CALLS)
async def test_an_overtaken_call_tells_the_scopes_the_newer_list_leaves_out(
    older: str, waits: Waits, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = Home()
    home.cloud.region_devices["us"] = [station_device(GARAGE, name="Garage")]
    await home.eufy.async_discover(rescan_regions=True)
    held = waits.hold("locks" if older == "discover" else "settings")
    first = home.start(older)
    await reached(held.reached)
    home.events.clear()
    monkeypatch.setattr(home.eufy.cloud, "regions_with_session", lambda: ["eu"])
    await home.eufy.async_refresh_cloud_state(login=False)
    held.release()
    await within(first)
    assert home.events == [DeviceListFetched(left_out=("us",))] * 2
    await home.eufy.async_close()


async def test_a_discovery_overtaken_in_its_model_request_builds_the_newer_list() -> None:
    """A refresh leaves a new station to a discovery: this one builds it from the refresh's
    list, asks for that list's models and reports the station."""
    home = Home()
    await home.eufy.async_discover()
    scan = home.cloud.hold(const.THINGS_PATH)
    discovery = home.start("discover")
    await reached(scan.read)
    home.rename("Back")
    home.cloud.devices += [station_device(GARAGE, name="Garage"), wifi_lock()]
    await home.eufy.async_refresh_cloud_state()
    assert GARAGE not in home.eufy.listed_devices
    scan.release()
    stations = await within(discovery)
    assert home.names() == {"Back"}
    assert {s.serial for s in stations} == {HOME, GARAGE}
    assert home.eufy.listed_devices[GARAGE].name == "Garage"
    assert "T85L0" in {m.product_code for m in home.eufy.model_status()}
    changed = [e for e in home.changes() if isinstance(e, StationsChanged)]
    assert changed == [StationsChanged(added=(GARAGE,), source="fetched")]
    await home.eufy.async_close()


async def test_a_discovery_overtaken_in_its_first_wait_changes_nothing_meanwhile(
    waits: Waits,
) -> None:
    """Not even until its model request for the newer list is answered."""
    home = Home()
    await home.eufy.async_discover()
    held = waits.hold("locks")
    discovery = home.start("discover")
    await reached(held.reached)
    home.rename("Back")
    home.cloud.devices.append({**camera_device(NEW_CAMERA, channel=1), "parent_sn": GARAGE})
    await home.eufy.async_discover(refresh=True)
    scan = home.cloud.hold(const.THINGS_PATH)
    held.release()
    await reached(scan.read)
    assert home.names() == {"Back"}
    assert [s.reason for s in home.eufy.skipped_devices] == ["orphan"]
    scan.release()
    await within(discovery)
    assert home.names() == {"Back"}
    await home.eufy.async_close()


@pytest.mark.parametrize("last", ["older", "newer"])
async def test_two_overlapping_discoveries_report_a_station_change_once(last: str) -> None:
    home = Home(station_device(), station_device(GARAGE, name="Garage"), camera_device())
    await home.eufy.async_discover()
    new = "T8030P2000099992"
    home.cloud.devices[1] = station_device(new, name="Shed")
    scans = [home.cloud.hold(const.THINGS_PATH) for _ in range(2)]
    tasks = []
    for scan in scans:
        tasks.append(home.start("discover"))
        await reached(scan.read)
    for n in (1, 0) if last == "older" else (0, 1):
        scans[n].release()
        assert {s.serial for s in await within(tasks[n])} == {HOME, GARAGE, new}
    assert home.changes() == [StationsChanged(added=(new,), removed=(GARAGE,), source="fetched")]
    await home.eufy.async_close()


async def test_a_first_discovery_overtaken_by_a_refresh_reports_no_new_station() -> None:
    home = Home(station_device(), camera_device(), wifi_lock())
    scan = home.cloud.hold(const.THINGS_PATH)
    discovery = asyncio.create_task(home.eufy.async_discover())
    await reached(scan.read)
    home.rename("Back")
    await home.eufy.async_refresh_cloud_state()
    scan.release()
    assert [s.serial for s in await within(discovery)] == [HOME]
    assert home.names() == {"Back"}
    assert not [e for e in home.events if isinstance(e, StationsChanged)]
    await home.eufy.async_close()


async def test_a_firmware_change_only_an_overtaken_discovery_saw_is_reported() -> None:
    """Of a lock no station serves: the refresh found the new firmware in place already."""
    home = Home(wifi_lock())
    await home.eufy.async_discover()
    home.cloud.devices = [wifi_lock(firmware="2.0.0.0")]
    scan = home.cloud.hold(const.THINGS_PATH)
    discovery = home.start("discover")
    await reached(scan.read)
    await home.eufy.async_refresh_cloud_state()
    assert home.changes() == []
    scan.release()
    await within(discovery)
    assert home.changes() == [DevicesChanged(station_sn=LOCK, firmware=(LOCK,))]
    await home.eufy.async_close()


@pytest.mark.parametrize("order", list(itertools.permutations(range(3))))
@pytest.mark.parametrize(
    "calls",
    [("refresh", "discover", "refresh"), ("discover", "refresh", "discover")],
    ids=["RDR", "DRD"],
)
async def test_three_overlapping_calls_never_go_back(
    waits: Waits, calls: tuple[str, ...], order: tuple[int, ...]
) -> None:
    """Whatever order their waits end in, the last list stands."""
    home = Home()
    await home.eufy.async_discover()
    seen: list[str] = []

    def on(event: Event) -> None:
        if isinstance(event, DevicesChanged):
            paired = home.eufy.stations[HOME].sub_devices
            seen.extend(d.main_sw_version or "" for d in paired)

    home.eufy.subscribe(on)
    tasks, gates = [], []
    for n, how in enumerate(calls):
        home.rename(f"Name {n}", firmware=f"2.0.0.{n}")
        gates.append(waits.hold())
        tasks.append(home.start(how))
        await reached(gates[n].reached)
    for n in order:
        gates[n].release()
        await within(tasks[n])
    assert home.names() == {"Name 2"}
    assert seen == sorted(set(seen))
    assert seen[-1] == "2.0.0.2"
    await home.eufy.async_close()


@pytest.mark.parametrize("end", ["fallback", "raised", "cancelled"])
@pytest.mark.parametrize("newer", CALLS)
@pytest.mark.parametrize("older", CALLS)
async def test_a_newer_fetch_without_a_list_leaves_the_earlier_one_applied(
    waits: Waits, older: str, newer: str, end: str
) -> None:
    home = Home()
    await home.eufy.async_discover()
    home.rename("Back")
    held = waits.hold()
    first = home.start(older)
    await reached(held.reached)
    if end == "fallback":
        home.cloud.call_errors.append(CommunicationError("no answer"))
        await home.call(newer)
        assert home.eufy.device_list_source == "fallback"
    elif end == "raised":
        home.cloud.call_errors.append(SessionReplacedError("taken over"))
        with pytest.raises(SessionReplacedError):
            await home.call(newer)
    else:
        answer = home.cloud.hold()
        second = home.start(newer)
        await reached(answer.read)
        await cancel(second)
    held.release()
    await within(first)
    assert home.names() == {"Back"}
    await home.eufy.async_close()


@pytest.mark.parametrize("older", CALLS)
async def test_the_earlier_call_applies_the_list_of_a_discovery_cancelled_over_it(
    waits: Waits, older: str
) -> None:
    """The newer discovery took its list and was cancelled in its model request. What the
    earlier list told about a lock being online counts all the same."""
    home = Home(station_device(), camera_device(), wifi_lock())
    await home.eufy.async_discover()
    held = waits.hold()
    first = home.start(older)
    await reached(held.reached)
    home.rename("Back")
    home.cloud.devices[2] = wifi_lock(online=False)
    scan = home.cloud.hold(const.THINGS_PATH)
    discovery = home.start("discover")
    await reached(scan.read)
    await cancel(discovery)
    held.release()
    await within(first)
    assert home.names() == {"Back"}
    reading = home.eufy.device_online(LOCK)
    assert reading is not None
    assert reading.online is True
    await home.eufy.async_close()


async def test_a_refresh_overtaken_again_during_the_next_load_applies_the_last_list(
    waits: Waits,
) -> None:
    """It loads the model data of the newer list too, off the loop, before it applies it."""
    home = Home()
    await home.eufy.async_discover()
    held = waits.hold()
    refresh = home.start("refresh")
    await reached(held.reached)
    home.rename("Side")
    await home.call("discover")
    held_again = waits.hold()
    held.release()
    await reached(held_again.reached)
    home.rename("Back", firmware="3.0.0.0")
    await home.call("discover")
    held_again.release()
    await within(refresh)
    assert home.names() == {"Back"}
    await home.eufy.async_close()


@pytest.mark.parametrize("wait", ["locks", "settings"])
async def test_a_client_closed_during_a_discovery_takes_no_list(waits: Waits, wait: str) -> None:
    """No station is built on it and no claim is left for it, until it discovers again."""
    claims = StationClaims()
    home = Home(claims=claims)
    held = waits.hold(wait)
    discovery = home.start("discover")
    await reached(held.reached)
    await home.eufy.async_close()
    held.release()
    assert await within(discovery) == []
    assert home.eufy.stations == {}
    assert claims.holder(HOME) is None
    await home.eufy.async_discover()
    assert set(home.eufy.stations) == {HOME}
    assert claims.holder(HOME) == home.eufy.cache.account
    await home.eufy.async_close()


async def test_the_first_account_to_discover_a_station_keeps_it_during_its_model_request() -> None:
    """However long the cloud takes to answer it."""
    claims = StationClaims()
    one, two = (Home(claims=claims, email=f"{n}@example.com") for n in ("one", "two"))
    for home in (one, two):
        home.cloud.owner_ids = {HOME: "owner"}
    scan = one.cloud.hold(const.THINGS_PATH)
    discovery = asyncio.create_task(one.eufy.async_discover())
    await reached(scan.read)
    await two.eufy.async_discover()
    scan.release()
    await within(discovery)
    assert (set(one.eufy.stations), set(two.eufy.stations)) == ({HOME}, set())
    assert claims.holder(HOME) == one.eufy.cache.account
    await two.eufy.async_close()
    await one.eufy.async_close()


async def test_a_station_change_is_reported_when_the_store_refuses_the_save_after_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The kept link path of the station that left is dropped and saved after the event."""
    home = Home()
    await home.eufy.async_discover()
    home.eufy.cache.set_link_path(HOME, ConnectPath.RENDEZVOUS, lan_reply_blocked=False)
    home.cloud.devices = [station_device(GARAGE, name="Garage")]
    save = AsyncMock(side_effect=[None, StorageError("disk full")])  # the fetched list's first
    monkeypatch.setattr(home.eufy.cache, "async_save", save)
    with pytest.raises(StorageError):
        await home.call("discover")
    assert home.changes() == [StationsChanged(added=(GARAGE,), removed=(HOME,), source="fetched")]
    monkeypatch.undo()
    await home.eufy.async_close()


async def test_the_models_are_reported_after_a_first_discovery_that_was_cancelled() -> None:
    home = Home()
    scan = home.cloud.hold(const.THINGS_PATH)
    discovery = asyncio.create_task(home.eufy.async_discover())
    await reached(scan.read)
    await cancel(discovery)
    await home.eufy.async_discover()
    assert {m.product_code for m in home.eufy.model_status()} == {"T8030", "T8160"}
    await home.eufy.async_close()


@pytest.mark.parametrize("older", CALLS)
async def test_a_whole_list_tells_a_lock_is_online_although_a_later_fetch_failed(
    waits: Waits, older: str
) -> None:
    """How a call's own list was obtained counts, not how the last one was."""
    home = Home(station_device(), camera_device(), wifi_lock())
    await home.eufy.async_discover()
    held = waits.hold()
    first = home.start(older)
    await reached(held.reached)
    home.cloud.call_errors.append(CommunicationError("no answer"))
    await home.call("discover")
    assert home.eufy.device_list_source == "fallback"
    assert home.eufy.device_online(LOCK) is None
    held.release()
    await within(first)
    reading = home.eufy.device_online(LOCK)
    assert reading is not None
    assert reading.online is True
    await home.eufy.async_close()


async def test_a_discovery_reports_the_devices_before_the_stations() -> None:
    """The change of a listed device comes before the new station of the same list."""
    home = Home(station_device(), camera_device(), wifi_lock())
    await home.eufy.async_discover()
    home.cloud.devices[2] = wifi_lock(firmware="2.0.0.0")
    home.cloud.devices.append(station_device(GARAGE, name="Garage"))
    await home.call("discover")
    assert home.changes() == [
        DevicesChanged(station_sn=LOCK, firmware=(LOCK,)),
        StationsChanged(added=(GARAGE,), source="fetched"),
    ]
    await home.eufy.async_close()
