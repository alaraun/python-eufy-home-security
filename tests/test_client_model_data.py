"""No package model data is read on the event loop once the client has loaded a device list.

Discovery and both refreshes load every file a listed device's paths can read in a worker
thread; everything the client, its stations and a consumer then call for those devices on
the loop reads only that. Swept over every product code whose serial names another bundled
file (a cloud ``device_new_pn`` of ``T8160C`` on a ``T8160`` serial), with cold caches per case
(:mod:`tests.loop_io`).
"""

from __future__ import annotations

import contextlib
import functools
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

import aiohttp
import pytest

from eufy_home_security.client import EufySecurity
from eufy_home_security.devices.capabilities import Capability, profile_for_serial
from eufy_home_security.devices.model_settings import bundled_codes, product_code_of
from eufy_home_security.devices.timezones import encode_zone
from eufy_home_security.devices.types import MODELS
from eufy_home_security.exceptions import EufySecurityError
from eufy_home_security.models import STATION_CHANNEL
from eufy_home_security.p2p import discovery as discovery_module
from eufy_home_security.p2p.discovery import DiscoveredStation
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.cloud import (
    FakeCloud,
    camera_device,
    station_device,
    warm_store,
)
from tests.loop_io import ModelDataReads, model_data_on_loop

TAIL = SYNTHETIC.camera_sn[5:]  # "P2000067890"


def _serials(prefix: str) -> list[str]:
    """Synthetic serials of ``prefix``, one per 6th and 7th character a serial rule reads."""
    return [f"{prefix}{c6}{c7}{TAIL[2:]}" for c6 in "P0" for c7 in "0123456789"]


def _mismatched() -> dict[tuple[str, str], str]:
    """Per (cloud product code, serial's own code) with two different bundled files, one
    serial: every bundled code against every serial shape of its prefix."""
    bundled = set(bundled_codes())
    pairs: dict[tuple[str, str], str] = {}
    for code in sorted(bundled):
        if code[:5] not in MODELS:
            continue
        for serial in _serials(code[:5]):
            own = product_code_of(None, serial)
            if own is not None and own != code and own in bundled:
                pairs.setdefault((code, own), serial)
    return pairs


MISMATCHED = _mismatched()

CASES = [
    *(
        pytest.param(code, serial, id=f"{code}-on-{own}")
        for (code, own), serial in MISMATCHED.items()
    ),
    pytest.param("T8160", SYNTHETIC.camera_sn, id="matching"),
    pytest.param(None, SYNTHETIC.camera_sn, id="no-cloud-code"),
]


def test_the_sweep_covers_the_reported_pair() -> None:
    assert ("T8160C", "T8160") in MISMATCHED
    assert len(MISMATCHED) >= 10


ZONE = encode_zone("Europe/Tallinn")


def _entry(code: str | None, serial: str, *, standalone: bool) -> dict[str, Any]:
    if standalone:
        entry = station_device(serial, name="Device") | {"time_zone": ZONE}
    else:
        entry = camera_device(serial, channel=1)
    return entry if code is None else entry | {"device_new_pn": code}


def _devices(device: dict[str, Any], *, standalone: bool) -> list[dict[str, Any]]:
    """The device list: a standalone device alone, a paired one with its HomeBase 3."""
    if standalone:
        return [device]
    return [station_device() | {"device_new_pn": "T8030", "time_zone": ZONE}, device]


def _client(http: aiohttp.ClientSession, cloud: FakeCloud) -> EufySecurity:
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    return EufySecurity(
        http, SYNTHETIC.email, SYNTHETIC.password, store=store, _cloud_factory=cloud.make_api
    )


async def _use(eufy: EufySecurity) -> None:
    """What the client, its stations and a consumer read for the listed devices, on the loop."""
    eufy.model_status()
    for device in eufy.listed_devices.values():
        profile_for_serial(device.device_sn)
        profile_for_serial(device.device_sn, device.product_code)
        with contextlib.suppress(EufySecurityError):
            eufy.lock_state(device.device_sn)
    for station in eufy.stations.values():
        assert station.profile is not None or station.model is None
        _ = station.state
        for device in station.devices:
            sn = device.device_sn
            station.settings_for(sn)
            station.lights_for(sn)
            station.lock_state(sn)
            station.garage_doors(sn)
            station.live_support(sn)
            station.ptz_support(sn, Capability.PTZ_ZOOM)
        station.session.apply_local_params(STATION_CHANNEL, {1: "1"})  # a ParamChanged
        await station.async_device_zone()  # the zone of still names and history rows


def _assert_none_on_loop(reads: ModelDataReads, step: str) -> None:
    assert reads.on_loop == [], f"{step}: read on the event loop: {reads.stacks}"


@pytest.mark.parametrize("standalone", [False, True], ids=["paired", "standalone"])
@pytest.mark.parametrize(("code", "serial"), CASES)
async def test_no_model_data_is_read_on_the_loop(
    code: str | None, serial: str, *, standalone: bool
) -> None:
    device = _entry(code, serial, standalone=standalone)
    cloud = FakeCloud(devices=_devices(device, standalone=standalone))
    async with aiohttp.ClientSession() as http:
        eufy = _client(http, cloud)
        try:
            with model_data_on_loop() as reads:
                await eufy.async_discover()
                await _use(eufy)
            _assert_none_on_loop(reads, "discovery")
            assert reads.off_loop  # the guard saw the loads it clears
            # Each refresh loads the whole list again from cold caches. A paired device is
            # newly listed by it (paired to a station already built); a standalone one,
            # built only by discovery, stays listed.
            if not standalone:
                cloud.devices.remove(device)
                await eufy.async_discover(refresh=True)
            refreshes: dict[str, Callable[[], Awaitable[object]]] = {
                "cloud-state refresh": eufy.async_refresh_cloud_state,
                "refreshed discovery": functools.partial(eufy.async_discover, refresh=True),
            }
            for step, refresh in refreshes.items():
                if not standalone:
                    cloud.devices.append(device)
                with model_data_on_loop() as reads:
                    await refresh()
                    await _use(eufy)
                _assert_none_on_loop(reads, step)
                if not standalone:
                    cloud.devices.remove(device)
                    await eufy.async_discover(refresh=True)
        finally:
            await eufy.async_close()


def _files(reads: ModelDataReads) -> Mapping[str, int]:
    return {name: reads.off_loop.count(name) for name in reads.off_loop}


async def test_each_file_is_read_once() -> None:
    cloud = FakeCloud(devices=[station_device(), camera_device() | {"device_new_pn": "T8160C"}])
    async with aiohttp.ClientSession() as http:
        eufy = _client(http, cloud)
        try:
            with model_data_on_loop() as reads:
                await eufy.async_discover()
                await eufy.async_discover(refresh=True)
                await eufy.async_refresh_cloud_state()
                await _use(eufy)
        finally:
            await eufy.async_close()
    assert reads.on_loop == []
    assert all(count == 1 for count in _files(reads).values()), _files(reads)
    assert {"models/INDEX.json", "models/T8160C.json", "models/T8160.json"} <= set(_files(reads))


@pytest.mark.parametrize("standalone", [False, True], ids=["paired", "standalone"])
async def test_the_station_choices_read_no_model_data_on_the_loop(
    monkeypatch: pytest.MonkeyPatch, *, standalone: bool
) -> None:
    """The setup step's station list, before any discovery, from cold caches."""

    async def no_station(**_: object) -> list[DiscoveredStation]:
        return []

    async def no_rendezvous(_: object) -> dict[str, bool]:
        return {}

    monkeypatch.setattr(discovery_module, "discover_stations", no_station)
    device = _entry("T8160C", SYNTHETIC.camera_sn, standalone=standalone)
    cloud = FakeCloud(devices=_devices(device, standalone=standalone))
    async with aiohttp.ClientSession() as http:
        eufy = _client(http, cloud)
        monkeypatch.setattr(eufy, "_probe_rendezvous", no_rendezvous)
        try:
            with model_data_on_loop() as reads:
                choices = await eufy.async_station_choices(timeout=0.05)
        finally:
            await eufy.async_close()
    assert len(choices) == 1
    _assert_none_on_loop(reads, "station choices")
    assert reads.off_loop
