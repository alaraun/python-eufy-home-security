"""The settings the device list names for a lock (``EufySecurity.lock_settings``,
``LockSettingsChanged``, the account report's ``lock_settings``)."""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Mapping
from datetime import time
from typing import Any

import pytest

from eufy_home_security.client import EufySecurity
from eufy_home_security.devices.lock_settings import LockSettings, LockVolume
from eufy_home_security.events import Event, LockSettingsChanged
from eufy_home_security.exceptions import UnsupportedError
from eufy_home_security.inclusion import Reach
from eufy_home_security.storage import MemoryStore
from eufy_home_security.testing import SYNTHETIC, FakeCloud, build_eufy_security, warm_store

LOCK_SN = "T8520P2000000001"
UNCACHED_SN = "T85L1P2000000001"
HUB_SN = "T8030P2000000009"
T0 = 1_700_000_000.0
LISTED = {6500: "1", 6600: "90", 6601: "172d", 6505: "3"}
READ = LockSettings(
    auto_lock=True,
    auto_lock_seconds=90,
    auto_lock_schedule_start=time(23, 45),
    volume=LockVolume.HIGH,
)


def entry(
    params: Mapping[int, str] = LISTED, serial: str = LOCK_SN, **extra: Any
) -> dict[str, Any]:
    """A device-list entry on its own, without a P2P id (no station) unless ``extra`` has one."""
    return {
        "device_sn": serial,
        "device_type": 202,
        "device_name": "Door",
        "parent_sn": serial,
        "device_new_pn": serial[:5],
        "params": [
            {"param_type": k, "param_value": v, "update_time": T0} for k, v in params.items()
        ],
    } | extra


def own_station(**extra: Any) -> dict[str, Any]:
    return entry(p2p_did=SYNTHETIC.did, **extra)


def hub() -> dict[str, Any]:
    return entry({1224: "1"}, HUB_SN, device_type=18, parent_sn="", p2p_did=SYNTHETIC.did)


def paired(**extra: Any) -> dict[str, Any]:
    return entry(parent_sn=HUB_SN, device_channel=3, **extra)


def client(
    *devices: dict[str, Any], store: MemoryStore | None = None, **options: Any
) -> tuple[EufySecurity, list[LockSettingsChanged]]:
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=store or MemoryStore(),
        cloud=options.pop("cloud", None) or FakeCloud(devices=list(devices)),
        **options,
    )
    seen: list[LockSettingsChanged] = []

    def on_event(event: Event) -> None:
        if isinstance(event, LockSettingsChanged):
            seen.append(event)

    eufy.subscribe(on_event)
    return eufy, seen


@pytest.mark.parametrize(
    ("devices", "station_sn"),
    [([own_station()], LOCK_SN), ([hub(), paired()], HUB_SN), ([entry()], None)],
    ids=["its-own-station", "behind-a-station", "without-a-station"],
)
async def test_a_lock_has_the_settings_the_list_names(
    devices: list[dict[str, Any]], station_sn: str | None
) -> None:
    eufy, seen = client(*devices)
    first = LockSettingsChanged(device_sn=LOCK_SN, settings=READ, station_sn=station_sn)
    try:
        await eufy.async_discover(refresh=True)
        settings = eufy.lock_settings(LOCK_SN)
        assert settings == READ
        assert settings.observed_at == T0
        assert seen == [first]
        await eufy.async_discover(refresh=True)
        assert seen == [first]
        devices[-1]["params"][0] |= {"param_value": "0", "update_time": T0 + 60}
        await eufy.async_discover(refresh=True)
        settings = eufy.lock_settings(LOCK_SN)
        assert settings is not None
        assert (settings.auto_lock, settings.observed_at) == (False, T0 + 60)
        assert [e.settings for e in seen] == [READ, settings]
        assert seen[1].station_sn == station_sn
    finally:
        await eufy.async_close()


@pytest.mark.parametrize("devices", [[own_station()], [hub(), paired()], [entry()]])
async def test_a_refresh_of_the_cloud_state_takes_a_change(devices: list[dict[str, Any]]) -> None:
    eufy, seen = client(*devices)
    try:
        await eufy.async_discover(refresh=True)
        devices[-1]["params"][0] |= {"param_value": "0"}
        await eufy.async_refresh_cloud_state()
        assert [e.settings.auto_lock for e in seen] == [True, False]
    finally:
        await eufy.async_close()


@pytest.mark.parametrize(
    "devices",
    [
        [own_station()],
        [hub(), paired()],
        [entry()],
        [own_station(serial=UNCACHED_SN)],
    ],
)
async def test_a_warm_start_reads_the_settings_of_the_cached_list(
    devices: list[dict[str, Any]],
) -> None:
    device = devices[-1]
    serial = device["device_sn"]
    cloud, store = FakeCloud(devices=devices), MemoryStore()
    first, _ = client(store=store, cloud=cloud)
    await first.async_discover(refresh=True)
    await first.async_close()
    cloud.calls.clear()
    second, seen = client(store=store, cloud=cloud)
    try:
        await second.async_discover()
        assert second.device_list_source == "cache"
        assert "devices" not in cloud.calls
        assert second.lock_settings(serial) == READ
        assert [e.settings for e in seen] == [READ]
        await second.async_refresh_cloud_state()  # the same list
        assert len(seen) == 1
        device["params"][0]["param_value"] = "0"
        await second.async_refresh_cloud_state()
        assert [e.settings.auto_lock for e in seen] == [True, False]
    finally:
        await second.async_close()


@pytest.mark.parametrize(
    "devices", [[hub(), paired(serial=UNCACHED_SN)], [entry(serial=UNCACHED_SN)]]
)
async def test_a_cached_list_without_the_numbers_neither_gives_nor_takes_settings(
    devices: list[dict[str, Any]],
) -> None:
    """The cache keeps no parameters of a lock that is neither a station nor reached on demand:
    none before the first fetched list, and the last ones stay when it is applied again."""
    cloud, store = FakeCloud(devices=devices), MemoryStore()
    first, _ = client(store=store, cloud=cloud)
    await first.async_discover(refresh=True)
    await first.async_close()
    second, seen = client(store=store, cloud=cloud)
    try:
        await second.async_discover()
        assert second.lock_settings(UNCACHED_SN) is None
        assert seen == []
        await second.async_refresh_cloud_state()
        await second.async_discover()
        assert second.device_list_source == "cache"
        assert second.lock_settings(UNCACHED_SN) == READ
        assert [e.settings for e in seen] == [READ]
    finally:
        await second.async_close()


@pytest.mark.parametrize(
    ("member", "shown"),
    [
        ({"member_type": 0, "admin_user_id": "owner"}, False),
        ({"admin_user_id": "owner"}, False),  # read as a guest's
        ({"member_type": 1, "admin_user_id": "owner"}, True),
        ({"member_type": 2}, True),
    ],
)
async def test_a_guest_is_told_no_settings(member: dict[str, Any], shown: bool) -> None:
    eufy, seen = client(own_station(member=member))
    try:
        await eufy.async_discover(refresh=True)
        assert eufy.lock_settings(LOCK_SN) == (READ if shown else None)
        assert len(seen) == shown
    finally:
        await eufy.async_close()


@pytest.mark.parametrize("model", ["T8506", "T8510", "T8531", "T85L1", "T85M0", "T85V0"])
async def test_every_lock_model_that_lists_a_number_has_settings(model: str) -> None:
    serial = f"{model}P2000000001"
    eufy, seen = client(entry({6605: "0", 6606: "1"}, serial))
    try:
        await eufy.async_discover(refresh=True)
        read = LockSettings(notification_locked=False, notification_unlocked=True)
        assert eufy.lock_settings(serial) == read
        assert len(seen) == 1
    finally:
        await eufy.async_close()


async def test_every_reading_is_set_when_the_first_event_comes() -> None:
    other = "T8506P2000000002"
    eufy, seen = client(entry(), entry({6500: "0"}, other))
    held: list[list[LockSettings | None]] = []

    def on_event(event: Event) -> None:
        if isinstance(event, LockSettingsChanged):
            held.append([eufy.lock_settings(sn) for sn in (LOCK_SN, other)])

    eufy.subscribe(on_event)
    try:
        await eufy.async_discover(refresh=True)
        assert [e.device_sn for e in seen] == [LOCK_SN, other]
        assert held == [[READ, LockSettings(auto_lock=False)]] * 2
    finally:
        await eufy.async_close()


async def test_a_device_without_settings_has_none_and_an_unknown_one_is_refused() -> None:
    camera, silent = "T8170P2000000001", "T85D0P2000000001"
    eufy, seen = client(hub(), entry(LISTED, camera), entry({6000: "4"}, silent))
    try:
        await eufy.async_discover(refresh=True)
        assert [eufy.lock_settings(sn) for sn in (HUB_SN, camera, silent)] == [None] * 3
        assert seen == []
        with pytest.raises(UnsupportedError, match="not in the device list"):
            eufy.lock_settings(LOCK_SN)
    finally:
        await eufy.async_close()


async def test_another_accounts_lock_has_no_settings_here(monkeypatch: pytest.MonkeyPatch) -> None:
    eufy, seen = client(entry())
    try:
        await eufy.async_discover(refresh=True)
        monkeypatch.setattr(eufy, "_served_elsewhere", lambda _device: True)
        assert eufy.lock_settings(LOCK_SN) is None  # at once
        await eufy.async_refresh_cloud_state()
        await eufy.async_discover(refresh=True)
        assert len(seen) == 1
    finally:
        await eufy.async_close()


@pytest.mark.parametrize(("include", "shown"), [({}, False), ({HUB_SN: Reach.REMOTE}, True)])
async def test_the_inclusion_decides_as_for_the_lock_state(
    include: Mapping[str, Reach], shown: bool
) -> None:
    eufy, seen = client(hub(), paired(), include=include)
    try:
        await eufy.async_discover(refresh=True)
        assert eufy.lock_settings(LOCK_SN) == (READ if shown else None)
        assert [e.station_sn for e in seen] == ([None] if shown else [])
    finally:
        await eufy.async_close()


async def test_the_account_report_names_the_settings_without_their_values(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security")
    camera = entry({6500: "1"}, "T8170P2000000001")
    eufy, _ = client(entry({**LISTED, 6602: "ffff"}), camera)
    try:
        await eufy.async_discover(refresh=True)
        report = (await eufy.async_account_report(ciphers=False)).as_dict()
    finally:
        await eufy.async_close()
    named = {d["product_code"]: d["lock_settings"] for d in report["devices"]}
    fields = ["auto_lock", "auto_lock_seconds", "auto_lock_schedule_start", "volume"]
    assert named == {"T8520": fields, "T8170": []}
    assert "172d" not in json.dumps(report)
    lines = [r.getMessage() for r in caplog.records if ".wire" not in r.name]
    assert any("lock setting 6602" in line for line in lines)
    # Whole words: the log also holds random hex keys.
    assert not any(re.search(r"\b(172d|ffff)\b", line) for line in lines)


async def test_an_older_copy_of_another_region_does_not_replace_the_settings() -> None:
    """A refresh without a login leaves out the region whose session ended; the other region's
    record of the same lock then stands in the list."""

    def listed(value: str, at: float) -> dict[str, Any]:
        param = {"param_type": 6500, "param_value": value, "update_time": at}
        names = {"device_sn": LOCK_SN, "parent_sn": LOCK_SN, "device_new_pn": "T8520"}
        return names | {"device_type": 202, "device_name": "Door", "params": [param]}

    cloud = FakeCloud(devices=[listed("1", T0)], region_devices={"us": [listed("0", T0 - 60)]})
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    eufy: EufySecurity = build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)
    seen: list[bool | None] = []
    eufy.subscribe(
        lambda e: seen.append(e.settings.auto_lock) if isinstance(e, LockSettingsChanged) else None
    )
    try:
        await eufy.async_discover(refresh=True)
        del eufy.cache.section("cloud")["sessions"]["eu"]
        eufy.cloud._identities.pop("eu", None)
        await eufy.async_refresh_cloud_state(login=False)
        assert eufy.listed_devices[LOCK_SN].region == "us"
        assert eufy.lock_settings(LOCK_SN) == LockSettings(auto_lock=True)
        assert seen == [True]
    finally:
        await eufy.async_close()
