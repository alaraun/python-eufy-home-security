"""The battery level of a lock no station serves (``EufySecurity.lock_battery``,
``EufySecurity.has_battery``, ``LockBatteryChanged``)."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from typing import Any

import pytest

from eufy_home_security.client import EufySecurity
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices.locks import LockBattery, LockStateSource
from eufy_home_security.devices.model_settings import settings_of
from eufy_home_security.events import Event, EventBus, LockBatteryChanged
from eufy_home_security.exceptions import UnsupportedError
from eufy_home_security.inclusion import Reach
from eufy_home_security.station.locks import ListedLocks, kept_battery_param, listed_battery
from eufy_home_security.storage import MemoryStore
from eufy_home_security.testing import SYNTHETIC, FakeCloud, build_eufy_security

LOCK_SN = "T85D0P2000000001"
T0 = 1_700_000_000.0
CLOUD, LOCK = LockStateSource.CLOUD, LockStateSource.LOCK


def entry(
    params: Mapping[int, tuple[str, float | None]], serial: str = LOCK_SN, **extra: Any
) -> dict[str, Any]:
    """A device-list entry on its own, without a P2P id, listing ``params`` (id -> value, time)."""
    listed = [
        {"param_type": pid, "param_value": value} | ({} if at is None else {"update_time": at})
        for pid, (value, at) in params.items()
    ]
    own = {"device_sn": serial, "device_type": 202, "device_name": "Door", "parent_sn": serial}
    return own | {"device_new_pn": serial[:5], "params": listed} | extra


def device(params: Mapping[int, tuple[str, float | None]], **extra: Any) -> CloudDevice:
    return CloudDevice.from_api(entry(params, **extra))


def client(
    cloud: FakeCloud, store: MemoryStore | None = None
) -> tuple[EufySecurity, list[LockBatteryChanged]]:
    eufy = build_eufy_security(email=SYNTHETIC.email, store=store or MemoryStore(), cloud=cloud)
    seen: list[LockBatteryChanged] = []

    def on_event(event: Event) -> None:
        if isinstance(event, LockBatteryChanged):
            seen.append(event)

    eufy.subscribe(on_event)
    return eufy, seen


async def test_a_lock_without_a_station_has_the_device_lists_battery_level(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    lock = entry({6000: ("4", T0), 1101: ("61", T0), 6001: ("62", T0)})
    eufy, seen = client(FakeCloud(devices=[lock]))
    try:
        await eufy.async_discover(refresh=True)
        assert not eufy.stations
        assert eufy.has_battery(LOCK_SN) is True
        battery = eufy.lock_battery(LOCK_SN)
        assert battery == LockBattery(level=62, source=CLOUD)
        assert battery.observed_at == T0
        assert seen == [
            LockBatteryChanged(device_sn=LOCK_SN, level=62, source=CLOUD, observed_at=T0)
        ]
        lock["params"][2] |= {"param_value": "58", "update_time": T0 + 60}
        await eufy.async_refresh_cloud_state()
        assert eufy.lock_battery(LOCK_SN) == LockBattery(level=58, source=CLOUD)
        assert [e.level for e in seen] == [62, 58]
        monkeypatch.setattr(eufy, "_served_elsewhere", lambda _device: True)
        assert eufy.lock_battery(LOCK_SN) is None  # another account's lock now
    finally:
        await eufy.async_close()


@pytest.mark.parametrize("live", [False, True])
async def test_the_level_is_kept_for_the_next_start(live: bool) -> None:
    """The cached list keeps the last level, the lock's own report included: a warm start
    reads it with its time and asks nothing."""
    cloud = FakeCloud(devices=[entry({6000: ("4", T0), 1101: ("62", T0)})])
    store = MemoryStore()
    first, _ = client(cloud, store)
    await first.async_discover(refresh=True)
    if live:
        first._listed_locks.on_battery(LOCK_SN, 54)
    last = first.lock_battery(LOCK_SN)
    assert last is not None
    await first.async_close()
    cloud.calls.clear()
    second, seen = client(cloud, store)
    try:
        await second.async_discover()
        assert second.device_list_source == "cache"
        kept = second.lock_battery(LOCK_SN)
        assert kept == LockBattery(level=54 if live else 62, source=CLOUD)
        assert kept.observed_at == last.observed_at
        assert [e.level for e in seen] == [kept.level]
        assert "devices" not in cloud.calls
        await second.async_discover(refresh=True)  # the list's older copy
        assert second.lock_battery(LOCK_SN) == kept
    finally:
        await second.async_close()


async def test_a_level_from_the_lock_is_in_the_store_without_a_state_change() -> None:
    eufy, _ = client(FakeCloud(devices=[entry({1101: ("62", T0)})]))
    try:
        await eufy.async_discover(refresh=True)
        eufy._listed_locks.on_battery(LOCK_SN, 54)
        cached = eufy.cache.cached_devices()
        assert cached is not None
        params = {p["param_type"]: p["param_value"] for p in cached[0]["params"]}
        assert params == {1101: "54"}
    finally:
        await eufy.async_close()


async def test_a_kept_level_gives_way_to_a_newer_one_once_the_lock_is_a_station() -> None:
    """A lock included as remote, then as a station: its list names the level in 1101 only,
    and the level kept before the change must not stand over a newer one."""
    serial = "T8520P2000000001"
    lock = entry({6000: ("4", T0), 1101: ("90", T0)}, serial=serial, p2p_did=SYNTHETIC.did)
    cloud, store = FakeCloud(devices=[lock]), MemoryStore()
    remote = build_eufy_security(
        email=SYNTHETIC.email, store=store, cloud=cloud, include={serial: Reach.REMOTE}
    )
    await remote.async_discover(refresh=True)
    assert remote.lock_battery(serial) == LockBattery(level=90, source=CLOUD)
    await remote.async_close()
    eufy, _ = client(cloud, store)
    try:
        (station,) = await eufy.async_discover()
        lock["params"][1] |= {"param_value": "40", "update_time": T0 + 86400}
        await eufy.async_refresh_cloud_state()
        assert station.state is not None
        assert station.state.devices[0].battery == 40
    finally:
        await eufy.async_close()


async def test_a_level_the_list_does_not_name_is_kept_until_another_account_serves_the_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def kept() -> dict[int, str]:
        cached = eufy.cache.cached_devices()
        assert cached is not None
        return {p["param_type"]: p["param_value"] for p in cached[0].get("params", ())}

    eufy, _ = client(FakeCloud(devices=[entry({})]))
    try:
        await eufy.async_discover(refresh=True)
        eufy._listed_locks.on_battery(LOCK_SN, 54)
        assert kept() == {1101: "54"}
        monkeypatch.setattr(eufy, "_served_elsewhere", lambda _device: True)
        await eufy.async_refresh_cloud_state()
        await eufy.async_discover(refresh=True)
        assert kept() == {}
    finally:
        await eufy.async_close()


@pytest.mark.parametrize("param", [1101, 6001])
async def test_a_level_kept_before_the_list_named_one_gives_way_to_later_ones(param: int) -> None:
    """A report taken while the list entry names no level (a list cached without one, a new
    lock) must not stand over what is kept once the list names it."""
    lock = entry({6000: ("4", T0)})
    cloud, store = FakeCloud(devices=[lock]), MemoryStore()
    first, _ = client(cloud, store)
    await first.async_discover(refresh=True)
    first._listed_locks.on_battery(LOCK_SN, 95)
    lock["params"].append({"param_type": param, "param_value": "90", "update_time": T0})
    await first.async_refresh_cloud_state()
    first._listed_locks.on_battery(LOCK_SN, 40)
    await first.async_close()
    second, _ = client(cloud, store)
    try:
        await second.async_discover()
        assert second.lock_battery(LOCK_SN) == LockBattery(level=40, source=CLOUD)
        await second.async_refresh_cloud_state()  # the list's older copy
        assert second.lock_battery(LOCK_SN) == LockBattery(level=40, source=CLOUD)
    finally:
        await second.async_close()


def _locks(listed: list[CloudDevice], now: float = T0 + 1000) -> tuple[ListedLocks, list[Event]]:
    bus = EventBus()
    seen: list[Event] = []
    bus.subscribe(seen.append)
    return ListedLocks(bus, lambda: listed, now_ms=lambda: int(now * 1000)), seen


@pytest.mark.parametrize(
    ("first", "then", "level"),
    [
        (T0, T0 + 1, 40),
        (T0, T0, 40),
        (T0, T0 - 1, 80),  # dated before the reading
        (T0, None, 80),  # undated against a dated one
        (None, None, 40),
        (None, T0, 40),
        (T0 + 5000, T0, 40),  # a time ahead of the clock orders nothing
    ],
)
def test_a_copy_replaces_the_level_unless_it_is_older(
    first: float | None, then: float | None, level: int
) -> None:
    listed = [device({6001: ("80", first)})]
    locks, seen = _locks(listed)
    locks.refresh()
    listed[0] = device({6001: ("40", then)})
    locks.refresh()
    battery = locks.battery(LOCK_SN)
    assert battery is not None
    assert battery.level == level
    assert len(seen) == (2 if level == 40 else 1)


def test_the_locks_report_wins_until_a_newer_copy() -> None:
    now = T0 + 1000
    listed = [device({6001: ("80", now + 1)})]  # the cloud's clock runs ahead
    locks, seen = _locks(listed, now)
    locks.refresh()
    locks.on_battery(LOCK_SN, 79)
    assert locks.battery(LOCK_SN) == LockBattery(level=79, source=LOCK)
    listed[0] = device({6001: ("80", now - 1)})
    locks.refresh()
    battery = locks.battery(LOCK_SN)
    assert battery == LockBattery(level=79, source=LOCK)
    assert battery.observed_at == now
    listed[0] = device({6001: ("78", now)})
    locks.refresh()
    assert locks.battery(LOCK_SN) == LockBattery(level=78, source=CLOUD)
    assert [e.level for e in seen if isinstance(e, LockBatteryChanged)] == [80, 79, 78]


@pytest.mark.parametrize(
    ("params", "kept_in"),
    [
        ({1101: ("61", T0)}, 1101),
        ({6001: ("62", T0)}, 6001),
        ({1101: ("61", T0), 6001: ("62", T0)}, 6001),
        ({1101: ("61", T0), 6001: ("", T0)}, 6001),  # what the level is read from, a level or not
        ({}, 1101),
    ],
)
def test_the_level_is_kept_where_the_entry_is_read(
    params: Mapping[int, tuple[str, float | None]], kept_in: int
) -> None:
    assert kept_battery_param(device(params)) == kept_in


def test_every_listed_lock_has_its_own_level() -> None:
    other = "T85L0P2000000002"
    locks, seen = _locks([device({6001: ("80", T0)}), device({6001: ("70", T0)}, serial=other)])
    locks.refresh()
    assert locks.battery(LOCK_SN) == LockBattery(level=80, source=CLOUD)
    assert locks.battery(other) == LockBattery(level=70, source=CLOUD)
    assert len(seen) == 2


def test_a_repeated_level_takes_the_newer_time_and_emits_nothing() -> None:
    locks, seen = _locks([device({6001: ("80", T0)})])
    locks.refresh()
    locks.on_battery(LOCK_SN, 80)
    battery = locks.battery(LOCK_SN)
    assert battery == LockBattery(level=80, source=LOCK)
    assert battery.observed_at == T0 + 1000
    assert len(seen) == 1


def test_a_list_without_a_level_leaves_the_last_one() -> None:
    listed = [device({6001: ("80", T0)})]
    locks, _ = _locks(listed)
    locks.refresh()
    for params in ({}, {6001: ("0", T0 + 1)}, {6001: ("", T0 + 1)}):
        listed[0] = device(params)
        locks.refresh()
        assert locks.battery(LOCK_SN) == LockBattery(level=80, source=CLOUD)


@pytest.mark.parametrize("level", [0, -1])
def test_a_report_that_names_no_level_is_not_taken(level: int) -> None:
    locks, seen = _locks([device({})])
    locks.on_battery(LOCK_SN, level)
    assert locks.battery(LOCK_SN) is None
    assert seen == []


def test_a_report_of_a_device_that_is_no_lock_of_the_list_is_not_taken() -> None:
    camera = device({}, serial="T8160P2000000001")
    locks, seen = _locks([camera])
    locks.on_battery(LOCK_SN, 50)
    locks.on_battery(camera.device_sn, 50)
    assert seen == []


@pytest.mark.parametrize(
    ("serial", "parent", "level"),
    [
        ("T85D0P2000000001", "T85D0P2000000001", 62),
        ("T85D0P2000000001", None, 62),
        ("T85D0P2000000001", SYNTHETIC.station_sn, 61),  # paired: the model's own parameter
        ("T85M0P2000000001", "T85M0P2000000001", 61),  # a video lock
        ("T8160P2000000001", "T8160P2000000001", None),  # a camera
    ],
)
def test_the_listed_level_is_read_from_the_locks_parameter(
    serial: str, parent: str | None, level: int | None
) -> None:
    listed = device({1101: ("61", T0), 6001: ("62", T0 + 9)}, serial=serial, parent_sn=parent)
    battery = listed_battery(listed)
    if level is None:
        assert battery is None
    else:
        assert battery == LockBattery(level=level, source=CLOUD)
        assert battery.observed_at == (T0 + 9 if level == 62 else T0)


async def test_has_battery_answers_for_every_listed_device() -> None:
    sirens = {"T8970P2000000001": False, "T85F2P2000000001": None, "T0000P2000000001": None}
    station = {
        "device_sn": "T8170P2000000001",
        "device_type": 48,
        "device_name": "Solo",
        "parent_sn": "T8170P2000000001",
        "p2p_did": SYNTHETIC.did,
        "params": [{"param_type": 1101, "param_value": "77", "update_time": T0}],
    }
    devices = [station, *(entry({1101: ("50", T0)}, serial=sn) for sn in sirens)]
    eufy, seen = client(FakeCloud(devices=devices))
    try:
        await eufy.async_discover(refresh=True)
        assert list(eufy.stations) == ["T8170P2000000001"]
        assert eufy.has_battery("T8170P2000000001") is True
        assert {sn: eufy.has_battery(sn) for sn in sirens} == sirens
        assert [eufy.lock_battery(sn) for sn in ("T8170P2000000001", *sirens)] == [None] * 4
        assert seen == []
        for call in (eufy.has_battery, eufy.lock_battery):
            with pytest.raises(UnsupportedError, match="not in the device list"):
                call(LOCK_SN)
    finally:
        await eufy.async_close()


async def test_has_battery_reads_a_listed_model_the_release_does_not_bundle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    eufy, _ = client(FakeCloud(devices=[entry({}, serial="T85F2P2000000001")]))
    listed = tuple(settings_of("T85D0").values())
    monkeypatch.setattr(eufy, "_listed_settings", {"T85F2": listed}.__getitem__)
    try:
        await eufy.async_discover(refresh=True)
        assert eufy.has_battery("T85F2P2000000001") is True
    finally:
        await eufy.async_close()


async def test_nothing_is_asked_for_the_level() -> None:
    cloud = FakeCloud(devices=[entry({6001: ("62", T0)})])
    eufy, _ = client(cloud)
    try:
        await eufy.async_discover(refresh=True)
        before = list(cloud.calls)
        eufy.lock_battery(LOCK_SN)
        eufy.has_battery(LOCK_SN)
        await asyncio.sleep(0)
        assert cloud.calls == before
    finally:
        await eufy.async_close()
