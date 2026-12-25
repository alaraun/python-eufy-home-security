"""Per-mode actions of a camera that is its own station and has them only in the cloud's copy."""

from __future__ import annotations

import dataclasses
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest

from eufy_home_security import EufySecurity
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.detection_delivery import DetectionDelivery
from eufy_home_security.models import GuardMode, ValueSource
from eufy_home_security.p2p import session as session_module
from eufy_home_security.station import Station
from eufy_home_security.station_config import ModeDeviceAction, StationConfig, build_station_config
from eufy_home_security.testing import (
    SYNTHETIC,
    FakeCloud,
    FakeStation,
    build_eufy_security,
    station_device,
    warm_store,
)

CAM_SN = "T8400P2000067890"
CAM_TYPE = 30
BATTERY_SN = "T8134P2000067890"
BATTERY_TYPE = 9
#: Home: record; Away: record and notification; Custom 1: record. The dump has none of them.
MODES = {1225: "1", 1239: "9", 1148: "1"}
T0 = 1_700_000_000.0


@dataclasses.dataclass
class Rig:
    """A client with one camera on its own, the camera and the cloud."""

    client: EufySecurity
    station: Station
    fake: FakeStation
    cloud: FakeCloud

    @property
    def block(self) -> dict[int, str]:
        (block,) = self.fake.params.values()
        return block

    @property
    def config(self) -> StationConfig:
        config = self.station.config
        assert config is not None
        return config

    def entry(self, mode: GuardMode = GuardMode.HOME) -> ModeDeviceAction:
        """The camera's own entry in ``mode``'s table."""
        table = self.config.mode_tables[mode]
        assert table is not None
        (entry,) = table.devices
        return entry

    @property
    def fetches(self) -> int:
        return self.cloud.calls.count("devices")


type Build = Callable[..., Awaitable[Rig]]


@pytest.fixture(autouse=True)
def _short_waits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 0.05)
    monkeypatch.setattr(session_module, "PARAM_QUERY_TIMEOUT", 0.5)


@pytest.fixture
async def build() -> AsyncIterator[Build]:
    rigs: list[Rig] = []
    fakes: list[FakeStation] = []

    async def make(
        cloud_only: dict[int, str] | None = None,
        *,
        dump: dict[int, str] | None = None,
        serial: str = CAM_SN,
        device_type: int = CAM_TYPE,
        dated: float | None = T0,
        read: bool = True,
        **fake_options: Any,
    ) -> Rig:
        """``cloud_only`` are the parameters only the cloud lists (dated ``dated``),
        ``dump`` more that the camera reports."""
        copied = MODES if cloud_only is None else cloud_only
        fake = FakeStation(
            serial=serial,
            params={device_type: {1224: "1", **(dump or {}), **copied}},
            cloud_only_params=set(copied),
            **fake_options,
        )
        fakes.append(fake)
        await fake.start()
        cloud = FakeCloud(
            devices=[station_device(serial, standalone=True)],
            owner_ids={serial: SYNTHETIC.account_id},
            cipher_keys={serial: fake.ecc_private_key_hex},
        )
        cloud.set_station_params(serial, copied, update_time=dated)
        client = build_eufy_security(
            email=SYNTHETIC.email,
            store=warm_store(email=SYNTHETIC.email, cloud=cloud),
            cloud=cloud,
            stations={serial: fake},
        )
        (station,) = await client.async_discover()
        rig = Rig(client, station, fake, cloud)
        rigs.append(rig)
        if read:
            await station.async_update(wake=True)
        cloud.calls.clear()
        fake.param_queries = 0
        return rig

    yield make
    for rig in rigs:
        await rig.client.async_close()
    for fake in fakes:
        fake.stop()


# ── the configuration ────────────────────────────────────────────────────────


async def test_the_config_shows_the_clouds_copy(build: Build) -> None:
    rig = await build()
    home, away = rig.entry(), rig.entry(GuardMode.AWAY)
    assert (home.device_sn, home.channel, home.own_station) == (CAM_SN, 0, True)
    assert (home.action, sorted(home.flags)) == (1, ["record"])
    assert (away.action, sorted(away.flags)) == (9, ["notification", "record"])
    assert rig.config.sources["mode_tables.home"] is ValueSource.CLOUD
    table = rig.config.mode_tables[GuardMode.HOME]
    assert table is not None
    assert table.reported is False


async def test_a_mode_the_cloud_lacks_too_has_no_table(build: Build) -> None:
    rig = await build({1239: "9"})
    assert rig.config.mode_tables[GuardMode.HOME] is None
    assert "mode_tables.home" not in rig.config.sources


async def test_the_clouds_delays_belong_to_its_copy(build: Build) -> None:
    rig = await build({**MODES, 1166: "30", 1171: "45"})
    assert (rig.entry().alarm_delay, rig.entry().leaving_delay) == (30, 45)


async def test_a_copy_that_does_not_read_is_named(build: Build) -> None:
    rig = await build({1225: "on"})
    assert rig.config.mode_tables[GuardMode.HOME] is None
    assert "1225" in rig.config.unreadable["mode_tables.home"]


async def test_a_mode_the_dump_carries_reads_the_dump_alone(build: Build) -> None:
    """Per mode: Home from the dump, with no delay from the cloud; Away from the cloud."""
    rig = await build({1239: "9", 1166: "30"}, dump={1225: "5"})
    rig.cloud.set_station_params(CAM_SN, {1225: "9"}, update_time=time.time() + 60)
    await rig.client.async_refresh_cloud_state()
    assert (rig.entry().action, rig.entry().alarm_delay) == (5, 0)
    assert rig.config.sources["mode_tables.home"] is ValueSource.P2P
    table = rig.config.mode_tables[GuardMode.HOME]
    assert table is not None
    assert table.reported is True
    assert rig.config.sources["mode_tables.away"] is ValueSource.CLOUD


async def test_how_a_table_was_learned_is_no_part_of_the_revision(build: Build) -> None:
    rig = await build()
    table = rig.config.mode_tables[GuardMode.HOME]
    assert table is not None
    assert dataclasses.replace(table, reported=True) == table


async def test_a_change_in_the_app_shows_with_the_next_list(build: Build) -> None:
    rig = await build()
    rig.block[1225] = "9"
    rig.cloud.upload_params(rig.fake)
    await rig.client.async_refresh_cloud_state()
    assert rig.entry().action == 9


async def test_the_clouds_copy_decides_no_delivery(build: Build) -> None:
    """Home is in force and the copy has Notification off: too old a value to say that the
    camera sends nothing."""
    rig = await build()
    report = rig.station.detection_delivery(CAM_SN)
    assert (report.delivery, report.mode) == (DetectionDelivery.UNKNOWN, GuardMode.HOME)
    assert (report.action, report.sending_modes) == (None, ())
    assert report.reason == "the station reports no Home table"


async def test_a_reported_mode_decides_beside_a_copied_one(build: Build) -> None:
    rig = await build({1239: "9"}, dump={1225: "1"})
    report = rig.station.detection_delivery(CAM_SN)
    assert report.delivery is DetectionDelivery.NOT_SENT_IN_MODE
    assert report.sending_modes == ()


async def test_a_battery_cameras_snapshot_reads_as_its_state(build: Build) -> None:
    """A camera reached on demand has the cloud's list as its state: table and delivery."""
    rig = await build(serial=BATTERY_SN, device_type=BATTERY_TYPE, read=False)
    assert rig.station.connects_on_demand
    assert rig.entry().action == 1
    table = rig.config.mode_tables[GuardMode.HOME]
    assert table is not None
    assert table.reported is True
    assert rig.config.sources["mode_tables.home"] is ValueSource.P2P
    report = rig.station.detection_delivery(BATTERY_SN, mode=GuardMode.HOME)
    assert report.delivery is DetectionDelivery.NOT_SENT_IN_MODE


async def test_a_paired_devices_report_is_not_mixed_with_the_cameras_copy(build: Build) -> None:
    """The table of a mode a device paired to the camera reports is that report."""
    rig = await build()
    paired = CloudDevice(
        device_sn=SYNTHETIC.camera_sn,
        device_type=19,
        name="paired",
        station_sn=CAM_SN,
        channel=3,
    )
    rig.station.update_sub_devices((paired,))
    dump = rig.station.session.merged_params()
    dump.devices[3] = {1225: "9"}
    table = build_station_config(rig.station._state(dump)).mode_tables[GuardMode.HOME]
    assert table is not None
    assert [(d.device_sn, d.action) for d in table.devices] == [(paired.device_sn, 9)]
    assert table.reported is True
