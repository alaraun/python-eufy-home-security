"""Per-mode actions of a camera or doorbell that is its own station (no HomeBase)."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest

from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.models import GuardMode
from eufy_home_security.p2p.params import ParamDump
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.station import Station, station_block_aliases, station_channels
from eufy_home_security.station_config import build_station_config
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import FakeStation

CAM_SN = "T8400P2000067890"
CAM_TYPE = 30
#: Home: record and bit 4; Away: record and notification; Custom 1: record.
MODES = {1224: "1", 1225: "5", 1239: "9", 1148: "1"}

type Build = Callable[..., Awaitable[tuple[Station, FakeStation]]]


@pytest.fixture
async def build() -> AsyncIterator[Build]:
    """Builds a station that is the camera (or doorbell) itself, on a fake that labels its
    one block with the cloud device type."""
    started: list[tuple[Station, FakeStation]] = []

    async def make(
        serial: str = CAM_SN,
        device_type: int = CAM_TYPE,
        params: dict[int, str] | None = None,
        *,
        subs: tuple[CloudDevice, ...] = (),
        blocks: dict[int, dict[int, str]] | None = None,
        **fake_options: Any,
    ) -> tuple[Station, FakeStation]:
        own = {**(MODES if params is None else params)}
        fake = FakeStation(
            serial=serial, params={device_type: own, **(blocks or {})}, **fake_options
        )
        await fake.start()
        device = CloudDevice(
            device_sn=serial,
            station_sn=serial,
            p2p_did=SYNTHETIC.did,
            device_type=device_type,
            channel=0,
            name="own station",
        )

        async def creds(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
            return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

        session = StationSession(
            serial,
            creds,
            host="127.0.0.1",
            port=fake.discovery_port,
            block_aliases=station_block_aliases(device),
            expect_channels=station_channels(device, subs),
        )
        station = Station(device, session, sub_devices=subs)
        started.append((station, fake))
        return station, fake

    yield make
    for station, fake in started:
        await station.async_close()
        fake.stop()


async def test_the_config_shows_the_cameras_own_entry(build: Build) -> None:
    """Bit 4 is no HomeBase alarm on a camera without one: it stays in the raw mask."""
    station, _ = await build()
    await station.async_update()
    config = station.config
    assert config is not None
    home = config.mode_tables[GuardMode.HOME]
    assert home is not None
    (entry,) = home.devices
    assert (entry.device_sn, entry.channel, entry.action) == (CAM_SN, 0, 5)
    assert entry.flags == {"record"}
    away = config.mode_tables[GuardMode.AWAY]
    assert away is not None
    assert away.devices[0].flags == {"record", "notification"}


async def test_the_own_station_mark_is_no_part_of_the_revision(build: Build) -> None:
    station, _ = await build()
    await station.async_update()
    config = station.config
    assert config is not None
    home = config.mode_tables[GuardMode.HOME]
    assert home is not None
    paired = dataclasses.replace(home.devices[0], own_station=False)
    assert paired == home.devices[0]
    assert paired.flags == {"record", "station_alarm"}


PAIRED = CloudDevice(
    device_sn=SYNTHETIC.camera_sn,
    device_type=19,
    name="paired",
    station_sn=CAM_SN,
    channel=3,
)


async def test_a_paired_devices_entry_keeps_its_flag_names(build: Build) -> None:
    """A device paired to a camera that is its own station is not on its own."""
    station, _ = await build(subs=(PAIRED,))
    dump = ParamDump()
    dump.devices = {255: {1224: "1"}, 0: {1225: "7"}, 3: {1225: "7"}}
    home = build_station_config(station._state(dump)).mode_tables[GuardMode.HOME]
    assert home is not None
    own, paired = home.devices
    assert own.flags == {"record"}
    assert paired.flags == {"record", "camera_siren", "station_alarm"}


async def test_a_log_line_names_no_paired_flag_for_the_own_entry(build: Build) -> None:
    station, _ = await build()
    await station.async_update()
    assert station.session._param(1225, 0).value("5") == "record (+0x4)"


async def test_the_fake_files_a_mode_table_in_its_one_block(build: Build) -> None:
    """A device that is its own station labels everything it reports with its type."""
    station, fake = await build()
    await station.async_update()
    body = {
        "account_id": SYNTHETIC.account_id,
        "mode_id": 1,
        "devices": [{"device_channel": 0, "action": 13}],
    }
    await station.session.async_send_json_frame(1255, lambda _account: json.dumps(body).encode())
    assert fake.params.keys() == {CAM_TYPE}
    assert {p: fake.params[CAM_TYPE][p] for p in (1225, 1239)} == {1225: "13", 1239: "9"}
