"""Per-mode actions of a camera or doorbell that is its own station (no HomeBase)."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest

from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.detection_delivery import DetectionDelivery
from eufy_home_security.devices.station_config_support import StationFeature
from eufy_home_security.devices.support import Support
from eufy_home_security.devices.types import MODELS
from eufy_home_security.devices.webrtc import app_webrtc_only, route_device
from eufy_home_security.exceptions import (
    CommandNotAppliedError,
    CommandRejectedError,
    DeviceTimeoutError,
    UnsupportedError,
)
from eufy_home_security.models import GuardMode
from eufy_home_security.p2p import session as session_module
from eufy_home_security.p2p.mode_actions import mode_table_from_params
from eufy_home_security.p2p.params import ParamDump
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.p2p.station_config_codecs import encode_stored_mode_table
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


# ── writes ───────────────────────────────────────────────────────────────────

#: Every bit of the app's mask but record and notification, whatever it means here.
OTHER_BITS = 0b1_1111_0110


def _entry(mode: int, action: int, alarm: tuple[list[int], int] = ([], 0)) -> dict[str, Any]:
    """The 1255 body of a camera on its own channel 0."""
    return {
        "account_id": SYNTHETIC.account_id,
        "mode_id": mode,
        "devices": [{"device_channel": 0, "action": action}],
        "count_down_alarm": {"channel_list": alarm[0], "delay_time": alarm[1]},
        "count_down_arm": {"channel_list": [], "delay_time": 0},
        "siren_sensor_action": [{"device_channel": 0, "action": 0}],
    }


@pytest.fixture
def _short_waits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_module, "MODE_TABLE_READBACK_DELAY", 0.0)
    monkeypatch.setattr(session_module, "PARAM_QUERY_TIMEOUT", 0.2)


@pytest.mark.parametrize(
    ("before", "flag", "on", "after"),
    [
        (OTHER_BITS | 1, "notification", True, OTHER_BITS | 9),
        (OTHER_BITS | 9, "notification", False, OTHER_BITS | 1),
        (OTHER_BITS | 8, "record", True, OTHER_BITS | 9),
        (OTHER_BITS | 9, "record", False, OTHER_BITS | 8),
        (1, "notification", True, 9),
    ],
)
async def test_a_write_changes_the_named_bit_alone(
    build: Build, before: int, flag: str, on: bool, after: int
) -> None:
    """The siren, light, privacy and monitoring bits, the delay of the mode and every
    other mode stay as the camera reports them."""
    station, fake = await build(params={**MODES, 1225: str(before), 1166: "30"})
    table = await station.async_set_mode_actions("home", {CAM_SN: {flag: on}})
    assert table.actions == {0: after}
    assert fake.mode_tables_received == [_entry(1, after, ([0], 30))]
    assert fake.params == {CAM_TYPE: {**MODES, 1225: str(after), 1166: "30", 1171: "0"}}
    assert await station.async_set_mode_action("home", flag, on, device_sn=CAM_SN) == after
    assert len(fake.mode_tables_received) == 1  # already as asked: nothing sent


async def test_both_flags_go_in_one_write_by_channel_or_serial(build: Build) -> None:
    station, fake = await build("T8200P2000067890", 5, {1224: "1", 1239: "4"})
    await station.async_set_mode_actions(
        GuardMode.AWAY, {station.serial: {"record": True, "notification": True}}
    )
    assert await station.async_set_mode_action("away", "record", False, channel=0) == 12
    assert fake.mode_tables_received == [_entry(0, 13), _entry(0, 12)]


async def test_a_product_variant_is_graded_by_its_own_code(build: Build) -> None:
    station, _ = await build()
    station.device = dataclasses.replace(station.device, raw={"device_new_pn": "T8W11P"})
    evidence = station.config_support(StationFeature.MODE_TABLES)
    assert evidence.source == "the T8W11P thing description declares no arming_config"


async def test_a_write_starts_from_a_fresh_read(build: Build) -> None:
    """The mask changed in the eufy app since the last read, with no report of it."""
    station, fake = await build()
    await station.async_update()
    fake.params[CAM_TYPE][1225] = "68"
    await station.async_set_mode_actions("home", {CAM_SN: {"notification": True}})
    assert fake.mode_tables_received == [_entry(1, 76)]


@pytest.mark.usefixtures("_short_waits")
async def test_no_fresh_read_no_write(build: Build) -> None:
    station, fake = await build()
    await station.async_update()
    fake.answer_params = False
    with pytest.raises(DeviceTimeoutError):
        await station.async_set_mode_actions("home", {CAM_SN: {"notification": True}})
    assert fake.mode_tables_received == []


@pytest.mark.parametrize("mode", ["custom_2", "custom_3"])
async def test_a_mode_the_camera_does_not_report_is_refused(build: Build, mode: str) -> None:
    """Also one the library read earlier: only the fresh read counts."""
    station, fake = await build(params={**MODES, 1149: "9", 1150: "9"})
    await station.async_update()
    del fake.params[CAM_TYPE][1149], fake.params[CAM_TYPE][1150]
    with pytest.raises(UnsupportedError, match=f"stores no {mode} mode table"):
        await station.async_set_mode_actions(mode, {CAM_SN: {"notification": True}})
    assert fake.mode_tables_received == []


async def test_a_stored_copy_does_not_stand_in_for_the_cameras_own_mask(build: Build) -> None:
    stored = encode_stored_mode_table(json.dumps(_entry(4, 1)).encode())
    station, fake = await build(params={**MODES, 1160: stored})
    with pytest.raises(UnsupportedError, match="no device reports param 1149"):
        await station.async_set_mode_actions("custom_2", {CAM_SN: {"notification": True}})
    assert fake.mode_tables_received == []


@pytest.mark.parametrize("raw", ["-1", "", "on"])
async def test_a_mask_that_does_not_read_is_refused(build: Build, raw: str) -> None:
    station, fake = await build(params={**MODES, 1225: raw})
    with pytest.raises(UnsupportedError, match="not an action bitmask"):
        await station.async_set_mode_actions("home", {CAM_SN: {"notification": True}})
    assert fake.mode_tables_received == []


@pytest.mark.parametrize("raw", ["1", "?"])
async def test_a_siren_accessory_trigger_is_not_cleared(build: Build, raw: str) -> None:
    """1255 carries the trigger as 0, so an entry that has one is not written."""
    station, fake = await build(params={**MODES, 1510: raw, 1509: "0"})
    with pytest.raises(UnsupportedError, match="siren accessory"):
        await station.async_set_mode_actions("home", {CAM_SN: {"notification": True}})
    assert fake.mode_tables_received == []
    await station.async_set_mode_actions("away", {CAM_SN: {"notification": False}})
    assert fake.mode_tables_received == [_entry(0, 1)]


@pytest.mark.parametrize(
    "flag", ["camera_siren", "station_alarm", "light_alarm", "report_monitor_center", "privacy"]
)
async def test_other_flags_are_refused_before_any_traffic(build: Build, flag: str) -> None:
    station, fake = await build()
    with pytest.raises(UnsupportedError, match=r"known flags: record, notification$"):
        await station.async_set_mode_actions("home", {CAM_SN: {"notification": True, flag: True}})
    with pytest.raises(UnsupportedError, match=r"known flags: record, notification$"):
        await station.async_set_mode_action("home", flag, True, device_sn=CAM_SN)
    assert (fake.param_queries, fake.mode_tables_received) == (0, [])


@pytest.mark.parametrize("mode", ["off", "disarmed", "schedule"])
async def test_a_mode_without_a_table_is_refused(build: Build, mode: str) -> None:
    station, fake = await build()
    with pytest.raises(UnsupportedError, match="no per-device actions"):
        await station.async_set_mode_actions(mode, {CAM_SN: {"notification": True}})
    assert fake.param_queries == 0


async def test_delays_are_refused(build: Build) -> None:
    station, fake = await build()
    with pytest.raises(UnsupportedError, match="no entry or exit delay"):
        await station.async_set_mode_delays("home", entry_s=30)
    with pytest.raises(UnsupportedError, match="no entry or exit delay"):
        await station.async_set_mode_actions(
            "home", {CAM_SN: {"notification": True}}, exit_devices={CAM_SN: True}
        )
    assert fake.param_queries == 0


@pytest.mark.parametrize(
    ("serial", "device_type", "reason"),
    [
        ("T8210P2000067890", 7, "declares no arming_config"),
        ("T8172P2000067890", 10031, "over WebRTC"),
        ("T8530P2000067890", 180, "not a station model on record"),
    ],
)
async def test_a_product_without_the_action_is_refused_with_its_reason(
    build: Build, serial: str, device_type: int, reason: str
) -> None:
    station, fake = await build(serial, device_type)
    with pytest.raises(UnsupportedError, match=reason):
        await station.async_set_mode_actions("home", {serial: {"notification": True}})
    assert fake.param_queries == 0


async def test_a_device_paired_to_the_camera_is_refused(build: Build) -> None:
    """The grade covers the camera's own entry; its paired device had none before either."""
    station, fake = await build(subs=(PAIRED,))
    calls = (
        lambda: station.async_set_mode_actions("home", {PAIRED.device_sn: {"record": True}}),
        lambda: station.async_set_mode_action("home", "record", True, channel=3),
        lambda: station.async_set_setting("camera_action_home", 9, device_sn=PAIRED.device_sn),
    )
    for call in calls:
        with pytest.raises(UnsupportedError, match="its own entry only"):
            await call()
    assert fake.param_queries == 0


async def test_the_cameras_own_mask_is_no_raw_setting(build: Build) -> None:
    """A raw mask would also set the bits without a name."""
    station, fake = await build()
    with pytest.raises(UnsupportedError):
        await station.async_set_setting("camera_action_home", 9)
    assert fake.param_queries == 0


async def test_another_device_on_the_cameras_channel_blocks_the_write(build: Build) -> None:
    station, fake = await build(subs=(dataclasses.replace(PAIRED, channel=0),))
    with pytest.raises(UnsupportedError, match="its own entry only"):
        await station.async_set_mode_actions("home", {CAM_SN: {"record": False}})
    assert fake.param_queries == 0


async def test_a_paired_devices_siren_trigger_is_not_cleared(
    build: Build, monkeypatch: pytest.MonkeyPatch
) -> None:
    station, fake = await build(subs=(PAIRED,))
    dump = ParamDump()
    dump.devices = {255: {1224: "1"}, 0: {1225: "1"}, 3: {1225: "7", 1510: "2"}}

    async def read(**_: object) -> ParamDump:
        return dump

    monkeypatch.setattr(station.session, "async_get_params", read)
    with pytest.raises(UnsupportedError, match="siren accessory"):
        await station.async_set_mode_actions("home", {CAM_SN: {"notification": True}})
    assert fake.mode_tables_received == []


async def test_an_empty_edit_reads_the_table(build: Build) -> None:
    station, fake = await build("T8210P2000067890", 7, {1224: "1", 1225: "5"})
    assert (await station.async_set_mode_actions("home", {})).actions == {0: 5}
    assert fake.mode_tables_received == []


async def test_a_paired_devices_lone_block_is_not_taken_for_the_cameras(build: Build) -> None:
    station, fake = await build(subs=(PAIRED,), blocks={3: {1225: "7"}})
    with pytest.raises(CommandNotAppliedError, match="missing from the parameter dump"):
        await station.async_set_mode_actions("home", {CAM_SN: {"notification": True}})
    assert fake.mode_tables_received == []


async def test_a_paired_devices_entry_is_written_back_as_read(build: Build) -> None:
    station, _ = await build(subs=(PAIRED,))
    table = mode_table_from_params({0: {1225: "5"}, 3: {1225: "7"}}, GuardMode.HOME)
    spec = station._configuration._mode_action_spec(GuardMode.HOME, 0)
    edited = station._configuration._with_flags(table, {0: (spec, {"notification": True})})
    assert edited.actions == {0: 13, 3: 7}


@pytest.mark.usefixtures("_short_waits")
async def test_a_camera_that_ignores_the_table_is_not_applied(build: Build) -> None:
    station, fake = await build(apply_settings=False)
    with pytest.raises(
        CommandNotAppliedError, match="notification: wrote on, station reports off"
    ) as caught:
        await station.async_set_mode_actions("home", {CAM_SN: {"notification": True}})
    assert caught.value.device_sns == (CAM_SN,)
    assert len(fake.mode_tables_received) == 1


@pytest.mark.usefixtures("_short_waits")
async def test_a_changed_unnamed_bit_is_reported_raw(
    build: Build, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Bit 4 is no HomeBase alarm here: the message gives the masks."""
    station, fake = await build()
    monkeypatch.setattr(fake, "_reported", lambda _param, value: str(value & ~4))
    with pytest.raises(CommandNotAppliedError, match="action: wrote 13, station reports 9") as err:
        await station.async_set_mode_actions("home", {CAM_SN: {"notification": True}})
    assert "station_alarm" not in str(err.value)


async def test_a_camera_that_refuses_the_table_raises(build: Build) -> None:
    station, fake = await build(mode_table_receipt_code=-1)
    with pytest.raises(CommandRejectedError):
        await station.async_set_mode_actions("home", {CAM_SN: {"notification": True}})
    assert fake.params[CAM_TYPE][1225] == "5"


async def test_a_written_notification_reads_back_everywhere(build: Build) -> None:
    station, _ = await build()
    await station.async_update()
    before = station.config
    assert before is not None
    report = station.detection_delivery(CAM_SN, mode=GuardMode.HOME)
    assert report.delivery is DetectionDelivery.NOT_SENT_IN_MODE
    await station.async_set_mode_actions(
        "home", {CAM_SN: {"notification": True}}, expect_revision=before.revision
    )
    after = station.config
    assert after is not None
    home = after.mode_tables[GuardMode.HOME]
    assert home is not None
    assert home.devices[0].flags == {"record", "notification"}
    report = station.detection_delivery(CAM_SN, mode=GuardMode.HOME)
    assert (report.delivery, report.action) == (DetectionDelivery.SENT, 13)


# ── a camera the app reaches only over WebRTC ────────────────────────────────


@pytest.mark.parametrize(
    ("serial", "firmware", "webrtc"),
    [
        ("T8170P1000000001", "3.3.9.999", False),
        ("T8170P1000000001", "3.4.0.0", True),
        ("T8170P2000000001", "3.4.0.0", False),  # the rule leaves these serials on P2P
        ("T8170P1000000001", None, False),  # reads as below every version
        ("T8174P2000000001", None, True),
        ("T8180P2000000001", None, True),
        ("T8404P2000000001", None, True),
    ],
)
async def test_the_grade_and_the_write_follow_the_route(
    build: Build, serial: str, firmware: str | None, webrtc: bool
) -> None:
    device_type = MODELS[serial[:5]].cloud_device_type
    station, fake = await build(serial, device_type)
    station.apply_cloud_device(dataclasses.replace(station.device, main_sw_version=firmware))
    assert app_webrtc_only(route_device(station.device)) is webrtc
    evidence = station.config_support(StationFeature.MODE_TABLES)
    assert evidence.support is (Support.UNKNOWN if webrtc else Support.DECLARED)
    change = {serial: {"notification": True}}
    if not webrtc:
        assert (await station.async_set_mode_actions("home", change)).actions == {0: 13}
        return
    assert evidence.source == (
        f"the eufy app sends arming_config to a {serial[:5]} over WebRTC, which this library "
        "does not implement"
    )
    with pytest.raises(UnsupportedError, match="over WebRTC"):
        await station.async_set_mode_actions("home", change)
    with pytest.raises(UnsupportedError, match="over WebRTC"):
        await station.async_set_mode_action("home", "notification", True, device_sn=serial)
    assert (fake.param_queries, fake.mode_tables_received) == (0, [])


async def test_a_firmware_update_during_a_run_moves_the_grade(build: Build) -> None:
    serial = "T8170P1000000001"
    station, fake = await build(serial, 48)
    change = {serial: {"notification": True}}
    for firmware, support in (("3.3.5.4", Support.DECLARED), ("3.4.0.0", Support.UNKNOWN)):
        station.apply_cloud_device(dataclasses.replace(station.device, main_sw_version=firmware))
        assert station.config_support(StationFeature.MODE_TABLES).support is support
        if support is Support.DECLARED:
            await station.async_set_mode_actions("home", change)
    with pytest.raises(UnsupportedError, match="over WebRTC"):
        await station.async_set_mode_actions("home", change)
    assert len(fake.mode_tables_received) == 1
