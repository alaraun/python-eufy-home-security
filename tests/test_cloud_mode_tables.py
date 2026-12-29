"""Per-mode actions of a camera that is its own station and has them only in the cloud's copy."""

from __future__ import annotations

import dataclasses
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from types import SimpleNamespace
from typing import Any

import pytest

from eufy_home_security import EufySecurity
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.detection_delivery import DetectionDelivery
from eufy_home_security.exceptions import (
    CommandNotAppliedError,
    CommandRejectedError,
    CommunicationError,
    ConfigChangedError,
    NoCachedSessionError,
    RateLimitedError,
    SessionReplacedError,
    UnsupportedError,
)
from eufy_home_security.models import SIREN_ACTION_PARAMS, GuardMode, ValueSource
from eufy_home_security.p2p import session as session_module
from eufy_home_security.p2p.mode_actions import FIELD_PARAMS, MODE_TABLE_MODES, ModeTableField
from eufy_home_security.p2p.params import ParamDump
from eufy_home_security.p2p.xzyh import FrameType
from eufy_home_security.station import Station
from eufy_home_security.station_config import ModeDeviceAction, StationConfig, build_station_config
from eufy_home_security.testing import (
    SYNTHETIC,
    FakeCloud,
    FakeStation,
    build_eufy_security,
    camera_device,
    station_device,
    warm_store,
)

CAM_SN = "T8400P2000067890"
CAM_TYPE = 30
BATTERY_SN = "T8134P2000067890"
BATTERY_TYPE = 9
#: ``build`` options of a camera on a held connection, and of one reached on demand.
KINDS = [
    pytest.param({}, id="held"),
    pytest.param(
        {"serial": BATTERY_SN, "device_type": BATTERY_TYPE, "read": False}, id="on-demand"
    ),
]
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

    async def set(self, mode: str = "home", **flags: bool) -> None:
        """Turn the camera's own ``flags`` on or off in ``mode``."""
        await self.station.async_set_mode_actions(mode, {self.station.serial: flags})


type Build = Callable[..., Awaitable[Rig]]


@pytest.fixture(autouse=True)
def _short_waits(monkeypatch: pytest.MonkeyPatch) -> None:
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


# ── writes ───────────────────────────────────────────────────────────────────

#: Every bit of the app's mask but record and notification, whatever it means here.
OTHER_BITS = 0b1_1111_0110


def _entry(
    mode: int, action: int, alarm: tuple[list[int], int] = ([], 0), leaving: int = 0
) -> dict[str, Any]:
    """The 1255 body of a camera on its own channel 0."""
    return {
        "account_id": SYNTHETIC.account_id,
        "mode_id": mode,
        "devices": [{"device_channel": 0, "action": action}],
        "count_down_alarm": {"channel_list": alarm[0], "delay_time": alarm[1]},
        "count_down_arm": {"channel_list": [0] if leaving else [], "delay_time": leaving},
        "siren_sensor_action": [{"device_channel": 0, "action": 0}],
    }


async def test_a_write_starts_from_the_clouds_copy(build: Build) -> None:
    """One device-list fetch before it and one after, no login; the named bit alone changes."""
    rig = await build({**MODES, 1225: str(OTHER_BITS | 1)})
    await rig.set(notification=True)
    assert rig.fake.mode_tables_received == [_entry(1, OTHER_BITS | 9)]
    assert rig.block[1225] == str(OTHER_BITS | 9)
    assert rig.block[1239] == "9"
    assert rig.fetches == 2
    assert set(rig.cloud.calls) == {"devices", "houses"}
    entry = rig.entry()
    assert (entry.action, sorted(entry.flags)) == (OTHER_BITS | 9, ["notification", "record"])


async def test_the_list_is_fetched_right_before_the_write(build: Build) -> None:
    """The user set the camera's own alarm in the app since the last list."""
    rig = await build()
    rig.block[1225] = "5"
    rig.cloud.upload_params(rig.fake)
    await rig.set(notification=True)
    assert rig.fake.mode_tables_received == [_entry(1, 13)]


async def test_the_clouds_delays_go_back_with_the_table(build: Build) -> None:
    rig = await build({**MODES, 1166: "30", 1171: "45", 1510: "0"})
    await rig.set(notification=True)
    assert rig.fake.mode_tables_received == [_entry(1, 9, ([0], 30), 45)]
    assert (rig.entry().alarm_delay, rig.entry().leaving_delay) == (30, 45)


async def test_a_reported_delay_wins_over_the_clouds(build: Build) -> None:
    rig = await build(dump={1166: "15"})
    rig.cloud.set_station_params(CAM_SN, {1166: "30"}, update_time=time.time() + 60)
    await rig.set(notification=True)
    assert rig.fake.mode_tables_received == [_entry(1, 9, ([0], 15))]
    rig.cloud.set_station_params(CAM_SN, {1166: "45"}, update_time=time.time() + 60)
    await rig.set(record=False)
    assert rig.fake.mode_tables_received[-1] == _entry(1, 8, ([0], 15))


async def test_a_siren_trigger_in_the_copy_is_not_cleared(build: Build) -> None:
    rig = await build({**MODES, 1510: "2"})
    with pytest.raises(UnsupportedError, match="siren accessory"):
        await rig.set(notification=True)
    assert rig.fake.mode_tables_received == []


async def test_a_delay_the_dump_dropped_is_not_taken_from_the_copy(build: Build) -> None:
    """The camera reported 30 before and the cloud says off: neither says what is set."""
    rig = await build({**MODES}, dump={1166: "30"})
    rig.fake.cloud_only_params.add(1166)
    rig.cloud.set_station_params(CAM_SN, {1166: "0"}, update_time=T0)
    with pytest.raises(UnsupportedError, match=r"entry delay \(param 1166\)"):
        await rig.set(notification=True)
    assert rig.fake.mode_tables_received == []


@pytest.mark.parametrize("mode", MODE_TABLE_MODES)
async def test_every_mode_uses_its_own_parameters(build: Build, mode: GuardMode) -> None:
    action, alarm, leaving = (
        FIELD_PARAMS[field][mode]
        for field in (
            ModeTableField.ACTION,
            ModeTableField.ALARM_DELAY,
            ModeTableField.LEAVING_DELAY,
        )
    )
    rig = await build({action: "8", alarm: "15", leaving: "60"})
    await rig.set(mode.name.lower(), record=True)
    assert rig.fake.mode_tables_received == [_entry(int(mode), 9, ([0], 15), 60)]
    assert SIREN_ACTION_PARAMS[mode] not in rig.block


async def test_a_flag_already_as_asked_sends_nothing(build: Build) -> None:
    rig = await build()
    assert await rig.station.async_set_mode_action("home", "record", True, device_sn=CAM_SN) == 1
    assert rig.fake.mode_tables_received == []
    assert rig.fetches == 1


async def test_a_mode_the_cloud_has_no_action_for_is_refused(build: Build) -> None:
    rig = await build({1239: "9"})
    with pytest.raises(UnsupportedError, match="stores no home mode table"):
        await rig.set(notification=True)
    assert rig.fake.mode_tables_received == []
    assert rig.fetches == 1  # the mode may be new in the app


async def test_an_action_the_fresh_list_no_longer_has_is_refused(build: Build) -> None:
    rig = await build()
    rig.cloud.devices[0]["params"] = []
    with pytest.raises(UnsupportedError, match="stores no home mode table"):
        await rig.set(notification=True)
    assert rig.fake.mode_tables_received == []


@pytest.mark.parametrize("raw", ["-1", "on"])
async def test_a_copy_that_is_no_mask_is_refused(build: Build, raw: str) -> None:
    rig = await build({1225: raw})
    with pytest.raises(UnsupportedError, match="not an action bitmask"):
        await rig.set(notification=True)
    assert rig.fake.mode_tables_received == []


@pytest.mark.parametrize(
    ("error", "raised"),
    [
        (CommunicationError("no route"), CommunicationError),
        (FakeCloud.refusal(429), RateLimitedError),
        (SessionReplacedError("another client"), SessionReplacedError),
    ],
)
async def test_no_fresh_list_no_write(
    build: Build, error: Exception, raised: type[Exception]
) -> None:
    """Also where a refresh falls back to the cached list."""
    rig = await build()
    rig.cloud.call_errors = [error]  # type: ignore[list-item]
    with pytest.raises(raised):
        await rig.set(notification=True)
    assert rig.fake.mode_tables_received == []
    assert rig.block[1225] == "1"


async def test_a_write_never_logs_in(build: Build, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = await build()
    monkeypatch.setattr(type(rig.client.cloud), "regions_with_session", lambda _self: [])
    with pytest.raises(NoCachedSessionError, match="not logging in"):
        await rig.set(notification=True)
    assert rig.cloud.calls == []
    assert rig.fake.mode_tables_received == []


async def test_a_session_taken_over_is_named_as_such(
    build: Build, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Not as a missing session, which an ordinary call would restore."""
    rig = await build()
    rig.cloud.call_errors = [SessionReplacedError("another client")]
    with pytest.raises(SessionReplacedError):
        await rig.set(notification=True)
    monkeypatch.setattr(type(rig.client.cloud), "regions_with_session", lambda _self: [])
    with pytest.raises(SessionReplacedError):
        await rig.set(notification=True)


async def test_a_record_the_client_does_not_apply_is_no_fresh_copy(build: Build) -> None:
    """Listed without a P2P id, the camera is no station of this client any more."""
    rig = await build()
    del rig.cloud.devices[0]["p2p_did"]
    with pytest.raises(CommunicationError, match="no current record"):
        await rig.set(notification=True)
    assert rig.fake.mode_tables_received == []


async def test_a_list_without_the_camera_is_no_fresh_copy(build: Build) -> None:
    """The client keeps the station and its old record until the next discovery."""
    rig = await build()
    rig.cloud.devices = [station_device()]
    with pytest.raises(CommunicationError, match="no current record") as err:
        await rig.set(notification=True)
    assert err.value.device_sn == CAM_SN
    assert rig.fake.mode_tables_received == []


async def test_a_record_a_refused_scope_listed_before_is_no_fresh_copy(
    build: Build, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The list another scope answered still names the camera."""
    rig = await build()
    region = rig.station.device.region
    other = next(r for r in rig.client.cloud.login_scopes() if r != region)
    rig.cloud.region_devices[other] = [station_device("T8030P2000054321")]
    await rig.client.async_discover(rescan_regions=True)
    monkeypatch.setattr(type(rig.client.cloud), "refused_regions", lambda _self: [region])
    with pytest.raises(CommunicationError, match="no current record"):
        await rig.set(notification=True)
    assert rig.client.device_list_source == "fetched"
    assert rig.station.serial in rig.client.listed_devices
    assert rig.fake.mode_tables_received == []


async def test_a_list_that_was_not_sent_is_no_fresh_copy(
    build: Build, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig = await build()
    monkeypatch.setattr(type(rig.client.cloud), "regions_to_list", lambda _self, **_: [])
    with pytest.raises(CommunicationError, match="no current record"):
        await rig.set(notification=True)
    assert rig.fake.mode_tables_received == []


async def test_a_camera_that_refuses_the_table_raises(build: Build) -> None:
    rig = await build(mode_table_receipt_code=-1)
    with pytest.raises(CommandRejectedError):
        await rig.set(notification=True)
    assert rig.entry().action == 1
    assert rig.config.sources["mode_tables.home"] is ValueSource.CLOUD
    assert rig.fetches == 1


async def test_a_dump_that_carries_the_action_must_hold_it(
    build: Build, monkeypatch: pytest.MonkeyPatch
) -> None:
    """In the second frame of the answer too: the read waits for the action."""
    monkeypatch.setattr("eufy_home_security.station.READBACK_DELAY", 0.0)
    rig = await build(apply_settings=False)
    whole = rig.fake.send_param_dump

    def with_the_action(**kwargs: Any) -> None:
        whole(**kwargs)
        if rig.fake.mode_tables_received:
            rows = [{"dev_type": CAM_TYPE, "param_type": 1225, "param_value": "1"}]
            rig.fake.send_json(FrameType.PARAM_NOTIFY, {"params": rows}, **kwargs)

    monkeypatch.setattr(rig.fake, "send_param_dump", with_the_action)
    with pytest.raises(CommandNotAppliedError, match="home mode table not confirmed") as err:
        await rig.set(notification=True)
    assert err.value.device_sns == (CAM_SN,)
    assert rig.entry().action == 1
    assert rig.fetches == 1


async def test_an_acknowledgement_without_a_receipt_confirms_nothing(
    build: Build, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.1)
    rig = await build()
    monkeypatch.setattr(rig.fake, "_on_mode_table", lambda _obj, _plain: None)
    with pytest.raises(CommandNotAppliedError, match="without answering"):
        await rig.set(notification=True)
    assert rig.entry().action == 1


# ── after a write ────────────────────────────────────────────────────────────


async def test_the_old_copy_does_not_flip_the_written_value_back(build: Build) -> None:
    rig = await build()
    await rig.set(notification=True)
    assert rig.config.sources["mode_tables.home"] is ValueSource.P2P
    for _ in range(2):  # the camera has not uploaded yet
        await rig.client.async_refresh_cloud_state()
        await rig.station.async_update()
        assert rig.entry().action == 9
    rig.cloud.upload_params(rig.fake)
    await rig.client.async_refresh_cloud_state()
    assert rig.entry().action == 9
    rig.block[1225] = "0"  # changed in the app afterwards
    rig.cloud.upload_params(rig.fake)
    await rig.client.async_refresh_cloud_state()
    assert rig.entry().action == 0


async def test_an_undated_old_copy_does_not_flip_it_back_either(build: Build) -> None:
    rig = await build(dated=None)
    await rig.set(notification=True)
    await rig.client.async_refresh_cloud_state()
    assert rig.entry().action == 9


async def test_the_next_write_starts_from_the_last_one(build: Build) -> None:
    """The cloud still lists the value before both."""
    rig = await build()
    await rig.set(notification=True)
    await rig.set(record=False)
    assert rig.fake.mode_tables_received == [_entry(1, 9), _entry(1, 8)]


async def test_a_newer_copy_replaces_the_last_write(build: Build) -> None:
    rig = await build()
    await rig.set(notification=True)
    rig.block[1225] = "4"
    rig.cloud.upload_params(rig.fake)
    await rig.set(record=True)
    assert rig.fake.mode_tables_received[-1] == _entry(1, 5)


async def test_a_written_mode_decides_no_delivery(build: Build) -> None:
    """The camera reports neither value, so the answer does not come and go with a write."""
    rig = await build()
    await rig.set(record=False)
    report = rig.station.detection_delivery(CAM_SN)
    assert (report.delivery, report.sending_modes) == (DetectionDelivery.UNKNOWN, ())


async def test_a_write_stands_when_the_second_fetch_fails(
    build: Build, caplog: pytest.LogCaptureFixture
) -> None:
    rig = await build()
    fetch = rig.client.cloud.async_fetch_devices
    fetched: list[int] = []

    async def once(**kwargs: Any) -> list[CloudDevice]:
        fetched.append(1)
        if len(fetched) > 1:
            raise CommunicationError("no route")
        return await fetch(**kwargs)

    rig.client.cloud.async_fetch_devices = once  # type: ignore[method-assign]
    with caplog.at_level("INFO", logger="eufy_home_security.station.configuration"):
        await rig.set(notification=True)
    assert len(fetched) == 2
    assert rig.entry().action == 9
    assert "was not read again: no route" in caplog.text
    assert CAM_SN not in caplog.text


async def test_a_report_after_the_write_does_not_block_the_next(build: Build) -> None:
    """The camera sends its new action once, on its own; its dump still lacks it."""
    rig = await build()
    await rig.set(notification=True)
    rows = [{"dev_type": CAM_TYPE, "param_type": 1225, "param_value": "9"}]
    rig.fake.send_json(FrameType.PARAM_NOTIFY, {"params": rows})
    await rig.station.async_update()
    assert rig.station.session.dump_has_carried(0, 1225)
    await rig.set(record=False)
    assert rig.fake.mode_tables_received[-1] == _entry(1, 8)


# ── a write against the dates of the cloud ───────────────────────────────────


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("listed_during", [False, True])
async def test_a_change_in_the_app_right_after_the_send_wins(
    build: Build, monkeypatch: pytest.MonkeyPatch, kind: dict[str, Any], listed_during: bool
) -> None:
    """Uploaded, and in one case listed, while the write is still being confirmed."""
    rig = await build(**kind)
    session = rig.station.session
    take, read = rig.fake._on_mode_table, session.async_get_params

    def then_the_app(*args: Any) -> None:
        take(*args)
        if len(rig.fake.mode_tables_received) == 1:
            for block in rig.fake.params.values():  # the write can add one for channel 0
                block[1225] = "13"
            rig.cloud.upload_params(rig.fake, at=float(int(time.time())))

    async def read_after_a_list(**kwargs: Any) -> ParamDump:
        if listed_during and len(rig.fake.mode_tables_received) == 1:
            await rig.client.async_refresh_cloud_state()
        return await read(**kwargs)

    monkeypatch.setattr(rig.fake, "_on_mode_table", then_the_app)
    monkeypatch.setattr(session, "async_get_params", read_after_a_list)
    await rig.set(notification=True)
    assert rig.entry().action == 13
    await rig.set(record=False)
    assert rig.fake.mode_tables_received[-1] == _entry(1, 12)


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize(("seconds", "shown"), [(-1, 9), (0, 13), (1, 13)])
async def test_a_value_new_to_the_list_is_dated_against_the_send(
    build: Build, kind: dict[str, Any], seconds: int, shown: int
) -> None:
    """The cloud dates in whole seconds; in the second of the send it wins."""
    rig = await build(**kind)
    await rig.set(notification=True)
    sent = rig.station.session.param_time((255, 1225))
    assert sent is not None
    rig.cloud.set_station_params(
        rig.station.serial, {1225: "13"}, update_time=float(int(sent) + seconds)
    )
    await rig.client.async_refresh_cloud_state()
    assert rig.entry().action == shown
    await rig.set(record=False)
    assert rig.fake.mode_tables_received[-1] == _entry(1, shown - 1)


async def test_a_slow_answer_does_not_date_the_write(
    build: Build, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Changed in the app 2 s after the send, answered 5 s after it."""
    rig = await build()
    clock = SimpleNamespace(time=lambda: time.time() - (0 if rig.fake.mode_tables_received else 5))
    monkeypatch.setattr("eufy_home_security.station.configuration.time", clock)
    await rig.set(notification=True)
    rig.cloud.set_station_params(CAM_SN, {1225: "13"}, update_time=time.time() - 3)
    await rig.client.async_refresh_cloud_state()
    assert rig.entry().action == 13


@pytest.mark.parametrize("kind", KINDS)
async def test_a_value_listed_before_the_send_never_wins(
    build: Build, kind: dict[str, Any]
) -> None:
    """Whatever its date: the write started from it."""
    rig = await build(dated=float(int(time.time()) + 60), **kind)
    await rig.set(notification=True)
    for _ in range(2):
        await rig.client.async_refresh_cloud_state()
        assert rig.entry().action == 9
    await rig.set(record=False)
    assert rig.fake.mode_tables_received[-1] == _entry(1, 8)


# ── a delay or siren trigger the list lost ───────────────────────────────────


def _delist(rig: Rig, param: int) -> None:
    entry = rig.cloud.devices[0]
    entry["params"] = [p for p in entry["params"] if p["param_type"] != param]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("refreshed", [False, True])
@pytest.mark.parametrize(
    "lost",
    [(1166, "30", "entry delay"), (1171, "45", "exit delay"), (1510, "2", "siren trigger")],
)
async def test_a_value_the_list_lost_is_not_turned_off(
    build: Build, kind: dict[str, Any], refreshed: bool, lost: tuple[int, str, str]
) -> None:
    """Lost with the write's own fetch or with a refresh before it, and on every retry."""
    param, value, name = lost
    rig = await build({**MODES, param: value}, **kind)
    _delist(rig, param)
    if refreshed:
        await rig.client.async_refresh_cloud_state()
    for _ in range(2):
        with pytest.raises(UnsupportedError, match=rf"home {name} \(param {param}\) on") as err:
            await rig.set(notification=True)
        assert err.value.device_sns == (rig.station.serial,)
    assert rig.fake.mode_tables_received == []
    await rig.set("away", record=False)  # another mode has lost nothing
    rig.cloud.set_station_params(rig.station.serial, {param: "0"}, update_time=time.time())
    await rig.set(notification=True)
    assert rig.fake.mode_tables_received == [_entry(0, 8), _entry(1, 9)]


async def test_a_value_the_list_had_off_is_none_to_lose(build: Build) -> None:
    rig = await build({**MODES, 1166: "0", 1510: "0"})
    _delist(rig, 1166)
    _delist(rig, 1510)
    await rig.set(notification=True)
    assert rig.fake.mode_tables_received == [_entry(1, 9)]


async def test_an_emptied_value_is_a_lost_one(build: Build) -> None:
    rig = await build({**MODES, 1166: "30"})
    rig.cloud.set_station_params(CAM_SN, {1166: ""}, update_time=time.time())
    for _ in range(2):
        with pytest.raises(UnsupportedError, match="param 1166"):
            await rig.set(notification=True)
    assert rig.fake.mode_tables_received == []


@pytest.mark.parametrize("value", ["0", "30"])
async def test_a_value_listed_again_goes_back(build: Build, value: str) -> None:
    rig = await build({**MODES, 1166: "30"})
    _delist(rig, 1166)
    await rig.client.async_refresh_cloud_state()
    rig.cloud.set_station_params(CAM_SN, {1166: value}, update_time=time.time())
    await rig.set(notification=True)
    alarm = ([0], 30) if value == "30" else ([], 0)
    assert rig.fake.mode_tables_received == [_entry(1, 9, alarm)]


async def test_a_later_report_settles_a_lost_value(build: Build) -> None:
    rig = await build({**MODES, 1166: "30"})
    _delist(rig, 1166)
    await rig.client.async_refresh_cloud_state()
    rig.block[1166] = "0"
    rig.fake.cloud_only_params.discard(1166)
    await rig.station.async_update()
    rig.fake.cloud_only_params.add(1166)  # the write's own read lacks it again
    await rig.set(notification=True)
    assert rig.fake.mode_tables_received == [_entry(1, 9)]


async def test_an_earlier_report_does_not_settle_it(build: Build) -> None:
    """Reported off, then on in the list, then lost: on is the last that was known."""
    rig = await build(dump={1166: "0"})
    await rig.set(notification=True)
    rig.fake.cloud_only_params.add(1166)
    rig.cloud.set_station_params(CAM_SN, {1166: "30"}, update_time=time.time() + 60)
    await rig.client.async_refresh_cloud_state()
    _delist(rig, 1166)
    with pytest.raises(UnsupportedError, match="param 1166"):
        await rig.set(record=False)
    assert len(rig.fake.mode_tables_received) == 1


async def test_a_reported_mode_does_not_ask_the_list(build: Build) -> None:
    rig = await build({1239: "9", 1166: "30"}, dump={1225: "5"})
    _delist(rig, 1166)
    await rig.client.async_refresh_cloud_state()
    await rig.set(notification=True)
    assert rig.fake.mode_tables_received == [_entry(1, 13)]


# ── a stale revision ─────────────────────────────────────────────────────────


async def _with_revision(rig: Rig, revision: int, **flags: bool) -> None:
    changes = {rig.station.serial: flags}
    await rig.station.async_set_mode_actions("home", changes, expect_revision=revision)


async def test_a_change_in_the_app_is_a_changed_configuration(build: Build) -> None:
    rig = await build()
    shown = rig.config.revision
    rig.block[1239] = "1"  # another mode's action
    rig.cloud.upload_params(rig.fake)
    with pytest.raises(ConfigChangedError) as err:
        await _with_revision(rig, shown, notification=True)
    assert err.value.config.revision == rig.config.revision != shown
    assert rig.fake.mode_tables_received == []
    await _with_revision(rig, err.value.config.revision, notification=True)
    assert rig.block[1225] == "9"


async def _with_the_clouds_guard_mode(build: Build, reported: str) -> Rig:
    """A camera reached on demand: its guard mode (Home) is the cloud's copy, and its next
    dump reports ``reported``."""
    battery = {"serial": BATTERY_SN, "device_type": BATTERY_TYPE}
    rig = await build({1224: "1", **MODES}, read=False, **battery)
    rig.fake.cloud_only_params.discard(1224)
    rig.block[1224] = reported
    assert rig.config.sources["guard_mode"] is ValueSource.CLOUD
    return rig


async def test_a_value_the_camera_now_reports_itself_is_no_change(build: Build) -> None:
    rig = await _with_the_clouds_guard_mode(build, "1")
    shown = rig.config.revision
    await _with_revision(rig, shown, notification=True)
    assert rig.config.sources["guard_mode"] is ValueSource.P2P
    assert rig.fake.mode_tables_received == [_entry(1, 9)]


async def test_an_older_revision_stays_stale_when_only_a_source_changes(build: Build) -> None:
    rig = await _with_the_clouds_guard_mode(build, "1")
    with pytest.raises(ConfigChangedError):
        await _with_revision(rig, 1, notification=True)
    assert rig.config.sources["guard_mode"] is ValueSource.P2P
    assert rig.fake.mode_tables_received == []


async def test_another_value_from_the_camera_is_a_change(build: Build) -> None:
    rig = await _with_the_clouds_guard_mode(build, "0")
    shown = rig.config.revision
    with pytest.raises(ConfigChangedError) as err:
        await _with_revision(rig, shown, notification=True)
    assert err.value.config.guard_mode is GuardMode.AWAY
    assert rig.fake.mode_tables_received == []


async def test_a_stale_revision_is_refused_before_the_fetch(build: Build) -> None:
    rig = await build()
    with pytest.raises(ConfigChangedError):
        await _with_revision(rig, 1, notification=True)
    assert rig.fetches == 0


async def test_the_copy_catching_up_is_no_changed_configuration(build: Build) -> None:
    """The upload of the first write arrives between two edits of one configuration card."""
    rig = await build()
    await _with_revision(rig, rig.config.revision, notification=True)
    shown = rig.config.revision
    rig.cloud.upload_params(rig.fake)
    await _with_revision(rig, shown, record=False)
    assert rig.fake.mode_tables_received == [_entry(1, 9), _entry(1, 8)]


# ── cameras the rule leaves out ──────────────────────────────────────────────


async def test_a_reported_mode_is_written_without_the_cloud(build: Build) -> None:
    rig = await build({1239: "9"}, dump={1225: "5", 1166: "0", 1171: "0", 1510: "0"})
    await rig.set(notification=True)
    assert rig.fake.mode_tables_received == [_entry(1, 13)]
    assert rig.cloud.calls == []


async def test_a_partial_read_of_a_reported_mode_is_refused(build: Build) -> None:
    """A dump has carried the action before: the camera reports it, this read lacks it."""
    rig = await build({1239: "9"}, dump={1225: "5"})
    rig.fake.cloud_only_params.add(1225)
    rig.cloud.set_station_params(CAM_SN, {1225: "5"}, update_time=T0)
    with pytest.raises(UnsupportedError, match="does not report its home actions"):
        await rig.set(notification=True)
    assert rig.cloud.calls == []
    assert rig.fake.mode_tables_received == []


async def test_a_paired_device_with_the_mode_blocks_the_write(
    build: Build, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The table would drop it: its action is in the cloud's copy too."""
    rig = await build()
    rig.cloud.devices.append(
        {
            **camera_device(station_sn=CAM_SN, channel=3),
            "params": [{"param_type": 1225, "param_value": "7"}],
        }
    )
    await rig.client.async_refresh_cloud_state()
    dump = ParamDump()
    dump.devices = {255: {1224: "1"}, 0: {1224: "1"}, 3: {1101: "80"}}

    async def read(**_: object) -> ParamDump:
        return dump

    monkeypatch.setattr(rig.station.session, "async_get_params", read)
    with pytest.raises(UnsupportedError, match="does not report its home actions"):
        await rig.set(notification=True)
    assert rig.fake.mode_tables_received == []
    await rig.set("away", record=False)  # the paired device has no action for Away
    assert rig.fake.mode_tables_received == [_entry(0, 8)]


async def test_a_battery_camera_is_written_the_same_way(build: Build) -> None:
    rig = await build(serial=BATTERY_SN, device_type=BATTERY_TYPE, read=False)
    rig.block[1225] = "5"
    rig.cloud.upload_params(rig.fake)
    await rig.set(notification=True)
    assert rig.fake.mode_tables_received == [_entry(1, 13)]
    await rig.client.async_refresh_cloud_state()
    assert rig.entry().action == 13
    assert rig.fetches == 3


async def test_a_battery_cameras_undated_copy_is_the_fetched_one(build: Build) -> None:
    """Its state keeps an undated value it has; the write takes the one just listed."""
    rig = await build(serial=BATTERY_SN, device_type=BATTERY_TYPE, dated=None, read=False)
    rig.cloud.set_station_params(BATTERY_SN, {1225: "5"})
    await rig.set(notification=True)
    assert rig.fake.mode_tables_received == [_entry(1, 13)]
