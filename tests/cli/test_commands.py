"""Commands run end to end: parsed arguments → library → rendered output.

The cloud is replaced by a stub; the station is the loopback ``FakeStation``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import tempfile
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from dataclasses import replace
from datetime import date, datetime, timedelta
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any, ClassVar, cast
from unittest.mock import Mock

import pytest

from eufy_home_security import client as client_module
from eufy_home_security import network as network_module
from eufy_home_security.cli import commands
from eufy_home_security.cli.commands import Context, date_window, select_station
from eufy_home_security.cli.config import EXIT_ERROR, UsageError, parse_args
from eufy_home_security.cloud.api import CipherKeys, EufyCloudApi
from eufy_home_security.cloud.models import CloudDevice, CloudInvite, DeviceListScopes, LoginCaptcha
from eufy_home_security.cloud.status import CountryRefusal, CountryStatus
from eufy_home_security.devices import device_alarm, model_settings
from eufy_home_security.exceptions import (
    AuthenticationError,
    LoginChallengeError,
    QuickResponseUnsupportedError,
    SessionRejectedError,
    UnsupportedError,
)
from eufy_home_security.models import GuardMode
from eufy_home_security.network import LanPath
from eufy_home_security.p2p import pppp
from eufy_home_security.p2p import session as session_module
from eufy_home_security.p2p.pppp import DISCOVERY_PORT
from eufy_home_security.push import fcm as fcm_module
from eufy_home_security.station import Station
from eufy_home_security.testing import SYNTHETIC, FakeQuickResponses
from eufy_home_security.testing.cloud import range_property, thing_description
from eufy_home_security.testing.station import MEDIA_AUDIO, MEDIA_KEYFRAME, FakeStation

CURRENT: dict[str, FakeStation] = {}


class StubCloud:
    challenge: ClassVar[LoginChallengeError | None] = None
    replaced: ClassVar[bool] = False

    emails: ClassVar[list[str]] = []
    device_refreshes: ClassVar[list[bool]] = []
    refused: ClassVar[list[list[SessionRejectedError]]] = []
    rescans: ClassVar[list[bool]] = []
    invites: ClassVar[list[CloudInvite]] = []
    accepted: ClassVar[list[tuple[CloudInvite, str | None]]] = []
    paired: ClassVar[list[CloudDevice]] = []
    waiting: ClassVar[dict[str, CountryStatus]] = {}
    spent: ClassVar[dict[str, int]] = {"eu": 0}
    device_list_source: ClassVar[str] = "fetched"
    device_list_order: ClassVar[int] = 0
    device_list_scopes: ClassVar[DeviceListScopes] = DeviceListScopes()

    region = "eu"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.user_name = "user"
        self.logins: list[dict[str, Any]] = []
        self.probes = 0
        self.scanned_codes: list[list[str]] = []
        self.session_replaced = StubCloud.replaced
        self.login_country: str | None = None
        StubCloud.emails.append(args[2])

    async def async_login(self, **kwargs: Any) -> None:
        self.logins.append(kwargs)
        if StubCloud.challenge is not None and not kwargs.get("verify_code"):
            raise StubCloud.challenge

    async def async_get_devices(
        self, *, refresh: bool = False, rescan_regions: bool = False, login: bool = True
    ) -> list[CloudDevice]:
        StubCloud.device_refreshes.append(refresh)
        StubCloud.rescans.append(rescan_regions)
        return [
            CloudDevice(
                device_sn=SYNTHETIC.station_sn,
                device_type=18,
                name="Home Base",
                p2p_did=SYNTHETIC.did,
                local_ip="127.0.0.1",
            ),
            CloudDevice(
                device_sn=SYNTHETIC.camera_sn,
                device_type=19,
                name="Front",
                station_sn=SYNTHETIC.station_sn,
                channel=0,
            ),
            *StubCloud.paired,
        ]

    async def async_get_station_owner_id(self, station_sn: str, *, refresh: bool = False) -> str:
        return SYNTHETIC.account_id

    def regions_with_session(self) -> list[str]:
        return ["eu"]

    def login_scopes(self) -> list[str]:
        return ["eu"]

    def refused_regions(self) -> list[str]:
        return []

    def suspended_regions(self) -> list[str]:
        return []

    def regions_to_list(self) -> list[str]:
        return ["eu"]

    async def async_list_invites(self, region: str, *, login: bool = True) -> list[CloudInvite]:
        return list(StubCloud.invites)

    async def async_accept_invite(
        self, invite: CloudInvite, *, code: str | None = None, login: bool = True
    ) -> None:
        StubCloud.accepted.append((invite, code))

    async def async_get_cipher_keys(
        self, station_sn: str, cipher_id: int = 40, *, refresh: bool = False
    ) -> CipherKeys:
        return CipherKeys(CURRENT["station"].ecc_private_key_hex, None)

    async def async_refused_sessions(self) -> list[SessionRejectedError]:
        """What `login` asks before and after its logins: the next of ``refused``, then none."""
        self.probes += 1
        return StubCloud.refused.pop(0) if StubCloud.refused else []

    def cloud_status(self) -> SimpleNamespace:
        return SimpleNamespace(
            countries_waiting=dict(StubCloud.waiting),
            login_budget=3,
            logins_in_window=max(StubCloud.spent.values()),
            next_login_allowed_in=0.0,
            login_window=6 * 3600.0,
            regions={
                scope: SimpleNamespace(logins_in_window=spent, next_login_allowed_in=0.0)
                for scope, spent in StubCloud.spent.items()
            },
        )

    async def async_get_thing_descriptions(
        self, product_codes: Sequence[str]
    ) -> list[Mapping[str, Any]]:
        """The model scan's request: answered with no thing descriptions."""
        self.scanned_codes.append(list(product_codes))
        return []


class StubPush:
    def __init__(self, *args: Any, **kwargs: Any) -> None: ...

    async def async_start(self) -> None: ...

    async def async_stop(self) -> None: ...


@pytest.fixture
async def fake(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> AsyncIterator[FakeStation]:
    station = FakeStation()
    station.params[255][1224] = "63"
    await station.start()
    CURRENT["station"] = station
    StubCloud.challenge = None
    StubCloud.invites = []
    StubCloud.accepted = []
    StubCloud.paired = []
    StubCloud.device_refreshes = []
    StubCloud.rescans = []
    monkeypatch.setattr(client_module, "EufyCloudApi", StubCloud)
    monkeypatch.setattr(fcm_module, "PushListener", StubPush)
    # The CLI passes the host only: bind every session and the LAN probe to the
    # fake's discovery port.
    monkeypatch.setattr(client_module, "EufySecurity", _bound_client(station.discovery_port))
    monkeypatch.setenv("EUFY_PASSWORD", "pw")
    yield station
    station.stop()


def _bound_client(port: int) -> type[client_module.EufySecurity]:
    discovery_port = port

    class Bound(client_module.EufySecurity):
        async def async_probe_lan(
            self, *, timeout: float | None = None, port: int = DISCOVERY_PORT
        ) -> list[LanPath]:
            return await super().async_probe_lan(timeout=0.5, port=discovery_port)

        async def async_discover(
            self, *, refresh: bool = False, rescan_regions: bool = False
        ) -> list[Station]:
            stations = await super().async_discover(refresh=refresh, rescan_regions=rescan_regions)
            for st in stations:
                st.session._p2p._port = port
            return stations

    return Bound


async def run(
    argv: list[str],
    tmp_path: Any,
    prompt: Callable[[str], str] | None = None,
    secret_prompt: Callable[[str], str] = input,
    password: str = "pw",  # noqa: S107
) -> int:
    args = parse_args(
        [*argv[:0], "--email", SYNTHETIC.email, "--store", str(tmp_path / "cache.json"), *argv]
    )
    # XDG_CONFIG_HOME keeps every default path inside tmp_path.
    env = {"EUFY_PASSWORD": password, "XDG_CONFIG_HOME": str(tmp_path)}
    async with Context(args, env=env, prompt=prompt or input, secret_prompt=secret_prompt) as ctx:
        return await commands.COMMANDS[args.command](ctx)


async def test_status_human_json_raw(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    assert await run(["--host", "127.0.0.1", "status"], tmp_path) == 0
    out = capsys.readouterr().out
    assert "Guard mode:  Disarmed" in out
    assert '"Front"' in out
    assert "battery 87%" in out
    assert SYNTHETIC.station_sn in out  # full serials unless --redact-serials

    assert await run(["--host", "127.0.0.1", "status", "--json"], tmp_path) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["serial"] == SYNTHETIC.station_sn
    assert data["guard_mode"] == "disarmed"

    assert await run(["--host", "127.0.0.1", "status", "--raw"], tmp_path) == 0
    assert "SET_ARMING" in capsys.readouterr().out


async def test_status_shows_no_level_for_a_model_declaring_none(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """A siren's 1101 is no battery level (its model declares none); its low-battery flag
    still shows."""
    siren = "T8970P0000000005"
    StubCloud.paired = [
        CloudDevice(
            device_sn=siren, device_type=0, name="Hall", station_sn=SYNTHETIC.station_sn, channel=5
        )
    ]
    fake.params[5] = {1101: "49", 1601: "1"}
    assert await run(["--host", "127.0.0.1", "status"], tmp_path) == 0
    line = next(x for x in capsys.readouterr().out.splitlines() if '"Hall"' in x)
    assert siren in line
    assert "LOW BATTERY" in line
    assert "battery 49%" not in line
    assert "battery 3.05 V" in line


async def test_status_json_carries_a_siren_s_battery_voltage_and_raw_value(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    StubCloud.paired = [
        CloudDevice(
            device_sn="T8970P0000000005",
            device_type=0,
            name="Hall",
            station_sn=SYNTHETIC.station_sn,
            channel=5,
        )
    ]
    fake.params[5] = {1101: "63"}
    assert await run(["--host", "127.0.0.1", "status", "--json"], tmp_path) == 0
    siren = json.loads(capsys.readouterr().out)["devices"]["5"]
    assert (siren["battery_voltage"], siren["battery_voltage_raw"]) == (3.19, 63)
    assert siren["battery"] is None


async def test_status_received_prints_every_key_of_the_dump(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.dump_extra = {"future_list": [1]}
    assert await run(["--host", "127.0.0.1", "status", "--received"], tmp_path) == 0
    objects = json.loads(capsys.readouterr().out)
    station_block = next(o for o in objects if "future_list" in o)
    assert station_block["future_list"] == [1]
    assert any(p["param_type"] == 1224 for p in station_block["params"])


class ListedCloud(StubCloud):
    """The stub cloud with the camera on an unbundled product code the cloud describes."""

    async def async_get_devices(
        self, *, refresh: bool = False, rescan_regions: bool = False, login: bool = True
    ) -> list[CloudDevice]:
        devices = await super().async_get_devices(refresh=refresh, rescan_regions=rescan_regions)
        return [
            replace(d, raw={"device_new_pn": "T9999"}) if d.device_sn == SYNTHETIC.camera_sn else d
            for d in devices
        ]

    async def async_get_thing_descriptions(self, product_codes: Sequence[str]) -> list[Any]:
        return [thing_description("T9999", [range_property("record_time", 10, 120)])]


async def test_status_names_a_model_listed_read_only_from_the_cloud(
    fake: FakeStation,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(client_module, "EufyCloudApi", ListedCloud)
    assert await run(["--host", "127.0.0.1", "status"], tmp_path) == 0
    assert "  T9999: not in bundled data: settings listed read-only" in capsys.readouterr().out


async def test_guard_get_and_set(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    assert await run(["--host", "127.0.0.1", "guard", "get"], tmp_path) == 0
    assert "Guard mode: Disarmed" in capsys.readouterr().out
    assert await run(["--host", "127.0.0.1", "guard", "set", "home"], tmp_path) == 0
    assert "Guard mode set: Home" in capsys.readouterr().out
    assert fake.guard_mode == GuardMode.HOME


@pytest.mark.parametrize(
    ("target", "shown"),
    [(["--device", SYNTHETIC.camera_sn], SYNTHETIC.camera_sn), (["--channel", "0"], "channel 0")],
)
async def test_set_writes_a_device_setting_and_shows_its_label(
    fake: FakeStation,
    tmp_path: Any,
    capsys: pytest.CaptureFixture[str],
    target: list[str],
    shown: str,
) -> None:
    argv = ["--host", "127.0.0.1", "set", "watermark_set", "2", *target]
    assert await run(argv, tmp_path) == 0
    out = capsys.readouterr().out
    assert f"watermark_set = Timestamp and logo on {shown}: applied" in out
    assert fake.ecb_received[-1] == (1214, 0, 2)


async def test_set_shows_an_object_value_as_its_json_text(
    fake: FakeStation,
    tmp_path: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    light = model_settings._build(
        "T0000",
        "light_setting",
        {
            "kind": "object",
            "access": "rw",
            "control": "object",
            "section": "picture",
            "role": "setting",
            "structured": True,
            "read": None,
            "write": {"cmd": 1350, "subCmd": 1422, "params": "$v:json"},
        },
    )
    monkeypatch.setattr(Station, "setting", lambda *_a, **_k: light)
    fake.reply_to_settings = True
    value = '{"enable":1,"name":"ä"}'
    argv = ["--host", "127.0.0.1", "set", "light_setting", value, "--channel", "0"]
    assert await run(argv, tmp_path) == 0
    out = capsys.readouterr().out
    assert 'light_setting = {"enable": 1, "name": "ä"} on channel 0:' in out


async def test_set_without_a_target_addresses_the_station(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    for extra, target in (([], "the station"), (["--channel", "255"], "channel 255")):
        argv = ["--host", "127.0.0.1", "set", "time_format_set", "1", *extra]
        assert await run(argv, tmp_path) == 0
        assert f"time_format_set = 24-hour on {target}: applied" in capsys.readouterr().out
        assert fake.ecb_received[-1] == (1253, 255, 1)


@pytest.mark.parametrize("channel", ["51", "-1"])
async def test_set_refuses_a_channel_no_station_has_before_login(
    fake: FakeStation, tmp_path: Any, channel: str
) -> None:
    StubCloud.emails.clear()
    with pytest.raises(UsageError, match="--channel must be 0-50 or 255"):
        await run(
            ["--host", "127.0.0.1", "set", "watermark_set", "2", "--channel", channel], tmp_path
        )
    assert StubCloud.emails == []  # no account was built, so no login
    assert fake.conn_inits == 0


@pytest.mark.parametrize(
    ("argv", "match"),
    [
        (["set", "watermark_set", "7", "--channel", "0"], r"7 is not one of \[0, 1, 2\]"),
        (["set", "watermark_set", "big", "--channel", "0"], "not one of"),
        (["set", "not_a_key", "1", "--channel", "0"], "unknown setting"),
        (["set", "watermark_set", "1"], "unknown setting"),  # the station (T8030) has none
        (["set", "watermark_set", "1", "--channel", "1"], "no paired device on channel 1"),
        (["set", "device_name", "Porch", "--channel", "0"], "not writable: .*cloud request"),
    ],
)
async def test_set_is_validated_on_the_device_and_sends_nothing(
    fake: FakeStation, tmp_path: Any, argv: list[str], match: str
) -> None:
    with pytest.raises(UsageError, match=match):
        await run(["--host", "127.0.0.1", *argv], tmp_path)
    assert fake.received == []
    assert fake.ecb_received == []


@pytest.mark.parametrize(
    ("block", "argv", "shown"),
    [
        (
            {1246: "2"},
            ["power_manager_mode", "--device", SYNTHETIC.camera_sn],
            "3 (Custom recording)",
        ),
        ({1167: "30"}, ["alarm_delay_away", "--channel", "0"], "30 s"),
        ({1251: "0"}, ["motion_stop_end_early", "--channel", "0"], "true"),
        ({}, ["power_manager_mode", "--channel", "0"], "unknown"),
    ],
)
async def test_get_prints_the_decoded_value_with_label_and_unit(
    fake: FakeStation,
    tmp_path: Any,
    capsys: pytest.CaptureFixture[str],
    *,
    block: dict[int, str],
    argv: list[str],
    shown: str,
) -> None:
    fake.params[0].update(block)
    assert await run(["--host", "127.0.0.1", "get", *argv], tmp_path) == 0
    assert capsys.readouterr().out.strip() == f"{argv[0]} = {shown}"


async def test_get_reads_the_station_without_a_target(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.params[255][1253] = "1"
    assert await run(["--host", "127.0.0.1", "get", "time_format_set"], tmp_path) == 0
    assert capsys.readouterr().out.strip().startswith("time_format_set = 1")


@pytest.mark.parametrize(
    ("argv", "match"),
    [
        (["get", "not_a_key", "--channel", "0"], r"unknown setting .*settings --model"),
        (["get", "watermark_set", "--channel", "1"], "no paired device on channel 1"),
    ],
)
async def test_get_refuses_an_unknown_key_or_target(
    fake: FakeStation, tmp_path: Any, argv: list[str], match: str
) -> None:
    with pytest.raises(UsageError, match=match):
        await run(["--host", "127.0.0.1", *argv], tmp_path)


async def test_email_comes_from_the_cache_and_no_password_is_asked(
    fake: FakeStation, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def never(_question: str) -> str:
        raise AssertionError("the password must not be prompted for while a session is cached")

    monkeypatch.delenv("EUFY_PASSWORD")
    store = str(tmp_path / "cache.json")
    with pytest.raises(UsageError, match="no account e-mail"):
        await run_bare(["--store", store, "devices"], secret_prompt=never)

    assert await run(["devices"], tmp_path) == 0  # remembers the account
    StubCloud.emails.clear()
    assert await run_bare(["--store", store, "devices"], secret_prompt=never) == 0
    assert StubCloud.emails == [SYNTHETIC.email]


async def run_bare(argv: list[str], *, secret_prompt: Callable[[str], str]) -> int:
    """Like :func:`run` but with no e-mail or password from the command line or env."""
    args = parse_args(argv)
    async with Context(args, env={}, secret_prompt=secret_prompt) as ctx:
        return await commands.COMMANDS[args.command](ctx)


def _record_cloud_options(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Make each account's real cloud client record the options it is built with."""
    seen: dict[str, Any] = {}

    class Recording(EufyCloudApi):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            seen.update(kwargs)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(client_module, "EufyCloudApi", Recording)
    return seen


async def _open_account(tmp_path: Path, options: list[str]) -> None:
    args = parse_args(
        ["--email", SYNTHETIC.email, "--store", str(tmp_path / "cache.json"), *options, "devices"]
    )
    async with Context(args, env={}) as ctx:
        await commands.open_account(ctx)


@pytest.mark.parametrize(
    ("country", "codes"),
    [("EE,CH", ["EE", "CH"]), (" ee , ch ,", ["ee", "ch"]), ("", [])],
)
async def test_country_is_split_on_commas_and_region_passed_through(
    country: str, codes: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _record_cloud_options(monkeypatch)
    await _open_account(tmp_path, ["--country", country, "--region", "us"])
    assert seen["country"] == codes
    assert seen["region"] == "us"


@pytest.mark.parametrize(("options", "rtc"), [([], False), (["--rtc"], True)])
async def test_rtc_opts_the_account_into_the_webrtc_link(
    options: list[str], rtc: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    built: dict[str, Any] = {}
    real = client_module.EufySecurity.__init__

    def record(self: Any, *args: Any, **kwargs: Any) -> None:
        built.update(kwargs)
        real(self, *args, **kwargs)

    monkeypatch.setattr(client_module.EufySecurity, "__init__", record)
    await _open_account(tmp_path, options)
    assert built["rtc"] is rtc


async def test_a_bad_country_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _record_cloud_options(monkeypatch)
    with pytest.raises(UsageError, match="XYZ"):
        await _open_account(tmp_path, ["--country", "XYZ"])


async def test_status_reads_the_cached_device_list_then_devices_refreshes_it(
    fake: FakeStation, tmp_path: Any
) -> None:
    args = ["--host", "127.0.0.1", "--station", "Home Base", "status"]
    assert await run(args, tmp_path) == 0
    # a normal command trusts the cache (--host adds a probe that reads it too)
    assert StubCloud.device_refreshes
    assert not any(StubCloud.device_refreshes)
    StubCloud.device_refreshes = []
    assert await run(["devices"], tmp_path) == 0
    assert StubCloud.device_refreshes == [True]  # `devices` forces a fresh fetch
    assert StubCloud.rescans[-1] is False
    assert await run(["devices", "--rescan-regions"], tmp_path) == 0
    assert StubCloud.rescans[-1] is True


async def test_devices_lists_a_locks_battery_level(
    fake: FakeStation,
    tmp_path: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """And whether that list has it online, when it was fetched just now."""
    serial = "T85D0P2000000001"
    params = [{"param_type": 6001, "param_value": "62"}]
    record = {"device_sn": serial, "parent_sn": serial, "device_type": 202, "params": params}
    lock = CloudDevice.from_api(record | {"device_name": "Door", "device_new_pn": "T85D0"})

    async def devices(self: StubCloud, **_kwargs: bool) -> list[CloudDevice]:
        return [lock]

    monkeypatch.setattr(StubCloud, "async_get_devices", devices)
    assert await run(["devices"], tmp_path) == 0
    assert capsys.readouterr().out.splitlines()[-1].split()[-1] == "62%"
    for source, statuses, shown in (
        ("fetched", {1140: "1"}, ["62%", "yes"]),
        ("fetched", {1140: "0"}, ["62%", "no"]),
        ("fetched", {1140: "0", 1131: "3"}, ["no", "(3)"]),
        ("fallback", {1140: "1"}, ["eu", "62%"]),  # an earlier list
    ):
        monkeypatch.setattr(StubCloud, "device_list_source", source)
        listed = [{"param_type": k, "param_value": v} for k, v in statuses.items()]
        camera = {"device_sn": "T8170P2000000001", "parent_sn": "T8170P2000000001"}
        assert not commands._locks_online(
            [CloudDevice.from_api(camera | {"params": [{"param_type": 1140, "param_value": "1"}]})]
        )
        lock = CloudDevice.from_api(
            record
            | {"device_name": "Door", "device_new_pn": "T85D0", "cloud_region": "eu"}
            | {"params": params + listed}
        )
        assert await run(["devices"], tmp_path) == 0
        assert capsys.readouterr().out.splitlines()[-1].split()[-2:] == shown


async def test_devices_shows_no_online_status_a_refused_region_listed_earlier(
    fake: FakeStation,
    tmp_path: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Its cached records stay in a fetched list: neither they nor a lock paired to one tell."""

    def record(serial: str, region: str, parent: str | None, params: dict[int, str]) -> CloudDevice:
        return CloudDevice.from_api(
            {
                "device_sn": serial,
                "device_new_pn": serial[:5],
                "device_name": serial[:5],
                "parent_sn": parent,
                "cloud_region": region,
                "params": [{"param_type": k, "param_value": v} for k, v in params.items()],
            }
        )

    hub = "T8030P2000000009"
    listed = [
        record("T85D0P2000000001", "eu", "T85D0P2000000001", {1140: "1"}),
        record("T85L0P2000000002", "us", "T85L0P2000000002", {1140: "1"}),
        record(hub, "us", None, {1140: "0"}),
        record("T8506P2000000003", "eu", hub, {1131: "1"}),
    ]

    async def devices(self: StubCloud, **_kwargs: bool) -> list[CloudDevice]:
        return listed

    monkeypatch.setattr(StubCloud, "async_get_devices", devices)
    monkeypatch.setattr(StubCloud, "device_list_source", "fetched")

    async def shown() -> dict[str, str]:
        assert await run(["devices"], tmp_path) == 0
        rows = [line.replace("└", " ").split() for line in capsys.readouterr().out.splitlines()]
        return {row[0]: row[-1] for row in rows if row and row[-1] in ("yes", "no")}

    assert await shown() == {"T85D0": "yes", "T85L0": "yes", "T8506": "no"}
    monkeypatch.setattr(StubCloud, "refused_regions", lambda _self: ["us"])
    assert await shown() == {"T85D0": "yes"}


async def test_invites_lists_then_accepts_one_asking_for_its_code(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    home = CloudInvite(kind="house", region="eu", invite_id=7, house_id="h-9", house_name="Lake")
    device = CloudInvite(
        kind="device",
        region="eu",
        invite_id=7,
        device_sn=SYNTHETIC.camera_sn,
        inviter="Kim",
        encrypted_data="sealed",
    )
    StubCloud.invites = [home, device]
    assert await run(["invites"], tmp_path) == 0
    out = capsys.readouterr().out
    assert "H7" in out
    assert "D7" in out
    asked: list[str] = []

    def answer(question: str) -> str:
        asked.append(question)
        return " 482913 "

    assert await run(["invites", "accept", "d7"], tmp_path, prompt=answer) == 0
    assert StubCloud.accepted == [(device, "482913")]
    assert len(asked) == 1
    assert await run(["invites", "accept", "D7", "--code", "111222"], tmp_path, prompt=answer) == 0
    assert StubCloud.accepted[1:] == [(device, "111222")]
    assert len(asked) == 1  # --code answers without a prompt
    assert await run(["invites", "accept", "H7"], tmp_path, prompt=answer) == 0
    assert StubCloud.accepted[2:] == [(home, None)]
    assert len(asked) == 1  # a home invitation without a code asks for none
    with pytest.raises(UsageError, match="no single pending invitation D8"):
        await run(["invites", "accept", "D8"], tmp_path)
    assert await run(["invites", "accept", "H7", "--code", "1"], tmp_path) == 0
    assert "needs no code; --code ignored" in capsys.readouterr().err
    assert StubCloud.accepted[3:] == [(home, None)]


async def test_invites_name_a_region_when_two_list_the_same_id(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    eu, us = (
        CloudInvite(kind="device", region=r, invite_id=3, device_sn=SYNTHETIC.camera_sn)
        for r in ("eu", "us")
    )
    StubCloud.invites = [eu, us]
    assert await run(["--redact-serials", "invites"], tmp_path) == 0
    out = capsys.readouterr().out
    assert "D3@eu" in out
    assert "D3@us" in out
    assert SYNTHETIC.camera_sn not in out
    with pytest.raises(UsageError, match=r"choices: D3@eu, D3@us"):
        await run(["invites", "accept", "D3"], tmp_path)
    assert await run(["invites", "accept", "d3@US"], tmp_path) == 0
    assert StubCloud.accepted == [(us, None)]
    assert "Accepted invitation D3@us;" in capsys.readouterr().out
    StubCloud.invites = [eu]  # a qualified id still names its row once it is unique
    assert await run(["invites", "accept", "D3@eu"], tmp_path) == 0
    assert StubCloud.accepted[1:] == [(eu, None)]
    assert "Accepted invitation D3;" in capsys.readouterr().out
    with pytest.raises(UsageError, match=r"no single pending invitation D3@us \(choices: D3\)"):
        await run(["invites", "accept", "D3@us"], tmp_path)
    StubCloud.invites = [us, us]  # one region listing an id twice: refused, not guessed
    with pytest.raises(UsageError, match="D3@us is listed more than once"):
        await run(["invites", "accept", "D3@us"], tmp_path)
    assert len(StubCloud.accepted) == 2


async def test_invites_log_in_first(fake: FakeStation, tmp_path: Any) -> None:
    """A host without a session gets one (and its challenge), not an empty list."""
    StubCloud.challenge = LoginChallengeError("verify_code", login_id="L1")
    with pytest.raises(LoginChallengeError):
        await run(["invites"], tmp_path)


async def test_select_refreshing_refetches_once_when_a_named_station_is_not_cached() -> None:
    """A station added since the cache was written is found after one refresh; an
    ambiguous or absent name is not retried (a refresh cannot disambiguate it)."""
    home = Station(
        CloudDevice(
            device_sn=SYNTHETIC.station_sn, device_type=18, name="Home Base", p2p_did=SYNTHETIC.did
        ),
        session=Mock(),
    )
    garage = Station(
        CloudDevice(
            device_sn="T8030P0000009999", device_type=18, name="Garage", p2p_did=SYNTHETIC.did
        ),
        session=Mock(),
    )

    class Eufy:
        def __init__(self) -> None:
            self.refreshes: list[bool] = []

        async def async_discover(self, *, refresh: bool = False) -> list[Station]:
            self.refreshes.append(refresh)
            return [home, garage] if refresh else [home]

    ctx = Context(parse_args(["status"]), env={})
    eufy = Eufy()
    picked = await commands._select_refreshing(ctx, cast(Any, eufy), "Garage")
    assert picked is garage
    assert eufy.refreshes == [False, True]

    eufy = Eufy()
    with pytest.raises(UsageError):
        await commands._select_refreshing(ctx, cast(Any, eufy), "Unknown")
    assert eufy.refreshes == [False, True]  # tried a refresh, still missing


async def test_login_and_network_say_what_the_firewall_must_allow(
    fake: FakeStation,
    tmp_path: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The fake station's loopback address stands in for the cloud's LAN address.
    lan = pppp.is_lan_address
    monkeypatch.setattr(network_module, "is_lan_address", lambda ip: ip == "127.0.0.1" or lan(ip))
    assert await run(["login"], tmp_path) == 0
    out = capsys.readouterr().out
    assert "Logged in" in out
    assert "allow all UDP from 127.0.0.1" in out
    assert "--local-port 32109" in out  # the suggestion for the only station

    assert await run(["--local-port", "32109", "network"], tmp_path) == 0
    out = capsys.readouterr().out
    assert "allow UDP from 127.0.0.1 to this host's port 32109" in out
    assert "allow all UDP" not in out
    assert "did not answer LAN discovery" not in out  # the fake station answered the probe


async def test_login_does_not_prompt_for_an_answer_it_cannot_use(
    fake: FakeStation, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    logins: list[dict[str, Any]] = []

    async def always_challenged(self: StubCloud, **kwargs: Any) -> None:
        logins.append(kwargs)
        raise LoginChallengeError("verify_code", login_id="L1")

    monkeypatch.setattr(StubCloud, "async_login", always_challenged)
    prompts: list[str] = []

    def answer(question: str) -> str:
        prompts.append(question)
        return "123456"

    with pytest.raises(UsageError, match="gave up"):
        await run(["login"], tmp_path, prompt=answer)
    assert len(logins) == commands.LOGIN_CHALLENGE_ROUNDS
    assert len(prompts) == commands.LOGIN_CHALLENGE_ROUNDS - 1


async def test_secret_answers_are_kept_verbatim() -> None:
    ctx = Context(parse_args(["login"]), env={}, prompt=lambda _q: " code ")
    ctx.secret_prompt = lambda _q: " pw "
    assert await ctx.ask("password: ", secret=True) == " pw "
    assert await ctx.ask("code: ") == "code"
    ctx.secret_prompt = lambda _q: "  "
    with pytest.raises(UsageError, match="no answer"):
        await ctx.ask("password: ", secret=True)


def _record_station_hosts(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Wrap the (already bound) client so each account records its ``station_hosts``."""
    seen: list[Any] = []
    base = client_module.EufySecurity

    class Recording(base):  # type: ignore[valid-type, misc]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            seen.append(kwargs.get("station_hosts"))
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(client_module, "EufySecurity", Recording)
    return seen


async def test_host_applies_to_a_station_named_by_name(
    fake: FakeStation, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _record_station_hosts(monkeypatch)
    assert await run(["--host", "127.0.0.1", "--station", "Home Base", "status"], tmp_path) == 0
    assert seen[-1] == {SYNTHETIC.station_sn: "127.0.0.1"}


@pytest.mark.parametrize("redact", [False, True])
async def test_monitor_applies_host_and_shows_full_serials_unless_redacted(
    fake: FakeStation,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    redact: bool,
) -> None:
    seen = _record_station_hosts(monkeypatch)
    argv = ["--host", "127.0.0.1", "--station", "Home Base"] + (["--redact-serials"] * redact)
    task = asyncio.ensure_future(run([*argv, "monitor", "--no-push"], tmp_path))
    err = ""
    for _ in range(100):
        await asyncio.sleep(0.05)
        err += capsys.readouterr().err
        if "Monitoring" in err or task.done():
            break
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    assert (f"({SYNTHETIC.station_sn})" in err) is not redact
    assert seen[-1] == {SYNTHETIC.station_sn: "127.0.0.1"}


async def test_login_carries_the_challenge_login_id_into_the_answer(
    fake: FakeStation, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    logins: list[dict[str, Any]] = []

    async def challenged_once(self: StubCloud, **kwargs: Any) -> None:
        logins.append(kwargs)
        if not kwargs.get("verify_code"):
            raise LoginChallengeError("verify_code", login_id="L1")

    monkeypatch.setattr(StubCloud, "async_login", challenged_once)
    assert await run(["login"], tmp_path, prompt=lambda _q: "123456") == 0
    assert (logins[-1].get("verify_code"), logins[-1].get("login_id")) == ("123456", "L1")


def _record_clouds(
    monkeypatch: pytest.MonkeyPatch, refused: list[list[SessionRejectedError]]
) -> list[StubCloud]:
    """Each command's cloud; ``refused`` is what each question about the sessions answers."""
    clouds: list[StubCloud] = []

    class Recorded(StubCloud):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            clouds.append(self)

    monkeypatch.setattr(client_module, "EufyCloudApi", Recorded)
    monkeypatch.setattr(StubCloud, "refused", refused)
    return clouds


_REFUSED = SessionRejectedError("refused", code=401, scope="eu")


@pytest.mark.parametrize(
    ("replaced", "refused", "forced"),
    [
        (False, [], [(False, None)]),
        (True, [], [(True, None)]),
        (False, [[_REFUSED]], [(True, "eu"), (False, None)]),
    ],
    ids=["healthy", "replaced", "refused"],
)
async def test_login_replaces_only_a_replaced_or_still_refused_session(
    fake: FakeStation,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    *,
    replaced: bool,
    refused: list[list[SessionRejectedError]],
    forced: list[tuple[bool, str | None]],
) -> None:
    """The session another client ended is not asked about: that would only raise."""
    monkeypatch.setattr(StubCloud, "replaced", replaced)
    clouds = _record_clouds(monkeypatch, list(refused))
    assert await run(["login"], tmp_path) == 0
    assert [(login["force"], login["scope"]) for login in clouds[0].logins] == forced
    assert clouds[0].probes == 2 - replaced


async def test_login_says_when_eufy_refuses_the_new_session_too(
    fake: FakeStation,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    clouds = _record_clouds(monkeypatch, [[_REFUSED], [_REFUSED]])
    assert await run(["login"], tmp_path) == 1
    assert len(clouds[0].logins) == 2
    out, err = capsys.readouterr()
    assert "Logged in" not in out
    assert "eu: eufy refuses its session (refused); run `eufy-security login` again later" in err


@pytest.mark.parametrize("scope", [None, "eu"], ids=["first", "refused"])
async def test_login_fetches_a_new_captcha_picture_on_request(
    fake: FakeStation,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    scope: str | None,
) -> None:
    """``?`` at the captcha prompt fetches a new picture (no login) and asks again; the
    answer names the new picture's id. Both go to the login scope being replaced."""
    monkeypatch.setattr(StubCloud, "refused", [[_REFUSED]] if scope else [])
    logins: list[dict[str, Any]] = []
    pictures: list[tuple[str | None, str | None]] = []

    async def challenged_once(self: StubCloud, **kwargs: Any) -> None:
        logins.append(kwargs)
        if len(logins) == 1:
            raise LoginChallengeError(
                "captcha",
                captcha_id="cap-1",
                captcha_image="data:image/png;base64,AA==",
                login_id="L1",
            )

    async def new_captcha(
        self: StubCloud, *, login_id: str | None = None, scope: str | None = None
    ) -> LoginCaptcha:
        pictures.append((login_id, scope))
        return LoginCaptcha(
            captcha_id="cap-2", captcha_image="data:image/png;base64,AQ==", region="eu"
        )

    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(StubCloud, "async_login", challenged_once)
    monkeypatch.setattr(StubCloud, "async_new_captcha", new_captcha, raising=False)
    answers = iter(["?", "WXYZ"])
    assert await run(["login"], tmp_path, prompt=lambda _q: next(answers)) == 0
    assert pictures == [("L1", scope)]
    answer = logins[1]
    assert (answer["captcha_id"], answer["captcha_answer"]) == ("cap-2", "WXYZ")
    assert answer["scope"] == scope
    written = [
        line.removeprefix("Captcha image written to ")
        for line in capsys.readouterr().out.splitlines()
        if line.startswith("Captcha image written to ")
    ]
    pictures_written = await asyncio.to_thread(lambda: [Path(p).read_bytes() for p in written])
    assert pictures_written == [b"\x00", b"\x01"]


async def test_login_answers_a_verify_code(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    StubCloud.challenge = LoginChallengeError("verify_code", login_id="L1")
    assert await run(["login"], tmp_path, prompt=lambda _q: "123456") == 0
    assert "Logged in" in capsys.readouterr().out


@pytest.mark.parametrize("served", [True, False])
async def test_login_answers_the_code_of_a_changed_country(
    fake: FakeStation,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *,
    served: bool,
) -> None:
    """The library tries a changed country unattended; the user at the command answers for it.
    One that is still not in use is told with the reason."""

    def status(code: str, refusal: CountryRefusal) -> CountryStatus:
        return CountryStatus(scope=f"eu:{code}", refusal=refusal, next_login_in=None)

    waiting = {"CH": status("CH", CountryRefusal.VERIFY_CODE)}
    if not served:
        waiting["DE"] = status("DE", CountryRefusal.LOGIN)
    monkeypatch.setattr(StubCloud, "waiting", waiting)
    logins: list[tuple[str | None, str | None]] = []

    async def login(self: StubCloud, **kwargs: Any) -> None:
        logins.append((kwargs["scope"], kwargs.get("verify_code")))
        if kwargs["scope"] is None:
            return
        if not kwargs.get("verify_code"):
            raise LoginChallengeError("verify_code", login_id="L1", region="eu:CH")
        if served:
            waiting.clear()
        else:
            raise SessionRejectedError("401", scope="eu:CH")

    monkeypatch.setattr(StubCloud, "async_login", login)
    code = await run(["login"], tmp_path, prompt=lambda _q: "123456")
    assert code == (0 if served else EXIT_ERROR)
    assert logins == [(None, None), ("eu:CH", None), ("eu:CH", "123456")]
    told = capsys.readouterr().err
    assert ("country DE is not in use: eufy refuses the login" in told) is not served
    assert ("country CH is not in use" in told) is not served


@pytest.mark.parametrize(
    ("scope", "spent", "asked"),
    [
        ("eu:CH", {"eu": 1}, True),
        ("eu:CH", {"eu": 2}, False),
        ("us:US", {"eu": 3, "us:CA": 1}, True),
        ("us:US", {"eu": 0, "us:CA": 3}, False),
        ("us:US", {"eu": 0}, True),
    ],
)
async def test_login_asks_for_no_answer_the_budget_would_refuse(
    fake: FakeStation,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *,
    scope: str,
    spent: dict[str, int],
    asked: bool,
) -> None:
    """The logins left count on the country's own cluster."""
    waiting = CountryStatus(scope=scope, refusal=CountryRefusal.VERIFY_CODE, next_login_in=None)
    monkeypatch.setattr(StubCloud, "waiting", {"XX": waiting})
    monkeypatch.setattr(StubCloud, "spent", spent)
    scopes: list[str | None] = []

    async def login(self: StubCloud, **kwargs: Any) -> None:
        scopes.append(kwargs["scope"])

    monkeypatch.setattr(StubCloud, "async_login", login)
    assert await run(["login"], tmp_path) == EXIT_ERROR
    assert scopes == [None, *([scope] if asked else [])]
    told = capsys.readouterr().err
    assert "country XX is not in use: eufy wants an e-mailed code" in told
    late = f"with an e-mailed code takes 2 logins, and {3 - max(spent.values())} of the 3 allowed"
    assert (late in told) is not asked


@pytest.mark.parametrize("refusal", [CountryRefusal.PASSWORD, None])
@pytest.mark.parametrize("given", ["right", "wrong", ""])
async def test_login_asks_another_password_for_a_country_that_refused_the_stored_one(  # noqa: PLR0917
    fake: FakeStation,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    given: str,
    refusal: CountryRefusal | None,
) -> None:
    """Or that was not tried, as none is stored. With a code after it when eufy wants one;
    Enter leaves the country as it is."""
    status = CountryStatus(scope="eu:CH", refusal=refusal, next_login_in=None)
    waiting = {"CH": status}
    monkeypatch.setattr(StubCloud, "waiting", waiting)
    sent: list[tuple[str, str | None, str | None]] = []

    async def reauthenticate(self: StubCloud, password: str, **kwargs: Any) -> None:
        sent.append((password, kwargs["scope"], kwargs.get("verify_code")))
        if password == "wrong":
            raise AuthenticationError("refused")
        if not kwargs.get("verify_code"):
            raise LoginChallengeError("verify_code", login_id="L1", region="eu:CH")
        waiting.clear()

    monkeypatch.setattr(StubCloud, "async_reauthenticate", reauthenticate, raising=False)
    code = await run(
        ["login"],
        tmp_path,
        prompt=lambda _q: "123456",
        secret_prompt=lambda _q: given,
        password="pw" if refusal else "",
    )
    assert code == (0 if given == "right" else EXIT_ERROR)
    asked: dict[str, list[str | None]] = {"right": [None, "123456"], "wrong": [None], "": []}
    assert sent == [(given, "eu:CH", answer) for answer in asked[given]]
    told = "country CH is not in use: eufy " + (
        "refuses the e-mail or password for it" if refusal else "could not be asked yet"
    )
    assert (told in capsys.readouterr().err) is (given != "right")


@pytest.mark.parametrize(
    ("scope", "refusal", "stored", "password"),
    [
        ("eu:CH", None, "stored", ""),
        ("eu:CH", None, None, "given"),
        (None, None, None, ""),
        ("eu:CH", CountryRefusal.LOGIN, None, ""),
    ],
)
async def test_login_asks_no_password_for_a_waiting_country(  # noqa: PLR0917
    fake: FakeStation,
    tmp_path: Any,
    monkeypatch: pytest.MonkeyPatch,
    scope: str | None,
    refusal: CountryRefusal | None,
    stored: str | None,
    password: str,
) -> None:
    """One is stored or given, no scope is known that a login could go to, or eufy refused
    the login for another reason."""
    status = CountryStatus(scope=scope, refusal=refusal, next_login_in=None)
    monkeypatch.setattr(StubCloud, "waiting", {"CH": status})
    monkeypatch.setattr("eufy_home_security.storage.SessionCache.password", stored)
    asked: list[str] = []

    def answer(question: str) -> str:
        asked.append(question)
        return ""

    await run(["login"], tmp_path, secret_prompt=answer, password=password)
    assert asked == []


async def test_events_and_image(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.rows = [
        {
            "device_sn": SYNTHETIC.camera_sn,
            "thumb_path": "/zx/t.jpg",
            "start_time": 1_700_000_000_000,
        }
    ]
    fake.images["/zx/t.jpg"] = b"\xff\xd8\xff" + b"x" * 32
    assert await run(["--host", "127.0.0.1", "events", "--days", "2"], tmp_path) == 0
    assert "thumb: /zx/t.jpg" in capsys.readouterr().out
    out = tmp_path / "still.jpg"
    assert (
        await run(["--host", "127.0.0.1", "image", "/zx/t.jpg", "--out", str(out)], tmp_path) == 0
    )
    assert out.read_bytes() == fake.images["/zx/t.jpg"]


async def test_media_commands_write_playable_files(
    fake: FakeStation, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "MEDIA_IDLE_TIMEOUT", 0.3)
    host = ["--host", "127.0.0.1"]
    live = tmp_path / "live"
    argv = [*host, "live", "--channel", "0", "--seconds", "0.1", "--out", str(live)]
    assert await run(argv, tmp_path) == 0
    assert (tmp_path / "live.hevc").read_bytes().startswith(MEDIA_KEYFRAME)
    assert (tmp_path / "live.aac").read_bytes().startswith(MEDIA_AUDIO)

    clip = tmp_path / "clip"
    argv = [
        *host,
        "recording",
        "/zx/c.zxvideo",
        "--device",
        SYNTHETIC.camera_sn,
        "--out",
        str(clip),
    ]
    assert await run(argv, tmp_path) == 0
    assert (tmp_path / "clip.hevc").read_bytes().count(MEDIA_KEYFRAME) >= 2

    still = tmp_path / "still.hevc"
    argv = [
        *host,
        "snapshot",
        "--channel",
        "0",
        "--recording",
        "/zx/c.zxvideo",
        "--out",
        str(still),
    ]
    assert await run(argv, tmp_path) == 0
    assert still.read_bytes() == MEDIA_KEYFRAME


DOORBELL = "T8214P2000054321"


async def test_quick_response_lists_and_plays_a_doorbells_responses(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    StubCloud.paired = [
        CloudDevice(
            device_sn=DOORBELL,
            device_type=5,
            name="Door",
            station_sn=SYNTHETIC.station_sn,
            channel=1,
        )
    ]
    fake.quick_responses[1] = FakeQuickResponses(
        channel=1, voice_list=[{"voice_id": 3, "voice_name": "Hi", "voice_path": "/v/3.aac"}]
    )
    host = ["--host", "127.0.0.1"]
    assert await run([*host, "quick-response", "--device", DOORBELL], tmp_path) == 0
    out = capsys.readouterr().out
    assert f"Quick responses on {DOORBELL}" in out
    assert "     3  Hi" in out
    argv = [*host, "--redact-serials", "quick-response", "list", "--device", DOORBELL, "--json"]
    assert await run(argv, tmp_path) == 0
    assert json.loads(capsys.readouterr().out) == [
        {"voice_id": 3, "name": "Hi", "path": "/v/3.aac"}
    ]
    argv = [*host, "quick-response", "play", "--device", DOORBELL, "--voice", "3"]
    assert await run(argv, tmp_path) == 0
    assert f"The station took quick response 3 for {DOORBELL}" in capsys.readouterr().out
    assert fake.quick_responses[1].plays == [3]
    assert not fake.quick_response_refused


async def test_quick_response_for_a_homebase_gives_its_stations_answer_without_a_refetch(
    fake: FakeStation, tmp_path: Any
) -> None:
    """A HomeBase's own serial is served by its station: no second device-list fetch, and
    the station's own refusal (its thing description declares no quick response)."""
    with pytest.raises(QuickResponseUnsupportedError, match="declares no"):
        await run(
            ["--host", "127.0.0.1", "quick-response", "--device", SYNTHETIC.station_sn], tmp_path
        )
    assert StubCloud.device_refreshes
    assert not any(StubCloud.device_refreshes)


async def test_quick_response_for_a_device_no_station_serves_is_refused(
    fake: FakeStation, tmp_path: Any
) -> None:
    with pytest.raises(UnsupportedError, match="served by no station"):
        await run(["--host", "127.0.0.1", "quick-response", "--device", DOORBELL], tmp_path)
    assert StubCloud.device_refreshes[-1] is True  # looked again before giving up


SIREN = "T8970P2000054321"
SIREN_CHANNEL = 3


def _pair_siren() -> None:
    StubCloud.paired = [
        CloudDevice(
            device_sn=SIREN,
            device_type=0,
            name="Siren",
            station_sn=SYNTHETIC.station_sn,
            channel=SIREN_CHANNEL,
            raw={"device_new_pn": "T8970"},
        )
    ]


def _alarm_requests(fake: FakeStation) -> list[tuple[int, int | None, Any]]:
    return [
        (obj["cmd"], obj.get("mChannel"), obj.get("payload"))
        for obj in fake.received
        if obj.get("cmd") in {1201, 1202, 1826, 1871}
    ]


async def test_device_alarm_lists_a_devices_choices(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """A T8160 behind the HomeBase 3 offers sound and sound with light, sound preselected,
    no alarm test; listing sends nothing to the station."""
    host = ["--host", "127.0.0.1"]
    argv = [*host, "device-alarm", "--device", SYNTHETIC.camera_sn]
    assert await run(argv, tmp_path) == 0
    assert capsys.readouterr().out == (
        f"Alarm choices of {SYNTHETIC.camera_sn} on station {SYNTHETIC.station_sn} "
        "(trigger one with --choice N):\n  0  SOUND (default)\n  2  SOUND_AND_LIGHT\n"
    )
    argv = [*host, "--redact-serials", "device-alarm", "list", "--device", SYNTHETIC.camera_sn]
    assert await run([*argv, "--json"], tmp_path) == 0
    assert json.loads(capsys.readouterr().out) == {
        "device_sn": "T8160***7890",
        "station_sn": "T8030***2345",
        "default": "SOUND",
        "choices": [{"choice": 0, "name": "SOUND"}, {"choice": 2, "name": "SOUND_AND_LIGHT"}],
        "alarm_test": False,
    }
    assert _alarm_requests(fake) == []


async def test_device_alarm_lists_a_siren_accessorys_alarm_test(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """A T8970's one choice is its alarm test (Station.device_alarm_test), said in the
    list and as ``alarm_test`` in its JSON."""
    _pair_siren()
    argv = ["--host", "127.0.0.1", "device-alarm", "--device", SIREN]
    assert await run(argv, tmp_path) == 0
    assert capsys.readouterr().out == (
        f"Alarm choices of {SIREN} on station {SYNTHETIC.station_sn} "
        "(trigger one with --choice N):\n  0  SOUND (default)\n"
        "Its alarm is the accessory's alarm test: a test of a few seconds that the station ends by itself.\n"
    )
    assert await run([*argv, "--json"], tmp_path) == 0
    assert json.loads(capsys.readouterr().out) == {
        "device_sn": SIREN,
        "station_sn": SYNTHETIC.station_sn,
        "default": "SOUND",
        "choices": [{"choice": 0, "name": "SOUND"}],
        "alarm_test": True,
    }
    assert _alarm_requests(fake) == []


async def test_device_alarm_lists_a_single_choice_that_is_no_alarm_test(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """A T8111 behind the HomeBase 3 has one alarm choice, a camera alarm: no alarm-test
    line and ``alarm_test`` false."""
    camera = "T8111P2000054322"
    StubCloud.paired = [
        CloudDevice(
            device_sn=camera,
            device_type=0,
            name="Camera",
            station_sn=SYNTHETIC.station_sn,
            channel=SIREN_CHANNEL,
            raw={"device_new_pn": "T8111"},
        )
    ]
    argv = ["--host", "127.0.0.1", "device-alarm", "--device", camera]
    assert await run(argv, tmp_path) == 0
    assert capsys.readouterr().out == (
        f"Alarm choices of {camera} on station {SYNTHETIC.station_sn} "
        "(trigger one with --choice N):\n  0  SOUND (default)\n"
    )
    assert await run([*argv, "--json"], tmp_path) == 0
    assert json.loads(capsys.readouterr().out)["alarm_test"] is False
    assert _alarm_requests(fake) == []


async def test_device_alarm_triggers_and_stops_a_siren_accessory(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """The T8970's alarm test (1826) and stop (1871) on its channel, each reported with
    the library's outcome: the station's receipt, the app's result for an alarm test."""
    _pair_siren()
    host = ["--host", "127.0.0.1"]
    assert await run([*host, "device-alarm", "trigger", "--device", SIREN], tmp_path) == 0
    assert capsys.readouterr().out == (
        f"trigger SOUND on {SIREN}: delivered "
        "(the station's receipt, the app's result for an alarm test)\n"
    )
    argv = [*host, "--redact-serials", "device-alarm", "stop", "--device", SIREN, "--choice", "0"]
    assert await run([*argv, "--json"], tmp_path) == 0
    assert json.loads(capsys.readouterr().out) == {
        "device_sn": "T8970***4321",
        "station_sn": "T8030***2345",
        "action": "stop",
        "choice": 0,
        "name": "SOUND",
        "outcome": "delivered",
    }
    assert [(cmd, ch, list(payload)) for cmd, ch, payload in _alarm_requests(fake)] == [
        (1826, SIREN_CHANNEL, ["transaction"]),
        (1871, SIREN_CHANNEL, ["transaction"]),
    ]


async def test_device_alarm_sends_the_chosen_choice(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.reply_to_settings = True
    argv = ["--host", "127.0.0.1", "device-alarm", "trigger", "--device", SYNTHETIC.camera_sn]
    assert await run([*argv, "--choice", "2"], tmp_path) == 0
    assert capsys.readouterr().out == f"trigger SOUND_AND_LIGHT on {SYNTHETIC.camera_sn}: applied\n"
    ((cmd, channel, payload),) = _alarm_requests(fake)
    assert (cmd, channel, payload["type"], payload["time_out"]) == (1202, 0, 23, 30)


async def test_device_alarm_without_a_receipt_prints_the_library_error_and_exits_1(
    fake: FakeStation,
    tmp_path: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No receipt, reply or siren frame: the library's CommandNotAppliedError, described
    as every CLI error is, and the wire-dump command line that shows what the station
    sent."""
    monkeypatch.setattr(session_module, "COMMAND_TIMEOUT", 0.3)
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.3)
    monkeypatch.setattr(session_module, "TONE_CONFIRM_TIMEOUT", 0.3)
    fake.unanswered_commands = {1826}
    _pair_siren()
    argv = ["--host", "127.0.0.1", "device-alarm", "trigger", "--device", SIREN]
    assert await run(argv, tmp_path) == EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    err = " ".join(captured.err.split())
    assert "command 1826 acknowledged without the station's receipt" in err
    assert "silently drops commands whose account id is not the station owner's" in err
    assert "eufy-security -vv --wire device-alarm trigger --device SN" in err
    assert [(cmd, ch) for cmd, ch, _ in _alarm_requests(fake)] == [(1826, SIREN_CHANNEL)]


async def test_device_alarm_refuses_a_device_without_an_alarm(
    fake: FakeStation,
    tmp_path: Any,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A doorbell the eufy app offers no alarm: the list says so, a trigger or stop is
    refused before anything is sent, as is a choice the device does not offer."""
    table = {k: v for k, v in device_alarm._TABLE.items() if k != DOORBELL[:5]}
    monkeypatch.setattr(device_alarm, "_TABLE", MappingProxyType(table))
    StubCloud.paired = [
        CloudDevice(
            device_sn=DOORBELL,
            device_type=5,
            name="Door",
            station_sn=SYNTHETIC.station_sn,
            channel=1,
        )
    ]
    host = ["--host", "127.0.0.1"]
    assert await run([*host, "device-alarm", "--device", DOORBELL], tmp_path) == 0
    assert capsys.readouterr().out == f"{DOORBELL}: the eufy app offers this device no alarm\n"
    assert await run([*host, "device-alarm", "list", "--device", DOORBELL, "--json"], tmp_path) == 0
    assert json.loads(capsys.readouterr().out) == {
        "device_sn": DOORBELL,
        "station_sn": SYNTHETIC.station_sn,
        "default": None,
        "choices": [],
        "alarm_test": False,
    }
    for action in ("trigger", "stop"):
        with pytest.raises(UnsupportedError, match="offers this device no alarm"):
            await run([*host, "device-alarm", action, "--device", DOORBELL], tmp_path)
    argv = [*host, "device-alarm", "trigger", "--device", SYNTHETIC.camera_sn, "--choice", "1"]
    with pytest.raises(UnsupportedError, match="no LIGHT alarm"):
        await run(argv, tmp_path)
    assert _alarm_requests(fake) == []


async def test_device_alarm_for_a_device_no_station_serves_is_a_usage_error(
    fake: FakeStation, tmp_path: Any
) -> None:
    with pytest.raises(UsageError, match=f"no station of this account serves {SIREN}"):
        await run(["--host", "127.0.0.1", "device-alarm", "--device", SIREN], tmp_path)
    assert StubCloud.device_refreshes[-1] is True  # looked again before giving up


async def test_device_alarm_finds_the_station_of_its_own_serial(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """A HomeBase's own serial is its station siren: one sound choice, found without a
    second device-list fetch."""
    argv = ["--host", "127.0.0.1", "device-alarm", "--device", SYNTHETIC.station_sn, "--json"]
    assert await run(argv, tmp_path) == 0
    assert json.loads(capsys.readouterr().out)["choices"] == [{"choice": 0, "name": "SOUND"}]
    assert StubCloud.device_refreshes
    assert not any(StubCloud.device_refreshes)


async def test_storage_prints_the_apps_figures(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    assert await run(["--host", "127.0.0.1", "storage"], tmp_path) == 0
    out = capsys.readouterr().out
    assert "14.16 GB used of 232.89 GB (6.1 %)" in out
    assert "218.73 GB free" in out
    assert "38 °C  healthy" in out
    assert "eMMC:          2.93 GB used of 15.62 GB (25.0 %)" in out
    assert "12.70 GB free" in out
    assert "wear 2 %  healthy" in out
    assert SYNTHETIC.disk_serial not in out

    argv = ["--host", "127.0.0.1", "--redact-serials", "storage", "--json"]
    assert await run(argv, tmp_path) == 0
    data = json.loads(capsys.readouterr().out)
    assert (data["disk"]["used_gib"], data["disk"]["size_gib"]) == (14.16, 232.89)
    assert (data["disk"]["formatting"], data["formatting"]) == (False, False)
    assert data["disk"]["serial"] != SYNTHETIC.disk_serial
    assert (data["emmc"]["wear_percent"], data["emmc"]["used_percent"]) == (2, 25.0)
    assert (data["emmc"]["free_gib"], data["emmc"]["healthy"]) == (12.7, True)
    assert data["external"] is None


async def test_history_lists_records(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    # One record today and one two days ago: the window covers both, today included.
    today = datetime.now().astimezone().date()
    fake.rows = [
        {
            "record_id": int(day.strftime("%Y%m%d")) * 100_000 + 34,
            "device_sn": SYNTHETIC.camera_sn,
            "start_time": f"{day.isoformat()} 15:14:43",
            "str_extra": '{"arm_mode":0,"msg_type":9,"user_name":"someone"}',
        }
        for day in (today, today - timedelta(days=2))
    ]
    assert await run(["--host", "127.0.0.1", "history", "--days", "2"], tmp_path) == 0
    assert "2 record(s)" in capsys.readouterr().out
    assert await run(["--host", "127.0.0.1", "history", "--count", "1"], tmp_path) == 0
    out = capsys.readouterr().out
    assert "1 record(s)" in out
    assert today.isoformat() in out


async def test_persons_lists_the_picture_library(
    fake: FakeStation, tmp_path: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.rows = [
        {
            "person_id": 17,
            "name": "stranger14",
            "relation": "family",
            "update_time": "2026-09-09",  # hygiene: ok
        }
    ]
    assert await run(["--host", "127.0.0.1", "persons"], tmp_path) == 0
    out = capsys.readouterr().out
    assert "recognised people" in out
    assert "stranger14 · person 17 · family" in out


def test_select_station_by_name_or_serial_else_usage_error() -> None:
    def st(sn: str, name: str) -> Station:
        return Station(
            CloudDevice(device_sn=sn, device_type=18, name=name, p2p_did=SYNTHETIC.did),
            session=Mock(),
        )

    a, b = st(SYNTHETIC.station_sn, "Home Base"), st("T8030P2000054321", "Garage")
    assert select_station([a, b], "garage", show=False) is b
    assert select_station([a, b], SYNTHETIC.station_sn, show=False) is a
    assert select_station([a], None, show=False) is a
    with pytest.raises(UsageError, match="several stations"):
        select_station([a, b], None, show=False)
    with pytest.raises(UsageError, match="no station matches"):
        select_station([a, b], "attic", show=False)
    with pytest.raises(UsageError, match="no station"):
        select_station([], None, show=False)


def test_date_window() -> None:
    assert date_window(2, date(2026, 3, 1)) == ("20260227", "20260301")


# ── Settings from the CLI ────────────────────────────────────────────────────


async def _run_offline(tmp_path: Path, argv: list[str]) -> int:
    """A network-free command: asserts no HTTP session was ever opened."""
    args = parse_args(["--store", str(tmp_path / "cache.json"), *argv])
    async with Context(args, env={"XDG_CONFIG_HOME": str(tmp_path)}) as ctx:
        code = await commands.COMMANDS[args.command](ctx)
        assert ctx.http is None
    return code


async def test_settings_without_a_model_lists_the_per_mode_settings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert await _run_offline(tmp_path, ["settings"]) == 0
    out = capsys.readouterr().out
    row = next(line for line in out.splitlines() if line.strip().startswith("alarm_delay_away "))
    values = ["0,", "15,", "30,", "45,", "60,", "180,", "300"]
    assert row.split()[1:] == [*values, "s", "cameras,", "doorbells", "and", "sensors"]
    camera = next(line for line in out.splitlines() if "camera_action_home " in line)
    assert camera.split()[-1] == "cameras"
    doorbell = next(line for line in out.splitlines() if "doorbell_action_home " in line)
    assert doorbell.split()[-1] == "doorbells"
    assert "settings --model PN" in out
    assert "TIER" not in out


@pytest.mark.parametrize("typed", ["T8160", "t8160"])
async def test_settings_model_lists_the_models_settings_offline(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], typed: str
) -> None:
    assert await _run_offline(tmp_path, ["settings", "--model", typed]) == 0
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert "settings of T8160" in lines
    header = next(line for line in lines if line.strip().startswith("KEY"))
    assert header.split() == ["KEY", "KIND", "VALUES", "UNIT", "WRITABLE", "APPLIES", "WHEN"]
    power = next(line for line in lines if line.strip().startswith("power_manager_mode "))
    assert "0=Optimal battery life, 1=Optimal surveillance, 3=Custom recording" in power
    assert power.split()[-1] == "-"  # applies always, writable yes
    name = next(line for line in lines if line.strip().startswith("device_name "))
    assert "cloud request" in name
    clip = next(line for line in lines if line.strip().startswith("video_clip_length "))
    assert "power_manager_mode = 3" in clip
    assert "per-mode settings of a paired T8160" in out
    assert any(line.strip().startswith("camera_action_home ") for line in lines)
    assert "TIER" not in out


async def test_settings_model_of_a_station_has_no_per_mode_settings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert await _run_offline(tmp_path, ["settings", "--model", "T8030"]) == 0
    out = capsys.readouterr().out
    assert "settings of T8030" in out
    assert "per-mode settings" not in out


@pytest.mark.parametrize("typed", ["T0000", "T8-160"])
async def test_settings_model_unknown_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], typed: str
) -> None:
    assert await _run_offline(tmp_path, ["settings", "--model", typed]) == 0
    assert f"no bundled settings for {typed}" in capsys.readouterr().out
