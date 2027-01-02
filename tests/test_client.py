from __future__ import annotations

import asyncio
import contextlib
import copy
import inspect
import json
import logging
import re
import threading
import time
from collections.abc import AsyncIterator, Callable, Coroutine, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from functools import partial
from ipaddress import IPv4Address, IPv4Network, IPv6Network
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any, ClassVar, cast
from unittest.mock import AsyncMock

import aiohttp
import pytest
from aioresponses import aioresponses

from eufy_home_security import _logging as logging_module
from eufy_home_security import client as client_module
from eufy_home_security import storage as storage_module
from eufy_home_security._logging import LogThrottle, redact_serial
from eufy_home_security.client import EufySecurity
from eufy_home_security.cloud import crypto
from eufy_home_security.cloud.api import CipherKeys, EufyCloudApi, HttpSession, _SessionExpiredError
from eufy_home_security.cloud.const import KEY_REFRESH_SLOW_RETRY, CloudCode
from eufy_home_security.cloud.models import (
    CloudDevice,
    CloudInvite,
    DeviceListScopes,
    LoginCaptcha,
)
from eufy_home_security.cloud.status import DeviceListSource, LoginNeed
from eufy_home_security.devices.capabilities import Capability
from eufy_home_security.devices.lock_routes import LockForm
from eufy_home_security.devices.locks import LockReading, LockState, LockStateSource
from eufy_home_security.devices.model_settings import (
    BATTERY_PROPERTY,
    PARENTLESS_ONLY,
    bundled_td_version,
    settings_of,
)
from eufy_home_security.devices.recipes import connect_type
from eufy_home_security.devices.support import Support
from eufy_home_security.devices.timezones import encode_zone, zone_ids
from eufy_home_security.devices.types import MODELS
from eufy_home_security.devices.webrtc import app_webrtc_only
from eufy_home_security.events import (
    DETECTION_KINDS,
    PUSH_KIND_EVIDENCE,
    AlarmChanged,
    ArmingSource,
    CloudProblem,
    ConnectionChanged,
    CredentialsRefreshed,
    DetectedEventsCounted,
    DetectionType,
    DevicesChanged,
    DisconnectCause,
    Event,
    EventSource,
    GuardModeChanged,
    GuardModeOrigin,
    LockStateChanged,
    MotionActivity,
    PushChanged,
    PushPictureSource,
    SecurityEvent,
    StationsChanged,
)
from eufy_home_security.exceptions import (
    AuthenticationError,
    CipherKeyMissingError,
    CipherUnavailableError,
    CloudApiError,
    CloudError,
    CommunicationError,
    DeviceTimeoutError,
    EmptyResponseError,
    EufySecurityError,
    GuestAccessError,
    InviteCodeError,
    KeyExchangeRefusedError,
    KeyRejectedCause,
    KeyRejectedError,
    MqttAccountRequiredError,
    NoCachedSessionError,
    ProtocolError,
    QuickResponseUnsupportedError,
    RateLimitedError,
    RefreshCooldownError,
    ServedByOtherAccountError,
    SessionReplacedError,
    StationUnreachableError,
    StorageError,
    UnsupportedError,
    VideoEncryptedPictureError,
)
from eufy_home_security.identity import StationClaims
from eufy_home_security.images import JPEG_CONTENT_TYPE, PushImage
from eufy_home_security.inclusion import Reach
from eufy_home_security.install import InstallState
from eufy_home_security.lock_commands.actions import LockAction
from eufy_home_security.lock_commands.control import LockControl, LockPath
from eufy_home_security.models import (
    PARAM_DETECTED_EVENTS,
    PARAM_LAN_IP,
    STATION_CHANNEL,
    GuardMode,
)
from eufy_home_security.network import HostSource, PathWarning
from eufy_home_security.p2p import discovery as discovery_module
from eufy_home_security.p2p import netif
from eufy_home_security.p2p import session as session_module
from eufy_home_security.p2p import transport as transport_module
from eufy_home_security.p2p.crypto import (
    CONN_INIT_ECC_VERSION,
    CONN_INIT_ECIES_LEN,
    ConnInit,
    conn_init_tag_matches,
)
from eufy_home_security.p2p.did import Did
from eufy_home_security.p2p.discovery import DiscoveredStation
from eufy_home_security.p2p.media import Still, StillFormat
from eufy_home_security.p2p.messages import CMD_CAMERA_PUSH_NOTIFY, STANDALONE_RECEIPT_LEN
from eufy_home_security.p2p.notify import decode_camera_push
from eufy_home_security.p2p.pppp import BROADCAST, encode_sockaddr
from eufy_home_security.p2p.transport import RENDEZVOUS_PORT, ConnectPath, PPPPTransport, Wake
from eufy_home_security.p2p.xzyh import FrameType
from eufy_home_security.push import fcm as fcm_module
from eufy_home_security.push.decode import decode_push
from eufy_home_security.rtc._tasks import cancel_and_wait
from eufy_home_security.station import Station
from eufy_home_security.station import lock_control as lock_control_module
from eufy_home_security.storage import (
    CACHE_SECTIONS,
    CACHE_VERSION,
    MemoryStore,
    async_forget_account,
)
from eufy_home_security.testing import (
    SYNTHETIC,
    FakeCloud,
    FakeStation,
    build_eufy_security,
    v1_still,
    v2_still,
    warm_store,
)
from eufy_home_security.testing.cloud import (
    camera_device,
    enum_property,
    range_property,
    station_device,
    thing_description,
)
from eufy_home_security.testing.locks import FakeLock
from tests.awaited_close import WAYS, Close
from tests.p2p.test_transport import _PunchToServer

OTHER_STATION_SN = "T8030P2000054321"
OTHER_DID = "EUPRAMA-654321-ABCDE"
OWNER_ID = "fedcba9876543210fedcba9876543210fedcba98"  # a station owner other than this account
KEYS_OPTIONAL = {"keys_optional": True}  # as a session passes it after an RSA CONN_INIT


def garage_device(did: str = SYNTHETIC.did) -> dict[str, Any]:
    """A second station on the device list, with no LAN address listed for it."""
    entry = station_device(OTHER_STATION_SN, did=did, name="Garage")
    del entry["local_ip"]
    return entry


def two_stations(*, other_did: str = SYNTHETIC.did) -> FakeCloud:
    """The synthetic station and camera, plus the garage station."""
    return FakeCloud(devices=[station_device(), camera_device(), garage_device(other_did)])


def account(
    http: aiohttp.ClientSession,
    cloud: FakeCloud | None = None,
    *,
    store: MemoryStore | None = None,
    email: str = SYNTHETIC.email,
    **kwargs: Any,
) -> EufySecurity:
    """A real client on ``cloud`` (default :func:`two_stations`), after one login.

    Built on the fake cloud's seam directly rather than ``build_eufy_security``: these
    tests start push (a ``StubPush``), which needs a real HTTP session to hand over.
    """
    cloud = cloud if cloud is not None else two_stations()
    if store is None:
        store = warm_store(email=email, cloud=cloud)
    return EufySecurity(
        http, email, SYNTHETIC.password, store=store, _cloud_factory=cloud.make_api, **kwargs
    )


def cloud_factory(stub: type[StubCloud]) -> Callable[..., EufyCloudApi]:
    """A stub class as the private ``_cloud_factory`` seam.

    The stubs duck-type :class:`EufyCloudApi` without subclassing it (they implement
    only what a test calls), so the seam's type has to be asserted here.
    """
    return cast("Callable[..., EufyCloudApi]", stub)


def no_session() -> HttpSession:
    """No HTTP session, for a constructor that must raise before it uses one."""
    return cast("HttpSession", None)


class StubCloud:
    """A cloud client by hand, for what ``FakeCloud`` cannot express.

    It records the login arguments, never writes the cache, and is subclassed to
    inject failures and delays into single calls.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.cache = args[1]
        self.user_name = "user"
        self.logins: list[dict[str, Any]] = []
        self.scanned_codes: list[list[str]] = []
        self.device_list_source: DeviceListSource | None = "fetched"
        self.device_list_order = 0
        self.device_list_scopes: DeviceListScopes | None = DeviceListScopes()

    def refused_regions(self) -> list[str]:
        return []

    async def async_login(self, **kwargs: Any) -> None:
        self.logins.append(kwargs)

    async def async_get_devices(
        self, *, refresh: bool = False, rescan_regions: bool = False, login: bool = True
    ) -> list[CloudDevice]:
        return [
            CloudDevice(
                device_sn=SYNTHETIC.station_sn,
                device_type=18,
                name="Home Base",
                p2p_did=SYNTHETIC.did,
                local_ip=SYNTHETIC.station_ip,
            ),
            CloudDevice(
                device_sn=SYNTHETIC.camera_sn,
                device_type=19,
                name="Front",
                station_sn=SYNTHETIC.station_sn,
                channel=0,
            ),
            CloudDevice(
                device_sn=OTHER_STATION_SN, device_type=18, name="Garage", p2p_did=SYNTHETIC.did
            ),
        ]

    async def async_get_station_owner_id(self, station_sn: str, *, refresh: bool = False) -> str:
        return SYNTHETIC.account_id

    async def async_get_cipher_keys(
        self, station_sn: str, cipher_id: int = 40, *, refresh: bool = False
    ) -> CipherKeys:
        return CipherKeys("ab" * 32, None)

    async def async_get_thing_descriptions(
        self, product_codes: Sequence[str]
    ) -> list[Mapping[str, Any]]:
        """The model scan's request: answered with no thing descriptions."""
        self.scanned_codes.append(list(product_codes))
        return []

    async def async_reset_key_refresh(self, serial: str | None = None) -> None:
        assert serial is not None
        self.cache.clear_key_refresh(serial)
        await self.cache.async_save()


class StubPush:
    instances: ClassVar[list[StubPush]] = []

    def __init__(
        self,
        cloud: Any,
        cache: Any,
        callback: Callable[[SecurityEvent], None],
        *,
        session: Any,
        on_token_upload: Callable[[CloudError | None], None] | None = None,
        on_listening: Callable[[bool, Any], None] | None = None,
    ) -> None:
        self.callback = callback
        self.on_token_upload = on_token_upload
        self.on_listening = on_listening
        self.started = False
        self.stopped = False
        StubPush.instances.append(self)

    async def async_start(self) -> None:
        self.started = True

    async def async_stop(self) -> None:
        self.stopped = True


@pytest.fixture(autouse=True)
def stub_push(monkeypatch: pytest.MonkeyPatch) -> None:
    StubPush.instances.clear()
    monkeypatch.setattr(fcm_module, "PushListener", StubPush)


async def test_discover_groups_devices_under_their_station() -> None:
    store = MemoryStore()
    async with aiohttp.ClientSession() as http:
        eufy = EufySecurity(
            http,
            SYNTHETIC.email,
            "pw",
            store=store,
            station_hosts={OTHER_STATION_SN: "192.0.2.20"},
            _cloud_factory=cloud_factory(StubCloud),
        )
        await eufy.async_login(verify_code="123456", login_id="lid-42")
        stations = {s.serial: s for s in await eufy.async_discover()}
        await eufy.async_close()

    assert set(stations) == {SYNTHETIC.station_sn, OTHER_STATION_SN}
    home = stations[SYNTHETIC.station_sn]
    assert [d.device_sn for d in home.sub_devices] == [SYNTHETIC.camera_sn]
    assert home.session.host == SYNTHETIC.station_ip
    assert home.session.expect_channels == home.channels  # every probe waits for them
    assert home.session.paired_channels == {0}
    assert stations[OTHER_STATION_SN].session.host == "192.0.2.20"
    assert isinstance(eufy.cloud, StubCloud)
    assert eufy.cloud.logins == [
        {
            "verify_code": "123456",
            "captcha_id": None,
            "captcha_answer": None,
            "login_id": "lid-42",
            "force": False,
            "scope": None,
        }
    ]
    assert store.data is not None  # the cache was persisted on close


async def test_a_new_captcha_is_asked_of_the_cloud_without_a_login() -> None:
    class CaptchaCloud(StubCloud):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.pictures: list[str | None] = []

        async def async_new_captcha(
            self, *, login_id: str | None = None, scope: str | None = None
        ) -> LoginCaptcha:
            self.pictures.append(login_id)
            return LoginCaptcha(captcha_id="cap-2", captcha_image="data:,", region="eu")

    async with aiohttp.ClientSession() as http:
        eufy = EufySecurity(
            http,
            SYNTHETIC.email,
            "pw",
            store=MemoryStore(),
            _cloud_factory=cloud_factory(CaptchaCloud),
        )
        new = await eufy.async_new_captcha(login_id="lid-7")
        await eufy.async_close()
    assert isinstance(eufy.cloud, CaptchaCloud)
    assert (new.captcha_id, eufy.cloud.pictures, eufy.cloud.logins) == ("cap-2", ["lid-7"], [])


NEW_CAMERA_SN = "T8160P2000067891"


async def test_refresh_updates_the_stations_already_built() -> None:
    cloud = two_stations()
    events: list[Event] = []
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        eufy.subscribe(events.append)
        home = next(s for s in await eufy.async_discover() if s.serial == SYNTHETIC.station_sn)
        await eufy.async_discover()  # the same list: nothing changed
        cloud.devices.append(camera_device(NEW_CAMERA_SN, channel=1, name="Back"))
        again = await eufy.async_discover(refresh=True)
        await eufy.async_close()

    assert [e for e in events if isinstance(e, DevicesChanged)] == [
        DevicesChanged(station_sn=SYNTHETIC.station_sn, added=(NEW_CAMERA_SN,))
    ]
    assert home in again
    assert [d.device_sn for d in home.sub_devices] == [SYNTHETIC.camera_sn, NEW_CAMERA_SN]
    assert home.session.expect_channels == {0, 1}


async def test_a_cloud_state_refresh_applies_each_built_stations_paired_devices() -> None:
    """The cloud-state refresh applies the fetched list to each built station as discovery
    does: a paired device added, removed, moved or on another firmware emits
    ``DevicesChanged``, a changed record is taken, an unchanged list emits nothing; one
    fetch each, the return value counts the stations' values only. A station that leaves the
    list stays listed until discovery."""
    cloud = two_stations()
    cloud.devices[0]["parent_sn"] = SYNTHETIC.station_sn  # a station that names itself
    events: list[Event] = []
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        home = next(s for s in await eufy.async_discover() if s.serial == SYNTHETIC.station_sn)
        assert home.session.paired_channels == {0}  # the camera on the station's own channel
        eufy.subscribe(events.append)
        cloud.calls.clear()

        def changes() -> list[DevicesChanged]:
            return [e for e in events if isinstance(e, DevicesChanged)]

        assert await eufy.async_refresh_cloud_state() == 0
        assert changes() == []  # the same list: nothing changed
        camera = next(d for d in cloud.devices if d["device_sn"] == SYNTHETIC.camera_sn)
        camera |= {"device_name": "Porch", "main_sw_version": "2.0.0.0"}
        new = camera_device(NEW_CAMERA_SN, channel=1, name="Back")
        cloud.devices.append(new)
        assert await eufy.async_refresh_cloud_state() == 0
        assert changes() == [
            DevicesChanged(
                station_sn=SYNTHETIC.station_sn,
                added=(NEW_CAMERA_SN,),
                firmware=(SYNTHETIC.camera_sn,),
            )
        ]
        record = next(d for d in home.sub_devices if d.device_sn == SYNTHETIC.camera_sn)
        assert (record.name, record.main_sw_version) == ("Porch", "2.0.0.0")
        assert eufy.listed_devices[SYNTHETIC.camera_sn].name == "Porch"
        assert NEW_CAMERA_SN in eufy.listed_devices
        assert home.session.expect_channels == {0, 1}
        assert home.session.paired_channels == {0, 1}  # 0 is the camera's, not the station's own
        cloud.devices.remove(new)
        camera["device_channel"] = 2
        await eufy.async_refresh_cloud_state()
        assert changes()[1:] == [
            DevicesChanged(
                station_sn=SYNTHETIC.station_sn,
                removed=(NEW_CAMERA_SN,),
                moved=(SYNTHETIC.camera_sn,),
            )
        ]
        assert [d.device_sn for d in home.sub_devices] == [SYNTHETIC.camera_sn]
        assert NEW_CAMERA_SN not in eufy.listed_devices
        cloud.devices[:] = [d for d in cloud.devices if d["device_sn"] != SYNTHETIC.station_sn]
        await eufy.async_refresh_cloud_state()  # a station that left the list: discovery's
        assert SYNTHETIC.station_sn in eufy.stations
        assert SYNTHETIC.station_sn in eufy.listed_devices
        assert cloud.calls.count("devices") == 4
        await eufy.async_close()


async def test_a_station_finds_a_doorbell_s_chimes_among_the_account_s_listed_devices() -> None:
    """A built station searches the account's whole device list (another station's devices
    included), read when asked, so a device a later refresh lists is found too."""
    cloud = two_stations()
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        home = next(s for s in await eufy.async_discover() if s.serial == SYNTHETIC.station_sn)
        assert {d.device_sn for d in home._account_devices()} == set(eufy.listed_devices)
        assert len(set(eufy.listed_devices)) > 1 + len(home.sub_devices)
        cloud.devices.append(camera_device(NEW_CAMERA_SN, channel=1, name="Back"))
        await eufy.async_refresh_cloud_state()
        assert NEW_CAMERA_SN in {d.device_sn for d in home._account_devices()}
        await eufy.async_close()


async def test_a_cloud_state_refresh_lists_a_device_before_it_reports_it() -> None:
    """A ``DevicesChanged`` handler of the refresh finds the added device in
    ``listed_devices`` (the order discovery keeps); a device the list adds or drops that no
    built station holds (a lock of its own, say) waits for the next discovery."""
    cloud = two_stations()
    gone = wifi_lock(WIFI_LOCK_SN)
    cloud.devices.append(gone)
    seen: list[bool] = []
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        await eufy.async_discover()

        def on(event: Event) -> None:
            if isinstance(event, DevicesChanged):
                seen.append(NEW_CAMERA_SN in eufy.listed_devices)

        eufy.subscribe(on)
        cloud.devices.remove(gone)
        cloud.devices.append(camera_device(NEW_CAMERA_SN, channel=1, name="Back"))
        cloud.devices.append(wifi_lock(LOST_LOCK_SN))
        await eufy.async_refresh_cloud_state()
        assert seen == [True]
        assert WIFI_LOCK_SN in eufy.listed_devices
        assert LOST_LOCK_SN not in eufy.listed_devices
        await eufy.async_discover()
        assert WIFI_LOCK_SN not in eufy.listed_devices
        assert LOST_LOCK_SN in eufy.listed_devices
        await eufy.async_close()


async def test_a_cloud_state_refresh_leaves_the_skip_report_to_discovery(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    cloud = FakeCloud(devices=[station_device(), {"device_sn": VACUUM_SN, "device_type": 0}])
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        await eufy.async_discover()
        monkeypatch.setattr(client_module, "_SKIP_THROTTLE", LogThrottle())
        with caplog.at_level(logging.INFO, logger=client_module.__name__):
            await eufy.async_refresh_cloud_state()
        await eufy.async_close()
    assert not [r for r in caplog.records if r.getMessage().startswith("skipping device")]


@pytest.mark.parametrize("refresh", ["discover", "cloud_state"])
async def test_a_refresh_takes_the_stations_new_firmware_into_its_routing(refresh: str) -> None:
    """A HomeBase 3 updated into the range where the eufy app routes a paired T8L60 over
    WebRTC: after either device-list refresh the camera's pan/tilt and live are graded as
    routed, without a reload."""
    camera_sn = "T8L60P2000067890"
    hub = station_device() | {"main_sw_version": "3.8.0.0"}
    camera = camera_device(camera_sn) | {"device_new_pn": "T8L60"}
    cloud = FakeCloud(devices=[hub, camera])
    events: list[Event] = []
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        eufy.subscribe(events.append)
        (home,) = await eufy.async_discover()
        assert not home.app_uses_webrtc(camera_sn)
        assert home.ptz_support(camera_sn, Capability.PTZ_CONTROL).support is Support.DECLARED
        hub["main_sw_version"] = "3.8.8.0"
        if refresh == "discover":
            await eufy.async_discover(refresh=True)
        else:
            await eufy.async_refresh_cloud_state()
        await eufy.async_close()
    assert [e for e in events if isinstance(e, DevicesChanged)] == [
        DevicesChanged(station_sn=SYNTHETIC.station_sn, firmware=(SYNTHETIC.station_sn,))
    ]
    assert home.device.main_sw_version == "3.8.8.0"
    assert home.app_uses_webrtc(camera_sn)
    control = home.ptz_support(camera_sn, Capability.PTZ_CONTROL)
    assert control.support is Support.UNKNOWN
    assert "over WebRTC" in control.source
    assert home.live_support(camera_sn).support is Support.UNKNOWN


async def test_a_discovery_reports_a_paired_devices_new_firmware() -> None:
    """A discovery whose list carries another firmware for a paired device emits
    ``DevicesChanged`` naming it; the first discovery and a list without changes emit none."""
    camera = camera_device()
    cloud = FakeCloud(devices=[station_device(), camera])
    events: list[Event] = []
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        eufy.subscribe(events.append)
        (home,) = await eufy.async_discover()
        await eufy.async_discover(refresh=True)
        camera["main_sw_version"] = "9.9.9.9"
        await eufy.async_discover(refresh=True)
        await eufy.async_close()
    assert [e for e in events if isinstance(e, DevicesChanged)] == [
        DevicesChanged(station_sn=SYNTHETIC.station_sn, firmware=(SYNTHETIC.camera_sn,))
    ]
    assert home.sub_device(SYNTHETIC.camera_sn).main_sw_version == "9.9.9.9"


async def test_a_discovery_names_its_list_and_the_stations_it_added_or_lost() -> None:
    """``listed_devices`` holds every device of the list; a later discovery reports a
    station it built or no longer finds once, with how its list was obtained."""
    cloud = two_stations()
    events: list[Event] = []
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        eufy.subscribe(events.append)
        await eufy.async_discover()
        first = (eufy.device_list_source, set(eufy.listed_devices))
        cloud.devices = [d for d in cloud.devices if d["device_sn"] != OTHER_STATION_SN]
        await eufy.async_discover(refresh=True)
        await eufy.async_discover(refresh=True)  # still gone: not reported again
        kept = OTHER_STATION_SN in eufy.stations  # until the client is rebuilt
        cloud.devices.append(garage_device(SYNTHETIC.did))
        await eufy.async_discover(refresh=True)  # back: built already, nothing to report
        listed = set(eufy.listed_devices)
        await eufy.async_close()
    assert first == ("cache", {SYNTHETIC.station_sn, SYNTHETIC.camera_sn, OTHER_STATION_SN})
    assert listed == first[1]
    assert [e for e in events if isinstance(e, StationsChanged)] == [
        StationsChanged(removed=(OTHER_STATION_SN,), source="fetched")
    ]
    assert kept


async def test_a_discovery_reports_a_station_it_built_after_the_first() -> None:
    cloud = FakeCloud(devices=[station_device(), camera_device()])
    events: list[Event] = []
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        eufy.subscribe(events.append)
        await eufy.async_discover()
        cloud.devices.append(garage_device(SYNTHETIC.did))
        await eufy.async_discover(refresh=True)
        await eufy.async_close()
    assert [e for e in events if isinstance(e, StationsChanged)] == [
        StationsChanged(added=(OTHER_STATION_SN,), source="fetched")
    ]


ODD_CAMERA_SN = "T8160-BAD_0001"
VACUUM_SN = "T2266P1000000001"
ORPHAN_SN = "T8161P1000000009"
LONG_DID_STATION_SN = "T8030P3000000001"
LONG_DID_CAMERA_SN = "T8113P3000000002"
LONG_DID = "TESTPRA-000123456-ABCDE12345"  # 9 digits, 10-character suffix
WEBRTC_STATION_SN = "T9000P4000000001"
WEBRTC_CAMERA_SN = "T8160P4000000002"


class BadSerialCloud(StubCloud):
    """The stub's devices plus every kind of device the grouping skips.

    A station with no serial, a camera with a bad serial,
    a product with no P2P id, a camera paired to a station not on the list, and a
    station the eufy app reaches only over WebRTC with its camera.
    """

    async def async_get_devices(
        self, *, refresh: bool = False, rescan_regions: bool = False, login: bool = True
    ) -> list[CloudDevice]:
        devices = await super().async_get_devices(refresh=refresh)
        return [
            *devices,
            CloudDevice(device_sn="", device_type=18, name="Blank", p2p_did=SYNTHETIC.did),
            CloudDevice(
                device_sn=ODD_CAMERA_SN,
                device_type=19,
                name="Odd",
                station_sn=SYNTHETIC.station_sn,
                channel=1,
            ),
            CloudDevice(device_sn=VACUUM_SN, device_type=0, name="Vacuum"),
            CloudDevice(
                device_sn=ORPHAN_SN, device_type=19, name="Lost", station_sn="T8030P9999999999"
            ),
            CloudDevice(
                device_sn=LONG_DID_STATION_SN, device_type=18, name="Far", p2p_did=LONG_DID
            ),
            CloudDevice(
                device_sn=LONG_DID_CAMERA_SN,
                device_type=7,
                name="Behind far",
                station_sn=LONG_DID_STATION_SN,
                channel=0,
            ),
            CloudDevice(
                device_sn=WEBRTC_STATION_SN, device_type=18, name="Pro", p2p_did=SYNTHETIC.did
            ),
            CloudDevice(
                device_sn=WEBRTC_CAMERA_SN,
                device_type=19,
                name="Behind pro",
                station_sn=WEBRTC_STATION_SN,
                channel=0,
            ),
        ]


async def test_discover_skips_and_lists_devices_it_cannot_build(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(client_module, "_SKIP_THROTTLE", LogThrottle())
    async with aiohttp.ClientSession() as http:
        eufy = EufySecurity(
            http,
            SYNTHETIC.email,
            "pw",
            store=MemoryStore(),
            _cloud_factory=cloud_factory(BadSerialCloud),
        )
        with caplog.at_level("INFO", logger=client_module.__name__):
            stations = {s.serial: s for s in await eufy.async_discover()}
            await eufy.async_discover()  # a second discovery logs nothing new
        await eufy.async_close()

    assert set(stations) == {SYNTHETIC.station_sn, OTHER_STATION_SN}
    assert [d.device_sn for d in stations[SYNTHETIC.station_sn].sub_devices] == [
        SYNTHETIC.camera_sn
    ]
    assert [(s.device_sn_redacted, s.reason) for s in eufy.skipped_devices] == [
        ("empty", "bad_serial"),
        (redact_serial(ODD_CAMERA_SN), "bad_serial"),
        (redact_serial(LONG_DID_STATION_SN), "bad_did"),
        (redact_serial(WEBRTC_STATION_SN), "webrtc_only"),
        (redact_serial(VACUUM_SN), "no_did"),
        (redact_serial(ORPHAN_SN), "orphan"),
        (redact_serial(LONG_DID_CAMERA_SN), "orphan"),
        (redact_serial(WEBRTC_CAMERA_SN), "webrtc_only"),
    ]
    skipped = [r for r in caplog.records if "skipping device" in r.getMessage()]
    assert [r.levelname for r in skipped] == [
        "WARNING",
        "WARNING",
        "WARNING",
        "WARNING",
        "INFO",
        "WARNING",
        "WARNING",
        "INFO",
    ]
    assert "only over WebRTC" in skipped[3].getMessage()
    assert "its P2P id is not one local P2P accepts" in skipped[2].getMessage()
    assert LONG_DID not in caplog.text
    assert "skipping device empty:" in skipped[0].getMessage()
    assert all(ODD_CAMERA_SN not in r.getMessage() for r in skipped)  # redacted


S4_SN = "T8172P5000000001"  # a standalone camera the eufy app reaches only over WebRTC


@pytest.mark.parametrize("reason", [None, "rtc_unavailable", "webrtc_only"])
def test_a_webrtc_only_station_is_never_skipped_for_its_p2p_id(reason: str | None) -> None:
    """A station reached only over WebRTC keeps a P2P id local P2P refuses: it is built,
    or skipped for its WebRTC reason, never as ``bad_did``; a P2P station with such an id
    still is."""
    s4 = CloudDevice(device_sn=S4_SN, device_type=104, name="S4", p2p_did=LONG_DID)
    homebase = CloudDevice(
        device_sn=LONG_DID_STATION_SN, device_type=18, name="Far", p2p_did=LONG_DID
    )
    stations, _, skipped, _ = client_module._group(
        [s4, homebase], lambda _: cast(Any, reason), (), log=False
    )
    expected = [] if reason is None else [(redact_serial(S4_SN), reason)]
    assert [(s.device_sn_redacted, s.reason) for s in skipped] == [
        *expected,
        (redact_serial(LONG_DID_STATION_SN), "bad_did"),
    ]
    assert [d.device_sn for d in stations] == ([S4_SN] if reason is None else [])


WIFI_LOCK_SN = "T85L0P2000000001"
LOST_LOCK_SN = "T85L0P2000000002"
SHARED_LOCK_SN = "T85L0P2000000003"
REMOTE_LOCK_SN = "T85L0P2000000004"
SHED_LOCK_SN = "T85L0P2000000005"
STATION_LOCK_SN = "T8510P2000000006"  # a lock its station serves, no MQTT
SHED_SN = "T8030P2000099992"
CHIME_SN = "T8028P2000000001"
MQTT_CHIME = {  # the MQTT selection takes the model (its thing description), no lock
    "device_sn": CHIME_SN,
    "device_type": 601,
    "device_new_pn": "T8028",
    "parent_sn": CHIME_SN,
    "device_name": "Chime",
}


def wifi_lock(serial: str, *, station_sn: str | None = None, **entry: Any) -> dict[str, Any]:
    """A Wi-Fi lock's device-list entry (the MQTT lock connector's device type) without a
    P2P id: its own parent, or paired to ``station_sn``."""
    return {
        "device_sn": serial,
        "device_type": 201,
        "device_new_pn": "T85L0",
        "parent_sn": station_sn or serial,
        "device_name": "Door",
        **entry,
    }


def served_by(eufy: EufySecurity) -> dict[str, str]:
    return {u.device.device_sn: u.served_by for u in eufy.unserved_devices}


async def test_a_device_only_mqtt_serves_is_not_skipped_and_is_listed_as_served_over_mqtt(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A lock without a P2P id, alone or paired to a station not on the list, is served over
    MQTT, not skipped; a product without a P2P id that MQTT does not serve stays ``no_did``,
    so does one the MQTT selection takes that is no lock (a chime), and a lock of the MQTT
    lock connector's type in a family MQTT does not serve stays an orphan."""
    monkeypatch.setattr(client_module, "_SKIP_THROTTLE", LogThrottle())
    lost_light = wifi_lock("T85L0P2000000009", station_sn="T8030P9999999999", category="eufy_life")
    devices = [
        station_device(),
        camera_device(),
        wifi_lock(WIFI_LOCK_SN),
        wifi_lock(LOST_LOCK_SN, station_sn="T8030P9999999999"),
        {"device_sn": VACUUM_SN, "device_type": 0, "device_name": "Vacuum"},
        lost_light,
        MQTT_CHIME,
    ]
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=devices))
        with caplog.at_level("INFO", logger=client_module.__name__):
            await eufy.async_discover(refresh=True)
        try:
            control = eufy.lock_control(WIFI_LOCK_SN)
            unserved = served_by(eufy)
        finally:
            await eufy.async_close()

    assert [(s.device_sn_redacted, s.reason) for s in eufy.skipped_devices] == [
        (redact_serial(VACUUM_SN), "no_did"),
        (redact_serial("T85L0P2000000009"), "orphan"),
        (redact_serial(CHIME_SN), "no_did"),
    ]
    assert unserved == {  # the built station and its camera are not listed
        WIFI_LOCK_SN: "mqtt",
        LOST_LOCK_SN: "mqtt",
        VACUUM_SN: "none",
        "T85L0P2000000009": "none",
        CHIME_SN: "none",
    }
    assert control.path is LockPath.MQTT
    assert not any(redact_serial(WIFI_LOCK_SN) in r.getMessage() for r in caplog.records)


async def test_unserved_devices_name_what_serves_each_device_no_station_here_serves() -> None:
    """Another account's station and its devices first, then a station left out by the
    inclusion and its devices (an MQTT lock included: nothing), then MQTT, then a remote
    station. The record's redacted form carries the path and no serial."""
    claims = StationClaims()
    claims.claim(
        MEMBER_EMAIL,
        [CloudDevice(device_sn=OTHER_STATION_SN, device_type=18, name="Garage")],
        [
            CloudDevice(
                device_sn=SHARED_LOCK_SN, device_type=201, name="Door", station_sn=OTHER_STATION_SN
            )
        ],
    )
    devices = [
        station_device(),
        camera_device(),
        wifi_lock(REMOTE_LOCK_SN, station_sn=SYNTHETIC.station_sn),
        garage_device(),
        camera_device("T8160P2000099991", station_sn=OTHER_STATION_SN, name="Drive"),
        wifi_lock(SHARED_LOCK_SN, station_sn=OTHER_STATION_SN),
        station_device(SHED_SN, name="Shed"),
        wifi_lock(SHED_LOCK_SN, station_sn=SHED_SN),
        wifi_lock(WIFI_LOCK_SN),
    ]
    async with aiohttp.ClientSession() as http:
        eufy = account(
            http,
            FakeCloud(devices=devices),
            claims=claims,
            stations={SYNTHETIC.station_sn: Reach.REMOTE, OTHER_STATION_SN: Reach.LOCAL},
        )
        try:
            assert await eufy.async_discover(refresh=True) == []
            unserved = served_by(eufy)
            redacted = next(u for u in eufy.unserved_devices if u.device.device_sn == WIFI_LOCK_SN)
        finally:
            await eufy.async_close()

    assert eufy.skipped_devices == ()
    assert unserved == {
        SYNTHETIC.station_sn: "remote",
        SYNTHETIC.camera_sn: "remote",
        REMOTE_LOCK_SN: "mqtt",
        OTHER_STATION_SN: "other_account",
        "T8160P2000099991": "other_account",
        SHARED_LOCK_SN: "other_account",
        SHED_SN: "none",
        SHED_LOCK_SN: "none",
        WIFI_LOCK_SN: "mqtt",
    }
    assert redacted.as_redacted_dict() == {
        **redacted.device.as_redacted_dict(),
        "served_by": "mqtt",
    }
    assert WIFI_LOCK_SN not in json.dumps(redacted.as_redacted_dict())


async def test_unserved_devices_leave_out_every_device_of_a_built_station() -> None:
    """A built station serves itself and its devices; a closed client lists nothing until
    its next discovery. A HomeBase's own serial still reads as no lock: no state, a
    control without a path, and a lock command refused with that control's reason."""
    lock = wifi_lock(SHARED_LOCK_SN, station_sn=SYNTHETIC.station_sn)
    devices = [station_device(), camera_device(), lock, wifi_lock(WIFI_LOCK_SN)]
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=devices))
        try:
            assert eufy.unserved_devices == ()  # before a discovery
            await eufy.async_discover(refresh=True)
            assert set(eufy.stations) == {SYNTHETIC.station_sn}
            assert served_by(eufy) == {WIFI_LOCK_SN: "mqtt"}
            assert eufy.lock_state(SYNTHETIC.station_sn) is None
            assert eufy.lock_control(SYNTHETIC.station_sn) == LockControl(
                form=None, path=None, reason="no lock command route for this model"
            )
            refusal = f"{redact_serial(SYNTHETIC.station_sn)}: no lock command route"
            with pytest.raises(UnsupportedError, match=re.escape(refusal)):
                await eufy.async_lock(SYNTHETIC.station_sn)
            with pytest.raises(UnsupportedError, match="is not in the device list"):
                eufy.lock_state("T85L0P2000000099")
            await eufy.async_close()
            assert eufy.unserved_devices == ()
            await eufy.async_discover(refresh=True)
            assert served_by(eufy) == {WIFI_LOCK_SN: "mqtt"}
        finally:
            await eufy.async_close()


def lock_state_param(value: str, at: float) -> dict[str, Any]:
    """A Wi-Fi lock's device-list lock-state parameter (6000) with its update time."""
    return {"param_type": 6000, "param_value": value, "update_time": at}


async def test_a_station_less_lock_reads_its_state_after_a_warm_start() -> None:
    """A warm start lists a lock no station serves from a cache that keeps no lock state
    (as an older version wrote it, and as ``warm_store`` writes it): the start fetches the
    device list once for it, and the loop refreshes it on the interval as it does a
    station's copy."""
    lock = wifi_lock(WIFI_LOCK_SN, params=[lock_state_param("4", 1_700_000_000.0)])
    cloud = FakeCloud(devices=[lock])
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=warm_store(email=SYNTHETIC.email, cloud=cloud),
        cloud=cloud,
        cloud_state_refresh=0.2,
    )
    try:
        await eufy.async_discover()
        assert eufy.device_list_source == "cache"
        assert eufy.lock_state(WIFI_LOCK_SN) is None
        assert "devices" not in cloud.calls
        await eufy.async_start(push=False)
        async with asyncio.timeout(5):  # at start (beside it), not after the interval
            while eufy.lock_state(WIFI_LOCK_SN) is None:
                await asyncio.sleep(0.01)
        assert cloud.calls.count("devices") == 1
        reading = eufy.lock_state(WIFI_LOCK_SN)
        assert reading is not None
        assert (reading.state, reading.source) == (LockState.LOCKED, LockStateSource.CLOUD)
        lock["params"] = [lock_state_param("3", 1_700_000_100.0)]
        async with asyncio.timeout(5):
            while (r := eufy.lock_state(WIFI_LOCK_SN)) is None or r.state is not LockState.UNLOCKED:
                await asyncio.sleep(0.05)
        assert cloud.calls.count("devices") >= 2
    finally:
        await eufy.async_close()


async def test_a_station_less_locks_last_state_is_kept_for_the_next_warm_start() -> None:
    """The cached list keeps the lock-state parameter of a lock no station serves as its
    last reading taken (the fetched copy, a push), as the eufy app writes each status into
    its device record: a warm start reads it before any fetch, the start fetch replaces it,
    and a push after the start is what the next warm start reads."""
    lock = wifi_lock(WIFI_LOCK_SN, params=[lock_state_param("4", 1_700_000_000.0)])
    cloud = FakeCloud(devices=[lock])
    store = MemoryStore()

    def client() -> EufySecurity:
        return build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)

    first = client()
    await first.async_discover(refresh=True)
    await first.async_close()
    second = client()
    try:
        cloud.calls.clear()
        await second.async_discover()
        assert second.device_list_source == "cache"
        reading = second.lock_state(WIFI_LOCK_SN)
        assert reading is not None
        assert (reading.state, reading.source, reading.raw, reading.observed_at) == (
            LockState.LOCKED,
            LockStateSource.CLOUD,
            "4",
            1_700_000_000.0,
        )
        assert "devices" not in cloud.calls
        lock["params"] = [lock_state_param("3", 1_700_000_100.0)]
        await second.async_start(push=False)
        async with asyncio.timeout(5):
            while "devices" not in cloud.calls or second.lock_state(WIFI_LOCK_SN) == reading:
                await asyncio.sleep(0.01)
        assert cloud.calls.count("devices") == 1
        reading = second.lock_state(WIFI_LOCK_SN)
        assert reading is not None
        assert (reading.state, reading.observed_at) == (LockState.UNLOCKED, 1_700_000_100.0)
        second._on_push(replace(unlock_push(WIFI_LOCK_SN), event_type=262))  # locked by hand
        pushed = second.lock_state(WIFI_LOCK_SN)
        assert pushed is not None
        assert pushed.source is LockStateSource.PUSH
    finally:
        await second.async_close()
    third = client()
    try:
        await third.async_discover()
        kept = third.lock_state(WIFI_LOCK_SN)
        assert kept is not None
        assert (kept.state, kept.source, kept.raw, kept.observed_at) == (
            LockState.LOCKED,
            LockStateSource.CLOUD,
            "4",
            pushed.observed_at,
        )
    finally:
        await third.async_close()


@pytest.mark.parametrize("own", [False, True], ids=["station-less", "own-station"])
@pytest.mark.parametrize(
    ("steps", "state", "kept"),
    [
        ([("push", 262, -5), ("list", "3", -10)], LockState.UNLOCKED, LockState.UNLOCKED),
        ([("list", "4", -5), ("push", 258, -10)], LockState.UNLOCKED, LockState.UNLOCKED),
        ([("report", 4, 0), ("push", 258, -10)], LockState.UNLOCKED, LockState.UNLOCKED),
        (
            [("report", 3, 0), ("push", 517, -10), ("list", "4", -5)],
            LockState.JAMMED,
            LockState.INTERMEDIATE,
        ),
        ([("list", "3", -10), ("list", "4", -50)], LockState.UNLOCKED, LockState.UNLOCKED),
        ([("push", 263, -5), ("push", 258, -2)], LockState.UNLOCKED, LockState.UNLOCKED),
        ([("push", 517, -5)], LockState.JAMMED, LockState.INTERMEDIATE),
        ([("push", 517, -5), ("list", "4", -10)], LockState.JAMMED, LockState.INTERMEDIATE),
        ([("push", 516, -5)], LockState.UNKNOWN, LockState.INITIAL),
        ([("list", "77", -5)], LockState.UNKNOWN, LockState.UNKNOWN),
        ([("report", 77, 0)], LockState.UNKNOWN, LockState.UNKNOWN),
        ([("push", 262, -5), ("list", "9", -10)], LockState.PRIVACY_MODE, LockState.PRIVACY_MODE),
        ([("push", 262, -5)], LockState.LOCKED, LockState.LOCKED),
    ],
    ids=[
        "older-open-copy-over-lock-push",
        "older-unlock-push-over-locked-copy",
        "older-unlock-push-over-locked-report",
        "locked-copy-before-the-open-report",
        "list-gone-back",
        "unlocked",
        "jammed",
        "jammed-over-a-locked-copy",
        "offline",
        "no-code",
        "no-code-report",
        "older-closed-copy",
        "locked",
    ],
)
async def test_a_lock_reads_the_same_after_a_restart(
    own: bool, steps: list[tuple[str, int | str, float]], state: LockState, kept: LockState
) -> None:
    """What the lock reads, from whichever report and time, is what the next start reads from
    the cached list, before any fetch: an open lock is not read as locked."""
    now = float(int(time.time()))
    serial = OWN_LOCK_SN if own else WIFI_LOCK_SN
    device = (standalone_device if own else wifi_lock)(serial)
    cloud = FakeCloud(devices=[device])
    store = MemoryStore()

    def client() -> EufySecurity:
        return build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)

    device["params"] = [lock_state_param("4", now - 100)]
    first = client()
    try:
        await first.async_discover(refresh=True)
        for kind, what, at in steps:
            if kind == "list":
                device["params"] = [lock_state_param(str(what), now + at)]
                await first.async_refresh_cloud_state()
            elif kind == "push":
                assert isinstance(what, int)
                push = unlock_push(serial, station_sn=serial if own else None)
                at_ms = int((now + at) * 1000)
                first._on_push(replace(push, event_type=what, event_time_ms=at_ms))
            else:
                states = first._lock_states(serial)
                assert states is not None
                states.on_report(serial, int(what))
        before = first.lock_state(serial)
    finally:
        await first.async_close()
    assert before is not None
    assert before.state is state
    second = client()
    try:
        cloud.calls.clear()
        await second.async_discover()
        after = second.lock_state(serial)
        assert "devices" not in cloud.calls
    finally:
        await second.async_close()
    assert after is not None
    assert (after.state, after.source) == (kept, LockStateSource.CLOUD)
    assert after.observed_at == before.observed_at


@pytest.mark.parametrize("own", [False, True], ids=["station-less", "own-station"])
async def test_a_list_from_before_an_unlock_push_does_not_show_the_lock_locked(
    own: bool,
) -> None:
    """Locked, then unlocked; the list fetched after the unlock push still has the locked
    value with its upload time a few seconds before. The lock stays unlocked, until a list
    with a later upload says otherwise."""
    now = time.time()
    serial = "T8520P2000000001" if own else WIFI_LOCK_SN
    lock = (standalone_device if own else wifi_lock)(
        serial, params=[lock_state_param("3", now - 3600)]
    )
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=MemoryStore(), cloud=FakeCloud(devices=[lock])
    )
    try:
        await eufy.async_discover(refresh=True)
        assert (serial in eufy.stations) is own
        eufy._on_push(replace(unlock_push(serial), event_time_ms=int((now - 5) * 1000)))
        pushed = eufy.lock_state(serial)
        assert pushed is not None
        assert (pushed.state, pushed.source) == (LockState.UNLOCKED, LockStateSource.PUSH)
        lock["params"] = [lock_state_param("4", now - 20)]
        for _ in range(2):
            await eufy.async_refresh_cloud_state()
            assert eufy.lock_state(serial) == pushed
        lock["params"] = [lock_state_param("4", now - 2)]
        await eufy.async_refresh_cloud_state()
        locked = eufy.lock_state(serial)
        assert locked is not None
        assert (locked.state, locked.source) == (LockState.LOCKED, LockStateSource.CLOUD)
    finally:
        await eufy.async_close()


@pytest.mark.parametrize("fetch", ["probe", "firmware", "owner_ids"])
async def test_every_list_fetch_keeps_the_locks_kept_state(fetch: str) -> None:
    """A device-list fetch outside discovery and the cloud-state refresh (the session probe,
    a firmware refresh, an owner-id refresh) keeps the lock's state in the cached list, the
    newer of the kept one and the fetched copy, so the next warm start reads it."""
    lock = wifi_lock(WIFI_LOCK_SN, params=[lock_state_param("4", 1_700_000_000.0)])
    cloud = FakeCloud(devices=[lock])
    store = MemoryStore()
    first = build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)
    await first.async_discover(refresh=True)
    lock["params"] = [lock_state_param("3", 1_700_000_100.0)]
    if fetch == "probe":
        await first.async_probe_cloud_session()
    elif fetch == "firmware":
        await first.async_firmware_updates(refresh=True)
    else:
        await first.cloud.async_get_devices(refresh=True)
    assert store.data is not None
    assert store.data["devices"][0]["kept_params"] == [lock_state_param("3", 1_700_000_100.0)]
    await first.async_close()
    second = build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)
    try:
        await second.async_discover()
        reading = second.lock_state(WIFI_LOCK_SN)
        assert reading is not None
        assert (reading.state, reading.observed_at) == (LockState.UNLOCKED, 1_700_000_100.0)
    finally:
        await second.async_close()


class CountingStore(MemoryStore):
    """A store that counts its writes."""

    def __init__(self) -> None:
        super().__init__()
        self.saves = 0

    async def async_save(self, data: dict[str, Any]) -> None:
        self.saves += 1
        await super().async_save(data)


async def test_a_refresh_with_a_kept_lock_state_writes_the_store_once() -> None:
    lock = wifi_lock(WIFI_LOCK_SN, params=[lock_state_param("4", 1_700_000_000.0)])
    cloud = FakeCloud(devices=[lock])
    store = CountingStore()
    eufy = build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)
    try:
        await eufy.async_discover(refresh=True)
        for value, at in (("4", 1_700_000_000.0), ("3", 1_700_000_100.0)):
            lock["params"] = [lock_state_param(value, at)]
            before = store.saves
            await eufy.async_refresh_cloud_state()
            assert store.saves - before == 1
    finally:
        await eufy.async_close()


async def test_a_lock_paired_to_a_station_loses_its_kept_state() -> None:
    """A lock kept as one no station serves that the list then pairs to a built station
    reads its state from that station: its cached entry drops the kept state."""
    lock = wifi_lock(WIFI_LOCK_SN, params=[lock_state_param("4", 1_700_000_000.0)])
    cloud = two_stations()
    cloud.devices.append(lock)
    store = MemoryStore()
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud, store=store)
        await eufy.async_discover(refresh=True)
        assert store.data is not None
        entry = next(e for e in store.data["devices"] if e["device_sn"] == WIFI_LOCK_SN)
        assert entry["kept_params"] == [lock_state_param("4", 1_700_000_000.0)]
        lock["parent_sn"] = SYNTHETIC.station_sn
        await eufy.async_discover(refresh=True)
        assert eufy.station_for(WIFI_LOCK_SN) is not None
        entry = next(e for e in store.data["devices"] if e["device_sn"] == WIFI_LOCK_SN)
        assert "kept_params" not in entry
        await eufy.async_close()
    entry = next(e for e in store.data["devices"] if e["device_sn"] == WIFI_LOCK_SN)
    assert "kept_params" not in entry


async def test_a_lock_commands_move_is_not_kept_as_the_locks_state() -> None:
    """Locking or unlocking (a command of this client the lock took) is no report: the
    cached list keeps the lock's last report."""
    lock = wifi_lock(WIFI_LOCK_SN, params=[lock_state_param("4", 1_700_000_000.0)])
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=MemoryStore(), cloud=FakeCloud(devices=[lock])
    )
    try:
        await eufy.async_discover(refresh=True)
        eufy._listed_locks.begin_move(WIFI_LOCK_SN, LockAction.UNLOCK)
        moving = eufy.lock_state(WIFI_LOCK_SN)
        assert moving is not None
        assert moving.source is LockStateSource.COMMAND
        (entry,) = eufy.cache.cached_devices() or []
        assert CloudDevice.from_api(entry).cloud_params[-1].value == "4"
    finally:
        await eufy.async_close()


@pytest.mark.parametrize("refresh", ["discover", "cloud_state"])
async def test_a_station_less_locks_repeated_state_stays_kept_after_a_fetch(refresh: str) -> None:
    """A fetched list that repeats the lock's state (no new reading) still leaves it kept,
    saved with the fetch: the store holds it before the client closes."""
    lock = wifi_lock(WIFI_LOCK_SN, params=[lock_state_param("4", 1_700_000_000.0)])
    cloud = FakeCloud(devices=[lock])
    store = MemoryStore()
    eufy = build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)
    try:
        await eufy.async_discover(refresh=True)
        if refresh == "discover":
            await eufy.async_discover(refresh=True)
        else:
            await eufy.async_refresh_cloud_state()
        assert store.data is not None
        (entry,) = store.data["devices"]
        assert entry["kept_params"] == [lock_state_param("4", 1_700_000_000.0)]
    finally:
        await eufy.async_close()


ON_DEMAND_SN = "T8170P0000000000"  # a battery camera on the eufy app's on-demand list


def on_demand_station(battery: str, at: float) -> dict[str, Any]:
    """A station reached on demand whose device-list entry reports ``battery`` at ``at``."""
    battery_param = {"param_type": 1101, "param_value": battery, "update_time": at}
    return standalone_device(ON_DEMAND_SN, params=[battery_param])


@pytest.mark.parametrize("needs", ["lock", "on-demand"])
async def test_a_hanging_start_fetch_does_not_delay_a_stations_start(needs: str) -> None:
    """With a held station and a lock no station serves or a station reached on demand, the
    start fetch runs beside the held station's start (the loop's first tick): a cloud that
    does not answer delays neither the start nor the station, the cached state serves
    meanwhile, and a close during the fetch leaves no task."""
    fake = FakeStation()
    await fake.start()
    cloud = FakeCloud.for_stations(fake)
    if needs == "lock":
        cloud.devices.append(wifi_lock(WIFI_LOCK_SN, params=[lock_state_param("4", 1.0)]))
    else:
        cloud.devices.append(on_demand_station("87", 1_600_000_000.0))
    try:
        eufy = build_eufy_security(
            email=SYNTHETIC.email,
            store=warm_store(email=SYNTHETIC.email, cloud=cloud),
            cloud=cloud,
            stations={fake.serial: fake},
        )
        await eufy.async_discover()
        assert eufy.stations[fake.serial].has_cloud_copy
        fetching, never = asyncio.Event(), asyncio.Event()
        listed = eufy.cloud.async_get_devices

        async def hanging(**kwargs: Any) -> list[CloudDevice]:
            if kwargs.get("refresh"):
                fetching.set()
                await never.wait()
            return await listed(**kwargs)

        setattr(eufy.cloud, "async_get_devices", hanging)  # noqa: B010
        async with asyncio.timeout(10):
            assert await eufy.async_start(push=False) == {}
            await fetching.wait()
        assert eufy.stations[fake.serial].connected
        if needs == "on-demand":
            state = eufy.stations[ON_DEMAND_SN].state
            assert state is not None
            assert state.devices[0].battery == 87
        await eufy.async_close()
        assert [t for t in asyncio.all_tasks() if t.get_name() == "eufy-cloud-state"] == []
    finally:
        fake.stop()


@pytest.mark.parametrize("source", ["fallback", "unsent"])
async def test_a_lock_listed_from_a_list_not_fetched_whole_is_fetched_at_start(
    monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    lock = wifi_lock(WIFI_LOCK_SN, params=[lock_state_param("4", 1.0)])
    cloud = FakeCloud(devices=[lock])
    eufy = build_eufy_security(email=SYNTHETIC.email, store=MemoryStore(), cloud=cloud)
    listed = eufy.cloud.async_get_devices

    async def partial(**kwargs: Any) -> list[CloudDevice]:
        devices = await listed(**kwargs)
        eufy.cloud.device_list_source = source  # type: ignore[assignment]
        return devices

    try:
        monkeypatch.setattr(eufy.cloud, "async_get_devices", partial)
        await eufy.async_discover(refresh=True)
        monkeypatch.undo()
        cloud.calls.clear()
        await eufy.async_start(push=False)
        async with asyncio.timeout(5):
            while "devices" not in cloud.calls:
                await asyncio.sleep(0.01)
    finally:
        await eufy.async_close()


@pytest.mark.parametrize("fetch", ["discover", "refresh"])
async def test_a_locks_first_kept_state_is_in_the_store_after_the_fetch(fetch: str) -> None:
    """A lock kept for the first time (a fresh store, or a cache an older version wrote)
    is in the store once the fetch that gave its state returns, not only at the close."""
    lock = wifi_lock(WIFI_LOCK_SN, params=[lock_state_param("4", 1_700_000_000.0)])
    cloud = FakeCloud(devices=[lock])
    store = MemoryStore() if fetch == "discover" else warm_store(email=SYNTHETIC.email, cloud=cloud)
    eufy = build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)
    try:
        if fetch == "discover":
            await eufy.async_discover(refresh=True)
        else:
            await eufy.async_discover()
            await eufy.async_refresh_cloud_state()
        assert store.data is not None
        (entry,) = store.data["devices"]
        assert entry["kept_params"] == [lock_state_param("4", 1_700_000_000.0)]
    finally:
        await eufy.async_close()


OWN_LOCK_SN = "T85M0P0000000000"  # a battery lock that is its own station


async def lock_after_a_restart(
    cloud: FakeCloud, store: MemoryStore, *, fetch: bool = False
) -> tuple[LockState, float | None] | None:
    """What a new client on ``store`` reads for :data:`OWN_LOCK_SN` from the cached list, or
    (``fetch``) after the list is fetched as at start."""
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud, store=store)
        try:
            await eufy.async_discover()
            assert OWN_LOCK_SN in eufy.stations
            if fetch:
                await eufy.async_refresh_cloud_state()
            reading = eufy.lock_state(OWN_LOCK_SN)
        finally:
            await eufy.async_close()
    return None if reading is None else (reading.state, reading.observed_at)


async def test_a_lock_on_its_own_reads_its_last_reading_after_a_restart() -> None:
    """A battery lock that is its own station keeps its last reading (a push here) in the
    cached device list, as a lock no station serves does: a restart, and the list fetched at
    start while the cloud's copy is older, read it; a newer copy replaces it."""
    device = standalone_device(OWN_LOCK_SN, params=[lock_state_param("4", 1_700_000_000.0)])
    cloud = FakeCloud(devices=[device])
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    push = unlock_push(OWN_LOCK_SN, station_sn=OWN_LOCK_SN)
    assert push.event_time_ms is not None
    pushed = push.event_time_ms / 1000
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud, store=store)
        await eufy.async_discover()
        eufy._on_push(push)
        await eufy.async_close()
    assert await lock_after_a_restart(cloud, store) == (LockState.UNLOCKED, pushed)
    assert await lock_after_a_restart(cloud, store, fetch=True) == (LockState.UNLOCKED, pushed)
    device["params"] = [lock_state_param("4", pushed + 1)]
    assert await lock_after_a_restart(cloud, store, fetch=True) == (LockState.LOCKED, pushed + 1)
    assert await lock_after_a_restart(cloud, store) == (LockState.LOCKED, pushed + 1)


@pytest.mark.parametrize("sn", [OWN_LOCK_SN, WIFI_LOCK_SN], ids=["own-station", "station-less"])
async def test_a_locks_reading_is_not_kept_over_a_newer_cached_copy(sn: str) -> None:
    """A list fetched into the cache without being applied (the session probe) carries a newer
    lock state: another lock's report does not put this lock's older reading back over it."""
    other = wifi_lock("T85L0P2000000009", params=[lock_state_param("4", 1_700_000_000.0)])
    make = standalone_device if sn == OWN_LOCK_SN else wifi_lock
    device = make(sn, params=[lock_state_param("4", 1_700_000_000.0)])
    cloud = FakeCloud(devices=[device, other])
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud, store=MemoryStore())
        try:
            await eufy.async_discover(refresh=True)
            pushed_ms = int(time.time() * 1000) - 60_000
            push = unlock_push(sn, station_sn=sn if sn == OWN_LOCK_SN else None)
            eufy._on_push(replace(push, event_time_ms=pushed_ms))
            newer = lock_state_param("4", pushed_ms / 1000 + 1)
            device["params"] = [newer]
            await eufy.async_probe_cloud_session()
            eufy._on_push(unlock_push("T85L0P2000000009"))
            entries = eufy.cache.cached_devices() or []
        finally:
            await eufy.async_close()
    assert next(e for e in entries if e["device_sn"] == sn)["params"] == [newer]


@pytest.mark.parametrize("sn", [OWN_LOCK_SN, WIFI_LOCK_SN], ids=["own-station", "station-less"])
async def test_a_locks_own_report_is_kept_over_a_push_dated_ahead(sn: str) -> None:
    """A push is dated by another clock: one dated ahead of this host's does not keep the
    lock's own later report out of the cached list."""
    device = (standalone_device if sn == OWN_LOCK_SN else wifi_lock)(
        sn, params=[lock_state_param("4", 1_700_000_000.0)]
    )
    push = unlock_push(sn, station_sn=sn if sn == OWN_LOCK_SN else None)
    ahead = replace(push, event_time_ms=int(time.time() * 1000) + 60_000)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[device]), store=MemoryStore())
        try:
            await eufy.async_discover(refresh=True)
            eufy._on_push(ahead)
            states = eufy._lock_states(sn)
            assert states is not None
            states.on_report(sn, 4)
            (entry,) = eufy.cache.cached_devices() or []
        finally:
            await eufy.async_close()
    assert [p["param_value"] for p in entry["params"] if p["param_type"] == 6000] == ["4"]


async def test_a_lock_on_its_own_keeps_the_state_a_wake_read() -> None:
    """The state read from the lock itself (``async_update(wake=True)``) is kept over a restart."""
    fake = FakeStation(
        serial=OWN_LOCK_SN, receipt_len=STANDALONE_RECEIPT_LEN, params={0: {6000: "3"}}
    )
    device = standalone_device(OWN_LOCK_SN, params=[lock_state_param("4", 1_700_000_000.0)])
    cloud = FakeCloud(
        devices=[device],
        owner_ids={OWN_LOCK_SN: fake.account_id},
        cipher_keys={OWN_LOCK_SN: fake.ecc_private_key_hex},
    )
    store = MemoryStore()
    await fake.start()
    try:
        async with aiohttp.ClientSession() as http:
            eufy = account(http, cloud, store=store)
            eufy._discovery_port = fake.discovery_port
            eufy._station_hosts = {OWN_LOCK_SN: "127.0.0.1"}
            try:
                await eufy.async_discover(refresh=True)
                await eufy.stations[OWN_LOCK_SN].async_update(wake=True)
            finally:
                await eufy.async_close()
    finally:
        fake.stop()
    restarted = await lock_after_a_restart(cloud, store)
    assert restarted is not None
    assert restarted[0] is LockState.UNLOCKED


async def test_an_undated_copy_of_a_lock_on_its_own_is_not_kept_as_a_reading() -> None:
    """The device list's copy of the lock state is in the cached entry already: one without a
    time is not kept with the time it was read, so the next list's copy replaces it."""
    undated = {"param_type": 6000, "param_value": "4"}
    device = standalone_device(OWN_LOCK_SN, params=[undated])
    cloud = FakeCloud(devices=[device])
    store = MemoryStore()
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud, store=store)
        await eufy.async_discover(refresh=True)
        await eufy.async_refresh_cloud_state()
        device["params"] = [undated | {"param_value": "3"}]
        await eufy.async_probe_cloud_session()
        await eufy.async_close()
    restarted = await lock_after_a_restart(cloud, store)
    assert restarted is not None
    assert restarted[0] is LockState.UNLOCKED


async def test_a_held_lock_on_its_own_keeps_no_reading(monkeypatch: pytest.MonkeyPatch) -> None:
    """A lock whose session is held reads its state from the lock at start: the cached list
    keeps no reading of it."""
    monkeypatch.setattr(client_module, "reached_on_demand", lambda *_: False)
    device = standalone_device(OWN_LOCK_SN, params=[lock_state_param("4", 1_700_000_000.0)])
    store = MemoryStore()
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[device]), store=store)
        (station,) = await eufy.async_discover(refresh=True)
        assert not station.connects_on_demand
        eufy._on_push(unlock_push(OWN_LOCK_SN, station_sn=OWN_LOCK_SN))
        reading = eufy.lock_state(OWN_LOCK_SN)
        assert reading is not None
        assert reading.state is LockState.UNLOCKED
        await eufy.async_close()
    assert store.data is not None
    (entry,) = store.data["devices"]
    assert "kept_params" not in entry


async def test_a_lock_on_its_own_that_another_account_takes_over_loses_its_kept_state() -> None:
    """The shared account keeps the reading of a lock whose station it serves; once the
    owner's account serves the station, its next discovery drops it, also while its own
    station is still built."""
    claims = StationClaims(lambda _account: None)
    member_store = MemoryStore()

    def cloud(user_id: str) -> FakeCloud:
        device = standalone_device(OWN_LOCK_SN, params=[lock_state_param("4", 1_700_000_000.0)])
        return FakeCloud(
            devices=[device], owner_ids={OWN_LOCK_SN: SYNTHETIC.account_id}, user_id=user_id
        )

    def kept() -> object:
        assert member_store.data is not None
        (entry,) = member_store.data["devices"]
        return entry.get("kept_params")

    async with aiohttp.ClientSession() as http:
        owner = account(http, cloud(SYNTHETIC.account_id), claims=claims, store=MemoryStore())
        member = account(
            http, cloud(MEMBER_ID), email=MEMBER_EMAIL, claims=claims, store=member_store
        )
        try:
            await member.async_discover(refresh=True)
            member._on_push(unlock_push(OWN_LOCK_SN, station_sn=OWN_LOCK_SN))
            await member.async_discover(refresh=True)
            assert kept()
            await owner.async_discover(refresh=True)
            await member.async_discover(refresh=True)
            assert OWN_LOCK_SN in member.stations
            assert [d.device_sn for d in member.stations_served_elsewhere] == [OWN_LOCK_SN]
            assert kept() is None
        finally:
            await member.async_close()
            await owner.async_close()
    assert kept() is None


async def test_a_station_and_a_lock_needing_a_start_fetch_share_one() -> None:
    """A station without a cloud copy is fetched before the stations start; that fetch
    serves the lock too, and the loop's first round waits for the interval."""
    fake = FakeStation()
    await fake.start()
    cloud = FakeCloud.for_stations(fake)
    cloud.devices[0].pop("params")  # as a list cached before station entries kept them
    cloud.devices.append(wifi_lock(WIFI_LOCK_SN, params=[lock_state_param("4", 1.0)]))
    try:
        eufy = build_eufy_security(
            email=SYNTHETIC.email,
            store=warm_store(email=SYNTHETIC.email, cloud=cloud),
            cloud=cloud,
            stations={fake.serial: fake},
            cloud_state_refresh=60,
        )
        await eufy.async_discover()
        cloud.calls.clear()
        await eufy.async_start(push=False)
        await asyncio.sleep(0.2)
        assert cloud.calls.count("devices") == 1
        assert eufy.lock_state(WIFI_LOCK_SN) is not None
        await eufy.async_close()
    finally:
        fake.stop()


@pytest.mark.parametrize("lock", [False, True], ids=["station", "station-and-lock"])
async def test_an_on_demand_stations_cached_state_is_fetched_at_start(lock: bool) -> None:
    """A warm start gives a station reached on demand its cached state; with no list fetched
    in this run, the loop's first round fetches the list at start, not after the interval, and
    one fetch serves a lock no station serves too."""
    device = on_demand_station("87", 1_600_000_000.0)
    devices = [device]
    if lock:
        devices.append(wifi_lock(WIFI_LOCK_SN, params=[lock_state_param("4", 1.0)]))
    cloud = FakeCloud(devices=devices)
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=warm_store(email=SYNTHETIC.email, cloud=cloud),
        cloud=cloud,
        cloud_state_refresh=60,
    )
    try:
        await eufy.async_discover()
        station = eufy.stations[ON_DEMAND_SN]
        assert station.state is not None
        assert station.state.devices[0].battery == 87
        device["params"] = [{"param_type": 1101, "param_value": "50", "update_time": 1.6e9 + 1}]
        cloud.calls.clear()
        await eufy.async_start(push=False)
        async with asyncio.timeout(5):
            while station.state.devices[0].battery != 50:
                await asyncio.sleep(0.01)
        await asyncio.sleep(0.1)
        assert cloud.calls.count("devices") == 1
    finally:
        await eufy.async_close()


@pytest.mark.parametrize("kind", ["lock", "on-demand"])
@pytest.mark.parametrize("fetch", ["discover", "refresh", "probe"])
async def test_a_list_fetched_in_this_run_is_not_fetched_again_at_start(
    fetch: str, kind: str
) -> None:
    """A list fetched in this run (by a discovery, a cloud-state refresh or a session probe)
    needs no start fetch for a lock no station serves or a station reached on demand, also after
    a later discovery read the cached list."""
    if kind == "lock":
        device = wifi_lock(WIFI_LOCK_SN, params=[lock_state_param("4", 1.0)])
    else:
        device = on_demand_station("87", 1_600_000_000.0)
    cloud = FakeCloud(devices=[device])
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=warm_store(email=SYNTHETIC.email, cloud=cloud),
        cloud=cloud,
        cloud_state_refresh=60,
    )
    try:
        if fetch == "discover":
            await eufy.async_discover(refresh=True)
        else:
            await eufy.async_discover()
            if fetch == "refresh":
                await eufy.async_refresh_cloud_state()
            else:
                await eufy.async_probe_cloud_session()
        await eufy.async_discover()
        assert eufy.device_list_source == "cache"
        cloud.calls.clear()
        await eufy.async_start(push=False)
        await asyncio.sleep(0.1)
        assert "devices" not in cloud.calls
    finally:
        await eufy.async_close()


async def test_a_station_less_lock_of_a_fetched_list_waits_for_the_interval() -> None:
    """A lock no station serves whose state came from a list fetched now starts the loop
    without a fetch at start."""
    lock = wifi_lock(WIFI_LOCK_SN, params=[lock_state_param("4", 1_700_000_000.0)])
    cloud = FakeCloud(devices=[lock])
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=MemoryStore(), cloud=cloud, cloud_state_refresh=0.2
    )
    try:
        await eufy.async_discover(refresh=True)
        assert eufy.lock_state(WIFI_LOCK_SN) is not None
        cloud.calls.clear()
        await eufy.async_start(push=False)
        assert "devices" not in cloud.calls
        async with asyncio.timeout(5):
            while "devices" not in cloud.calls:
                await asyncio.sleep(0.05)
    finally:
        await eufy.async_close()


@pytest.mark.parametrize(
    ("devices", "include"),
    [
        pytest.param([MQTT_CHIME], None, id="mqtt-device-no-lock"),
        pytest.param([{"device_sn": VACUUM_SN, "device_type": 0}], None, id="unserved-no-lock"),
        pytest.param(
            [station_device(SHED_SN, name="Shed"), wifi_lock(SHED_LOCK_SN, station_sn=SHED_SN)],
            {OTHER_STATION_SN: Reach.LOCAL},
            id="lock-left-out",
        ),
    ],
)
async def test_a_warm_start_without_a_station_or_station_less_lock_fetches_nothing(
    devices: list[dict[str, Any]], include: dict[str, Reach] | None
) -> None:
    """Without a station and without a lock that reads its state from the device list (a
    device that is no lock, or a lock of a station the inclusion leaves out), neither the
    start nor a cloud-state refresh fetches the list."""
    cloud = FakeCloud(devices=devices)
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=warm_store(email=SYNTHETIC.email, cloud=cloud),
        cloud=cloud,
        include=include,
        cloud_state_refresh=0.05,
    )
    try:
        await eufy.async_discover()
        await eufy.async_start(push=False)
        assert await eufy.async_refresh_cloud_state() == 0
        await asyncio.sleep(0.2)
        assert "devices" not in cloud.calls
    finally:
        await eufy.async_close()


ORPHAN_LOCK_SN = "T8502P2000000007"  # paired to a station not on the list: P2P form, no path


@pytest.mark.parametrize("refresh", ["discover", "cloud_state"])
async def test_a_new_firmware_of_a_device_no_station_serves_emits_devices_changed(
    refresh: str,
) -> None:
    """A fetched list that changes the firmware of a listed device no built station serves
    emits ``DevicesChanged`` keyed by the device's own serial, once the list is applied (its
    lock control reads the new record); the first discovery and an unchanged list emit
    none, and a lock its station serves is reported by the station only."""
    mqtt_lock = wifi_lock(WIFI_LOCK_SN, main_sw_version="1.0.0.0")
    paired_lock = wifi_lock(SHARED_LOCK_SN, station_sn=SYNTHETIC.station_sn)
    orphan = {
        "device_sn": ORPHAN_LOCK_SN,
        "device_type": 52,
        "parent_sn": "T8030P9999999999",
        "device_name": "Back",
        "main_sw_version": "2.1.0.0",
        "sec_sw_version": "0.3.0.0",
    }
    cloud = FakeCloud(devices=[station_device(), camera_device(), mqtt_lock, paired_lock, orphan])
    seen: list[tuple[DevicesChanged, str | None, LockForm | None]] = []
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)

        def on_event(event: Event) -> None:
            if isinstance(event, DevicesChanged) and event.station_sn != SYNTHETIC.station_sn:
                listed = eufy.listed_devices[event.station_sn]
                seen.append((event, listed.main_sw_version, eufy.lock_control(ORPHAN_LOCK_SN).form))

        eufy.subscribe(on_event)
        await eufy.async_discover(refresh=True)
        await eufy.async_discover(refresh=True)
        assert eufy.lock_control(ORPHAN_LOCK_SN).form is LockForm.P2P_1940
        mqtt_lock["main_sw_version"] = "1.1.0.0"
        orphan["main_sw_version"] = "2.2.0.0"
        paired_lock["main_sw_version"] = "9.9.9.9"
        if refresh == "discover":
            await eufy.async_discover(refresh=True)
        else:
            await eufy.async_refresh_cloud_state()
        await eufy.async_close()
    assert seen == [
        (
            DevicesChanged(station_sn=WIFI_LOCK_SN, firmware=(WIFI_LOCK_SN,)),
            "1.1.0.0",
            LockForm.P2P_1940_HKDF,
        ),
        (
            DevicesChanged(station_sn=ORPHAN_LOCK_SN, firmware=(ORPHAN_LOCK_SN,)),
            "2.2.0.0",
            LockForm.P2P_1940_HKDF,
        ),
    ]


async def test_a_new_firmware_of_a_device_another_account_or_none_serves_emits_nothing() -> None:
    """A device another account serves, or one of a station the inclusion leaves out,
    gets no ``DevicesChanged`` for its firmware; a lock of a remote station and one served
    over MQTT do, for a main or a second firmware."""
    claims = StationClaims()
    claims.claim(
        MEMBER_EMAIL,
        [CloudDevice(device_sn=OTHER_STATION_SN, device_type=18, name="Garage")],
        [
            CloudDevice(
                device_sn=SHARED_LOCK_SN, device_type=201, name="Door", station_sn=OTHER_STATION_SN
            )
        ],
    )
    locks = [
        wifi_lock(REMOTE_LOCK_SN, station_sn=SYNTHETIC.station_sn),
        wifi_lock(SHARED_LOCK_SN, station_sn=OTHER_STATION_SN),
        wifi_lock(SHED_LOCK_SN, station_sn=SHED_SN),
        wifi_lock(WIFI_LOCK_SN),
    ]
    devices = [
        station_device(),
        station_device(OTHER_STATION_SN, name="Garage"),
        station_device(SHED_SN, name="Shed"),
        *locks,
    ]
    events: list[Event] = []
    async with aiohttp.ClientSession() as http:
        eufy = account(
            http,
            FakeCloud(devices=devices),
            claims=claims,
            stations={SYNTHETIC.station_sn: Reach.REMOTE, OTHER_STATION_SN: Reach.LOCAL},
        )
        eufy.subscribe(events.append)
        await eufy.async_discover(refresh=True)
        assert {sn: by for sn, by in served_by(eufy).items() if "T85L0" in sn} == {
            REMOTE_LOCK_SN: "mqtt",
            SHARED_LOCK_SN: "other_account",
            SHED_LOCK_SN: "none",
            WIFI_LOCK_SN: "mqtt",
        }
        for lock in locks[1:]:
            lock["main_sw_version"] = "1.1.0.0"
        locks[0]["sec_sw_version"] = "0.4.0.0"  # the second firmware counts too
        await eufy.async_discover(refresh=True)
        await eufy.async_close()
    assert [e for e in events if isinstance(e, DevicesChanged)] == [
        DevicesChanged(station_sn=REMOTE_LOCK_SN, firmware=(REMOTE_LOCK_SN,)),
        DevicesChanged(station_sn=WIFI_LOCK_SN, firmware=(WIFI_LOCK_SN,)),
    ]


@pytest.mark.parametrize("case", ["beside_a_station", "alone", "moved_to_the_station"])
async def test_a_cloud_state_refresh_reports_a_station_less_locks_new_firmware_once(
    case: str,
) -> None:
    """A cloud-state refresh whose list gives a lock no built station serves another firmware
    emits ``DevicesChanged`` keyed by the lock's serial once, after the stations' own events
    and with the new record and lock state applied; also on an account without a station.
    A lock the same list pairs to the built station is reported by the station only."""
    lock = wifi_lock(
        WIFI_LOCK_SN, main_sw_version="1.0.0.0", params=[lock_state_param("4", 1_700_000_000.0)]
    )
    camera = camera_device()
    devices = [lock] if case == "alone" else [station_device(), camera, lock]
    cloud = FakeCloud(devices=devices)
    seen: list[tuple[DevicesChanged, str | None, LockState | None]] = []
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)

        def on_event(event: Event) -> None:
            if isinstance(event, DevicesChanged):
                reading = eufy.lock_state(WIFI_LOCK_SN)
                firmware = eufy.listed_devices[WIFI_LOCK_SN].main_sw_version
                seen.append((event, firmware, None if reading is None else reading.state))

        await eufy.async_discover(refresh=True)
        eufy.subscribe(on_event)
        camera["main_sw_version"] = "9.9.9.9"
        lock["main_sw_version"] = "1.1.0.0"
        lock["params"] = [lock_state_param("3", 1_700_000_100.0)]
        if case == "moved_to_the_station":
            lock["parent_sn"] = SYNTHETIC.station_sn
        await eufy.async_refresh_cloud_state()
        await eufy.async_refresh_cloud_state()  # the same list again: nothing
        await eufy.async_close()
    station = DevicesChanged(station_sn=SYNTHETIC.station_sn, firmware=(SYNTHETIC.camera_sn,))
    own = (
        DevicesChanged(station_sn=WIFI_LOCK_SN, firmware=(WIFI_LOCK_SN,)),
        "1.1.0.0",
        LockState.UNLOCKED,
    )
    expected = {
        "beside_a_station": [(station, "1.1.0.0", LockState.LOCKED), own],
        "alone": [own],
        "moved_to_the_station": [
            (replace(station, added=(WIFI_LOCK_SN,)), "1.1.0.0", None),
        ],
    }[case]
    assert seen == expected


async def test_a_discovery_that_builds_a_locks_new_station_reports_no_firmware_of_its_own() -> None:
    """A lock listed without a station that the next discovery's list pairs to a station it
    builds (with another firmware) is that station's device from then on: the station is
    built from that list, so nothing reports the lock's firmware."""
    lock = wifi_lock(WIFI_LOCK_SN, main_sw_version="1.0.0.0")
    cloud = FakeCloud(devices=[lock])
    events: list[Event] = []
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        await eufy.async_discover(refresh=True)
        eufy.subscribe(events.append)
        cloud.devices.insert(0, station_device())
        lock |= {"parent_sn": SYNTHETIC.station_sn, "main_sw_version": "1.1.0.0"}
        await eufy.async_discover(refresh=True)
        assert eufy.station_for(WIFI_LOCK_SN) is eufy.stations[SYNTHETIC.station_sn]
        await eufy.async_close()
    assert [type(e) for e in events if isinstance(e, DevicesChanged | StationsChanged)] == [
        StationsChanged
    ]


@pytest.mark.parametrize(
    ("rtc_inputs", "reason"),
    [
        pytest.param({}, "webrtc_only", id="no-webrtc-inputs"),
        pytest.param(
            {"p2p_license": "ABCDEF", "signaling_servers": ["127.0.0.1"]},
            "rtc_unavailable",
            id="webrtc-not-opted-in",
        ),
    ],
)
async def test_a_lock_behind_a_station_left_out_unbuildable_is_served_over_mqtt(
    rtc_inputs: dict[str, Any], reason: str
) -> None:
    """An MQTT lock paired to a station the library does not build (WebRTC only, its
    WebRTC inputs missing or the WebRTC link not enabled) is served over MQTT, not skipped
    with it; so is an MQTT lock that is itself a station skipped for its link (a P2P id that
    does not parse), which stays in the skipped list."""
    devices = [
        station_device(WEBRTC_STATION_SN, name="Pro") | rtc_inputs,
        wifi_lock(WIFI_LOCK_SN, station_sn=WEBRTC_STATION_SN),
        wifi_lock(LOST_LOCK_SN, p2p_did=LONG_DID),
    ]
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=devices))
        try:
            assert await eufy.async_discover(refresh=True) == []
            unserved = served_by(eufy)
        finally:
            await eufy.async_close()
    assert [(s.device_sn_redacted, s.reason) for s in eufy.skipped_devices] == [
        (redact_serial(WEBRTC_STATION_SN), reason),
        (redact_serial(LOST_LOCK_SN), "bad_did"),
    ]
    assert unserved == {WEBRTC_STATION_SN: "none", WIFI_LOCK_SN: "mqtt", LOST_LOCK_SN: "mqtt"}


async def test_a_lock_behind_a_skipped_station_is_served_whatever_the_mapping_says() -> None:
    """A station the client skips is never among the choices, so a mapping without it does
    not leave out an MQTT lock paired to it: only a lock that is that station follows the
    selection."""
    devices = [
        station_device(WEBRTC_STATION_SN, name="Pro"),
        wifi_lock(WIFI_LOCK_SN, station_sn=WEBRTC_STATION_SN),
    ]
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=devices), stations={})
        try:
            await eufy.async_discover(refresh=True)
            unserved = served_by(eufy)
        finally:
            await eufy.async_close()
    assert [s.reason for s in eufy.skipped_devices] == ["webrtc_only"]
    assert unserved == {WEBRTC_STATION_SN: "none", WIFI_LOCK_SN: "mqtt"}


async def test_a_lock_station_included_as_remote_is_served_over_mqtt() -> None:
    """MQTT is checked before remote: an MQTT lock that is a station itself (a P2P id that
    parses) and is included as remote reads ``mqtt``."""
    devices = [wifi_lock(WIFI_LOCK_SN, p2p_did=SYNTHETIC.did)]
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=devices), stations={WIFI_LOCK_SN: Reach.REMOTE})
        try:
            assert await eufy.async_discover(refresh=True) == []
            assert set(eufy.remote_stations) == {WIFI_LOCK_SN}
            unserved = served_by(eufy)
        finally:
            await eufy.async_close()
    assert eufy.skipped_devices == ()
    assert unserved == {WIFI_LOCK_SN: "mqtt"}


async def test_the_station_choices_skip_no_device_only_mqtt_serves(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_discover(*, timeout: float, port: int, target: str) -> list[DiscoveredStation]:
        return [
            DiscoveredStation(ip=SYNTHETIC.station_ip, port=40000, did=Did.parse(SYNTHETIC.did))
        ]

    monkeypatch.setattr(discovery_module, "discover_stations", fake_discover)
    vacuum = {"device_sn": VACUUM_SN, "device_type": 0, "device_name": "Vacuum"}
    devices = [station_device(), camera_device(), wifi_lock(WIFI_LOCK_SN), vacuum, MQTT_CHIME]
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=devices))
        choices = await eufy.async_station_choices()
    assert [c.serial for c in choices] == [SYNTHETIC.station_sn]
    assert [(s.device_sn_redacted, s.reason) for s in eufy.skipped_devices] == [
        (redact_serial(VACUUM_SN), "no_did"),
        (redact_serial(CHIME_SN), "no_did"),
    ]


@pytest.mark.parametrize("email", ["", "   ", "admin"])
def test_an_address_without_an_at_is_refused_before_any_cloud_client_exists(email: str) -> None:
    def factory(*args: Any, **kwargs: Any) -> EufyCloudApi:
        raise AssertionError("no cloud client for a bad address")

    with pytest.raises(ValueError, match="not an e-mail address"):
        EufySecurity(None, email, None, store=MemoryStore(), _cloud_factory=factory)  # type: ignore[arg-type]


def test_the_cloud_options_and_install_state_reach_the_cloud_client() -> None:
    install = InstallState()
    seen: dict[str, Any] = {}

    def factory(*args: Any, **kwargs: Any) -> Any:
        seen.update(kwargs)
        return StubCloud(*args, **kwargs)

    options: dict[str, Any] = {
        "country": ["EE", "CH"],
        "timezone": "Europe/Tallinn",
        "region": "us",
        "scan_regions": True,
    }
    EufySecurity(
        no_session(),
        SYNTHETIC.email,
        None,
        store=MemoryStore(),
        install=install,
        _cloud_factory=factory,
        **options,
    )
    assert seen["install"] is install
    assert {key: seen[key] for key in options} == options


MEMBER_EMAIL = "member@example.com"
MEMBER_ID = "0000000000000000000000000000000000000042"


async def test_a_station_shared_by_two_accounts_is_served_once() -> None:
    both = {SYNTHETIC.station_sn, OTHER_STATION_SN}
    owners = dict.fromkeys(both, SYNTHETIC.account_id)
    owner_cloud = replace(two_stations(), owner_ids=owners)
    member_cloud = replace(two_stations(), owner_ids=owners, user_id=MEMBER_ID)  # a member
    rebuilds: list[str] = []
    claims = StationClaims(rebuilds.append)
    async with aiohttp.ClientSession() as http:
        member = account(http, member_cloud, email=MEMBER_EMAIL, claims=claims)
        assert {s.serial for s in await member.async_discover()} == both

        owner = account(http, owner_cloud, claims=claims)
        assert {s.serial for s in await owner.async_discover()} == both
        assert rebuilds == [MEMBER_EMAIL]  # the shared account must rebuild

        await member.async_close()
        member = account(http, member_cloud, email=MEMBER_EMAIL, claims=claims)
        assert await member.async_discover() == []
        assert {d.device_sn for d in member.stations_served_elsewhere} == both

        await owner.async_close()
        assert rebuilds == [MEMBER_EMAIL, MEMBER_EMAIL]  # its stations are free again
        assert {s.serial for s in await member.async_discover()} == both
        assert member.stations_served_elsewhere == ()
        await member.async_close()


# A standalone lock's lock-state parameter, locked.
LOCKED_COPY: dict[str, Any] = {"params": [{"param_type": 6000, "param_value": "4"}]}


def lock_cloud(owner: str, user_id: str, *locks: str) -> FakeCloud:
    """A list of station-less Wi-Fi locks ``owner`` owns, as the account ``user_id`` sees it
    (shared to it when the two differ)."""
    return FakeCloud(
        devices=[wifi_lock(sn, **LOCKED_COPY) for sn in locks],
        owner_ids=dict.fromkeys(locks, owner),
        user_id=user_id,
    )


def unlock_push(serial: str, station_sn: str | None = None) -> SecurityEvent:
    return SecurityEvent(
        source=EventSource.CLOUD,
        device_sn=serial,
        station_sn=station_sn,
        event_type=258,  # unlocked by hand
        event_time_ms=int(time.time() * 1000),
        raw={},
    )


async def assert_lock_served_elsewhere(eufy: EufySecurity, serial: str, holder: str | None) -> None:
    """``eufy`` reads ``serial`` as the lock of ``holder`` (None: of no account until its next
    discovery): no reading, no command path, a command refused naming ``holder`` (not in the
    message), and a push about it dropped."""
    assert served_by(eufy)[serial] == "other_account"
    assert eufy.lock_state(serial) is None
    assert eufy._lock_states(serial) is None  # its MQTT status reports go nowhere
    control = eufy.lock_control(serial)
    assert (control.path, control.writable) == (None, False)
    assert control.reason == "another eufy account of this process serves the lock"
    with pytest.raises(ServedByOtherAccountError, match="another eufy account") as err:
        await eufy.async_lock(serial)
    assert (err.value.account, err.value.device_sn) == (holder, serial)
    assert holder is None or holder not in str(err.value)
    seen: list[Event] = []
    unsubscribe = eufy.subscribe(seen.append)
    eufy._on_push(unlock_push(serial))
    unsubscribe()
    assert seen == []


@pytest.mark.parametrize("owner_first", [True, False], ids=["owner-first", "owner-second"])
async def test_a_station_less_lock_two_accounts_list_is_served_by_its_owners_account(
    owner_first: bool,
) -> None:
    """The owner's account serves the lock whichever discovers first; the shared account
    reads it as another account's at once (before its rebuild) and refuses its commands."""
    rebuilds: list[str] = []
    claims = StationClaims(rebuilds.append)
    owner_cloud = lock_cloud(SYNTHETIC.account_id, SYNTHETIC.account_id, WIFI_LOCK_SN)
    member_cloud = lock_cloud(SYNTHETIC.account_id, MEMBER_ID, WIFI_LOCK_SN)
    async with aiohttp.ClientSession() as http:
        owner = account(http, owner_cloud, claims=claims)
        member = account(http, member_cloud, email=MEMBER_EMAIL, claims=claims)
        first, second = (owner, member) if owner_first else (member, owner)
        try:
            await first.async_discover(refresh=True)
            assert served_by(first) == {WIFI_LOCK_SN: "mqtt"}
            await second.async_discover(refresh=True)
            assert rebuilds == ([] if owner_first else [MEMBER_EMAIL])

            assert served_by(owner) == {WIFI_LOCK_SN: "mqtt"}
            reading = owner.lock_state(WIFI_LOCK_SN)
            assert reading is not None
            assert reading.state is LockState.LOCKED
            assert owner.lock_control(WIFI_LOCK_SN).path is LockPath.MQTT
            await assert_lock_served_elsewhere(member, WIFI_LOCK_SN, owner.cache.account)
        finally:
            await member.async_close()
            await owner.async_close()


async def test_a_lock_another_account_takes_over_loses_its_kept_state() -> None:
    """The shared account keeps the lock's state while it serves it; once the owner's
    account takes the lock over, its next discovery drops that state from its cache."""
    claims = StationClaims(lambda _account: None)
    member_store = MemoryStore()
    async with aiohttp.ClientSession() as http:
        owner = account(
            http,
            lock_cloud(SYNTHETIC.account_id, SYNTHETIC.account_id, WIFI_LOCK_SN),
            claims=claims,
        )
        member = account(
            http,
            lock_cloud(SYNTHETIC.account_id, MEMBER_ID, WIFI_LOCK_SN),
            email=MEMBER_EMAIL,
            claims=claims,
            store=member_store,
        )

        def kept() -> object:
            assert member_store.data is not None
            (entry,) = member_store.data["devices"]
            return entry.get("kept_params")

        try:
            await member.async_discover(refresh=True)
            assert kept()
            await owner.async_discover(refresh=True)
            assert served_by(member) == {WIFI_LOCK_SN: "other_account"}
            await member.async_discover()
            assert kept() is None
        finally:
            await member.async_close()
            await owner.async_close()
    assert kept() is None


async def test_between_shared_accounts_the_first_to_discover_serves_a_station_less_lock() -> None:
    rebuilds: list[str] = []
    claims = StationClaims(rebuilds.append)
    async with aiohttp.ClientSession() as http:
        first = account(http, lock_cloud(OWNER_ID, MEMBER_ID, WIFI_LOCK_SN), claims=claims)
        second = account(
            http,
            lock_cloud(OWNER_ID, SYNTHETIC.account_id, WIFI_LOCK_SN),
            email=MEMBER_EMAIL,
            claims=claims,
        )
        try:
            await first.async_discover(refresh=True)
            await second.async_discover(refresh=True)
            assert served_by(first) == {WIFI_LOCK_SN: "mqtt"}
            assert rebuilds == []  # an equal account takes nothing from the first
            await assert_lock_served_elsewhere(second, WIFI_LOCK_SN, first.cache.account)
        finally:
            await second.async_close()
            await first.async_close()


@pytest.mark.parametrize("how", ["close", "unlisted"])
async def test_a_station_less_lock_moves_to_the_waiting_account_when_its_holder_lets_go(
    how: str,
) -> None:
    """The holder closes, or its list no longer names the lock: the waiting account is told
    to rebuild, reads the lock as another account's until then (no account holds it), and
    serves it from its next discovery."""
    rebuilds: list[str] = []
    claims = StationClaims(rebuilds.append)
    owner_cloud = lock_cloud(SYNTHETIC.account_id, SYNTHETIC.account_id, WIFI_LOCK_SN)
    member_cloud = lock_cloud(SYNTHETIC.account_id, MEMBER_ID, WIFI_LOCK_SN)
    async with aiohttp.ClientSession() as http:
        owner = account(http, owner_cloud, claims=claims)
        member = account(http, member_cloud, email=MEMBER_EMAIL, claims=claims)
        try:
            await owner.async_discover(refresh=True)
            await member.async_discover(refresh=True)
            assert rebuilds == []
            if how == "close":
                await owner.async_close()
                # A closed client refuses as before its first discovery, not as a loser.
                assert owner.lock_control(WIFI_LOCK_SN).path is LockPath.MQTT
                with pytest.raises(MqttAccountRequiredError):
                    await owner.async_lock(WIFI_LOCK_SN)
            else:
                owner_cloud.devices = [{"device_sn": VACUUM_SN, "device_type": 0}]
                await owner.async_discover(refresh=True)
                assert served_by(owner) == {VACUUM_SN: "none"}
            assert rebuilds == [MEMBER_EMAIL]
            await assert_lock_served_elsewhere(member, WIFI_LOCK_SN, None)

            await member.async_discover(refresh=True)
            assert served_by(member) == {WIFI_LOCK_SN: "mqtt"}
            assert member.lock_control(WIFI_LOCK_SN).path is LockPath.MQTT
            reading = member.lock_state(WIFI_LOCK_SN)
            assert reading is not None
            assert reading.state is LockState.LOCKED
        finally:
            await member.async_close()
            await owner.async_close()


async def test_a_lock_behind_a_station_another_account_serves_takes_no_command_here() -> None:
    """A Wi-Fi lock paired to a station another account serves and lists the lock with, and
    a lock that station alone serves (no MQTT), are that account's: no reading and no
    command path on this client."""
    claims = StationClaims()
    claims.claim(
        MEMBER_EMAIL,
        [CloudDevice(device_sn=OTHER_STATION_SN, device_type=18, name="Garage")],
        [
            CloudDevice(
                device_sn=SHARED_LOCK_SN, device_type=201, name="Door", station_sn=OTHER_STATION_SN
            )
        ],
    )
    station_lock = wifi_lock(
        STATION_LOCK_SN, station_sn=OTHER_STATION_SN, device_type=51, device_new_pn="T8510"
    )
    devices = [
        garage_device(),
        wifi_lock(SHARED_LOCK_SN, station_sn=OTHER_STATION_SN),
        station_lock,
    ]
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=devices), claims=claims)
        try:
            await eufy.async_discover(refresh=True)
            await assert_lock_served_elsewhere(eufy, SHARED_LOCK_SN, MEMBER_EMAIL)
            assert claims.holder(SHARED_LOCK_SN) == MEMBER_EMAIL
            await assert_lock_served_elsewhere(eufy, STATION_LOCK_SN, MEMBER_EMAIL)
            assert claims.holder(STATION_LOCK_SN) is None  # its station's claim decides
        finally:
            await eufy.async_close()


RTC_INPUTS: dict[str, Any] = {"p2p_license": "ABCDEF", "signaling_servers": ["127.0.0.1"]}


@pytest.mark.parametrize("station_first", [True, False], ids=["station-first", "lock-first"])
@pytest.mark.parametrize("variant", ["unlisted", "webrtc-skipped"])
async def test_a_lock_follows_its_station_to_the_account_that_builds_it(
    monkeypatch: pytest.MonkeyPatch, variant: str, station_first: bool
) -> None:
    """A Wi-Fi lock paired to a station one account builds, while the lock's owner account
    lists the lock but not the station (or skips it: WebRTC only, no WebRTC link), is served
    by the station's account in either discovery order. The owner account reads it as the
    other's (at once when it loses it), rebuilds when the station is released, and then
    serves it."""
    monkeypatch.setattr(client_module, "_rtc_extra_installed", lambda: True)
    rebuilds: list[str] = []
    claims = StationClaims(rebuilds.append)
    lock = wifi_lock(SHARED_LOCK_SN, station_sn=WEBRTC_STATION_SN, **LOCKED_COPY)
    station = station_device(WEBRTC_STATION_SN, name="Pro") | RTC_INPUTS
    owners = {WEBRTC_STATION_SN: OWNER_ID, SHARED_LOCK_SN: MEMBER_ID}
    station_cloud = FakeCloud(devices=[station, lock], owner_ids=owners)
    lock_cloud_ = FakeCloud(
        devices=[lock] if variant == "unlisted" else [station, lock],
        owner_ids=owners,
        user_id=MEMBER_ID,
    )
    async with aiohttp.ClientSession() as http:
        builder = account(http, station_cloud, claims=claims, rtc=True)
        member = account(http, lock_cloud_, email=MEMBER_EMAIL, claims=claims)
        try:
            if station_first:
                await builder.async_discover(refresh=True)
                await member.async_discover(refresh=True)
                assert rebuilds == []
            else:
                await member.async_discover(refresh=True)
                assert served_by(member)[SHARED_LOCK_SN] == "mqtt"
                await builder.async_discover(refresh=True)
                assert rebuilds == [MEMBER_EMAIL]  # it lost the lock: rebuild
                await assert_lock_served_elsewhere(member, SHARED_LOCK_SN, builder.cache.account)
                await member.async_discover(refresh=True)
            assert set(builder.stations) == {WEBRTC_STATION_SN}
            assert SHARED_LOCK_SN not in served_by(builder)
            assert builder.lock_control(SHARED_LOCK_SN).path is LockPath.MQTT
            await assert_lock_served_elsewhere(member, SHARED_LOCK_SN, builder.cache.account)
            if variant == "webrtc-skipped":
                assert served_by(member)[WEBRTC_STATION_SN] == "none"

            rebuilt = len(rebuilds)
            await builder.async_close()
            assert rebuilds[rebuilt:] == [MEMBER_EMAIL]
            await member.async_discover(refresh=True)
            assert served_by(member)[SHARED_LOCK_SN] == "mqtt"
            assert member.lock_control(SHARED_LOCK_SN).path is LockPath.MQTT
            reading = member.lock_state(SHARED_LOCK_SN)
            assert reading is not None
            assert reading.state is LockState.LOCKED
        finally:
            await member.async_close()
            await builder.async_close()


async def assert_lock_served_here(eufy: EufySecurity, serial: str) -> None:
    """``eufy`` serves ``serial`` over MQTT: the ``mqtt`` row, the MQTT path, a reading."""
    assert served_by(eufy)[serial] == "mqtt"
    assert eufy.lock_control(serial).path is LockPath.MQTT
    reading = eufy.lock_state(serial)
    assert reading is not None
    assert reading.state is LockState.LOCKED


@pytest.mark.parametrize("station_first", [True, False], ids=["station-first", "lock-first"])
async def test_a_lock_the_stations_account_does_not_list_is_served_by_the_lock_account(
    station_first: bool,
) -> None:
    """One account lists a station (a camera shared, not the lock paired to it), another
    lists the lock alone: the lock's account serves it in either discovery order, as the
    station's account has nothing to serve it with."""
    rebuilds: list[str] = []
    claims = StationClaims(rebuilds.append)
    lock = wifi_lock(SHARED_LOCK_SN, station_sn=OTHER_STATION_SN, **LOCKED_COPY)
    owners = {OTHER_STATION_SN: SYNTHETIC.account_id, SHARED_LOCK_SN: MEMBER_ID}
    async with aiohttp.ClientSession() as http:
        station_account = account(
            http, FakeCloud(devices=[garage_device()], owner_ids=owners), claims=claims
        )
        lock_account = account(
            http,
            FakeCloud(devices=[lock], owner_ids=owners, user_id=MEMBER_ID),
            email=MEMBER_EMAIL,
            claims=claims,
        )
        first, second = (
            (station_account, lock_account) if station_first else (lock_account, station_account)
        )
        try:
            await first.async_discover(refresh=True)
            await second.async_discover(refresh=True)
            assert rebuilds == []
            assert set(station_account.stations) == {OTHER_STATION_SN}
            assert SHARED_LOCK_SN not in station_account.listed_devices
            await assert_lock_served_here(lock_account, SHARED_LOCK_SN)
            assert claims.holder(SHARED_LOCK_SN) == lock_account.cache.account
        finally:
            await lock_account.async_close()
            await station_account.async_close()


@pytest.mark.parametrize("reach", [Reach.LOCAL, Reach.REMOTE])
async def test_a_lock_moves_to_the_stations_account_while_its_list_names_the_lock(
    reach: Reach,
) -> None:
    """The station's account starts listing the lock paired to its station: it takes the
    lock over from the lock's own account, even the owner's (a station included as remote
    serves it as its own ``mqtt`` row); it stops listing it: the lock's account is told to
    rebuild and serves it again."""
    rebuilds: list[str] = []
    claims = StationClaims(rebuilds.append)
    lock = wifi_lock(SHARED_LOCK_SN, station_sn=OTHER_STATION_SN, **LOCKED_COPY)
    owners = {OTHER_STATION_SN: OWNER_ID, SHARED_LOCK_SN: MEMBER_ID}
    station_cloud = FakeCloud(devices=[garage_device()], owner_ids=owners)
    async with aiohttp.ClientSession() as http:
        station_account = account(
            http, station_cloud, claims=claims, stations={OTHER_STATION_SN: reach}
        )
        lock_account = account(
            http,
            FakeCloud(devices=[lock], owner_ids=owners, user_id=MEMBER_ID),
            email=MEMBER_EMAIL,
            claims=claims,
        )
        try:
            await station_account.async_discover(refresh=True)
            await lock_account.async_discover(refresh=True)
            await assert_lock_served_here(lock_account, SHARED_LOCK_SN)

            station_cloud.devices = [garage_device(), lock]
            await station_account.async_discover(refresh=True)
            assert rebuilds == [MEMBER_EMAIL]  # it lost the lock: rebuild
            holder = station_account.cache.account
            await assert_lock_served_elsewhere(lock_account, SHARED_LOCK_SN, holder)
            await lock_account.async_discover(refresh=True)
            await assert_lock_served_elsewhere(lock_account, SHARED_LOCK_SN, holder)
            assert station_account.lock_control(SHARED_LOCK_SN).path is LockPath.MQTT
            if reach is Reach.REMOTE:
                assert served_by(station_account)[SHARED_LOCK_SN] == "mqtt"
            else:
                assert SHARED_LOCK_SN not in served_by(station_account)
                devices = station_account.stations[OTHER_STATION_SN].devices
                assert SHARED_LOCK_SN in {d.device_sn for d in devices}

            station_cloud.devices = [garage_device()]
            await station_account.async_discover(refresh=True)
            assert rebuilds == [MEMBER_EMAIL, MEMBER_EMAIL]
            await assert_lock_served_elsewhere(lock_account, SHARED_LOCK_SN, None)
            await lock_account.async_discover(refresh=True)
            await assert_lock_served_here(lock_account, SHARED_LOCK_SN)
            assert rebuilds == [MEMBER_EMAIL, MEMBER_EMAIL]
        finally:
            await lock_account.async_close()
            await station_account.async_close()


def waited_station_accounts(
    http: aiohttp.ClientSession, claims: StationClaims
) -> tuple[EufySecurity, FakeCloud, EufySecurity, FakeCloud]:
    """The garage's owner account listing the garage alone, and a shared account listing the
    garage and the Wi-Fi lock paired to it (the lock's owner): (holder, its cloud, waiter,
    its cloud)."""
    lock = wifi_lock(SHARED_LOCK_SN, station_sn=OTHER_STATION_SN, **LOCKED_COPY)
    owners = {OTHER_STATION_SN: SYNTHETIC.account_id, SHARED_LOCK_SN: MEMBER_ID}
    holder_cloud = FakeCloud(devices=[garage_device()], owner_ids=owners)
    waiter_cloud = FakeCloud(devices=[garage_device(), lock], owner_ids=owners, user_id=MEMBER_ID)
    holder = account(http, holder_cloud, claims=claims)
    waiter = account(http, waiter_cloud, email=MEMBER_EMAIL, claims=claims)
    return holder, holder_cloud, waiter, waiter_cloud


def assert_lock_push_delivered(eufy: EufySecurity, serial: str, station_sn: str) -> None:
    seen: list[Event] = []
    unsubscribe = eufy.subscribe(seen.append)
    eufy._on_push(unlock_push(serial, station_sn))
    unsubscribe()
    assert any(isinstance(e, SecurityEvent) and e.device_sn == serial for e in seen)


@pytest.mark.parametrize("holder_first", [True, False], ids=["holder-first", "waiter-first"])
async def test_an_account_waiting_for_a_station_serves_the_lock_its_holder_does_not_list(
    holder_first: bool,
) -> None:
    """One account lists a station and the Wi-Fi lock paired to it, another holds the station
    (it discovered first, or it is the station's owner and takes it over) and does not list
    the lock: the first serves the lock as its own ``mqtt`` row, its pushes included."""
    rebuilds: list[str] = []
    claims = StationClaims(rebuilds.append)
    async with aiohttp.ClientSession() as http:
        holder, _, waiter, waiter_cloud = waited_station_accounts(http, claims)
        try:
            if not holder_first:
                await waiter.async_discover(refresh=True)
                assert set(waiter.stations) == {OTHER_STATION_SN}
            await holder.async_discover(refresh=True)
            if not holder_first:
                assert rebuilds == [MEMBER_EMAIL]  # it lost the station: rebuild
                await waiter.async_close()
                rebuilds.clear()
                waiter = account(http, waiter_cloud, email=MEMBER_EMAIL, claims=claims)
            await waiter.async_discover(refresh=True)
            assert rebuilds == []
            assert set(holder.stations) == {OTHER_STATION_SN}
            assert not waiter.stations
            assert served_by(waiter) == {
                OTHER_STATION_SN: "other_account",
                SHARED_LOCK_SN: "mqtt",
            }
            await assert_lock_served_here(waiter, SHARED_LOCK_SN)
            assert claims.holder(SHARED_LOCK_SN) == waiter.cache.account
            assert_lock_push_delivered(waiter, SHARED_LOCK_SN, OTHER_STATION_SN)
        finally:
            await waiter.async_close()
            await holder.async_close()


@pytest.mark.parametrize("how", ["unlisted", "close"])
async def test_a_lock_served_beside_a_waited_station_follows_the_holders_list(how: str) -> None:
    """The station's holder starts listing the lock: it takes the lock over, and the waiting
    account is told to rebuild and reads it as the holder's. The holder stops listing it
    (the waiting account serves it again from its next discovery) or closes (the waiting
    account builds the station, and the lock with it)."""
    rebuilds: list[str] = []
    claims = StationClaims(rebuilds.append)
    async with aiohttp.ClientSession() as http:
        holder, holder_cloud, waiter, waiter_cloud = waited_station_accounts(http, claims)
        try:
            await holder.async_discover(refresh=True)
            await waiter.async_discover(refresh=True)
            await assert_lock_served_here(waiter, SHARED_LOCK_SN)

            holder_cloud.devices = waiter_cloud.devices
            await holder.async_discover(refresh=True)
            assert rebuilds == [MEMBER_EMAIL]  # it lost the lock: rebuild
            await assert_lock_served_elsewhere(waiter, SHARED_LOCK_SN, holder.cache.account)
            await waiter.async_discover(refresh=True)
            await assert_lock_served_elsewhere(waiter, SHARED_LOCK_SN, holder.cache.account)
            assert SHARED_LOCK_SN not in served_by(holder)

            if how == "unlisted":
                holder_cloud.devices = [garage_device()]
                await holder.async_discover(refresh=True)
                assert rebuilds == [MEMBER_EMAIL, MEMBER_EMAIL]
                await assert_lock_served_elsewhere(waiter, SHARED_LOCK_SN, None)
                await waiter.async_discover(refresh=True)
                await assert_lock_served_here(waiter, SHARED_LOCK_SN)
            else:
                await holder.async_close()
                assert rebuilds == [MEMBER_EMAIL, MEMBER_EMAIL]  # once for station and lock
                await waiter.async_discover(refresh=True)
                assert set(waiter.stations) == {OTHER_STATION_SN}
                assert SHARED_LOCK_SN not in served_by(waiter)
                assert claims.holder(SHARED_LOCK_SN) == waiter.cache.account
        finally:
            await waiter.async_close()
            await holder.async_close()


async def test_a_lock_held_with_a_lost_station_stays_with_the_station_until_the_rebuild() -> None:
    """An account holding a remote station and the lock paired to it loses both to the
    station's owner account, which lists the lock too: until its rebuild it keeps the lock
    as it keeps the station (its ``mqtt`` row, its pushes); rebuilt, it waits for both and
    reads the lock as the owner account's."""
    rebuilds: list[str] = []
    claims = StationClaims(rebuilds.append)
    lock = wifi_lock(SHARED_LOCK_SN, station_sn=OTHER_STATION_SN, **LOCKED_COPY)
    owners = {OTHER_STATION_SN: SYNTHETIC.account_id, SHARED_LOCK_SN: MEMBER_ID}
    remote = {OTHER_STATION_SN: Reach.REMOTE}
    member_cloud = FakeCloud(devices=[garage_device(), lock], owner_ids=owners, user_id=MEMBER_ID)
    async with aiohttp.ClientSession() as http:
        owner = account(
            http,
            FakeCloud(devices=[garage_device(), lock], owner_ids=owners),
            claims=claims,
            stations=remote,
        )
        member = account(http, member_cloud, email=MEMBER_EMAIL, claims=claims, stations=remote)
        try:
            await member.async_discover(refresh=True)
            assert set(member.remote_stations) == {OTHER_STATION_SN}
            await owner.async_discover(refresh=True)
            assert rebuilds == [MEMBER_EMAIL]
            assert claims.holder(SHARED_LOCK_SN) == owner.cache.account
            assert served_by(member)[SHARED_LOCK_SN] == "mqtt"
            assert_lock_push_delivered(member, SHARED_LOCK_SN, OTHER_STATION_SN)

            await member.async_close()
            member = account(http, member_cloud, email=MEMBER_EMAIL, claims=claims, stations=remote)
            await member.async_discover(refresh=True)
            assert served_by(member)[OTHER_STATION_SN] == "other_account"
            await assert_lock_served_elsewhere(member, SHARED_LOCK_SN, owner.cache.account)
        finally:
            await member.async_close()
            await owner.async_close()


async def assert_lock_left_out(eufy: EufySecurity, serial: str) -> None:
    """``eufy`` takes no part in ``serial``, a lock paired to a station its inclusion leaves
    out: no reading, no command path, a command refused with that reason, never sent over
    MQTT."""
    assert served_by(eufy)[serial] == "none"
    assert eufy.lock_state(serial) is None
    assert eufy._lock_states(serial) is None  # its MQTT status reports go nowhere
    control = eufy.lock_control(serial)
    assert (control.path, control.writable) == (None, False)
    assert control.reason == "its station is left out by the inclusion"

    async def send(*_: object, **__: object) -> LockState:
        raise AssertionError("a left-out lock's command was sent")

    eufy._mqtt_locks = cast(Any, SimpleNamespace(async_command=send))  # as after use_mqtt
    try:
        with pytest.raises(UnsupportedError, match=control.reason) as err:
            await eufy.async_lock(serial)
    finally:
        eufy._mqtt_locks = None
    assert (type(err.value), err.value.device_sn) == (UnsupportedError, serial)


async def test_a_lock_behind_a_station_the_inclusion_leaves_out_goes_to_another_account() -> None:
    """An account that leaves a station out claims nothing for the locks paired to it and
    takes no part in them (a Wi-Fi lock and a station-path lock alike, and a lock that is
    itself a station left out), so another account that lists the lock alone serves it."""
    claims = StationClaims()
    lock = wifi_lock(SHARED_LOCK_SN, station_sn=OTHER_STATION_SN, **LOCKED_COPY)
    station_lock = wifi_lock(
        STATION_LOCK_SN, station_sn=OTHER_STATION_SN, device_type=51, device_new_pn="T8510"
    )
    lock_station = wifi_lock(WIFI_LOCK_SN, p2p_did=SYNTHETIC.did, **LOCKED_COPY)
    owners = {OTHER_STATION_SN: OWNER_ID, SHARED_LOCK_SN: OWNER_ID}
    async with aiohttp.ClientSession() as http:
        leaving = account(
            http,
            FakeCloud(
                devices=[garage_device(), lock, station_lock, lock_station], owner_ids=owners
            ),
            claims=claims,
            stations={},
        )
        serving = account(
            http,
            FakeCloud(devices=[lock], owner_ids=owners, user_id=MEMBER_ID),
            email=MEMBER_EMAIL,
            claims=claims,
        )
        try:
            await leaving.async_discover(refresh=True)
            assert served_by(leaving) == {
                OTHER_STATION_SN: "none",
                SHARED_LOCK_SN: "none",
                STATION_LOCK_SN: "none",
                WIFI_LOCK_SN: "none",
            }
            for serial in (SHARED_LOCK_SN, STATION_LOCK_SN, WIFI_LOCK_SN):
                await assert_lock_left_out(leaving, serial)
            await serving.async_discover(refresh=True)
            assert served_by(serving) == {SHARED_LOCK_SN: "mqtt"}
            assert claims.holder(SHARED_LOCK_SN) == serving.cache.account
            assert serving.lock_state(SHARED_LOCK_SN) is not None  # the copy's locked state
            await assert_lock_left_out(leaving, SHARED_LOCK_SN)
        finally:
            await serving.async_close()
            await leaving.async_close()


async def test_a_lock_that_turns_into_a_station_keeps_its_accounts_claim() -> None:
    """A lock listed with a P2P id at the next discovery is claimed as a station by the
    account that held it as a lock: another account then finds it served, waits for it
    through the holder's later discoveries and is told when the holder closes."""
    rebuilds: list[str] = []
    claims = StationClaims(rebuilds.append)
    remote = {WIFI_LOCK_SN: Reach.REMOTE}
    holder_cloud = lock_cloud(SYNTHETIC.account_id, SYNTHETIC.account_id, WIFI_LOCK_SN)
    async with aiohttp.ClientSession() as http:
        holder = account(http, holder_cloud, claims=claims, stations=remote)
        other = account(
            http,
            FakeCloud(
                devices=[wifi_lock(WIFI_LOCK_SN, p2p_did=SYNTHETIC.did)],
                owner_ids={WIFI_LOCK_SN: SYNTHETIC.account_id},
                user_id=MEMBER_ID,
            ),
            email=MEMBER_EMAIL,
            claims=claims,
            stations=remote,
        )
        try:
            await holder.async_discover(refresh=True)
            assert claims.holder(WIFI_LOCK_SN) == holder.cache.account
            holder_cloud.devices = [wifi_lock(WIFI_LOCK_SN, p2p_did=SYNTHETIC.did)]
            await holder.async_discover(refresh=True)
            assert set(holder.remote_stations) == {WIFI_LOCK_SN}
            assert claims.holder(WIFI_LOCK_SN) == holder.cache.account

            await other.async_discover(refresh=True)
            assert [d.device_sn for d in other.stations_served_elsewhere] == [WIFI_LOCK_SN]
            assert not other.remote_stations
            await holder.async_discover(refresh=True)
            assert claims.holder(WIFI_LOCK_SN) == holder.cache.account
            assert rebuilds == []
            await holder.async_close()
            assert rebuilds == [MEMBER_EMAIL]
        finally:
            await other.async_close()
            await holder.async_close()


async def test_a_lock_that_is_a_station_goes_to_its_owners_account_like_a_station() -> None:
    """A lock with a P2P id is claimed as a station only: its owner's account takes it from
    the shared account that claimed it first."""
    rebuilds: list[str] = []
    claims = StationClaims(rebuilds.append)
    remote = {WIFI_LOCK_SN: Reach.REMOTE}
    devices = [wifi_lock(WIFI_LOCK_SN, p2p_did=SYNTHETIC.did)]
    owners = {WIFI_LOCK_SN: SYNTHETIC.account_id}
    async with aiohttp.ClientSession() as http:
        member = account(
            http,
            FakeCloud(devices=devices, owner_ids=owners, user_id=MEMBER_ID),
            email=MEMBER_EMAIL,
            claims=claims,
            stations=remote,
        )
        owner = account(
            http, FakeCloud(devices=devices, owner_ids=owners), claims=claims, stations=remote
        )
        try:
            await member.async_discover(refresh=True)
            assert set(member.remote_stations) == {WIFI_LOCK_SN}
            await owner.async_discover(refresh=True)
            assert set(owner.remote_stations) == {WIFI_LOCK_SN}
            assert claims.holder(WIFI_LOCK_SN) == owner.cache.account
            assert rebuilds == [MEMBER_EMAIL]
        finally:
            await owner.async_close()
            await member.async_close()


@pytest.mark.parametrize("skipping_first", [True, False], ids=["skipping-first", "building-first"])
async def test_a_lock_station_one_account_skips_is_built_by_another(
    monkeypatch: pytest.MonkeyPatch, skipping_first: bool
) -> None:
    """An MQTT lock that is a station the eufy app reaches only over WebRTC is claimed by itself
    as a lock by an account without the WebRTC link; an account with the link builds the
    station, whose claim wins the serial whichever discovers first, also against the lock's
    owner. The skipping account then reads it as served by the other account until that one
    closes, and serves it over MQTT from its next discovery."""
    monkeypatch.setattr(
        client_module,
        "app_webrtc_only",
        lambda device: device.serial == WIFI_LOCK_SN or app_webrtc_only(device),
    )
    monkeypatch.setattr(client_module, "_rtc_extra_installed", lambda: True)
    rebuilds: list[str] = []
    claims = StationClaims(rebuilds.append)
    lock_station = wifi_lock(WIFI_LOCK_SN, p2p_did=SYNTHETIC.did, **RTC_INPUTS)
    remote = {WIFI_LOCK_SN: Reach.REMOTE}
    owners = {WIFI_LOCK_SN: SYNTHETIC.account_id}  # the skipping account owns it
    async with aiohttp.ClientSession() as http:
        skipping = account(
            http,
            FakeCloud(devices=[lock_station], owner_ids=owners),
            claims=claims,
            stations=remote,
        )
        building = account(
            http,
            FakeCloud(devices=[lock_station], owner_ids=owners, user_id=MEMBER_ID),
            email=MEMBER_EMAIL,
            claims=claims,
            stations=remote,
            rtc=True,
        )
        try:
            for eufy in (skipping, building) if skipping_first else (building, skipping):
                await eufy.async_discover(refresh=True)
            assert [s.reason for s in skipping.skipped_devices] == ["rtc_unavailable"]
            assert set(building.remote_stations) == {WIFI_LOCK_SN}
            assert building.stations_served_elsewhere == ()
            assert claims.holder(WIFI_LOCK_SN) == building.cache.account
            assert rebuilds == ([skipping.cache.account] if skipping_first else [])
            assert served_by(skipping) == {WIFI_LOCK_SN: "other_account"}
            with pytest.raises(ServedByOtherAccountError):
                await skipping.async_lock(WIFI_LOCK_SN)
            await skipping.async_discover(refresh=True)  # its rebuild: it waits
            assert claims.holder(WIFI_LOCK_SN) == building.cache.account

            await building.async_close()
            assert rebuilds[-1] == skipping.cache.account
            await skipping.async_discover(refresh=True)
            assert claims.holder(WIFI_LOCK_SN) == skipping.cache.account
            assert served_by(skipping) == {WIFI_LOCK_SN: "mqtt"}
        finally:
            await building.async_close()
            await skipping.async_close()


@pytest.mark.parametrize("skipping_first", [True, False], ids=["skipping-first", "building-first"])
async def test_a_lock_station_a_guest_builds_is_locked_by_the_owner_that_skips_it(
    monkeypatch: pytest.MonkeyPatch, skipping_first: bool
) -> None:
    """An owner account that skips its lock station serves the lock over MQTT although a
    guest account builds the station: the guest could not lock it."""
    monkeypatch.setattr(
        client_module,
        "app_webrtc_only",
        lambda device: device.serial == WIFI_LOCK_SN or app_webrtc_only(device),
    )
    monkeypatch.setattr(client_module, "_rtc_extra_installed", lambda: True)
    claims = StationClaims()
    remote = {WIFI_LOCK_SN: Reach.REMOTE}
    owner_entry = wifi_lock(WIFI_LOCK_SN, p2p_did=SYNTHETIC.did, **RTC_INPUTS)
    guest_entry = owner_entry | {
        "member": {
            "admin_user_id": SYNTHETIC.account_id,
            "member_type": 0,
            "member_user_id": MEMBER_ID,
        }
    }
    async with aiohttp.ClientSession() as http:
        skipping = account(http, FakeCloud(devices=[owner_entry]), claims=claims, stations=remote)
        building = account(
            http,
            FakeCloud(devices=[guest_entry], user_id=MEMBER_ID),
            email=MEMBER_EMAIL,
            claims=claims,
            stations=remote,
            rtc=True,
        )
        try:
            for eufy in (skipping, building) if skipping_first else (building, skipping):
                await eufy.async_discover(refresh=True)
            await building.async_discover(refresh=True)  # it waits
            assert claims.holder(WIFI_LOCK_SN) == skipping.cache.account
            assert served_by(skipping) == {WIFI_LOCK_SN: "mqtt"}
            assert skipping.lock_control(WIFI_LOCK_SN).writable
            if skipping_first:  # a client that lost a built station keeps it until rebuilt
                assert building.remote_stations == {}
                assert served_by(building) == {WIFI_LOCK_SN: "other_account"}
                with pytest.raises(ServedByOtherAccountError):
                    await building.async_lock(WIFI_LOCK_SN)
        finally:
            await building.async_close()
            await skipping.async_close()


async def test_credentials_come_from_the_owner() -> None:
    key = "ab" * 32
    cloud = FakeCloud(
        owner_ids={SYNTHETIC.station_sn: OWNER_ID}, cipher_keys={SYNTHETIC.station_sn: key}
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)  # both are cached
        await eufy.async_login()
        await eufy.async_discover()
        provider = eufy.stations[SYNTHETIC.station_sn].session._p2p._credentials
        creds = await provider(refresh=True, cipher_id=None)
    assert creds.account_id == OWNER_ID
    assert creds.ecc_private_key == key
    assert cloud.calls == [
        "things",
        "owner:T8030***2345",
        "houses",
        "cipher:T8030***2345",
    ]  # both re-read


def _arming(source: EventSource, mode: int, at_ms: int) -> SecurityEvent:
    return SecurityEvent(
        source=source,
        station_sn=SYNTHETIC.station_sn,
        msg_type=9,
        guard_mode=mode,
        event_time_ms=at_ms,
    )


async def test_guard_mode_from_both_channels_is_ordered_and_changes_once() -> None:
    events: list[Event] = []
    cloud = two_stations()
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    now_ms = int(time.time() * 1000)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud, store=store)
        eufy.subscribe(events.append)
        await eufy.async_login()
        await eufy.async_discover()
        await eufy.async_start(p2p=False)
        push = StubPush.instances[0]
        assert push.started
        station_bus = eufy.stations[SYNTHETIC.station_sn].session._bus
        station_bus.emit(
            GuardModeChanged(
                station_sn=SYNTHETIC.station_sn,
                mode=GuardMode.HOME,
                active_mode=GuardMode.HOME,
                source=EventSource.P2P,
            )
        )  # a 0x047F report
        push.callback(_arming(EventSource.CLOUD, 0, now_ms - 60_000))  # an earlier change, late
        push.callback(_arming(EventSource.CLOUD, 1, now_ms - 5_000))  # the reported change
        p2p_ms = now_ms - 2_300
        station_bus.emit(_arming(EventSource.P2P, 0, p2p_ms))  # a P2P arming push
        push.callback(_arming(EventSource.CLOUD, 0, p2p_ms // 1000 * 1000))  # its cloud copy
        await eufy.async_close()
    assert push.stopped
    changes = [(e.mode, e.source, e.origin) for e in events if isinstance(e, GuardModeChanged)]
    assert changes == [
        (GuardMode.HOME, EventSource.P2P, GuardModeOrigin.REPORT),
        (GuardMode.AWAY, EventSource.P2P, GuardModeOrigin.PUSH),  # the P2P arming push
    ]
    armings = [(e.source, e.guard_mode) for e in events if isinstance(e, SecurityEvent)]
    assert armings == [(EventSource.CLOUD, 1), (EventSource.P2P, 0), (EventSource.CLOUD, 0)]
    assert store.data is not None
    assert store.data["push"]["guard_event_ms"] == {SYNTHETIC.station_sn: p2p_ms}


async def test_a_report_moving_back_after_a_pushed_change_is_delivered() -> None:
    events: list[Event] = []
    now_ms = int(time.time() * 1000)
    async with aiohttp.ClientSession() as http:
        eufy = account(http)
        eufy.subscribe(events.append)
        await eufy.async_login()
        await eufy.async_discover()
        await eufy.async_start(p2p=False)
        session = eufy.stations[SYNTHETIC.station_sn].session
        session._note_mode_report(GuardMode.AWAY)  # a 0x047F report
        StubPush.instances[0].callback(_arming(EventSource.CLOUD, 1, now_ms - 5_000))  # the app
        assert session.guard_mode == GuardMode.HOME
        session._note_mode_report(GuardMode.AWAY)  # the station reports it moved back
        await eufy.async_close()
    changes = [(e.mode, e.source, e.origin) for e in events if isinstance(e, GuardModeChanged)]
    assert changes == [
        (GuardMode.AWAY, EventSource.P2P, GuardModeOrigin.REPORT),
        (GuardMode.HOME, EventSource.CLOUD, GuardModeOrigin.PUSH),
        (GuardMode.AWAY, EventSource.P2P, GuardModeOrigin.REPORT),
    ]


@contextlib.asynccontextmanager
async def _held_station(
    monkeypatch: pytest.MonkeyPatch, **fields: Any
) -> AsyncIterator[tuple[EufySecurity, FakeStation, list[Event]]]:
    """A client holding a session to a fake HomeBase (Home in force), and its events."""
    monkeypatch.setattr(session_module, "UNSOLICITED_REPROBE_DELAY", 0.1)
    fake = FakeStation(**fields)
    _set_mode(fake, GuardMode.HOME)
    await fake.start()
    cloud = FakeCloud.for_stations(fake)
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=warm_store(email=SYNTHETIC.email, cloud=cloud),
        cloud=cloud,
        stations={fake.serial: fake},
    )
    events: list[Event] = []
    eufy.subscribe(events.append)
    try:
        await eufy.async_discover()
        yield eufy, fake, events
    finally:
        await eufy.async_close()
        fake.stop()


def _set_mode(fake: FakeStation, mode: GuardMode, active: GuardMode | None = None) -> None:
    """The modes the fake's next dump names."""
    fake.params[255] |= {1224: str(int(mode)), 1151: str(int(active or mode))}


def _guard_events(events: list[Event]) -> list[Event]:
    kinds = (SecurityEvent, GuardModeChanged, AlarmChanged)
    return [event for event in events if isinstance(event, kinds)]


@pytest.mark.parametrize(
    ("reported", "pushed"),
    [(GuardMode.DISARMED, GuardMode.AWAY), (GuardMode.AWAY, GuardMode.DISARMED)],
)
async def test_an_older_push_does_not_replace_the_stations_own_report(
    monkeypatch: pytest.MonkeyPatch, reported: GuardMode, pushed: GuardMode
) -> None:
    """A late push of another mode changes nothing and ends no alarm; the station is asked
    once, and its answer, the same mode, is no news."""
    async with _held_station(monkeypatch) as (eufy, fake, events):
        await eufy.async_start(push=False)
        station = eufy.stations[fake.serial]
        _set_mode(fake, reported)
        fake.send_alarm_mode(reported)
        await wait_for(lambda: station.session.guard_mode == reported)
        station.session._bus.emit(
            AlarmChanged(station_sn=fake.serial, alarming=True, source=EventSource.P2P)
        )
        events.clear()
        reads = fake.param_queries
        eufy._on_push(_arming(EventSource.CLOUD, pushed, int(time.time() * 1000) - 5_000))
        assert station.session.guard_mode == reported
        await wait_for(lambda: fake.param_queries == reads + 1)
        await wait_for(lambda: not station.session._probing)
        assert station.state is not None
        assert station.state.guard_mode == reported
        assert station.alarming
    assert _guard_events(events) == []


async def test_a_change_only_an_early_dated_push_announced_shows_with_the_cued_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The station's clock runs behind and it did not report the change itself."""
    async with _held_station(monkeypatch) as (eufy, fake, events):
        await eufy.async_start(push=False)
        events.clear()
        _set_mode(fake, GuardMode.DISARMED)
        now_ms = int(time.time() * 1000)
        eufy._on_push(_arming(EventSource.CLOUD, GuardMode.DISARMED, now_ms - 5_000))
        assert _guard_events(events) == []
        await wait_for(lambda: bool(_guard_events(events)))
    changes = [(e.mode, e.origin) for e in events if isinstance(e, GuardModeChanged)]
    assert changes == [(GuardMode.DISARMED, GuardModeOrigin.REPORT)]


async def test_the_station_is_asked_about_a_stale_push_of_another_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Dated before the slack: dropped as ever, but its clock may be that far behind."""
    async with _held_station(monkeypatch) as (eufy, fake, events):
        await eufy.async_start(push=False)
        events.clear()
        reads = fake.param_queries
        now_ms = int(time.time() * 1000)
        eufy._on_push(_arming(EventSource.CLOUD, GuardMode.AWAY, now_ms - 60_000))
        await wait_for(lambda: fake.param_queries == reads + 1)
    assert _guard_events(events) == []


async def test_a_push_redelivered_while_the_station_starts_is_held_against_its_report(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with _held_station(monkeypatch) as (eufy, fake, events):

        def redeliver(event: Event) -> None:
            if isinstance(event, GuardModeChanged) and event.origin is GuardModeOrigin.REPORT:
                now_ms = int(time.time() * 1000)
                eufy._on_push(_arming(EventSource.CLOUD, GuardMode.AWAY, now_ms - 5_000))

        eufy.subscribe(redeliver)
        await eufy.async_start(push=False)
        changes = [(e.mode, e.origin) for e in events if isinstance(e, GuardModeChanged)]
        assert changes == [(GuardMode.HOME, GuardModeOrigin.REPORT)]
        await wait_for(lambda: fake.param_queries == 2)  # the supervisor serves the cue


async def test_an_early_dated_push_is_taken_while_the_station_is_down(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The push may be the only word of the change."""
    async with _held_station(monkeypatch) as (eufy, fake, events):
        await eufy.async_start(push=False)
        eufy.stations[fake.serial].session._teardown("test", cause=DisconnectCause.LINK_SILENT)
        events.clear()
        now_ms = int(time.time() * 1000)
        eufy._on_push(_arming(EventSource.CLOUD, GuardMode.DISARMED, now_ms - 5_000))
        changes = [(e.mode, e.origin) for e in events if isinstance(e, GuardModeChanged)]
    assert changes == [(GuardMode.DISARMED, GuardModeOrigin.PUSH)]


async def test_an_early_dated_push_of_a_station_no_longer_built_is_delivered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with _held_station(monkeypatch) as (eufy, fake, events):
        await eufy.async_start(push=False)
        events.clear()
        station = eufy.stations.pop(fake.serial)
        now_ms = int(time.time() * 1000)
        eufy._on_push(_arming(EventSource.CLOUD, GuardMode.AWAY, now_ms - 5_000))
        eufy.stations[fake.serial] = station  # closed with the client
        delivered = _guard_events(events)
    assert [type(event) for event in delivered] == [SecurityEvent, GuardModeChanged]


async def test_a_push_dated_before_the_device_list_copy_was_read_is_taken(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The copy can be older than the push, unlike the station's own report."""
    async with _held_station(monkeypatch) as (eufy, fake, events):
        await eufy.async_start(push=False)
        await asyncio.sleep(0.01)
        pushed_ms = int(time.time() * 1000)
        await asyncio.sleep(0.01)
        copy = GuardModeChanged(
            station_sn=fake.serial,
            mode=GuardMode.AWAY,
            active_mode=GuardMode.AWAY,
            source=EventSource.CLOUD,
        )
        eufy.stations[fake.serial].session._bus.emit(copy)
        events.clear()
        eufy._on_push(_arming(EventSource.CLOUD, GuardMode.DISARMED, pushed_ms))
        assert eufy.stations[fake.serial].session._reprobe_at is None  # nothing to ask
        changes = [(e.mode, e.origin) for e in events if isinstance(e, GuardModeChanged)]
    assert changes == [(GuardMode.DISARMED, GuardModeOrigin.PUSH)]


@pytest.mark.parametrize(
    ("before", "report", "push", "after"),
    [
        (  # leaving the schedule for a mode
            (GuardMode.SCHEDULE, GuardMode.HOME),
            GuardMode.AWAY,
            (GuardMode.AWAY, GuardMode.AWAY),
            (GuardMode.AWAY, GuardMode.AWAY),
        ),
        (  # selecting the schedule in a slot of another mode
            (GuardMode.HOME, GuardMode.HOME),
            GuardMode.AWAY,
            (GuardMode.SCHEDULE, GuardMode.AWAY),
            (GuardMode.SCHEDULE, GuardMode.AWAY),
        ),
        (  # the same pair: who changed it, and no second change
            (GuardMode.HOME, GuardMode.HOME),
            GuardMode.AWAY,
            (GuardMode.AWAY, GuardMode.AWAY),
            None,
        ),
    ],
)
async def test_the_push_of_the_reported_change_still_names_the_selection_and_who(
    monkeypatch: pytest.MonkeyPatch,
    before: tuple[GuardMode, GuardMode],
    report: GuardMode,
    push: tuple[GuardMode, GuardMode],
    after: tuple[GuardMode, GuardMode] | None,
) -> None:
    async with _held_station(monkeypatch) as (eufy, fake, events):
        _set_mode(fake, *before)
        await eufy.async_start(push=False)
        fake.send_alarm_mode(report)
        session = eufy.stations[fake.serial].session
        await wait_for(lambda: session.active_mode == report)
        events.clear()
        event = _arming(EventSource.CLOUD, push[0], int(time.time() * 1000) - 1_000)
        eufy._on_push(replace(event, mode=push[1], arming_user=1))
        delivered = _guard_events(events)
    assert [e.arming_source for e in delivered if isinstance(e, SecurityEvent)] == [
        ArmingSource.KEYPAD
    ]
    changes = [(e.mode, e.active_mode) for e in delivered if isinstance(e, GuardModeChanged)]
    assert changes == ([] if after is None else [after])


async def test_an_own_arm_to_schedule_does_not_keep_out_the_slots_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Its result names only the selection: the push of that arm, dated in the second before
    the result, is the first word of the mode in force."""
    async with _held_station(monkeypatch, mode_reports=False, schedule_mode=0) as held:
        eufy, fake, events = held
        fake.guard_mode = int(GuardMode.HOME)
        await eufy.async_start(push=False)
        sent_ms = int(time.time() * 1000)
        await asyncio.sleep(0.01)
        await eufy.stations[fake.serial].session.async_set_guard_mode(GuardMode.SCHEDULE)
        events.clear()
        event = _arming(EventSource.CLOUD, GuardMode.SCHEDULE, sent_ms)
        eufy._on_push(replace(event, mode=int(GuardMode.AWAY)))
        delivered = _guard_events(events)
    assert [type(event) for event in delivered] == [SecurityEvent, GuardModeChanged]
    changes = [(e.mode, e.active_mode) for e in delivered if isinstance(e, GuardModeChanged)]
    assert changes == [(GuardMode.SCHEDULE, GuardMode.AWAY)]


async def test_a_schedule_boundary_on_both_channels_is_one_change() -> None:
    # Each boundary arrives on both channels; with both modes one guard mode, it is one
    # change, not two.
    events: list[Event] = []
    now_ms = int(time.time() * 1000)
    async with aiohttp.ClientSession() as http:
        eufy = account(http)
        eufy.subscribe(events.append)
        await eufy.async_login()
        await eufy.async_discover()
        await eufy.async_start(p2p=False)
        session = eufy.stations[SYNTHETIC.station_sn].session
        session._param_state.set_modes(GuardMode.SCHEDULE, GuardMode.HOME)  # a parameter dump
        push = StubPush.instances[0]
        for offset, slot in enumerate((GuardMode.AWAY, GuardMode.HOME, GuardMode.DISARMED)):
            session._note_mode_report(slot)  # the boundary's 0x047F
            boundary = replace(
                _arming(EventSource.CLOUD, GuardMode.SCHEDULE, now_ms - 3_000 + offset),
                mode=slot,
                arming_user=0,
                user_name="Eufy Security",
            )
            push.callback(boundary)  # its cloud push, about a second later
        await eufy.async_close()
    changes = [(e.mode, e.active_mode) for e in events if isinstance(e, GuardModeChanged)]
    assert changes == [
        (GuardMode.SCHEDULE, GuardMode.HOME),
        (GuardMode.SCHEDULE, GuardMode.AWAY),
        (GuardMode.SCHEDULE, GuardMode.HOME),
        (GuardMode.SCHEDULE, GuardMode.DISARMED),
    ]


async def test_an_alarm_is_one_start_and_one_end_across_channels() -> None:
    events: list[Event] = []
    now_ms = int(time.time() * 1000)
    station_sn = SYNTHETIC.station_sn

    def alarm(alarming: bool) -> AlarmChanged:
        return AlarmChanged(station_sn=station_sn, alarming=alarming, source=EventSource.P2P)

    def alarm_push(alarm_type: int, at_ms: int) -> SecurityEvent:
        return SecurityEvent(
            source=EventSource.CLOUD,
            station_sn=station_sn,
            msg_type=10,
            alarm_type=alarm_type,
            event_time_ms=at_ms,
        )

    states: list[bool] = []  # the station's alarming at each AlarmChanged

    async with aiohttp.ClientSession() as http:
        eufy = account(http)
        eufy.subscribe(events.append)
        await eufy.async_login()
        await eufy.async_discover()
        await eufy.async_start(p2p=False)
        station = eufy.stations[station_sn]
        eufy.subscribe(
            lambda e: states.append(station.alarming) if isinstance(e, AlarmChanged) else None
        )
        bus = station.session._bus
        push = StubPush.instances[0]
        bus.emit(alarm(True))  # the tone frame
        push.callback(alarm_push(3, now_ms - 50))  # the cloud's copies
        push.callback(alarm_push(25, now_ms - 40))
        bus.emit(alarm(False))  # the tone ended
        push.callback(alarm_push(16, now_ms))  # the app's stop, already known
        push.callback(alarm_push(3, now_ms + 60_000))  # a new alarm, cloud only
        push.callback(_arming(EventSource.CLOUD, GuardMode.DISARMED, now_ms + 61_000))  # a disarm
        await eufy.async_close()
    lifecycle = [(e.alarming, e.source) for e in events if isinstance(e, AlarmChanged)]
    assert lifecycle == [
        (True, EventSource.P2P),
        (False, EventSource.P2P),
        (True, EventSource.CLOUD),
        (False, EventSource.CLOUD),
    ]
    assert states == [alarming for alarming, _ in lifecycle]
    assert not station.alarming
    cloud_start = [e for e in events if isinstance(e, AlarmChanged)][2]
    assert cloud_start.event_time == datetime.fromtimestamp((now_ms + 60_000) / 1000, UTC)
    assert station.last_alarm is not None
    assert station.last_alarm.at.tzinfo is UTC  # the disarm that ended it, as last seen
    assert sum(isinstance(e, SecurityEvent) and e.msg_type == 10 for e in events) == 4


async def test_guard_mode_stamps_outlive_the_client() -> None:
    cloud = two_stations()
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    now_ms = int(time.time() * 1000)
    delivered: list[int] = []
    for at_ms in (now_ms - 10_000, now_ms - 20_000):  # the second is a redelivered older push
        events: list[Event] = []
        async with aiohttp.ClientSession() as http:
            eufy = account(http, cloud, store=store)
            eufy.subscribe(events.append)
            await eufy.async_login()
            await eufy.async_start(p2p=False)
            StubPush.instances[-1].callback(_arming(EventSource.CLOUD, 1, at_ms))
            await eufy.async_close()
        delivered.append(sum(isinstance(e, GuardModeChanged) for e in events))
    assert delivered == [1, 0]


@pytest.mark.parametrize(
    "failure",
    [CommunicationError("no route to the push service"), RuntimeError("GCM registration failed")],
)
async def test_failed_push_start_does_not_block_local_sessions(
    monkeypatch: pytest.MonkeyPatch, failure: Exception
) -> None:
    class BrokenPush(StubPush):
        async def async_start(self) -> None:
            raise failure

    monkeypatch.setattr(fcm_module, "PushListener", BrokenPush)
    started: list[str] = []

    async with aiohttp.ClientSession() as http:
        eufy = account(http)
        await eufy.async_login()
        await eufy.async_discover()
        for station in eufy.stations.values():

            async def fake_start(sn: str = station.serial) -> None:
                started.append(sn)

            monkeypatch.setattr(station, "async_start", fake_start)
        await eufy.async_start()
        await eufy.async_close()
    assert sorted(started) == sorted([SYNTHETIC.station_sn, OTHER_STATION_SN])
    assert StubPush.instances[0].stopped


async def test_start_returns_each_first_start_error_and_the_session_reports_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_module, "DISCOVERY_ATTEMPTS", 1)
    monkeypatch.setattr(session_module, "DISCOVERY_TIMEOUT", 0.3)
    fake = FakeStation()
    await fake.start()
    fake.stop()  # nothing answers on its port
    cloud = FakeCloud.for_stations(fake, FakeStation(serial=OTHER_STATION_SN))
    events: list[Event] = []
    hosts = {SYNTHETIC.station_sn: "127.0.0.1", OTHER_STATION_SN: "127.0.0.1"}
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud, station_hosts=hosts, _discovery_port=fake.discovery_port)
        await eufy.async_login()
        await eufy.async_discover()
        eufy.subscribe(events.append)
        errors = await eufy.async_start(push=False)
        await eufy.async_close()
    assert {sn: type(err) for sn, err in errors.items()} == {
        SYNTHETIC.station_sn: StationUnreachableError,
        OTHER_STATION_SN: StationUnreachableError,
    }
    changes = [e for e in events if isinstance(e, ConnectionChanged)]
    assert sorted((e.station_sn, e.connected, e.cause) for e in changes) == [
        (SYNTHETIC.station_sn, False, DisconnectCause.UNREACHABLE),
        (OTHER_STATION_SN, False, DisconnectCause.UNREACHABLE),
    ]
    assert all(e.error is errors[e.station_sn] for e in changes)


@dataclass
class KeyRig:
    """One fake station behind a stub cloud whose key the station accepts only when ``good``.

    ``fetches`` counts forced cipher fetches that returned a key; ``error`` is raised by a
    forced fetch instead. Shared by every client built in a test (a restart included).
    The session cache runs on ``now``, a fake clock.
    """

    fake: FakeStation
    good: bool = False
    fetches: int = 0
    error: CloudError | None = None
    now: float = 1_800_000_000.0
    wrong_key: str = field(default_factory=lambda: FakeStation().ecc_private_key_hex)

    def cloud(self) -> type[StubCloud]:
        rig = self

        class RigCloud(StubCloud):
            async def async_get_station_owner_id(
                self, station_sn: str, *, refresh: bool = False
            ) -> str:
                if refresh:
                    self.cache.note_refresh("owner")  # the device list was re-read
                return SYNTHETIC.account_id

            async def async_get_cipher_keys(
                self, station_sn: str, cipher_id: int = 40, *, refresh: bool = False
            ) -> CipherKeys:
                if refresh:
                    if rig.error is not None:
                        raise rig.error
                    rig.fetches += 1
                return CipherKeys(rig.fake.ecc_private_key_hex if rig.good else rig.wrong_key, None)

        return RigCloud

    def client(self, http: aiohttp.ClientSession, store: MemoryStore) -> EufySecurity:
        return EufySecurity(
            http,
            SYNTHETIC.email,
            "pw",
            store=store,
            station_hosts={SYNTHETIC.station_sn: "127.0.0.1"},
            stations={SYNTHETIC.station_sn: Reach.LOCAL},
            _cloud_factory=cloud_factory(self.cloud()),
            _discovery_port=self.fake.discovery_port,
        )

    async def settle(self, retries: int = 3) -> None:
        """Let the supervisor attempt ``retries`` more handshakes."""
        target = self.fake.conn_inits + retries
        async with asyncio.timeout(10):
            while self.fake.conn_inits < target:
                await asyncio.sleep(0.02)


@pytest.fixture
async def rig(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[KeyRig]:
    fake = FakeStation()
    await fake.start()
    rig = KeyRig(fake)
    monkeypatch.setattr(session_module, "RECONNECT_BACKOFF", (0.05,))
    monkeypatch.setattr(storage_module, "time", SimpleNamespace(time=lambda: rig.now))
    yield rig
    fake.stop()


async def wait_for(predicate: Callable[[], bool]) -> None:
    async with asyncio.timeout(10):
        while not predicate():
            await asyncio.sleep(0.02)


def camera_push(fake: FakeStation, *, event_type: int = 3102, push_count: int = 1) -> None:
    """A P2P camera push for the synthetic camera, 400 ms into the cloud copy's second."""
    inner = {
        "msg_type": 18,
        "event_type": event_type,
        "device_sn": SYNTHETIC.camera_sn,
        "trigger_time": 1_700_000_000_400,
        "push_count": push_count,
        "rec_content": [
            {
                "device_sn": SYNTHETIC.camera_sn,
                "thumb_path": "/zx/Camera00/thumb.jpg",
                "account": SYNTHETIC.account_id,
            }
        ],
    }
    fake.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 2037, "payload": json.dumps(inner)})


async def test_both_channels_deliver_each_occurrence_once_across_reconnects(rig: KeyRig) -> None:
    rig.good = True
    events: list[Event] = []

    def detections() -> list[SecurityEvent]:
        return [e for e in events if isinstance(e, SecurityEvent)]

    async with aiohttp.ClientSession() as http:
        eufy = rig.client(http, MemoryStore())
        await eufy.async_login()
        await eufy.async_discover()
        eufy.subscribe(events.append)
        await eufy.async_start()
        session = eufy.stations[SYNTHETIC.station_sn].session
        await wait_for(lambda: session.announced)
        StubPush.instances[0].callback(
            SecurityEvent(
                source=EventSource.CLOUD,
                station_sn=SYNTHETIC.station_sn,
                device_sn=SYNTHETIC.camera_sn,
                msg_type=18,
                event_type=3102,
                event_time_ms=1_700_000_000_000,
                push_id="span-1",
            )
        )  # the cloud copy first
        camera_push(rig.fake)  # the P2P copy adds the thumbnail: an enrichment
        camera_push(rig.fake)  # a duplicate
        camera_push(rig.fake, push_count=2)  # a re-announcement
        camera_push(rig.fake, event_type=3107)  # a new kind: an enrichment (and a sentinel)
        await wait_for(lambda: len(detections()) == 3)
        rig.fake.send_close()
        await wait_for(lambda: not session.connected)
        await session.async_get_params()  # reconnected: the ring is the client's
        camera_push(rig.fake)
        camera_push(rig.fake, event_type=3103)
        await wait_for(lambda: len(detections()) == 4)
        dedupe = eufy.deduplicator
        await eufy.async_close()
    assert [(e.source, e.event_type, e.enriches) for e in detections()] == [
        (EventSource.CLOUD, 3102, False),
        (EventSource.P2P, 3102, True),
        (EventSource.P2P, 3107, True),
        (EventSource.P2P, 3103, False),
    ]
    assert detections()[1].thumb_path == "/zx/Camera00/thumb.jpg"
    assert dedupe is not None
    assert (dedupe.dropped_duplicates, dedupe.dropped_repeats) == (2, 1)


async def test_admitted_pushes_do_not_create_counter_events(rig: KeyRig) -> None:
    """Pushes remain SecurityEvents even when the detected-events counter is absent."""
    rig.good = True
    rig.fake.params[0].pop(PARAM_DETECTED_EVENTS, None)
    events: list[Event] = []

    def counted() -> list[DetectedEventsCounted]:
        return [event for event in events if isinstance(event, DetectedEventsCounted)]

    def detections() -> list[SecurityEvent]:
        return [event for event in events if isinstance(event, SecurityEvent)]

    async with aiohttp.ClientSession() as http:
        eufy = rig.client(http, MemoryStore())
        eufy.subscribe(events.append)

        await eufy.async_login()
        await eufy.async_discover()
        await eufy.async_start()

        station = eufy.stations[SYNTHETIC.station_sn]
        await wait_for(lambda: station.session.announced)
        initial = await station.async_update()
        assert initial.devices[0].detected_events is None

        push = StubPush.instances[0]
        first = SecurityEvent(
            source=EventSource.CLOUD,
            station_sn=SYNTHETIC.station_sn,
            device_sn=SYNTHETIC.camera_sn,
            msg_type=18,
            event_type=int(DetectionType.MOTION),
            event_time_ms=1_700_000_000_000,
            unique_id="activity-first",
        )
        push.callback(first)
        assert counted() == []
        assert detections() == [first]

        rig.fake.params[0][PARAM_DETECTED_EVENTS] = "20"
        await station.async_update()  # new counter starts a baseline
        assert counted() == []

        second = replace(first, unique_id="activity-second", event_time_ms=1_700_000_001_000)
        push.callback(second)
        assert detections() == [first, second]
        assert counted() == []

        rig.fake.params[0][PARAM_DETECTED_EVENTS] = "21"
        await station.async_update()
        assert [event.count for event in counted()] == [1]
        await eufy.async_close()


@pytest.mark.parametrize(("deduplicate", "delivered"), [(True, 1), (False, 2)])
async def test_deduplication_can_be_turned_off(deduplicate: bool, delivered: int) -> None:
    events: list[Event] = []
    detection = SecurityEvent(
        source=EventSource.CLOUD,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        event_type=3102,
        event_time_ms=1_700_000_000_000,
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, deduplicate=deduplicate)
        eufy.subscribe(events.append)
        await eufy.async_login()
        await eufy.async_start(p2p=False)
        StubPush.instances[0].callback(detection)
        StubPush.instances[0].callback(replace(detection, push_id="another span"))
        await eufy.async_close()
    assert (eufy.deduplicator is not None) is deduplicate
    delivered_events = [e for e in events if isinstance(e, SecurityEvent)]
    assert [e.dedupe_key for e in delivered_events] == [detection.dedupe_key] * delivered


async def test_a_rejected_key_is_refetched_once_until_the_slow_lane_or_a_release(
    rig: KeyRig,
) -> None:
    store = MemoryStore()
    events: list[Event] = []
    async with aiohttp.ClientSession() as http:
        eufy = rig.client(http, store)
        eufy.subscribe(events.append)
        await eufy.async_login()
        await eufy.async_discover()
        errors = await eufy.async_start(push=False)
        assert isinstance(errors[SYNTHETIC.station_sn], KeyRejectedError)
        assert rig.fetches == 1
        assert [e for e in events if isinstance(e, CredentialsRefreshed)] == [
            CredentialsRefreshed(
                station_sn=SYNTHETIC.station_sn, cipher=True, owner_id=True, login=False
            )
        ]

        rig.now += 3600  # past the 15 min cipher cooldown, well inside the slow lane
        await rig.settle()
        assert rig.fetches == 1
        changes = [e for e in events if isinstance(e, ConnectionChanged)]
        assert [(e.cause, type(e.error)) for e in changes] == [
            (DisconnectCause.KEY_REJECTED, KeyRejectedError)
        ]
        await eufy.async_close()

        eufy = rig.client(http, store)  # a restart on the same store: the latch persisted
        await eufy.async_discover()
        errors = await eufy.async_start(push=False)
        assert isinstance(errors[SYNTHETIC.station_sn], KeyRejectedError)
        assert rig.fetches == 1

        rig.now += KEY_REFRESH_SLOW_RETRY  # the slow lane allows one more
        await wait_for(lambda: rig.fetches == 2)
        await rig.settle()
        assert rig.fetches == 2

        await eufy.async_reset_key_refresh(SYNTHETIC.station_sn)  # the release: one more
        await wait_for(lambda: rig.fetches == 3)
        await rig.settle()
        assert rig.fetches == 3
        await eufy.async_close()


async def test_a_rejected_key_names_the_cached_cipher_that_opens_the_reply(
    rig: KeyRig, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with aiohttp.ClientSession() as http:
        eufy = rig.client(http, MemoryStore())
        await eufy.async_discover()
        # Another station's cached key, under another cipher id, is the one the station uses.
        eufy.cache.set_cipher_key(SYNTHETIC.camera_sn, 77, rig.fake.ecc_private_key_hex)
        errors = await eufy.async_start(push=False)
        err = errors[SYNTHETIC.station_sn]
        assert isinstance(err, KeyRejectedError)
        assert err.cause is KeyRejectedCause.KEY_UNDER_OTHER_ID
        assert (err.cipher_id, err.matching_cipher_id) == (rig.fake.cipher_id, 77)
        assert rig.fetches == 1
        stats = eufy.stations[SYNTHETIC.station_sn].stats()
        assert stats.key_probe is not None
        assert stats.key_probe.matching_cipher_id == 77

        # The account report checks the owner's swept table against the rejected reply.
        asked: dict[str, Any] = {}

        async def report(*args: Any, **kwargs: Any) -> None:
            asked.update(kwargs)

        monkeypatch.setattr(client_module, "async_account_report", report)
        await eufy.async_account_report()
        (serial, reply), *rest = asked["rejected_replies"].items()
        assert (serial, rest) == (SYNTHETIC.station_sn, [])
        assert conn_init_tag_matches(reply, rig.fake.ecc_private_key_hex)
        await eufy.async_close()


async def test_the_account_report_says_what_a_station_dumps_for_its_lock() -> None:
    """Before the first dump and for every other device it has no answer."""
    fake = FakeStation()
    fake.params[7] = {1912: "4", 1131: "1"}
    await fake.start()
    cloud = FakeCloud.for_stations(fake)
    lock = wifi_lock(STATION_LOCK_SN, station_sn=fake.serial) | {"device_channel": 7}
    cloud.devices.append(lock)
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=warm_store(email=SYNTHETIC.email, cloud=cloud),
        cloud=cloud,
        stations={fake.serial: fake},
    )

    async def reported() -> dict[str, tuple[int, ...] | None]:
        report = await eufy.async_account_report(ciphers=False)
        return {d.device_sn: d.station_dump_params for d in report.devices}

    try:
        await eufy.async_discover()
        before = await reported()
        assert redact_serial(STATION_LOCK_SN) in before
        assert set(before.values()) == {None}
        await eufy.stations[fake.serial].async_update()
        assert await reported() == before | {redact_serial(STATION_LOCK_SN): (1131, 1912)}
    finally:
        await eufy.async_close()
        fake.stop()


async def test_the_account_report_gets_every_stations_rejected_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with aiohttp.ClientSession() as http:
        eufy = account(http)
        await eufy.async_discover()
        assert set(eufy.stations) == {SYNTHETIC.station_sn, OTHER_STATION_SN}
        replies = {
            serial: ConnInit(CONN_INIT_ECC_VERSION, 40 + n, bytes(CONN_INIT_ECIES_LEN))
            for n, serial in enumerate(eufy.stations)
        }
        for serial, reply in replies.items():
            link = eufy.stations[serial].session._p2p_link
            assert link is not None
            link._rejected_conn_init = reply
        asked: dict[str, Any] = {}

        async def report(*args: Any, **kwargs: Any) -> None:
            asked.update(kwargs)

        monkeypatch.setattr(client_module, "async_account_report", report)
        await eufy.async_account_report()
        await eufy.async_close()
    assert asked["rejected_replies"] == replies


async def test_an_accepted_key_clears_the_latch(rig: KeyRig) -> None:
    async with aiohttp.ClientSession() as http:
        eufy = rig.client(http, MemoryStore())
        await eufy.async_discover()
        await eufy.async_start(push=False)
        assert eufy.cache.key_refresh_outstanding(SYNTHETIC.station_sn) is not None

        rig.good = True  # the key is accepted again: the next handshake succeeds without a fetch
        station = eufy.stations[SYNTHETIC.station_sn]
        await wait_for(lambda: station.connected)
        assert eufy.cache.key_refresh_outstanding(SYNTHETIC.station_sn) is None
        assert rig.fetches == 1

        rig.good = False  # rotated again: a rejection may fetch once more
        rig.fake.send_close()
        await wait_for(lambda: rig.fetches == 2)
        await eufy.async_close()


@pytest.mark.parametrize(
    "error",
    [
        AuthenticationError("no password: none was given and none is cached"),
        SessionReplacedError(),
        RateLimitedError("throttled", retry_after=1234.0, code=26145),
    ],
)
async def test_a_background_cloud_failure_is_one_cloud_problem_until_a_login(
    rig: KeyRig, error: CloudError
) -> None:
    rig.error = error
    events: list[Event] = []
    async with aiohttp.ClientSession() as http:
        eufy = rig.client(http, MemoryStore())
        eufy.subscribe(events.append)
        await eufy.async_discover()
        errors = await eufy.async_start(push=False)
        assert errors[SYNTHETIC.station_sn] is error
        await rig.settle()

        def problems() -> list[CloudProblem]:
            return [e for e in events if isinstance(e, CloudProblem)]

        assert problems() == [CloudProblem(error=error, station_sn=SYNTHETIC.station_sn)]
        assert problems()[0].error is error  # retry_after and code travel with it
        # Delivered once: the station gets only the cause.
        changes = [e for e in events if isinstance(e, ConnectionChanged)]
        assert [(e.cause, e.error) for e in changes] == [
            (DisconnectCause.CREDENTIALS_UNAVAILABLE, None)
        ]
        assert (
            eufy.cache.key_refresh_outstanding(SYNTHETIC.station_sn) is None
        )  # no fetch, no latch

        await eufy.async_login()
        await wait_for(lambda: len(problems()) == 2)  # news again after a success
        await eufy.async_close()


async def test_the_local_cipher_cooldown_is_not_a_cloud_problem(rig: KeyRig) -> None:
    cooldown = RefreshCooldownError("on cooldown", retry_after=600.0)
    rig.error = cooldown
    events: list[Event] = []
    async with aiohttp.ClientSession() as http:
        eufy = rig.client(http, MemoryStore())
        eufy.subscribe(events.append)
        await eufy.async_discover()
        await eufy.async_start(push=False)
        await rig.settle()
        await eufy.async_close()
    assert not [e for e in events if isinstance(e, CloudProblem)]
    changes = [e for e in events if isinstance(e, ConnectionChanged)]
    assert [(e.cause, e.error) for e in changes] == [
        (DisconnectCause.CREDENTIALS_UNAVAILABLE, cooldown)
    ]


async def test_push_token_upload_failures_are_cloud_problems() -> None:
    events: list[Event] = []
    kicked = SessionReplacedError()
    async with aiohttp.ClientSession() as http:
        eufy = account(http)
        eufy.subscribe(events.append)
        await eufy.async_start(p2p=False)
        report = StubPush.instances[0].on_token_upload
        assert report is not None
        report(kicked)
        report(kicked)  # a supervisor restart failing the same way
        report(None)  # an upload succeeded
        report(kicked)
        await eufy.async_close()
    assert [e for e in events if isinstance(e, CloudProblem)] == [
        CloudProblem(error=kicked),
        CloudProblem(error=kicked),
    ]


async def test_local_ports_are_pinned_per_station() -> None:
    async with aiohttp.ClientSession() as http:
        eufy = account(http, local_ports={OTHER_STATION_SN: 32110})
        stations = {s.serial: s for s in await eufy.async_discover()}
    assert stations[OTHER_STATION_SN].session.local_port == 32110
    assert stations[SYNTHETIC.station_sn].session.local_port == 0  # not pinned: ephemeral


async def test_the_session_budget_applies_to_every_station_and_changes_per_station() -> None:
    async with aiohttp.ClientSession() as http:
        eufy = account(http, max_sessions=4)
        stations = {s.serial: s for s in await eufy.async_discover()}
    assert {s.max_sessions for s in stations.values()} == {4}
    stations[OTHER_STATION_SN].max_sessions = 9
    assert stations[OTHER_STATION_SN].session.max_sessions == 9
    assert stations[SYNTHETIC.station_sn].max_sessions == 4
    with pytest.raises(ValueError, match="max_sessions"):
        stations[SYNTHETIC.station_sn].max_sessions = 10


def test_a_session_budget_past_the_station_limit_is_refused() -> None:
    with pytest.raises(ValueError, match="max_sessions must be an int from 2 to 9"):
        EufySecurity(
            None,  # type: ignore[arg-type]  # never used: construction fails first
            SYNTHETIC.email,
            "pw",
            store=MemoryStore(),
            max_sessions=10,
        )


async def test_probe_lan_records_where_each_station_answered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    searched: list[str] = []

    async def fake_discover(*, timeout: float, port: int, target: str) -> list[DiscoveredStation]:
        searched.append(target)
        if target == SYNTHETIC.station_ip:
            return [
                DiscoveredStation(ip=SYNTHETIC.station_ip, port=40000, did=Did.parse(SYNTHETIC.did))
            ]
        raise CommunicationError("no route")  # a failed search is just no reply

    monkeypatch.setattr(discovery_module, "discover_stations", fake_discover)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, two_stations(other_did=OTHER_DID))
        await eufy.async_discover()
        paths = {p.serial: p for p in await eufy.async_probe_lan()}

    assert sorted(searched) == sorted([BROADCAST, SYNTHETIC.station_ip])
    assert paths[SYNTHETIC.station_sn].answered is True
    assert paths[SYNTHETIC.station_sn].observed_ip == SYNTHETIC.station_ip
    assert paths[OTHER_STATION_SN].answered is False
    assert paths[OTHER_STATION_SN].warnings[-1] is PathWarning.NO_LAN_REPLY


async def test_stations_are_included_locally_remotely_or_not_at_all() -> None:
    claims = StationClaims()
    async with aiohttp.ClientSession() as http:
        eufy = account(http, claims=claims, stations={SYNTHETIC.station_sn: Reach.REMOTE})
        assert await eufy.async_discover() == []  # nothing local
        remote = eufy.remote_stations[SYNTHETIC.station_sn]
        assert [d.device_sn for d in remote.sub_devices] == [SYNTHETIC.camera_sn]
        assert OTHER_STATION_SN not in eufy.remote_stations
        assert claims.holder(SYNTHETIC.station_sn) == SYNTHETIC.email
        assert claims.holder(OTHER_STATION_SN) is None  # left out: free for another account

        events: list[Event] = []
        eufy.subscribe(events.append)
        await eufy.async_start(p2p=False)
        push = StubPush.instances[-1]
        for serial in (SYNTHETIC.station_sn, OTHER_STATION_SN, "T8030P2000099999"):
            push.callback(SecurityEvent(source=EventSource.CLOUD, station_sn=serial))
        await eufy.async_close()

    received = [e.station_sn for e in events if isinstance(e, SecurityEvent)]
    # The left-out station's push is dropped; an unknown serial (a stale list) is not.
    assert received == [SYNTHETIC.station_sn, "T8030P2000099999"]


async def test_station_selection_leaves_out_a_standalone_station(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    disabled = "T8170P0000000001"
    enabled = "T8170P0000000002"
    cloud = FakeCloud(
        devices=[
            station_device(),
            camera_device(),
            standalone_device(disabled),
            standalone_device(enabled),
        ]
    )
    claims = StationClaims()
    started: list[str] = []

    async def start(station: Station) -> None:
        started.append(station.serial)

    monkeypatch.setattr(Station, "async_start", start)

    async with aiohttp.ClientSession() as http:
        eufy = account(
            http,
            cloud,
            claims=claims,
            stations=lambda device: (
                None if device.is_standalone and device.device_sn == disabled else Reach.LOCAL
            ),
        )
        try:
            await eufy.async_discover()

            assert set(eufy.stations) == {
                SYNTHETIC.station_sn,
                enabled,
            }
            assert disabled in eufy.listed_devices
            assert disabled not in eufy.remote_stations
            assert claims.holder(disabled) is None

            assert [d.device_sn for d in eufy.stations[SYNTHETIC.station_sn].sub_devices] == [
                SYNTHETIC.camera_sn
            ]

            # New stations remain discoverable.
            cloud.devices.append(garage_device())
            await eufy.async_discover(refresh=True)

            assert OTHER_STATION_SN in eufy.stations
            assert disabled not in eufy.stations

            events: list[Event] = []
            eufy.subscribe(events.append)

            assert await eufy.async_start() == {}

            assert set(started) == {
                SYNTHETIC.station_sn,
                enabled,
                OTHER_STATION_SN,
            }

            push = StubPush.instances[-1]
            for serial in (disabled, enabled):
                push.callback(
                    SecurityEvent(
                        source=EventSource.CLOUD,
                        station_sn=serial,
                    )
                )

            assert [event.station_sn for event in events if isinstance(event, SecurityEvent)] == [
                enabled
            ]
        finally:
            await eufy.async_close()


async def test_station_selection_leaves_out_a_homebase_and_its_camera() -> None:
    claims = StationClaims()
    seen: list[str] = []

    def select(device: CloudDevice) -> Reach | None:
        seen.append(device.device_sn)
        return None if device.device_sn == SYNTHETIC.station_sn else Reach.LOCAL

    async with aiohttp.ClientSession() as http:
        eufy = account(http, claims=claims, stations=select)
        try:
            await eufy.async_discover()
            assert set(seen) == {SYNTHETIC.station_sn, OTHER_STATION_SN}
            assert len(seen) == 2
            assert set(eufy.stations) == {OTHER_STATION_SN}
            assert eufy.remote_stations == {}
            assert SYNTHETIC.station_sn in eufy.listed_devices
            assert SYNTHETIC.camera_sn in eufy.listed_devices
            assert eufy.station_for(SYNTHETIC.camera_sn) is None
            assert claims.holder(SYNTHETIC.station_sn) is None
            assert claims.holder(OTHER_STATION_SN) == SYNTHETIC.email
            unserved = served_by(eufy)
            assert unserved[SYNTHETIC.station_sn] == "none"
            assert unserved[SYNTHETIC.camera_sn] == "none"

            events: list[Event] = []
            eufy.subscribe(events.append)
            await eufy.async_start(p2p=False)
            push = StubPush.instances[-1]
            for serial in (SYNTHETIC.station_sn, OTHER_STATION_SN):
                push.callback(SecurityEvent(source=EventSource.CLOUD, station_sn=serial))
            assert [event.station_sn for event in events if isinstance(event, SecurityEvent)] == [
                OTHER_STATION_SN
            ]
        finally:
            await eufy.async_close()


@pytest.mark.parametrize(
    ("initial", "changed"),
    [
        (Reach.LOCAL, None),
        (Reach.LOCAL, Reach.REMOTE),
        (Reach.REMOTE, Reach.LOCAL),
        (Reach.REMOTE, None),
        (None, Reach.LOCAL),
        (None, Reach.REMOTE),
    ],
)
async def test_station_selection_keeps_first_answer_per_serial(
    initial: Reach | None,
    changed: Reach | None,
) -> None:
    claims = StationClaims()
    selection = [initial]
    calls: list[str] = []

    def select(device: CloudDevice) -> Reach | None:
        calls.append(device.device_sn)
        return selection[0] if device.device_sn == SYNTHETIC.station_sn else None

    async with aiohttp.ClientSession() as http:
        eufy = account(http, claims=claims, stations=select)
        try:
            await eufy.async_discover()
            local_before = eufy.stations.get(SYNTHETIC.station_sn)
            remote_before = eufy.remote_stations.get(SYNTHETIC.station_sn)
            assert set(eufy.stations) == (
                {SYNTHETIC.station_sn} if initial is Reach.LOCAL else set()
            )
            assert set(eufy.remote_stations) == (
                {SYNTHETIC.station_sn} if initial is Reach.REMOTE else set()
            )
            assert (local_before is not None) == (initial is Reach.LOCAL)
            assert (remote_before is not None) == (initial is Reach.REMOTE)
            assert OTHER_STATION_SN in eufy.listed_devices
            assert claims.holder(OTHER_STATION_SN) is None
            assert claims.holder(SYNTHETIC.station_sn) == (
                SYNTHETIC.email if initial is not None else None
            )

            selection[0] = changed
            await eufy.async_discover(refresh=True)
            assert eufy.stations.get(SYNTHETIC.station_sn) is local_before
            assert eufy.remote_stations.get(SYNTHETIC.station_sn) is remote_before
            assert claims.holder(SYNTHETIC.station_sn) == (
                SYNTHETIC.email if initial is not None else None
            )
            assert SYNTHETIC.station_sn in eufy.listed_devices
            assert calls.count(SYNTHETIC.station_sn) == 1
            assert calls.count(OTHER_STATION_SN) == 1
            assert claims.holder(OTHER_STATION_SN) is None

            events: list[Event] = []
            eufy.subscribe(events.append)
            await eufy.async_start(p2p=False)
            push = StubPush.instances[-1]
            push.callback(SecurityEvent(source=EventSource.CLOUD, station_sn=SYNTHETIC.station_sn))
            assert [event.station_sn for event in events if isinstance(event, SecurityEvent)] == (
                [SYNTHETIC.station_sn] if initial is not None else []
            )
        finally:
            await eufy.async_close()


@pytest.mark.parametrize("form", ["map", "callable"])
@pytest.mark.parametrize("value", ["local", "remote"])
async def test_station_selection_normalizes_string_reach(value: str, form: str) -> None:
    # A dynamically typed consumer may pass the enum's string value; None leaves a station out.
    selection: dict[str, str | None] = {SYNTHETIC.station_sn: value, OTHER_STATION_SN: None}
    stations: object = (
        selection if form == "map" else lambda device: selection.get(device.device_sn)
    )
    claims = StationClaims()
    async with aiohttp.ClientSession() as http:
        eufy = account(http, claims=claims, stations=stations)
        try:
            await eufy.async_discover()
            assert set(eufy.stations) == ({SYNTHETIC.station_sn} if value == "local" else set())
            assert set(eufy.remote_stations) == (
                {SYNTHETIC.station_sn} if value == "remote" else set()
            )
            assert claims.holder(OTHER_STATION_SN) is None
        finally:
            await eufy.async_close()


@pytest.mark.parametrize("value", ["invalid", False])
async def test_station_selection_rejects_invalid_map_value(value: object) -> None:
    # The error names the bad entry by its redacted serial, never the raw one.
    stations = {SYNTHETIC.station_sn: Reach.LOCAL, OTHER_STATION_SN: value}
    async with aiohttp.ClientSession() as http:
        with pytest.raises(ValueError, match="is not a valid Reach") as raised:
            account(http, stations=stations)
    message = str(raised.value)
    assert f"stations[{redact_serial(OTHER_STATION_SN)}]" in message
    assert OTHER_STATION_SN not in message
    assert redact_serial(SYNTHETIC.station_sn) not in message


@pytest.mark.parametrize("value", ["invalid", False])
async def test_station_selection_rejects_invalid_answer(value: object) -> None:
    claims = StationClaims()
    async with aiohttp.ClientSession() as http:
        eufy = account(http, claims=claims, stations=lambda device: value)
        try:
            with pytest.raises(ValueError, match="is not a valid Reach"):
                await eufy.async_discover()
            assert eufy.stations == {}
            assert eufy.remote_stations == {}
            assert claims.holder(SYNTHETIC.station_sn) is None
        finally:
            await eufy.async_close()


async def test_station_selection_rejects_coroutine_answer() -> None:
    # The result of an accidentally asynchronous selector, kept here so the test closes
    # it whatever the client does: an unclosed coroutine warns as never awaited.
    answer = asyncio.sleep(0, result=Reach.REMOTE)
    claims = StationClaims()
    try:
        async with aiohttp.ClientSession() as http:
            eufy = account(http, claims=claims, stations=lambda device: answer)
            try:
                with pytest.raises(ValueError, match="synchronous"):
                    await eufy.async_discover()
                assert inspect.getcoroutinestate(answer) == inspect.CORO_CLOSED
                assert eufy.stations == {}
                assert eufy.remote_stations == {}
                assert claims.holder(SYNTHETIC.station_sn) is None
            finally:
                await eufy.async_close()
    finally:
        answer.close()


async def test_station_selection_exception_propagates_from_discovery() -> None:
    def select(device: CloudDevice) -> Reach | None:
        raise ValueError("selection failed")

    async with aiohttp.ClientSession() as http:
        eufy = account(http, stations=select)
        try:
            with pytest.raises(ValueError, match="selection failed"):
                await eufy.async_discover()
            assert SYNTHETIC.station_sn in eufy.listed_devices
            assert eufy.stations == {}
            assert eufy.remote_stations == {}
        finally:
            await eufy.async_close()


async def test_station_choices_offer_every_station_with_its_reach(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_discover(*, timeout: float, port: int, target: str) -> list[DiscoveredStation]:
        if target == SYNTHETIC.station_ip:
            return [
                DiscoveredStation(ip=SYNTHETIC.station_ip, port=40000, did=Did.parse(SYNTHETIC.did))
            ]
        return []

    monkeypatch.setattr(discovery_module, "discover_stations", fake_discover)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, two_stations(other_did=OTHER_DID))
        choices = {c.serial: c for c in await eufy.async_station_choices()}
        assert eufy.stations == {}  # offering builds nothing

    assert choices[SYNTHETIC.station_sn].reach is Reach.LOCAL
    assert choices[SYNTHETIC.station_sn].enabled_by_default
    assert [d.device_sn for d in choices[SYNTHETIC.station_sn].sub_devices] == [SYNTHETIC.camera_sn]
    assert choices[OTHER_STATION_SN].reach is Reach.REMOTE
    assert not choices[OTHER_STATION_SN].enabled_by_default


# ── rendezvous probe in the station choices ─────────────────────────────────

BATTERY_SN = "T8134P2000012345"
"""A standalone battery camera: reached on demand."""
BATTERY_DID = "EUPRAMA-654322-ABCDE"
SERVERS = ("192.0.2.1",)


class Punches:
    """Stands in for ``PPPPTransport.punch_probe``: records each probe's DID and wake,
    holds it while ``gate`` is set and not released, then answers a punch for a DID in
    ``reached``, else raises :class:`StationUnreachableError`."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, reached: Sequence[str] = ()) -> None:
        self.probed: list[str] = []
        self.wakes: list[Wake] = []
        self.reached = set(reached)
        self.gate: asyncio.Event | None = None
        self.in_flight = 0
        self.peak = 0

        async def punch_probe(
            _transport: PPPPTransport, *, expected_did: Did, wake: Wake, timeout: float
        ) -> tuple[str, int]:
            self.probed.append(str(expected_did))
            self.wakes.append(wake)
            self.in_flight += 1
            self.peak = max(self.peak, self.in_flight)
            try:
                await (self.gate.wait() if self.gate is not None else asyncio.sleep(0))
            finally:
                self.in_flight -= 1
            if str(expected_did) in self.reached:
                return ("192.0.2.77", 40000)
            raise StationUnreachableError("no punch through 1 rendezvous server within 5s")

        monkeypatch.setattr(PPPPTransport, "punch_probe", punch_probe)


def _lan_answers(monkeypatch: pytest.MonkeyPatch, *answering: tuple[str, str]) -> None:
    """LAN discovery answers each (ip, did) when that ip is searched, nothing else."""

    async def fake_discover(*, timeout: float, port: int, target: str) -> list[DiscoveredStation]:
        return [
            DiscoveredStation(ip=ip, port=40000, did=Did.parse(did))
            for ip, did in answering
            if target == ip
        ]

    monkeypatch.setattr(discovery_module, "discover_stations", fake_discover)


def _with_battery(cloud: FakeCloud) -> FakeCloud:
    cloud.devices.append(station_device(BATTERY_SN, did=BATTERY_DID, name="Battery"))
    return cloud


def _dsk_calls(cloud: FakeCloud) -> list[str]:
    return [call for call in cloud.calls if call.startswith("dsk:")]


@pytest.fixture
def servers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(CloudDevice, "rendezvous_servers", SERVERS)


@pytest.mark.usefixtures("servers")
async def test_a_mains_station_only_its_servers_reach_is_offered_as_local(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The station answering LAN discovery costs no DSK and no punch; the one only a
    punch reaches is local, through its servers; a battery station is not probed."""
    _lan_answers(monkeypatch, (SYNTHETIC.station_ip, SYNTHETIC.did))
    punches = Punches(monkeypatch, reached=[OTHER_DID])
    cloud = _with_battery(two_stations(other_did=OTHER_DID))
    cloud.dsk_keys[OTHER_STATION_SN] = "dsk-of-the-garage-probe"
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        choices = {c.serial: c for c in await eufy.async_station_choices()}
        assert eufy.stations == {}
        await eufy.async_close()

    home, garage, battery = (
        choices[sn] for sn in (SYNTHETIC.station_sn, OTHER_STATION_SN, BATTERY_SN)
    )
    assert (home.rendezvous, home.reachable_via, home.reach) == (None, ConnectPath.LAN, Reach.LOCAL)
    assert (garage.rendezvous, garage.reachable_via) == (True, ConnectPath.RENDEZVOUS)
    assert garage.reach is Reach.LOCAL
    assert garage.enabled_by_default
    assert garage.path.answered is False  # the LAN advice still applies
    assert (battery.rendezvous, battery.reachable_via, battery.reach) == (None, None, Reach.REMOTE)
    assert battery.connects_on_demand
    assert not garage.connects_on_demand
    assert punches.probed == [OTHER_DID]
    assert [wake.servers for wake in punches.wakes] == [SERVERS]
    assert _dsk_calls(cloud) == [f"dsk:{redact_serial(OTHER_STATION_SN)}"]
    assert b"dsk-of-the-garage-probe" in logging_module._SECRET_BYTES  # starred in hexdumps


DECLARED_BATTERY_SN = "T81A0P2000012345"
"""A standalone camera off the app's on-demand list whose settings declare the battery
device flag."""
LOCK_SN = "T85M0P2000012345"
"""A standalone lock off the list whose settings declare the battery device flag."""
LOCK_DID = "EUPRAMA-654323-ABCDE"
HELD_SN = "T8203P2000012345"
"""A standalone doorbell off the list whose settings do not declare the flag: held."""


@pytest.mark.usefixtures("servers")
async def test_a_station_whose_settings_declare_the_battery_flag_is_not_probed_through_its_servers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The setup probe and the choice follow the stations' on-demand rule: a camera and a
    lock off the app's list whose settings declare the battery device flag are not woken; a
    doorbell without the flag is probed."""
    _lan_answers(monkeypatch)
    punches = Punches(monkeypatch)
    cloud = FakeCloud(
        devices=[
            station_device(DECLARED_BATTERY_SN, did=BATTERY_DID, name="Wall light"),
            station_device(LOCK_SN, did=LOCK_DID, name="Front door"),
            station_device(HELD_SN, did=OTHER_DID, name="Doorbell"),
        ]
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        choices = {c.serial: c for c in await eufy.async_station_choices()}
        await eufy.async_close()

    held = choices[HELD_SN]
    for battery in (choices[DECLARED_BATTERY_SN], choices[LOCK_SN]):
        assert (battery.connects_on_demand, battery.rendezvous) == (True, None)
    assert (held.connects_on_demand, held.rendezvous) == (False, False)
    assert punches.probed == [OTHER_DID]
    assert _dsk_calls(cloud) == [f"dsk:{redact_serial(HELD_SN)}"]


@pytest.mark.usefixtures("servers")
async def test_a_station_its_servers_do_not_reach_stays_remote(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _lan_answers(monkeypatch)
    punches = Punches(monkeypatch)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, two_stations(other_did=OTHER_DID))
        choices = {c.serial: c for c in await eufy.async_station_choices()}
        await eufy.async_close()

    assert sorted(punches.probed) == sorted([SYNTHETIC.did, OTHER_DID])
    for choice in choices.values():
        assert (choice.rendezvous, choice.reachable_via, choice.reach) == (
            False,
            None,
            Reach.REMOTE,
        )


async def test_a_station_without_rendezvous_servers_is_not_probed_through_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _lan_answers(monkeypatch)
    punches = Punches(monkeypatch, reached=[OTHER_DID])
    cloud = two_stations(other_did=OTHER_DID)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        choices = await eufy.async_station_choices()
        await eufy.async_close()

    assert punches.probed == []
    assert _dsk_calls(cloud) == []
    assert {c.rendezvous for c in choices} == {None}


@pytest.mark.usefixtures("servers")
@pytest.mark.parametrize(
    "error",
    [
        FakeCloud.refusal(200, 26050, "no dsk"),
        SessionReplacedError(),
        FakeCloud.refusal(401),  # an expired session: never a login here
    ],
    ids=["refused", "replaced", "expired"],
)
async def test_without_a_dsk_the_choices_keep_the_lan_result(
    monkeypatch: pytest.MonkeyPatch, error: EufySecurityError
) -> None:
    """A cloud failure (reported as a CloudProblem, as for a connect) leaves the
    station unprobed; nothing logs in."""
    _lan_answers(monkeypatch, (SYNTHETIC.station_ip, SYNTHETIC.did))
    punches = Punches(monkeypatch, reached=[OTHER_DID])
    cloud = two_stations(other_did=OTHER_DID)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        events: list[Event] = []
        eufy.subscribe(events.append)
        calls = len(cloud.calls)
        cloud.call_errors = [error]
        choices = {c.serial: c for c in await eufy.async_station_choices()}
        await eufy.async_close()

    garage = choices[OTHER_STATION_SN]
    assert (garage.rendezvous, garage.reach) == (None, Reach.REMOTE)
    assert punches.probed == []
    assert "login" not in cloud.calls[calls:]
    (problem,) = _problems(events)
    assert problem.station_sn == OTHER_STATION_SN


@pytest.mark.usefixtures("servers")
async def test_a_connected_station_is_not_probed_and_reports_its_links_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeStation()
    await fake.start()
    cloud = FakeCloud.for_stations(fake)
    cloud.devices.append(station_device(OTHER_STATION_SN, did=OTHER_DID))
    try:
        eufy = build_eufy_security(
            email=SYNTHETIC.email,
            store=warm_store(email=SYNTHETIC.email, cloud=cloud),
            cloud=cloud,
            stations={fake.serial: fake},
            include={fake.serial: Reach.LOCAL},
        )
        await eufy.async_discover()
        assert await eufy.async_start(push=False) == {}
        await wait_for(lambda: eufy.stations[fake.serial].connected)
        _lan_answers(monkeypatch)
        punches = Punches(monkeypatch)
        choices = {c.serial: c for c in await eufy.async_station_choices()}
        assert punches.probed == [OTHER_DID]
        assert choices[fake.serial].reachable_via is ConnectPath.LAN
        assert choices[fake.serial].rendezvous is None

        # A link that came through the servers says so.
        eufy.stations[fake.serial].session._p2p._connect_path = ConnectPath.RENDEZVOUS
        choices = {c.serial: c for c in await eufy.async_station_choices()}
        assert punches.probed == [OTHER_DID] * 2
        assert choices[fake.serial].rendezvous is True
        assert choices[fake.serial].reachable_via is ConnectPath.RENDEZVOUS
        await eufy.async_close()
    finally:
        fake.stop()


@pytest.mark.usefixtures("servers")
@pytest.mark.parametrize(
    ("last_link", "rendezvous"),
    [(ConnectPath.RENDEZVOUS, True), (ConnectPath.LAN, None), (None, None)],
)
async def test_a_built_station_that_is_down_reports_its_last_link_unprobed(
    monkeypatch: pytest.MonkeyPatch, last_link: ConnectPath | None, rendezvous: bool | None
) -> None:
    """A built station's own session reconnects it, through the servers too: the setup
    probe sends it no punch of its own and reports how its last link came up."""
    _lan_answers(monkeypatch)
    punches = Punches(monkeypatch)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, two_stations(other_did=OTHER_DID))
        await eufy.async_discover()
        home = eufy.stations[SYNTHETIC.station_sn]
        assert not home.session.connected
        home.session._p2p._connect_path = last_link
        choices = {c.serial: c for c in await eufy.async_station_choices()}
        await eufy.async_close()

    assert SYNTHETIC.did not in punches.probed
    assert choices[SYNTHETIC.station_sn].rendezvous is rendezvous


@pytest.mark.usefixtures("servers")
async def test_cancelling_the_choices_call_cancels_the_probes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A caller cancelled during the rendezvous probe: no probe keeps running and no
    queued probe starts afterwards."""
    monkeypatch.setattr(client_module, "RENDEZVOUS_PROBE_CONCURRENCY", 2)
    monkeypatch.setattr(client_module, "RENDEZVOUS_PROBE_BUDGET", 30.0)
    _lan_answers(monkeypatch)
    punches = Punches(monkeypatch)
    punches.gate = asyncio.Event()
    async with aiohttp.ClientSession() as http:
        eufy = account(http, _mains_stations(4))
        task = asyncio.create_task(eufy.async_station_choices(timeout=0.1))
        await wait_for(lambda: punches.in_flight == 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.05)
        in_flight_after_cancel = punches.in_flight
        punches.gate.set()
        await asyncio.sleep(0.1)
        probed_total = len(punches.probed)
        await eufy.async_close()
    assert (in_flight_after_cancel, probed_total) == (0, 2)


def _mains_stations(count: int) -> FakeCloud:
    return FakeCloud(
        devices=[
            station_device(f"T8030P20000{n:05d}", did=f"EUPRAMA-65{n:04d}-ABCDE", name=f"S{n}")
            for n in range(count)
        ]
    )


@pytest.mark.usefixtures("servers")
async def test_rendezvous_probes_run_concurrently_up_to_the_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_module, "RENDEZVOUS_PROBE_CONCURRENCY", 2)
    _lan_answers(monkeypatch)
    punches = Punches(monkeypatch)
    punches.gate = asyncio.Event()
    async with aiohttp.ClientSession() as http:
        eufy = account(http, _mains_stations(5))
        task = asyncio.create_task(eufy.async_station_choices())
        await wait_for(lambda: punches.in_flight == 2)
        await asyncio.sleep(0.05)
        assert (punches.in_flight, len(punches.probed)) == (2, 2)
        punches.gate.set()
        choices = await asyncio.wait_for(task, 5)
        await eufy.async_close()

    assert len(punches.probed) == 5
    assert punches.peak == 2
    assert {c.rendezvous for c in choices} == {False}


@pytest.mark.usefixtures("servers")
async def test_the_rendezvous_probes_end_within_their_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Probes still running at the budget's end are cancelled and report nothing."""
    monkeypatch.setattr(client_module, "RENDEZVOUS_PROBE_BUDGET", 0.2)
    _lan_answers(monkeypatch)
    punches = Punches(monkeypatch)
    punches.gate = asyncio.Event()  # never released
    async with aiohttp.ClientSession() as http:
        eufy = account(http, _mains_stations(2))
        loop = asyncio.get_running_loop()
        started = loop.time()
        choices = await asyncio.wait_for(eufy.async_station_choices(timeout=0.1), 5)
        elapsed = loop.time() - started
        await eufy.async_close()

    assert len(punches.probed) == 2
    assert punches.in_flight == 0  # cancelled, not left running
    assert elapsed < 1.5
    assert {(c.rendezvous, c.reach) for c in choices} == {(None, Reach.REMOTE)}


def test_two_stations_cannot_share_a_local_port() -> None:
    with pytest.raises(ValueError, match="two stations"):
        EufySecurity(
            None,  # type: ignore[arg-type]  # never used: construction fails first
            SYNTHETIC.email,
            "pw",
            store=MemoryStore(),
            local_ports={SYNTHETIC.station_sn: 32109, OTHER_STATION_SN: 32109},
        )


async def test_discover_before_login_keeps_the_stored_cache() -> None:
    """A cloud-backed call before async_login must read the store, not overwrite it."""
    from .cloud.conftest import FakeMega  # noqa: PLC0415 - the cloud harness, only here

    station = {
        "device_sn": SYNTHETIC.station_sn,
        "device_type": 18,
        "p2p_did": SYNTHETIC.did,
        "cloud_region": "eu",
    }
    store = MemoryStore(
        {
            "version": CACHE_VERSION,
            "account": SYNTHETIC.email,
            "openudid": "0011223344556677",
            "devices": [station],
            "cloud": {"listed": {"eu": {"devices": 1, "at": 1.0}, "us": {"devices": 0, "at": 1.0}}},
        }
    )
    fake_mega = FakeMega()
    with aioresponses() as mock:  # nothing may reach a real host
        fake_mega.install(mock)
        async with aiohttp.ClientSession() as http:
            eufy = EufySecurity(http, SYNTHETIC.email, "pw", store=store)
            stations = await eufy.async_discover()
            await eufy.async_close()
    assert [s.serial for s in stations] == [SYNTHETIC.station_sn]
    assert fake_mega.login_calls == 0
    assert store.data is not None
    assert store.data["openudid"] == "0011223344556677"
    assert store.data["devices"] == [station]


async def test_close_is_best_effort_and_forgets_the_stations(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store = MemoryStore()
    closed: list[str] = []
    async with aiohttp.ClientSession() as http:
        # The stub never writes the cache, so a document in the store is the close's save.
        eufy = EufySecurity(
            http, SYNTHETIC.email, "pw", store=store, _cloud_factory=cloud_factory(StubCloud)
        )
        await eufy.async_login()
        await eufy.async_discover()
        for station in eufy.stations.values():

            async def fake_close(sn: str = station.serial) -> None:
                closed.append(sn)
                if sn == SYNTHETIC.station_sn:
                    raise RuntimeError("socket already gone")

            monkeypatch.setattr(station, "async_close", fake_close)
        await eufy.async_close()
    assert sorted(closed) == sorted(
        [SYNTHETIC.station_sn, OTHER_STATION_SN]
    )  # one failure, both run
    assert eufy.stations == {}
    assert store.data is not None  # saved despite the failure


CLOSE_PARTS = ["refresh", "push", "station A", "station B", "unsubscribe", "save"]


class ClosingClient:
    """A client whose parts record their end in ``ended``; those in ``held`` wait for
    ``release`` first, and ``entered`` says that one does."""

    def __init__(self, *held: str) -> None:
        self.ended: list[str] = []
        self.held = held
        self.entered, self.release = asyncio.Event(), asyncio.Event()
        parts = self

        class Store(MemoryStore):
            async def async_save(self, data: dict[str, Any]) -> None:
                await parts.end("save")

        self.eufy = EufySecurity(no_session(), SYNTHETIC.email, "pw", store=Store())
        self.eufy._push = cast("Any", SimpleNamespace(async_stop=lambda: self.end("push")))
        self.eufy._unsubs.append(lambda: self.ended.append("unsubscribe"))
        for serial in ("A", "B"):
            stop = partial(self.end, f"station {serial}")
            self.eufy.stations[serial] = cast(
                "Station", SimpleNamespace(serial=serial, async_close=stop)
            )

    async def end(self, part: str) -> None:
        if part in self.held and not self.release.is_set():
            self.entered.set()
            await self.release.wait()
        self.ended.append(part)

    async def _refresh(self) -> None:
        try:
            await asyncio.Event().wait()
        finally:
            await self.end("refresh")

    async def start(self) -> EufySecurity:
        await self.eufy.cache.async_load()
        self.eufy._cloud_state_task = asyncio.create_task(self._refresh())
        await asyncio.sleep(0)
        return self.eufy


@pytest.mark.parametrize("held", ["refresh", "push", "station A", "station B", "save"])
async def test_a_timeout_around_a_close_is_raised_once_everything_has_ended(held: str) -> None:
    parts = ClosingClient(held)
    eufy = await parts.start()

    async def bounded() -> None:
        async with asyncio.timeout(0.01):
            await eufy.async_close()

    closing = asyncio.create_task(bounded())
    async with asyncio.timeout(2):
        await parts.entered.wait()
        await asyncio.sleep(0.05)
        assert not closing.done()
        parts.release.set()
        with pytest.raises(TimeoutError):
            await closing
    assert parts.ended == CLOSE_PARTS
    assert eufy.stations == {}


@pytest.mark.parametrize("through", WAYS)
@pytest.mark.parametrize("ender", ["_cloud_state_task", "_trial"])
async def test_a_close_awaited_in_a_task_it_ends_closes_everything(
    ender: str, through: Callable[[Close], Coroutine[Any, Any, None]]
) -> None:
    """The client's list refresh or country trial, as a password callable does."""
    parts = ClosingClient()
    eufy = await parts.start()
    ran_on = False

    async def runs() -> None:
        nonlocal ran_on
        await through(eufy.async_close)
        ran_on = True

    refresh = eufy._cloud_state_task
    task = asyncio.create_task(runs())
    setattr(eufy, ender, task)
    done, _ = await asyncio.wait({task}, timeout=2)
    assert done
    assert task.cancelled()
    assert not ran_on
    assert parts.ended == (CLOSE_PARTS if ender == "_trial" else CLOSE_PARTS[1:])
    assert eufy.stations == {}
    if ender != "_trial" and refresh is not None:
        await cancel_and_wait(refresh)  # replaced above


async def test_a_close_goes_on_past_a_country_trial_when_every_task_is_cancelled() -> None:
    parts = ClosingClient()
    eufy = await parts.start()
    release = asyncio.Event()

    async def trial() -> Any:
        try:
            await asyncio.Event().wait()
        finally:
            await release.wait()

    eufy._trial = asyncio.create_task(trial())
    await asyncio.sleep(0)
    closing = asyncio.create_task(eufy.async_close())
    await asyncio.sleep(0)
    for task in asyncio.all_tasks() - {asyncio.current_task()}:
        task.cancel()
    async with asyncio.timeout(2):
        await asyncio.wait({closing})
    assert closing.cancelled()
    assert parts.ended == CLOSE_PARTS


async def test_a_cancelled_close_whose_save_fails_ends_cancelled(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    caplog.set_level(logging.DEBUG, logger=client_module.__name__)
    parts = ClosingClient("station A")
    eufy = await parts.start()
    failing = AsyncMock(side_effect=StorageError("disk full"))
    monkeypatch.setattr(eufy.cache._store, "async_save", failing)
    closing = asyncio.create_task(eufy.async_close())
    async with asyncio.timeout(2):
        await parts.entered.wait()
        closing.cancel()
        await asyncio.sleep(0)
        parts.release.set()
        await asyncio.wait({closing})
    assert closing.cancelled()
    assert "closing the client failed: StorageError('disk full')" in caplog.text


async def test_a_close_logs_the_error_that_ended_the_refresh_and_stops_the_rest(
    caplog: pytest.LogCaptureFixture,
) -> None:
    parts = ClosingClient()
    eufy = await parts.start()

    async def broken() -> None:
        raise RuntimeError("a bug in the refresh")

    refresh = eufy._cloud_state_task
    eufy._cloud_state_task = asyncio.create_task(broken())
    await asyncio.sleep(0)
    await eufy.async_close()
    assert parts.ended == CLOSE_PARTS[1:]
    (record,) = [r for r in caplog.records if "cloud state refresh" in r.getMessage()]
    assert record.levelno == logging.WARNING
    assert record.exc_info
    assert str(record.exc_info[1]) == "a bug in the refresh"
    assert refresh is not None
    await cancel_and_wait(refresh)  # replaced above


@pytest.mark.parametrize("held", ["refresh", "push", "station A", "save"])
async def test_a_second_close_ends_what_an_interrupted_one_left(held: str) -> None:
    """Every task cancelled, as when the loop ends: the part under way is cut short, the
    close goes on with the rest, and the next one ends that part. Only one close saves."""
    parts = ClosingClient(held)
    eufy = await parts.start()
    closing = asyncio.create_task(eufy.async_close())
    async with asyncio.timeout(2):
        await parts.entered.wait()
        for task in asyncio.all_tasks() - {asyncio.current_task()}:
            task.cancel()
        await asyncio.wait({closing})
        assert closing.cancelled()
        rest = [part for part in CLOSE_PARTS if part != held]
        assert [part for part in parts.ended if part != held] == rest
        parts.release.set()
        await eufy.async_close()
    ends = [part for part in parts.ended if part != "save"]
    if held == "refresh":  # its task is gone with the cancel
        ends.insert(0, held)
    assert sorted(ends) == sorted(CLOSE_PARTS[:-1])
    assert parts.ended.count("save") == 1
    assert eufy.stations == {}


async def test_a_second_close_during_a_close_does_not_wait_for_the_first() -> None:
    parts = ClosingClient("station A")
    eufy = await parts.start()
    closing = asyncio.create_task(eufy.async_close())
    async with asyncio.timeout(2):
        await parts.entered.wait()
        await eufy.async_close()
        assert not closing.done()
        assert parts.ended == ["refresh", "push", "unsubscribe", "save"]
        parts.release.set()
        await closing
    assert parts.ended[4:] == ["station A", "station B"]  # nothing saved after a close returned


async def test_a_close_started_inside_an_event_callback_has_begun_when_it_returns() -> None:
    parts = ClosingClient()
    eufy = await parts.start()
    closes: list[asyncio.Task[None]] = []

    def on_event(event: Event) -> None:
        if closes:
            return
        loop = asyncio.get_running_loop()
        closes.append(asyncio.Task(eufy.async_close(), loop=loop, eager_start=True))
        assert eufy._closed

    eufy.subscribe(on_event)
    eufy._on_push_listening(True, None)
    async with asyncio.timeout(2):
        await closes[0]
    assert parts.ended == CLOSE_PARTS


async def test_a_start_still_running_at_the_close_asks_and_saves_nothing_after_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Its push part ends after the close; its local part would refresh the list for a
    lock no station serves, now and on its interval."""
    entered, release = asyncio.Event(), asyncio.Event()

    async def held(_self: StubPush) -> None:
        entered.set()
        await release.wait()

    monkeypatch.setattr(StubPush, "async_start", held)
    cloud = FakeCloud(devices=[wifi_lock(WIFI_LOCK_SN)])
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    async with aiohttp.ClientSession() as http, asyncio.timeout(5):
        eufy = account(http, cloud, store=store, cloud_state_refresh=0.01)
        await eufy.async_discover()
        starting = asyncio.create_task(eufy.async_start())
        await entered.wait()
        await eufy.async_close()
        await async_forget_account(store)
        forgotten, asked = copy.deepcopy(store.data), len(cloud.calls)
        release.set()
        await starting
        await asyncio.sleep(0.05)
        assert store.data == forgotten
        assert len(cloud.calls) == asked
        await eufy.async_close()
        assert store.data == forgotten


async def test_a_refresh_still_loading_model_data_at_the_close_saves_nothing_after_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A client with a lock and no station loads that data before it asks the cloud."""
    cloud = FakeCloud(devices=[wifi_lock(WIFI_LOCK_SN)])
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    entered, release = threading.Event(), threading.Event()

    def held(_codes: object) -> None:
        entered.set()
        release.wait(5)

    async with aiohttp.ClientSession() as http, asyncio.timeout(5):
        eufy = account(http, cloud, store=store)
        await eufy.async_discover()
        monkeypatch.setattr("eufy_home_security.client.load_device_data", held)
        refresh = asyncio.create_task(eufy.async_refresh_cloud_state())
        await asyncio.to_thread(entered.wait, 5)
        await eufy.async_close()
        await async_forget_account(store)
        forgotten = copy.deepcopy(store.data)
        release.set()
        await asyncio.wait({refresh})
        assert store.data == forgotten
        assert isinstance(refresh.exception(), StorageError)


async def test_a_station_read_still_running_at_the_close_saves_nothing_after_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The cloud refresh that follows the read lists the account's lock again."""
    cloud = FakeCloud(devices=[station_device(), camera_device(), wifi_lock(WIFI_LOCK_SN)])
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    entered, release = asyncio.Event(), asyncio.Event()

    async def held(_station: Station, *, wake: bool = False) -> None:
        entered.set()
        await release.wait()

    monkeypatch.setattr(Station, "async_update", held)
    async with aiohttp.ClientSession() as http, asyncio.timeout(5):
        eufy = account(http, cloud, store=store)
        (station,) = await eufy.async_discover()
        reading = asyncio.create_task(station.async_get_config(refresh=True))
        await entered.wait()
        await eufy.async_close()
        await async_forget_account(store)
        forgotten = copy.deepcopy(store.data)
        release.set()
        await asyncio.wait({reading})
        assert store.data == forgotten
        assert isinstance(reading.exception(), StorageError)


async def test_a_close_whose_save_fails_writes_nothing_later() -> None:
    """The account may be forgotten right after it: a late save would bring it back."""

    class FailingStore(MemoryStore):
        async def async_save(self, data: dict[str, Any]) -> None:
            raise StorageError("disk full")

    async with aiohttp.ClientSession() as http:
        eufy = EufySecurity(http, SYNTHETIC.email, "pw", store=FailingStore())
        await eufy.cache.async_load()
        eufy.cache.schedule_save(3600)
        with pytest.raises(StorageError):
            await eufy.async_close()
    assert not eufy.cache.cancel_scheduled_save()


# ── diagnostics: the redacted cache summary ─────────────────────────────────

_ECC_KEY = "5eed" * 16  # a synthetic cipher-40 key (hex)
_FCM_TOKEN = "synthetic-fcm-registration-token"


def _populated_store() -> MemoryStore:
    """A cache with every section the library writes, all secrets synthetic."""
    cloud = FakeCloud(cipher_keys={SYNTHETIC.station_sn: _ECC_KEY})
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    doc = store.data
    assert doc is not None
    now = time.time()
    doc["push"] = {
        "fcm_credentials": {"gcm": {"token": "synthetic-gcm-token", "android_id": "4242424242"}},
        "registered_token": _FCM_TOKEN,
        "registered_at": int(now),
        "seen_spans": {"synthetic-span-id": int(now)},
        "guard_event_ms": {SYNTHETIC.station_sn: int(now * 1000)},
    }
    doc["replaced"] = {"at": int(now)}
    doc["refused_passwords"] = "synthetic-salt$synthetic-hash"
    doc["refresh_attempts"] = {"owner": now - 60}
    station = doc["stations"][SYNTHETIC.station_sn]
    station["key_refresh"] = now - 30
    station["refresh_attempts"] = {"cipher": now - 30}
    doc["stations"][OTHER_STATION_SN] = {}
    doc["throttle"] = {**doc.get("throttle", {}), "requests": now - 1, "login": now - 1}
    return store


def _string_leaves(value: object) -> set[str]:
    if isinstance(value, dict):
        return {k for k in value if isinstance(k, str)} | {
            s for v in value.values() for s in _string_leaves(v)
        }
    if isinstance(value, list):
        return {s for v in value for s in _string_leaves(v)}
    return {value} if isinstance(value, str) else set()


async def test_cache_summary_is_json_safe_and_secret_free() -> None:
    store = _populated_store()
    doc = store.data
    assert doc is not None
    eufy = build_eufy_security(email=SYNTHETIC.email, store=store, cloud=FakeCloud())
    summary = await eufy.async_cache_summary()
    dumped = json.dumps(summary, sort_keys=True)
    assert json.loads(dumped) == summary

    secrets = {
        SYNTHETIC.password,
        SYNTHETIC.email,
        SYNTHETIC.account_id,
        SYNTHETIC.station_sn,
        SYNTHETIC.camera_sn,
        OTHER_STATION_SN,
        SYNTHETIC.did,
        SYNTHETIC.station_ip,
        _ECC_KEY,
        _FCM_TOKEN,
        doc["openudid"],
        doc["cloud"]["sessions"]["eu"]["auth_token"],
        doc["cloud"]["sessions"]["eu"]["shared_key"],
        doc["cloud"]["sessions"]["eu"]["key_ident"],
    }
    # Every value the document holds, and every key that is not a field name the
    # summary may list (the serial keys), must stay out.
    field_names = set(CACHE_SECTIONS) | set(summary["cloud_fields"]) | set(summary["push_fields"])
    field_names |= set().union(*summary["cloud_sessions"].values(), summary["cloud_sessions"])
    field_names |= {"at", "owner", "cipher", "ciphers", "account_id", "key_refresh", "logins"}
    field_names |= {"requests", "login", "refresh_attempts", "40", "gcm", "token", "android_id"}
    field_names |= set().union(*(set(d) for d in doc["devices"]))
    leaves = {s for s in _string_leaves(doc) if len(s) >= 6 and s not in field_names}
    for secret in secrets | leaves:
        assert secret not in dumped, secret

    assert summary["version"] == CACHE_VERSION
    assert summary["sections"] == sorted(CACHE_SECTIONS)
    assert summary["unclassified_sections"] == []
    assert summary["password_cached"] is True
    assert summary["cloud_fields"] == ["listed", "sessions"]
    assert "auth_token" in summary["cloud_sessions"]["eu"]
    assert summary["push_fields"] == sorted(doc["push"])
    assert summary["device_count"] == len(doc["devices"])
    assert set(summary["stations"]) == {"T8030***2345", "T8030***4321"}
    station = summary["stations"]["T8030***2345"]
    assert station["account_id_cached"] is True
    assert station["cipher_cached"] is True
    assert station["key_refresh_outstanding"] is True
    assert 0 < station["cipher_refresh_age"] < 120
    other = summary["stations"]["T8030***4321"]
    assert other["account_id_cached"] is other["cipher_cached"] is False
    assert other["cipher_refresh_age"] is None
    status = summary["cloud_status"]
    assert status["login_need"] == "replaced"
    cloud_status = await eufy.async_cloud_status()
    assert status["logins_in_window"] == cloud_status.logins_in_window
    assert cloud_status.regions
    assert status["regions"].keys() == cloud_status.regions.keys()
    for region, state in cloud_status.regions.items():
        # the ages tick between the two calls
        assert status["regions"][region] == pytest.approx(asdict(state), abs=5)
    assert 0 < status["device_list_refresh_age"] < 120
    assert "stations" not in status


def test_every_cache_section_the_library_writes_is_classified() -> None:
    """An unclassified top-level section fails here until CACHE_SECTIONS classifies it."""
    doc = _populated_store().data
    assert doc is not None
    assert set(doc) == set(CACHE_SECTIONS)  # classified, and the fixture writes them all
    src = Path(storage_module.__file__).parent
    written = {storage_module._REPLACED, *storage_module._KEPT_ACROSS_VERSIONS}
    written |= set(storage_module._KEPT_WHEN_FORGOTTEN)
    patterns = (
        r"section\(\s*\"(\w+)\"",
        r"\bdoc\[\s*\"(\w+)\"\s*\]",
        r"\b_?doc\.(?:get|pop|setdefault)\(\s*\"(\w+)\"",
    )
    for path in src.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for pattern in patterns:
            written.update(re.findall(pattern, text))
    assert written - set(CACHE_SECTIONS) == set()


async def test_an_unclassified_section_is_named_but_never_shown() -> None:
    store = _populated_store()
    assert store.data is not None
    store.data["future"] = {"secret": "synthetic-unclassified-value"}
    eufy = build_eufy_security(email=SYNTHETIC.email, store=store, cloud=FakeCloud())
    summary = await eufy.async_cache_summary()
    assert summary["unclassified_sections"] == ["future"]
    assert "synthetic-unclassified-value" not in json.dumps(summary)


# ── push status ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("failure", "event_error", "cloud_problem"),
    [
        (CommunicationError("no route to the push service"), True, False),
        (RateLimitedError("held off", retry_after=60.0), False, True),
    ],
)
async def test_a_failed_push_start_is_reported_once(
    monkeypatch: pytest.MonkeyPatch,
    failure: EufySecurityError,
    event_error: bool,
    cloud_problem: bool,
) -> None:
    class BrokenPush(StubPush):
        async def async_start(self) -> None:
            raise failure

    monkeypatch.setattr(fcm_module, "PushListener", BrokenPush)
    events: list[Event] = []
    async with aiohttp.ClientSession() as http:
        eufy = account(http)
        eufy.subscribe(events.append)
        assert await eufy.async_start(p2p=False) == {}  # push never raises
        assert eufy.push_running is False
        assert eufy.push_error is failure
        await eufy.async_close()
    pushes = [e for e in events if isinstance(e, PushChanged)]
    assert pushes == [PushChanged(running=False)]  # nothing more on close: it never ran
    # A cloud error goes to CloudProblem only, as on ConnectionChanged.
    assert pushes[0].error is (failure if event_error else None)
    problems = [e for e in events if isinstance(e, CloudProblem)]
    expected = [CloudProblem(error=failure)] if isinstance(failure, CloudError) else []
    assert problems == (expected if cloud_problem else [])


async def test_push_status_follows_the_listener_without_an_event_per_retry() -> None:
    events: list[Event] = []
    async with aiohttp.ClientSession() as http:
        eufy = account(http)
        eufy.subscribe(events.append)
        before_start = eufy.push_running
        await eufy.async_start(p2p=False)
        assert (before_start, eufy.push_running) == (False, True)
        report = StubPush.instances[0].on_listening
        assert report is not None
        lost = CommunicationError("the push client stopped listening")
        retry = CommunicationError("still down")
        report(False, lost)  # the supervisor found the client stopped
        report(False, retry)  # a failed restart: same type, no event
        assert (eufy.push_running, eufy.push_error) == (False, retry)
        report(True, None)  # restarted
        assert (eufy.push_running, eufy.push_error) == (True, None)
        await eufy.async_close()
    pushes = [e for e in events if isinstance(e, PushChanged)]
    assert [(e.running, e.error) for e in pushes] == [
        (True, None),
        (False, lost),
        (True, None),
        (False, None),
    ]
    assert eufy.push_running is False


# ── probe on a running account ──────────────────────────────────────────────


async def test_the_lan_probe_never_searches_a_connected_station(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeStation()
    await fake.start()
    cloud = FakeCloud.for_stations(fake)
    cloud.devices.append(station_device(OTHER_STATION_SN, did=OTHER_DID))
    try:
        eufy = build_eufy_security(
            email=SYNTHETIC.email,
            store=warm_store(email=SYNTHETIC.email, cloud=cloud),
            cloud=cloud,
            stations={fake.serial: fake},
            include={fake.serial: Reach.LOCAL},  # the other station is not built
        )
        await eufy.async_discover()
        assert await eufy.async_start(push=False) == {}
        await wait_for(lambda: eufy.stations[fake.serial].connected)
        searches = fake.searches

        # Every built station is connected: nothing is sent at all.
        (path,) = await eufy.async_probe_lan(timeout=0.3, port=fake.discovery_port)
        assert fake.searches == searches
        assert path.answered is True
        assert path.observed_ip == "127.0.0.1"

        # A station that is not connected is still probed, but not by a broadcast.
        searched: list[str] = []

        async def fake_discover(
            *, timeout: float, port: int, target: str
        ) -> list[DiscoveredStation]:
            searched.append(target)
            return [DiscoveredStation(ip=target, port=40000, did=Did.parse(OTHER_DID))]

        monkeypatch.setattr(discovery_module, "discover_stations", fake_discover)
        choices = {c.serial: c for c in await eufy.async_station_choices(port=fake.discovery_port)}
        assert searched == [SYNTHETIC.station_ip]
        assert choices[fake.serial].reach is Reach.LOCAL
        assert choices[fake.serial].path.observed_ip == "127.0.0.1"
        assert choices[OTHER_STATION_SN].reach is Reach.LOCAL
        assert fake.searches == searches
        assert fake.conn_inits == 1
        await eufy.async_close()
    finally:
        fake.stop()


# ── concurrent start ────────────────────────────────────────────────────────


async def test_stations_start_concurrently_and_one_failure_does_not_hold_up_another(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_module, "DISCOVERY_ATTEMPTS", 1)
    monkeypatch.setattr(session_module, "DISCOVERY_TIMEOUT", 1.0)
    up = FakeStation()
    await up.start()
    down = FakeStation(serial=OTHER_STATION_SN, did=Did.parse(OTHER_DID))
    cloud = FakeCloud.for_stations(up, down)
    events: list[Event] = []
    try:
        eufy = build_eufy_security(
            email=SYNTHETIC.email,
            store=MemoryStore(),  # a cold cache
            cloud=cloud,
            stations={up.serial: up},
            station_hosts={down.serial: "127.0.0.2"},  # nothing answers there
        )
        await eufy.async_discover()
        eufy.subscribe(events.append)
        errors = await eufy.async_start(push=False)
        await eufy.async_close()
    finally:
        up.stop()
    assert {sn: type(err) for sn, err in errors.items()} == {
        OTHER_STATION_SN: StationUnreachableError
    }
    changes = [(e.station_sn, e.connected) for e in events if isinstance(e, ConnectionChanged)]
    # The reachable station came up before the unreachable one's discovery gave up.
    assert changes.index((up.serial, True)) < changes.index((OTHER_STATION_SN, False))
    # One login and one device list for both stations; a cipher fetch only for the
    # station that answered CONN_INIT. Calls to other regions (``call@region``) are left
    # to the region tests.
    home_region_calls = [call for call in cloud.calls if "@" not in call]
    assert sorted(home_region_calls) == sorted(
        ["login", "devices", "houses", "things", f"cipher:{redact_serial(up.serial)}"]
    )


async def test_credential_lookups_of_concurrent_starts_do_not_overlap() -> None:
    in_flight = peak = 0

    class SlowCloud(StubCloud):
        async def async_get_station_owner_id(
            self, station_sn: str, *, refresh: bool = False
        ) -> str:
            nonlocal in_flight, peak
            in_flight += 1
            peak = max(peak, in_flight)
            await asyncio.sleep(0.01)
            in_flight -= 1
            return SYNTHETIC.account_id

    async with aiohttp.ClientSession() as http:
        eufy = EufySecurity(
            http,
            SYNTHETIC.email,
            "pw",
            store=MemoryStore(),
            _cloud_factory=cloud_factory(SlowCloud),
        )
        credentials = await asyncio.gather(
            eufy._credential_provider(SYNTHETIC.station_sn)(refresh=False, cipher_id=None),
            eufy._credential_provider(OTHER_STATION_SN)(refresh=False, cipher_id=None),
        )
    assert [c.account_id for c in credentials] == [SYNTHETIC.account_id, SYNTHETIC.account_id]
    assert peak == 1  # the second waited: a cold cache is fetched once, then read


async def test_the_credential_provider_remembers_the_cipher_a_station_names() -> None:
    key = "aa" * 32
    cloud = FakeCloud(
        owner_ids={SYNTHETIC.station_sn: OWNER_ID}, cipher_keys={SYNTHETIC.station_sn: key}
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        await eufy.async_login()
        provider = eufy._credential_provider(SYNTHETIC.station_sn)

        creds = await provider(refresh=False, cipher_id=None)
        assert (creds.cipher_id, creds.ecc_private_key) == (40, key)

        cloud.calls.clear()
        creds = await provider(refresh=False, cipher_id=98)
        assert creds.cipher_id == 98
        assert eufy.cache.station_cipher_id(SYNTHETIC.station_sn) == 98
        assert cloud.calls.count(f"cipher:{redact_serial(SYNTHETIC.station_sn)}") == 1

        cloud.calls.clear()
        creds = await provider(refresh=False, cipher_id=None)
        assert creds.cipher_id == 98
        assert not [call for call in cloud.calls if call.startswith("cipher:")]

        summary = await eufy.async_cache_summary()
        station = summary["stations"][redact_serial(SYNTHETIC.station_sn)]
        assert (station["cipher_id"], station["cipher_cached"]) == (98, True)
        assert station["cipher_id_named"] is True
        assert "cipher_40_cached" not in station


async def test_a_station_naming_no_cipher_gets_credentials_without_a_cipher_fetch() -> None:
    """Cipher 0 (an RSA CONN_INIT with no session key) needs no cipher keys: only the
    owner id is fetched."""
    cloud = FakeCloud(
        owner_ids={SYNTHETIC.station_sn: OWNER_ID}, cipher_keys={SYNTHETIC.station_sn: "aa" * 32}
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        await eufy.async_login()
        cloud.calls.clear()
        creds = await eufy._credential_provider(SYNTHETIC.station_sn)(refresh=False, cipher_id=0)
    assert (creds.cipher_id, creds.ecc_private_key, creds.rsa_private_key) == (0, "", None)
    assert creds.account_id == OWNER_ID
    assert not [call for call in cloud.calls if call.startswith("cipher:")]


async def test_the_credential_provider_stores_a_named_default_cipher() -> None:
    cloud = FakeCloud(
        owner_ids={SYNTHETIC.station_sn: OWNER_ID}, cipher_keys={SYNTHETIC.station_sn: "aa" * 32}
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        await eufy.async_login()
        provider = eufy._credential_provider(SYNTHETIC.station_sn)
        await provider(refresh=False, cipher_id=None)  # the provider's own pick
        assert eufy.cache.station_named_cipher_id(SYNTHETIC.station_sn) is None
        await provider(refresh=False, cipher_id=40)  # named by the station
        assert eufy.cache.station_named_cipher_id(SYNTHETIC.station_sn) == 40
        summary = await eufy.async_cache_summary()
        assert summary["stations"][redact_serial(SYNTHETIC.station_sn)]["cipher_id_named"]


async def test_a_station_connects_with_the_cipher_it_names_and_no_other_is_asked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_module, "RECONNECT_BACKOFF", (0.05,))
    fake = FakeStation(cipher_id=98)
    await fake.start()
    cloud = FakeCloud.for_stations(fake, cipher_ids_held={98})  # this owner has no cipher 40
    store = warm_store(email=SYNTHETIC.email, cloud=replace(cloud, cipher_keys={}))
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=store,
        cloud=cloud,
        stations={fake.serial: fake},
        include={fake.serial: Reach.LOCAL},
    )
    try:
        await eufy.async_discover()
        assert await eufy.async_start(push=False) == {}
        await wait_for(lambda: eufy.stations[fake.serial].connected)
        assert cloud.cipher_ids_requested == [98]
        assert eufy.cache.station_named_cipher_id(fake.serial) == 98
    finally:
        await eufy.async_close()
        fake.stop()


@pytest.mark.parametrize(
    ("records", "error_type"),
    [({}, CipherUnavailableError), ({98: {}}, CipherKeyMissingError)],
    ids=["no_record", "keyless_record"],
)
async def test_no_key_for_the_named_cipher_is_one_cloud_problem_and_no_fetch_storm(
    monkeypatch: pytest.MonkeyPatch,
    records: dict[int, dict[str, str]],
    error_type: type[EmptyResponseError],
) -> None:
    """An ECIES station's cipher the cloud serves no key for (no record, or one without a
    key): one CloudProblem of that empty answer, one request per back-off."""
    monkeypatch.setattr(session_module, "RECONNECT_BACKOFF", (0.05,))
    fake = FakeStation(cipher_id=98, account_id=OWNER_ID)  # owned by another account
    await fake.start()
    cloud = replace(  # the cloud has no key
        FakeCloud.for_stations(fake), cipher_keys={}, cipher_records=records
    )
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=store,
        cloud=cloud,
        stations={fake.serial: fake},
        include={fake.serial: Reach.LOCAL},
    )
    events: list[Event] = []
    eufy.subscribe(events.append)
    try:
        await eufy.async_discover()
        errors = await eufy.async_start(push=False)
        error = errors[fake.serial]
        assert type(error) is error_type
        assert isinstance(error, (CipherUnavailableError, CipherKeyMissingError))
        assert error.cipher_id == 98
        if isinstance(error, CipherUnavailableError):
            assert error.owner_source == "member.admin_user_id"
        assert eufy.cache.station_named_cipher_id(fake.serial) == 98  # kept despite the failure

        inits = fake.conn_inits
        await wait_for(lambda: fake.conn_inits >= inits + 3)  # the supervisor retried
        assert cloud.cipher_ids_requested == [98]  # once: the retries were refused locally
        problems = [e for e in events if isinstance(e, CloudProblem)]
        assert [type(p.error) for p in problems] == [error_type]
        changes = [e for e in events if isinstance(e, ConnectionChanged)]
        assert {e.cause for e in changes} <= {DisconnectCause.CREDENTIALS_UNAVAILABLE}
    finally:
        await eufy.async_close()
        fake.stop()


@pytest.mark.parametrize(
    ("served", "requested"),
    [("none", [1]), ("keyless_record", [1]), ("ecc_only", [1, 1])],
)
async def test_an_rsa_station_without_a_served_key_runs_under_the_static_key(
    monkeypatch: pytest.MonkeyPatch, served: str, requested: list[int]
) -> None:
    """A station answering the RSA CONN_INIT names a cipher the cloud serves no RSA key
    for (no record, a record without keys, one with only the ECC key): the session runs
    under the static key, as the eufy app does: one CONN_INIT per connect, no handshake
    failure, no CloudProblem, and reconnects inside the back-off ask the cloud nothing."""
    monkeypatch.setattr(session_module, "RECONNECT_BACKOFF", (0.05,))
    fake = FakeStation(
        cipher_id=1, account_id=OWNER_ID, conn_init_version=1, static_key_session=True
    )
    await fake.start()
    base = FakeCloud.for_stations(fake)
    cloud = replace(
        base,
        cipher_keys=base.cipher_keys if served == "ecc_only" else {},
        rsa_cipher_keys={},
        cipher_records={1: {}} if served == "keyless_record" else {},
    )
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=store,
        cloud=cloud,
        stations={fake.serial: fake},
        include={fake.serial: Reach.LOCAL},
    )
    events: list[Event] = []
    eufy.subscribe(events.append)
    try:
        await eufy.async_discover()
        assert await eufy.async_start(push=False) == {}
        session = eufy.stations[fake.serial].session
        assert session.static_key_session
        assert fake.conn_inits == 1
        calls = list(cloud.calls)
        for connects in (2, 3, 4):
            session._teardown("test reconnect")
            async with asyncio.timeout(10):
                while not (fake.conn_inits >= connects and session.connected):
                    await asyncio.sleep(0.02)
            assert session.static_key_session
            assert fake.conn_inits == connects
        assert session.stats().handshake_failures == 0
        assert cloud.cipher_ids_requested == requested
        assert cloud.calls == calls  # no cloud request on a reconnect
        assert not [e for e in events if isinstance(e, (CloudProblem, CredentialsRefreshed))]
    finally:
        await eufy.async_close()
        fake.stop()


async def test_keys_optional_credentials_without_a_served_key_carry_the_owner_only() -> None:
    """``keys_optional`` (an RSA handshake): the cloud's empty answer for the cipher gives
    the owner's credentials without keys, no CloudProblem and no refresh event; within
    the back-off a refresh asks nothing. Without it the empty answer still raises."""
    cloud = FakeCloud(owner_ids={SYNTHETIC.station_sn: OWNER_ID})
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        events: list[Event] = []
        eufy.subscribe(events.append)
        await eufy.async_login()
        provider = eufy._credential_provider(SYNTHETIC.station_sn)
        creds = await provider(refresh=False, cipher_id=1, **KEYS_OPTIONAL)
        again = await provider(refresh=True, cipher_id=1, **KEYS_OPTIONAL)
        assert creds == again
        assert (creds.account_id, creds.cipher_id) == (OWNER_ID, 1)
        assert (creds.ecc_private_key, creds.rsa_private_key) == ("", None)
        assert cloud.cipher_ids_requested == [1]
        assert not [e for e in events if isinstance(e, (CloudProblem, CredentialsRefreshed))]
        with pytest.raises(CipherUnavailableError):
            await provider(refresh=False, cipher_id=1)


@pytest.mark.parametrize(
    ("records", "served"),
    [
        ({7: {"private_key": "PEM-7"}}, "PEM-7"),
        ({7: {"ecc_private_key": "ab" * 32}}, None),  # the cipher holds no RSA key
        ({}, None),  # the cloud serves no such cipher
    ],
    ids=["served", "no_rsa_key", "no_cipher"],
)
async def test_an_e2e_recording_key_is_the_owners_cipher_rsa_key(
    records: dict[int, dict[str, str]], served: str | None
) -> None:
    """The key of an end-to-end encrypted recording: the station owner's cloud cipher
    the record names, its RSA ``private_key``; a missing one is the recording's
    problem, not a CloudProblem."""
    cloud = FakeCloud(owner_ids={SYNTHETIC.station_sn: OWNER_ID}, cipher_records=records)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        events: list[Event] = []
        eufy.subscribe(events.append)
        await eufy.async_login()
        assert await eufy._e2e_key_provider(SYNTHETIC.station_sn)(7) == served
        assert cloud.cipher_ids_requested == [7]
        assert not [e for e in events if isinstance(e, CloudProblem)]


async def test_a_failed_e2e_recording_key_fetch_raises_and_is_a_cloud_problem() -> None:
    cloud = FakeCloud(
        owner_ids={SYNTHETIC.station_sn: OWNER_ID}, cipher_records={7: {"private_key": "PEM-7"}}
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        events: list[Event] = []
        eufy.subscribe(events.append)
        await eufy.async_login()
        await eufy.cloud.async_get_station_owner_id(SYNTHETIC.station_sn)
        cloud.call_errors = [CloudApiError(10000, "server error")]
        with pytest.raises(CloudApiError):
            await eufy._e2e_key_provider(SYNTHETIC.station_sn)(7)
        problems = [e for e in events if isinstance(e, CloudProblem)]
        assert [type(p.error) for p in problems] == [CloudApiError]
        assert problems[0].station_sn == SYNTHETIC.station_sn


async def test_keys_optional_credentials_for_a_keyless_record_carry_the_owner_only() -> None:
    """A ``get_ciphers`` record for the cipher that carries no key: with ``keys_optional``
    the owner's credentials without keys, asked once per back-off; without it a
    :class:`CipherKeyMissingError` (an ``EmptyResponseError``), again without a request."""
    cloud = FakeCloud(owner_ids={SYNTHETIC.station_sn: OWNER_ID}, cipher_records={1: {}})
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        events: list[Event] = []
        eufy.subscribe(events.append)
        await eufy.async_login()
        provider = eufy._credential_provider(SYNTHETIC.station_sn)
        creds = await provider(refresh=False, cipher_id=1, **KEYS_OPTIONAL)
        assert creds == await provider(refresh=True, cipher_id=1, **KEYS_OPTIONAL)
        assert (creds.account_id, creds.ecc_private_key, creds.rsa_private_key) == (
            OWNER_ID,
            "",
            None,
        )
        assert not [e for e in events if isinstance(e, CloudProblem)]
        with pytest.raises(CipherKeyMissingError) as err:
            await provider(refresh=False, cipher_id=1)
        assert isinstance(err.value, EmptyResponseError)
        assert err.value.retry_after > 0
        assert cloud.cipher_ids_requested == [1]


@pytest.mark.parametrize(
    "error",
    [
        CommunicationError("no route"),
        RateLimitedError("slow down", retry_after=60.0),
        CloudApiError(10000, "server error"),
    ],
    ids=["network", "rate_limit", "api"],
)
async def test_keys_optional_credentials_keep_a_failed_cipher_fetch_an_error(
    error: EufySecurityError,
) -> None:
    """A cipher fetch that fails (network, rate limit, an error code) is no "no key"
    answer: it raises with ``keys_optional`` too."""
    cloud = FakeCloud(owner_ids={SYNTHETIC.station_sn: OWNER_ID})
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        await eufy.async_login()
        provider = eufy._credential_provider(SYNTHETIC.station_sn)
        await eufy.cloud.async_get_station_owner_id(SYNTHETIC.station_sn)
        cloud.call_errors = [error]
        with pytest.raises(type(error)):
            await provider(refresh=False, cipher_id=1, **KEYS_OPTIONAL)


async def test_keys_optional_credentials_still_need_the_owner_id() -> None:
    cloud = FakeCloud(devices=[])  # the station is not on this account: no owner id
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        await eufy.async_login()
        provider = eufy._credential_provider(SYNTHETIC.station_sn)
        with pytest.raises(CloudApiError, match="not on this account"):
            await provider(refresh=False, cipher_id=1, **KEYS_OPTIONAL)
        assert cloud.cipher_ids_requested == []


@pytest.mark.parametrize(
    ("rsa_handshake", "served", "refreshed"),
    [
        (False, ("ecc", "rsa"), True),
        (True, ("ecc", "rsa"), True),
        (True, ("rsa",), True),
        (True, ("ecc",), False),
        (False, ("rsa",), False),
    ],
    ids=["ecies", "rsa", "rsa_only", "rsa_handshake_ecc_only", "ecies_rsa_only"],
)
async def test_a_refresh_is_announced_only_when_the_handshake_key_came_back(
    rsa_handshake: bool, served: tuple[str, ...], refreshed: bool
) -> None:
    """``CredentialsRefreshed`` follows a forced fetch that returned the key the
    handshake uses: the RSA key after an RSA CONN_INIT (``keys_optional``), else the
    ECC key. A fetch without it (an RSA station left on the static key) announces none."""
    cloud = FakeCloud(
        owner_ids={SYNTHETIC.station_sn: OWNER_ID},
        cipher_keys={SYNTHETIC.station_sn: "11" * 32} if "ecc" in served else {},
        rsa_cipher_keys={SYNTHETIC.station_sn: "rsa key"} if "rsa" in served else {},
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        events: list[Event] = []
        eufy.subscribe(events.append)
        await eufy.async_login()
        provider = eufy._credential_provider(SYNTHETIC.station_sn)
        await provider(refresh=True, cipher_id=1, **(KEYS_OPTIONAL if rsa_handshake else {}))
        assert cloud.cipher_ids_requested == [1]
        assert [e.station_sn for e in events if isinstance(e, CredentialsRefreshed)] == (
            [SYNTHETIC.station_sn] if refreshed else []
        )


async def test_discover_builds_a_standalone_station_that_reads_its_one_block() -> None:
    serial = "T8170" + SYNTHETIC.station_sn[5:]
    device = {
        "device_sn": serial,
        "parent_sn": serial,
        "device_type": 48,
        "device_channel": 0,
        "p2p_did": SYNTHETIC.did,
        "device_name": "standalone",
    }
    fake = FakeStation(
        serial=serial,
        cipher_id=98,
        receipt_len=STANDALONE_RECEIPT_LEN,
        params={48: {1224: "1", 1101: "51"}},
    )
    cloud = FakeCloud(
        devices=[device],
        owner_ids={serial: OWNER_ID},
        cipher_keys={serial: fake.ecc_private_key_hex},
    )
    await fake.start()
    try:
        async with aiohttp.ClientSession() as http:
            eufy = account(http, cloud)
            eufy._discovery_port = fake.discovery_port
            eufy._station_hosts = {serial: "127.0.0.1"}
            await eufy.async_login()
            [station] = await eufy.async_discover()
            try:
                assert station.is_standalone is True
                state = await station.async_update(wake=True)
                assert state.devices[0].serial == serial
                assert state.guard_mode is GuardMode.HOME
                assert eufy.cache.station_cipher_id(serial) == 98
            finally:
                await eufy.async_close()
    finally:
        fake.stop()


def standalone_device(sn: str, **extra: Any) -> dict[str, Any]:
    """A device that is its own station, with its catalogued cloud device type."""
    model = MODELS[sn[:5]]
    return {
        "device_sn": sn,
        "device_type": model.cloud_device_type,
        "parent_sn": sn,
        "device_channel": 0,
        "device_name": "Solo",
        "p2p_did": SYNTHETIC.did,
        "local_ip": "127.0.0.1",
    } | extra


# T8170: on the eufy app's on-demand list. T81A0: a battery camera the list leaves out.
@pytest.mark.parametrize("sn", ["T8170P0000000000", "T81A0P0000000000"])
async def test_on_demand_station_discover_and_start(sn: str) -> None:
    device = standalone_device(
        sn,
        params=[
            {"param_type": 1101, "param_value": "87", "update_time": 1600000000.0},
            {"param_type": 1224, "param_value": "1", "update_time": 1600000000.0},
        ],
    )
    async with aiohttp.ClientSession() as http:
        fake = FakeStation(serial=sn)
        await fake.start()
        try:
            cloud = FakeCloud(devices=[device])
            client = account(http, cloud)
            client._discovery_port = fake.discovery_port
            client._station_hosts = {sn: "127.0.0.1"}
            await client.async_discover()
            station = client.stations[sn]
            # Discover applies the cloud snapshot, so the on-demand station has state
            # without ever waking the camera.
            assert station.connects_on_demand is True
            assert station.state is not None
            assert station.state.devices[0].battery == 87
            await client.async_start(p2p=True, push=False)
            await asyncio.sleep(0.1)
            assert fake.conn_inits == 0  # a battery station holds no session
            await client.async_close()
        finally:
            fake.stop()


async def test_a_standalone_battery_lock_keeps_its_state_without_a_session() -> None:
    """A lock off the app's on-demand list that is its own station: its state is the device
    list's copy, a push changes it, a poll reads it, and nothing connects to the lock."""
    sn = "T85M0P0000000000"
    device = standalone_device(
        sn,
        device_type=299,
        params=[
            {"param_type": 6000, "param_value": "4", "update_time": 1600000000.0},
            {"param_type": 1101, "param_value": "87", "update_time": 1600000000.0},
        ],
    )
    fake = FakeStation(serial=sn, receipt_len=STANDALONE_RECEIPT_LEN, params={299: {6000: "3"}})
    await fake.start()
    try:
        async with aiohttp.ClientSession() as http:
            eufy = account(http, FakeCloud(devices=[device]))
            eufy._discovery_port = fake.discovery_port
            eufy._station_hosts = {sn: "127.0.0.1"}
            (station,) = await eufy.async_discover()
            try:
                await eufy.async_start(p2p=True, push=False)
                reading = eufy.lock_state(sn)
                assert reading is not None
                assert (reading.state, reading.source) == (
                    LockState.LOCKED,
                    LockStateSource.CLOUD,
                )
                eufy._on_push(unlock_push(sn, station_sn=sn))
                state = await station.async_update()
                assert state.devices[0].battery == 87
                pushed = eufy.lock_state(sn)
                assert pushed is not None
                assert pushed.state is LockState.UNLOCKED
                assert fake.conn_inits == 0
            finally:
                await eufy.async_close()
    finally:
        fake.stop()


@pytest.mark.parametrize(
    ("sn", "params", "level"),
    [
        ("T8520P0000000000", {6001: "55"}, 55),
        ("T8520P0000000000", {1101: "30", 6001: "55"}, 55),
        ("T8520P0000000000", {1101: "30"}, 30),
        ("T8530P0000000000", {1101: "30", 6001: "55"}, 30),  # a video lock
    ],
)
async def test_a_lock_that_is_its_own_station_reads_its_battery_from_the_device_list(
    sn: str, params: dict[int, str], level: int
) -> None:
    """A lock without a camera reports its level in 6001 on its own; the device list's
    copy gives it without a session."""
    listed = [
        {"param_type": pid, "param_value": value, "update_time": 1600000000.0}
        for pid, value in {6000: "4", **params}.items()
    ]
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[standalone_device(sn, params=listed)]))
        (station,) = await eufy.async_discover()
        try:
            assert station.has_battery() is True
            assert station.state is not None
            assert station.state.devices[0].battery == level
        finally:
            await eufy.async_close()


@pytest.mark.parametrize(
    ("sn", "on_demand", "battery"),
    [
        ("T8170P0000000000", True, True),  # on the app's list
        ("T8153P0000000000", True, None),  # on the app's list, no settings
        ("T81A0P0000000000", True, True),  # off the list, the battery device flag
        ("T8530P0000000000", True, True),  # a lock off the list, the battery device flag
        ("T84A1P0000000000", False, False),  # wired wall light: the flag declared False
        ("T8203P0000000000", False, True),  # a doorbell listing a battery, without the flag
        ("T8191P0000000000", True, None),  # no settings; a battery camera by the app's category
        ("T8360P0000000000", False, None),  # a camera without settings: unknown
        ("T8030P0000000000", False, False),  # a HomeBase: declares no battery level
    ],
)
async def test_a_station_is_reached_on_demand_by_the_app_list_or_the_battery_device_flag(
    sn: str, on_demand: bool, battery: bool | None
) -> None:
    cloud = FakeCloud(devices=[standalone_device(sn)])
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        (station,) = await eufy.async_discover()
        assert station.connects_on_demand is on_demand
        assert station.has_battery() is battery
        await eufy.async_close()


@pytest.mark.parametrize(
    ("own_station", "listed", "on_demand"),
    [(True, (1101, 2111), True), (True, (1101,), False), (False, (1101, 2111), False)],
    ids=["both", "no charging source", "paired"],
)
def test_a_camera_without_settings_is_reached_on_demand_by_its_own_list_entry(
    own_station: bool, listed: tuple[int, ...], on_demand: bool
) -> None:
    """A camera paired to a HomeBase lists both on mains too."""
    sn = "T8360P0000000000"
    entry = standalone_device(
        sn, params=[{"param_type": pid, "param_value": "1"} for pid in listed]
    ) | ({} if own_station else {"parent_sn": SYNTHETIC.station_sn})
    device = CloudDevice.from_api(entry)
    assert (sn in client_module._on_demand_stations([device])) is on_demand


async def test_a_camera_reached_on_demand_by_its_list_entry_stays_so_after_a_restart() -> None:
    """The cached entry decides as the fetched one, for the station and the setup choice."""
    params = [
        {"param_type": pid, "param_value": "1", "update_time": 1600000000.0} for pid in (1101, 2111)
    ]
    store = MemoryStore()
    cloud = FakeCloud(devices=[standalone_device("T8360P0000000000", params=params)])
    async with aiohttp.ClientSession() as http:
        for _ in range(2):
            eufy = account(http, cloud, store=store)
            (station,) = await eufy.async_discover()
            assert station.connects_on_demand is True
            (choice,) = await eufy.async_station_choices(timeout=0.1)
            assert choice.connects_on_demand is True
            await eufy.async_close()
    assert cloud.calls.count("devices") == 1


@pytest.mark.parametrize(
    ("sn", "extra", "channel"),
    [
        ("T8030P0000000000", {"parent_sn": None}, STATION_CHANNEL),  # a HomeBase 3
        ("T8170P0000000000", {}, 0),  # a standalone camera: its own channel
        ("T8410P0000000000", {"device_channel": 2}, 2),
    ],
)
async def test_discover_gives_each_session_the_channel_its_station_commands_name(
    sn: str, extra: dict[str, Any], channel: int
) -> None:
    cloud = FakeCloud(devices=[standalone_device(sn, **extra)])
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        (station,) = await eufy.async_discover()
        await eufy.async_close()
    assert station.session.command_channel == channel


@pytest.mark.parametrize("raw", ["300", "-2"])
async def test_a_cloud_channel_out_of_range_stops_no_station_from_being_discovered(
    raw: str,
) -> None:
    """A record whose ``device_channel`` the subheader cannot carry is discovered with no
    channel (-1); the account's other stations are discovered as before."""
    odd, good = "T8170P0000000000", "T8410P0000000000"
    devices = [
        standalone_device(odd, device_channel=raw),
        standalone_device(good, device_channel=2),
    ]
    cloud = FakeCloud(devices=devices)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        stations = await eufy.async_discover()
        await eufy.async_close()
    channels = {s.serial: s.session.command_channel for s in stations}
    assert channels == {odd: -1, good: 2}


async def test_a_standalone_doorbells_pushed_press_reaches_the_consumer() -> None:
    """A press pushed in the ``doorbell`` body arrives as the doorbell's DOORBELL_PRESS."""
    sn = "T8200" + SYNTHETIC.camera_sn[5:]
    body = {"event_type": "3103", "event_time": str(int(time.time())), "device_sn": sn}
    message = {"app_tab": "eufy_security", "type": "5", "span_id": "s1", "station_sn": sn}
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[standalone_device(sn)]))
        await eufy.async_discover()
        events: list[Event] = []
        eufy.subscribe(events.append)
        await eufy.async_start(p2p=False)
        StubPush.instances[-1].callback(decode_push(message | {"doorbell": json.dumps(body)}))
        await eufy.async_close()
    presses = [
        (e.station_sn, e.device_sn)
        for e in events
        if isinstance(e, SecurityEvent) and e.detection is DetectionType.DOORBELL_PRESS
    ]
    assert presses == [(sn, sn)]


@pytest.mark.parametrize("inner_sn", [True, False], ids=["inner-s", "no-inner-s"])
async def test_a_floodlights_push_without_a_kind_reaches_the_consumer_as_motion(
    inner_sn: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """A short-key security push naming neither a face nor a kind, with an empty outer
    device serial, arrives as the standalone camera's MOTION detection: the device is the
    inner ``s``, else the station serial (the camera is its own station)."""
    sn = "T8420" + SYNTHETIC.camera_sn[5:]
    at = int(time.time())
    inner = {"a": 1, "c": 0, "k": 18, "n": "Front", "t": at} | ({"s": sn} if inner_sn else {})
    message = {
        "app_tab": "eufy_security",
        "type": "3",
        "span_id": "s1",
        "station_sn": sn,
        "device_sn": "",
        "payload": json.dumps(inner),
    }
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[standalone_device(sn)]))
        await eufy.async_discover()
        events: list[Event] = []
        eufy.subscribe(events.append)
        await eufy.async_start(p2p=False)
        with caplog.at_level(logging.DEBUG, logger=client_module.__name__):
            StubPush.instances[-1].callback(decode_push(message))
        await eufy.async_close()
    [event] = [e for e in events if isinstance(e, SecurityEvent)]
    assert (event.station_sn, event.device_sn, event.event_type) == (sn, sn, None)
    read_as = [r.getMessage() for r in caplog.records if "names no device" in r.getMessage()]
    assert read_as == (
        [] if inner_sn else [f"push names no device: read as standalone camera {redact_serial(sn)}"]
    )
    assert event.detection is DetectionType.MOTION
    assert event.detection in DETECTION_KINDS
    assert event.detection_evidence == PUSH_KIND_EVIDENCE
    assert event.dedupe_key == f"{sn}:{at}:detection"


@pytest.mark.parametrize(
    ("devices", "station_sn"),
    [
        ([station_device(), camera_device()], SYNTHETIC.station_sn),
        ([standalone_device("T8200" + SYNTHETIC.camera_sn[5:])], "T8200" + SYNTHETIC.camera_sn[5:]),
        ([station_device(), camera_device()], SYNTHETIC.camera_sn),
    ],
    ids=["homebase", "standalone-doorbell", "paired-camera"],
)
async def test_a_push_without_a_device_names_one_only_for_a_standalone_camera(
    devices: list[dict[str, Any]], station_sn: str, caplog: pytest.LogCaptureFixture
) -> None:
    """A push without a device serial names no device unless its station is a standalone
    camera: not for a HomeBase, a standalone doorbell, or a camera paired to a HomeBase."""
    inner = {"a": 1, "c": 0, "n": "Front", "t": int(time.time())}
    message = {
        "app_tab": "eufy_security",
        "span_id": "s1",
        "station_sn": station_sn,
        "device_sn": "",
        "payload": json.dumps(inner),
    }
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=devices))
        await eufy.async_discover()
        events: list[Event] = []
        eufy.subscribe(events.append)
        await eufy.async_start(p2p=False)
        with caplog.at_level(logging.DEBUG, logger=client_module.__name__):
            StubPush.instances[-1].callback(decode_push(message))
        await eufy.async_close()
    [event] = [e for e in events if isinstance(e, SecurityEvent)]
    assert (event.station_sn, event.device_sn) == (station_sn, None)
    assert not [r for r in caplog.records if "names no device" in r.getMessage()]


async def test_a_p2p_push_without_a_device_keeps_none_for_a_standalone_camera(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Only a cloud push gets the standalone camera's serial as its device: a P2P push
    from the same camera without a device serial arrives with none."""
    sn = "T8420" + SYNTHETIC.camera_sn[5:]
    payload = {"event_type": 3101, "trigger_time": int(time.time() * 1000)}
    push = decode_camera_push(
        {"cmd": CMD_CAMERA_PUSH_NOTIFY, "payload": json.dumps(payload)}, station_sn=sn
    )
    assert push is not None
    assert push.device_sn is None
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[standalone_device(sn)]))
        await eufy.async_discover()
        events: list[Event] = []
        eufy.subscribe(events.append)
        await eufy.async_start(p2p=False)
        with caplog.at_level(logging.DEBUG, logger=client_module.__name__):
            eufy.stations[sn].session._bus.emit(push)
        await eufy.async_close()
    [event] = [e for e in events if isinstance(e, SecurityEvent)]
    assert (event.source, event.station_sn, event.device_sn) == (EventSource.P2P, sn, None)
    assert not [r for r in caplog.records if "names no device" in r.getMessage()]


async def test_a_hub_gets_the_cloud_refresh_loop_and_a_missing_copy_is_fetched_at_start() -> None:
    """A hub's cloud copy (its settings the dump lacks) is refreshed on the interval;
    a list cached without station parameters is fetched once when the stations start."""
    fake = FakeStation()
    await fake.start()
    cloud = FakeCloud.for_stations(fake)
    cloud.devices[0].pop("params")  # as a list cached before station entries kept them
    try:
        eufy = build_eufy_security(
            email=SYNTHETIC.email,
            store=MemoryStore(),
            cloud=cloud,
            stations={fake.serial: fake},
            cloud_state_refresh=0.2,
        )
        await eufy.async_discover()
        station = eufy.stations[fake.serial]
        before = station.has_cloud_copy
        cloud.devices[0]["params"] = [{"param_type": 1235, "param_value": "26"}]
        cloud.calls.clear()
        await eufy.async_start(push=False)
        assert cloud.calls.count("devices") == 1  # at start, not after the interval
        assert (before, station.has_cloud_copy) == (False, True)
        await asyncio.sleep(0.5)
        assert cloud.calls.count("devices") >= 2  # the loop runs without an on-demand station
        await eufy.async_close()
    finally:
        fake.stop()


async def test_async_refresh_cloud_state() -> None:
    async with aiohttp.ClientSession() as http:
        # no on-demand
        cloud = FakeCloud(devices=[station_device()])
        client = account(http, cloud, cloud_state_refresh=0.2)
        assert await client.async_refresh_cloud_state() == 0
        assert "devices" not in cloud.calls
        await client.async_close()

        sn = "T8170P0000000000"
        cloud2 = FakeCloud(
            devices=[
                {
                    "device_sn": sn,
                    "device_type": 48,
                    "parent_sn": sn,
                    "device_channel": 0,
                    "device_name": "Solo",
                    "p2p_did": SYNTHETIC.did,
                    "local_ip": "127.0.0.1",
                    "params": [
                        {"param_type": 1101, "param_value": "87", "update_time": 1600000000.0},
                    ],
                }
            ]
        )
        client2 = account(http, cloud2, cloud_state_refresh=0.1)
        await client2.async_discover()

        cloud2.devices[0]["params"].append(
            {"param_type": 1224, "param_value": "1", "update_time": 1600000001.0}
        )
        # With one on-demand station, it fetches the list and returns the number of new values
        count = await client2.async_refresh_cloud_state()
        assert count == 1
        assert cloud2.calls.count("devices") == 1

        events: list[Event] = []
        client2.subscribe(events.append)
        # A failing device-list fetch raises and emits CloudProblem.
        cloud2_original_devices = cloud2.devices

        async def failing_devices(*args: Any, **kwargs: Any) -> list[CloudDevice]:
            raise CloudError("Failed")

        # setattr: assigning over a method is what this test is for, and mypy
        # rejects the plain assignment form.
        setattr(client2.cloud, "async_get_devices", failing_devices)  # noqa: B010
        with pytest.raises(CloudError):
            await client2.async_refresh_cloud_state()

        assert any(isinstance(e, CloudProblem) for e in events)

        # With the cloud back, the refresh loop fetches the device list again.
        delattr(client2.cloud, "async_get_devices")
        cloud2.devices = cloud2_original_devices
        cloud2.calls.clear()

        await client2.async_start(p2p=True, push=False)
        await asyncio.sleep(0.3)
        assert cloud2.calls.count("devices") > 0

        await client2.async_close()
        cloud2.calls.clear()
        await asyncio.sleep(0.2)
        assert cloud2.calls.count("devices") == 0


async def test_a_hubs_cloud_copy_comes_from_the_list_and_its_refresh() -> None:
    """Discovery (cached list included) gives a hub its cloud copy; an explicit refresh
    fetches the list once and updates it; nothing wakes or polls on its own."""
    fake = FakeStation()
    cloud = FakeCloud.for_stations(fake)
    cloud.devices[0]["params"] = [{"param_type": 1065, "param_value": "1", "update_time": 1.7e9}]
    cloud.devices[0]["time_zone"] = encode_zone(zone_ids()[1])
    await fake.start()
    try:
        async with aiohttp.ClientSession() as http:
            eufy = account(http, cloud, cloud_state_refresh=0.1)
            eufy._discovery_port = fake.discovery_port
            eufy._station_hosts = {SYNTHETIC.station_sn: "127.0.0.1"}
            [station] = await eufy.async_discover()
            assert "devices" not in cloud.calls  # the warm cache carried the copy
            try:
                state = await station.async_update()
                assert state.setting("device_cross_cam_tracking_swtich") is True
                assert state.setting("timezone_set") == zone_ids()[1]
                assert state.cloud_param_ids == (1065, 1215)

                cloud.devices[0]["params"][0]["param_value"] = "0"
                cloud.devices[0]["params"][0]["update_time"] = 1.7e9 + 1
                assert await eufy.async_refresh_cloud_state() == 1
                assert cloud.calls.count("devices") == 1
                assert station.state is not None
                assert station.state.setting("device_cross_cam_tracking_swtich") is False

                await eufy.async_start(p2p=False, push=False)
                await asyncio.sleep(0.3)
                assert cloud.calls.count("devices") == 1  # no loop without an on-demand station
            finally:
                await eufy.async_close()
    finally:
        fake.stop()


async def test_guard_mode_push_updates_on_demand_station() -> None:
    async with aiohttp.ClientSession() as http:
        sn = "T8170P0000000000"
        cloud = FakeCloud(
            devices=[
                {
                    "device_sn": sn,
                    "device_type": 48,
                    "parent_sn": sn,
                    "device_channel": 0,
                    "device_name": "Solo",
                    "p2p_did": SYNTHETIC.did,
                }
            ]
        )
        client = account(http, cloud)
        await client.async_discover()

        event = SecurityEvent(
            source=EventSource.CLOUD,
            station_sn=sn,
            device_sn=sn,
            event_type=3103,
            guard_mode=GuardMode.HOME,
            event_time_ms=1800000000000,
            raw={},
        )
        client._deliver(event)
        state = client.stations[sn].state
        assert state is not None
        assert state.guard_mode == GuardMode.HOME

        await client.async_close()


@pytest.mark.usefixtures("door_models")
async def test_a_lock_push_sets_the_state_of_the_station_it_is_paired_to() -> None:
    lock_sn = "T8502P2000000001"
    lock = {
        "device_sn": lock_sn,
        "device_type": 52,
        "parent_sn": SYNTHETIC.station_sn,
        "device_channel": 1,
        "device_name": "Front",
    }
    async with aiohttp.ClientSession() as http:
        client = account(http, FakeCloud(devices=[station_device(), lock]))
        await client.async_discover()
        seen: list[Event] = []
        client.subscribe(seen.append)
        try:
            client._deliver(
                SecurityEvent(
                    source=EventSource.CLOUD,
                    station_sn=SYNTHETIC.station_sn,
                    device_sn=lock_sn,
                    event_type=264,  # locked from the app
                    event_time_ms=int(time.time() * 1000),
                    raw={},
                )
            )
            reading = client.stations[SYNTHETIC.station_sn].lock_state(lock_sn)
        finally:
            await client.async_close()
    assert reading is not None
    assert (reading.state, reading.source, reading.event_type) == (
        LockState.LOCKED,
        LockStateSource.PUSH,
        264,
    )
    changed = [e for e in seen if isinstance(e, LockStateChanged)]
    assert [(e.device_sn, e.state) for e in changed] == [(lock_sn, LockState.LOCKED)]
    assert isinstance(seen[0], SecurityEvent)  # the push itself first


async def test_a_lock_no_station_serves_reads_its_cloud_copy_and_pushes() -> None:
    """A listed lock no built station serves (no P2P id) has a merged reading too: the
    device list's copy of its lock-state parameter, then a newer push about it."""
    lock_sn = "T85D0P2000054329"
    lock = {
        "device_sn": lock_sn,
        "device_type": 202,
        "device_new_pn": "T85D0",
        "station_sn": lock_sn,
        "device_name": "Door",
        "params": [{"param_type": 6000, "param_value": "4"}],
    }
    async with aiohttp.ClientSession() as http:
        client = account(http, FakeCloud(devices=[station_device(), lock]))
        await client.async_discover(refresh=True)
        seen: list[Event] = []
        client.subscribe(seen.append)
        try:
            states = client._lock_states(lock_sn)
            assert states is not None
            listed = states.reading(lock_sn)
            client._deliver(
                SecurityEvent(
                    source=EventSource.CLOUD,
                    device_sn=lock_sn,
                    event_type=258,  # unlocked by hand
                    event_time_ms=int(time.time() * 1000),
                    raw={},
                )
            )
            pushed = states.reading(lock_sn)
        finally:
            await client.async_close()
    assert lock_sn not in {d.device_sn for s in client.stations.values() for d in s.devices}
    assert listed == LockReading(state=LockState.LOCKED, source=LockStateSource.CLOUD, raw="4")
    assert pushed is not None
    assert (pushed.state, pushed.source) == (LockState.UNLOCKED, LockStateSource.PUSH)
    changed = [e for e in seen if isinstance(e, LockStateChanged)]
    assert [(e.device_sn, e.state, e.station_sn) for e in changed] == [
        (lock_sn, LockState.UNLOCKED, None)
    ]


async def test_a_listed_device_of_no_catalogued_model_has_no_lock_state() -> None:
    """A lock grade needs a catalogued model: an entry whose product field names a lock but
    whose serial names no model keeps no reading of the lock-state parameter."""
    odd_sn = "T9990P2000054330"
    odd = {
        "device_sn": odd_sn,
        "device_type": 202,
        "device_new_pn": "T85D0",
        "station_sn": odd_sn,
        "device_name": "Door",
        "params": [{"param_type": 6000, "param_value": "4"}],
    }
    async with aiohttp.ClientSession() as http:
        client = account(http, FakeCloud(devices=[station_device(), odd]))
        await client.async_discover(refresh=True)
        try:
            reading = client.lock_state(odd_sn)
        finally:
            await client.async_close()
    assert reading is None


@pytest.mark.parametrize(
    ("serial", "code", "lock", "form"),
    [
        pytest.param("T8160P2000054330", "T85D0", True, None, id="lock-code-on-camera-serial"),
        pytest.param(
            "T85D0P2000054330", "T8160", False, LockForm.MQTT, id="camera-code-on-lock-serial"
        ),
    ],
)
async def test_a_listed_record_is_a_lock_by_its_code_and_routed_by_its_serial(
    serial: str, code: str, lock: bool, form: LockForm | None
) -> None:
    """The lock grade follows the product code the cloud lists, also on another product's
    serial: listed as a lock, a camera serial reads the lock state and is served as an MQTT
    lock; listed as a camera, a lock serial is neither. The command route follows the
    serial, as the eufy app picks a lock's route: none for the camera serial."""
    record = {
        "device_sn": serial,
        "device_type": 202,
        "device_new_pn": code,
        "station_sn": serial,
        "device_name": "Door",
        "params": [{"param_type": 6000, "param_value": "4"}],
    }
    async with aiohttp.ClientSession() as http:
        client = account(http, FakeCloud(devices=[station_device(), record]))
        await client.async_discover(refresh=True)
        try:
            reading = client.lock_state(serial)
            control = client.lock_control(serial)
            served = [u.served_by for u in client.unserved_devices if u.device.device_sn == serial]
        finally:
            await client.async_close()
    if lock:
        assert reading is not None
        assert (reading.state, reading.source) == (LockState.LOCKED, LockStateSource.CLOUD)
        assert served == ["mqtt"]
    else:
        assert reading is None
        assert served == ["none"]
    assert control.form is form
    if form is None:
        assert control.reason == "no lock command route for this model"


def test_client_rejects_zero_cloud_state_refresh() -> None:
    with pytest.raises(ValueError, match="cloud_state_refresh"):
        EufySecurity(
            no_session(), "test@example.com", "pass", store=MemoryStore(), cloud_state_refresh=0
        )


STANDALONE_SN = "T8170P2000000001"


class FirmwareCloud(StubCloud):
    """Devices across a hub, and a standalone; records which get a firmware check."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.checks: list[tuple[str, str, str]] = []

    async def async_get_devices(
        self, *, refresh: bool = False, rescan_regions: bool = False, login: bool = True
    ) -> list[CloudDevice]:
        return [
            CloudDevice(
                device_sn=SYNTHETIC.station_sn,
                device_type=18,
                name="Hub",
                p2p_did=SYNTHETIC.did,
                main_sw_version="3.8.7.4",
            ),
            CloudDevice(
                device_sn=SYNTHETIC.camera_sn,
                device_type=19,
                name="Cam",
                station_sn=SYNTHETIC.station_sn,
                channel=0,
                main_sw_version="3.4.3.0",
            ),
            CloudDevice(  # a standalone battery camera: its own station, no hub — skipped
                device_sn=STANDALONE_SN,
                device_type=48,
                name="Solo",
                station_sn=STANDALONE_SN,
                p2p_did=SYNTHETIC.did,
                main_sw_version="3.2.9.2",
            ),
            CloudDevice(  # a hub device with no reported version — skipped
                device_sn="T8030P2000099999",
                device_type=18,
                name="Quiet hub",
                p2p_did=SYNTHETIC.did,
            ),
        ]

    async def async_check_firmware(
        self,
        device_sn: str,
        *,
        ota_type: str,
        current_version_name: str,
        rom_version: int = 0,
    ) -> Any:
        self.checks.append((device_sn, ota_type, current_version_name))
        if device_sn == SYNTHETIC.camera_sn:
            return SimpleNamespace(device_sn=device_sn, version_name="3.5.0.0")
        return None


async def test_firmware_updates_checks_hub_devices_under_the_kit_type() -> None:
    store = warm_store(email=SYNTHETIC.email, cloud=two_stations())
    async with aiohttp.ClientSession() as http:
        eufy = EufySecurity(
            http, SYNTHETIC.email, "pw", store=store, _cloud_factory=cloud_factory(FirmwareCloud)
        )
        updates = await eufy.async_firmware_updates()
        await eufy.async_close()

    cloud = eufy.cloud
    assert isinstance(cloud, FirmwareCloud)
    # The hub and its camera are checked (each with its own serial + version) under the
    # hub's kit type; the standalone and the version-less hub are skipped.
    assert cloud.checks == [
        (SYNTHETIC.station_sn, "T8030_Kit", "3.8.7.4"),
        (SYNTHETIC.camera_sn, "T8030_Kit", "3.4.3.0"),
    ]
    assert [u.device_sn for u in updates] == [SYNTHETIC.camera_sn]


async def test_stations_read_the_model_settings_after_discovery() -> None:
    """A station reads its devices' model settings, loaded off the loop at discovery."""
    async with aiohttp.ClientSession() as http:
        eufy = EufySecurity(
            http,
            SYNTHETIC.email,
            "pw",
            store=MemoryStore(),
            _cloud_factory=cloud_factory(StubCloud),
        )
        stations = {s.serial: s for s in await eufy.async_discover()}
        await eufy.async_close()
    home = stations[SYNTHETIC.station_sn]
    assert {s.key for s in home.settings_for()} == set(settings_of("T8030"))
    camera = {s.key: s for s in home.settings_for(SYNTHETIC.camera_sn)}
    behind = connect_type(SYNTHETIC.station_sn, SYNTHETIC.camera_sn)
    assert camera["watermark_set"] is settings_of("T8160", behind)["watermark_set"]


# ── cloud session probe ──────────────────────────────────────────────────────


def _problems(events: list[Event]) -> list[CloudProblem]:
    return [e for e in events if isinstance(e, CloudProblem)]


async def test_the_session_probe_fetches_the_list_once() -> None:
    async with aiohttp.ClientSession() as http:
        cloud = FakeCloud()
        eufy = account(http, cloud)
        await eufy.async_discover()
        cloud.calls.clear()
        await eufy.async_probe_cloud_session()
        assert cloud.calls == ["devices", "houses"]
        await eufy.async_close()


async def test_a_probe_on_a_kicked_out_session_raises_and_latches_once() -> None:
    async with aiohttp.ClientSession() as http:
        cloud = FakeCloud()
        eufy = account(http, cloud)
        events: list[Event] = []
        eufy.subscribe(events.append)
        cloud.call_errors = [SessionReplacedError()]
        cloud.calls.clear()
        with pytest.raises(SessionReplacedError):
            await eufy.async_probe_cloud_session()
        assert eufy.session_replaced
        with pytest.raises(SessionReplacedError):
            await eufy.async_probe_cloud_session()  # latched: no I/O, no second problem
        assert cloud.calls == ["devices"]
        assert "login" not in cloud.calls
        assert [type(p.error) for p in _problems(events)] == [SessionReplacedError]

        await eufy.async_login(force=True)
        await eufy.async_probe_cloud_session()
        cloud.call_errors = [SessionReplacedError()]
        with pytest.raises(SessionReplacedError):
            await eufy.async_probe_cloud_session()
        assert len(_problems(events)) == 2  # news again after a success
        await eufy.async_close()


async def test_a_probe_rekeys_a_lapsed_identity_without_a_login() -> None:
    async with aiohttp.ClientSession() as http:
        cloud = FakeCloud()
        eufy = account(http, cloud)
        events: list[Event] = []
        eufy.subscribe(events.append)
        await eufy.async_probe_cloud_session()  # loads the cache
        before = eufy.cache.cloud_session("eu")["key_ident"]
        cloud.call_errors = [FakeCloud.refusal(463, 4404, "get identity error")]
        cloud.calls.clear()
        await eufy.async_probe_cloud_session()
        assert cloud.calls == ["devices", "devices", "houses"]  # refused, re-keyed, retried
        assert eufy.cache.cloud_session("eu")["key_ident"] != before
        assert _problems(events) == []
        await eufy.async_close()


async def test_a_probe_does_not_hide_a_refusal_behind_the_cached_list() -> None:
    refusal = FakeCloud.refusal(463, 4404, "get identity error")
    async with aiohttp.ClientSession() as http:
        cloud = FakeCloud()
        eufy = account(http, cloud)
        await eufy.async_discover(refresh=True)  # a cached list exists
        events: list[Event] = []
        eufy.subscribe(events.append)
        cloud.call_errors = [refusal, FakeCloud.refusal(463, 4404, "get identity error")]
        with pytest.raises(KeyExchangeRefusedError):
            await eufy.async_probe_cloud_session()
        assert [type(p.error) for p in _problems(events)] == [KeyExchangeRefusedError]
        assert "login" not in cloud.calls[1:]
        cloud.call_errors = [CommunicationError("no route")]
        with pytest.raises(CommunicationError):
            await eufy.async_probe_cloud_session()  # unreachable: raised, not served stale
        await eufy.async_close()


async def test_a_latched_session_fails_an_on_demand_wake_at_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With no cached DSK and the session latched, no wake can be built: the connect
    fails at once with the session's error instead of searching a LAN a sleeping
    battery camera never answers on."""
    monkeypatch.setattr(CloudDevice, "rendezvous_servers", ("192.0.2.1",))
    async with aiohttp.ClientSession() as http:
        cloud = FakeCloud()
        eufy = account(http, cloud)
        events: list[Event] = []
        eufy.subscribe(events.append)
        wake = eufy._wake_provider(CloudDevice.from_api(station_device()))
        cloud.call_errors = [SessionReplacedError()]
        with pytest.raises(SessionReplacedError):
            await eufy.async_probe_cloud_session()
        sent = list(cloud.calls)
        with pytest.raises(SessionReplacedError):
            await wake()
        assert cloud.calls == sent  # refused locally
        assert [type(p.error) for p in _problems(events)] == [SessionReplacedError]
        await eufy.async_close()


async def test_only_a_fetched_dsk_counts_as_a_cloud_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A DSK from the cache made no cloud call: it leaves a reported cloud problem
    reported, so the same failure again stays quiet. A fetched one makes it news."""
    monkeypatch.setattr(CloudDevice, "rendezvous_servers", ("192.0.2.1",))
    async with aiohttp.ClientSession() as http:
        cloud = FakeCloud()
        eufy = account(http, cloud)
        events: list[Event] = []
        eufy.subscribe(events.append)
        wake = eufy._wake_provider(CloudDevice.from_api(station_device()))
        serial = SYNTHETIC.station_sn

        async def failing_fetch() -> None:
            eufy.cache.drop_dsk_key(serial)
            cloud.call_errors = [FakeCloud.refusal(200, 26050, "no dsk")]
            assert await wake() is None

        await failing_fetch()
        assert len(_problems(events)) == 1
        eufy.cache.set_dsk_key(serial, "cached-dsk", time.time() + 3600)
        assert (await wake()) == Wake(servers=("192.0.2.1",), dsk="cached-dsk")
        await failing_fetch()
        assert len(_problems(events)) == 1  # the cache hit was no success
        eufy.cache.drop_dsk_key(serial)
        assert await wake() is not None  # fetched
        await failing_fetch()
        assert len(_problems(events)) == 2
        await eufy.async_close()


async def test_concurrent_connects_fetch_one_dsk_per_station(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A held and a short-lived session of one station, and a second station, all
    connecting at once: one ``get_dsk_keys`` per station."""
    monkeypatch.setattr(CloudDevice, "rendezvous_servers", ("192.0.2.1",))
    fetch = EufyCloudApi._fetch_dsk

    async def slow_fetch(api: EufyCloudApi, station_sn: str, **kwargs: Any) -> Any:
        await asyncio.sleep(0.01)  # the request is in flight while the others ask
        return await fetch(api, station_sn, **kwargs)

    monkeypatch.setattr(EufyCloudApi, "_fetch_dsk", slow_fetch)
    async with aiohttp.ClientSession() as http:
        cloud = FakeCloud()
        eufy = account(http, cloud)
        home = eufy._wake_provider(CloudDevice.from_api(station_device()))
        other = eufy._wake_provider(CloudDevice.from_api(garage_device()))
        await asyncio.gather(home(), home(), home(), other(), other())
        fetches = [call for call in cloud.calls if call.startswith("dsk:")]
        assert sorted(fetches) == sorted(
            f"dsk:{redact_serial(sn)}" for sn in (SYNTHETIC.station_sn, OTHER_STATION_SN)
        )
        await eufy.async_close()


async def test_every_station_gets_the_rendezvous_and_its_reported_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A held station has the rendezvous connect as well (see ``_rendezvous_on``);
    one without a configured or cloud address also searches the address it reports."""
    monkeypatch.setattr(CloudDevice, "rendezvous_servers", ("192.0.2.1",))
    garage = garage_device() | {
        "params": [{"param_type": PARAM_LAN_IP, "param_value": "192.0.2.77"}]
    }
    cloud = FakeCloud(devices=[station_device(), camera_device(), garage])
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        stations = {s.serial: s for s in await eufy.async_discover()}
        home, other = stations[SYNTHETIC.station_sn], stations[OTHER_STATION_SN]
        assert not home.connects_on_demand
        assert home.session._p2p._wake_provider is not None
        assert other.session._p2p._wake_provider is not None
        assert (home.session.extra_hosts, other.session.extra_hosts) == ((), ("192.0.2.77",))
        assert other.lan_path.host_source is HostSource.DEVICE
        assert home.lan_path.host_source is HostSource.CLOUD
        await eufy.async_close()


async def test_a_cached_only_wake_never_calls_the_cloud(monkeypatch: pytest.MonkeyPatch) -> None:
    """``cached_only``: the wake from a fresh cached DSK, else None, with no fetch and
    no cloud problem either way."""
    monkeypatch.setattr(CloudDevice, "rendezvous_servers", ("192.0.2.1",))
    async with aiohttp.ClientSession() as http:
        cloud = FakeCloud()
        eufy = account(http, cloud)
        events: list[Event] = []
        eufy.subscribe(events.append)
        wake = eufy._wake_provider(CloudDevice.from_api(station_device()))
        serial = SYNTHETIC.station_sn
        sent = list(cloud.calls)
        assert await wake(cached_only=True) is None
        eufy.cache.set_dsk_key(serial, "cached-dsk", time.time() + 3600)
        assert await wake(cached_only=True) == Wake(servers=("192.0.2.1",), dsk="cached-dsk")
        eufy.cache.set_dsk_key(serial, "stale-dsk", time.time() + 1)  # inside the margin
        assert await wake(cached_only=True) is None
        assert cloud.calls == sent
        assert _problems(events) == []
        await eufy.async_close()


async def test_a_cached_only_wake_without_servers_is_none() -> None:
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud())
        eufy.cache.set_dsk_key(SYNTHETIC.station_sn, "cached-dsk", time.time() + 3600)
        wake = eufy._wake_provider(CloudDevice.from_api(station_device()))
        assert await wake(cached_only=True) is None
        await eufy.async_close()


def _link_path_store(cloud: FakeCloud, paths: Mapping[str, object]) -> MemoryStore:
    """A warm store whose station entries hold ``paths`` as their last link path."""
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    assert store.data is not None
    for serial, path in paths.items():
        store.data.setdefault("stations", {}).setdefault(serial, {})["link_path"] = path
    return store


async def test_a_station_session_starts_from_the_cached_link_path() -> None:
    """The path a station's last link took, kept in the cache, is the session's initial
    one: a station last reached through its servers goes there on the first attempt
    after a restart."""
    cloud = two_stations()
    store = _link_path_store(cloud, {SYNTHETIC.station_sn: "rendezvous"})
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud, store=store)
        stations = {s.serial: s for s in await eufy.async_discover()}
        assert stations[SYNTHETIC.station_sn].session.connect_path is ConnectPath.RENDEZVOUS
        assert stations[SYNTHETIC.station_sn].session._p2p._rendezvous_on(1)
        assert stations[OTHER_STATION_SN].session.connect_path is None  # none stored
        await eufy.async_close()


async def test_a_link_records_its_path_in_the_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    """A station kept as last reached through its servers that the LAN answers is
    stored as ``"lan"`` once its link is up, and survives the close."""
    fake = FakeStation()
    await fake.start()
    cloud = FakeCloud.for_stations(fake)
    store = _link_path_store(cloud, {fake.serial: "rendezvous"})
    try:
        eufy = build_eufy_security(
            email=SYNTHETIC.email, store=store, cloud=cloud, stations={fake.serial: fake}
        )
        await eufy.async_discover()
        assert await eufy.async_start(push=False) == {}
        await wait_for(lambda: eufy.cache.link_path(fake.serial) is ConnectPath.LAN)
        await eufy.async_close()
    finally:
        fake.stop()
    assert store.data is not None
    assert store.data["stations"][fake.serial]["link_path"] == "lan"


async def test_the_link_path_is_saved_only_when_it_changes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    saves: list[float] = []
    monkeypatch.setattr(
        storage_module.SessionCache, "schedule_save", lambda self, delay=0.0: saves.append(delay)
    )
    cloud = two_stations()
    store = _link_path_store(cloud, {SYNTHETIC.station_sn: "lan"})
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud, store=store)
        stations = {s.serial: s for s in await eufy.async_discover()}
        saves.clear()  # the discovery's: its first accepted call
        session = stations[SYNTHETIC.station_sn].session
        up = ConnectionChanged(station_sn=SYNTHETIC.station_sn, connected=True)
        eufy._on_station_event(up)  # still lan
        assert saves == []
        session._p2p._connect_path = ConnectPath.RENDEZVOUS
        eufy._on_station_event(up)
        eufy._on_station_event(up)
        assert len(saves) == 1
        assert eufy.cache.link_path(SYNTHETIC.station_sn) is ConnectPath.RENDEZVOUS
        session._p2p._connect_path = ConnectPath.LAN
        eufy._on_station_event(ConnectionChanged(station_sn=SYNTHETIC.station_sn, connected=False))
        eufy._on_station_event(  # a link of a station this client did not build
            ConnectionChanged(station_sn="T8030P2000099999", connected=True)
        )
        assert len(saves) == 1
        await eufy.async_close()


@pytest.mark.parametrize("refresh", [False, True])
async def test_a_station_the_list_no_longer_names_loses_its_link_path(refresh: bool) -> None:
    """A whole list, the cached one or one fetched now, drops the path of a station it
    does not name."""
    cloud = FakeCloud(devices=[station_device(), camera_device()])
    store = _link_path_store(
        cloud, {SYNTHETIC.station_sn: "rendezvous", OTHER_STATION_SN: "rendezvous"}
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud, store=store)
        await eufy.async_discover(refresh=refresh)
        assert eufy.device_list_source == ("fetched" if refresh else "cache")
        assert eufy.cache.link_path(SYNTHETIC.station_sn) is ConnectPath.RENDEZVOUS
        assert eufy.cache.link_path(OTHER_STATION_SN) is None
        assert store.data is not None
        assert "link_path" not in store.data["stations"][OTHER_STATION_SN]  # saved at once
        await eufy.async_close()


async def test_a_listed_station_this_client_does_not_build_keeps_its_link_path() -> None:
    """A station the list still names keeps its path whether or not it is built here
    (included remote, or served by another account)."""
    cloud = two_stations()
    store = _link_path_store(
        cloud, {SYNTHETIC.station_sn: "rendezvous", OTHER_STATION_SN: "rendezvous"}
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(
            http,
            cloud,
            store=store,
            stations={SYNTHETIC.station_sn: Reach.LOCAL, OTHER_STATION_SN: Reach.REMOTE},
        )
        await eufy.async_discover()
        assert set(eufy.stations) == {SYNTHETIC.station_sn}
        assert eufy.cache.link_path(OTHER_STATION_SN) is ConnectPath.RENDEZVOUS
        await eufy.async_close()


@pytest.mark.parametrize("source", ["fallback", "unsent"])
async def test_a_list_that_is_not_whole_drops_no_link_path(
    monkeypatch: pytest.MonkeyPatch, source: str
) -> None:
    """A list the cloud did not answer whole (a failed refresh's fallback, or nothing
    sent while every scope is suspended) names no station's absence: every kept path
    stays."""
    cloud = FakeCloud(devices=[station_device(), camera_device()])
    store = _link_path_store(cloud, {OTHER_STATION_SN: "rendezvous"})
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud, store=store)
        listed = eufy.cloud.async_get_devices

        async def partial(**kwargs: Any) -> list[CloudDevice]:
            devices = await listed(**kwargs)
            eufy.cloud.device_list_source = source  # type: ignore[assignment]
            return devices

        monkeypatch.setattr(eufy.cloud, "async_get_devices", partial)
        await eufy.async_discover()
        assert eufy.cache.link_path(OTHER_STATION_SN) is ConnectPath.RENDEZVOUS
        await eufy.async_close()


STATION_LAN = "192.0.2.77"
"""The punch-tested station's LAN address; routed to its loopback session socket."""
SERVER = ("192.0.2.1", RENDEZVOUS_PORT)
"""The station's rendezvous server; routed to a loopback :class:`_PunchToServer`."""


def _route_punches(monkeypatch: pytest.MonkeyPatch, fake: FakeStation, server_port: int) -> None:
    """Every transport the client opens reaches :data:`SERVER` at ``server_port`` and
    :data:`STATION_LAN` at the fake's session socket (its discovery socket at the
    discovery port), all on loopback, and drops the rest of what goes to the server's
    host."""
    connect = PPPPTransport.connect

    async def routed(transport: PPPPTransport, host: str | None, **kwargs: Any) -> Did:
        send, receive = transport._sendto, transport.datagram_received
        start_alive = transport._start_alive_thread
        station = ("127.0.0.1", fake.session_port)
        server = ("127.0.0.1", server_port)

        def sendto(packet: bytes, addr: tuple[str, int]) -> None:
            if addr == SERVER:
                send(packet, server)
            elif addr == (STATION_LAN, fake.discovery_port):
                send(packet, ("127.0.0.1", fake.discovery_port))
            elif addr[0] == STATION_LAN:
                send(packet, station)
            elif addr[0] != SERVER[0]:
                send(packet, addr)

        def received(data: bytes, addr: tuple[str | Any, int]) -> None:
            if addr == station:
                addr = (STATION_LAN, addr[1])
            elif addr == server:
                addr = SERVER
            receive(data, addr)

        transport._sendto = sendto  # type: ignore[method-assign]
        transport.datagram_received = received  # type: ignore[method-assign]
        transport._start_alive_thread = lambda peer: start_alive(  # type: ignore[method-assign]
            station if peer[0] == STATION_LAN else peer
        )
        return await connect(transport, host, **kwargs)

    monkeypatch.setattr(PPPPTransport, "connect", routed)


@pytest.mark.parametrize(
    ("stored", "networks", "path"),
    [
        (None, (IPv4Network("192.0.2.0/24"),), ConnectPath.LAN),
        ("rendezvous", (IPv4Network("192.0.2.0/24"),), ConnectPath.LAN),
        (None, (IPv4Network("198.51.100.0/24"),), ConnectPath.RENDEZVOUS),
    ],
)
async def test_a_station_answering_the_punch_first_is_stored_by_this_hosts_networks(
    monkeypatch: pytest.MonkeyPatch,
    stored: str | None,
    networks: tuple[IPv4Network, ...],
    path: ConnectPath,
) -> None:
    """A station that ignores the LAN search (as once after a close) and answers the
    punch toward its LAN address, with its DSK cached: in one of this host's networks
    the link is stored as ``"lan"`` (a stored ``"rendezvous"`` too), on another subnet
    as ``"rendezvous"``. No ``get_dsk_keys`` is sent."""
    monkeypatch.setattr(transport_module, "ON_LINK_PUNCH_GRACE", 0.3)
    fake = FakeStation(ignore_searches=1000, answers_punch=True)
    await fake.start()
    server = _PunchToServer([encode_sockaddr(STATION_LAN, fake.session_port)])
    endpoint, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: server, local_addr=("127.0.0.1", 0)
    )
    _route_punches(monkeypatch, fake, endpoint.get_extra_info("sockname")[1])
    monkeypatch.setattr(CloudDevice, "rendezvous_servers", (SERVER[0],))
    monkeypatch.setattr(netif, "local_networks", lambda: networks)
    cloud = FakeCloud.for_stations(fake)
    store = _link_path_store(cloud, {} if stored is None else {fake.serial: stored})
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=store, cloud=cloud, stations={fake.serial: fake}
    )
    try:
        await eufy.async_discover()
        eufy.cache.set_dsk_key(fake.serial, "cached-dsk", time.time() + 3600)
        assert await eufy.async_start(push=False) == {}
        await wait_for(lambda: eufy.cache.link_path(fake.serial) is path)
        assert eufy.stations[fake.serial].session.stats().connects_by_path == {str(path): 1}
    finally:
        await eufy.async_close()
        fake.stop()
        endpoint.close()
    assert fake.searches > 0  # searched, and ignored
    assert not [call for call in cloud.calls if call.startswith("dsk:")]
    assert store.data is not None
    assert store.data["stations"][fake.serial]["link_path"] == str(path)


async def _punch_only_station(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[FakeStation, asyncio.DatagramTransport]:
    """A started station at :data:`STATION_LAN` that ignores every LAN search but
    answers a punch, and its rendezvous server naming that address (the endpoint to
    close)."""
    fake = FakeStation(ignore_searches=1000, answers_punch=True)
    await fake.start()
    server = _PunchToServer([encode_sockaddr(STATION_LAN, fake.session_port)])
    endpoint, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: server, local_addr=("127.0.0.1", 0)
    )
    _route_punches(monkeypatch, fake, endpoint.get_extra_info("sockname")[1])
    monkeypatch.setattr(CloudDevice, "rendezvous_servers", (SERVER[0],))
    return fake, endpoint


@pytest.mark.parametrize("override", [False, True])
async def test_a_station_whose_lan_reply_is_blocked_shows_it_on_its_lan_path(
    monkeypatch: pytest.MonkeyPatch, override: bool
) -> None:
    """A station on this host's network that never answers the LAN search but answers
    the punch toward its LAN address: linked after the on-link grace, as a LAN link,
    and its ``lan_path`` warns ``lan_reply_blocked`` at the address it answered from,
    with no local port pinned (discovery searches that address). The host's networks
    come from the interfaces, or from ``local_networks`` when given (the interfaces then
    unread)."""
    monkeypatch.setattr(transport_module, "ON_LINK_PUNCH_GRACE", 0.3)
    fake, endpoint = await _punch_only_station(monkeypatch)
    ours = (IPv4Network("192.0.2.0/24"),)
    reads: list[None] = []

    def reader() -> tuple[IPv4Network, ...]:
        reads.append(None)
        return ours

    monkeypatch.setattr(netif, "local_networks", reader)
    cloud = FakeCloud.for_stations(fake)
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=MemoryStore(),
        cloud=cloud,
        stations={fake.serial: fake},
        station_hosts={fake.serial: STATION_LAN},
        local_networks=list(ours) if override else None,
    )
    try:
        await eufy.async_discover()
        station = eufy.stations[fake.serial]
        assert PathWarning.LAN_REPLY_BLOCKED not in station.lan_path.warnings
        eufy.cache.set_dsk_key(fake.serial, "cached-dsk", time.time() + 3600)
        started = time.monotonic()
        assert await eufy.async_start(push=False) == {}
        await wait_for(lambda: station.session.stats().connects == 1)
        assert time.monotonic() - started >= 0.3
        stats = station.session.stats()
        assert stats.connect_path == "lan"
        assert stats.lan_reply_blocked is True
        path = station.lan_path
        assert PathWarning.LAN_REPLY_BLOCKED in path.warnings
        assert PathWarning.EPHEMERAL_PORT in path.warnings
        assert path.station_ip == STATION_LAN
        assert path.local_port == 0
        assert bool(reads) is not override
        await wait_for(lambda: eufy.cache.lan_reply_blocked(fake.serial))
        assert eufy.cache.link_path(fake.serial) is ConnectPath.LAN
        # A probe while the link is up reports it from the session, warning kept.
        (probed,) = await eufy.async_probe_lan()
        assert probed.answered is None
        assert PathWarning.LAN_REPLY_BLOCKED in probed.warnings
    finally:
        await eufy.async_close()
        fake.stop()
        endpoint.close()
    assert fake.searches > 0  # searched at its address, and ignored


@pytest.mark.real_param_settle
async def test_no_local_networks_means_no_station_is_on_link(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``local_networks=[]``: this host has no network to treat as on-link. The station
    above is punched at once (no grace) and links as ``"rendezvous"``, never flagged;
    the interfaces are not read."""
    monkeypatch.setattr(transport_module, "ON_LINK_PUNCH_GRACE", 2.0)
    fake, endpoint = await _punch_only_station(monkeypatch)

    def unread() -> tuple[IPv4Network, ...]:
        raise AssertionError("the interfaces were read")

    monkeypatch.setattr(netif, "local_networks", unread)
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=MemoryStore(),
        cloud=FakeCloud.for_stations(fake),
        stations={fake.serial: fake},
        station_hosts={fake.serial: STATION_LAN},
        local_networks=[],
    )
    try:
        await eufy.async_discover()
        station = eufy.stations[fake.serial]
        eufy.cache.set_dsk_key(fake.serial, "cached-dsk", time.time() + 3600)
        started = time.monotonic()
        assert await eufy.async_start(push=False) == {}
        await wait_for(lambda: station.session.stats().connects == 1)
        assert time.monotonic() - started < 1.0
        stats = station.session.stats()
        assert stats.connect_path == "rendezvous"
        assert stats.lan_reply_blocked is False
        assert PathWarning.LAN_REPLY_BLOCKED not in station.lan_path.warnings
    finally:
        await eufy.async_close()
        fake.stop()
        endpoint.close()


@pytest.mark.parametrize(
    "networks",
    [
        ["192.0.2.0/24"],
        [IPv6Network("2001:db8::/32")],
        [IPv4Address("192.0.2.1")],
        IPv4Network("192.0.2.0/30"),  # a network, not a sequence of them
    ],
)
def test_local_networks_take_only_ipv4_networks(networks: Any) -> None:
    with pytest.raises(ValueError, match="local_networks"):
        EufySecurity(
            no_session(),
            SYNTHETIC.email,
            None,
            store=MemoryStore(),
            local_networks=networks,
            _cloud_factory=cloud_factory(StubCloud),
        )


async def test_a_station_stored_with_a_blocked_lan_reply_warns_and_goes_to_the_servers_at_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The kept record of an earlier run: the station's ``lan_path`` warns before its
    first link, and its first attempt runs the rendezvous with a DSK fetched from the
    cloud (no LAN-only first attempt); its LAN link then clears the record."""
    fake = FakeStation()
    await fake.start()
    calls: list[bool] = []
    connect = PPPPTransport.connect

    async def recording(transport: PPPPTransport, host: str | None, **kwargs: Any) -> Did:
        calls.append(kwargs.get("wake") is not None)
        kwargs.pop("wake", None)
        return await connect(transport, host, **kwargs)

    monkeypatch.setattr(PPPPTransport, "connect", recording)
    monkeypatch.setattr(CloudDevice, "rendezvous_servers", (SERVER[0],))
    cloud = FakeCloud.for_stations(fake)
    store = _link_path_store(cloud, {fake.serial: "lan"})
    assert store.data is not None
    store.data["stations"][fake.serial]["lan_reply_blocked"] = True
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=store, cloud=cloud, stations={fake.serial: fake}
    )
    try:
        await eufy.async_discover()
        station = eufy.stations[fake.serial]
        assert PathWarning.LAN_REPLY_BLOCKED in station.lan_path.warnings
        assert await eufy.async_start(push=False) == {}
        await wait_for(lambda: not eufy.cache.lan_reply_blocked(fake.serial))
        assert PathWarning.LAN_REPLY_BLOCKED not in station.lan_path.warnings
    finally:
        await eufy.async_close()
        fake.stop()
    assert calls == [True]
    assert [call for call in cloud.calls if call.startswith("dsk:")]
    assert "lan_reply_blocked" not in store.data["stations"][fake.serial]


# ── models without a bundled file ───────────────────────────────────────────

UNBUNDLED = "T9999"


def unbundled_td(*, large_version: int = 1) -> dict[str, Any]:
    return thing_description(
        UNBUNDLED,
        [
            enum_property("motion_sensitivity", {1: "low", 2: "high"}),
            range_property("record_time", 10, 120, unit="s"),
        ],
        large_version=large_version,
    )


def unbundled_cloud(**kwargs: Any) -> FakeCloud:
    """The synthetic station with its camera reporting the unbundled product code."""
    camera = camera_device() | {"device_new_pn": UNBUNDLED}
    return FakeCloud(devices=[station_device(), camera], **kwargs)


async def test_an_unbundled_model_is_listed_read_only_after_one_request() -> None:
    cloud = unbundled_cloud(things={UNBUNDLED: unbundled_td()})
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        (station,) = await eufy.async_discover()
        settings = station.settings_for(SYNTHETIC.camera_sn)
        assert [s.key for s in settings] == ["motion_sensitivity", "record_time"]
        assert all(not s.writable and not s.readable for s in settings)
        assert {s.note for s in settings} == {"not in bundled data"}
        with pytest.raises(UnsupportedError, match="not writable"):
            await station.async_set_setting("motion_sensitivity", 2, device_sn=SYNTHETIC.camera_sn)
        await eufy.async_discover()  # warm: no second request
        await eufy.async_close()
    assert cloud.calls.count("things") == 1
    assert "login" not in cloud.calls


# T81A0: a serial prefix whose bundled settings declare the flag; the cloud's code wins.
@pytest.mark.parametrize("sn", ["T8360P0000000000", "T81A0P0000000000"])
@pytest.mark.parametrize("listed_battery", [True, False])
async def test_an_unbundled_station_keeps_a_held_session_whatever_its_listing(
    sn: str, listed_battery: bool
) -> None:
    """The decision reads no thing description the cloud serves: a cloud
    listing that may arrive on a later discovery cannot change it after the station is
    built."""
    td = unbundled_td()
    if listed_battery:
        td["properties"].append(range_property(BATTERY_PROPERTY, 0, 100, unit="%"))
    device = standalone_device(sn, device_new_pn=UNBUNDLED)
    cloud = FakeCloud(devices=[device], things={UNBUNDLED: td})
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        (station,) = await eufy.async_discover()
        assert station.has_battery() is listed_battery
        assert station.connects_on_demand is False
        await eufy.async_close()


@pytest.fixture
def scan_logs(caplog: pytest.LogCaptureFixture) -> pytest.LogCaptureFixture:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security")
    return caplog


def scan_records(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    """The client's model-scan lines at INFO and above."""
    return [
        r
        for r in caplog.records
        if r.name == "eufy_home_security.client"
        and r.levelno >= logging.INFO
        and "thing description" in r.getMessage()
    ]


async def test_without_a_session_the_scan_lists_nothing_logs_once_and_retries_on_refresh(
    scan_logs: pytest.LogCaptureFixture,
) -> None:
    cloud = unbundled_cloud(
        things={UNBUNDLED: unbundled_td()}, things_error=NoCachedSessionError("no session")
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        assert eufy.model_status() == ()
        (station,) = await eufy.async_discover()
        assert station.settings_for(SYNTHETIC.camera_sn) == ()
        await eufy.async_discover(refresh=True)
        status = {m.product_code: m for m in eufy.model_status()}
        await eufy.async_close()
    assert cloud.calls.count("things") == 2
    assert "login" not in cloud.calls
    assert [r.levelno for r in scan_records(scan_logs)] == [logging.INFO]
    assert status[UNBUNDLED].state == "unknown"


@pytest.mark.parametrize(
    ("things", "error", "level"),
    [
        ({}, CloudError("synthetic"), logging.WARNING),
        ({}, ProtocolError("synthetic"), logging.WARNING),
        ({}, None, logging.INFO),  # the reply omits the code
        ({UNBUNDLED: {"profile": {"product_code": UNBUNDLED}}}, None, logging.WARNING),
    ],
    ids=["cloud-error", "protocol-error", "omitted", "no-properties"],
)
async def test_a_failed_listing_leaves_nothing_and_never_fails_discovery(
    scan_logs: pytest.LogCaptureFixture,
    things: dict[str, Any],
    error: EufySecurityError | None,
    level: int,
) -> None:
    cloud = unbundled_cloud(things=things, things_error=error)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        (station,) = await eufy.async_discover()
        assert station.settings_for(SYNTHETIC.camera_sn) == ()
        await eufy.async_close()
    assert [r.levelno for r in scan_records(scan_logs)] == [level]


async def test_a_rekey_answer_to_the_scan_rekeys_once_and_lists_the_settings(
    scan_logs: pytest.LogCaptureFixture,
) -> None:
    cloud = unbundled_cloud(
        things={UNBUNDLED: unbundled_td()},
        things_errors=[FakeCloud.refusal(463, 4404, "get identity error")],
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        await eufy.async_probe_cloud_session()  # loads the cache
        logins = eufy.cloud.cloud_status().logins_in_window
        exchanges = cloud.key_exchanges
        (station,) = await eufy.async_discover()
        keys = [s.key for s in station.settings_for(SYNTHETIC.camera_sn)]
        assert eufy.cloud.cloud_status().logins_in_window == logins
        await eufy.async_close()
    assert keys == ["motion_sensitivity", "record_time"]
    assert cloud.key_exchanges == exchanges + 1
    assert cloud.calls.count("things") == 2  # refused, then retried once
    assert "login" not in cloud.calls
    assert scan_records(scan_logs) == []


async def test_a_second_rekey_answer_to_the_scan_is_logged_at_info_by_its_meaning(
    scan_logs: pytest.LogCaptureFixture,
) -> None:
    refusal = FakeCloud.refusal(463, 4404, "get identity error")
    cloud = unbundled_cloud(things={UNBUNDLED: unbundled_td()}, things_error=refusal)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        (station,) = await eufy.async_discover()
        assert station.settings_for(SYNTHETIC.camera_sn) == ()
        await eufy.async_close()
    assert cloud.calls.count("things") == 2
    assert "login" not in cloud.calls
    (record,) = scan_records(scan_logs)
    assert record.levelno == logging.INFO
    assert record.getMessage() == (
        f"no settings listed for {UNBUNDLED} from its thing description: the cloud refused "
        "this client's key identity after a new key exchange; listed at the next refresh"
    )


async def test_a_no_session_line_and_a_key_refused_line_for_one_code_both_appear(
    scan_logs: pytest.LogCaptureFixture,
) -> None:
    cloud = unbundled_cloud(
        things={UNBUNDLED: unbundled_td()},
        things_errors=[NoCachedSessionError("no session")],
        things_error=FakeCloud.refusal(463, 4404, "get identity error"),
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        await eufy.async_discover()
        await eufy.async_discover(refresh=True)
        await eufy.async_close()
    prefix = f"no settings listed for {UNBUNDLED} from its thing description: "
    assert [r.getMessage() for r in scan_records(scan_logs)] == [
        f"{prefix}no cached cloud session",
        f"{prefix}the cloud refused this client's key identity after a new key exchange; "
        "listed at the next refresh",
    ]


@pytest.mark.parametrize(
    ("first", "second", "text"),
    [
        (CloudError("synthetic refusal"), CloudError("other text"), "synthetic refusal"),
        (CloudError(), CloudError(), "cloud request failed"),
    ],
    ids=["message", "no-message"],
)
async def test_a_scan_failure_is_logged_once_by_its_message_never_a_class_name(
    scan_logs: pytest.LogCaptureFixture, first: CloudError, second: CloudError, text: str
) -> None:
    cloud = unbundled_cloud(things_error=first)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        await eufy.async_discover()
        cloud.things_error = second  # the same kind of failure, another text: no new line
        await eufy.async_discover(refresh=True)
        await eufy.async_close()
    assert cloud.calls.count("things") == 2
    assert [r.getMessage() for r in scan_records(scan_logs)] == [
        f"no settings listed for {UNBUNDLED} from its thing description: {text}"
    ]


async def test_newer_vendor_data_is_logged_once_and_the_bundled_settings_stay(
    scan_logs: pytest.LogCaptureFixture,
) -> None:
    bundled = bundled_td_version("T8160")
    assert bundled is not None
    unbundled_camera = camera_device(NEW_CAMERA_SN, channel=1) | {"device_new_pn": UNBUNDLED}
    cloud = FakeCloud(
        devices=[station_device(), camera_device(), unbundled_camera],
        things={
            "T8160": thing_description("T8160", [], large_version=bundled + 1),
            UNBUNDLED: unbundled_td(),
        },
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        (station,) = await eufy.async_discover()
        await eufy.async_discover(refresh=True)
        by_key = {s.key: s for s in station.settings_for(SYNTHETIC.camera_sn)}
        status = eufy.model_status()
        await eufy.async_close()
    assert cloud.things_requested == [("T8030", "T8160", UNBUNDLED)] * 2
    newer = f"vendor data for T8160 is newer than bundled (td {bundled + 1} > {bundled})"
    assert [r.getMessage() for r in scan_logs.records].count(newer) == 1
    assert all(by_key[k] == v for k, v in settings_of("T8160").items() if k not in PARENTLESS_ONLY)
    from eufy_home_security import ModelStatus  # noqa: PLC0415 - the public export

    assert status == (
        ModelStatus("T8030", "bundled", bundled_td_version("T8030"), None),
        ModelStatus("T8160", "bundled", bundled, bundled + 1),
        ModelStatus(UNBUNDLED, "cloud-listed", None, 1),
    )
    assert [m.newer_vendor_data for m in status] == [False, True, False]


async def test_an_all_bundled_account_is_scanned_for_versions_and_stays_quiet(
    scan_logs: pytest.LogCaptureFixture,
) -> None:
    cloud = FakeCloud(things_error=NoCachedSessionError("no session"))
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        await eufy.async_discover()
        await eufy.async_discover(refresh=True)
        status = eufy.model_status()
        await eufy.async_close()
    assert cloud.calls.count("things") == 2
    assert scan_records(scan_logs) == []
    assert {m.state for m in status} == {"bundled"}
    assert not any(m.newer_vendor_data for m in status)


# ── pending invitations ──────────────────────────────────────────────────────


def _expired() -> _SessionExpiredError:
    return _SessionExpiredError("cloud session expired (code 26006)", code=26006)


async def test_a_region_that_refuses_keeps_no_other_regions_invitations() -> None:
    invite = {"id": 4, "house_id": "house-2", "house_name": "Cottage", "action_user_nick": "Kim"}
    cloud = FakeCloud(region="us", house_invites=[invite])
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=warm_store(email=SYNTHETIC.email, cloud=cloud), cloud=cloud
    )
    cloud.calls.clear()
    cloud.call_errors = [_expired()]  # eu, asked first
    (pending,) = await eufy.async_pending_invites()
    assert (pending.region, pending.house_name) == ("us", "Cottage")
    assert "login" not in cloud.calls


async def test_pending_invitations_raise_when_no_region_answers() -> None:
    """A lapsed session is no reauth: no login was tried."""
    cloud = FakeCloud()
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=warm_store(email=SYNTHETIC.email, cloud=cloud), cloud=cloud
    )
    cloud.calls.clear()
    cloud.call_errors = [_expired(), _expired()]
    with pytest.raises(NoCachedSessionError) as caught:
        await eufy.async_pending_invites()
    assert not isinstance(caught.value, AuthenticationError)
    assert "login" not in cloud.calls


async def test_pending_invitations_raise_the_first_scopes_error() -> None:
    """Every scope failing raises the first scope's error (eu is asked first)."""
    cloud = FakeCloud()
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=warm_store(email=SYNTHETIC.email, cloud=cloud), cloud=cloud
    )
    cloud.call_errors = [CloudApiError(10000, "server error"), _expired()]
    with pytest.raises(CloudApiError) as caught:
        await eufy.async_pending_invites()
    assert not isinstance(caught.value, NoCachedSessionError)


async def test_pending_invitations_one_failing_scope_and_none_listed_return_empty() -> None:
    """One scope failing while the other answers with none returns no invitations."""
    cloud = FakeCloud()
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=warm_store(email=SYNTHETIC.email, cloud=cloud), cloud=cloud
    )
    cloud.call_errors = [_expired()]  # eu, asked first
    assert await eufy.async_pending_invites() == []


_COTTAGE = {"id": 4, "house_id": "house-2", "house_name": "Cottage", "action_user_nick": "Kim"}


def _invites_client(
    cloud: FakeCloud,
    country: Sequence[str] = (),
    *,
    edit: Callable[[dict[str, Any]], None],
    scan_regions: bool = False,
) -> EufySecurity:
    """A warm client whose cached ``cloud`` section ``edit`` changes first."""
    options: dict[str, Any] = {"country": list(country), "scan_regions": scan_regions}
    store = warm_store(email=SYNTHETIC.email, cloud=cloud, **options)
    assert store.data is not None
    edit(store.data["cloud"])
    cloud.calls.clear()
    return build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud, **options)


async def test_a_read_every_scope_answers_is_complete() -> None:
    cloud = FakeCloud(region="us", house_invites=[_COTTAGE])
    read = await _invites_client(cloud, edit=lambda _: None).async_read_pending_invites()
    assert [(i.region, i.house_name) for i in read.invites] == [("us", "Cottage")]
    assert (read.answered, read.failed, read.not_asked, read.refused, read.suspended) == (
        ("eu", "us"),
        (),
        (),
        (),
        (),
    )
    assert read.complete
    assert "login" not in cloud.calls


@pytest.mark.parametrize("failing", [1, 2], ids=["one-scope", "every-scope"])
async def test_a_scope_whose_request_fails_makes_the_read_partial(failing: int) -> None:
    """Nothing is raised, also when no scope answers; the failed scopes are named."""
    cloud = FakeCloud(region="us", house_invites=[_COTTAGE])
    eufy = _invites_client(cloud, edit=lambda _: None)
    cloud.call_errors = [_expired()] * failing  # eu is asked first
    read = await eufy.async_read_pending_invites()
    assert read.failed == ("eu", "us")[:failing]
    assert read.answered == ("eu", "us")[failing:]
    assert len(read.invites) == 2 - failing
    assert read.not_asked == read.refused == read.suspended == ()
    assert not read.complete
    assert "login" not in cloud.calls


@pytest.mark.parametrize("dropped", [["us"], ["eu", "us"]], ids=["one-scope", "every-scope"])
async def test_a_scope_without_a_session_is_not_asked_and_makes_the_read_partial(
    dropped: list[str],
) -> None:
    """Both scopes listed devices, so the device list asks both."""
    cloud = FakeCloud(house_invites=[_COTTAGE])

    def drop(section: dict[str, Any]) -> None:
        section["listed"]["us"]["devices"] = 1
        for scope in dropped:
            del section["sessions"][scope]

    eufy = _invites_client(cloud, edit=drop)
    read = await eufy.async_read_pending_invites()
    assert read.not_asked == tuple(dropped)
    assert read.answered == tuple(s for s in ("eu", "us") if s not in dropped)
    assert read.failed == read.refused == read.suspended == ()
    assert not read.complete
    assert not any(call.endswith("@us") for call in cloud.calls)
    assert "login" not in cloud.calls
    assert await eufy.async_pending_invites() == list(read.invites)


@pytest.mark.parametrize("session_kept", [False, True], ids=["no-session", "session-kept"])
async def test_a_refused_extra_scope_leaves_the_read_complete(session_kept: bool) -> None:
    """A scope the cloud refused a login for is not asked and does not count; while it
    still holds a session, it is asked like any other."""
    cloud = FakeCloud(country_regions={"EE": "eu", "CH": "eu"})

    def refuse(section: dict[str, Any]) -> None:
        section["refused"] = {"eu:CH": {"code": 1, "at": 0.0, "countries": ["CH"]}}
        if not session_kept:
            del section["sessions"]["eu:CH"]

    eufy = _invites_client(cloud, ["EE", "CH"], edit=refuse)
    read = await eufy.async_read_pending_invites()
    scopes = (read.answered, read.failed, read.not_asked, read.refused)
    if session_kept:
        assert scopes == (("eu", "eu:CH"), (), (), ())
    else:
        assert scopes == (("eu",), (), (), ("eu:CH",))
    assert read.suspended == ()
    assert read.complete
    assert "login" not in cloud.calls


def _lapse_eu(section: dict[str, Any]) -> None:
    section["sessions"]["eu"]["expires_at"] = time.time() - 10


async def test_a_suspended_scope_whose_session_lapsed_leaves_the_read_complete() -> None:
    """eu listed no devices, so no login or device list asks it until a rescan; a rescan
    logs it in and the next read asks it."""
    cloud = FakeCloud(region="us", house_invites=[_COTTAGE])
    eufy = _invites_client(cloud, edit=_lapse_eu)
    read = await eufy.async_read_pending_invites()
    assert (read.answered, read.failed, read.not_asked, read.refused, read.suspended) == (
        ("us",),
        (),
        (),
        (),
        ("eu",),
    )
    assert read.complete
    assert read.covers(["us"])
    assert not read.covers(["eu"])
    assert "login" not in cloud.calls

    await eufy.async_discover(rescan_regions=True)
    read = await eufy.async_read_pending_invites()
    assert read.answered == ("eu", "us")
    assert read.suspended == read.not_asked == ()


async def test_a_suspended_scope_is_not_asked_with_scan_regions() -> None:
    """With ``scan_regions`` every device list asks a suspended scope, so one without a
    session makes the read partial."""
    cloud = FakeCloud(region="us", house_invites=[_COTTAGE])
    read = await _invites_client(
        cloud, edit=_lapse_eu, scan_regions=True
    ).async_read_pending_invites()
    assert (read.answered, read.not_asked, read.suspended) == (("us",), ("eu",), ())
    assert not read.complete


def test_a_pending_invitations_read_is_immutable_and_exported() -> None:
    from eufy_home_security import PendingInvites  # noqa: PLC0415 - the public export

    read = PendingInvites(answered=("eu",))
    with pytest.raises(AttributeError):
        read.answered = ()  # type: ignore[misc]
    assert read.complete
    assert not PendingInvites(failed=("eu",)).complete
    assert not PendingInvites(not_asked=("eu",)).complete
    assert PendingInvites(answered=("eu",), refused=("eu:CH",)).complete
    assert PendingInvites(answered=("us",), suspended=("eu",)).complete


def test_a_complete_read_covers_regions_unless_one_is_refused() -> None:
    """A region in none of the lists is no longer a login scope: nothing to read."""
    from eufy_home_security import PendingInvites  # noqa: PLC0415 - the public export

    read = PendingInvites(answered=("eu",), refused=("eu:CH",))
    assert read.covers(["eu", "eu", "us:DE"])
    assert read.covers([])
    assert not read.covers(["eu", "eu:CH"])
    assert not PendingInvites(answered=("eu",), not_asked=("us",)).covers(["eu"])
    assert not PendingInvites(answered=("eu",), failed=("us",)).covers([])
    assert not PendingInvites(answered=("us",), suspended=("eu",)).covers(["us", "eu"])


def test_covers_takes_no_bare_string() -> None:
    """A str is an iterable of characters, not of regions."""
    from eufy_home_security import PendingInvites  # noqa: PLC0415 - the public export

    with pytest.raises(TypeError):
        PendingInvites(answered=("eu",), refused=("eu:CH",)).covers("eu:CH")


async def test_an_accepted_invitation_leaves_the_pending_list_without_a_login() -> None:
    entry = {"id": 3, "device_sn": SYNTHETIC.camera_sn, "user_id": "owner-1"}
    cloud = FakeCloud(device_invites=[entry])
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=warm_store(email=SYNTHETIC.email, cloud=cloud), cloud=cloud
    )
    cloud.calls.clear()
    (pending,) = await eufy.async_pending_invites()
    await eufy.async_accept_invite(pending)
    assert [i["invite_id"] for i in cloud.invite_accepts[0]["invites"]] == [3]
    assert await eufy.async_pending_invites() == []
    assert "accept_device_invite" in cloud.calls
    assert "login" not in cloud.calls


@pytest.mark.parametrize(
    ("region", "call"), [("us", "accept_device_invite"), ("eu", "accept_device_invite@eu")]
)
async def test_an_invitation_is_accepted_on_its_own_region_from_the_cached_session(
    region: str, call: str
) -> None:
    """No listing first: the cached session of the invitation's region, whichever region
    lists the account's devices, carries the accept."""
    entry = {"id": 3, "device_sn": SYNTHETIC.camera_sn}
    cloud = FakeCloud(region="us", device_invites=[entry])
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=warm_store(email=SYNTHETIC.email, cloud=cloud), cloud=cloud
    )
    cloud.calls.clear()
    invite = CloudInvite(kind="device", region=region, invite_id=3, device_sn=SYNTHETIC.camera_sn)
    await eufy.async_accept_invite(invite)
    assert cloud.calls == [call]
    assert [i["invites"][0]["invite_id"] for i in cloud.invite_accepts] == [3]


async def test_accepting_on_a_lapsed_session_does_not_log_in() -> None:
    entry = {"id": 3, "device_sn": SYNTHETIC.camera_sn}
    cloud = FakeCloud(device_invites=[entry])
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=warm_store(email=SYNTHETIC.email, cloud=cloud), cloud=cloud
    )
    (pending,) = await eufy.async_pending_invites()
    cloud.calls.clear()
    cloud.call_errors = [_expired()]
    with pytest.raises(NoCachedSessionError):
        await eufy.async_accept_invite(pending)
    assert "login" not in cloud.calls
    assert cloud.invite_accepts == []


@pytest.mark.parametrize("status", [401, 200], ids=["http-401", "body-code"])
async def test_a_replaced_session_on_an_accept_is_latched(status: int) -> None:
    """The next setup sees the replaced session without another request, for both
    answers that report a takeover."""
    entry = {"id": 3, "device_sn": SYNTHETIC.camera_sn}
    cloud = FakeCloud(device_invites=[entry])
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    eufy = build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)
    (pending,) = await eufy.async_pending_invites()
    cloud.calls.clear()
    cloud.call_errors = [FakeCloud.refusal(status, CloudCode.SESSION_REPLACED)]
    with pytest.raises(SessionReplacedError):
        await eufy.async_accept_invite(pending)
    assert cloud.invite_accepts == []
    assert "login" not in cloud.calls
    later = build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud)
    assert (await later.async_cloud_status()).login_need is LoginNeed.REPLACED


async def test_a_code_invitation_is_accepted_only_with_its_code() -> None:
    sealed = crypto.invite_seal("482913", "share")
    entry = {"id": 4, "house_id": "house-2", "encrypted_data": sealed}
    cloud = FakeCloud(house_invites=[entry])
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=warm_store(email=SYNTHETIC.email, cloud=cloud), cloud=cloud
    )
    (pending,) = await eufy.async_pending_invites()
    with pytest.raises(InviteCodeError):
        await eufy.async_accept_invite(pending, code="000000")
    assert cloud.invite_accepts == []
    await eufy.async_accept_invite(pending, code="482913")
    assert cloud.invite_accepts[0]["house_id"] == "house-2"
    assert cloud.house_invites == []


# ── push pictures ────────────────────────────────────────────────────────────

_JPEG = b"\xff\xd8\xff\xe0synthetic"
_FACE_URL = "https://faces.example.invalid/f.jpg?sig=x"
_PIC_URL = "https://pictures.example.invalid/p.jpg"


def _face_push(**fields: Any) -> SecurityEvent:
    """A HomeBase 2 style short-key detection push naming a face."""
    named: dict[str, Any] = {"fetch_id": "1a2b3c", **fields}
    return SecurityEvent(
        source=EventSource.CLOUD,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        msg_type=1,
        event_type=3101,
        event_time_ms=1_700_000_000_000,
        **named,
    )


def _picture_client(cloud: FakeCloud) -> EufySecurity:
    return build_eufy_security(
        email=SYNTHETIC.email, store=warm_store(email=SYNTHETIC.email, cloud=cloud), cloud=cloud
    )


async def test_the_face_picture_of_a_push_comes_from_the_cloud() -> None:
    cloud = FakeCloud(
        faces={0x1A2B3C: {"ai_face_id": 0x1A2B3C, "face_url": _FACE_URL}},
        pictures={_FACE_URL: _JPEG},
    )
    image = await _picture_client(cloud).async_push_image(_face_push())
    assert image == PushImage(
        source=PushPictureSource.FACE,
        device_sn=SYNTHETIC.camera_sn,
        data=_JPEG,
        content_type=JPEG_CONTENT_TYPE,
        face_id=0x1A2B3C,
    )
    assert cloud.face_requests == [{"ai_face_ids": [0x1A2B3C], "station_sn": SYNTHETIC.camera_sn}]
    assert "login" not in cloud.calls


async def test_a_push_picture_falls_back_to_pic_url_when_the_cloud_keeps_no_face() -> None:
    cloud = FakeCloud(pictures={_PIC_URL: _JPEG})
    eufy = _picture_client(cloud)
    push = _face_push(pic_url=_PIC_URL)
    image = await eufy.async_push_image(push)
    assert (image.source, image.face_id, image.data) == (PushPictureSource.PIC_URL, None, _JPEG)
    with pytest.raises(EmptyResponseError):
        await eufy.async_push_image(push, PushPictureSource.FACE)


async def test_a_station_path_pic_url_is_fetched_from_the_served_station() -> None:
    eufy = _picture_client(FakeCloud())
    path = "/zx/hdd_data0/Camera00/snapshort.jpg"
    stills: list[str] = []

    async def fetch_still(still_path: str) -> Still:
        stills.append(still_path)
        return Still(path=still_path, data=_JPEG, format=StillFormat.JPEG)

    eufy.stations[SYNTHETIC.station_sn] = cast(
        Station, SimpleNamespace(async_fetch_still=fetch_still)
    )
    push = _face_push(fetch_id=None, pic_url=path)
    image = await eufy.async_push_image(push)
    assert (image.source, image.data, stills) == (PushPictureSource.PIC_URL, _JPEG, [path])
    other = _face_push(fetch_id=None, pic_url="relative/p.jpg")  # neither https nor /zx/
    with pytest.raises(UnsupportedError):
        await eufy.async_push_image(other, PushPictureSource.PIC_URL)
    assert stills == [path]  # never sent to the station
    del eufy.stations[SYNTHETIC.station_sn]
    with pytest.raises(UnsupportedError):
        await eufy.async_push_image(push)


@pytest.mark.parametrize(
    ("push", "source"),
    [
        (_face_push(fetch_id=None), None),  # names no picture
        (_face_push(fetch_id="3107"), None),  # a vehicle marker, not a face
        (_face_push(), PushPictureSource.PIC_URL),
        (_face_push(fetch_id=None, pic_url="ftp://x/p.jpg"), None),
    ],
)
async def test_a_push_without_that_picture_raises_unsupported_before_sending(
    push: SecurityEvent, source: PushPictureSource | None
) -> None:
    cloud = FakeCloud()
    with pytest.raises(UnsupportedError):
        await _picture_client(cloud).async_push_image(push, source)
    assert cloud.calls == []


_STILL_JPEG = b"\xff\xd8\xff\xe0" + bytes(400) + b"\xff\xd9"


def _listing_client(cloud: FakeCloud, camera_did: str | None = None) -> EufySecurity:
    """A client whose cached device list holds the station and its camera (``camera_did``
    its own DID; None: none, as a HomeBase 2 child)."""
    eufy = _picture_client(cloud)
    camera = camera_device() | ({"p2p_did": camera_did} if camera_did else {})
    listed = [CloudDevice.from_api(station_device()), CloudDevice.from_api(camera)]
    eufy.listed_devices = MappingProxyType({d.device_sn: d for d in listed})
    return eufy


@pytest.mark.parametrize("build", [v1_still, v2_still])
@pytest.mark.parametrize("camera_did", [None, OTHER_DID])
async def test_an_obfuscated_pic_url_picture_is_decoded_with_the_cached_did(
    build: Callable[..., bytes], camera_did: str | None
) -> None:
    """Keyed by the station's DID: found after the camera's own (none, or another)."""
    wrapped = build(_STILL_JPEG, SYNTHETIC.camera_sn, did=SYNTHETIC.did)
    cloud = FakeCloud(pictures={_PIC_URL: wrapped})
    eufy = _listing_client(cloud, camera_did)
    cloud.calls.clear()
    image = await eufy.async_push_image(_face_push(fetch_id=None, pic_url=_PIC_URL))
    assert (image.source, image.data, image.content_type) == (
        PushPictureSource.PIC_URL,
        _STILL_JPEG,
        JPEG_CONTENT_TYPE,
    )
    assert "devices" not in cloud.calls


async def test_an_obfuscated_face_picture_is_decoded() -> None:
    cloud = FakeCloud(
        faces={0x1A2B3C: {"ai_face_id": 0x1A2B3C, "face_url": _FACE_URL}},
        pictures={_FACE_URL: v2_still(_STILL_JPEG, SYNTHETIC.camera_sn, did=SYNTHETIC.did)},
    )
    image = await _listing_client(cloud).async_push_image(_face_push(), PushPictureSource.FACE)
    assert (image.data, image.face_id) == (_STILL_JPEG, 0x1A2B3C)


@pytest.mark.parametrize(
    ("data", "error", "logged"),
    [
        (
            b"v8_eufysecurity:" + SYNTHETIC.camera_sn.encode() + bytes(400),
            VideoEncryptedPictureError,
            "format v8_eufysecurity, 432 bytes",
        ),
        (b"GIF89a-not-shown", UnsupportedError, "format unknown, 16 bytes, first bytes 47494638"),
        (
            v1_still(_STILL_JPEG, SYNTHETIC.camera_sn, did=OTHER_DID),
            UnsupportedError,
            "format eufysecurity, 447 bytes",
        ),
        (
            v1_still(_STILL_JPEG, OTHER_STATION_SN, did=SYNTHETIC.did),
            UnsupportedError,
            "format eufysecurity, 447 bytes",
        ),
    ],
    ids=["v8", "unknown", "v1-wrong-did", "v1-unlisted-device"],
)
async def test_a_pushed_picture_that_is_no_image_raises_and_logs_its_format(
    data: bytes, error: type[UnsupportedError], logged: str, caplog: pytest.LogCaptureFixture
) -> None:
    """V8 (Video Encryption), an unknown format, a V1 still no cached DID decodes or of a
    device the cached list does not hold."""
    cloud = FakeCloud(pictures={_PIC_URL: data})
    with (
        caplog.at_level(logging.DEBUG, logger=client_module.__name__),
        pytest.raises(UnsupportedError) as caught,
    ):
        await _listing_client(cloud).async_push_image(_face_push(fetch_id=None, pic_url=_PIC_URL))
    assert type(caught.value) is error
    assert logged in caplog.text
    assert SYNTHETIC.camera_sn not in caplog.text


@pytest.mark.parametrize(
    ("client_country", "expected"), [("OM", [False, True]), (None, [None, None])]
)
async def test_the_login_country_decides_a_country_gated_setting_variant(
    client_country: str | None, expected: list[bool | None]
) -> None:
    """The country the account logs in with reaches the stations' variant decision;
    while it is unknown, a country-gated group cannot be decided."""
    camera = camera_device() | {"device_new_pn": "T814X"}
    cloud = FakeCloud(
        devices=[station_device(), camera],
        client_country=client_country,
        country_regions={"OM": "eu"},
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        home = next(s for s in await eufy.async_discover() if s.serial == SYNTHETIC.station_sn)
        members = ("player_model_config", "player_model_config__v1")
        assert [home.setting_in_use(k, SYNTHETIC.camera_sn) for k in members] == expected
        await eufy.async_close()


async def test_station_for_names_the_station_that_is_or_serves_a_device() -> None:
    """A HomeBase's own serial and its paired camera give the HomeBase, a standalone camera
    gives itself, a serial no built station is or serves gives None, as does any serial
    before discovery."""
    solo = "T8170P0000000000"
    unknown = "T8214P2000054321"
    serials = (SYNTHETIC.station_sn, SYNTHETIC.camera_sn, solo, unknown)
    cloud = FakeCloud(
        devices=[station_device(), camera_device(), standalone_device(solo, p2p_did=OTHER_DID)]
    )
    async with aiohttp.ClientSession() as http:
        eufy = account(http, cloud)
        before = [eufy.station_for(sn) for sn in serials]
        await eufy.async_discover()
        home, single = eufy.stations[SYNTHETIC.station_sn], eufy.stations[solo]
        found = [eufy.station_for(sn) for sn in serials]
        await eufy.async_close()
    assert before == [None] * 4
    assert found == [home, home, single, None]


async def test_quick_response_queries_answer_a_device_no_station_serves() -> None:
    """A device no built station serves reads UNKNOWN with that reason and no cached list,
    as a station answers one not paired to it; list and play raise ``UnsupportedError``.
    A served device, and a HomeBase's own serial, get their station's answer."""
    async with aiohttp.ClientSession() as http:
        eufy = account(http)
        home = next(s for s in await eufy.async_discover() if s.serial == SYNTHETIC.station_sn)
        unserved = "T8214P2000054321"
        answers = [
            (eufy.quick_response_support(sn), eufy.quick_response_list_support(sn))
            for sn in (unserved, SYNTHETIC.camera_sn, SYNTHETIC.station_sn)
        ]
        with pytest.raises(QuickResponseUnsupportedError, match="declares no"):
            await eufy.async_quick_responses(SYNTHETIC.station_sn)
        cached = eufy.quick_responses(unserved)
        with pytest.raises(UnsupportedError, match="served by no station"):
            await eufy.async_quick_responses(unserved)
        with pytest.raises(UnsupportedError, match="served by no station"):
            await eufy.async_play_quick_response(unserved, 1)
        await eufy.async_close()
    assert [(e.support, e.source) for e in answers[0]] == [
        (Support.UNKNOWN, "served by no station this client runs")
    ] * 2
    assert answers[1] == (
        home.quick_response_support(SYNTHETIC.camera_sn),
        home.quick_response_list_support(SYNTHETIC.camera_sn),
    )
    assert "thing description declares no" in answers[1][0].source
    assert answers[2] == (
        home.quick_response_support(SYNTHETIC.station_sn),
        home.quick_response_list_support(SYNTHETIC.station_sn),
    )
    assert "thing description declares no" in answers[2][0].source
    assert cached is None


@pytest.mark.parametrize(
    ("rtc", "extra", "inputs", "opener"),
    [
        (True, True, True, True),
        (False, True, True, False),
        (True, False, True, False),
        (True, True, False, False),
    ],
    ids=["rtc", "rtc-off", "extra-missing", "inputs-missing"],
)
async def test_a_p2p_station_gets_a_live_call_opener_only_with_rtc(
    monkeypatch: pytest.MonkeyPatch, rtc: bool, extra: bool, inputs: bool, opener: bool
) -> None:
    """A P2P HomeBase 3 opens the WebRTC live calls of the devices the eufy app streams
    that way only with ``rtc`` True, the ``rtc`` extra and the station's WebRTC inputs."""
    from eufy_home_security.rtc.live_call import RtcLiveOpener  # noqa: PLC0415

    monkeypatch.setattr(client_module, "_rtc_extra_installed", lambda: extra)
    station = station_device() | (RTC_INPUTS if inputs else {})
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[station]), rtc=rtc)
        try:
            await eufy.async_discover(refresh=True)
            built = eufy.stations[SYNTHETIC.station_sn]._rtc_live
        finally:
            await eufy.async_close()
    assert isinstance(built, RtcLiveOpener) is opener
    if isinstance(built, RtcLiveOpener):
        assert built._closed  # the client's close closes it with the station


async def test_a_webrtc_only_station_gets_the_opener_on_its_own_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A station the eufy app reaches only over WebRTC places live calls on the login of
    its RTC link, never on a second one."""
    from eufy_home_security.rtc.station_live import StationLiveOpener  # noqa: PLC0415

    monkeypatch.setattr(client_module, "_rtc_extra_installed", lambda: True)
    station = station_device(WEBRTC_STATION_SN, name="Pro") | RTC_INPUTS
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[station]), rtc=True)
        try:
            await eufy.async_discover(refresh=True)
            built = eufy.stations[WEBRTC_STATION_SN]
        finally:
            await eufy.async_close()
    opener = built._rtc_live
    assert isinstance(opener, StationLiveOpener)
    assert opener._link is built.session.link
    assert opener._closed


async def test_a_webrtc_only_standalone_camera_is_built_on_a_p2p_id_local_p2p_refuses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The station's WebRTC link takes the listed P2P id as given: a standalone camera the
    eufy app reaches only over WebRTC is built over it whatever form its id has."""
    from eufy_home_security.rtc.link import RtcLink  # noqa: PLC0415

    monkeypatch.setattr(client_module, "_rtc_extra_installed", lambda: True)
    s4 = station_device(S4_SN, did=LONG_DID, name="S4") | RTC_INPUTS
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[s4]), rtc=True)
        try:
            await eufy.async_discover(refresh=True)
            built = eufy.stations[S4_SN]
        finally:
            await eufy.async_close()
    assert eufy.skipped_devices == ()
    assert isinstance(built.session._link, RtcLink)


@pytest.mark.parametrize(
    ("sn", "on_demand", "idle_close"),
    [
        ("T8174P5000000001", True, 60.0),  # battery: its declared keep-alive window
        ("T8172P5000000001", True, 300.0),  # battery, no window declared: the app's default
        ("T8215P5000000001", True, 0.0),  # battery, off the app's keep-alive list
        ("T8532P5000000001", True, 60.0),  # a lock
        ("T8404P5000000001", False, None),  # mains: held, as a mains P2P station is
        ("T8170P2000000001", True, 120.0),  # a P2P station (7th character 2): P2P idle close
    ],
)
async def test_a_webrtc_only_station_is_reached_on_demand_as_a_p2p_station_is(
    monkeypatch: pytest.MonkeyPatch, sn: str, on_demand: bool, idle_close: float | None
) -> None:
    """A standalone device the eufy app reaches only over WebRTC is reached on demand by
    the rule a P2P station is (the battery-device flag, the app's list), and its link
    closes after the model's keep-alive window (none off the app's list)."""
    monkeypatch.setattr(client_module, "_rtc_extra_installed", lambda: True)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[station_device(sn) | RTC_INPUTS]), rtc=True)
        try:
            await eufy.async_discover(refresh=True)
            session = eufy.stations[sn].session
        finally:
            await eufy.async_close()
    assert session.on_demand is on_demand
    if idle_close is not None:
        assert session._idle_close == idle_close


WEBRTC_LOCK_SN = "T8532P5000000001"
"""A lock on its own whose station the eufy app reaches over WebRTC from firmware 2.0.0.0."""


@pytest.mark.parametrize(
    ("firmware", "rtc", "link"),
    [
        ("1.9.9.9", False, "P2PLink"),  # below the station's WebRTC route: a P2P station
        ("2.0.0.0", True, "RtcLink"),  # from it, with the opt-in: a WebRTC station
    ],
)
async def test_a_t8532_on_its_own_takes_its_commands_over_mqtt_whatever_reaches_its_station(
    monkeypatch: pytest.MonkeyPatch, firmware: str, rtc: bool, link: str
) -> None:
    """A T8532 on its own takes lock and unlock over MQTT below and from the firmware its
    station is reached over WebRTC at, as the eufy app does: the station's link (P2P or
    WebRTC) does not pick the route."""
    monkeypatch.setattr(client_module, "_rtc_extra_installed", lambda: True)
    device = standalone_device(WEBRTC_LOCK_SN, main_sw_version=firmware) | RTC_INPUTS
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[device]), rtc=rtc)
        try:
            await eufy.async_discover(refresh=True)
            control = eufy.lock_control(WEBRTC_LOCK_SN)
            built = eufy.stations.get(WEBRTC_LOCK_SN)
        finally:
            await eufy.async_close()
    assert (control.form, control.path) == (LockForm.MQTT, LockPath.MQTT)
    assert built is not None
    assert type(built.session._link).__name__ == link


async def test_a_t8532_on_its_own_included_as_remote_takes_its_commands_over_mqtt() -> None:
    """A T8532 on its own that no station of the client serves (included as remote) is read
    as on its own, not behind a station: its route is MQTT."""
    device = standalone_device(WEBRTC_LOCK_SN, main_sw_version="1.9.9.9")
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[device]), stations={WEBRTC_LOCK_SN: Reach.REMOTE})
        try:
            await eufy.async_discover(refresh=True)
            control = eufy.lock_control(WEBRTC_LOCK_SN)
            unserved = served_by(eufy)
        finally:
            await eufy.async_close()
    assert unserved == {WEBRTC_LOCK_SN: "mqtt"}
    assert (control.form, control.path) == (LockForm.MQTT, LockPath.MQTT)


SOLO_LOCK_SN = "T85M0P5000000003"
"""A lock of the standalone MQTT rule on its own, named in no decision of the client."""


@pytest.mark.parametrize(
    ("serial", "entry", "reason"),
    [
        pytest.param(
            WEBRTC_LOCK_SN,
            {"main_sw_version": "2.0.0.0"} | RTC_INPUTS,
            "rtc_unavailable",
            id="webrtc-not-opted-in",
        ),
        pytest.param(
            WEBRTC_LOCK_SN, {"main_sw_version": "2.0.0.0"}, "webrtc_only", id="no-rtc-inputs"
        ),
        pytest.param(SOLO_LOCK_SN, {"p2p_did": LONG_DID}, "bad_did", id="bad-p2p-id"),
    ],
)
async def test_a_lock_whose_own_station_is_skipped_is_served_over_mqtt(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    serial: str,
    entry: dict[str, Any],
    reason: str,
) -> None:
    """A lock whose route on its own is MQTT and whose own station the client skips for its
    link (no WebRTC link, an entry without the WebRTC inputs, a P2P id that does not parse)
    is served over MQTT, as the eufy app locks it: still in the skipped list (its station
    is not built), ``served_by`` ``mqtt``, writable over MQTT, its state kept."""
    monkeypatch.setattr(client_module, "_SKIP_THROTTLE", LogThrottle())
    device = standalone_device(serial, **entry) | LOCKED_COPY
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[device]))
        try:
            with caplog.at_level(logging.WARNING, logger=client_module.__name__):
                assert await eufy.async_discover(refresh=True) == []
            control = eufy.lock_control(serial)
            with pytest.raises(MqttAccountRequiredError):  # the MQTT path, before sending
                await eufy.async_lock(serial)
            unserved = served_by(eufy)
            reading = eufy.lock_state(serial)
        finally:
            await eufy.async_close()
    assert [(s.device_sn_redacted, s.reason) for s in eufy.skipped_devices] == [
        (redact_serial(serial), reason)
    ]
    assert unserved == {serial: "mqtt"}
    assert (control.form, control.path) == (LockForm.MQTT, LockPath.MQTT)
    assert reading is not None
    assert reading.state is LockState.LOCKED
    assert "its lock is served over MQTT" in caplog.text


@pytest.mark.parametrize(
    ("serial", "reason"),
    [
        # A P2P row: its lock path is its own station's link.
        pytest.param("T8501P5000000004", "no station session", id="p2p-row"),
        # The 1911 row: Bluetooth frames through its station.
        pytest.param("T8500P5000000005", "Bluetooth frames", id="bluetooth-row"),
        # The always-MQTT row, but no MQTT connection of the eufy app selects it.
        pytest.param("T8506P8000000006", "no MQTT connection", id="not-selected"),
    ],
)
async def test_a_lock_station_skipped_for_its_link_without_an_mqtt_route_stays_unserved(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, serial: str, reason: str
) -> None:
    """A lock that is a station skipped for its link (a P2P id that does not parse) is served
    by nothing when its route on its own is no MQTT route the client serves; its control
    keeps its own refusal, and the skip line names no MQTT lock."""
    monkeypatch.setattr(client_module, "_SKIP_THROTTLE", LogThrottle())
    device = standalone_device(serial, p2p_did=LONG_DID)
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[device]))
        try:
            with caplog.at_level(logging.WARNING, logger=client_module.__name__):
                await eufy.async_discover(refresh=True)
            control = eufy.lock_control(serial)
            unserved = served_by(eufy)
        finally:
            await eufy.async_close()
    assert [s.reason for s in eufy.skipped_devices] == ["bad_did"]
    assert unserved == {serial: "none"}
    assert control.path is None
    assert reason in (control.reason or "")
    assert "P2P id" in caplog.text
    assert "MQTT" not in caplog.text


async def test_a_lock_station_with_an_unusable_serial_stays_unserved() -> None:
    """A lock whose serial cannot name it in an id is served by nothing, whatever its route."""
    serial = "T8532P50000-0007"
    device = standalone_device(serial, main_sw_version="2.0.0.0")
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[device]))
        try:
            await eufy.async_discover(refresh=True)
            unserved = served_by(eufy)
        finally:
            await eufy.async_close()
    assert [s.reason for s in eufy.skipped_devices] == ["bad_serial"]
    assert unserved == {serial: "none"}


async def test_a_guest_of_a_lock_whose_own_station_is_skipped_is_refused_as_a_guest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A guest of such a lock reads it as served over MQTT and gets ``GuestAccessError``: the
    guest refusal holds whatever serves the lock."""
    monkeypatch.setattr(client_module, "_rtc_extra_installed", lambda: True)
    device = standalone_device(WEBRTC_LOCK_SN, main_sw_version="2.0.0.0") | RTC_INPUTS
    device |= {"member": {"member_type": 0}}
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[device]))
        try:
            await eufy.async_discover(refresh=True)
            control = eufy.lock_control(WEBRTC_LOCK_SN)
            with pytest.raises(GuestAccessError):
                await eufy.async_lock(WEBRTC_LOCK_SN)
            unserved = served_by(eufy)
        finally:
            await eufy.async_close()
    assert unserved == {WEBRTC_LOCK_SN: "mqtt"}
    assert control.guest
    assert control.path is None


@pytest.mark.parametrize(
    "stations", [{}, lambda device: None], ids=["mapping-without-it", "callable-none"]
)
async def test_a_skipped_lock_station_the_inclusion_leaves_out_is_served_by_nothing(
    monkeypatch: pytest.MonkeyPatch, stations: Any
) -> None:
    """A lock station skipped for its link that the inclusion leaves out takes no part, as
    when its station can be built: ``none``, no reading, its commands refused, no claim."""
    monkeypatch.setattr(client_module, "_rtc_extra_installed", lambda: True)
    device = standalone_device(WEBRTC_LOCK_SN, main_sw_version="2.0.0.0") | RTC_INPUTS
    claims = StationClaims()
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[device]), claims=claims, stations=stations)
        try:
            await eufy.async_discover(refresh=True)
            assert [s.reason for s in eufy.skipped_devices] == ["rtc_unavailable"]
            assert claims.holder(WEBRTC_LOCK_SN) is None
            await assert_lock_left_out(eufy, WEBRTC_LOCK_SN)
        finally:
            await eufy.async_close()


async def test_the_live_call_opener_takes_the_clients_rtc_options(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The client's private RTC seams (ICE, signaling ports, command-channel heartbeat)
    reach a P2P station's live-call opener."""
    from eufy_home_security.rtc.live_call import RtcLiveOpener  # noqa: PLC0415

    def ice() -> Any:
        raise AssertionError("no live call is opened")

    monkeypatch.setattr(client_module, "_rtc_extra_installed", lambda: True)
    options = {
        "ice_factory": ice,
        "signaling_port": 4242,
        "heartbeat_interval": 0.5,
    }
    station = station_device() | RTC_INPUTS
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[station]), rtc=True, _rtc_options=options)
        try:
            await eufy.async_discover(refresh=True)
            built = eufy.stations[SYNTHETIC.station_sn]._rtc_live
        finally:
            await eufy.async_close()
    assert isinstance(built, RtcLiveOpener)
    assert (built._ice_factory, built._port, built._heartbeat) == (
        ice,
        4242,
        0.5,
    )


@pytest.mark.parametrize("refresh", ["discover", "cloud_state"])
async def test_paired_motion_activity_from_device_list(refresh: str) -> None:
    """A real device-list refresh delivers paired PIR reports, not other child params."""
    serial = "T8910P0000000035"
    baseline = 1_780_000_000_000
    fake = FakeStation(
        serial=SYNTHETIC.homebase2_station_sn,
        params={255: {1216: "Synthetic HomeBase"}, 35: {1131: "1", 1101: "30"}},
    )
    await fake.start()
    cloud = FakeCloud.for_stations(fake)
    sensor = camera_device(serial, station_sn=fake.serial, channel=35, name="Motion sensor")
    cloud.devices[1] = sensor
    camera = camera_device(SYNTHETIC.camera_sn, station_sn=fake.serial, channel=36)
    cloud.devices.append(camera)
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=store, cloud=cloud, stations={fake.serial: fake}
    )
    events: list[Event] = []

    def motion_times() -> list[int]:
        return [event.event_time_ms for event in events if isinstance(event, MotionActivity)]

    async def report(value: str, *, dated: bool = False) -> None:
        param: dict[str, Any] = {"param_type": 1605, "param_value": value}
        if dated:
            # The occurrence can advance despite the cloud record predating a local read.
            param["update_time"] = 1_780_000_000.0
        sensor["params"] = [param, {"param_type": 1101, "param_value": "99"}]
        camera["params"] = [dict(param)]
        before = cloud.calls.count("devices")
        if refresh == "discover":
            await eufy.async_discover(refresh=True)
        else:
            await eufy.async_refresh_cloud_state()
        assert cloud.calls.count("devices") == before + 1
        assert (36, 1605) not in home.session.params

    try:
        await eufy.async_discover()
        home = eufy.stations[fake.serial]
        eufy.subscribe(events.append)
        await home.async_update()
        assert motion_times() == []
        await report(str(baseline), dated=True)
        assert motion_times() == []
        assert home.session.params[(35, 1605)] == str(baseline)
        assert home.session.params[(35, 1101)] == "30"

        fake.params[35][1605] = str(baseline + 5000)
        await home.async_update()
        assert motion_times() == [baseline + 5000]
        await report(str(baseline + 5000))
        await report(str(baseline), dated=True)
        await report("0")
        assert motion_times() == [baseline + 5000]
        assert home.session.params[(35, 1605)] == str(baseline + 5000)

        await report(str(baseline + 10000), dated=True)
        assert motion_times() == [baseline + 5000, baseline + 10000]
        await report(str(baseline + 15000))
        home.session.apply_reported_params(35, {1605: str(baseline + 15000)})
        fake.params[35][1605] = str(baseline + 15000)
        await home.async_update()
        assert motion_times() == [baseline + 5000, baseline + 10000, baseline + 15000]
        assert all(
            event.device_sn == serial for event in events if isinstance(event, MotionActivity)
        )
        # No paired-device parameter persistence or extra cloud fetch was introduced.
        assert store.data is not None
        cached = next(d for d in store.data["devices"] if d["device_sn"] == serial)
        assert "params" not in cached
        assert fake.history_queries == []
    finally:
        await eufy.async_close()
        fake.stop()


async def test_an_older_device_list_copy_does_not_confirm_a_lock_command() -> None:
    """A device list fetched while a taken command waits for the lock carries the asked state
    from before the command: it does not confirm it, and the command times out."""
    sn = "T8530P2000000001"
    member = {
        "admin_user_id": SYNTHETIC.account_id,
        "member_type": 2,
        "member_user_id": SYNTHETIC.account_id,
        "short_user_id": "0001",
    }
    battery = {"param_type": 1101, "param_value": "80", "update_time": 1600000000.0}
    locked = {"param_type": 6000, "param_value": "4", "update_time": 1600000000.0}
    device = standalone_device(sn, params=[battery], member=member)
    fake = FakeStation(serial=sn, receipt_len=STANDALONE_RECEIPT_LEN, params={0: {1101: "80"}})
    fake.locks[0] = FakeLock(serial=sn, channel=0, state_param=6000, report=False)
    cloud = FakeCloud(
        devices=[device],
        owner_ids={sn: fake.account_id},
        cipher_keys={sn: fake.ecc_private_key_hex},
    )
    await fake.start()
    try:
        async with aiohttp.ClientSession() as http:
            eufy = account(http, cloud)
            eufy._discovery_port = fake.discovery_port
            eufy._station_hosts = {sn: "127.0.0.1"}
            await eufy.async_discover()
            try:
                command = asyncio.create_task(eufy.async_lock(sn, timeout=1.5))
                async with asyncio.timeout(1):
                    while (reading := eufy.lock_state(sn)) is None:
                        await asyncio.sleep(0.01)
                assert reading.state is LockState.LOCKING
                device["params"] = [battery, locked]
                await eufy.async_refresh_cloud_state()
                with pytest.raises(DeviceTimeoutError, match="locked state"):
                    await command
            finally:
                await eufy.async_close()
    finally:
        fake.stop()


async def test_a_newer_device_list_copy_confirms_a_lock_command_that_got_no_report(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A lock that accepts a command and reports nothing: one device-list read after the
    timeout, dated after the command began, confirms the asked state."""
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.4)
    sn = "T8530P2000000001"
    member = {
        "admin_user_id": SYNTHETIC.account_id,
        "member_type": 2,
        "member_user_id": SYNTHETIC.account_id,
        "short_user_id": "0001",
    }
    battery = {"param_type": 1101, "param_value": "80", "update_time": 1600000000.0}
    unlocked = {"param_type": 6000, "param_value": "3", "update_time": 1600000000.0}
    device = standalone_device(sn, params=[battery, unlocked], member=member)
    fake = FakeStation(serial=sn, receipt_len=STANDALONE_RECEIPT_LEN, params={0: {1101: "80"}})
    fake.locks[0] = FakeLock(serial=sn, channel=0, state_param=6000, report=False, state_code=3)
    cloud = FakeCloud(
        devices=[device],
        owner_ids={sn: fake.account_id},
        cipher_keys={sn: fake.ecc_private_key_hex},
    )
    await fake.start()
    try:
        async with aiohttp.ClientSession() as http:
            eufy = account(http, cloud)
            eufy._discovery_port = fake.discovery_port
            eufy._station_hosts = {sn: "127.0.0.1"}
            await eufy.async_discover()
            try:
                command = asyncio.create_task(eufy.async_lock(sn, timeout=8))
                async with asyncio.timeout(2):
                    while (reading := eufy.lock_state(sn)) is None or (
                        reading.state is not LockState.LOCKING
                    ):
                        await asyncio.sleep(0.01)
                device["params"] = [
                    battery,
                    {"param_type": 6000, "param_value": "4", "update_time": time.time()},
                ]
                assert await command is LockState.LOCKED
                reading = eufy.lock_state(sn)
                assert reading is not None
                assert reading.state is LockState.LOCKED
            finally:
                await eufy.async_close()
    finally:
        fake.stop()


async def test_a_standalone_lock_push_without_a_device_updates_the_lock(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A lock push that names its station and no device is about that lock on its own."""
    sn = "T8520P2000000001"
    device = standalone_device(
        sn,
        params=[{"param_type": 6000, "param_value": "3", "update_time": 1600000000.0}],
        member={
            "admin_user_id": SYNTHETIC.account_id,
            "member_type": 2,
            "member_user_id": SYNTHETIC.account_id,
            "short_user_id": "0001",
        },
    )
    inner = {
        "msg_type": 1,
        "event_type": 262,
        "event_time": int(time.time() * 1000),
        "station_sn": sn,
    }
    message = {
        "app_tab": "eufy_security",
        "station_sn": sn,
        "device_sn": "",
        "payload": json.dumps(inner),
    }
    async with aiohttp.ClientSession() as http:
        eufy = account(http, FakeCloud(devices=[device], owner_ids={sn: SYNTHETIC.account_id}))
        await eufy.async_discover()
        await eufy.async_start(p2p=False)
        with caplog.at_level(logging.DEBUG, logger=client_module.__name__):
            eufy._on_push(decode_push(message))
        reading = eufy.lock_state(sn)
        await eufy.async_close()
    assert reading is not None
    assert reading.state is LockState.LOCKED
    assert any("read as standalone" in r.getMessage() for r in caplog.records)


async def _silent_lock(
    sn: str, *, state_code: int, params: list[dict[str, Any]]
) -> tuple[FakeStation, FakeCloud, dict[str, Any]]:
    member = {
        "admin_user_id": SYNTHETIC.account_id,
        "member_type": 2,
        "member_user_id": SYNTHETIC.account_id,
        "short_user_id": "0001",
    }
    device = standalone_device(sn, params=params, member=member)
    fake = FakeStation(serial=sn, receipt_len=STANDALONE_RECEIPT_LEN, params={0: {1101: "80"}})
    fake.locks[0] = FakeLock(
        serial=sn, channel=0, state_param=6000, report=False, state_code=state_code
    )
    cloud = FakeCloud(
        devices=[device],
        owner_ids={sn: fake.account_id},
        cipher_keys={sn: fake.ecc_private_key_hex},
    )
    return fake, cloud, device


async def test_an_old_cloud_copy_does_not_fail_a_lock_command_the_last_report_confirms(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Locked by hand, then a lock command while the cloud still has the earlier unlock.
    The lock accepts and says nothing. The call returns locked, as it does without a read."""
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.4)
    sn = "T8530P2000000001"
    battery = {"param_type": 1101, "param_value": "80", "update_time": 1600000000.0}
    unlocked = {"param_type": 6000, "param_value": "3", "update_time": 1600000000.0}
    fake, cloud, _device = await _silent_lock(sn, state_code=4, params=[battery, unlocked])
    await fake.start()
    try:
        async with aiohttp.ClientSession() as http:
            eufy = account(http, cloud)
            eufy._discovery_port = fake.discovery_port
            eufy._station_hosts = {sn: "127.0.0.1"}
            await eufy.async_discover()
            try:
                eufy._on_push(
                    decode_push(
                        {
                            "app_tab": "eufy_security",
                            "station_sn": sn,
                            "device_sn": sn,
                            "payload": json.dumps(
                                {
                                    "event_type": 262,
                                    "event_time": int(time.time() * 1000),
                                    "device_sn": sn,
                                }
                            ),
                        }
                    )
                )
                reading = eufy.lock_state(sn)
                assert reading is not None
                assert reading.state is LockState.LOCKED
                assert await eufy.async_lock(sn, timeout=8) is LockState.LOCKED
                reading = eufy.lock_state(sn)
                assert reading is not None
                assert reading.state is LockState.LOCKED
            finally:
                await eufy.async_close()
    finally:
        fake.stop()


async def test_a_failed_device_list_read_keeps_a_lock_command_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A read that raises after the command timed out does not replace the timeout."""
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.4)
    sn = "T8530P2000000001"
    battery = {"param_type": 1101, "param_value": "80", "update_time": 1600000000.0}
    unlocked = {"param_type": 6000, "param_value": "3", "update_time": 1600000000.0}
    fake, cloud, _device = await _silent_lock(sn, state_code=3, params=[battery, unlocked])
    await fake.start()
    try:
        async with aiohttp.ClientSession() as http:
            eufy = account(http, cloud)
            eufy._discovery_port = fake.discovery_port
            eufy._station_hosts = {sn: "127.0.0.1"}
            await eufy.async_discover()

            async def boom(*, login: bool = True) -> int:
                raise ValueError("device list failed")

            monkeypatch.setattr(eufy, "_refresh_cloud_state", boom)
            try:
                with pytest.raises(DeviceTimeoutError, match="locked state"):
                    await eufy.async_lock(sn, timeout=8)
            finally:
                await eufy.async_close()
    finally:
        fake.stop()


async def test_a_closed_client_reads_no_device_list_after_a_lock_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Closing the client while a lock command waits does not start a device-list read."""
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.5)
    sn = "T8530P2000000001"
    battery = {"param_type": 1101, "param_value": "80", "update_time": 1600000000.0}
    unlocked = {"param_type": 6000, "param_value": "3", "update_time": 1600000000.0}
    fake, cloud, _device = await _silent_lock(sn, state_code=3, params=[battery, unlocked])
    await fake.start()
    reads = 0
    try:
        async with aiohttp.ClientSession() as http:
            eufy = account(http, cloud)
            eufy._discovery_port = fake.discovery_port
            eufy._station_hosts = {sn: "127.0.0.1"}
            await eufy.async_discover()
            original = eufy._refresh_cloud_state

            async def counted(*, login: bool = True) -> int:
                nonlocal reads
                reads += 1
                return await original(login=login)

            monkeypatch.setattr(eufy, "_refresh_cloud_state", counted)
            command = asyncio.create_task(eufy.async_lock(sn, timeout=8))
            async with asyncio.timeout(2):
                while (reading := eufy.lock_state(sn)) is None or (
                    reading.state is not LockState.LOCKING
                ):
                    await asyncio.sleep(0.01)
            await eufy.async_close()
            with contextlib.suppress(Exception):
                await command
            assert reads == 0
            assert eufy.cache.closed
    finally:
        fake.stop()


async def test_a_change_made_while_a_close_saves_writes_nothing_later() -> None:
    gate, started = asyncio.Event(), asyncio.Event()

    class Store(MemoryStore):
        async def async_save(self, data: dict[str, Any]) -> None:
            started.set()
            await gate.wait()
            await super().async_save(data)

    async with aiohttp.ClientSession() as http:
        eufy = EufySecurity(http, SYNTHETIC.email, "pw", store=Store())
        await eufy.cache.async_load()
        close = asyncio.create_task(eufy.async_close())
        await started.wait()
        eufy.cache.schedule_save(3600)
        gate.set()
        await close
    assert not eufy.cache.cancel_scheduled_save()


@pytest.mark.parametrize(
    ("code", "age"),
    [pytest.param("4", 60.0, id="old-copy"), pytest.param("5", 0.0, id="another-state")],
)
async def test_a_copy_that_does_not_show_the_asked_state_since_the_command_keeps_the_timeout(
    monkeypatch: pytest.MonkeyPatch, code: str, age: float
) -> None:
    """The one read after the timeout runs without a login, and neither a copy from before
    the command nor one of another state confirms it."""
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.2)
    # The hold of the move ends with the wait, as at the real value.
    monkeypatch.setattr("eufy_home_security.lock_commands.control.LOCK_CONFIRM_TIMEOUT", 0.2)
    sn = "T8530P2000000001"
    unlocked = {"param_type": 6000, "param_value": "3", "update_time": 1600000000.0}
    fake, cloud, device = await _silent_lock(sn, state_code=3, params=[unlocked])
    await fake.start()
    try:
        async with aiohttp.ClientSession() as http:
            eufy = account(http, cloud)
            eufy._discovery_port = fake.discovery_port
            eufy._station_hosts = {sn: "127.0.0.1"}
            await eufy.async_discover()
            logins: list[bool] = []
            original = eufy._refresh_cloud_state

            async def read(*, login: bool = True) -> int:
                logins.append(login)
                copy_at = time.time() - age
                device["params"] = [
                    {"param_type": 6000, "param_value": code, "update_time": copy_at}
                ]
                return await original(login=login)

            monkeypatch.setattr(eufy, "_refresh_cloud_state", read)
            try:
                with pytest.raises(DeviceTimeoutError, match="locked state"):
                    await eufy.async_lock(sn, timeout=8)
                assert logins == [False]
                reading = eufy.lock_state(sn)
                assert reading is not None
                assert reading.raw == code  # the copy was taken as the lock's reading
                monkeypatch.setattr(eufy, "_extra_fetch_allowed", lambda: False)
                with pytest.raises(DeviceTimeoutError, match="locked state"):
                    await eufy.async_lock(sn, timeout=8)
                assert logins == [False]
            finally:
                await eufy.async_close()
    finally:
        fake.stop()


async def test_a_cancel_or_the_callers_timeout_ends_the_read_after_a_lock_command(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(lock_control_module, "LOCK_CONFIRM_TIMEOUT", 0.2)
    sn = "T8530P2000000001"
    unlocked = {"param_type": 6000, "param_value": "3", "update_time": 1600000000.0}
    fake, cloud, _device = await _silent_lock(sn, state_code=3, params=[unlocked])
    await fake.start()
    try:
        async with aiohttp.ClientSession() as http:
            eufy = account(http, cloud)
            eufy._discovery_port = fake.discovery_port
            eufy._station_hosts = {sn: "127.0.0.1"}
            await eufy.async_discover()
            asked = asyncio.Event()

            async def hangs(*, login: bool = True) -> int:
                asked.set()
                await asyncio.Event().wait()
                return 0

            monkeypatch.setattr(eufy, "_refresh_cloud_state", hangs)
            try:
                async with asyncio.timeout(5):
                    with pytest.raises(DeviceTimeoutError, match="locked state"):
                        await eufy.async_lock(sn, timeout=1)
                    assert asked.is_set()
                    asked.clear()
                    command = asyncio.create_task(eufy.async_lock(sn, timeout=8))
                    await asked.wait()
                    command.cancel()
                    with pytest.raises(asyncio.CancelledError):
                        await command
            finally:
                await eufy.async_close()
    finally:
        fake.stop()
