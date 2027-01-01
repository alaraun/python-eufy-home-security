"""EufySecurity with a station the eufy app reaches only over WebRTC: built over the
WebRTC link only when opted in, end to end against the loopback fake station."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Callable
from datetime import datetime
from typing import Any

import pytest

from eufy_home_security import client as client_mod
from eufy_home_security.client import EufySecurity
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices.station_config_support import StationFeature
from eufy_home_security.devices.support import Support
from eufy_home_security.events import ConnectionChanged, Event, SecurityEvent
from eufy_home_security.exceptions import (
    CommandRejectedError,
    DeviceTimeoutError,
    ProtocolError,
    UnsupportedError,
)
from eufy_home_security.images import ImageSource
from eufy_home_security.models import GuardMode
from eufy_home_security.network import LanPath
from eufy_home_security.p2p.session import CommandOutcome
from eufy_home_security.p2p.storage_info import parse_disk_list, parse_storage_info
from eufy_home_security.p2p.xzyh import FrameType
from eufy_home_security.rtc import session as rtc_session_mod
from eufy_home_security.rtc.link import RtcLink
from eufy_home_security.testing import SYNTHETIC, FakeCloud, build_eufy_security, warm_store
from eufy_home_security.testing.cloud import camera_device, station_device
from eufy_home_security.testing.rtc import LICENSE, FakeRtcStation

RTC_STATION_SN = "T9000P4000000001"  # a product the eufy app reaches only over WebRTC
RTC_CAMERA_SN = "T8160P4000000002"


def _cloud() -> FakeCloud:
    station = station_device(RTC_STATION_SN, name="Pro") | {
        "p2p_license": LICENSE,
        "signaling_servers": ["127.0.0.1", "sig.example.com"],
        "webrtc_sdk_version": "1.0",
        "main_sw_version": "4.1.0.0",  # seals its commands
    }
    camera = camera_device(RTC_CAMERA_SN, station_sn=RTC_STATION_SN)
    return FakeCloud(devices=[station, camera], owner_ids={RTC_STATION_SN: SYNTHETIC.account_id})


@pytest.fixture
async def fake() -> AsyncIterator[FakeRtcStation]:
    server = FakeRtcStation(serial=RTC_STATION_SN)
    server.station.params[255][1224] = "1"
    await server.start()
    yield server
    await server.close()
    assert server.refused == []


@pytest.fixture
def client(fake: FakeRtcStation) -> Callable[..., EufySecurity]:
    def build(cloud: FakeCloud | None = None, **kwargs: Any) -> EufySecurity:
        cloud = cloud or _cloud()
        return build_eufy_security(
            email=SYNTHETIC.email,
            store=warm_store(email=SYNTHETIC.email, cloud=cloud),
            cloud=cloud,
            _rtc_options={
                "ice_factory": fake.ice_factory,
                "signaling_port": fake.port,
            },
            **kwargs,
        )

    return build


async def _wait_until(check: Callable[[], object], timeout: float = 5.0) -> None:
    async with asyncio.timeout(timeout):
        while not check():
            await asyncio.sleep(0.01)


@pytest.mark.parametrize(
    ("rtc", "extra", "reason"),
    [
        pytest.param(False, True, "rtc_unavailable", id="not-opted-in"),
        pytest.param(True, False, "rtc_unavailable", id="no-extra"),
    ],
)
async def test_without_the_opt_in_and_the_extra_the_station_is_skipped(
    client: Callable[..., EufySecurity],
    monkeypatch: pytest.MonkeyPatch,
    rtc: bool,
    extra: bool,
    reason: str,
) -> None:
    monkeypatch.setattr(client_mod, "_rtc_extra_installed", lambda: extra)
    eufy = client(rtc=rtc)
    try:
        await eufy.async_login()
        stations = await eufy.async_discover()
    finally:
        await eufy.async_close()
    assert stations == []
    assert [s.reason for s in eufy.skipped_devices] == [reason, reason]


async def test_a_station_without_its_webrtc_inputs_stays_webrtc_only(
    client: Callable[..., EufySecurity],
) -> None:
    cloud = _cloud()
    del cloud.devices[0]["p2p_license"]
    eufy = client(cloud, rtc=True)
    try:
        await eufy.async_login()
        stations = await eufy.async_discover()
    finally:
        await eufy.async_close()
    assert stations == []
    assert [s.reason for s in eufy.skipped_devices] == ["webrtc_only", "webrtc_only"]


async def test_an_opted_in_station_runs_over_webrtc_end_to_end(
    fake: FakeRtcStation,
    client: Callable[..., EufySecurity],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(rtc_session_mod, "LOSS_DELAY", 0.05)
    monkeypatch.setattr(rtc_session_mod, "REINIT_DELAY", 0.05)
    fake.station.reply_to_settings = True
    fake.station.guard_mode = int(GuardMode.HOME)  # as its dump reports
    fake.station.rows = [
        {
            "record_id": 2026091400034,
            "device_sn": RTC_CAMERA_SN,
            "station_sn": RTC_STATION_SN,
            "start_time": "2026-09-14 15:14:43",  # hygiene: ok
            "storage_type": 5,
            "thumb_path": "/zx/rec.jpg",
        }
    ]
    eufy = client(rtc=True)
    events: list[Event] = []
    eufy.subscribe(events.append)
    try:
        await eufy.async_login()
        stations = await eufy.async_discover()
        errors = await eufy.async_start(push=False)
        station = eufy.stations[RTC_STATION_SN]
        session = station.session
        link = session._link

        # The parameter dump the session read on link-up.
        first_mode = session.guard_mode
        # A setting write the station applies, read back from its next dump.
        outcome = await session.async_send_command(
            1011, channel=0, value3=1, payload={"channel": 0, "enable": 1}
        )
        dump = await session.async_get_params()
        # Guard mode (declared): the 1350 payload form with sub 1224, read back.
        sent = len(fake.commands)
        armed = await station.async_set_guard_mode(GuardMode.AWAY)
        arm_frames = [(t, p) for t, _, p in fake.commands[sent:]]
        arm_headers = [h for _, h, _ in fake.commands[sent:]]
        read_back = (await session.async_get_params()).guard_mode
        # History rows.
        history = await station.async_list_history("20260914", "20260915")
        # A station notification.
        fake.station.push_camera_event(3102)
        await _wait_until(lambda: any(isinstance(e, SecurityEvent) for e in events))
        # A lost link: the RTC session reconnects, the station comes back.
        await fake.break_link()
        await _wait_until(lambda: not session.connected)
        await _wait_until(lambda: session.announced, timeout=10.0)
        # Media needs the media call: refused before anything is sent.
        with pytest.raises(UnsupportedError):
            await session.async_open_live(0)
    finally:
        await eufy.async_close()

    assert errors == {}
    assert [s.serial for s in stations] == [RTC_STATION_SN]
    assert [d.device_sn for d in stations[0].sub_devices] == [RTC_CAMERA_SN]
    assert isinstance(link, RtcLink)
    assert (session.host, session.did) == (None, None)  # no P2P rendezvous
    assert first_mode == 1
    assert outcome is CommandOutcome.APPLIED
    assert dump.devices[0][1011] == "1"
    assert station.config_support(StationFeature.GUARD_MODE).support is Support.DECLARED
    assert armed == GuardMode.AWAY
    assert read_back == GuardMode.AWAY
    assert [t for t, _ in arm_frames] == [FrameType.CMD_TRANSFER]  # no scalar 1224 frame
    arm = json.loads(arm_frames[0][1].rstrip(b"\0"))
    assert (arm["cmd"], arm["payload"]["mode_type"]) == (1224, int(GuardMode.AWAY))
    # The station's command channel, in the header and the body, as over P2P.
    assert session.command_channel == 255
    assert (arm_headers, arm["mChannel"]) == ([255], 255)
    assert [r.record_id for r in history] == [2026091400034]
    pushed = next(e for e in events if isinstance(e, SecurityEvent))
    assert pushed.authenticated
    states = [e.connected for e in events if isinstance(e, ConnectionChanged)]
    assert states[:3] == [True, False, True]
    assert fake.station.param_queries >= 2


@pytest.mark.parametrize(
    ("key", "value", "device_sn", "command", "channel", "wire"),
    [
        pytest.param("alarm_volume_value", 3, RTC_STATION_SN, 1235, 255, 3, id="station-1235"),
        pytest.param("time_format_set", 1, RTC_STATION_SN, 1253, 255, 1, id="station-1253"),
        pytest.param("motion_detection_status", False, RTC_CAMERA_SN, 1011, 0, 0, id="camera-1011"),
        pytest.param("speaker_volume", 2, RTC_CAMERA_SN, 1230, 0, 100, id="camera-1230"),
    ],
)
async def test_a_scalar_setting_is_written_over_webrtc_and_reads_back(  # noqa: PLR0917
    fake: FakeRtcStation,
    client: Callable[..., EufySecurity],
    key: str,
    value: object,
    device_sn: str,
    command: int,
    channel: int,
    wire: int,
) -> None:
    """A setting whose write path is a scalar command (the station's own or a paired
    camera's) is writable and written over the WebRTC link; the station's next dump
    reads it back."""
    eufy = client(rtc=True)
    try:
        await eufy.async_login()
        await eufy.async_discover()
        await eufy.async_start(push=False)
        station = eufy.stations[RTC_STATION_SN]
        writable = station.setting(key, device_sn=device_sn).writable
        async with asyncio.timeout(10):
            outcome = await station.async_set_setting(key, value, device_sn=device_sn)
            dump = await station.session.async_get_params()
    finally:
        await eufy.async_close()

    assert writable
    assert outcome is CommandOutcome.APPLIED
    assert [(t, h) for t, h, _ in fake.commands if t == command] == [(command, channel)]
    assert fake.station.ecb_received == [(command, channel, wire)]
    assert dump.devices[channel][command] == str(wire)


async def test_a_camera_behind_a_webrtc_station_offers_its_thumbnail_and_live_image(
    fake: FakeRtcStation, client: Callable[..., EufySecurity]
) -> None:
    """The WebRTC link carries no media: the trigger frame is not offered and refused before
    anything is sent; the thumbnail (history and still over the data channel) is served; the
    live image rides a live call beside the link (``test_station_live.py``)."""
    today = datetime.now().astimezone()
    record_id = int(today.strftime("%Y%m%d") + "00034")  # a record of today
    fake.station.rows = [
        {
            "record_id": record_id,
            "device_sn": RTC_CAMERA_SN,
            "station_sn": RTC_STATION_SN,
            "start_time": today.strftime("%Y-%m-%d 00:00:01"),
            "storage_type": 5,
            "thumb_path": "/zx/rec.jpg",
            "storage_path": "/zx/rec.zxvideo",
        }
    ]
    fake.station.images["/zx/rec.jpg"] = b"\xff\xd8thumbnail"
    eufy = client(rtc=True)
    events: list[Event] = []
    eufy.subscribe(events.append)
    try:
        await eufy.async_login()
        await eufy.async_discover()
        await eufy.async_start(push=False)
        station = eufy.stations[RTC_STATION_SN]
        sources = station.image_sources(RTC_CAMERA_SN)
        sent = len(fake.commands)
        with pytest.raises(UnsupportedError, match="needs media") as on_demand:
            await station.async_camera_image(RTC_CAMERA_SN, ImageSource.TRIGGER_FRAME)
        fake.station.push_camera_event(3102)
        await _wait_until(lambda: any(isinstance(e, SecurityEvent) for e in events))
        event = next(e for e in events if isinstance(e, SecurityEvent))
        with pytest.raises(UnsupportedError, match="needs media") as for_event:
            await station.async_event_image(event, ImageSource.TRIGGER_FRAME)
        refused_sent = fake.commands[sent:]
        async with asyncio.timeout(10):
            image = await station.async_camera_image(RTC_CAMERA_SN, ImageSource.THUMBNAIL)
    finally:
        await eufy.async_close()

    assert sources == (ImageSource.THUMBNAIL, ImageSource.LIVE)
    # the station's own refusal (it names the camera), not the session's
    assert (on_demand.value.device_sn, for_event.value.device_sn) == (RTC_CAMERA_SN,) * 2
    assert refused_sent == []
    assert (image.source, image.data, image.record_id) == (
        ImageSource.THUMBNAIL,
        b"\xff\xd8thumbnail",
        record_id,
    )


async def test_a_station_link_without_media_offers_no_live_image_whatever_the_live_open(
    client: Callable[..., EufySecurity], monkeypatch: pytest.MonkeyPatch
) -> None:
    """``LIVE`` needs media: on a link that carries none it is offered only on a live
    call, not where another live open would be sent."""
    eufy = client(rtc=True)
    try:
        await eufy.async_login()
        await eufy.async_discover()
        station = eufy.stations[RTC_STATION_SN]
        monkeypatch.setattr(station, "_live_refusal", lambda _device_sn, **_: None)
        monkeypatch.setattr(station, "_rtc_route", lambda _device_sn: None)
        sources = station.image_sources(RTC_CAMERA_SN)
    finally:
        await eufy.async_close()

    assert sources == (ImageSource.THUMBNAIL,)


@pytest.mark.parametrize("prefix", ["T9000", "T8N00"])
async def test_a_webrtc_station_answers_its_storage_query(
    fake: FakeRtcStation, client: Callable[..., EufySecurity], prefix: str
) -> None:
    """The storage query goes over the data channel in the P2P form (1350 / 1307 /
    11001) and the station's record, clear JSON inside the link's seal, answers it."""
    serial = prefix + RTC_STATION_SN[len(prefix) :]
    fake.serial = fake.station.serial = serial
    station = station_device(serial, name="Pro") | {
        "p2p_license": LICENSE,
        "signaling_servers": ["127.0.0.1"],
        "webrtc_sdk_version": "1.0",
        "main_sw_version": "4.1.0.0",
    }
    eufy = client(FakeCloud(devices=[station], owner_ids={serial: SYNTHETIC.account_id}), rtc=True)
    try:
        await eufy.async_login()
        await eufy.async_discover()
        async with asyncio.timeout(10):
            info = await eufy.stations[serial].async_get_storage(timeout=5.0)
    finally:
        await eufy.async_close()

    assert info == parse_storage_info(fake.station.storage)
    sent = [json.loads(p.rstrip(b"\0")) for t, _, p in fake.commands if t == 1350]
    assert [(o["cmd"], o["payload"]["cmd"]) for o in sent if o["cmd"] == 1307] == [(1307, 11001)]


T8040_SN = "T8040" + RTC_STATION_SN[5:]


def _t8040_client(fake: FakeRtcStation, client: Callable[..., EufySecurity]) -> EufySecurity:
    fake.serial = fake.station.serial = T8040_SN
    station = station_device(T8040_SN, name="Pro") | {
        "p2p_license": LICENSE,
        "signaling_servers": ["127.0.0.1"],
        "webrtc_sdk_version": "1.0",
    }
    return client(
        FakeCloud(devices=[station], owner_ids={T8040_SN: SYNTHETIC.account_id}), rtc=True
    )


async def test_a_t8040_answers_the_disk_list_query_the_app_sends_it(
    fake: FakeRtcStation, client: Callable[..., EufySecurity]
) -> None:
    """The storage query of a T8040 is the disk list (1350 / 1307 / 11020, body ``{}``,
    the request's transaction), and its reply is the station's storage record."""
    eufy = _t8040_client(fake, client)
    try:
        await eufy.async_login()
        await eufy.async_discover()
        async with asyncio.timeout(10):
            info = await eufy.stations[T8040_SN].async_get_storage(timeout=5.0)
    finally:
        await eufy.async_close()

    assert fake.station.disk_list is not None
    assert info == parse_disk_list(fake.station.disk_list)
    assert info.disk is not None
    sent = [json.loads(p.rstrip(b"\0")) for t, _, p in fake.commands if t == 1350]
    queries = [o for o in sent if o["cmd"] == 1307]
    assert [list(o["payload"]) for o in queries] == [["cmd", "version", "body", "transaction"]]
    payload = queries[0]["payload"]
    assert (payload["cmd"], payload["version"], payload["body"]) == (11020, 0, {})
    assert payload["transaction"].isdigit()


async def test_a_t8040_disk_list_refused_by_its_code_raises(
    fake: FakeRtcStation, client: Callable[..., EufySecurity]
) -> None:
    fake.station.disk_list_code = 5
    eufy = _t8040_client(fake, client)
    try:
        await eufy.async_login()
        await eufy.async_discover()
        with pytest.raises(CommandRejectedError):
            async with asyncio.timeout(10):
                await eufy.stations[T8040_SN].async_get_storage(timeout=5.0)
    finally:
        await eufy.async_close()


async def test_a_t8040_disk_list_without_a_body_raises(
    fake: FakeRtcStation, client: Callable[..., EufySecurity]
) -> None:
    fake.station.disk_list = None  # the fake stays silent; the reply below has no body
    eufy = _t8040_client(fake, client)
    try:
        await eufy.async_login()
        await eufy.async_discover()
        read = asyncio.create_task(eufy.stations[T8040_SN].async_get_storage(timeout=5.0))
        await _wait_until(
            lambda: any(
                t == 1350 and json.loads(p.rstrip(b"\0"))["cmd"] == 1307
                for t, _, p in fake.commands
            )
        )
        fake.station.send_json(
            FrameType.NOTIFY_PAYLOAD, {"cmd": 1307, "payload": {"cmd": 11020, "code": 0}}
        )
        with pytest.raises(ProtocolError, match="no body"):
            async with asyncio.timeout(10):
                await read
    finally:
        await eufy.async_close()


async def test_a_t8040_that_does_not_answer_ends_the_read_with_a_timeout(
    fake: FakeRtcStation, client: Callable[..., EufySecurity]
) -> None:
    fake.station.disk_list = None  # the station answers nothing
    eufy = _t8040_client(fake, client)
    try:
        await eufy.async_login()
        await eufy.async_discover()
        with pytest.raises(DeviceTimeoutError):
            async with asyncio.timeout(10):
                await eufy.stations[T8040_SN].async_get_storage(timeout=0.5)
    finally:
        await eufy.async_close()


async def test_a_webrtc_station_link_takes_only_its_own_rtc_options(
    fake: FakeRtcStation,
) -> None:
    """A live-call option among the client's RTC seams (the opener's heartbeat) leaves a
    WebRTC-only station's link to the seams it takes."""
    cloud = _cloud()
    eufy = build_eufy_security(
        email=SYNTHETIC.email,
        store=warm_store(email=SYNTHETIC.email, cloud=cloud),
        cloud=cloud,
        rtc=True,
        _rtc_options={
            "ice_factory": fake.ice_factory,
            "signaling_port": fake.port,
            "heartbeat_interval": 0.5,
        },
    )
    try:
        await eufy.async_login()
        stations = await eufy.async_discover()
    finally:
        await eufy.async_close()
    link = stations[0].session._link
    assert isinstance(link, RtcLink)
    assert (link._rtc._ice_factory, link._rtc._port) == (
        fake.ice_factory,
        fake.port,
    )


async def test_a_station_links_first_command_follows_the_newest_listed_firmware(
    fake: FakeRtcStation, client: Callable[..., EufySecurity]
) -> None:
    """A station on old firmware is asked in the clear, with no push of its own first; when
    a later device list names a firmware that seals, its next command is sealed."""
    cloud = _cloud()
    cloud.devices[0]["main_sw_version"] = "4.0.9.9"
    fake.sealed = False
    eufy = client(cloud, rtc=True)
    try:
        await eufy.async_login()
        (station,) = await eufy.async_discover()
        assert (await station.session.async_get_params(timeout=3.0)).devices
        link = station.session._link
        assert isinstance(link, RtcLink)
        assert link._firmware() == 4099
        cloud.devices[0]["main_sw_version"] = "4.1.0.0"
        await eufy.async_discover(refresh=True)
        assert link._firmware() == 4100
        del cloud.devices[0]["main_sw_version"]
        await eufy.async_discover(refresh=True)
        assert link._firmware() is None
    finally:
        await eufy.async_close()


@pytest.mark.parametrize("prefix", ["T9000", "T8N00", "T8040", "T7000"])
async def test_every_webrtc_only_station_names_channel_255(
    client: Callable[..., EufySecurity], prefix: str
) -> None:
    """Each WebRTC-only model is addressed as a station: its session's command channel
    is 255, the channel the fake station takes its station commands on."""
    serial = prefix + RTC_STATION_SN[len(prefix) :]
    station = station_device(serial, name="Pro") | {
        "p2p_license": LICENSE,
        "signaling_servers": ["127.0.0.1"],
        "webrtc_sdk_version": "1.0",
    }
    eufy = client(FakeCloud(devices=[station], owner_ids={serial: SYNTHETIC.account_id}), rtc=True)
    try:
        await eufy.async_login()
        stations = await eufy.async_discover()
    finally:
        await eufy.async_close()
    assert [s.serial for s in stations] == [serial]
    assert isinstance(stations[0].session._link, RtcLink)
    assert stations[0].session.command_channel == 255


async def test_station_choices_never_punch_a_webrtc_station(
    client: Callable[..., EufySecurity], monkeypatch: pytest.MonkeyPatch
) -> None:
    eufy = client(rtc=True)
    punched: list[str] = []

    async def no_lan(paths: list[LanPath], *_: object, **__: object) -> list[LanPath]:
        return paths  # nobody answered

    async def record(devices: list[CloudDevice]) -> dict[str, bool | None]:
        punched.extend(d.device_sn for d in devices)
        return {}

    monkeypatch.setattr(eufy, "_probe", no_lan)
    monkeypatch.setattr(eufy, "_probe_rendezvous", record)
    try:
        await eufy.async_login()
        choices = await eufy.async_station_choices(timeout=0.1)
    finally:
        await eufy.async_close()
    assert [c.device.device_sn for c in choices] == [RTC_STATION_SN]
    assert punched == []  # it has no P2P rendezvous
    assert choices[0].rendezvous is None
