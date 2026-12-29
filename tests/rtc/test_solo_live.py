"""The live view of a device that is its own station and that the eufy app reaches over WebRTC:
which open and stop go on which call, and how long its login lasts."""

from __future__ import annotations

import asyncio
import json
import logging
import struct
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from typing import Any

import pytest

from eufy_home_security.client import EufySecurity
from eufy_home_security.devices.live_open import LiveRoute
from eufy_home_security.devices.rtc_routes import RtcCommandRoute
from eufy_home_security.devices.support import Support
from eufy_home_security.events import ConnectionChanged, DevicesChanged, DisconnectCause, Event
from eufy_home_security.exceptions import (
    CommunicationError,
    DeviceTimeoutError,
    LiveCallBusyError,
    StationUnreachableError,
    UnsupportedError,
)
from eufy_home_security.images import ImageSource
from eufy_home_security.p2p import session as p2p_session_mod
from eufy_home_security.p2p.media import VideoCodec
from eufy_home_security.rtc import link as link_mod
from eufy_home_security.rtc import session as session_mod
from eufy_home_security.rtc.link import RtcLink
from eufy_home_security.rtc.live_stream import RtcLiveStream
from eufy_home_security.rtc.media_call import MediaCall
from eufy_home_security.rtc.station_live import StationLiveOpener
from eufy_home_security.station import Station
from eufy_home_security.testing import SYNTHETIC, FakeCloud, build_eufy_security, warm_store
from eufy_home_security.testing.cloud import station_device
from eufy_home_security.testing.rtc import LICENSE, FakeRtcStation, PipeIce
from eufy_home_security.testing.rtc_media import FakeLiveDevice
from tests.rtc.test_station_live import DATA, LIVE, SlowClose, logins, read_out, until

CHANNEL = 2
DOORBELL = "T8223P2000012345"


@dataclass
class Solo:
    """A device that is its own station, as the client built it, and its fake."""

    station: Station
    fake: FakeRtcStation
    device: FakeLiveDevice
    client: EufySecurity
    cloud: FakeCloud

    async def update(self, firmware: str) -> list[Event]:
        """The device list names ``firmware``; the events its refresh emits."""
        events: list[Event] = []
        unsubscribe = self.station.subscribe(events.append)
        self.cloud.devices[0]["main_sw_version"] = firmware
        await self.client.async_refresh_cloud_state()
        unsubscribe()
        return events

    @property
    def serial(self) -> str:
        return self.station.serial

    @property
    def link(self) -> RtcLink:
        link = self.station.session.link
        assert isinstance(link, RtcLink)
        return link

    def login_kept(self) -> bool:
        """Whether the device's RTC session runs."""
        return self.link._running


@asynccontextmanager
async def solo_device(
    serial: str, firmware: str, *, sealed: bool, solo: bool
) -> AsyncIterator[Solo]:
    device = FakeLiveDevice(VideoCodec.H264, sealed=sealed, solo=solo)
    fake = FakeRtcStation(serial=serial, live_device=device, sealed=sealed, command_channel=CHANNEL)
    fake.station.params[255][1224] = "1"
    await fake.start()
    entry = station_device(serial, name="Door", standalone=True) | {
        "device_channel": CHANNEL,
        "p2p_license": LICENSE,
        "signaling_servers": ["127.0.0.1", "sig.example.com"],
        "webrtc_sdk_version": "1.3.0",
        "main_sw_version": firmware,
    }
    cloud = FakeCloud(devices=[entry], owner_ids={serial: SYNTHETIC.account_id})
    client = build_eufy_security(
        email=SYNTHETIC.email,
        store=warm_store(email=SYNTHETIC.email, cloud=cloud),
        cloud=cloud,
        rtc=True,
        _rtc_options={
            "ice_factory": fake.ice_factory,
            "signaling_port": fake.port,
            "heartbeat_interval": 0,
        },
    )
    try:
        await client.async_login()
        await client.async_discover()
        assert await client.async_start(push=False) == {}
        yield Solo(client.stations[serial], fake, device, client, cloud)
    finally:
        await client.async_close()
        await fake.close()
    assert (fake.refused, device.refused) == ([], [])


type Make = Callable[..., Awaitable[Solo]]


@pytest.fixture(autouse=True)
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 0.05)
    monkeypatch.setattr(session_mod, "REINIT_DELAY", 0.05)
    monkeypatch.setattr(p2p_session_mod, "_IDLE_CHECK_EVERY", 0.05)


@pytest.fixture
async def make() -> AsyncIterator[Make]:
    async with AsyncExitStack() as stack:

        async def build(
            serial: str = DOORBELL,
            firmware: str = "3.4.0.8",
            *,
            sealed: bool = True,
            solo: bool = True,
        ) -> Solo:
            return await stack.enter_async_context(
                solo_device(serial, firmware, sealed=sealed, solo=solo)
            )

        yield build


ON_LIVE, ON_DATA = RtcCommandRoute.LIVE_CALL, RtcCommandRoute.DATA_CALL


@pytest.mark.parametrize(
    ("serial", "firmware", "form", "route"),
    [
        ("T8223P2000012345", "3.3.7.6", (True, True, 1700), ON_LIVE),
        ("T8223P2000012345", "3.3.7.5", (False, False, 1700), ON_DATA),
        ("T8224P2000012345", "3.4.7.6", (True, True, 1700), ON_LIVE),
        ("T8224P2000012345", "3.4.7.5", (False, False, 1700), ON_DATA),
        ("T8170P1000012345", "3.4.0.0", (True, True, 1700), ON_LIVE),
        ("T8215P2000012345", "1.0.0.0", (True, True, 1350), ON_LIVE),
        ("T8172P2000012345", "1.0.2.2", (True, True, 1350), ON_LIVE),
        ("T8404P2000012345", "1.0.0.0", (True, True, 1350), ON_LIVE),
        ("T8532P2000012345", "2.0.0.0", (True, False, 1350), ON_LIVE),
    ],
)
async def test_the_device_streams_over_its_own_live_call(
    make: Make,
    serial: str,
    firmware: str,
    form: tuple[bool, bool, int],
    route: RtcCommandRoute,
) -> None:
    """One login carries its data call and its live call; the open and the stop go on the call
    the app sends each on, naming the device's own channel. ``form``: whether the device seals
    commands, whether the trailers after a 1350 open name channel 0, the open's frame type."""
    sealed, solo, opened = form
    it = await make(serial, firmware, sealed=sealed, solo=solo)
    async with asyncio.timeout(10):
        stream = await it.station.async_open_live(serial)
        assert isinstance(stream, RtcLiveStream)
        async with stream:
            assert (await anext(stream)).is_keyframe
        await it.device.stopped.wait()
        await until(lambda: len(it.fake.open_call_ports()) <= 1)  # the live call has ended
    assert it.fake.call_kinds() == [DATA, LIVE]
    assert logins(it.fake) == 1
    (first, channel, body), (last, stop_channel, stop) = it.device.commands
    assert (first, channel, last, stop_channel) == (opened, CHANNEL, 1004, CHANNEL)
    assert stop == struct.pack("<I", CHANNEL)
    sent = json.loads(body)
    fields = sent["data"] if opened == 1700 else sent
    assert (fields["mChannel"], fields["account_id"]) == (CHANNEL, SYNTHETIC.account_id)
    assert (fields if opened == 1700 else fields["payload"])["streamtype"] == 2
    assert "encryptkey" not in fields
    assert it.device.taken == [(route, 1000 if opened == 1700 else 1003), (route, 1004)]


async def test_the_support_answers_follow_the_live_call(make: Make) -> None:
    it = await make()
    evidence = it.station.live_support(it.serial)
    assert evidence.support is Support.DECLARED
    assert "on its own over WebRTC" in evidence.source
    assert "single_rtc open and bare stop" in evidence.source
    assert it.station.live_route(it.serial) is LiveRoute.RTC_CALL
    assert it.station.image_sources(it.serial) == (ImageSource.THUMBNAIL, ImageSource.LIVE)
    assert it.station.preset_image_support(it.serial).support is Support.UNKNOWN
    it.station._rtc_live = None  # no opt-in, no extra
    assert it.station.live_support(it.serial).support is Support.UNKNOWN
    assert "does not implement" in it.station.live_support(it.serial).source
    assert it.station.live_route(it.serial) is LiveRoute.NONE
    assert it.station.image_sources(it.serial) == (ImageSource.THUMBNAIL,)
    with pytest.raises(UnsupportedError, match="over WebRTC"):
        await it.station.async_open_live(it.serial)


async def test_a_live_image_comes_from_a_call_of_its_own(make: Make) -> None:
    it = await make()
    async with asyncio.timeout(10):
        image = await it.station.async_camera_image(it.serial, ImageSource.LIVE)
    assert (image.source, image.device_sn, bool(image.data)) == (ImageSource.LIVE, it.serial, True)
    assert it.fake.call_kinds() == [DATA, LIVE]
    assert [t for t, _, _ in it.device.commands] == [1700, 1004]


async def test_a_second_view_is_refused_while_the_first_runs(make: Make) -> None:
    it = await make()
    async with asyncio.timeout(10), await it.station.async_open_live(it.serial) as stream:
        with pytest.raises(LiveCallBusyError):
            await it.station.async_open_live(it.serial)
        assert (await anext(stream)).is_keyframe


# ── a firmware update across the bound, on a station already built ───────────


@pytest.mark.parametrize(
    ("serial", "p2p", "webrtc"),
    [("T8170P1000012345", "3.3.9.9", "3.4.0.0"), ("T8532P2000012345", "1.9.9.9", "2.0.0.0")],
)
@pytest.mark.parametrize("to_webrtc", [True, False])
async def test_an_update_across_the_bound_ends_live_video_until_the_client_is_built_again(
    make: Make, serial: str, p2p: str, webrtc: str, to_webrtc: bool
) -> None:
    """The station's link stays of the kind it was built as; every live answer says so, and
    nothing is sent."""
    before, after = (p2p, webrtc) if to_webrtc else (webrtc, p2p)
    it = await make(serial, before)
    station = it.station
    built_as = LiveRoute.P2P if to_webrtc else LiveRoute.RTC_CALL
    assert station.live_route(serial) is built_as
    assert ImageSource.LIVE in station.image_sources(serial)

    events = await it.update(after)

    assert [e.firmware for e in events if isinstance(e, DevicesChanged)] == [(serial,)]
    assert station.live_route(serial) is LiveRoute.NONE
    evidence = station.live_support(serial)
    assert evidence.support is Support.UNKNOWN
    now, built = ("WebRTC", "P2P") if to_webrtc else ("P2P", "WebRTC")
    assert f"over {now} at its listed firmware" in evidence.source
    assert f"built over {built}: build the client again" in evidence.source
    assert ImageSource.LIVE not in station.image_sources(serial)
    assert station.preset_image_support(serial).support is Support.UNKNOWN
    for ask in (
        station.async_open_live(serial),
        station.async_snapshot(serial),
        station.async_camera_image(serial, ImageSource.LIVE),
    ):
        with pytest.raises(UnsupportedError, match="build the client again"):
            await ask
    assert it.fake.call_kinds() == []

    rebuilt = (await make(serial, after)).station
    assert rebuilt.live_route(serial) is (LiveRoute.RTC_CALL if to_webrtc else LiveRoute.P2P)
    await it.update(before)  # the record goes back: the link fits again
    assert station.live_route(serial) is built_as


async def test_an_update_during_the_open_is_refused_with_the_same_reason(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    it = await make("T8170P1000012345", "3.4.0.0")
    session = it.station.session
    connect = session.async_connect

    async def connect_and_update() -> None:
        await connect()
        await it.update("3.3.9.9")

    monkeypatch.setattr(session, "async_connect", connect_and_update)
    async with asyncio.timeout(10):
        with pytest.raises(UnsupportedError, match="build the client again"):
            await it.station.async_open_live(it.serial)
    assert it.fake.call_kinds() == [DATA]


async def test_a_view_asked_again_while_its_cancelled_open_is_torn_down_opens(make: Make) -> None:
    it = await make()
    it.fake.kind_replies = {LIVE: "trying"}
    async with asyncio.timeout(10):
        opening = asyncio.ensure_future(it.station.async_open_live(it.serial))
        await until(lambda: LIVE in it.fake.call_kinds())
        opening.cancel()
        it.fake.kind_replies = {}
        async with await it.station.async_open_live(it.serial) as stream:
            assert opening.cancelled()
            assert (await anext(stream)).is_keyframe
    assert it.fake.call_kinds() == [DATA, LIVE, LIVE]


def fail_ice_once(monkeypatch: pytest.MonkeyPatch) -> asyncio.Event:
    """The next connection finds no path to the device, once the returned event is set."""
    connect, go = PipeIce.connect, asyncio.Event()

    async def fails(ice: PipeIce, *, remote_ufrag: str, remote_pwd: str) -> None:
        monkeypatch.setattr(PipeIce, "connect", connect)
        await go.wait()
        raise CommunicationError("no path")

    monkeypatch.setattr(PipeIce, "connect", fails)
    return go


async def test_a_view_asked_while_an_open_whose_data_call_failed_is_torn_down_waits(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    it = await make()
    fail_ice_once(monkeypatch).set()
    slow = SlowClose(monkeypatch)
    try:
        async with asyncio.timeout(10):
            failing = asyncio.ensure_future(it.station.async_open_live(it.serial))
            await slow.begun.wait()
            asking = asyncio.ensure_future(it.station.async_open_live(it.serial))
            await asyncio.sleep(0.1)
            assert not failing.done()
            assert not asking.done()
            slow.go.set()
            with pytest.raises(CommunicationError, match="no path"):
                await failing
            async with await asking as stream:
                assert (await anext(stream)).is_keyframe
    finally:
        slow.go.set()
    assert it.fake.call_kinds() == [DATA, DATA, LIVE]


async def test_a_view_that_waits_behind_a_commands_failed_connect_still_refuses(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """That connect is not the view's own: the view connects the session after it."""
    it = await make()
    fail = fail_ice_once(monkeypatch)
    slow = SlowClose(monkeypatch)
    try:
        async with asyncio.timeout(10):
            command = asyncio.ensure_future(it.station.session.async_connect())
            await until(lambda: DATA in it.fake.call_kinds())
            opening = asyncio.ensure_future(it.station.async_open_live(it.serial))
            await until(lambda: it.link.live_call)  # it took the slot
            fail.set()
            await slow.begun.wait()
            with pytest.raises(LiveCallBusyError):
                await it.station.async_open_live(it.serial)
            slow.go.set()
            with pytest.raises(CommunicationError, match="no path"):
                await command
            async with await opening as stream:
                assert (await anext(stream)).is_keyframe
    finally:
        slow.go.set()


async def test_an_open_refuses_while_it_waits_for_its_data_call_and_not_once_it_gave_up(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lost while the live call was placed: the session tries again until the open's wait ends."""
    monkeypatch.setattr(link_mod, "RECONNECT_WAIT", 0.5)
    it = await old_doorbell(make)
    opener = it.station._rtc_live
    assert isinstance(opener, StationLiveOpener)
    place = opener._place

    async def losing_the_data_call(*args: Any) -> MediaCall:
        call = await place(*args)
        it.fake.kind_replies = {DATA: "trying"}
        it.fake.hang_up(DATA)
        await until(lambda: not it.link.up)
        return call

    async with asyncio.timeout(10):
        with monkeypatch.context() as patched:
            patched.setattr(opener, "_place", losing_the_data_call)
            opening = asyncio.ensure_future(it.station.async_open_live(it.serial))
            await until(lambda: LIVE in it.fake.call_kinds() and not it.link.up)
            with pytest.raises(LiveCallBusyError):
                await it.station.async_open_live(it.serial)
        await until(lambda: bool(it.station._rtc_teardowns()) or opening.done())
        it.fake.kind_replies = {}
        async with await it.station.async_open_live(it.serial) as stream:
            assert (await anext(stream)).is_keyframe
        with pytest.raises(CommunicationError):
            await opening


# ── how long the login of a device reached on demand lasts ───────────────────


async def test_a_view_outlasts_the_idle_window_and_the_login_ends_after_it(make: Make) -> None:
    """The doorbell's idle window is 0 s: without the view its link closes at the next check."""
    it = await make()
    session = it.station.session
    assert (session.on_demand, session._idle_close) == (True, 0)
    async with asyncio.timeout(10):
        async with await it.station.async_open_live(it.serial) as stream:
            began = it.device.frames_sent
            while it.device.frames_sent < began + 20:  # 0.4 s: eight idle checks
                await anext(stream)
            assert session.connected
        await until(lambda: not session.connected)
        await until(lambda: it.fake.open_call_ports() == [])
    assert not it.login_kept()
    assert it.fake.call_kinds() == [DATA, LIVE]
    assert it.device.taken[-1] == (ON_LIVE, 1004)


async def test_the_idle_window_counts_from_the_end_of_the_view(make: Make) -> None:
    it = await make()
    session = it.station.session
    session._idle_close = 0.5
    async with asyncio.timeout(10):
        async with await it.station.async_open_live(it.serial) as stream:
            began = asyncio.get_running_loop().time()
            while asyncio.get_running_loop().time() < began + 0.7:
                await anext(stream)
        await asyncio.sleep(0.2)
        assert session.connected
        await until(lambda: not session.connected)


async def test_an_open_under_way_outlasts_the_idle_window(make: Make) -> None:
    it = await make()
    it.fake.kind_replies = {LIVE: "trying"}
    async with asyncio.timeout(10):
        opening = asyncio.ensure_future(it.station.async_open_live(it.serial))
        await until(lambda: LIVE in it.fake.call_kinds())
        await asyncio.sleep(0.3)
        assert it.station.session.connected
        assert not opening.done()
        opening.cancel()
        await asyncio.wait({opening})
        await until(lambda: not it.station.session.connected)
    assert not it.login_kept()


async def test_a_view_outlives_a_lost_data_call_and_the_login_ends_with_the_view(
    make: Make,
) -> None:
    """The login stays for the view and places its data call again; nobody holds that one once
    the view ended."""
    it = await make()
    async with asyncio.timeout(10):
        async with await it.station.async_open_live(it.serial) as stream:
            await anext(stream)
            it.fake.hang_up(DATA)
            await until(lambda: it.fake.call_kinds() == [DATA, LIVE, DATA])
            began = it.device.frames_sent
            while it.device.frames_sent < began + 10:
                await anext(stream)
            assert it.login_kept()
        await until(lambda: it.fake.open_call_ports() == [])
    assert not it.login_kept()
    assert logins(it.fake) == 1


async def test_a_command_beside_the_view_takes_the_data_call_that_came_back(make: Make) -> None:
    it = await make()
    async with asyncio.timeout(10):
        async with await it.station.async_open_live(it.serial) as stream:
            await anext(stream)
            it.fake.hang_up(DATA)
            await until(lambda: not it.station.session.connected)
            await it.station.session.async_get_params()
            assert it.station.session.connected
            await anext(stream)
    assert it.fake.call_kinds() == [DATA, LIVE, DATA]
    assert logins(it.fake) == 1


async def old_doorbell(make: Make) -> Solo:
    """A doorbell that takes its live open and stop on the data call."""
    return await make(firmware="3.3.7.5", sealed=False, solo=False)


async def test_a_stop_on_the_data_call_takes_the_one_that_came_back(make: Make) -> None:
    it = await old_doorbell(make)
    link = it.link
    async with asyncio.timeout(10):
        async with await it.station.async_open_live(it.serial) as stream:
            await anext(stream)
            it.fake.hang_up(DATA)
            await until(lambda: it.fake.call_kinds() == [DATA, LIVE, DATA] and link.up)
            assert not link.connected
        await until(lambda: it.fake.open_call_ports() == [])
    assert it.device.taken == [(ON_DATA, 1000), (ON_DATA, 1004)]
    assert logins(it.fake) == 1


async def test_a_stop_waits_for_no_data_call(
    make: Make, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The data call is still down at the close: no stop, and no wait for it."""
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 60)
    caplog.set_level(logging.DEBUG, "eufy_home_security.rtc.live_call")
    it = await old_doorbell(make)
    async with asyncio.timeout(3):
        async with await it.station.async_open_live(it.serial) as stream:
            await anext(stream)
            it.fake.hang_up(DATA)
            await until(lambda: not it.link.up)
            with pytest.raises(StationUnreachableError):
                await it.link.request(1004, b"", channel=CHANNEL, timeout=30)
        await until(lambda: it.fake.open_call_ports() == [])
    assert it.device.taken == [(ON_DATA, 1000)]
    assert it.fake.call_kinds() == [DATA, LIVE]
    assert f"RTC live stop on channel {CHANNEL} not sent: the data call is not up" in caplog.text


async def test_a_stop_is_bounded_with_the_connection_it_takes_up(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    it = await old_doorbell(make)
    link, session = it.link, it.station.session
    left: list[float] = []

    async def never() -> None:
        await asyncio.Event().wait()

    async def slow() -> None:
        await asyncio.sleep(0.2)

    async def request(*_args: Any, timeout: float, **_kwargs: Any) -> int:
        left.append(timeout)
        return 0

    def stop(timeout: float) -> Awaitable[None]:
        return link.request(1004, struct.pack("<I", CHANNEL), channel=CHANNEL, timeout=timeout)

    async with asyncio.timeout(10), await it.station.async_open_live(it.serial) as stream:
        await anext(stream)
        it.fake.hang_up(DATA)
        await until(lambda: it.fake.call_kinds() == [DATA, LIVE, DATA] and link.up)
        with monkeypatch.context() as patched:
            patched.setattr(session, "async_connect", never)
            async with asyncio.timeout(2):
                with pytest.raises(DeviceTimeoutError, match=r"not adopted within 0\.1s"):
                    await stop(0.1)
            patched.setattr(session, "async_connect", slow)
            patched.setattr(session, "_request", request)
            await stop(5)
    assert left
    assert left[0] <= 4.85


@pytest.mark.parametrize("came_back", [True, False])
async def test_an_open_on_the_data_call_takes_the_one_placed_again(
    make: Make, monkeypatch: pytest.MonkeyPatch, came_back: bool
) -> None:
    """Lost while the live call was placed; back, or still down, when the open is due."""
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 0.05 if came_back else 0.3)
    it = await old_doorbell(make)
    opener, link = it.station._rtc_live, it.link
    assert isinstance(opener, StationLiveOpener)
    place = opener._place

    async def losing_the_data_call(*args: Any) -> MediaCall:
        call = await place(*args)
        it.fake.hang_up(DATA)
        await until(lambda: not link.up)
        if came_back:
            await until(lambda: link.up)
        return call

    monkeypatch.setattr(opener, "_place", losing_the_data_call)
    async with asyncio.timeout(10), await it.station.async_open_live(it.serial) as stream:
        assert (await anext(stream)).is_keyframe
    assert it.device.taken == [(ON_DATA, 1000), (ON_DATA, 1004)]
    assert it.fake.call_kinds() == [DATA, LIVE, DATA]


async def test_a_live_call_that_ends_ends_its_open_waiting_for_the_data_call(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No open goes out for the ended call, and the next view opens at once."""
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 60)
    it = await old_doorbell(make)
    opener, link = it.station._rtc_live, it.link
    assert isinstance(opener, StationLiveOpener)
    place = opener._place

    async def losing_the_data_call(*args: Any) -> MediaCall:
        call = await place(*args)
        it.fake.hang_up(DATA)
        await until(lambda: not link.up)
        return call

    async with asyncio.timeout(5):
        with monkeypatch.context() as patched:
            patched.setattr(opener, "_place", losing_the_data_call)
            opening = asyncio.ensure_future(it.station.async_open_live(it.serial))
            await until(lambda: LIVE in it.fake.call_kinds() and not link.up)
            await asyncio.sleep(0.1)
            assert not opening.done()
            it.fake.hang_up(LIVE)
            with pytest.raises(CommunicationError, match="ended while its open waited"):
                await opening
        assert it.device.taken == []
        async with await it.station.async_open_live(it.serial) as stream:
            assert (await anext(stream)).is_keyframe
    assert it.device.taken == [(ON_DATA, 1000), (ON_DATA, 1004)]


async def test_a_command_waiting_for_the_data_call_keeps_the_login_past_the_views_end(
    make: Make, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 0.5)
    it = await make()
    session = it.station.session
    async with asyncio.timeout(10):
        async with await it.station.async_open_live(it.serial) as stream:
            await anext(stream)
            it.fake.hang_up(DATA)
            await until(lambda: not session.connected)
            asked = asyncio.ensure_future(session.async_get_params())
            await asyncio.sleep(0.1)
        await asked
    assert it.fake.call_kinds() == [DATA, LIVE, DATA]
    assert logins(it.fake) == 1


async def test_a_data_call_lost_under_a_view_is_no_outage(make: Make) -> None:
    """The device stays reached on demand: a consumer takes nothing for unavailable."""
    it = await make()
    events: list[Event] = []
    async with asyncio.timeout(10):
        async with await it.station.async_open_live(it.serial) as stream:
            await it.station.session.async_get_params()
            await until(lambda: it.station.session.announced)
            it.station.subscribe(events.append)
            it.fake.hang_up(DATA)
            await until(lambda: not it.station.session.connected)
            await anext(stream)
    lost = [e for e in events if isinstance(e, ConnectionChanged)]
    assert [(e.connected, e.cause) for e in lost] == [(False, DisconnectCause.IDLE)]


async def test_closing_the_station_ends_the_view_and_its_login(make: Make) -> None:
    it = await make()
    async with asyncio.timeout(10):
        stream = await it.station.async_open_live(it.serial)
        await anext(stream)
        await it.station.async_close()
        await read_out(stream)
        await until(lambda: it.fake.open_call_ports() == [])
    assert [t for t, _, _ in it.device.commands] == [1700]
    assert logins(it.fake) == 1
