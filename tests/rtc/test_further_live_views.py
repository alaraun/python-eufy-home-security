"""Several live views at once behind a station reached only over WebRTC, each further one on a
login and an app id of its own."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator, Callable
from typing import Any

import pytest

from eufy_home_security.client import EufySecurity
from eufy_home_security.exceptions import (
    CallRefusedError,
    CommunicationError,
    LiveCallBusyError,
)
from eufy_home_security.images import ImageSource
from eufy_home_security.p2p.media import VideoCodec
from eufy_home_security.rtc import session as session_mod
from eufy_home_security.rtc.codec import BodyType, MessageType
from eufy_home_security.rtc.station_live import EXTRA_CONNECTIONS, StationLiveOpener
from eufy_home_security.station import Station
from eufy_home_security.testing import SYNTHETIC, FakeCloud, build_eufy_security, warm_store
from eufy_home_security.testing.cloud import camera_device, station_device
from eufy_home_security.testing.rtc import LICENSE, FakeRtcStation
from eufy_home_security.testing.rtc_media import FakeLiveDevice

PRO = "T9000P4000000001"
CAMERAS = tuple(f"T8160P400000000{n}" for n in range(2, 6))
LIVE = 6


@pytest.fixture(autouse=True)
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 0.05)
    monkeypatch.setattr(session_mod, "REINIT_DELAY", 0.05)


@pytest.fixture
def serial(request: pytest.FixtureRequest) -> str:
    return str(getattr(request, "param", PRO))


@pytest.fixture
async def device() -> FakeLiveDevice:
    return FakeLiveDevice(VideoCodec.H264)


@pytest.fixture
async def fake(device: FakeLiveDevice, serial: str) -> AsyncIterator[FakeRtcStation]:
    server = FakeRtcStation(serial=serial, live_device=device, several_logins=True)
    server.station.params[255][1224] = "1"
    await server.start()
    yield server
    await server.close()
    assert server.refused == []


@pytest.fixture
async def eufy(fake: FakeRtcStation, serial: str) -> AsyncIterator[EufySecurity]:
    station = station_device(serial, name="NVR") | {
        "p2p_license": LICENSE,
        "signaling_servers": ["127.0.0.1"],
        "webrtc_sdk_version": "1.0",
        "main_sw_version": "4.4.2.5",
    }
    cameras = [
        camera_device(sn, station_sn=serial) | {"device_channel": channel}
        for channel, sn in enumerate(CAMERAS)
    ]
    cloud = FakeCloud(devices=[station, *cameras], owner_ids={serial: SYNTHETIC.account_id})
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
    await client.async_login()
    await client.async_discover()
    assert await client.async_start(push=False) == {}
    yield client
    await client.async_close()


@pytest.fixture
async def station(eufy: EufySecurity, serial: str) -> Station:
    return eufy.stations[serial]


def opener_of(station: Station) -> StationLiveOpener:
    opener = station._rtc_live
    assert isinstance(opener, StationLiveOpener)
    return opener


def logins(fake: FakeRtcStation) -> int:
    """The key exchanges the server received: one per login."""
    exchange = BodyType.KEY_EXCHANGE
    return len([r for r in fake.of_type(MessageType.LOGIN) if r.header.body_type == exchange])


def app_ids(fake: FakeRtcStation) -> list[str]:
    """The app id each live CALL the server received names, in order."""
    calls = [r.payload or {} for r in fake.placed_calls()]
    return [
        str(p["eufy_app_id"])
        for p, kind in zip(calls, fake.call_kinds(), strict=True)
        if kind == LIVE
    ]


async def opened(station: Station, camera: str) -> Any:
    """A live view of ``camera`` that shows a picture."""
    stream = await station.async_open_live(camera)
    assert (await anext(stream)).is_keyframe
    return stream


async def until(holds: Callable[[], bool]) -> None:
    while not holds():
        await asyncio.sleep(0.01)


async def test_each_view_has_an_app_id_of_its_own_until_no_login_is_left(
    fake: FakeRtcStation, eufy: EufySecurity, station: Station
) -> None:
    async with asyncio.timeout(25):
        streams = [await opened(station, sn) for sn in CAMERAS[:3]]
        assert not any(stream.closed for stream in streams)
        ids = app_ids(fake)
        assert ids[0] == eufy.cache.openudid
        assert len(set(ids)) == 3 == logins(fake) == 1 + EXTRA_CONNECTIONS
        assert {len(one) for one in ids} == {len(ids[0])}
        with pytest.raises(LiveCallBusyError, match="no further live view") as busy:
            await station.async_open_live(CAMERAS[3])
        assert not any(sn in str(busy.value) for sn in (PRO, *CAMERAS))
        assert len(app_ids(fake)) == 3  # nothing sent
        for stream in streams:
            await stream.aclose()


async def test_views_asked_together_take_a_login_each(
    fake: FakeRtcStation, station: Station
) -> None:
    async with asyncio.timeout(20), await opened(station, CAMERAS[0]):
        fake.kind_replies = {LIVE: "trying"}
        asked = [asyncio.ensure_future(station.async_open_live(sn)) for sn in CAMERAS[1:]]
        with pytest.raises(LiveCallBusyError):
            await asked[2]
        await until(lambda: len(app_ids(fake)) == 3)
        assert len(set(app_ids(fake))) == 3
        for opening in asked[:2]:
            opening.cancel()
        await asyncio.wait(asked)


@pytest.mark.parametrize("closed", [1, 2])
async def test_the_next_view_takes_the_login_the_station_accepted_last(
    fake: FakeRtcStation, station: Station, closed: int
) -> None:
    async with asyncio.timeout(25):
        streams = [await opened(station, sn) for sn in CAMERAS[:3]]
        for number in (closed, 3 - closed):  # the login whose view opened last is taken first
            await streams[number].aclose()
        streams.append(await opened(station, CAMERAS[3]))
        assert app_ids(fake)[3] == app_ids(fake)[2]
        assert logins(fake) == 3
        for stream in streams:
            await stream.aclose()


async def test_a_login_the_station_refused_is_taken_last(
    fake: FakeRtcStation, station: Station
) -> None:
    async with asyncio.timeout(25):
        first, second, third = [await opened(station, sn) for sn in CAMERAS[:3]]
        await second.aclose()
        await third.aclose()
        fake.kind_replies = {LIVE: "busy"}
        with pytest.raises(LiveCallBusyError):
            await station.async_open_live(CAMERAS[3])
        fake.kind_replies = {}
        async with await opened(station, CAMERAS[3]):
            ids = app_ids(fake)
            assert (ids[3], ids[4]) == (ids[2], ids[1])
        await first.aclose()


@pytest.mark.parametrize("views", [0, 1])
async def test_a_busy_answer_to_any_view_says_so(
    fake: FakeRtcStation, station: Station, views: int
) -> None:
    async with asyncio.timeout(20):
        streams = [await opened(station, sn) for sn in CAMERAS[:views]]
        fake.kind_replies = {LIVE: "busy"}
        with pytest.raises(LiveCallBusyError, match="no further live view") as busy:
            await station.async_open_live(CAMERAS[3])
        assert isinstance(busy.value.__cause__, CallRefusedError)
        assert not any(stream.closed for stream in streams)
        fake.kind_replies = {}
        async with await opened(station, CAMERAS[3]):
            assert not any(stream.closed for stream in streams)
        for stream in streams:
            await stream.aclose()


async def test_another_refusal_of_a_further_view_is_not_called_busy(
    fake: FakeRtcStation, station: Station
) -> None:
    async with asyncio.timeout(20), await opened(station, CAMERAS[0]) as first:
        fake.kind_replies = {LIVE: "unavailable"}
        with pytest.raises(CommunicationError) as refused:
            await station.async_open_live(CAMERAS[1])
        assert not isinstance(refused.value, LiveCallBusyError)
        assert not first.closed


async def test_a_live_image_waits_for_the_further_view_of_its_camera(
    fake: FakeRtcStation, device: FakeLiveDevice, station: Station
) -> None:
    """Also when the first view closed meanwhile: no second call to the camera."""
    async with asyncio.timeout(25):
        first = await opened(station, CAMERAS[0])
        device.answer_open = False
        device.opened.clear()
        opening = asyncio.ensure_future(station.async_open_live(CAMERAS[1]))
        await device.opened.wait()
        image = asyncio.ensure_future(station.async_camera_image(CAMERAS[1], ImageSource.LIVE))
        await asyncio.sleep(0.1)
        assert not image.done()
        await first.aclose()
        await asyncio.sleep(0.1)
        assert not image.done()
        opening.cancel()
        await asyncio.wait({opening})
        device.answer_open = True
        assert (await image).data
    assert app_ids(fake)[0] == app_ids(fake)[2]  # the image's own call, on the first login
    assert len(app_ids(fake)) == 3
    assert not station._rtc_further_opens


async def test_a_view_takes_the_first_login_while_one_opens_on_a_further(
    fake: FakeRtcStation, device: FakeLiveDevice, station: Station
) -> None:
    async with asyncio.timeout(25):
        first = await opened(station, CAMERAS[0])
        device.answer_open = False
        device.opened.clear()
        opening = asyncio.ensure_future(station.async_open_live(CAMERAS[1]))
        await device.opened.wait()
        await first.aclose()
        device.answer_open = True
        async with await opened(station, CAMERAS[2]):
            assert app_ids(fake)[2] == app_ids(fake)[0]
        opening.cancel()
        await asyncio.wait({opening})


async def test_a_further_view_waits_for_an_images_own_call_to_its_camera(
    fake: FakeRtcStation, station: Station
) -> None:
    """Its login is reserved meanwhile: another view takes the next one."""
    async with asyncio.timeout(25), await opened(station, CAMERAS[0]):
        running = station._rtc_image_calls[1] = asyncio.Event()
        opening = asyncio.ensure_future(opened(station, CAMERAS[1]))
        await asyncio.sleep(0.2)
        assert len(app_ids(fake)) == 1
        other = await opened(station, CAMERAS[2])
        del station._rtc_image_calls[1]
        running.set()
        await (await opening).aclose()
        assert len(set(app_ids(fake))) == 3
        await other.aclose()


async def test_closing_the_station_closes_every_login_together(
    fake: FakeRtcStation, eufy: EufySecurity, station: Station, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with asyncio.timeout(20):
        streams = [await opened(station, sn) for sn in CAMERAS[:2]]
        extra = opener_of(station)._extras[0].opener
        slow, close = asyncio.Event(), extra.close

        async def closes_slowly() -> None:
            await slow.wait()
            await close()

        monkeypatch.setattr(extra, "close", closes_slowly)
        closing = asyncio.ensure_future(eufy.async_close())
        await until(lambda: streams[0].closed)  # not held up by the other login
        assert not closing.done()
        slow.set()
        await closing
        assert streams[1].closed
        with contextlib.suppress(LiveCallBusyError, CommunicationError):
            await station.async_open_live(CAMERAS[2])
    assert not any(one.opener.in_use for one in opener_of(station)._extras)
