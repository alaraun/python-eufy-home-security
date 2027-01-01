"""One live view of several cameras that the station composes itself."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

import pytest

from eufy_home_security.client import EufySecurity
from eufy_home_security.devices.live_view import LensView, grid_view, max_grid_cameras
from eufy_home_security.devices.recipes import StitchMode
from eufy_home_security.exceptions import LiveCallBusyError, UnsupportedError
from eufy_home_security.images import ImageSource
from eufy_home_security.p2p.media import VideoCodec
from eufy_home_security.rtc import session as session_mod
from eufy_home_security.station import Station
from eufy_home_security.testing import SYNTHETIC, FakeCloud, build_eufy_security, warm_store
from eufy_home_security.testing.cloud import camera_device, station_device
from eufy_home_security.testing.rtc import LICENSE, FakeRtcStation
from eufy_home_security.testing.rtc_media import FakeLiveDevice

NVR = "T8N00P4000000001"
PRO = "T9000P4000000001"
CAMERAS = ("T8160P4000000002", "T8600P4000000003", "T8160P4000000004", "T8600P4000000005")
"""Cameras whose own handlers send different opens (``station_rtc``, ``nvr``)."""
KEYPAD = "T8960P4000000006"
LIVE = 6


@pytest.fixture(autouse=True)
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 0.05)
    monkeypatch.setattr(session_mod, "REINIT_DELAY", 0.05)


@pytest.fixture
def serial(request: pytest.FixtureRequest) -> str:
    return str(getattr(request, "param", NVR))


@pytest.fixture
async def device() -> FakeLiveDevice:
    return FakeLiveDevice(VideoCodec.H264)


@pytest.fixture
async def fake(device: FakeLiveDevice, serial: str) -> AsyncIterator[FakeRtcStation]:
    server = FakeRtcStation(serial=serial, live_device=device)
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
        for channel, sn in enumerate((*CAMERAS, KEYPAD))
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


def opens(device: FakeLiveDevice) -> list[dict[str, Any]]:
    """The live opens the station received."""
    bodies = [json.loads(plain) for _, _, plain in device.commands]
    return [body for body in bodies if body["cmd"] == 1003]


async def shown(station: Station, cameras: tuple[str, ...], device: FakeLiveDevice) -> Any:
    """The open of a grid of ``cameras`` that showed a picture."""
    async with asyncio.timeout(15), await station.async_open_live_grid(cameras) as stream:
        assert (await anext(stream)).is_keyframe
    return opens(device)[-1]


async def test_a_grid_is_one_live_call_of_every_camera(
    fake: FakeRtcStation, device: FakeLiveDevice, station: Station
) -> None:
    assert station.live_grid_cameras == 16
    body = await shown(station, CAMERAS, device)
    assert fake.call_kinds().count(LIVE) == 1
    player = body["payload"]
    assert [entry["chn"] for entry in player["chn_list"]] == [0, 1, 2, 3]
    assert (player["stitch_mode"], player["audio_chn"]) == (2, -1)


@pytest.mark.parametrize(
    "serial", [NVR, PRO, "T7000P4000000001", "T8040P4000000001"], indirect=True
)
async def test_the_open_is_the_stations_whatever_camera_comes_first(
    station: Station, device: FakeLiveDevice
) -> None:
    pair = CAMERAS[:2]
    forms = [set((await shown(station, order, device))["payload"]) for order in (pair, pair[::-1])]
    assert forms[0] == forms[1]
    async with asyncio.timeout(15), await station.async_open_live(CAMERAS[1]) as stream:
        assert (await anext(stream)).is_keyframe
    single = set(opens(device)[-1]["payload"]) - {"view_mode"}  # the app's page names none
    assert single == forms[0]  # the multi-camera open


@pytest.mark.parametrize("serial", [NVR, PRO], indirect=True)
async def test_the_open_and_stop_are_those_of_the_apps_page(
    station: Station, device: FakeLiveDevice
) -> None:
    """Whatever cameras it names, in the order they were asked for."""
    payload = (await shown(station, (CAMERAS[2], CAMERAS[0]), device))["payload"]
    opened, stopped = (json.loads(plain) for _, _, plain in device.commands[-2:])
    assert opened["mChannel"] == 20
    assert payload["chn_list"] == [
        {"cameraType": 0, "chn": 2, "index": 0, "sensor": 0},
        {"cameraType": 0, "chn": 0, "index": 1, "sensor": 0},
    ]
    assert "view_mode" not in payload
    assert (stopped["cmd"], stopped["payload"]) == (1004, {"channel": 0})


@pytest.mark.parametrize("serial", [PRO], indirect=True)
async def test_a_station_not_reported_on_gets_the_apps_three_cameras(
    station: Station, device: FakeLiveDevice
) -> None:
    assert station.live_grid_cameras == 3
    body = await shown(station, CAMERAS[:3], device)
    assert body["payload"]["stitch_mode"] == 6
    with pytest.raises(ValueError, match="1 to 3"):
        await station.async_open_live_grid(CAMERAS)


@pytest.mark.parametrize("serial", ["T8172P4000000001"], indirect=True)
async def test_a_model_without_the_property_shows_no_grid(station: Station) -> None:
    assert station.live_grid_cameras == 0
    with pytest.raises(UnsupportedError, match="several cameras"):
        await station.async_open_live_grid(CAMERAS[:2])


@pytest.mark.parametrize("cameras", [(KEYPAD, CAMERAS[0]), (CAMERAS[0], KEYPAD)])
async def test_a_device_without_a_live_view_refuses_the_grid_wherever_it_stands(
    fake: FakeRtcStation, station: Station, cameras: tuple[str, ...]
) -> None:
    with pytest.raises(UnsupportedError) as refused:
        await station.async_open_live_grid(cameras)
    assert KEYPAD not in str(refused.value)
    with pytest.raises(ValueError, match="1 to 16"):
        await station.async_open_live_grid([])
    assert LIVE not in fake.call_kinds()


async def test_a_grid_is_the_view_of_no_camera(station: Station, device: FakeLiveDevice) -> None:
    """Also for the camera whose channel opened it, while it opens and while it is open."""
    device.answer_open = False
    async with asyncio.timeout(15):
        opening = asyncio.ensure_future(station.async_open_live_grid(CAMERAS[:2]))
        await device.opened.wait()
        with pytest.raises(LiveCallBusyError):
            await station.async_open_live(CAMERAS[0])
        with pytest.raises(LiveCallBusyError):
            await station.async_camera_image(CAMERAS[0], source=ImageSource.LIVE)
        opening.cancel()
        await asyncio.wait({opening})
        device.answer_open = True
        async with await station.async_open_live_grid(CAMERAS[:2]):
            assert not any(station._open_views.values())
            with pytest.raises(LiveCallBusyError):
                await station.async_camera_image(CAMERAS[0], source=ImageSource.LIVE)
    assert not station._rtc_view_opens


@pytest.mark.parametrize(
    ("count", "mode"),
    [(1, 2), (4, 2), (5, 3), (9, 3), (10, 4), (16, 4)],
)
def test_the_smallest_layout_that_holds_the_cameras(count: int, mode: int) -> None:
    view = grid_view(range(count), "T8N00")
    assert view.stitch_mode == StitchMode(mode)
    assert [entry["chn"] for entry in view.chn_list] == list(range(count))
    assert [entry["index"] for entry in view.chn_list] == list(range(count))
    assert view.view is LensView.MAIN
    assert view.audio_chn == -1


@pytest.mark.parametrize("product", ["T9000", "T7000", "T8040", None])
def test_other_models_take_what_the_app_sends(product: str | None) -> None:
    assert max_grid_cameras(product) == 3
    assert {grid_view(range(n), product).stitch_mode for n in (1, 2, 3)} == {6}


@pytest.mark.parametrize(
    ("channels", "product", "says"),
    [
        ((), "T8N00", "1 to 16"),
        (range(17), "T8N00", "1 to 16"),
        (range(4), "T9000", "1 to 3"),
        ((1, 2, 1), "T8N00", "once"),
    ],
)
def test_a_grid_that_cannot_be_shown(channels: Any, product: str, says: str) -> None:
    with pytest.raises(ValueError, match=says):
        grid_view(channels, product)
