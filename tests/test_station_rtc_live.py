"""A camera the eufy app streams over WebRTC behind a P2P HomeBase 3: live support and the
live view from ``Station.async_open_live`` over the fake signaling server's live call."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import struct
import threading
import types
from collections.abc import AsyncIterator
from typing import Any

import pytest

from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices.live_view import LensView
from eufy_home_security.devices.support import Support
from eufy_home_security.exceptions import (
    CommandRejectedError,
    CommunicationError,
    UnsupportedError,
)
from eufy_home_security.images import ImageSource
from eufy_home_security.p2p.media import VideoCodec
from eufy_home_security.p2p.session import CommandIdentity, StationSession
from eufy_home_security.p2p.session.media_stream import LiveStream
from eufy_home_security.rtc import servers as servers_mod
from eufy_home_security.rtc.codec import MessageType
from eufy_home_security.rtc.live_call import RtcLiveOpener
from eufy_home_security.rtc.live_stream import RtcLiveStream
from eufy_home_security.rtc.sdp import SdpInfo
from eufy_home_security.station import Station
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.rtc import FakeRtcServer, rtc_config
from eufy_home_security.testing.rtc_media import (
    MEDIA_IV,
    MEDIA_KEY,
    FakeLiveDevice,
    annex_b,
    keyframe,
)

HUB = CloudDevice(
    device_sn=SYNTHETIC.station_sn,
    device_type=18,
    name="Home Base",
    p2p_did=SYNTHETIC.did,
    main_sw_version="3.8.7.4",
)
DOORBELL = CloudDevice(
    device_sn="T8215P2000067890", device_type=91, name="Door", station_sn=HUB.device_sn, channel=3
)
DEVICE_INFO = SdpInfo(
    audio_ssrc=0x01020304,
    video_ssrc=0x05060708,
    ice_ufrag="dev01",
    ice_pwd="devpassword0123456789ab",
    content_key=MEDIA_KEY.decode(),
    content_iv=MEDIA_IV.decode(),
)


async def identity() -> CommandIdentity:
    return CommandIdentity(SYNTHETIC.account_id, "user")


@pytest.fixture
async def device() -> FakeLiveDevice:
    return FakeLiveDevice(VideoCodec.H264)


@pytest.fixture
async def server(device: FakeLiveDevice) -> AsyncIterator[FakeRtcServer]:
    fake = await FakeRtcServer(device_info=DEVICE_INFO, live_device=device).start()
    yield fake
    await fake.close()
    assert fake.refused == []
    assert fake.of_type(MessageType.HANGUP) == []  # a private call ends locally


def hub(
    server: FakeRtcServer | None,
    *children: CloudDevice,
    firmware: str = "3.8.7.4",
    media: FakeRtcServer | None = None,
) -> Station:
    async def credentials(**_: Any) -> Any:
        raise AssertionError("the P2P session is not used")

    opener = (
        None
        if server is None
        else RtcLiveOpener(
            rtc_config(),
            identity,
            ice_factory=(media or server).ice_factory,
            signaling_port=server.port,
            tcp_ports=(server.tcp_port,),
            heartbeat_interval=0,
        )
    )
    session = StationSession(SYNTHETIC.station_sn, credentials, host="127.0.0.1", port=9)
    device = dataclasses.replace(HUB, main_sw_version=firmware)
    return Station(device, session, sub_devices=list(children or (DOORBELL,)), rtc_live=opener)


async def test_a_t8215_behind_a_homebase_3_streams_over_its_live_call(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    station = hub(server)
    evidence = station.live_support(DOORBELL.device_sn)
    assert evidence.support is Support.DECLARED
    assert "over WebRTC" in evidence.source
    assert "nvr open and bare stop" in evidence.source
    async with asyncio.timeout(10):
        stream = await station.async_open_live(DOORBELL.device_sn)
        assert isinstance(stream, RtcLiveStream)
        assert isinstance(stream, LiveStream)
        async with stream:
            frames = [await anext(stream) for _ in range(3)]
            assert not device.stopped.is_set()
        await device.stopped.wait()
        while not call_ended(server):
            await asyncio.sleep(0.01)
    assert server.last_call_kind == 6
    assert frames[0].is_keyframe
    assert frames[0].data == annex_b(keyframe(VideoCodec.H264, seed=0))
    assert {f.codec for f in frames} == {VideoCodec.H264}
    (open_type, open_channel, body), (stop_type, stop_channel, stop) = device.commands
    assert (open_type, open_channel, stop_type, stop_channel) == (1350, 3, 1004, 3)
    sent = json.loads(body)
    assert (sent["cmd"], sent["mChannel"], sent["account_id"]) == (1003, 3, SYNTHETIC.account_id)
    payload = sent["payload"]
    assert (payload["streamtype"], payload["extValue"], payload["msg_id"]) == (2, 1000, 1)
    assert "key" not in payload
    assert stop == struct.pack("<I", 3)
    assert device.refused == []


def call_ended(server: FakeRtcServer) -> bool:
    """A live CALL reached ``server`` and each one has ended: its socket closed (a
    private call sends no HANGUP)."""
    calls = [r for r in server.of_type(MessageType.CALL) if not r.header.is_response]
    return bool(calls) and server.open_call_ports() == []


async def test_a_refused_open_raises_and_sends_no_stop(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    device.open_code = -106
    with pytest.raises(CommandRejectedError):
        await hub(server).async_open_live(DOORBELL.device_sn)
    assert [t for t, _, _ in device.commands] == [1350]


@pytest.mark.parametrize(
    ("child", "firmware", "rtc"),
    [
        (DOORBELL, "3.8.7.4", False),  # no live-call opener (rtc off or the extra missing)
        (dataclasses.replace(DOORBELL, device_sn="T8223P2000067890"), "3.8.7.4", True),
        (dataclasses.replace(DOORBELL, device_sn="T8217P2000067890"), "3.8.7.4", True),
    ],
    ids=["no-opener", "data-channel-route", "unbuilt-open"],
)
async def test_without_a_live_call_the_open_stays_refused(
    child: CloudDevice, firmware: str, rtc: bool
) -> None:
    station = hub(FakeRtcServer() if rtc else None, child, firmware=firmware)
    evidence = station.live_support(child.device_sn)
    assert evidence.support is Support.UNKNOWN
    assert "over WebRTC, which this library does not implement" in evidence.source
    with pytest.raises(UnsupportedError):
        await station.async_open_live(child.device_sn)


@pytest.mark.parametrize("firmware", ["3.7.0.0", "4.2.0.0"])
def test_outside_the_webrtc_window_the_p2p_grade_is_unchanged(firmware: str) -> None:
    with_rtc = hub(FakeRtcServer(), firmware=firmware)
    without = hub(None, firmware=firmware)
    assert not with_rtc.app_uses_webrtc(DOORBELL.device_sn)
    assert with_rtc.live_support(DOORBELL.device_sn) == without.live_support(DOORBELL.device_sn)
    assert with_rtc._rtc_route(DOORBELL.device_sn) is None


async def test_a_preset_is_refused_on_a_live_call(server: FakeRtcServer) -> None:
    with pytest.raises((UnsupportedError, ValueError)):
        await hub(server).async_open_live(DOORBELL.device_sn, preset=1)


def rtc_tasks() -> list[asyncio.Task[Any]]:
    """The running tasks of the library's RTC modules."""
    return [
        t
        for t in asyncio.all_tasks()
        if "/eufy_home_security/rtc/"
        in getattr(getattr(t.get_coro(), "cr_code", None), "co_filename", "")
    ]


async def test_closing_the_station_ends_its_live_calls_and_their_signaling(
    server: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    threads = {t.name for t in threading.enumerate()}
    station = hub(server)
    opener = station._rtc_live
    assert opener is not None
    async with asyncio.timeout(10):
        stream = await station.async_open_live(DOORBELL.device_sn)
        await anext(stream)
        client = opener._client
        assert client is not None
        assert client.logged_in
        assert rtc_tasks()  # the stream's reader, the signaling client's tasks
        close = client.close

        async def slow_close() -> None:
            await asyncio.sleep(0.05)
            await close()

        monkeypatch.setattr(client, "close", slow_close)
        await opener.close()
        assert rtc_tasks() == []  # nothing left the moment the close returns
        assert (client._main, client._private) == (None, {})
        await station.async_close()
    assert stream.closed
    assert [t for t, _, _ in device.commands] == [1350]  # closed by the client: no live stop
    assert call_ended(server)
    assert opener._client is None
    assert rtc_tasks() == []
    assert {t.name for t in threading.enumerate()} == threads
    logins = len(server.of_type(MessageType.LOGIN))
    assert logins
    with pytest.raises(CommunicationError):
        await station.async_open_live(DOORBELL.device_sn)
    await station.async_close()  # idempotent
    assert len(server.of_type(MessageType.LOGIN)) == logins  # no login after the close


async def test_closing_the_station_during_an_open_ends_the_open(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    device.answer_open = False
    station = hub(server)
    async with asyncio.timeout(10):
        opening = asyncio.ensure_future(station.async_open_live(DOORBELL.device_sn))
        await device.opened.wait()
        await station.async_close()
        with pytest.raises(CommunicationError):
            await opening
    assert call_ended(server)
    assert rtc_tasks() == []


async def test_a_cancelled_open_leaves_nothing_running(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    device.answer_open = False
    station = hub(server)
    async with asyncio.timeout(10):
        opening = asyncio.ensure_future(station.async_open_live(DOORBELL.device_sn))
        await device.opened.wait()
        opening.cancel()
        async with asyncio.timeout(1):  # the open under way is cancelled, not waited out
            with pytest.raises(asyncio.CancelledError):
                await opening
        while not call_ended(server):
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)  # the released signaling client closes in the background
    assert rtc_tasks() == []
    assert station._rtc_live is not None
    assert station._rtc_live._client is None


SECOND = "127.0.0.2"


async def test_a_live_call_without_a_100_moves_to_the_next_server(
    server: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The live CALL takes the signaling-server failover of the data call: its server
    sends no 100, so the client hangs it up there, logs in on the backup the DISCOVER
    answer named and places the CALL again."""
    monkeypatch.setattr(servers_mod, "NOREPLY_WAITS", (0.2, 0.3, 0.4))
    monkeypatch.setattr(servers_mod, "CALL_WINDOW", 0.4)
    monkeypatch.setattr(servers_mod, "ALIVE_WINDOW", 0.1)
    monkeypatch.setattr(servers_mod, "SWITCH_GAP", 0.1)
    server.kind_replies = {6: "silent"}
    second = await FakeRtcServer(device_info=DEVICE_INFO, live_device=device).start(
        SECOND, server.port, server.tcp_port
    )
    server.saddrs = [SECOND]
    try:
        station = hub(server, media=second)
        async with asyncio.timeout(10):
            stream = await station.async_open_live(DOORBELL.device_sn)
            async with stream:
                frame = await anext(stream)
            assert station._rtc_live is not None
            assert station._rtc_live._streams == {}  # a closed stream is let go
            await station.async_close()
        assert frame.is_keyframe
        calls = [
            [r for r in s.of_type(MessageType.CALL) if not r.header.is_response]
            for s in (server, second)
        ]
        assert [len(c) for c in calls] == [1, 1]
        assert call_ended(server)  # the abandoned call, on its own server
        assert second.of_type(MessageType.LOGIN)
        assert station._rtc_live is not None
        pool = station._rtc_live._failover.servers
        assert (len(pool), pool.failed, pool.tried) == (2, 1, 2)
        assert pool.rounds == 0  # the second server's 100 starts the waits over
    finally:
        await second.close()
    assert second.of_type(MessageType.HANGUP) == []
    assert second.refused == []


async def test_an_open_that_completes_as_the_opener_closes_returns_no_stream(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An open whose live view came up just as the opener closed closes that view and
    raises, rather than return it."""
    opener = RtcLiveOpener(rtc_config(), identity, ice_factory=lambda: None)  # type: ignore[arg-type,return-value]
    closed: list[bool] = []
    closing: list[asyncio.Future[None]] = []

    class View:
        async def aclose(self) -> None:
            closed.append(True)

    async def open_now(*_: Any) -> Any:
        closing.append(asyncio.ensure_future(opener.close()))  # runs before the caller resumes
        return View()

    monkeypatch.setattr(opener, "_open", open_now)
    with pytest.raises(CommunicationError):
        await opener.open(channel=3, open_command=lambda _: None, stop_command=None, encrypted=True)  # type: ignore[arg-type,return-value]
    assert closed == [True]
    await asyncio.gather(*closing)


async def test_each_live_open_names_the_stations_next_message_id(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    station = hub(server)
    async with asyncio.timeout(10):
        for _ in range(2):
            stream = await station.async_open_live(DOORBELL.device_sn)
            await stream.aclose()
        await station.async_close()
    opens = [json.loads(body) for kind, _, body in device.commands if kind == 1350]
    assert [o["payload"]["msg_id"] for o in opens] == [1, 2]


def test_a_live_call_gives_no_live_image(server: FakeRtcServer) -> None:
    station = hub(server)
    assert station.live_support(DOORBELL.device_sn).support is Support.DECLARED
    assert ImageSource.LIVE not in station.image_sources(DOORBELL.device_sn)


async def test_the_asked_lens_view_reaches_the_live_calls_open(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    """``lens_view`` picks the open's layout on a live call as on P2P (here the moving
    lens, sensor 1), not always the main one."""
    station = hub(server)
    async with asyncio.timeout(10):
        stream = await station.async_open_live(DOORBELL.device_sn, lens_view=LensView.SUB)
        await stream.aclose()
        await station.async_close()
    (body,) = [body for kind, _, body in device.commands if kind == 1350]
    assert json.loads(body)["payload"]["chn_list"] == [
        {"cameraType": 0, "chn": 3, "index": 0, "sensor": 1}
    ]


_LENS_LIST = '[{"type":1,"id":0},{"type":1,"id":1}]'


@pytest.mark.parametrize(
    ("asked", "opened"),
    [
        # as on P2P: every listed lens stacked when no layout is asked
        (None, (LensView.STACKED, 5, [0, 1])),
        (LensView.MAIN, (LensView.MAIN, 1, [0])),
        (LensView.PIP, (LensView.PIP, 7, [0, 1])),
    ],
)
async def test_a_live_call_opens_a_camera_listing_lenses_as_the_live_page_does(
    server: FakeRtcServer,
    device: FakeLiveDevice,
    asked: LensView | None,
    opened: tuple[LensView, int, list[int]],
) -> None:
    """A camera that lists lenses opens on a live call in the layout the app's live page
    picks for every transport (:func:`~..devices.live_view.default_lens_view`), naming
    each lens the layout shows."""
    recorded, stitch, sensors = opened
    params = [{"param_type": 9240, "param_value": _LENS_LIST}]
    camera = dataclasses.replace(DOORBELL, raw={"params": params})
    station = hub(server, camera)
    async with asyncio.timeout(10):
        stream = await station.async_open_live(camera.device_sn, lens_view=asked)
        assert station._open_lens_view(3) is recorded
        await stream.aclose()
        await station.async_close()
    (body,) = [body for kind, _, body in device.commands if kind == 1350]
    payload = json.loads(body)["payload"]
    assert payload["stitch_mode"] == stitch
    assert [c["sensor"] for c in payload["chn_list"]] == sensors


async def test_a_live_call_reads_the_lens_list_the_station_reports(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    """A lens list only the station reports (the cloud's copy has none) opens every lens
    stacked on a live call too."""
    station = hub(server)
    station.session.apply_reported_params(3, {9240: _LENS_LIST})
    async with asyncio.timeout(10):
        stream = await station.async_open_live(DOORBELL.device_sn)
        assert station._open_lens_view(3) is LensView.STACKED
        await stream.aclose()
        await station.async_close()
    (body,) = [body for kind, _, body in device.commands if kind == 1350]
    payload = json.loads(body)["payload"]
    assert payload["stitch_mode"] == 5
    assert [c["sensor"] for c in payload["chn_list"]] == [0, 1]


@pytest.mark.parametrize(
    ("asked", "recorded"), [(None, LensView.MAIN), (LensView.SUB, LensView.SUB)]
)
async def test_a_live_call_records_the_layout_its_open_sent(
    server: FakeRtcServer, asked: LensView | None, recorded: LensView
) -> None:
    """The zoom's lens rule reads the layout of a live call's open (the main lens when
    none is asked) while the call runs, and nothing after it ends."""
    station, channel = hub(server), DOORBELL.channel
    assert channel is not None
    async with asyncio.timeout(10):
        stream = await station.async_open_live(DOORBELL.device_sn, lens_view=asked)
        assert station._open_lens_view(channel) is recorded
        await stream.aclose()
        assert station._open_lens_view(channel) is None
        await station.async_close()


async def test_live_calls_completing_out_of_order_record_the_layout_sent_last(
    server: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two live calls on one channel whose opens return in reverse order: the layout of
    the call opened last is the one in force."""
    station, channel = hub(server), DOORBELL.channel
    assert channel is not None
    assert station._rtc_live is not None
    entered = [asyncio.Event(), asyncio.Event()]
    release = [asyncio.Event(), asyncio.Event()]
    calls: list[int] = []

    async def held_open(**_kwargs: Any) -> Any:
        index = len(calls)
        calls.append(index)
        entered[index].set()
        await release[index].wait()
        return types.SimpleNamespace(closed=False)

    monkeypatch.setattr(station._rtc_live, "open", held_open)
    async with asyncio.timeout(10):
        first = asyncio.create_task(
            station.async_open_live(DOORBELL.device_sn, lens_view=LensView.SUB)
        )
        await entered[0].wait()
        second = asyncio.create_task(
            station.async_open_live(DOORBELL.device_sn, lens_view=LensView.MAIN)
        )
        await entered[1].wait()
        release[1].set()
        await second
        release[0].set()
        await first
        assert station._open_lens_view(channel) is LensView.MAIN
        await station.async_close()
