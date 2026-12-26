"""A camera the eufy app streams over WebRTC behind a P2P HomeBase 3: live support and the
live view from ``Station.async_open_live`` over the fake signaling server's live call."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import struct
import threading
import types
from collections.abc import AsyncIterator, Callable
from typing import Any

import pytest

from eufy_home_security import station as station_mod
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices import webrtc
from eufy_home_security.devices.conditions import Condition
from eufy_home_security.devices.live_open import LiveRoute
from eufy_home_security.devices.live_view import LensView
from eufy_home_security.devices.recipes import ConnectType
from eufy_home_security.devices.rtc_routes import RtcCommandRoute
from eufy_home_security.devices.support import Support
from eufy_home_security.exceptions import (
    CallRefusedError,
    CommandRejectedError,
    CommunicationError,
    DeviceTimeoutError,
    UnsupportedError,
)
from eufy_home_security.images import ImageSource
from eufy_home_security.p2p.media import VideoCodec
from eufy_home_security.p2p.session import CommandIdentity, StationSession
from eufy_home_security.p2p.session.media_stream import LiveStream
from eufy_home_security.rtc import live_call as live_call_mod
from eufy_home_security.rtc import servers as servers_mod
from eufy_home_security.rtc import session as session_mod
from eufy_home_security.rtc.client import ANSWER_TIMEOUT, DISCOVER_WAITS
from eufy_home_security.rtc.codec import MessageType
from eufy_home_security.rtc.data_call import open_data_call
from eufy_home_security.rtc.data_channel import FIRST_MESSAGE_TIMEOUT
from eufy_home_security.rtc.failover import RELOGIN_WAIT
from eufy_home_security.rtc.ice import AIOICE_GATHER_TIMEOUT
from eufy_home_security.rtc.live_call import STOP_TIMEOUT, RtcLiveOpener
from eufy_home_security.rtc.live_stream import FIRST_FRAME_TIMEOUT, RtcLiveStream
from eufy_home_security.rtc.media_call import open_media_call
from eufy_home_security.rtc.media_command import OPEN_TIMEOUT
from eufy_home_security.rtc.sdp import SdpInfo
from eufy_home_security.rtc.session import ICE_TIMEOUT
from eufy_home_security.rtc.signaling import login_retry_delays
from eufy_home_security.station import Station
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.rtc import FakeRtcServer, PipeIce, rtc_config
from eufy_home_security.testing.rtc_media import (
    KEYFRAME_EVERY,
    MEDIA_IV,
    MEDIA_KEY,
    VIDEO_SSRC,
    FakeLiveDevice,
    FakeRtcMediaSender,
    annex_b,
    keyframe,
)
from tests.loopback import needs_second_loopback
from tests.rtc.test_live_stream import Stops, pair, send
from tests.rtc.test_live_stream import stream as rtc_stream
from tests.rtc.test_session import _Largest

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
    content_key="s" * 16,
    content_iv="t" * 12,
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
    base: CloudDevice = HUB,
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
            heartbeat_interval=0,
        )
    )
    session = StationSession(SYNTHETIC.station_sn, credentials, host="127.0.0.1", port=9)
    device = dataclasses.replace(base, main_sw_version=firmware)
    return Station(device, session, sub_devices=list(children or (DOORBELL,)), rtc_live=opener)


@pytest.mark.parametrize(
    "child",
    [DOORBELL, dataclasses.replace(DOORBELL, device_sn="T8217P2000067890")],
    ids=["T8215", "T8217"],
)
async def test_a_camera_behind_a_homebase_3_streams_over_its_live_call(
    server: FakeRtcServer, device: FakeLiveDevice, child: CloudDevice
) -> None:
    station = hub(server, child)
    evidence = station.live_support(child.device_sn)
    assert evidence.support is Support.DECLARED
    assert "over WebRTC" in evidence.source
    assert "nvr open and bare stop" in evidence.source
    async with asyncio.timeout(10):
        stream = await station.async_open_live(child.device_sn)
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
    assert payload["view_mode"] == -1  # the player's default view mode
    assert "key" not in payload
    assert stop == struct.pack("<I", 3)
    assert device.refused == []


async def test_the_frames_of_a_station_that_is_its_own_camera_end_with_channel_0(
    server: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A station of the kind the command rule names so, with the camera taken as one behind a
    HomeBase 3 (no live call is opened to a camera on its own)."""
    monkeypatch.setattr(Station, "_connect_type_of", lambda *_: ConnectType.HB3)
    monkeypatch.setattr(Station, "app_uses_webrtc", lambda *_: True)
    device.solo = True
    base = dataclasses.replace(HUB, device_sn="T8223P2000012345")
    child = dataclasses.replace(DOORBELL, station_sn=base.device_sn)
    station = hub(server, child, base=base, firmware="3.4.0.8")
    async with asyncio.timeout(10):
        async with await station.async_open_live(DOORBELL.device_sn) as stream:
            frame = await anext(stream)
    assert frame.is_keyframe
    assert device.commands[0][:2] == (1350, 3)


async def test_the_stations_stats_carry_the_last_live_calls_receive_counts(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    """Counts only: no serial, DID, account id, key or SSRC in the record. A call whose
    open is refused after its connection came up is the newest one."""
    station = hub(server)
    assert hub(None).stats().rtc_live_call is None
    assert station.stats().rtc_live_call is None
    async with asyncio.timeout(10):
        async with await station.async_open_live(DOORBELL.device_sn) as stream:
            for _ in range(3):
                await anext(stream)
    record = station.stats().rtc_live_call
    assert record is not None
    assert record["channel"] == DOORBELL.channel
    assert record["frames"] >= 3
    assert record["groups"]["pt99 ssrc#2"]["nal_headers"] > 0
    text = json.dumps(record)
    secrets = (SYNTHETIC.station_sn, DOORBELL.device_sn, SYNTHETIC.did, SYNTHETIC.account_id)
    assert server.call_info is not None
    for value in (*secrets, server.call_info.content_key, str(VIDEO_SSRC)):
        assert value not in text
    device.open_code = -106
    with pytest.raises(CommandRejectedError):
        await station.async_open_live(DOORBELL.device_sn)
    refused = station.stats().rtc_live_call
    assert refused is not None
    assert refused["frames"] == 0


async def test_a_live_call_refused_before_its_connection_keeps_the_previous_record(
    server: FakeRtcServer,
) -> None:
    """A call refused before its media connection has no receive counts: the newest call
    whose connection came up stays the record, named by its camera's channel."""
    other = dataclasses.replace(DOORBELL, device_sn="T8217P2000067890", channel=5)
    station = hub(server, DOORBELL, other)
    async with asyncio.timeout(10):
        async with await station.async_open_live(DOORBELL.device_sn) as stream:
            for _ in range(3):
                await anext(stream)
        before = station.stats().rtc_live_call
        server.kind_replies = {6: "busy"}
        with pytest.raises(CallRefusedError):
            await station.async_open_live(other.device_sn)
    assert before is not None
    assert (before["channel"], before["frames"] >= 3) == (DOORBELL.channel, True)
    assert station.stats().rtc_live_call == before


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
    ],
    ids=["no-opener"],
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
    assert ImageSource.LIVE not in station.image_sources(child.device_sn)
    with pytest.raises(UnsupportedError):
        await station.async_camera_image(child.device_sn, ImageSource.LIVE)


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
    assert isinstance(opener, RtcLiveOpener)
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
    assert isinstance(station._rtc_live, RtcLiveOpener)
    assert station._rtc_live._client is None


SECOND = "127.0.0.2"


@needs_second_loopback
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
        SECOND, server.port
    )
    server.saddrs = [SECOND]
    try:
        station = hub(server, media=second)
        async with asyncio.timeout(10):
            stream = await station.async_open_live(DOORBELL.device_sn)
            async with stream:
                frame = await anext(stream)
            assert isinstance(station._rtc_live, RtcLiveOpener)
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
        assert isinstance(station._rtc_live, RtcLiveOpener)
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

    async def open_now(*_: Any, **__: Any) -> Any:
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
    assert [(o["msg_id"], o["payload"]["msg_id"]) for o in opens] == [(1, 1), (2, 2)]


def live_calls(server: FakeRtcServer) -> int:
    """The live CALLs ``server`` received."""
    return len([r for r in server.of_type(MessageType.CALL) if not r.header.is_response])


def device_keyframes(device: FakeLiveDevice) -> set[bytes]:
    """Every keyframe ``device`` sent so far, as a stream delivers it."""
    return {
        annex_b(keyframe(device.codec, seed=n))
        for n in range(0, device.frames_sent + 1, KEYFRAME_EVERY)
    }


async def test_a_live_image_comes_from_its_own_live_call_which_then_ends(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    station = hub(server)
    assert ImageSource.LIVE in station.image_sources(DOORBELL.device_sn)
    async with asyncio.timeout(10):
        image = await station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        await device.stopped.wait()
        while not call_ended(server):
            await asyncio.sleep(0.01)
        assert isinstance(station._rtc_live, RtcLiveOpener)
        assert station._rtc_live._streams == {}
        await station.async_close()
    assert (image.source, image.device_sn) == (ImageSource.LIVE, DOORBELL.device_sn)
    assert image.codec is VideoCodec.H264
    assert (image.width, image.height) == (None, None)
    assert image.data in device_keyframes(device)
    assert live_calls(server) == 1
    assert [t for t, _, _ in device.commands] == [1350, 1004]
    assert station._open_lens_view(3) is None
    assert station._rtc_image_calls == {}


async def test_a_live_image_after_the_live_view_closed_opens_its_own_call(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    station = hub(server)
    async with asyncio.timeout(10):
        view = await station.async_open_live(DOORBELL.device_sn)
        await anext(view)
        await view.aclose()
        image = await station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        await station.async_close()
    assert image.data in device_keyframes(device)
    assert live_calls(server) == 2
    assert [t for t, _, _ in device.commands] == [1350, 1004, 1350, 1004]


async def test_live_images_asked_together_share_one_live_call(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    station = hub(server)
    async with asyncio.timeout(10):
        images = await asyncio.gather(
            *(station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE) for _ in range(2))
        )
        await station.async_close()
    assert images[0] == images[1]
    assert live_calls(server) == 1
    assert [t for t, _, _ in device.commands] == [1350, 1004]


async def test_a_live_image_beside_an_open_live_view_takes_its_keyframe_on_that_call(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    station = hub(server)
    async with asyncio.timeout(10):
        view = await station.async_open_live(DOORBELL.device_sn)
        async with view:
            first = await anext(view)
            image = await station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
            assert not view.closed
            assert [t for t, _, _ in device.commands] == [1350]  # no open, no stop
            sent = device.frames_sent
            while device.frames_sent < sent + 2:
                await asyncio.sleep(0.01)
            later = [await anext(view) for _ in range(2)]
        await station.async_close()
    assert live_calls(server) == 1
    assert image.data in device_keyframes(device)
    assert image.data != first.data  # a keyframe that arrived after the image was asked
    assert (image.width, image.height) == (None, None)
    assert all(f.codec is VideoCodec.H264 for f in later)
    assert [t for t, _, _ in device.commands] == [1350, 1004]


def recorded_view(station: Station, ice: PipeIce) -> RtcLiveStream:
    """A live view on channel 3 of ``station`` over ``ice``, recorded as if opened there."""
    view = rtc_stream(ice, Stops())
    station._record_view(3, next(station._open_order), view, LensView.MAIN)
    return view


async def test_a_live_image_taps_the_newest_open_live_view(server: FakeRtcServer) -> None:
    station = hub(server)
    (old_ice, old_peer), (new_ice, new_peer) = pair(), pair()
    older, newer = recorded_view(station, old_ice), recorded_view(station, new_ice)
    async with asyncio.timeout(5):
        asking = asyncio.ensure_future(
            station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        )
        while not (older._taps or newer._taps):
            await asyncio.sleep(0.01)
        for seed, peer in ((1, old_peer), (2, new_peer)):
            tx = FakeRtcMediaSender(VideoCodec.H264)
            await send(peer, tx.access_unit(keyframe(VideoCodec.H264, seed=seed), 0))
        image = await asking
        for view in (older, newer):
            await view.aclose()
        await station.async_close()
    assert image.data == annex_b(keyframe(VideoCodec.H264, seed=2))
    assert live_calls(server) == 0


@pytest.mark.parametrize("lost", [False, True], ids=["closed", "lost"])
async def test_a_live_view_ending_before_its_keyframe_leaves_the_image_to_its_own_call(
    server: FakeRtcServer, device: FakeLiveDevice, lost: bool
) -> None:
    station = hub(server)
    ice, _peer = pair()
    view = recorded_view(station, ice)
    async with asyncio.timeout(10):
        asking = asyncio.ensure_future(
            station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        )
        while not view._taps:
            await asyncio.sleep(0.01)
        if lost:  # the station hung up the view's call: the image still places its own
            view._fail(CommunicationError("the live call ended"))
        await view.aclose()
        image = await asking
        await station.async_close()
    assert image.data in device_keyframes(device)
    assert live_calls(server) == 1
    assert [t for t, _, _ in device.commands] == [1350, 1004]


@pytest.mark.parametrize("firmware", ["3.7.0.0", "4.2.0.0"])
async def test_a_p2p_routed_camera_takes_its_live_image_over_p2p_beside_a_live_call_opener(
    server: FakeRtcServer, firmware: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server, firmware=firmware)
    opened: list[int] = []

    class OverP2PError(Exception):
        pass

    async def session_live(channel: int, **_: Any) -> Any:
        opened.append(channel)
        raise OverP2PError

    monkeypatch.setattr(station, "_session_live", session_live)
    assert ImageSource.LIVE in station.image_sources(DOORBELL.device_sn)
    with pytest.raises(OverP2PError):
        await station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
    assert opened == [3]
    assert live_calls(server) == 0


def hold_first_open(
    station: Station, monkeypatch: pytest.MonkeyPatch, *, fail: Exception | None = None
) -> tuple[asyncio.Event, asyncio.Event, list[int]]:
    """Hold ``station``'s first live-call open until the returned release event is set,
    then open it (or raise ``fail``). Returns that event, the event set once the open is
    held, and the channel of every open asked so far."""
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    real_open = opener.open
    entered, release = asyncio.Event(), asyncio.Event()
    opens: list[int] = []

    async def held_open(**kwargs: Any) -> Any:
        opens.append(kwargs["channel"])
        if len(opens) == 1:
            entered.set()
            await release.wait()
            if fail is not None:
                raise fail
        return await real_open(**kwargs)

    monkeypatch.setattr(opener, "open", held_open)
    return release, entered, opens


async def test_a_live_image_asked_while_a_live_view_opens_takes_that_views_call(
    server: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server)
    release, entered, opens = hold_first_open(station, monkeypatch)
    async with asyncio.timeout(10):
        opening = asyncio.ensure_future(station.async_open_live(DOORBELL.device_sn))
        await entered.wait()
        asking = asyncio.ensure_future(
            station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        )
        await asyncio.sleep(0.05)
        assert opens == [3]  # no second call while the view's call opens
        release.set()
        view = await opening
        async with view:
            image = await asking
            assert not view.closed
        await station.async_close()
    assert image.data in device_keyframes(device)
    assert live_calls(server) == 1
    assert [t for t, _, _ in device.commands] == [1350, 1004]


async def test_a_live_image_waiting_on_a_live_view_that_fails_to_open_takes_its_own_call(
    server: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server)
    release, entered, opens = hold_first_open(
        station, monkeypatch, fail=CommunicationError("no call")
    )
    async with asyncio.timeout(10):
        opening = asyncio.ensure_future(station.async_open_live(DOORBELL.device_sn))
        await entered.wait()
        asking = asyncio.ensure_future(
            station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        )
        await asyncio.sleep(0.05)
        assert opens == [3]
        release.set()
        with pytest.raises(CommunicationError):
            await opening
        image = await asking
        await station.async_close()
    assert image.data in device_keyframes(device)
    assert opens == [3, 3]
    assert [t for t, _, _ in device.commands] == [1350, 1004]
    assert station._rtc_view_opens == {}


async def test_a_live_view_opened_while_a_live_images_own_call_runs_opens_after_it_ends(
    server: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server)
    release, entered, opens = hold_first_open(station, monkeypatch)
    async with asyncio.timeout(10):
        asking = asyncio.ensure_future(
            station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        )
        await entered.wait()
        opening = asyncio.ensure_future(station.async_open_live(DOORBELL.device_sn))
        await asyncio.sleep(0.05)
        assert opens == [3]  # the view waits for the image's call
        release.set()
        image = await asking
        view = await opening
        async with view:
            await anext(view)
        await station.async_close()
    assert image.data in {annex_b(keyframe(VideoCodec.H264, seed=n)) for n in range(251)}
    assert live_calls(server) == 2
    assert [t for t, _, _ in device.commands] == [1350, 1004, 1350, 1004]


async def test_a_live_view_cancelled_while_it_waits_out_a_live_images_call_is_forgotten(
    server: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server)
    release, entered, opens = hold_first_open(station, monkeypatch)
    async with asyncio.timeout(10):
        asking = asyncio.ensure_future(
            station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        )
        await entered.wait()
        opening = asyncio.ensure_future(station.async_open_live(DOORBELL.device_sn))
        while not station._rtc_view_opens:
            await asyncio.sleep(0.01)
        opening.cancel()
        with pytest.raises(asyncio.CancelledError):
            await opening
        assert station._rtc_view_opens == {}
        release.set()
        await asking
    async with asyncio.timeout(5):  # a later image waits on no view
        image = await station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
    await station.async_close()
    assert image.data in device_keyframes(device)
    assert opens == [3, 3]
    assert [t for t, _, _ in device.commands] == [1350, 1004, 1350, 1004]


@pytest.mark.parametrize(
    "error",
    [
        lambda: CallRefusedError("refused", code=480),
        lambda: CommunicationError("no call"),
    ],
    ids=["refused", "communication"],
)
async def test_a_live_images_own_call_failing_lets_the_waiting_live_view_open(
    server: FakeRtcServer,
    device: FakeLiveDevice,
    monkeypatch: pytest.MonkeyPatch,
    error: Callable[[], CommunicationError],
) -> None:
    station = hub(server)
    failure = error()
    release, entered, opens = hold_first_open(station, monkeypatch, fail=failure)
    async with asyncio.timeout(10):
        asking = asyncio.ensure_future(
            station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        )
        await entered.wait()
        opening = asyncio.ensure_future(station.async_open_live(DOORBELL.device_sn))
        await asyncio.sleep(0.05)
        assert opens == [3]
        release.set()
        with pytest.raises(type(failure)):
            await asking
        assert station._rtc_image_calls == {}
        async with asyncio.timeout(5):
            view = await opening
        async with view:
            await anext(view)
        await station.async_close()
    assert opens == [3, 3]
    assert [t for t, _, _ in device.commands] == [1350, 1004]


async def test_a_live_view_waits_out_a_live_images_call_for_a_bounded_time(
    server: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server)
    monkeypatch.setattr(station_mod, "RTC_IMAGE_CALL_WAIT", 0.1)
    _release, entered, opens = hold_first_open(station, monkeypatch)
    async with asyncio.timeout(5):
        asking = asyncio.ensure_future(
            station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        )
        await entered.wait()
        with pytest.raises(DeviceTimeoutError, match="live image's call") as raised:
            await station.async_open_live(DOORBELL.device_sn)
        assert raised.value.device_sn == DOORBELL.device_sn
        assert station._rtc_view_opens == {}
        asking.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asking
        await station.async_close()
    assert opens == [3]


async def test_a_live_views_own_open_after_waiting_out_a_live_images_call_is_not_bounded(
    server: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server)
    monkeypatch.setattr(station_mod, "RTC_IMAGE_CALL_WAIT", 0.5)
    monkeypatch.setattr(station_mod, "FRESH_KEYFRAME_WINDOW", 0.01)
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    real_open = opener.open
    loop = asyncio.get_running_loop()
    image_entered, image_release = asyncio.Event(), asyncio.Event()
    view_entered, view_release = asyncio.Event(), asyncio.Event()
    opens: list[int] = []

    async def held_open(**kwargs: Any) -> Any:
        opens.append(kwargs["channel"])
        entered, release = (
            (image_entered, image_release) if len(opens) == 1 else (view_entered, view_release)
        )
        entered.set()
        await release.wait()
        return await real_open(**kwargs)

    monkeypatch.setattr(opener, "open", held_open)
    async with asyncio.timeout(5):
        asking = asyncio.ensure_future(
            station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        )
        await image_entered.wait()
        asked_at = loop.time()
        opening = asyncio.ensure_future(station.async_open_live(DOORBELL.device_sn))
        await asyncio.sleep(0.05)
        image_release.set()
        await asking
        await view_entered.wait()
        await asyncio.sleep(asked_at + 0.7 - loop.time())  # the view's open outlasts the bound
        view_release.set()
        view = await opening
        async with view:
            await anext(view)
        await station.async_close()
    assert opens == [3, 3]
    assert [t for t, _, _ in device.commands] == [1350, 1004, 1350, 1004]


def call_steps() -> tuple[float, float]:
    """The bounds of a live call's steps up to its open's answer, and the frame steps after:
    a slow but working sign-in or the re-login after a 480 (an open takes one of the two),
    the station's data call and the live call (each: answer, candidate gather, ICE; the
    data call's first message), the open; then the first frame and the fresh-keyframe window."""
    first_login_wait = login_retry_delays(_Largest())[0]  # type: ignore[arg-type]
    sign_in = sum(DISCOVER_WAITS) + 2 * first_login_wait
    data_call = (
        session_mod.ANSWER_TIMEOUT + AIOICE_GATHER_TIMEOUT + ICE_TIMEOUT + FIRST_MESSAGE_TIMEOUT
    )
    live_call = ANSWER_TIMEOUT + AIOICE_GATHER_TIMEOUT + ICE_TIMEOUT
    opened = max(sign_in, 2 * RELOGIN_WAIT) + data_call + live_call + OPEN_TIMEOUT
    return opened, FIRST_FRAME_TIMEOUT + station_mod.FRESH_KEYFRAME_WINDOW


def test_a_live_images_call_bound_covers_its_steps() -> None:
    opened, frames = call_steps()
    assert 0 < station_mod.RTC_IMAGE_CALL_TIMEOUT - (opened + frames) <= 15


def test_a_live_view_waits_longer_than_a_live_images_call_can_run() -> None:
    call = station_mod.RTC_IMAGE_CALL_TIMEOUT + STOP_TIMEOUT
    assert 0 < station_mod.RTC_IMAGE_CALL_WAIT - call <= 20


def test_one_live_image_is_bounded_by_one_of_each_of_its_steps() -> None:
    """A view still opening, a keyframe tap on it and the image's own call with its stop."""
    opened, _frames = call_steps()
    steps = opened + FIRST_FRAME_TIMEOUT + station_mod.RTC_IMAGE_CALL_TIMEOUT + STOP_TIMEOUT
    assert 0 < station_mod.RTC_LIVE_IMAGE_TIMEOUT - steps <= 10


async def test_a_live_images_own_call_ends_at_its_bound_and_the_waiting_view_opens(
    server: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server)
    monkeypatch.setattr(station_mod, "RTC_IMAGE_CALL_TIMEOUT", 0.3)
    _release, entered, opens = hold_first_open(station, monkeypatch)
    async with asyncio.timeout(5):
        asking = asyncio.ensure_future(
            station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        )
        await entered.wait()
        opening = asyncio.ensure_future(station.async_open_live(DOORBELL.device_sn))
        with pytest.raises(DeviceTimeoutError, match="call on channel 3 took more") as raised:
            await asking
        assert raised.value.device_sn == DOORBELL.device_sn
        assert station._rtc_image_calls == {}
        view = await opening
        async with view:
            await anext(view)
        await station.async_close()
    assert opens == [3, 3]
    assert [t for t, _, _ in device.commands] == [1350, 1004]


async def test_a_live_images_own_call_without_a_keyframe_ends_at_its_bound_with_its_stop(
    server: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server)
    monkeypatch.setattr(station_mod, "RTC_IMAGE_CALL_TIMEOUT", 0.5)
    hold = asyncio.Event()

    async def no_keyframe(_stream: Any) -> Any:
        await hold.wait()

    monkeypatch.setattr(station_mod, "_fresh_keyframe_frame", no_keyframe)
    async with asyncio.timeout(5):
        with pytest.raises(DeviceTimeoutError, match=r"took more than 0\.5s"):
            await station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        await device.stopped.wait()
        await station.async_close()
    assert [t for t, _, _ in device.commands] == [1350, 1004]
    assert station._rtc_image_calls == {}


async def test_a_timeout_of_a_live_images_own_step_keeps_its_own_error(
    server: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server)

    async def no_keyframe(_stream: Any) -> Any:
        raise DeviceTimeoutError("the stream ended before a keyframe arrived")

    monkeypatch.setattr(station_mod, "_fresh_keyframe_frame", no_keyframe)
    async with asyncio.timeout(5):
        with pytest.raises(DeviceTimeoutError, match="ended before a keyframe"):
            await station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        await station.async_close()
    assert [t for t, _, _ in device.commands] == [1350, 1004]


async def test_a_live_image_waiting_on_a_view_that_never_opens_ends_at_its_bound(
    server: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server)
    monkeypatch.setattr(station_mod, "RTC_LIVE_IMAGE_TIMEOUT", STOP_TIMEOUT + 0.3)
    _release, entered, opens = hold_first_open(station, monkeypatch)
    async with asyncio.timeout(5):
        opening = asyncio.ensure_future(station.async_open_live(DOORBELL.device_sn))
        await entered.wait()
        with pytest.raises(DeviceTimeoutError, match="no live image on channel 3") as raised:
            await station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        assert raised.value.device_sn == DOORBELL.device_sn
        opening.cancel()
        with pytest.raises(asyncio.CancelledError):
            await opening
        await station.async_close()
    assert opens == [3]  # no call of its own beside the opening view


async def test_views_ending_before_their_keyframe_end_the_live_image_at_its_bound(
    server: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server)
    monkeypatch.setattr(station_mod, "RTC_LIVE_IMAGE_TIMEOUT", STOP_TIMEOUT + 0.5)
    ended = 0

    async def churn() -> None:  # each view ends before its keyframe, a newer one follows
        nonlocal ended
        pairs = [pair()]
        view = recorded_view(station, pairs[-1][0])
        while True:
            while not view._taps:
                await asyncio.sleep(0.01)
            pairs.append(pair())
            newer = recorded_view(station, pairs[-1][0])
            await view.aclose()
            ended += 1
            view = newer

    async with asyncio.timeout(5):
        views = asyncio.ensure_future(churn())
        with pytest.raises(DeviceTimeoutError, match="no live image on channel 3"):
            await station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        views.cancel()
        with pytest.raises(asyncio.CancelledError):
            await views
        await station.async_close()
    assert ended > 1
    assert live_calls(server) == 0


async def test_the_live_images_bound_cuts_its_own_call_when_it_comes_first(
    server: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server)
    monkeypatch.setattr(station_mod, "RTC_LIVE_IMAGE_TIMEOUT", STOP_TIMEOUT + 0.3)
    _release, entered, _opens = hold_first_open(station, monkeypatch)
    async with asyncio.timeout(5):
        with pytest.raises(DeviceTimeoutError, match="no live image on channel 3"):
            await station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        assert entered.is_set()
        await station.async_close()
    assert station._rtc_image_calls == {}


async def test_a_live_snapshot_of_a_webrtc_camera_comes_from_its_live_call(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    station = hub(server)
    async with asyncio.timeout(10):
        data = await station.async_snapshot(DOORBELL.device_sn)
        await device.stopped.wait()
        await station.async_close()
    assert data in device_keyframes(device)
    assert live_calls(server) == 1
    assert [t for t, _, _ in device.commands] == [1350, 1004]


async def test_a_live_snapshot_beside_an_open_view_takes_its_keyframe_on_that_call(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    station = hub(server)
    async with asyncio.timeout(10):
        view = await station.async_open_live(DOORBELL.device_sn)
        async with view:
            await anext(view)
            data = await station.async_snapshot(channel=3)
            assert not view.closed
        await station.async_close()
    assert data in device_keyframes(device)
    assert live_calls(server) == 1


async def test_a_recording_snapshot_of_a_webrtc_camera_stays_its_trigger_frame(
    server: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server)
    asked: list[tuple[str, int]] = []

    async def trigger_frame(path: str, channel: int, **_kwargs: Any) -> bytes:
        asked.append((path, channel))
        return b"trigger"

    monkeypatch.setattr(station.session, "async_trigger_frame", trigger_frame)
    async with asyncio.timeout(5):
        data = await station.async_snapshot(DOORBELL.device_sn, recording="/media/a.zxvideo")
        await station.async_close()
    assert data == b"trigger"
    assert asked == [("/media/a.zxvideo", 3)]
    assert live_calls(server) == 0


async def test_a_live_snapshot_and_a_live_image_asked_together_share_one_call(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    station = hub(server)
    async with asyncio.timeout(10):
        image, data = await asyncio.gather(
            station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE),
            station.async_snapshot(DOORBELL.device_sn),
        )
        await device.stopped.wait()
        await station.async_close()
    assert data == image.data
    assert live_calls(server) == 1
    assert station._rtc_image_calls == {}


def test_the_live_route_names_the_live_call_p2p_or_none(server: FakeRtcServer) -> None:
    assert hub(server).live_route(DOORBELL.device_sn) is LiveRoute.RTC_CALL
    assert hub(None).live_route(DOORBELL.device_sn) is LiveRoute.NONE  # no live call
    assert hub(server, firmware="3.7.0.0").live_route(DOORBELL.device_sn) is LiveRoute.P2P
    assert hub(server).live_route("T8215P2000000000") is LiveRoute.NONE  # not paired here


def test_the_live_route_is_none_on_a_link_without_media(
    server: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server, firmware="3.7.0.0")
    monkeypatch.setattr(StationSession, "carries_media", property(lambda _self: False))
    assert station.live_route(DOORBELL.device_sn) is LiveRoute.NONE
    assert ImageSource.LIVE not in station.image_sources(DOORBELL.device_sn)


async def test_a_live_image_takes_an_open_live_view_while_another_view_still_opens(
    server: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    station = hub(server)
    ice, peer = pair()
    view = recorded_view(station, ice)
    _release, entered, opens = hold_first_open(station, monkeypatch)
    async with asyncio.timeout(5):
        opening = asyncio.ensure_future(station.async_open_live(DOORBELL.device_sn))
        await entered.wait()
        asking = asyncio.ensure_future(
            station.async_camera_image(DOORBELL.device_sn, ImageSource.LIVE)
        )
        async with asyncio.timeout(2):  # at once: not after the held open
            while not view._taps:
                await asyncio.sleep(0.01)
        tx = FakeRtcMediaSender(VideoCodec.H264)
        await send(peer, tx.access_unit(keyframe(VideoCodec.H264, seed=5), 0))
        image = await asking
        assert not opening.done()
        opening.cancel()
        with pytest.raises(asyncio.CancelledError):
            await opening
        await view.aclose()
        await station.async_close()
    assert image.data == annex_b(keyframe(VideoCodec.H264, seed=5))
    assert opens == [3]
    assert live_calls(server) == 0


@pytest.mark.parametrize(
    ("serial", "camera_type"),
    [(DOORBELL.device_sn, 0), ("T8174P2000067890", 1)],
    ids=["T8215", "T8174"],
)
async def test_the_asked_lens_view_reaches_the_live_calls_open(
    server: FakeRtcServer, device: FakeLiveDevice, serial: str, camera_type: int
) -> None:
    """``lens_view`` picks the open's layout on a live call as on P2P (here the moving
    lens, sensor 1), not always the main one; the T8174's names that lens in
    ``camera_type``."""
    camera = dataclasses.replace(DOORBELL, device_sn=serial)
    station = hub(server, camera)
    async with asyncio.timeout(10):
        stream = await station.async_open_live(serial, lens_view=LensView.SUB)
        await stream.aclose()
        await station.async_close()
    sent = [json.loads(body) for kind, _, body in device.commands if kind == 1350]
    (payload,) = [command["payload"] for command in sent if command["cmd"] == 1003]
    assert payload["chn_list"] == [{"cameraType": 0, "chn": 3, "index": 0, "sensor": 1}]
    assert payload["camera_type"] == camera_type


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


class _CommandOpener:
    """A live-call opener that keeps the open it is handed and returns an open stream."""

    def __init__(self) -> None:
        self.opens: list[bytes] = []

    async def account_id(self) -> str:
        return SYNTHETIC.account_id

    async def open(self, *, open_command: Any, **_: Any) -> Any:
        self.opens.append(open_command(1).body)
        return types.SimpleNamespace(closed=False)


async def _multi_live_open(asked: LensView | None) -> dict[str, Any]:
    """The live-call open payload of a T8172 at firmware 0.0.6.0 behind a T8040 (at the
    HomeBase 3 test firmware) for the layout ``asked``."""
    homebase4 = dataclasses.replace(HUB, device_sn="T8040P2000012345")
    params = [{"param_type": 9240, "param_value": _LENS_LIST}]
    camera = dataclasses.replace(
        DOORBELL,
        device_sn="T8172P2000067890",
        station_sn=homebase4.device_sn,
        main_sw_version="0.0.6.0",
        raw={"params": params},
    )

    async def credentials(**_: Any) -> Any:
        raise AssertionError("the P2P session is not used")

    opener: Any = _CommandOpener()
    session = StationSession(homebase4.device_sn, credentials, host="127.0.0.1", port=9)
    station = Station(homebase4, session, sub_devices=[camera], rtc_live=opener)
    async with asyncio.timeout(5):
        await station.async_open_live(camera.device_sn, lens_view=asked)
    (body,) = opener.opens
    payload: dict[str, Any] = json.loads(body)["payload"]
    return payload


@pytest.mark.parametrize(
    ("asked", "view_mode"), [(None, 12), (LensView.MAIN, 0)], ids=["stacked", "main"]
)
async def test_a_multi_live_camera_opens_its_layout_as_one_lens_named_by_its_view_mode(
    asked: LensView | None, view_mode: int
) -> None:
    """A T8172 behind a T8040 (its multi-live flag reads true there from firmware 0.0.6.0)
    opens on a live call with ``stitch_mode`` 1 and the layout's ``view_mode``, its lens
    list kept."""
    payload = await _multi_live_open(asked)
    sensors = [c["sensor"] for c in payload["chn_list"]]
    assert (payload["stitch_mode"], payload["view_mode"]) == (1, view_mode)
    assert sensors == ([0, 1] if asked is None else [0])


@pytest.mark.parametrize(("bound", "multi"), [("3.8.7.4", True), ("3.8.7.5", False)])
async def test_the_multi_live_flag_reads_the_stations_own_entry(
    monkeypatch: pytest.MonkeyPatch, bound: str, multi: bool
) -> None:
    """The flag's conditions read the station's firmware from the station's own entry."""
    station_firmware = (Condition(kind="parent_version", qualifier=">=", value=bound),)
    flag = webrtc._Property(webrtc.MULTI_LIVE_PROPERTY, "true", (station_firmware,), ())
    monkeypatch.setattr(webrtc, "_PROPERTIES", {**webrtc._PROPERTIES, "T8172": (flag,)})
    payload = await _multi_live_open(None)
    expected = (1, 12) if multi else (5, None)  # a T8172's player adds no view mode
    assert (payload["stitch_mode"], payload.get("view_mode")) == expected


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
    assert isinstance(station._rtc_live, RtcLiveOpener)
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


# ── T8223/T8224: the live call and the station's data call ───────────────────

DUAL = dataclasses.replace(DOORBELL, device_sn="T8223P2000067890")
M8025 = dataclasses.replace(HUB, device_sn="T8025P2000012345")
LIVE = RtcCommandRoute.LIVE_CALL
DATA = RtcCommandRoute.DATA_CALL


@pytest.fixture
async def both(device: FakeLiveDevice) -> AsyncIterator[FakeRtcServer]:
    """A station serving the live call and the data call with one device end."""
    fake = await FakeRtcServer(
        device_info=DEVICE_INFO, live_device=device, data_device=device
    ).start()
    yield fake
    await fake.close()
    assert fake.refused == []
    assert fake.of_type(MessageType.HANGUP) == []
    assert device.refused == []


async def test_behind_a_t8025_the_live_call_carries_the_commands_clear(
    server: FakeRtcServer, device: FakeLiveDevice
) -> None:
    """A T8025 seals no command: a T8215's open and stop ride its live call in clear."""
    device.sealed = False
    child = dataclasses.replace(DOORBELL, station_sn=M8025.device_sn)
    station = hub(server, child, firmware="4.0.8.0", base=M8025)
    async with asyncio.timeout(10):
        stream = await station.async_open_live(child.device_sn)
        async with stream:
            await anext(stream)
        await device.stopped.wait()
    assert device.taken == [(LIVE, 1003), (LIVE, 1004)]
    assert device.refused == []


@pytest.mark.parametrize(
    ("base", "firmware", "open_route", "sealed"),
    [(HUB, "3.8.7.4", LIVE, True), (M8025, "4.0.8.0", DATA, False)],
    ids=["homebase-3", "t8025"],
)
async def test_a_t8223_opens_and_stops_on_the_calls_the_station_rule_picks(
    both: FakeRtcServer,
    device: FakeLiveDevice,
    *,
    base: CloudDevice,
    firmware: str,
    open_route: RtcCommandRoute,
    sealed: bool,
) -> None:
    """A HomeBase 3 seals the commands, a T8025 sends them clear; the open names the
    signaling client's first stream number in header byte 0x0e."""
    device.routes = {1000: open_route, 1004: DATA}
    device.sealed = sealed
    station = hub(both, DUAL, firmware=firmware, base=base)
    evidence = station.live_support(DUAL.device_sn)
    assert evidence.support is Support.DECLARED
    assert "single_rtc open and bare stop" in evidence.source
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    async with asyncio.timeout(10):
        stream = await station.async_open_live(DUAL.device_sn)
        async with stream:
            frames = [await anext(stream) for _ in range(2)]
            assert opener._data is not None
            assert opener._data.usable
        await device.stopped.wait()
        while not call_ended(both) or rtc_tasks_but_signaling(opener):
            await asyncio.sleep(0.01)
    assert frames[0].is_keyframe
    assert sorted(both.call_kinds()) == [5, 6]
    assert both.call_kinds()[0] == 5  # the data call is up before the live call
    assert device.taken == [(open_route, 1000), (DATA, 1004)]
    assert device.data_calls == 1
    (open_type, open_channel, body), (stop_type, stop_channel, stop) = device.commands
    assert (open_type, open_channel, stop_type, stop_channel) == (1700, 3, 1004, 3)
    assert device.flags == [10, 0]
    sent = json.loads(body)
    assert sent["commandType"] == 1000
    data = sent["data"]
    assert (data["mChannel"], data["streamtype"], data["extValue"]) == (3, 2, 1000)
    assert data["account_id"] == SYNTHETIC.account_id
    assert "encryptkey" not in data
    assert stop == struct.pack("<I", 3)
    assert data_of(opener) is None  # hung up with the last stream that held it
    await station.async_close()
    assert await left_running(device) == []


@pytest.mark.parametrize(
    ("base", "firmware", "open_route", "sealed"),
    [(HUB, "3.8.7.4", LIVE, True), (M8025, "4.0.8.0", DATA, False)],
    ids=["homebase-3", "t8025"],
)
async def test_a_t8223_takes_the_answers_crypto_key_on_both_calls(
    device: FakeLiveDevice,
    *,
    base: CloudDevice,
    firmware: str,
    open_route: RtcCommandRoute,
    sealed: bool,
) -> None:
    """Both answers carry a ``crypto_key`` and ``crypto_iv`` other than the client's own
    and their ``sdp_info`` secrets, which the device does not use: the data call and the
    live call seal under the ``crypto_key``, the video opens under it and the
    ``crypto_iv``."""
    device.routes = {1000: open_route, 1004: DATA}
    device.sealed = sealed
    fake = await FakeRtcServer(
        device_info=DEVICE_INFO,
        echo_key=False,
        echo_iv=False,
        live_device=device,
        data_device=device,
        crypto_key=MEDIA_KEY.decode(),
        crypto_iv=MEDIA_IV.decode(),
    ).start()
    try:
        station = hub(fake, DUAL, firmware=firmware, base=base)
        async with asyncio.timeout(10):
            stream = await station.async_open_live(DUAL.device_sn)
            async with stream:
                frames = [await anext(stream) for _ in range(2)]
            await device.stopped.wait()
        await station.async_close()
    finally:
        await fake.close()
    assert frames[0].data == annex_b(keyframe(VideoCodec.H264, seed=0))
    assert sorted(fake.call_kinds()) == [5, 6]
    assert device.taken == [(open_route, 1000), (DATA, 1004)]
    assert (fake.refused, device.refused) == ([], [])


async def test_a_t8223_behind_a_t8025_takes_its_live_image_with_the_open_on_the_data_call(
    both: FakeRtcServer, device: FakeLiveDevice
) -> None:
    """A live image's own call takes the station rule's routes as a live view's does: the
    open and stop ride the data call, the keyframe comes from the live call."""
    device.routes = {1000: DATA, 1004: DATA}
    device.sealed = False
    station = hub(both, DUAL, firmware="4.0.8.0", base=M8025)
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    assert ImageSource.LIVE in station.image_sources(DUAL.device_sn)
    async with asyncio.timeout(10):
        image = await station.async_camera_image(DUAL.device_sn, ImageSource.LIVE)
        await device.stopped.wait()
        while not call_ended(both) or rtc_tasks_but_signaling(opener):
            await asyncio.sleep(0.01)
        assert data_of(opener) is None
        await station.async_close()
    assert image.data in device_keyframes(device)
    assert sorted(both.call_kinds()) == [5, 6]
    assert device.taken == [(DATA, 1000), (DATA, 1004)]
    assert device.flags == [10, 0]
    assert await left_running(device) == []


def still_usable(data: Any) -> bool:
    """Whether the data call ``data`` is usable, read afresh."""
    return bool(data.usable)


def data_of(opener: RtcLiveOpener) -> Any:
    """The opener's data call, read afresh (not narrowed by an earlier assert)."""
    return opener._data


async def left_running(device: FakeLiveDevice) -> list[asyncio.Task[Any]]:
    """The library's RTC tasks still running once the fake device end closed (its own
    data channels run the library's KCP)."""
    await device.close()
    return rtc_tasks()


def rtc_tasks_but_signaling(opener: RtcLiveOpener) -> bool:
    """Whether a close of the opener is still under way."""
    return bool(opener._closing)


async def test_the_data_call_is_shared_and_ends_with_the_last_stream(
    both: FakeRtcServer, device: FakeLiveDevice
) -> None:
    other = dataclasses.replace(DUAL, device_sn="T8224P2000067891", channel=4)
    station = hub(both, DUAL, other)
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    async with asyncio.timeout(10):
        first = await station.async_open_live(DUAL.device_sn)
        second = await station.async_open_live(other.device_sn)
        data = opener._data
        assert data is not None
        await first.aclose()
        assert opener._data is data
        assert data.usable
        await second.aclose()
        assert data_of(opener) is None
        await station.async_close()
    assert both.call_kinds().count(5) == 1
    assert [route for route, _ in device.taken] == [LIVE, LIVE, DATA, DATA]
    assert device.flags == [10, 11, 0, 0]  # one stream number per open on the client
    assert not still_usable(data)
    assert await left_running(device) == []


async def test_the_data_call_ends_with_its_last_stream_while_others_stay(
    both: FakeRtcServer, device: FakeLiveDevice
) -> None:
    """A stream that needs no data call keeps the client up; the data call still ends
    with the last stream that needs it."""
    doorbell = dataclasses.replace(DUAL, channel=4)
    station = hub(both, DOORBELL, doorbell)
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    async with asyncio.timeout(10):
        plain = await station.async_open_live(DOORBELL.device_sn)
        dual = await station.async_open_live(doorbell.device_sn)
        data = data_of(opener)
        assert data is not None
        await dual.aclose()
        assert data_of(opener) is None
        assert not still_usable(data)
        await plain.aclose()
        await station.async_close()
    assert await left_running(device) == []


async def test_a_stop_whose_data_call_ended_is_skipped_without_a_new_call(
    both: FakeRtcServer, device: FakeLiveDevice, caplog: pytest.LogCaptureFixture
) -> None:
    """The close never places the data call again: with the data call ended it sends
    no stop (a DEBUG line says so) and returns within the stop bound."""
    caplog.set_level(logging.DEBUG, logger=live_call_mod.__name__)
    station = hub(both, DUAL)
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    async with asyncio.timeout(10):
        stream = await station.async_open_live(DUAL.device_sn)
        data = opener._data
        assert data is not None
        await data.channel.close()  # the station's data channel goes away
        while data.usable:
            await asyncio.sleep(0.01)
        both.kind_replies = {5: "silent"}  # a data call placed now would wait out its CALL
    async with asyncio.timeout(live_call_mod.STOP_TIMEOUT):
        await stream.aclose()
    async with asyncio.timeout(10):
        await station.async_close()
    assert both.call_kinds().count(5) == 1
    assert device.taken == [(LIVE, 1000)]
    assert device.data_calls == 1
    skipped = [r for r in caplog.records if "not sent" in r.getMessage()]
    assert [(r.levelno, r.getMessage()) for r in skipped] == [
        (logging.DEBUG, "RTC live stop on channel 3 not sent: the data call is not up")
    ]
    assert await left_running(device) == []


async def test_an_open_whose_live_call_is_refused_takes_no_stream_number(
    both: FakeRtcServer, device: FakeLiveDevice
) -> None:
    """The stream number steps only when the open goes out: a refused live call leaves
    the next open the number it would have taken."""
    doorbell = dataclasses.replace(DUAL, channel=4)
    station = hub(both, DOORBELL, doorbell)
    async with asyncio.timeout(10):
        plain = await station.async_open_live(DOORBELL.device_sn)  # keeps the client up
        both.kind_replies = {6: "busy"}
        with pytest.raises(CallRefusedError):
            await station.async_open_live(doorbell.device_sn)
        both.kind_replies = {}
        dual = await station.async_open_live(doorbell.device_sn)
        await dual.aclose()
        await plain.aclose()
        await station.async_close()
    assert [sub for _, sub in device.taken] == [1003, 1000, 1004, 1004]
    assert device.flags == [0, 10, 0, 0]
    assert await left_running(device) == []


@pytest.mark.parametrize(
    ("base", "firmware", "marks", "open_route", "stop_route"),
    [
        (HUB, "3.8.7.4", (1, 0), LIVE, DATA),
        (HUB, "3.8.7.4", (0, 1), LIVE, LIVE),
        (M8025, "4.0.8.0", (1, 0), LIVE, DATA),
        (M8025, "4.0.8.0", (0, 1), DATA, LIVE),
    ],
    ids=["homebase-3-open", "homebase-3-stop", "t8025-open", "t8025-stop"],
)
async def test_the_open_and_the_stop_each_take_the_call_of_their_own_mark(
    both: FakeRtcServer,
    device: FakeLiveDevice,
    monkeypatch: pytest.MonkeyPatch,
    *,
    base: CloudDevice,
    firmware: str,
    marks: tuple[int, int],
    open_route: RtcCommandRoute,
    stop_route: RtcCommandRoute,
) -> None:
    """The station rule reads the open's mark for the open and the stop's for the stop
    (a HomeBase 3 at this firmware takes the 1700 open on the live call whatever its
    mark)."""
    monkeypatch.setattr(station_mod, "rtc_live_marks", lambda *_: marks)
    device.routes = {1000: open_route, 1004: stop_route}
    device.sealed = base is HUB
    station = hub(both, DUAL, firmware=firmware, base=base)
    async with asyncio.timeout(10):
        stream = await station.async_open_live(DUAL.device_sn)
        await stream.aclose()
        await device.stopped.wait()
        await station.async_close()
    assert device.taken == [(open_route, 1000), (stop_route, 1004)]
    assert await left_running(device) == []


@pytest.mark.parametrize(("script", "code"), [("busy", 486), ("unavailable", 480)])
async def test_a_refused_data_call_fails_the_open_before_any_live_call(
    both: FakeRtcServer, device: FakeLiveDevice, script: str, code: int
) -> None:
    both.kind_replies = {5: script}
    station = hub(both, DUAL)
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    async with asyncio.timeout(10):
        with pytest.raises(CallRefusedError) as caught:
            await station.async_open_live(DUAL.device_sn)
        assert caught.value.code == code
        assert opener._relogin is (code == 480)
        await station.async_close()
    assert 6 not in both.call_kinds()
    assert device.commands == []
    assert opener._data is None
    assert await left_running(device) == []


async def test_a_refused_open_hangs_the_data_call_up(
    both: FakeRtcServer, device: FakeLiveDevice
) -> None:
    device.open_code = -106
    station = hub(both, DUAL)
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    async with asyncio.timeout(10):
        with pytest.raises(CommandRejectedError):
            await station.async_open_live(DUAL.device_sn)
        assert opener._data is None
        await station.async_close()
    assert [sub for _, sub in device.taken] == [1000]  # no stop after a refused open
    assert await left_running(device) == []


async def test_a_refused_open_leaves_the_data_call_of_an_open_stream_up(
    both: FakeRtcServer, device: FakeLiveDevice
) -> None:
    """A refused open lets go of the data call once: the stream holding it keeps it, its
    stop goes out on it, and the next open takes the same data call."""
    other = dataclasses.replace(DUAL, device_sn="T8224P2000067891", channel=4)
    station = hub(both, DUAL, other)
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    async with asyncio.timeout(10):
        held = await station.async_open_live(DUAL.device_sn)
        data = data_of(opener)
        assert data is not None
        device.open_code = -106
        with pytest.raises(CommandRejectedError):
            await station.async_open_live(other.device_sn)
        device.open_code = 0
        assert data_of(opener) is data
        assert still_usable(data)
        third = await station.async_open_live(other.device_sn)
        assert data_of(opener) is data
        await held.aclose()
        await third.aclose()
        await station.async_close()
    assert both.call_kinds().count(5) == 1
    assert device.taken == [(LIVE, 1000)] * 3 + [(DATA, 1004)] * 2
    assert [channel for _, channel, _ in device.commands[3:]] == [3, 4]
    assert await left_running(device) == []


async def test_a_stream_left_on_a_lost_client_sends_no_stop_on_the_new_data_call(
    both: FakeRtcServer, device: FakeLiveDevice, caplog: pytest.LogCaptureFixture
) -> None:
    """After the signaling client is lost, an open logs in again and places its own data
    call; a stream left on the lost client then closes without its stop, which would end
    the same camera's live view on the new client."""
    caplog.set_level(logging.DEBUG, logger=live_call_mod.__name__)
    station = hub(both, DUAL)
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    async with asyncio.timeout(10):
        stale = await station.async_open_live(DUAL.device_sn)
        opener._signaling_lost(ConnectionError("dropped"))
        current = await station.async_open_live(DUAL.device_sn)
        assert both.call_kinds().count(5) == 2
        await stale.aclose()
        assert device.taken == [(LIVE, 1000), (LIVE, 1000)]
        sent = device.frames_sent
        async with asyncio.timeout(2):  # the camera keeps streaming
            while device.frames_sent < sent + 3:
                await anext(current)
        await current.aclose()
        await station.async_close()
    assert device.taken == [(LIVE, 1000), (LIVE, 1000), (DATA, 1004)]
    skipped = [r for r in caplog.records if "not sent" in r.getMessage()]
    assert [(r.levelno, r.getMessage()) for r in skipped] == [
        (logging.DEBUG, "RTC live stop on channel 3 not sent: the data call is not up")
    ]
    assert await left_running(device) == []


async def test_two_opens_together_behind_a_t8025_place_one_data_call(
    both: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = dataclasses.replace(DUAL, device_sn="T8224P2000067891", channel=4)
    device.routes = {1000: DATA, 1004: DATA}
    device.sealed = False
    station = hub(both, DUAL, other, firmware="4.0.8.0", base=M8025)
    one_at_a_time = asyncio.Lock()

    async def one_live_call(*args: Any, **kwargs: Any) -> Any:
        async with one_at_a_time:  # the fake server connects one call at a time
            return await open_media_call(*args, **kwargs)

    async def one_data_call(*args: Any, **kwargs: Any) -> Any:
        async with one_at_a_time:
            return await open_data_call(*args, **kwargs)

    monkeypatch.setattr(live_call_mod, "open_media_call", one_live_call)
    monkeypatch.setattr(live_call_mod, "open_data_call", one_data_call)
    async with asyncio.timeout(10):
        first, second = await asyncio.gather(
            station.async_open_live(DUAL.device_sn), station.async_open_live(other.device_sn)
        )
        assert both.call_kinds().count(5) == 1
        await first.aclose()
        await second.aclose()
        await station.async_close()
    assert device.taken == [(DATA, 1000)] * 2 + [(DATA, 1004)] * 2
    assert sorted(device.flags) == [0, 0, 10, 11]
    assert await left_running(device) == []


async def test_an_open_whose_data_call_cannot_be_placed_again_takes_no_stream_number(
    both: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Behind a T8025 the open rides the data call: when that call ends after the open
    placed it and placing it again is refused, the open fails and the client's next open
    still takes the first stream number."""
    device.routes = {1000: DATA}
    device.sealed = False
    plain = dataclasses.replace(DOORBELL, station_sn=M8025.device_sn, channel=4)
    station = hub(both, DUAL, plain, firmware="4.0.8.0", base=M8025)
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    ended: list[bool] = []

    async def data_call_ends_first(*args: Any, **kwargs: Any) -> Any:
        if not ended and data_of(opener) is not None:
            ended.append(True)
            data = data_of(opener)
            await data.channel.close()
            while still_usable(data):
                await asyncio.sleep(0.01)
            both.kind_replies = {5: "busy"}
        return await open_media_call(*args, **kwargs)

    monkeypatch.setattr(live_call_mod, "open_media_call", data_call_ends_first)
    async with asyncio.timeout(10):
        kept = await station.async_open_live(plain.device_sn)  # keeps the client up
        with pytest.raises(CallRefusedError):
            await station.async_open_live(DUAL.device_sn)
        both.kind_replies = {}
        stream = await station.async_open_live(DUAL.device_sn)
        await stream.aclose()
        await kept.aclose()
        await station.async_close()
    assert ended
    assert [sub for _, sub in device.taken] == [1003, 1000, 1004, 1004]
    assert device.flags == [0, 10, 0, 0]
    assert await left_running(device) == []


async def test_closing_the_station_hangs_the_data_call_up_without_the_stop(
    both: FakeRtcServer, device: FakeLiveDevice
) -> None:
    station = hub(both, DUAL)
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    async with asyncio.timeout(10):
        stream = await station.async_open_live(DUAL.device_sn)
        data = opener._data
        assert data is not None
        await station.async_close()
    assert stream.closed
    assert not data.usable
    assert [sub for _, sub in device.taken] == [1000]
    assert call_ended(both)
    assert await left_running(device) == []


async def test_a_strict_device_refuses_a_command_on_the_wrong_call(
    both: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    from eufy_home_security.rtc import live_call  # noqa: PLC0415

    defaults = live_call.start_live.__kwdefaults__
    assert defaults is not None
    monkeypatch.setitem(defaults, "open_timeout", 0.3)
    device.routes = {1000: DATA}  # the HomeBase 3 rule sends it on the live call
    station = hub(both, DUAL)
    async with asyncio.timeout(10):
        with pytest.raises(DeviceTimeoutError):
            await station.async_open_live(DUAL.device_sn)
        await station.async_close()
    assert device.refused == ["live command 1000 on the live_call, not the data_call"]
    device.refused.clear()
    assert await left_running(device) == []
