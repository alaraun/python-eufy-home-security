"""The live view behind a station the eufy app reaches only over WebRTC: its live call on the
login of the station's session, one at a time, and what ends which call."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import gc
import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from functools import partial
from typing import Any, cast

import pytest

from eufy_home_security import station as station_mod
from eufy_home_security.client import EufySecurity
from eufy_home_security.devices.live_open import LiveRoute
from eufy_home_security.devices.rtc_routes import RtcCommandRoute
from eufy_home_security.devices.support import Support
from eufy_home_security.events import ConnectionChanged, Event
from eufy_home_security.exceptions import (
    CallRefusedError,
    CommandRejectedError,
    CommunicationError,
    DeviceBusyError,
    DeviceTimeoutError,
    LiveCallBusyError,
    StationUnreachableError,
    UnsupportedError,
)
from eufy_home_security.images import ImageSource
from eufy_home_security.p2p.media import VideoCodec
from eufy_home_security.p2p.session.media_stream import LiveStream
from eufy_home_security.rtc import client as client_mod
from eufy_home_security.rtc import servers as servers_mod
from eufy_home_security.rtc import session as session_mod
from eufy_home_security.rtc import station_live as station_live_mod
from eufy_home_security.rtc.client import ANSWER_TIMEOUT, SignalingClient
from eufy_home_security.rtc.codec import BodyType, MessageType
from eufy_home_security.rtc.ice import AIOICE_GATHER_TIMEOUT
from eufy_home_security.rtc.link import RECONNECT_WAIT
from eufy_home_security.rtc.live_call import STOP_TIMEOUT, LiveCommand
from eufy_home_security.rtc.live_stream import FIRST_FRAME_TIMEOUT, RtcLiveStream
from eufy_home_security.rtc.media_call import open_media_call
from eufy_home_security.rtc.media_command import OPEN_TIMEOUT, MediaCommands
from eufy_home_security.rtc.session import ICE_TIMEOUT
from eufy_home_security.rtc.station_live import LiveSlot, StationLiveOpener, seals_frames
from eufy_home_security.station import Station
from eufy_home_security.testing import SYNTHETIC, FakeCloud, build_eufy_security, warm_store
from eufy_home_security.testing.cloud import camera_device, station_device
from eufy_home_security.testing.rtc import LICENSE, FakeRtcStation, PipeIce
from eufy_home_security.testing.rtc_media import FakeLiveDevice
from tests.loopback import needs_second_loopback

STATION = "T9000P4000000001"
CAMERA = "T8160P4000000002"
OTHER = "T8160P4000000003"
DATA, LIVE = 5, 6


async def until(check: Callable[[], object], timeout: float = 5.0) -> None:
    async with asyncio.timeout(timeout):
        while not check():
            await asyncio.sleep(0.01)


@pytest.fixture
async def device() -> FakeLiveDevice:
    return FakeLiveDevice(VideoCodec.H264)


@pytest.fixture
async def fake(device: FakeLiveDevice) -> AsyncIterator[FakeRtcStation]:
    server = FakeRtcStation(serial=STATION, live_device=device)
    server.station.params[255][1224] = "1"
    await server.start()
    yield server
    await server.close()
    assert server.refused == []
    assert server.of_type(MessageType.HANGUP) == []  # private calls end locally


@pytest.fixture(autouse=True)
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    """Short waits, and the session's login alone (test_further_live_views.py has the others)."""
    monkeypatch.setattr(session_mod, "LOSS_DELAY", 0.05)
    monkeypatch.setattr(session_mod, "REINIT_DELAY", 0.05)
    monkeypatch.setattr(station_live_mod, "EXTRA_CONNECTIONS", 0)


@pytest.fixture
async def eufy(fake: FakeRtcStation) -> AsyncIterator[EufySecurity]:
    station = station_device(STATION, name="Pro") | {
        "p2p_license": LICENSE,
        "signaling_servers": ["127.0.0.1", "sig.example.com"],
        "webrtc_sdk_version": "1.0",
        "main_sw_version": "4.1.0.0",
    }
    cameras = [
        camera_device(sn, station_sn=STATION) | {"device_channel": channel}
        for sn, channel in ((CAMERA, 0), (OTHER, 1))
    ]
    cloud = FakeCloud(devices=[station, *cameras], owner_ids={STATION: SYNTHETIC.account_id})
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
async def station(eufy: EufySecurity) -> Station:
    return eufy.stations[STATION]


def opener_of(station: Station) -> StationLiveOpener:
    opener = station._rtc_live
    assert isinstance(opener, StationLiveOpener)
    return opener


def logins(fake: FakeRtcStation) -> int:
    """The key exchanges the server received."""
    exchange = BodyType.KEY_EXCHANGE
    return len([r for r in fake.of_type(MessageType.LOGIN) if r.header.body_type == exchange])


async def answers(station: Station) -> None:
    """The station's data link carries a request."""
    assert (await station.session.async_get_params()).guard_mode == 1


async def read_out(stream: LiveStream) -> None:
    """Read ``stream`` to its end."""
    async for _ in stream:
        pass


async def shows(station: Station, camera: str = CAMERA) -> None:
    """A live view of ``camera`` opens and shows a picture."""
    async with asyncio.timeout(15), await station.async_open_live(camera) as stream:
        assert (await anext(stream)).is_keyframe


async def test_a_live_view_runs_on_the_sessions_login_beside_its_data_link(
    fake: FakeRtcStation, device: FakeLiveDevice, station: Station
) -> None:
    generation = station.session.link_generation
    async with asyncio.timeout(10):
        stream = await station.async_open_live(OTHER)
        assert isinstance(stream, RtcLiveStream)
        async with stream:
            assert (await anext(stream)).is_keyframe
            await answers(station)  # beside the video
            assert len(fake.open_call_ports()) == 2
        await until(lambda: len(fake.open_call_ports()) == 1)
    await answers(station)
    assert fake.call_kinds() == [DATA, LIVE]
    assert logins(fake) == 1
    assert station.session.link_generation == generation
    assert [(t, ch) for t, ch, _ in device.commands] == [(1350, 1), (1350, 1)]
    opened, stopped = (json.loads(body) for _, _, body in device.commands)
    assert (opened["msg_id"], opened["payload"]["msg_id"], "msg_id" in stopped) == (1, 1, False)
    assert device.refused == []
    assert opener_of(station).slot.holder is None


async def test_a_talk_sends_its_commands_on_the_stations_data_link(
    fake: FakeRtcStation, device: FakeLiveDevice, station: Station
) -> None:
    """The bare start and stop on the link that is up already, the audio on the live call."""
    station._login_country = lambda: "DE"
    talk = station.talkback(OTHER)
    assert talk is not None
    assert talk.push_to_talk
    evidence = station.talkback_support(OTHER)
    assert evidence.support is Support.DECLARED
    assert "over WebRTC in half duplex" in evidence.source
    generation = station.session.link_generation
    async with asyncio.timeout(10):
        stream = await station.async_open_live(OTHER)
        assert isinstance(stream, RtcLiveStream)
        async with stream:
            await anext(stream)
            async with stream.async_talkback(talk) as speaker:
                await speaker.send(b"unit")
                await until(lambda: device.heard)
        await until(lambda: len(fake.open_call_ports()) == 1)
    await answers(station)
    assert fake.station.talkback_commands == [
        (1005, 1, b"\x01\0\0\0"),
        (1006, 1, b"\x01\0\0\0"),
    ]
    assert device.heard[0].frame[7:] == b"unit"
    assert fake.call_kinds() == [DATA, LIVE]
    assert station.session.link_generation == generation
    assert device.refused == []


@pytest.mark.usefixtures("quick_stop")
async def test_a_talk_left_open_over_a_lost_live_call_leaves_the_next_one_alone(
    fake: FakeRtcStation, station: Station
) -> None:
    """The slot is free once the connection is gone, and the link stays up: the talk is
    stopped then, not when its context ends during the next view's talk."""
    station._login_country = lambda: "DE"
    talk = station.talkback(OTHER)
    assert talk is not None
    sent = fake.station.talkback_commands
    async with asyncio.timeout(10):
        stream = await station.async_open_live(OTHER)
        assert isinstance(stream, RtcLiveStream)
        await anext(stream)
        old = stream.async_talkback(talk)
        await old.__aenter__()
        await fake.break_link(LIVE)
        await until(lambda: opener_of(station).slot.holder is None)
        await until(lambda: [frame for frame, _, _ in sent] == [1005, 1006])
        await until(lambda: opener_of(station)._speakers == {})
        again = await station.async_open_live(OTHER)
        assert isinstance(again, RtcLiveStream)
        async with again:
            await anext(again)
            async with again.async_talkback(talk) as speaker:
                await old.__aexit__(None, None, None)
                assert speaker.active
                assert [frame for frame, _, _ in sent] == [1005, 1006, 1005]
        await stream.aclose()
    await answers(station)
    assert [frame for frame, _, _ in sent] == [1005, 1006] * 2


@pytest.mark.usefixtures("quick_stop")
async def test_the_next_view_waits_for_the_stop_of_a_talk_whose_live_call_was_lost(
    fake: FakeRtcStation, station: Station
) -> None:
    """The slot is free before the station answered that stop."""
    station._login_country = lambda: "DE"
    fake.station.talkback_stop_code = None
    talk = station.talkback(OTHER)
    assert talk is not None
    sent = fake.station.talkback_commands
    async with asyncio.timeout(10):
        stream = await station.async_open_live(OTHER)
        assert isinstance(stream, RtcLiveStream)
        await anext(stream)
        old = stream.async_talkback(talk)
        await old.__aenter__()
        await fake.break_link(LIVE)
        await until(lambda: len(sent) == 2)
        again = await station.async_open_live(OTHER)
        assert isinstance(again, RtcLiveStream)
        async with again:
            await anext(again)
            with pytest.raises(DeviceBusyError, match="in use on this camera"):
                async with again.async_talkback(talk):
                    pytest.fail("a second talk opened")
            assert len(sent) == 2
            fake.station.talkback_stop_code = 0
            fake.station.send_receipt(1006, 0, dev_type=1)
            await old.__aexit__(None, None, None)
            async with again.async_talkback(talk) as speaker:
                assert speaker.active
        await stream.aclose()
    assert [frame for frame, _, _ in sent] == [1005, 1006] * 2


# ── what ends which call ─────────────────────────────────────────────────────


async def dropped_and_back(station: Station, before: int) -> None:
    """The data link went down once and came back by itself, its requests answered."""
    await until(lambda: station.session.link_generation == before + 1, 10)
    await until(lambda: station.session.announced, 10)
    await answers(station)


async def held(station: Station, before: int) -> None:
    """The data link never went down."""
    await asyncio.sleep(0.1)
    assert station.session.connected
    await answers(station)
    assert station.session.link_generation == before


async def test_a_480_to_the_live_call_ends_both_calls_and_the_link_comes_back(
    fake: FakeRtcStation, device: FakeLiveDevice, eufy: EufySecurity, station: Station
) -> None:
    """One re-login, the station reads as on any lost link, and the next live open works."""
    events: list[Event] = []
    eufy.subscribe(events.append)
    before = station.session.link_generation
    fake.kind_replies = {LIVE: "unavailable"}
    with pytest.raises(CallRefusedError) as refused:
        await station.async_open_live(CAMERA)
    fake.kind_replies = {}
    assert refused.value.code == 480
    assert device.commands == []
    mode = station.session.guard_mode
    await until(lambda: not station.session.connected)
    await dropped_and_back(station, before)
    states = [e.connected for e in events if isinstance(e, ConnectionChanged)]
    assert states == [False, True]
    assert station.session.guard_mode == mode == 1
    assert logins(fake) == 2
    await shows(station)
    assert fake.call_kinds() == [DATA, LIVE, DATA, LIVE]


async def test_a_480_to_the_data_call_ends_the_live_view_too(
    fake: FakeRtcStation, device: FakeLiveDevice, station: Station
) -> None:
    before = station.session.link_generation
    async with asyncio.timeout(15):
        stream = await station.async_open_live(CAMERA)
        await anext(stream)
        fake.refuse(DATA)
        with pytest.raises(CommunicationError, match="refused with 480"):
            await read_out(stream)
        await dropped_and_back(station, before)
        await shows(station)
    assert logins(fake) == 2
    assert [t for t, _, _ in device.commands] == [1350, 1350, 1350]  # no stop for the first


async def ends_by_error(stream: LiveStream) -> None:
    with pytest.raises(CommunicationError):
        await read_out(stream)


async def test_a_480_to_an_open_live_call_ends_both_calls(
    fake: FakeRtcStation, device: FakeLiveDevice, station: Station
) -> None:
    before = station.session.link_generation
    async with asyncio.timeout(15):
        stream = await station.async_open_live(CAMERA)
        await anext(stream)
        fake.refuse(LIVE)
        await ends_by_error(stream)
        await dropped_and_back(station, before)
        await shows(station)
    assert logins(fake) == 2
    assert [t for t, _, _ in device.commands] == [1350, 1350, 1350]  # no stop for the first


async def test_a_480_to_an_answered_live_call_that_connects_ends_both_calls(
    fake: FakeRtcStation, station: Station
) -> None:
    before = station.session.link_generation
    fake.ice_connects = False
    async with asyncio.timeout(15):
        opening = asyncio.ensure_future(station.async_open_live(CAMERA))
        await until(lambda: len({r.key for r in fake.of_type(MessageType.ACK)}) == 2)
        fake.refuse(LIVE)
        with pytest.raises(CommunicationError):
            await opening
        fake.ice_connects = True
        await dropped_and_back(station, before)
        await shows(station)
    assert logins(fake) == 2


async def test_a_480_to_the_live_call_between_two_data_calls_signs_in_for_the_next(
    fake: FakeRtcStation, station: Station
) -> None:
    before = station.session.link_generation
    rtc = opener_of(station)._link.rtc
    fake.kind_replies = {LIVE: "trying"}
    async with asyncio.timeout(15):
        opening = asyncio.ensure_future(station.async_open_live(CAMERA))
        await until(lambda: LIVE in fake.call_kinds())
        fake.hang_up(DATA)
        await until(lambda: rtc._newest is not None and rtc._newest.login.current is None)
        fake.refuse(LIVE)
        with pytest.raises(CommunicationError):
            await opening
        fake.kind_replies = {}
        await dropped_and_back(station, before)
        await shows(station)
    assert logins(fake) == 2


@pytest.mark.parametrize("order", [(DATA, LIVE), (LIVE, DATA)], ids=["data-first", "live-first"])
@pytest.mark.parametrize("live", ["placed", "open"])
async def test_a_480_to_both_calls_at_once_logs_in_again_once(
    fake: FakeRtcStation, station: Station, order: tuple[int, int], live: str
) -> None:
    before = station.session.link_generation
    if live == "placed":
        fake.kind_replies = {LIVE: "trying"}
    async with asyncio.timeout(15):
        opening = asyncio.ensure_future(station.async_open_live(CAMERA))
        if live == "placed":
            await until(lambda: LIVE in fake.call_kinds())
        else:
            stream = await opening
            await anext(stream)
        for kind in order:
            fake.refuse(kind)
        if live == "placed":
            with pytest.raises(CommunicationError):
                await opening
        else:
            await ends_by_error(stream)
        fake.kind_replies = {}
        await dropped_and_back(station, before)
        await shows(station)
    assert logins(fake) == 2
    assert fake.call_kinds() == [DATA, LIVE, DATA, LIVE]


async def test_a_480_to_the_data_call_ends_a_live_open_under_way(
    fake: FakeRtcStation, station: Station
) -> None:
    fake.kind_replies = {LIVE: "trying"}
    async with asyncio.timeout(15):
        opening = asyncio.ensure_future(station.async_open_live(CAMERA))
        await until(lambda: LIVE in fake.call_kinds())
        fake.refuse(DATA)
        with pytest.raises(CommunicationError, match="refused with 480"):
            await opening
        live = fake.placed_calls()[1]  # after the data CALL
        packets = [r.key for r in fake.of_type(MessageType.CALL)]
        assert packets.count(live.key) == 1  # ended at once: no copy of the CALL went out
        fake.kind_replies = {}
        await shows(station)


@pytest.mark.parametrize(
    ("script", "error"),
    [("busy", LiveCallBusyError), ("hangup", CallRefusedError), ("trying", DeviceTimeoutError)],
    ids=["486", "hung-up", "no-answer"],
)
async def test_any_other_failure_of_the_live_call_leaves_the_link_up(
    fake: FakeRtcStation,
    station: Station,
    monkeypatch: pytest.MonkeyPatch,
    script: str,
    error: type[Exception],
) -> None:
    monkeypatch.setattr(
        station_live_mod, "open_media_call", partial(open_media_call, answer_timeout=0.3)
    )
    before = station.session.link_generation
    fake.kind_replies = {LIVE: script}
    with pytest.raises(error):
        await station.async_open_live(CAMERA)
    fake.kind_replies = {}
    await held(station, before)
    assert opener_of(station).slot.holder is None
    await shows(station)
    assert logins(fake) == 1


@pytest.mark.usefixtures("quick_stop")
@pytest.mark.parametrize("ends", ["hang-up", "connection", "close"])
async def test_an_open_live_call_that_ends_leaves_the_link_up(
    fake: FakeRtcStation, station: Station, ends: str
) -> None:
    before = station.session.link_generation
    async with asyncio.timeout(15):
        stream = await station.async_open_live(CAMERA)
        await anext(stream)
        if ends == "close":
            await stream.aclose()
        else:
            if ends == "hang-up":
                fake.hang_up(LIVE)
            else:
                await fake.break_link(LIVE)
            await until(lambda: opener_of(station).slot.holder is None)  # with no reader
            assert len(fake.open_call_ports()) == 1
        await held(station, before)
        await shows(station, OTHER)
        await stream.aclose()
    assert logins(fake) == 1


async def test_a_refused_open_command_leaves_the_link_up(
    device: FakeLiveDevice, station: Station
) -> None:
    before = station.session.link_generation
    device.open_code = -106
    with pytest.raises(CommandRejectedError):
        await station.async_open_live(CAMERA)
    device.open_code = 0
    await held(station, before)
    await shows(station)


@pytest.mark.parametrize("step", ["answer", "command"])
async def test_a_cancelled_open_frees_the_slot_and_leaves_the_link_up(
    fake: FakeRtcStation, device: FakeLiveDevice, station: Station, step: str
) -> None:
    before = station.session.link_generation
    if step == "answer":
        fake.kind_replies = {LIVE: "trying"}
    else:
        device.unanswered_opens = 1
    async with asyncio.timeout(15):
        opening = asyncio.ensure_future(station.async_open_live(CAMERA))
        await until(lambda: LIVE in fake.call_kinds() if step == "answer" else device.commands)
        opening.cancel()
        with pytest.raises(asyncio.CancelledError):
            await opening
        assert opener_of(station).slot.holder is None
        assert len(fake.open_call_ports()) == 1
        fake.kind_replies = {}
        await held(station, before)
        await shows(station)


async def test_only_an_opening_live_view_shortens_the_call_window(
    fake: FakeRtcStation, station: Station
) -> None:
    servers = opener_of(station)._link.rtc.shared_login()[1].servers
    fake.kind_replies = {LIVE: "trying"}
    async with asyncio.timeout(10):
        opening = asyncio.ensure_future(station.async_open_live(CAMERA))
        await until(lambda: LIVE in fake.call_kinds())
        during = servers.call_window
        opening.cancel()
        with pytest.raises(asyncio.CancelledError):
            await opening
    assert (during, servers.call_window) == (servers_mod.USER_CALL_WINDOW, servers_mod.CALL_WINDOW)


@pytest.mark.parametrize("ends", ["hang-up", "connection"])
async def test_a_data_call_that_ends_by_itself_leaves_the_live_view_running(
    fake: FakeRtcStation, station: Station, ends: str
) -> None:
    before = station.session.link_generation
    async with asyncio.timeout(15):
        async with await station.async_open_live(CAMERA) as stream:
            await anext(stream)
            if ends == "hang-up":
                fake.hang_up(DATA)
            else:
                await fake.break_link(DATA)
            await dropped_and_back(station, before)
            assert not stream.closed
            for _ in range(5):
                await anext(stream)
    assert logins(fake) == 1  # the next data CALL goes out on the same login


async def test_a_lost_signaling_socket_ends_the_live_view_with_the_link(
    fake: FakeRtcStation, station: Station
) -> None:
    before = station.session.link_generation
    client, _ = opener_of(station)._link.rtc.shared_login()
    async with asyncio.timeout(15):
        stream = await station.async_open_live(CAMERA)
        await anext(stream)
        assert client._main is not None
        client._socket_error(client._main, OSError("gone"))
        with pytest.raises(CommunicationError, match="login ended"):
            await read_out(stream)
        await dropped_and_back(station, before)
        await shows(station)
    assert logins(fake) == 2


SECOND = "127.0.0.2"


@pytest.fixture
def moves(station: Station, monkeypatch: pytest.MonkeyPatch) -> None:
    """A CALL without a 100 moves to :data:`SECOND` at once."""
    monkeypatch.setattr(servers_mod, "NOREPLY_WAITS", (0.1,))
    monkeypatch.setattr(servers_mod, "ALIVE_WINDOW", 0.0)
    monkeypatch.setattr(servers_mod, "SWITCH_GAP", 0.0)
    opener_of(station)._link.rtc.shared_login()[1].servers.add(SECOND)


@needs_second_loopback
@pytest.mark.usefixtures("moves")
async def test_a_live_call_without_a_100_moves_the_login_and_leaves_the_link_up(
    fake: FakeRtcStation, device: FakeLiveDevice, station: Station
) -> None:
    before = station.session.link_generation
    fake.kind_replies = {LIVE: "silent"}
    second = await FakeRtcStation(serial=STATION, live_device=device).start(SECOND, fake.port)
    opener_of(station)._ice_factory = second.ice_factory
    try:
        async with asyncio.timeout(10):
            async with await station.async_open_live(CAMERA) as stream:
                await anext(stream)
                await held(station, before)
    finally:
        await second.close()
    assert (fake.call_kinds(), second.call_kinds()) == ([DATA, LIVE], [LIVE])


@pytest.mark.usefixtures("moves")
async def test_a_move_whose_login_fails_ends_both_calls_and_signs_in_anew(
    fake: FakeRtcStation, station: Station, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nothing answers at the second server; the open does not wait for its whole bound."""
    monkeypatch.setattr(station_live_mod, "RELOGIN_WAIT", 0.2)
    before = station.session.link_generation
    fake.kind_replies = {LIVE: "silent"}
    async with asyncio.timeout(15):
        with pytest.raises(CommunicationError):
            await station.async_open_live(CAMERA)
        fake.kind_replies = {}
        await dropped_and_back(station, before)
        await shows(station)
    assert logins(fake) == 2


async def cancelled_in_its_move(fake: FakeRtcStation, station: Station) -> SignalingClient:
    """A live open cancelled while its server move logs in at :data:`SECOND`, where nothing
    answers yet; the client that logs in."""
    client, _ = opener_of(station)._link.rtc.shared_login()
    fake.kind_replies = {LIVE: "silent"}
    opening = asyncio.ensure_future(station.async_open_live(CAMERA))
    await until(lambda: not client.logged_in)
    opening.cancel()
    with pytest.raises(asyncio.CancelledError):
        await opening
    assert opener_of(station).slot.holder is None
    return client


def move_of(station: Station) -> asyncio.Task[None]:
    move = opener_of(station)._moving
    assert move is not None
    return move


@pytest.fixture
def repeats_logins(monkeypatch: pytest.MonkeyPatch) -> None:
    """A LOGIN without an answer goes out again soon."""
    monkeypatch.setattr(client_mod, "login_retry_delays", lambda _rng: [0.1] * 100)


@pytest.fixture
async def second(
    fake: FakeRtcStation, device: FakeLiveDevice, station: Station, repeats_logins: None
) -> AsyncIterator[FakeRtcStation]:
    """The server at :data:`SECOND`, started by the test; every call from now on is its."""
    server = FakeRtcStation(serial=STATION, live_device=device)
    server.station.params[255][1224] = "1"
    opener_of(station)._ice_factory = server.ice_factory
    opener_of(station)._link.rtc._ice_factory = server.ice_factory
    yield server
    await server.close()


@needs_second_loopback
@pytest.mark.usefixtures("moves")
async def test_a_cancel_during_the_server_move_leaves_the_link_up_and_the_next_open_waits(
    fake: FakeRtcStation, second: FakeRtcStation, station: Station
) -> None:
    before = station.session.link_generation
    async with asyncio.timeout(15):
        client = await cancelled_in_its_move(fake, station)
        following = asyncio.ensure_future(station.async_open_live(OTHER))
        await held(station, before)
        assert not client.logged_in
        assert not following.done()
        await second.start(SECOND, fake.port)
        async with await following as stream:
            assert (await anext(stream)).is_keyframe
            await held(station, before)
    assert (logins(fake), logins(second)) == (1, 1)
    assert (fake.call_kinds(), second.call_kinds()) == ([DATA, LIVE], [LIVE])


@needs_second_loopback
@pytest.mark.usefixtures("moves")
async def test_a_relogin_ends_the_server_move_of_a_cancelled_open(
    fake: FakeRtcStation, second: FakeRtcStation, station: Station
) -> None:
    """One login at a time on the client: the re-login's."""
    before = station.session.link_generation
    async with asyncio.timeout(15):
        await cancelled_in_its_move(fake, station)
        move = move_of(station)
        fake.refuse(DATA)
        await until(move.done)
        assert move.cancelled()
        await second.start(SECOND, fake.port)
        await dropped_and_back(station, before)
        await shows(station)
    assert logins(second) == 1
    assert second.call_kinds() == [DATA, LIVE]


@pytest.mark.usefixtures("moves", "repeats_logins")
async def test_a_server_move_that_fails_after_the_cancel_ends_the_link_and_is_read(
    fake: FakeRtcStation, station: Station, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(station_live_mod, "RELOGIN_WAIT", 0.3)
    before = station.session.link_generation
    async with asyncio.timeout(15):
        await cancelled_in_its_move(fake, station)
        move = move_of(station)
        fake.kind_replies = {}
        await asyncio.wait({move})
        await dropped_and_back(station, before)
        await shows(station)
    assert cast(Any, move)._log_traceback is False  # its error was read
    assert logins(fake) == 2


@pytest.mark.usefixtures("moves", "repeats_logins")
async def test_closing_the_opener_ends_the_server_move_of_a_cancelled_open(
    fake: FakeRtcStation, station: Station
) -> None:
    async with asyncio.timeout(3):
        await cancelled_in_its_move(fake, station)
        move = move_of(station)
        await opener_of(station).close()
    assert move.cancelled()


@pytest.mark.parametrize("live", ["placed", "open"])
async def test_a_480_read_after_the_session_ended_the_call_is_not_reported_again(
    fake: FakeRtcStation, station: Station, monkeypatch: pytest.MonkeyPatch, live: str
) -> None:
    """The session logs in already: another report would sign it in once more."""
    opener = opener_of(station)
    reported: list[object] = []
    monkeypatch.setattr(opener._link.rtc, "call_refused", lambda *what: reported.append(what))
    client, _ = opener._link.rtc.shared_login()
    if live == "placed":
        fake.kind_replies = {LIVE: "trying"}
    async with asyncio.timeout(5):
        opening = asyncio.ensure_future(station.async_open_live(CAMERA))
        if live == "placed":
            await until(lambda: LIVE in fake.call_kinds())
        else:
            stream = await opening
        client.calls[-1].answers.append((480, 0))
        opener.end_calls(CommunicationError("the login ends"))
        if live == "placed":
            with pytest.raises(CommunicationError, match="the login ends"):
                await opening
        else:
            await ends_by_error(stream)
        await asyncio.sleep(0.05)
    assert reported == []


@pytest.mark.parametrize("closes", ["station", "session"])
@pytest.mark.usefixtures("moves", "repeats_logins")
async def test_a_close_during_the_server_move_of_a_cancelled_open_leaves_no_task(
    fake: FakeRtcStation, station: Station, closes: str
) -> None:
    seen: list[object] = []
    asyncio.get_running_loop().set_exception_handler(lambda _loop, ctx: seen.append(ctx))
    async with asyncio.timeout(3):
        await cancelled_in_its_move(fake, station)
        move = move_of(station)
        await (station.async_close() if closes == "station" else station.session.async_close())
        await asyncio.sleep(0)
    assert move.done()
    assert opener_of(station)._moving is None
    left = [t.get_coro() for t in asyncio.all_tasks()]
    names = [getattr(coro, "__qualname__", "") for coro in left]
    assert [
        n for n in names if n.startswith(("StationLiveOpener", "RtcSession", "Signaling"))
    ] == []
    del move
    gc.collect()
    await asyncio.sleep(0)
    assert seen == []


async def test_closing_the_station_ends_its_live_view_without_a_stop(
    fake: FakeRtcStation, device: FakeLiveDevice, station: Station
) -> None:
    async with asyncio.timeout(10):
        stream = await station.async_open_live(CAMERA)
        await anext(stream)
        await station.async_close()
        with pytest.raises(StopAsyncIteration):
            await anext(stream)
    assert fake.open_call_ports() == []
    assert [t for t, _, _ in device.commands] == [1350]
    with pytest.raises(CommunicationError):
        await station.async_open_live(CAMERA)
    assert opener_of(station).slot.holder is None


async def test_closing_the_station_during_an_open_ends_the_open(
    fake: FakeRtcStation, station: Station
) -> None:
    fake.kind_replies = {LIVE: "trying"}
    async with asyncio.timeout(10):
        opening = asyncio.ensure_future(station.async_open_live(CAMERA))
        await until(lambda: LIVE in fake.call_kinds())
        await station.async_close()
        with pytest.raises(CommunicationError, match="closed while the live view opened"):
            await opening
    assert fake.open_call_ports() == []


# ── one live call at a time ──────────────────────────────────────────────────


@pytest.mark.parametrize("camera", [CAMERA, OTHER], ids=["same", "other"])
async def test_a_second_live_view_is_refused_at_once_and_the_first_runs_on(
    fake: FakeRtcStation, station: Station, camera: str
) -> None:
    async with asyncio.timeout(15):
        async with await station.async_open_live(CAMERA) as stream:
            await anext(stream)
            with pytest.raises(LiveCallBusyError, match="one live view at a time") as busy:
                await station.async_open_live(camera)
            await anext(stream)
        await shows(station, camera)
    assert isinstance(busy.value, DeviceBusyError)
    assert not any(sn in str(busy.value) for sn in (STATION, CAMERA, OTHER))
    assert fake.call_kinds() == [DATA, LIVE, LIVE]


async def test_a_second_live_view_is_refused_while_the_first_one_opens(
    fake: FakeRtcStation, station: Station
) -> None:
    fake.kind_replies = {LIVE: "trying"}
    async with asyncio.timeout(10):
        opening = asyncio.ensure_future(station.async_open_live(CAMERA))
        await until(lambda: LIVE in fake.call_kinds())
        with pytest.raises(LiveCallBusyError):
            await station.async_open_live(OTHER)
        opening.cancel()
        with pytest.raises(asyncio.CancelledError):
            await opening
    assert fake.call_kinds() == [DATA, LIVE]


async def test_a_view_asked_while_the_open_one_closes_waits_for_its_stop(
    device: FakeLiveDevice, station: Station
) -> None:
    async with asyncio.timeout(15):
        first = await station.async_open_live(CAMERA)
        await anext(first)
        closing = asyncio.ensure_future(first.aclose())
        await asyncio.sleep(0)
        assert first.closed
        assert opener_of(station).slot.holder is not None  # its stop is under way
        async with await station.async_open_live(OTHER) as second:
            await anext(second)
        await closing
    cmds = [(json.loads(body)["cmd"], ch) for _, ch, body in device.commands]
    assert cmds == [(1003, 0), (1004, 0), (1003, 1), (1004, 1)]


class SlowClose:
    """The next connection the client closes stays open until :attr:`go` is set."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.begun, self.go = asyncio.Event(), asyncio.Event()
        close = PipeIce.close

        async def held_close(ice: PipeIce) -> None:
            if ice._server is not None and not self.begun.is_set():
                self.begun.set()
                await self.go.wait()
            await close(ice)

        monkeypatch.setattr(PipeIce, "close", held_close)


type TornDown = Callable[..., Awaitable[tuple[SlowClose, asyncio.Future[LiveStream]]]]


@pytest.fixture
def torn_down(
    fake: FakeRtcStation,
    device: FakeLiveDevice,
    station: Station,
    monkeypatch: pytest.MonkeyPatch,
) -> TornDown:
    """A live view of :data:`CAMERA` whose open ended at ``step`` by ``how`` and whose
    connection is still being closed."""

    async def build(
        step: str = "answer", how: str = "cancel"
    ) -> tuple[SlowClose, asyncio.Future[LiveStream]]:
        if step == "answer":
            fake.kind_replies = {LIVE: "trying" if how == "cancel" else "busy"}
        elif how == "cancel":
            device.unanswered_opens = 1
        else:
            device.open_code = -106
        slow = SlowClose(monkeypatch)
        opening = asyncio.ensure_future(station.async_open_live(CAMERA))
        if how == "cancel":
            await until(lambda: LIVE in fake.call_kinds() if step == "answer" else device.commands)
            opening.cancel()
        await slow.begun.wait()
        fake.kind_replies = {}
        device.open_code = 0
        assert not opening.done()
        return slow, opening

    return build


@pytest.mark.parametrize(
    "ended", [(s, h) for s in ("answer", "command") for h in ("cancel", "fail")], ids="-".join
)
@pytest.mark.parametrize("ask", ["same", "other", "image", "snapshot"])
async def test_a_view_or_image_asked_while_an_ended_open_is_torn_down_waits_for_it(
    fake: FakeRtcStation, station: Station, torn_down: TornDown, ended: tuple[str, str], ask: str
) -> None:
    async def asked() -> object:
        if ask == "image":
            return await station.async_camera_image(OTHER, ImageSource.LIVE)
        if ask == "snapshot":
            return await station.async_snapshot(OTHER)
        await shows(station, CAMERA if ask == "same" else OTHER)
        return None

    async with asyncio.timeout(15):
        slow, opening = await torn_down(*ended)
        asking = asyncio.ensure_future(asked())
        await asyncio.sleep(0.5)
        assert not asking.done()
        assert fake.call_kinds() == [DATA, LIVE]
        slow.go.set()
        await asking
        await asyncio.wait({opening})
    assert opening.cancelled() is (ended[1] == "cancel")
    if not opening.cancelled():
        assert isinstance(opening.exception(), (LiveCallBusyError, CommandRejectedError))
    assert fake.call_kinds() == [DATA, LIVE, LIVE]
    assert (opener_of(station).slot.holder, station._rtc_view_opens) == (None, {})


async def test_a_view_asked_as_an_open_is_cancelled_waits_before_the_open_noticed(
    fake: FakeRtcStation, station: Station
) -> None:
    fake.kind_replies = {LIVE: "trying"}
    async with asyncio.timeout(15):
        opening = asyncio.ensure_future(station.async_open_live(CAMERA))
        await until(lambda: LIVE in fake.call_kinds())
        opening.cancel()
        fake.kind_replies = {}
        await shows(station)
    assert opening.cancelled()


async def test_an_open_that_goes_on_after_an_earlier_cancel_of_its_task_still_refuses(
    fake: FakeRtcStation, station: Station
) -> None:
    async def open_after_a_cancel() -> LiveStream:
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.Event().wait()
        return await station.async_open_live(CAMERA)

    fake.kind_replies = {LIVE: "trying"}
    async with asyncio.timeout(10):
        opening = asyncio.ensure_future(open_after_a_cancel())
        await asyncio.sleep(0)
        opening.cancel()
        await until(lambda: LIVE in fake.call_kinds())
        with pytest.raises(LiveCallBusyError):
            await station.async_open_live(OTHER)
        opening.cancel()
        await asyncio.wait({opening})


async def test_of_two_views_asked_during_a_teardown_the_first_opens_and_the_second_is_refused(
    fake: FakeRtcStation, station: Station, torn_down: TornDown
) -> None:
    async with asyncio.timeout(15):
        slow, opening = await torn_down()
        first = asyncio.ensure_future(shows(station, OTHER))
        await asyncio.sleep(0)
        with pytest.raises(LiveCallBusyError):
            await station.async_open_live(CAMERA)
        image = asyncio.ensure_future(station.async_camera_image(CAMERA, ImageSource.LIVE))
        await asyncio.sleep(0.05)
        assert not image.done()  # of the camera torn down: it waits, then finds the first view
        slow.go.set()
        with pytest.raises(LiveCallBusyError):
            await image
        await first
        await asyncio.wait({opening})
    assert fake.call_kinds() == [DATA, LIVE, LIVE]


async def test_the_wait_for_a_teardown_is_bounded(
    station: Station,
    torn_down: TornDown,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, station_mod.__name__)
    async with asyncio.timeout(15):
        slow, opening = await torn_down()
        assert "waits for the end of" not in caplog.text
        monkeypatch.setattr(station_mod, "RTC_IMAGE_CALL_WAIT", 0.1)
        with pytest.raises(DeviceTimeoutError, match="the live view before this one did not end"):
            await station.async_open_live(OTHER)
        assert "channel 1 waits for the end of the live view before this one" in caplog.text
        slow.go.set()
        await asyncio.wait({opening})
        assert station._rtc_view_opens == {}
        await shows(station)


async def test_the_wait_for_a_view_being_closed_is_bounded_and_names_it(
    station: Station, monkeypatch: pytest.MonkeyPatch
) -> None:
    stopping, go = asyncio.Event(), asyncio.Event()

    async def held_stop(*_args: Any, **_kwargs: Any) -> None:
        stopping.set()
        await go.wait()

    async with asyncio.timeout(15):
        first = await station.async_open_live(CAMERA)
        with monkeypatch.context() as patched:
            patched.setattr(MediaCommands, "request", held_stop)
            closing = asyncio.ensure_future(first.aclose())
            await stopping.wait()
            patched.setattr(station_mod, "RTC_IMAGE_CALL_WAIT", 0.1)
            with pytest.raises(DeviceTimeoutError, match="the live view before this one"):
                await station.async_open_live(OTHER)
            go.set()
            await closing
        await shows(station, OTHER)


async def test_a_cancel_of_the_wait_for_a_teardown_leaves_nothing(
    fake: FakeRtcStation, station: Station, torn_down: TornDown
) -> None:
    async with asyncio.timeout(15):
        slow, opening = await torn_down()
        waiting = asyncio.ensure_future(station.async_open_live(OTHER))
        await asyncio.sleep(0.05)
        waiting.cancel()
        await asyncio.wait({waiting})
        assert waiting.cancelled()
        assert not opening.done()
        slow.go.set()
        await asyncio.wait({opening})
        assert (opener_of(station).slot.holder, station._rtc_view_opens) == (None, {})
        assert fake.call_kinds() == [DATA, LIVE]
        await shows(station)


async def test_closing_the_station_ends_the_wait_for_a_teardown(
    fake: FakeRtcStation, station: Station, torn_down: TornDown
) -> None:
    async with asyncio.timeout(15):
        _slow, opening = await torn_down()
        waiting = asyncio.ensure_future(station.async_open_live(OTHER))
        await asyncio.sleep(0.05)
        await station.async_close()
        with pytest.raises(CommunicationError):
            await waiting
        await asyncio.wait({opening})
    assert fake.call_kinds() == [DATA, LIVE]
    assert (opener_of(station).slot.holder, station._rtc_view_opens) == (None, {})


async def test_closing_the_opener_ends_an_open_that_followed_a_failed_image(
    fake: FakeRtcStation,
    device: FakeLiveDevice,
    station: Station,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The view opens once the image's call is hung up, before its connection is closed."""
    device.open_code = -106
    slow = SlowClose(monkeypatch)
    async with asyncio.timeout(15):
        image = asyncio.ensure_future(station.async_camera_image(CAMERA, ImageSource.LIVE))
        await slow.begun.wait()
        fake.kind_replies = {LIVE: "trying"}
        opening = asyncio.ensure_future(station.async_open_live(OTHER))
        await until(lambda: fake.call_kinds() == [DATA, LIVE, LIVE])
        slow.go.set()
        with pytest.raises(CommandRejectedError):
            await image
        await opener_of(station).close()
        await asyncio.wait({opening}, timeout=1)
        assert opening.done()
        with pytest.raises(CommunicationError, match="closed while the live view opened"):
            await opening


@pytest.mark.parametrize("snapshot", [False, True], ids=["image", "snapshot"])
async def test_an_image_of_another_camera_than_the_open_views_is_refused_at_once(
    fake: FakeRtcStation, station: Station, snapshot: bool
) -> None:
    async def ask(camera: str) -> object:
        if snapshot:
            return await station.async_snapshot(camera)
        return await station.async_camera_image(camera, ImageSource.LIVE)

    async with asyncio.timeout(15):
        async with await station.async_open_live(CAMERA) as stream:
            await anext(stream)
            with pytest.raises(LiveCallBusyError):
                await ask(OTHER)
            assert await ask(CAMERA)  # from the open view, no call of its own
        assert fake.call_kinds() == [DATA, LIVE]
        assert await ask(OTHER)
    assert fake.call_kinds() == [DATA, LIVE, LIVE]


async def test_images_of_two_cameras_take_turns(
    fake: FakeRtcStation, device: FakeLiveDevice, station: Station
) -> None:
    async with asyncio.timeout(15):
        images = await asyncio.gather(
            *(station.async_camera_image(sn, ImageSource.LIVE) for sn in (CAMERA, OTHER))
        )
    assert [i.device_sn for i in images] == [CAMERA, OTHER]
    cmds = [(json.loads(body)["cmd"], ch) for _, ch, body in device.commands]
    assert cmds == [(1003, 0), (1004, 0), (1003, 1), (1004, 1)]
    assert opener_of(station).slot.holder is None


async def test_an_image_waits_for_its_turn_within_its_own_bound(
    fake: FakeRtcStation, station: Station, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.kind_replies = {LIVE: "trying"}
    async with asyncio.timeout(15):
        first = asyncio.ensure_future(station.async_camera_image(CAMERA, ImageSource.LIVE))
        await until(lambda: LIVE in fake.call_kinds())
        monkeypatch.setattr(station_mod, "RTC_LIVE_IMAGE_TIMEOUT", 5.3)  # 5 s is the stop's
        with pytest.raises(DeviceTimeoutError, match="no live image"):
            await station.async_camera_image(OTHER, ImageSource.LIVE)
        assert opener_of(station).slot._waiters == []
        await station.async_close()
        with pytest.raises(CommunicationError):
            await first


async def test_a_view_goes_before_an_image_that_waits_for_another_image(
    fake: FakeRtcStation, station: Station, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with asyncio.timeout(15):
        slot = opener_of(station).slot
        hold = slot.take(0, image=True)
        image = asyncio.ensure_future(station.async_camera_image(OTHER, ImageSource.LIVE))
        await until(lambda: slot._waiters)
        view = asyncio.ensure_future(station.async_open_live(CAMERA))
        await until(lambda: len(slot._waiters) == 2)
        with pytest.raises(LiveCallBusyError):  # a view waits already
            await station.async_open_live(OTHER)
        hold.release()
        async with await view as stream:
            await anext(stream)
            with pytest.raises(LiveCallBusyError):
                await image


async def test_a_view_waits_for_another_cameras_image_for_a_bounded_time(
    station: Station, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(station_mod, "RTC_IMAGE_CALL_WAIT", 0.1)
    slot = opener_of(station).slot
    hold = slot.take(1, image=True)
    with pytest.raises(DeviceTimeoutError, match="live image's call"):
        await station.async_open_live(CAMERA)
    assert (slot.holder, slot._waiters, station._rtc_view_opens) == (hold, [], {})
    hold.release()
    await shows(station)


async def test_a_slot_wakes_its_waiters_in_order_and_one_release_frees_once() -> None:
    slot = LiveSlot()
    await slot.wait_freed()  # nobody holds it
    hold = slot.take(3, image=True)
    order: list[int] = []

    async def wait(number: int) -> None:
        await slot.wait_freed()
        order.append(number)

    tasks = [asyncio.ensure_future(wait(n)) for n in range(3)]
    await asyncio.sleep(0)
    hold.release()
    await asyncio.gather(*tasks)
    again = slot.take(4, image=False)
    hold.release()  # the earlier holder frees nothing now
    assert slot.holder is again
    assert order == [0, 1, 2]


# ── commands on the data link ────────────────────────────────────────────────


async def test_a_command_of_route_0_goes_on_the_sessions_data_link(
    fake: FakeRtcStation, device: FakeLiveDevice, station: Station
) -> None:
    """The stop there: answered by the station on its data link, no second data call."""
    opener = opener_of(station)
    body = json.dumps({"cmd": 1003, "mChannel": 0, "payload": {}}).encode()
    stop = json.dumps({"cmd": 1004, "mChannel": 0, "payload": {}}).encode()
    async with asyncio.timeout(10):
        stream = await opener.open(
            channel=0,
            open_command=lambda _msg_id: LiveCommand(1350, body),
            stop_command=LiveCommand(1350, stop, RtcCommandRoute.DATA_CALL),
            encrypted=True,
            hold=opener.slot.take(0, image=False),
        )
        await anext(stream)
        sent = len(fake.commands)
        await stream.aclose()
    assert [(t, ch, plain) for t, ch, plain in fake.commands[sent:]] == [(1350, 0, stop)]
    assert len(device.commands) == 1
    assert fake.call_kinds() == [DATA, LIVE]


async def test_a_refusal_on_the_data_link_raises_and_a_lost_link_sends_nothing(
    fake: FakeRtcStation, station: Station
) -> None:
    link = opener_of(station)._link
    fake.station.refused_commands = {1004: -106}
    stop = json.dumps({"cmd": 1004, "mChannel": 0, "payload": {}}).encode()
    with pytest.raises(CommandRejectedError):
        await link.request(1350, stop, channel=0, timeout=2)
    await station.async_close()
    sent = len(fake.commands)
    with pytest.raises(StationUnreachableError):
        await link.request(1350, stop, channel=0, timeout=2)
    assert len(fake.commands) == sent


# ── what the station answers about live video ────────────────────────────────


async def test_the_support_answers_follow_the_live_call(station: Station) -> None:
    evidence = station.live_support(CAMERA)
    assert evidence.support is Support.DECLARED
    assert "over WebRTC" in evidence.source
    assert station.live_route(CAMERA) is LiveRoute.RTC_CALL
    assert station.image_sources(CAMERA) == (ImageSource.THUMBNAIL, ImageSource.LIVE)
    assert not station.session.carries_media
    assert station.preset_image_support(CAMERA).support is Support.UNKNOWN


@pytest.mark.parametrize("hub", ["T7000P4000000001", "T8040P4000000001"])
async def test_a_product_without_an_open_there_stays_refused_with_the_reason(
    hub: str, station: Station
) -> None:
    solo = dataclasses.replace(station.sub_devices[0], device_sn="T8115P4000000002", station_sn=hub)
    behind = Station(
        dataclasses.replace(station.device, device_sn=hub),
        station.session,
        sub_devices=[solo],
        rtc_live=opener_of(station),
    )
    evidence = behind.live_support(solo.device_sn)
    assert evidence.support is Support.UNKNOWN
    assert evidence.source.endswith("over WebRTC with a live open this library does not send")
    assert "T8115" in evidence.source
    assert behind.live_route(solo.device_sn) is LiveRoute.NONE
    assert ImageSource.LIVE not in behind.image_sources(solo.device_sn)
    with pytest.raises(UnsupportedError):
        await behind.async_open_live(solo.device_sn)


@pytest.mark.parametrize(
    ("serial", "firmware", "sealed"),
    [
        ("T9000P1", "4.0.9.9", False),
        ("T9000P1", "4.1.0.0", True),
        ("T8N00P1", "1.0.8.8", False),
        ("T8N00P1", "1.0.8.9", True),
        ("T8N00P1", "1.2.0.0", False),
        ("T8N00P1", "1.2.0.9", True),
        ("T7000P1", None, True),
        ("T8040P1", "1.0.0.0", True),
        ("T8030P1", "3.0.0.0", True),
        ("T8223P1", "3.3.7.5", True),
        ("T8172P1", "1.0.2.0", False),
        ("T8172P1", "1.0.2.1", True),
        ("T8172P1", None, False),
        ("T8215P1", None, True),
    ],
)
def test_where_the_frames_of_a_live_call_are_sealed(
    serial: str, firmware: str | None, sealed: bool
) -> None:
    assert seals_frames(serial, firmware) is sealed


def test_the_image_bounds_cover_two_calls_in_a_row() -> None:
    """An own call's steps there (the session's reconnect in place of a sign-in, no data call
    of its own) stay under its bound, and an image that waits for another one's call still has
    room for its own."""
    steps = (
        RECONNECT_WAIT
        + ANSWER_TIMEOUT
        + AIOICE_GATHER_TIMEOUT
        + ICE_TIMEOUT
        + OPEN_TIMEOUT
        + FIRST_FRAME_TIMEOUT
        + station_mod.FRESH_KEYFRAME_WINDOW
    )
    assert steps < station_mod.RTC_IMAGE_CALL_TIMEOUT
    assert 2 * (steps + STOP_TIMEOUT) < station_mod.RTC_LIVE_IMAGE_TIMEOUT
