"""Talkback on a WebRTC live view through a station: the descriptor, its support, and a talk from
``Station.async_open_live`` to the fake device end, which reads the client's packets itself."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
from collections.abc import AsyncIterator
from contextlib import aclosing, asynccontextmanager

import pytest

from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices.rtc_routes import RtcCommandRoute
from eufy_home_security.devices.support import Support
from eufy_home_security.devices.talkback import RTC_FORMAT, TalkbackRoute
from eufy_home_security.exceptions import (
    CallRefusedError,
    CommunicationError,
    DeviceBusyError,
    DeviceTimeoutError,
    TalkbackBusyError,
    UnsupportedError,
)
from eufy_home_security.p2p.broadcast import StreamBroadcast
from eufy_home_security.rtc import servers as servers_mod
from eufy_home_security.rtc import talkback as rtc_talkback
from eufy_home_security.rtc.codec import MessageType
from eufy_home_security.rtc.live_call import RtcLiveOpener
from eufy_home_security.rtc.live_stream import RtcLiveStream
from eufy_home_security.station import Station
from eufy_home_security.testing.rtc import FakeRtcServer
from eufy_home_security.testing.rtc_media import FakeLiveDevice

from .test_station_rtc_live import (  # noqa: F401 - fixtures
    DOORBELL,
    HUB,
    both,
    data_of,
    device,
    hub,
)

UNIT = bytes(range(1, 101))
DATA = RtcCommandRoute.DATA_CALL
DOOR = DOORBELL.device_sn


def talking_hub(server: FakeRtcServer | None, *children: CloudDevice) -> Station:
    """The HomeBase 3 of the live-call tests, on an account whose country is known."""
    station = hub(server, *children)
    station._login_country = lambda: "DE"
    return station


@asynccontextmanager
async def showing(station: Station) -> AsyncIterator[RtcLiveStream]:
    """A live view of the doorbell that received a picture, read in the background."""
    stream = await station.async_open_live(DOOR)
    assert isinstance(stream, RtcLiveStream)
    await anext(stream)

    async def read() -> None:
        async for _ in stream:
            pass

    reader = asyncio.create_task(read())
    try:
        yield stream
    finally:
        await stream.aclose()
        await asyncio.wait({reader})


def test_the_descriptor_names_the_call_of_each_command() -> None:
    talk = talking_hub(FakeRtcServer()).talkback(DOOR)
    assert talk is not None
    assert (talk.route, talk.supported_rtc_format) == (TalkbackRoute.WEBRTC, RTC_FORMAT)
    assert (talk.start_call, talk.stop_call) == (DATA, DATA)
    assert talk.target == (HUB.device_sn, 3)


def test_a_p2p_descriptor_names_no_call() -> None:
    station = hub(FakeRtcServer(), firmware="4.2.0.0")
    talk = station.talkback(DOOR)
    assert talk is not None
    assert (talk.route, talk.start_call, talk.stop_call) == (TalkbackRoute.P2P, None, None)


def test_talkback_is_supported_where_the_library_opens_the_live_call() -> None:
    evidence = talking_hub(FakeRtcServer()).talkback_support(DOOR)
    assert evidence.support is Support.DECLARED
    assert "over WebRTC in full duplex" in evidence.source
    without = talking_hub(None).talkback_support(DOOR)
    assert without.support is Support.UNKNOWN
    assert "over WebRTC" in without.source


async def test_a_talk_beside_the_live_view(
    both: FakeRtcServer,  # noqa: F811
    device: FakeLiveDevice,  # noqa: F811
) -> None:
    """The bare start and stop on a data call placed for the first talk and kept until the
    view closes; the audio on the live call; the view goes on."""
    station = talking_hub(both)
    talk = station.talkback(DOOR)
    assert talk is not None
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    async with asyncio.timeout(20), showing(station) as stream:
        assert stream.talkback_ready
        assert data_of(opener) is None
        async with stream.async_talkback(talk) as speaker:
            for _ in range(3):
                await speaker.send(UNIT)
            while len(device.heard) < 3:
                await asyncio.sleep(0.01)
        assert device.talks == [(DATA, 1005, 3), (DATA, 1006, 3)]
        held = data_of(opener)
        assert held is not None
        assert held.usable
        shown = device.frames_sent
        while device.frames_sent < shown + 3:
            await asyncio.sleep(0.01)
        async with stream.async_talkback(talk) as speaker:  # a second press on one call
            await speaker.send(UNIT)
            while len(device.heard) < 4:
                await asyncio.sleep(0.01)
        assert data_of(opener) is held
    assert both.call_kinds() == [6, 5]
    assert data_of(opener) is None
    assert not held.usable
    first = device.heard[0].sequence
    assert [p.sequence for p in device.heard] == [(first + n) & 0xFFFF for n in range(4)]
    assert [p.marker for p in device.heard] == [True, False, False, False]
    assert {p.frame for p in device.heard} == {b"\xff\xf1\x60\x40\x0d\x7f\xfc" + UNIT}
    assert device.refused == []
    await station.async_close()


async def test_a_talk_through_the_shared_live_view(
    both: FakeRtcServer,  # noqa: F811
    device: FakeLiveDevice,  # noqa: F811
) -> None:
    station = talking_hub(both)
    talk = station.talkback(DOOR)
    assert talk is not None
    broadcast = StreamBroadcast(lambda: station.async_open_live(DOOR))
    async with asyncio.timeout(20):
        async with aclosing(broadcast.subscribe()) as frames:
            await anext(frames)
            assert broadcast.talkback_unready_reason(talk) is None
            async with broadcast.async_talkback(talk) as speaker:
                await speaker.send(UNIT)
                while not device.heard:
                    await asyncio.sleep(0.01)
        await broadcast.aclose()
    assert [command for _, command, _ in device.talks] == [1005, 1006]
    await station.async_close()


async def test_closing_the_live_view_stops_the_talk_before_the_picture(
    both: FakeRtcServer,  # noqa: F811
    device: FakeLiveDevice,  # noqa: F811
) -> None:
    station = talking_hub(both)
    talk = station.talkback(DOOR)
    assert talk is not None
    async with asyncio.timeout(20), showing(station) as stream:
        async with stream.async_talkback(talk) as speaker:
            await speaker.send(UNIT)
            await stream.aclose()
            assert not speaker.active
            assert [command for _, command, _ in device.talks] == [1005, 1006]
            with pytest.raises(UnsupportedError, match="live view was closed"):
                await speaker.send(UNIT)
        with pytest.raises(UnsupportedError, match="Open the live view"):
            async with stream.async_talkback(talk):
                pytest.fail("talkback opened on a closed view")
    assert [command for _, command, _ in device.talks] == [1005, 1006]
    assert device.commands[-1][0] == 1004
    await station.async_close()


@pytest.mark.parametrize(
    ("code", "answers", "error"),
    [(-114, True, TalkbackBusyError), (0, False, DeviceTimeoutError)],
    ids=["busy", "silent"],
)
async def test_a_start_the_device_does_not_confirm_sends_no_audio(
    both: FakeRtcServer,  # noqa: F811
    device: FakeLiveDevice,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    *,
    code: int,
    answers: bool,
    error: type[Exception],
) -> None:
    monkeypatch.setattr(rtc_talkback, "REPLY_TIMEOUT", 0.3)
    device.talk_code, device.answer_talk = code, answers
    station = talking_hub(both)
    talk = station.talkback(DOOR)
    assert talk is not None
    async with asyncio.timeout(20), showing(station) as stream:
        with pytest.raises(error):
            async with stream.async_talkback(talk):
                pytest.fail("the speaker opened")
        assert stream.talkback_ready
    assert [command for _, command, _ in device.talks] == [1005, 1006]
    assert device.heard == []
    await station.async_close()


async def test_a_data_call_that_ended_is_placed_again_by_the_next_talk(
    both: FakeRtcServer,  # noqa: F811
    device: FakeLiveDevice,  # noqa: F811
) -> None:
    station = talking_hub(both)
    talk = station.talkback(DOOR)
    assert talk is not None
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    async with asyncio.timeout(20), showing(station) as stream:
        async with stream.async_talkback(talk):
            pass
        lost = data_of(opener)
        await lost.close()
        async with stream.async_talkback(talk):
            assert data_of(opener) is not lost
        assert opener._data_users == 1  # the view counts once
    assert [command for _, command, _ in device.talks] == [1005, 1006, 1005, 1006]
    await station.async_close()


@pytest.mark.parametrize("replaced", [True, False])
async def test_a_data_call_lost_during_a_talk(
    both: FakeRtcServer,  # noqa: F811
    device: FakeLiveDevice,  # noqa: F811
    *,
    replaced: bool,
) -> None:
    """The stop goes on the data call another view placed meanwhile. With none up it is not
    sent, the talk's exit says so, and the view and the next talk go on."""
    other = dataclasses.replace(DOORBELL, device_sn="T8217P2000067890", channel=5)
    station = talking_hub(both, DOORBELL, other)
    talk = station.talkback(DOOR)
    assert talk is not None
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    async with asyncio.timeout(20), showing(station) as stream:
        lost_stop = contextlib.nullcontext() if replaced else pytest.raises(CommunicationError)
        with lost_stop:
            async with stream.async_talkback(talk) as speaker:
                await data_of(opener).close()
                await speaker.send(UNIT)  # the audio rides the live call
                if replaced:
                    assert opener._client is not None
                    await opener._talk_data_call(opener._client, sealed=True)
        assert [command for _, command, _ in device.talks] == [1005, 1006][: 1 + replaced]
        while not device.heard:
            await asyncio.sleep(0.01)
        async with stream.async_talkback(talk):
            pass
    assert [command for _, command, _ in device.talks][-2:] == [1005, 1006]
    await station.async_close()


@pytest.mark.parametrize("replaced", [False, True])
async def test_two_views_of_one_camera_take_one_talk(
    both: FakeRtcServer,  # noqa: F811
    device: FakeLiveDevice,  # noqa: F811
    *,
    replaced: bool,
) -> None:
    """On the data call both views share, and after it was replaced during the first talk: the
    second view is refused, nothing sent, until the first talk stopped."""
    station = talking_hub(both)
    talk = station.talkback(DOOR)
    assert talk is not None
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    async with asyncio.timeout(20), showing(station) as one, showing(station) as two:
        async with one.async_talkback(talk) as speaker:
            if replaced:
                await data_of(opener).close()
                assert opener._client is not None
                await opener._talk_data_call(opener._client, sealed=True)
            calls = both.call_kinds()
            with pytest.raises(DeviceBusyError, match="in use on this camera"):
                async with two.async_talkback(talk):
                    pytest.fail("a second talk opened")
            assert speaker.active
            assert [command for _, command, _ in device.talks] == [1005]
            assert both.call_kinds() == calls
        async with two.async_talkback(talk) as speaker:
            await one.aclose()  # the first view's close stops no talk of the second
            assert speaker.active
            assert [command for _, command, _ in device.talks] == [1005, 1006, 1005]
    assert [command for _, command, _ in device.talks] == [1005, 1006] * 2
    assert opener._speakers == {}
    await station.async_close()


async def test_a_480_frees_the_camera_for_the_next_view(
    both: FakeRtcServer,  # noqa: F811
    device: FakeLiveDevice,  # noqa: F811
) -> None:
    """The refused call ends the view; its talk, still in its context, sends nothing more."""
    station = talking_hub(both)
    talk = station.talkback(DOOR)
    assert talk is not None
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    async with asyncio.timeout(20):
        stream = await station.async_open_live(DOOR)
        assert isinstance(stream, RtcLiveStream)
        await anext(stream)
        old = stream.async_talkback(talk)
        await old.__aenter__()
        assert opener._client is not None
        await opener._end_on_480(opener._client, CallRefusedError("refused", code=480))
        assert opener._speakers == {}
        async with showing(station) as again, again.async_talkback(talk) as speaker:
            await old.__aexit__(None, None, None)
            assert speaker.active
            assert [command for _, command, _ in device.talks] == [1005, 1005]
    assert [command for _, command, _ in device.talks] == [1005, 1005, 1006]
    await station.async_close()


async def test_a_talk_waits_a_bounded_time_for_its_data_call(
    both: FakeRtcServer,  # noqa: F811
    device: FakeLiveDevice,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The station never answers the data CALL: the talk fails in time, the view goes on and
    the next talk asks again."""
    monkeypatch.setattr(rtc_talkback, "TALK_DATA_CALL_TIMEOUT", 0.3)
    station = talking_hub(both)
    talk = station.talkback(DOOR)
    assert talk is not None
    both.kind_replies[5] = "trying"
    loop = asyncio.get_running_loop()
    async with asyncio.timeout(20), showing(station) as stream:
        began = loop.time()
        with pytest.raises(DeviceTimeoutError, match=r"talkback was not up within 0\.3s"):
            async with stream.async_talkback(talk):
                pytest.fail("the speaker opened")
        assert 0.3 <= loop.time() - began < 2
        assert device.talks == []
        both.kind_replies[5] = "answer"
        async with stream.async_talkback(talk) as speaker:
            assert speaker.active
    await station.async_close()


def test_the_wait_for_the_data_call_leaves_room_for_a_second_call() -> None:
    """A CALL the station leaves unanswered is placed anew within the wait."""
    assert servers_mod.USER_CALL_WINDOW < rtc_talkback.TALK_DATA_CALL_TIMEOUT == 20.0


async def test_a_480_to_a_talks_data_call_ends_the_view_and_the_next_open_logs_in_again(
    both: FakeRtcServer,  # noqa: F811
    device: FakeLiveDevice,  # noqa: F811
) -> None:
    station = talking_hub(both)
    talk = station.talkback(DOOR)
    assert talk is not None
    opener = station._rtc_live
    assert isinstance(opener, RtcLiveOpener)
    both.kind_replies[5] = "unavailable"
    async with asyncio.timeout(20):
        stream = await station.async_open_live(DOOR)
        assert isinstance(stream, RtcLiveStream)
        await anext(stream)
        with pytest.raises(CallRefusedError) as refused:
            async with stream.async_talkback(talk):
                pytest.fail("the speaker opened")
        assert refused.value.code == 480
        assert opener._relogin
        with pytest.raises(CommunicationError, match="with 480"):
            await anext(stream)
        assert device.talks == []
        logins = len(both.of_type(MessageType.LOGIN))
        both.kind_replies[5] = "answer"
        async with showing(station) as again, again.async_talkback(talk) as speaker:
            assert speaker.active
        assert len(both.of_type(MessageType.LOGIN)) > logins
    await station.async_close()


async def test_the_descriptor_of_another_camera_is_refused(
    both: FakeRtcServer,  # noqa: F811
    device: FakeLiveDevice,  # noqa: F811
) -> None:
    other = dataclasses.replace(DOORBELL, device_sn="T8217P2000067890", channel=5)
    station = talking_hub(both, DOORBELL, other)
    talk = station.talkback(other.device_sn)
    assert talk is not None
    async with asyncio.timeout(20), showing(station) as stream:
        with pytest.raises(UnsupportedError, match="descriptor for this live camera"):
            async with stream.async_talkback(talk):
                pytest.fail("talkback opened")
    assert device.talks == []
    await station.async_close()
