"""Talkback to a device that is its own station and that the eufy app reaches over WebRTC."""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager

import pytest

from eufy_home_security.devices.rtc_routes import RtcCommandRoute
from eufy_home_security.devices.support import Support
from eufy_home_security.exceptions import (
    CommunicationError,
    LiveCallBusyError,
    UnsupportedError,
)
from eufy_home_security.images import ImageSource
from eufy_home_security.rtc import station_live as station_live_mod
from eufy_home_security.rtc import talkback as talkback_mod
from eufy_home_security.rtc.live_stream import RtcLiveStream
from eufy_home_security.rtc.station_live import StationLiveOpener
from eufy_home_security.rtc.talkback import Speakers
from tests.rtc.test_solo_live import CHANNEL, Make, Solo, make, quick  # noqa: F401 - fixtures
from tests.rtc.test_station_live import LIVE as LIVE_KIND
from tests.rtc.test_station_live import until

LIVE, DATA = RtcCommandRoute.LIVE_CALL, RtcCommandRoute.DATA_CALL


@pytest.mark.parametrize(
    ("serial", "firmware", "sealed", "solo", "route"),
    [
        ("T8223P2000012345", "3.3.7.6", True, True, LIVE),
        ("T8223P2000012345", "3.3.7.5", False, False, DATA),
        ("T8215P2000012345", "1.0.0.0", True, True, DATA),
        ("T8172P2000012345", "1.0.2.2", True, True, DATA),
        ("T8532P2000012345", "2.0.0.0", True, False, DATA),
    ],
)
async def test_the_device_takes_both_commands_on_the_call_the_app_picks(
    make: Make,  # noqa: F811
    *,
    serial: str,
    firmware: str,
    sealed: bool,
    solo: bool,
    route: RtcCommandRoute,
) -> None:
    it = await make(serial, firmware, sealed=sealed, solo=solo)
    it.station._login_country = lambda: "DE"
    talk = it.station.talkback(serial)
    assert talk is not None
    assert (talk.start_call, talk.stop_call) == (route, route)
    assert it.station.talkback_support(serial).support is Support.DECLARED
    async with asyncio.timeout(10):
        stream = await it.station.async_open_live(serial)
        assert isinstance(stream, RtcLiveStream)
        async with stream:
            await anext(stream)
            async with stream.async_talkback(talk) as speaker:
                await speaker.send(b"unit")
                await until(lambda: it.device.heard)
        await it.device.stopped.wait()
    assert it.device.heard[0].frame[7:] == b"unit"
    if route is LIVE:
        assert it.device.talks == [(LIVE, 1001, CHANNEL), (LIVE, 1002, CHANNEL)]
    else:
        assert it.fake.station.talkback_commands == [
            (1700, CHANNEL, b'{"commandType":1001}'),
            (1700, CHANNEL, b'{"commandType":1002}'),
        ]


async def test_the_fake_device_opens_its_speaker_only_for_an_answered_start(
    make: Make,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(talkback_mod, "REPLY_TIMEOUT", 0.5)
    it = await make("T8215P2000012345", "1.0.0.0")
    it.station._login_country = lambda: "DE"
    talk = it.station.talkback(it.serial)
    assert talk is not None
    it.fake.station.talkback_start_code = None

    async def press(view: RtcLiveStream) -> None:
        async with view.async_talkback(talk):
            pytest.fail("the speaker opened")

    async with asyncio.timeout(10), await it.station.async_open_live(it.serial) as stream:
        assert isinstance(stream, RtcLiveStream)
        await anext(stream)
        pressed = asyncio.create_task(press(stream))
        await until(lambda: it.fake.station.talkback_commands)
        assert not it.device.talking
        pressed.cancel()
        await asyncio.wait({pressed})


@pytest.mark.usefixtures("quick_stop")
@pytest.mark.parametrize(
    ("serial", "firmware", "sealed", "solo", "route"),
    [
        ("T8223P2000012345", "3.3.7.6", True, True, LIVE),
        ("T8215P2000012345", "1.0.0.0", True, True, DATA),
    ],
)
async def test_a_talk_left_open_over_a_lost_live_call_leaves_the_next_one_alone(
    make: Make,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    *,
    serial: str,
    firmware: str,
    sealed: bool,
    solo: bool,
    route: RtcCommandRoute,
) -> None:
    """One slot and one login: a second view opens once the first one's connection is gone.
    The first talk is stopped then; its context, left later, stops nothing."""
    monkeypatch.setattr(talkback_mod, "REPLY_TIMEOUT", 0.5)
    it = await make(serial, firmware, sealed=sealed, solo=solo)
    it.station._login_country = lambda: "DE"
    talk = it.station.talkback(serial)
    assert talk is not None
    opener = it.station._rtc_live
    assert isinstance(opener, StationLiveOpener)

    def commands() -> list[int]:
        if route is LIVE:
            return [command for _, command, _ in it.device.talks]
        sent = it.fake.station.talkback_commands
        return [json.loads(body)["commandType"] for _, _, body in sent]

    async with asyncio.timeout(10):
        stream = await it.station.async_open_live(serial)
        assert isinstance(stream, RtcLiveStream)
        await anext(stream)
        with pytest.raises(LiveCallBusyError):
            await it.station.async_open_live(serial)
        old = stream.async_talkback(talk)
        await old.__aenter__()
        await it.fake.break_link(LIVE_KIND)
        await until(lambda: opener.slot.holder is None)
        await until(lambda: opener._speakers == {})
        # A stop that rides the lost call cannot arrive; one on the data link does.
        before = [1001] if route is LIVE else [1001, 1002]
        assert commands() == before
        again = await it.station.async_open_live(serial)
        assert isinstance(again, RtcLiveStream)
        async with again:
            await anext(again)
            async with again.async_talkback(talk) as speaker:
                with contextlib.suppress(CommunicationError):
                    await old.__aexit__(None, None, None)
                assert speaker.active
                assert commands() == [*before, 1001]
        await stream.aclose()
    assert commands() == [*before, 1001, 1002]


@pytest.mark.usefixtures("quick_stop")
@pytest.mark.parametrize("ending", ["lost", "closed"])
async def test_a_view_that_ends_ends_the_press_waiting_for_the_data_link(
    make: Make,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    ending: str,
) -> None:
    """The talk raises an error of the library at once, not when the link is up or its wait
    is over, and sends no start; the next view opens."""
    it = await make("T8215P2000012345", "1.0.0.0")
    it.station._login_country = lambda: "DE"
    talk = it.station.talkback(it.serial)
    assert talk is not None
    opener = it.station._rtc_live
    assert isinstance(opener, StationLiveOpener)
    ready, up = it.link.ready, asyncio.Event()

    async def later() -> object:
        await up.wait()
        return await ready()

    monkeypatch.setattr(it.link, "ready", later)

    async def press(view: RtcLiveStream) -> None:
        async with view.async_talkback(talk):
            pytest.fail("the speaker opened")

    async with asyncio.timeout(10):
        stream = await it.station.async_open_live(it.serial)
        assert isinstance(stream, RtcLiveStream)
        await anext(stream)
        pressed = asyncio.create_task(press(stream))
        await until(lambda: opener._speakers)
        if ending == "lost":
            await it.fake.break_link(LIVE_KIND)
        else:
            await stream.aclose()
        await until(lambda: opener.slot.holder is None and not opener._speakers)
        await asyncio.wait({pressed}, timeout=2)
        assert pressed.done()
        assert not pressed.cancelled()
        up.set()
        assert isinstance(pressed.exception(), UnsupportedError)
        assert it.fake.station.talkback_commands == []
        async with await it.station.async_open_live(it.serial) as again:
            await anext(again)
        await stream.aclose()


@asynccontextmanager
async def lost_view(
    make: Make,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    *,
    firmware: str = "3.3.7.5",
    talked: bool = True,
) -> AsyncIterator[tuple[Solo, StationLiveOpener]]:
    """A T8223 whose live call was lost during a talk, which the device does not stop. Up to
    3.3.7.5 the stop and the next open are both 1700 on the data link."""
    monkeypatch.setattr(talkback_mod, "REPLY_TIMEOUT", 0.6)
    on_live = firmware != "3.3.7.5"
    it = await make("T8223P2000012345", firmware, sealed=on_live, solo=on_live)
    # an idle close of the login between the two views would end the talk
    monkeypatch.setattr(it.station.session, "_idle_close", 60.0)
    it.station._login_country = lambda: "DE"
    talk = it.station.talkback(it.serial)
    assert talk is not None
    opener = it.station._rtc_live
    assert isinstance(opener, StationLiveOpener)
    async with asyncio.timeout(15):
        stream = await it.station.async_open_live(it.serial)
        assert isinstance(stream, RtcLiveStream)
        await anext(stream)
        async with AsyncExitStack() as stack:
            stack.push_async_callback(stream.aclose)
            if talked:
                old = stream.async_talkback(talk)
                await old.__aenter__()

                async def leave() -> None:
                    with contextlib.suppress(CommunicationError):
                        await old.__aexit__(None, None, None)

                stack.push_async_callback(leave)
            it.fake.station.talkback_stop_code = None
            await it.fake.break_link(LIVE_KIND)
            await until(lambda: opener.slot.holder is None)
            assert bool(opener._speakers) is talked
            yield it, opener


def opens(it: Solo) -> int:
    """The live opens (1700, ``commandType`` 1000) that came on the data link."""
    bodies = [json.loads(body) for kind, _, body in it.fake.commands if kind == 1700]
    return sum(body["commandType"] == 1000 for body in bodies)


def answer_stop(it: Solo) -> None:
    it.fake.station.send_receipt(1700, 0, dev_type=CHANNEL)


@pytest.mark.parametrize("stop", ["unanswered", "answered", "late"])
async def test_a_view_after_a_lost_one_does_not_lose_its_answer_to_the_talks_stop(
    make: Make,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    stop: str,
) -> None:
    """An answer names no send: the open goes out once the stop was answered or given up. A
    stop answered after that leaves the open its picture."""
    async with lost_view(make, monkeypatch) as (it, opener):
        opening = asyncio.create_task(it.station.async_open_live(it.serial))
        await asyncio.sleep(0.2)
        assert opener._speakers
        assert opens(it) == 1
        if stop == "answered":
            answer_stop(it)
            await until(lambda: opens(it) == 2)
            assert opener._speakers == {}
        elif stop == "late":
            await until(lambda: opener._speakers == {})
            answer_stop(it)
        async with await opening as again:
            assert (await anext(again)).is_keyframe
        assert opens(it) == 2


async def test_the_wait_for_the_stop_outlives_an_open_cancelled_in_it(
    make: Make,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The open after the cancelled one waits as well: the lost view is not the last one."""
    async with lost_view(make, monkeypatch) as (it, opener):
        opening = asyncio.create_task(it.station.async_open_live(it.serial))
        await until(lambda: it.fake.call_kinds().count(LIVE_KIND) == 2)
        await asyncio.sleep(0.1)
        opening.cancel()
        await asyncio.wait({opening})
        assert opening.cancelled()
        assert opener.slot.holder is None
        assert opener._speakers  # the stop still waits for its answer
        async with await it.station.async_open_live(it.serial) as again:
            assert (await anext(again)).is_keyframe
        assert opens(it) == 2


async def test_a_close_ends_an_open_that_waits_for_the_stop(
    make: Make,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with lost_view(make, monkeypatch) as (it, opener):
        opening = asyncio.create_task(it.station.async_open_live(it.serial))
        await until(lambda: it.fake.call_kinds().count(LIVE_KIND) == 2)
        await asyncio.sleep(0.1)
        await opener.close()
        await asyncio.wait({opening})
        assert isinstance(opening.exception(), CommunicationError)
        assert opens(it) == 1


async def test_a_live_image_after_a_lost_view_waits_for_the_stop(
    make: Make,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with lost_view(make, monkeypatch) as (it, _):
        image = await it.station.async_camera_image(it.serial, ImageSource.LIVE)
        assert image.data


@pytest.mark.usefixtures("quick_stop")
@pytest.mark.parametrize(("firmware", "talked"), [("3.3.7.6", True), ("3.3.7.5", False)])
async def test_an_open_waits_for_no_stop_on_another_call_and_without_a_talk(
    make: Make,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    *,
    firmware: str,
    talked: bool,
) -> None:
    """From 3.3.7.6 on the stop rode the lost live call: its wait does not hold up the next."""
    async with lost_view(make, monkeypatch, firmware=firmware, talked=talked) as (it, opener):
        monkeypatch.setattr(station_live_mod, "talks_freed", never_waits(opener))
        async with await it.station.async_open_live(it.serial) as again:
            assert (await anext(again)).is_keyframe
            assert bool(opener._speakers) is talked


def never_waits(opener: StationLiveOpener) -> Callable[[Speakers], Awaitable[None]]:
    async def check(speakers: Speakers) -> None:
        assert speakers is opener._speakers
        assert speakers == {}

    return check
