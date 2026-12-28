"""``rtc/answers.py``: which command an answer is for, by itself and on each command route."""

from __future__ import annotations

import asyncio
import struct
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

import pytest

from eufy_home_security.exceptions import CommandRejectedError, DeviceTimeoutError
from eufy_home_security.p2p.session import StationSession
from eufy_home_security.p2p.xzyh import FrameType, encode_frame
from eufy_home_security.rtc import answers as answers_mod
from eufy_home_security.rtc import media_command as media_command_mod
from eufy_home_security.rtc.answers import AnswerOrder, Sent
from eufy_home_security.rtc.data_channel import DataMsgType
from eufy_home_security.rtc.media_command import MediaCommands
from eufy_home_security.rtc.talkback import REPLY_TIMEOUT
from eufy_home_security.testing.rtc import FakeRtcStation

from .test_data_call import next_command, open_call, station_end
from .test_link import _link, _wait_until, fake, make  # noqa: F401 - fixtures
from .test_media_call import StubSignaling, offer, pair

BELL = FrameType.DOORBELL_PAYLOAD
START, STOP = b'{"commandType":1001}', b'{"commandType":1002}'


def waiting(order: AnswerOrder, *, own: bool = False, kind: int = 1700) -> Sent:
    sent = order.add(kind)
    sent.waiting, sent.own = True, own
    return sent


async def test_answers_settle_the_sends_of_their_type_in_order() -> None:
    order = AnswerOrder()
    first, second, other = waiting(order), waiting(order), waiting(order, kind=1004)
    assert order.take(1700) is first
    assert not first.waiting
    assert order.take(1004) is other
    assert order.take(1700) is second
    assert order.take(1700) is None


async def test_a_late_answer_settles_its_own_send_only() -> None:
    order = AnswerOrder()
    given_up = order.add(1700)
    own = waiting(order, own=True)
    assert order.take(1700) is None
    assert own.waiting
    assert not given_up.waiting
    assert order.take(1700) is own


async def test_a_command_that_takes_any_answer_is_not_held_up_by_an_unanswered_one() -> None:
    """Its own answer, when it still comes, confirms nothing later."""
    order = AnswerOrder()
    order.add(1700)
    any_answer = waiting(order)
    assert order.take(1700) is any_answer
    own = waiting(order, own=True)
    assert order.take(1700) is None
    assert order.take(1700) is own


async def test_a_send_nobody_waits_for_is_forgotten_after_its_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    order = AnswerOrder()
    waits_on = waiting(order)
    waits_on.until = 0.0  # still waited for: kept whatever its age
    monkeypatch.setattr(answers_mod, "LATE_ANSWER", 0.03)
    order.add(1700)
    own = waiting(order, own=True)
    assert order.take(1700) is waits_on
    await asyncio.sleep(0.04)
    assert order.take(1700) is own


def test_a_late_answer_is_kept_past_an_unanswered_start_and_stop() -> None:
    """The real wait: the app's 20 s, longer than a start and its stop take to give up."""
    assert 2 * REPLY_TIMEOUT < answers_mod.LATE_ANSWER == 20.0


class Clock:
    """The running loop's clock, moved by hand (no await while it is in use)."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.now = 1000.0
        monkeypatch.setattr(asyncio.get_running_loop(), "time", lambda: self.now)


@pytest.mark.parametrize("unanswered", [1, 2, 3, 5])
@pytest.mark.parametrize("gaps", [(5.0,), (4.0, 6.0)], ids=["presses", "start-and-stop"])
async def test_commands_get_their_own_answers_again_20_s_after_the_last_unanswered_one(
    monkeypatch: pytest.MonkeyPatch, unanswered: int, gaps: tuple[float, ...]
) -> None:
    """The first sends are never answered, every later one at once; each caller gives up
    before the next send. A press and its stop share the type in the second case."""
    order, clock = AnswerOrder(), Clock(monkeypatch)
    last, confirmed, expected = 0.0, [], []
    for number in range(40):
        own = waiting(order, own=True)
        if number < unanswered:
            last = clock.now
        else:
            confirmed.append(order.take(1700) is own)
            expected.append(clock.now >= last + 20.0)
        own.waiting = False
        clock.now += gaps[number % len(gaps)]
    assert confirmed == expected
    assert not confirmed[0]
    assert confirmed[-1]


@pytest.mark.parametrize(("at", "confirms"), [(19.9, False), (20.0, True)])
async def test_a_late_answer_confirms_a_later_command_20_s_after_its_send(
    monkeypatch: pytest.MonkeyPatch, *, at: float, confirms: bool
) -> None:
    order, clock = AnswerOrder(), Clock(monkeypatch)
    order.add(1700)
    clock.now += at
    own = waiting(order, own=True)
    assert (order.take(1700) is own) is confirms


@pytest.mark.parametrize(("at", "confirms"), [(19.9, False), (20.0, True)])
async def test_or_20_s_after_an_earlier_command_that_was_given_up(
    monkeypatch: pytest.MonkeyPatch, *, at: float, confirms: bool
) -> None:
    """Sends at 0 s and 15 s; the answer at 16 s is booked to the first. One that comes for
    the second can confirm a third from 20 s on, 5 s after its own send."""
    order, clock = AnswerOrder(), Clock(monkeypatch)
    start = clock.now
    order.add(1700)
    clock.now = start + 15
    order.add(1700)
    clock.now = start + 16
    assert order.take(1700) is None
    clock.now = start + at
    own = waiting(order, own=True)
    assert (order.take(1700) is own) is confirms


async def test_a_send_that_did_not_go_out_owes_no_answer() -> None:
    order = AnswerOrder()
    lost, own = order.add(1700), waiting(order, own=True)
    order.remove(1700, lost)
    order.remove(1004, lost)  # no send of the type: nothing to forget
    assert order.take(1700) is own


# ── on the wire: a start answered after its caller gave up, its stop, the next start ─────


type Request = Callable[..., Awaitable[None]]
type Answer = Callable[[int], Awaitable[None]]
type Make = Callable[..., StationSession]


@asynccontextmanager
async def data_call(_fake: FakeRtcStation, _make: Make) -> AsyncIterator[tuple[Request, Answer]]:
    client, end = pair()
    station = station_end(end)
    call = await open_call(StubSignaling(offer()), client)

    async def request(body: bytes, **kwargs: Any) -> None:
        await call.request(BELL, body, channel=3, **kwargs)

    async def answer(code: int) -> None:
        frame = encode_frame(BELL, struct.pack("<i", code), bytes(6))
        await station.send_message(frame, msg_type=DataMsgType.COMMAND)

    try:
        yield request, answer
    finally:
        await call.close()
        await station.close()


@asynccontextmanager
async def live_call(_fake: FakeRtcStation, _make: Make) -> AsyncIterator[tuple[Request, Answer]]:
    client, end = pair()
    commands = MediaCommands(client, content_key="k" * 16, ssrc=1)

    async def request(body: bytes, **kwargs: Any) -> None:
        await commands.request(BELL, body, channel=3, **kwargs)

    async def answer(code: int) -> None:
        commands._answer(encode_frame(BELL, struct.pack("<i", code), bytes(6)))

    try:
        yield request, answer
    finally:
        await commands.close()
        await end.close()


@asynccontextmanager
async def data_link(server: FakeRtcStation, build: Make) -> AsyncIterator[tuple[Request, Answer]]:
    server.station.talkback_start_code = server.station.talkback_stop_code = None
    session = build()
    await session.async_get_params()

    async def request(body: bytes, **kwargs: Any) -> None:
        await _link(session).request(BELL, body, channel=3, **kwargs)

    async def answer(code: int) -> None:
        server.station.send_receipt(BELL, code, dev_type=3)

    yield request, answer


ROUTES = pytest.mark.parametrize("route", [data_call, data_link])


@ROUTES
async def test_a_late_start_answer_confirms_neither_the_stop_nor_the_next_start(
    fake: FakeRtcStation,  # noqa: F811
    make: Make,  # noqa: F811
    route: Any,
) -> None:
    async with asyncio.timeout(10), route(fake, make) as (send, answer):
        with pytest.raises(DeviceTimeoutError):
            await send(START, timeout=0.05, own_answer=True)
        stop = asyncio.ensure_future(send(STOP, timeout=2, own_answer=True))
        await asyncio.sleep(0.05)
        await answer(0)  # the start's
        await asyncio.sleep(0.1)
        assert not stop.done()
        await answer(0)
        await stop
        again = asyncio.ensure_future(send(START, timeout=2, own_answer=True))
        await asyncio.sleep(0.05)
        assert not again.done()
        await answer(-114)
        with pytest.raises(CommandRejectedError):
            await again


@pytest.mark.parametrize("route", [data_call, data_link, live_call])
async def test_quick_presses_after_unanswered_ones_are_confirmed_again(
    fake: FakeRtcStation,  # noqa: F811
    make: Make,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    route: Any,
) -> None:
    """Every press comes well within the wait of the one before."""
    monkeypatch.setattr(answers_mod, "LATE_ANSWER", 0.4)
    monkeypatch.setattr(media_command_mod, "LATE_ANSWER", 0.4)
    async with asyncio.timeout(5), route(fake, make) as (send, answer):
        for _ in range(2):
            with pytest.raises(DeviceTimeoutError):
                await send(START, timeout=0.02, own_answer=True)
        failed = 0
        while True:
            press = asyncio.ensure_future(send(START, timeout=0.1, own_answer=True))
            await asyncio.sleep(0.02)
            await answer(0)
            await asyncio.wait({press})
            if press.exception() is None:
                break
            failed += 1
        assert failed


@ROUTES
async def test_an_answer_that_comes_between_two_presses_is_used_up(
    fake: FakeRtcStation,  # noqa: F811
    make: Make,  # noqa: F811
    route: Any,
) -> None:
    async with asyncio.timeout(10), route(fake, make) as (send, answer):
        with pytest.raises(DeviceTimeoutError):
            await send(START, timeout=0.05, own_answer=True)
        await answer(0)
        await asyncio.sleep(0.1)
        again = asyncio.ensure_future(send(START, timeout=2, own_answer=True))
        await asyncio.sleep(0.05)
        assert not again.done()
        await answer(0)
        await again


@ROUTES
async def test_a_live_command_still_takes_the_next_answer_of_its_type(
    fake: FakeRtcStation,  # noqa: F811
    make: Make,  # noqa: F811
    route: Any,
) -> None:
    """An open the station never answered does not fail the next one."""
    async with asyncio.timeout(10), route(fake, make) as (send, answer):
        with pytest.raises(DeviceTimeoutError):
            await send(START, timeout=0.05)
        again = asyncio.ensure_future(send(START, timeout=2))
        await asyncio.sleep(0.05)
        await answer(0)
        await again


async def test_another_command_of_the_type_on_the_link_owes_its_answer_first(
    fake: FakeRtcStation,  # noqa: F811
    make: Make,  # noqa: F811
) -> None:
    fake.station.talkback_start_code = fake.station.talkback_stop_code = None
    session = make()
    await session.async_get_params()
    link = _link(session)
    link.send_command(STOP, frame_type=BELL)
    async with asyncio.timeout(5):
        start = asyncio.ensure_future(
            link.request(BELL, START, channel=3, timeout=2, own_answer=True)
        )
        await _wait_until(lambda: len(fake.station.talkback_commands) == 2)
        fake.station.send_receipt(BELL, 0, dev_type=3)
        await asyncio.sleep(0.1)
        assert not start.done()
        fake.station.send_receipt(BELL, 0, dev_type=3)
        await start


async def test_a_command_cancelled_while_it_leaves_still_owes_its_answer() -> None:
    client, end = pair()
    async with asyncio.timeout(5):
        station = station_end(end)
        call = await open_call(StubSignaling(offer()), client)
        try:
            first = asyncio.ensure_future(
                call.request(BELL, START, channel=3, timeout=2, own_answer=True)
            )
            await next_command(station)
            first.cancel()
            await asyncio.wait({first})
            second = asyncio.ensure_future(
                call.request(BELL, START, channel=3, timeout=2, own_answer=True)
            )
            await next_command(station)
            ok = encode_frame(BELL, struct.pack("<i", 0), bytes(6))
            await station.send_message(ok, msg_type=DataMsgType.COMMAND)
            await asyncio.sleep(0.05)
            assert not second.done()
            await station.send_message(ok, msg_type=DataMsgType.COMMAND)
            await second
        finally:
            await call.close()
            await station.close()


@pytest.mark.parametrize(("own", "confirmed"), [(True, False), (False, True)])
async def test_on_the_live_call_a_talk_command_keeps_its_late_answer_longer(
    monkeypatch: pytest.MonkeyPatch, *, own: bool, confirmed: bool
) -> None:
    """An answer after the window of a live command, within the one of a talk command."""
    monkeypatch.setattr("eufy_home_security.rtc.media_command.ANSWER_WINDOW", 0.05)
    client, end = pair()
    commands = MediaCommands(client, content_key="k" * 16, ssrc=1)
    try:
        async with asyncio.timeout(5):
            with pytest.raises(DeviceTimeoutError):
                await commands.request(BELL, START, channel=3, timeout=0.02, own_answer=own)
            await asyncio.sleep(0.06)
            again = asyncio.ensure_future(
                commands.request(BELL, START, channel=3, timeout=2, own_answer=own)
            )
            await asyncio.sleep(0.02)
            commands._answer(encode_frame(BELL, struct.pack("<i", 0), bytes(6)))
            await asyncio.sleep(0.02)
            assert again.done() is confirmed
            again.cancel()
            await asyncio.wait({again})
    finally:
        await commands.close()
        await end.close()
