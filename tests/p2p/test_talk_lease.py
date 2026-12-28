"""``p2p/talk_lease.py``: one start, one stop, whoever ends the talk."""

from __future__ import annotations

import asyncio
from collections.abc import Callable

import pytest

from eufy_home_security.exceptions import CommandRejectedError
from eufy_home_security.p2p.talk_lease import TALK_ENDED, TalkLease


class Speaker:
    def __init__(self, log: list[str]) -> None:
        self.log = log
        self.reason: str | None = None

    @property
    def active(self) -> bool:
        return self.reason is None

    def close(self, reason: str = "") -> None:
        if self.reason is None:
            self.log.append("closed")
            self.reason = reason


class Rig:
    def __init__(self, limit: float | None = None) -> None:
        self.log: list[str] = []
        self.answer = asyncio.Event()
        self.answer.set()
        self.error: Exception | None = None
        self.speaker = Speaker(self.log)
        self.lease = TalkLease(
            self.speaker,
            send_start=self.start,
            send_stop=self.stop,
            limit=limit,
            log_name="T8030***",
        )

    async def start(self, sent: Callable[[], None]) -> None:
        self.log.append("start")
        sent()

    async def stop(self) -> None:
        self.log.append("stop")
        await self.answer.wait()
        if self.error is not None:
            raise self.error

    async def talk(self) -> None:
        async with self.lease.hold():
            self.log.append("speaking")


ONE_TALK = ["start", "speaking", "closed", "stop"]


async def test_the_exit_closes_the_speaker_then_stops_with_the_default_reason() -> None:
    rig = Rig()
    await rig.talk()
    assert rig.log == ONE_TALK
    assert rig.speaker.reason == TALK_ENDED


async def test_the_stop_leaves_in_the_step_that_ends_the_talk() -> None:
    """A cancel in the next step then finds it sent."""
    rig = Rig()
    rig.answer.clear()
    task = asyncio.create_task(rig.talk())
    await asyncio.sleep(0)
    assert rig.log == ONE_TALK
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert rig.log == ONE_TALK


async def test_a_stop_under_way_is_shared_and_its_error_reaches_the_talk() -> None:
    rig = Rig()
    rig.answer.clear()
    rig.error = CommandRejectedError(1006, -1)
    task = asyncio.create_task(rig.talk())
    await asyncio.sleep(0)
    stopping = rig.lease.end("The live view was closed")
    assert not stopping.done()
    rig.answer.set()
    with pytest.raises(CommandRejectedError):
        await task
    assert stopping.exception() is rig.error
    assert rig.log == ONE_TALK


async def test_the_error_of_the_block_outranks_the_stops() -> None:
    rig = Rig()
    rig.error = CommandRejectedError(1006, -1)
    with pytest.raises(KeyError):
        async with rig.lease.hold():
            raise KeyError
    assert rig.log == ["start", "closed", "stop"]


async def test_the_limit_and_the_exit_send_one_stop() -> None:
    rig = Rig(limit=0.02)
    async with asyncio.timeout(5):
        async with rig.lease.hold():
            while rig.speaker.active:
                await asyncio.sleep(0.005)
    assert rig.log == ["start", "closed", "stop"]
    assert "limit" in (rig.speaker.reason or "")


async def test_an_abandoned_talk_sends_no_stop() -> None:
    rig = Rig()
    async with rig.lease.hold():
        rig.lease.abandon("gone")
    assert rig.log == ["start", "closed"]
