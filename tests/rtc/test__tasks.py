"""``rtc/_tasks.py``: cancelling a background task without losing the caller's own cancel."""

from __future__ import annotations

import asyncio
import gc
import logging
from typing import Any

import pytest

from eufy_home_security.rtc._tasks import cancel_and_wait, log_failure


async def test_the_task_ends_and_its_cancel_is_not_raised() -> None:
    task = asyncio.get_running_loop().create_task(asyncio.Event().wait())
    await asyncio.sleep(0)
    await cancel_and_wait(task)
    assert task.cancelled()


async def test_a_cancel_of_the_caller_during_the_wait_is_raised() -> None:
    task = asyncio.get_running_loop().create_task(asyncio.Event().wait())
    done: list[str] = []

    async def owner() -> None:
        await cancel_and_wait(task)
        done.append("returned")

    closer = asyncio.get_running_loop().create_task(owner())
    await asyncio.sleep(0)  # the owner waits for the task, whose cancel is pending
    closer.cancel()
    await asyncio.wait({closer})
    assert closer.cancelled()
    assert task.cancelled()
    assert done == []


async def test_a_caller_already_cancelled_finishes_its_cleanup() -> None:
    """A cancel the caller is already handling is not raised again by the helper."""
    task = asyncio.get_running_loop().create_task(asyncio.Event().wait())
    steps: list[str] = []

    async def owner() -> None:
        try:
            await asyncio.Event().wait()
        finally:
            await cancel_and_wait(task)
            steps.append("cleaned up")

    runner = asyncio.get_running_loop().create_task(owner())
    await asyncio.sleep(0)
    runner.cancel()
    await asyncio.wait({runner})
    assert runner.cancelled()
    assert steps == ["cleaned up"]


async def test_a_task_that_failed_raises_its_error() -> None:
    async def fail() -> None:
        raise ValueError("boom")

    task = asyncio.get_running_loop().create_task(fail())
    await asyncio.sleep(0)
    with pytest.raises(ValueError, match="boom"):
        await cancel_and_wait(task)


@pytest.mark.parametrize("ending", ["error", "cancel", "return"])
async def test_log_failure_reads_an_error_and_logs_only_an_error(
    caplog: pytest.LogCaptureFixture, ending: str
) -> None:
    """The callback reads the task's error and logs it at DEBUG; a cancelled or finished
    task logs nothing; nothing reaches the loop's exception handler."""
    logger = logging.getLogger("tests.rtc.log_failure")
    caplog.set_level(logging.DEBUG, logger=logger.name)
    loop = asyncio.get_running_loop()
    seen: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _loop, ctx: seen.append(ctx))

    async def work() -> None:
        if ending == "cancel":
            await asyncio.Event().wait()
        await asyncio.sleep(0)
        if ending == "error":
            raise ValueError("boom")

    try:
        task = loop.create_task(work())
        task.add_done_callback(log_failure(logger, "closing the thing"))
        await asyncio.sleep(0)
        if ending == "cancel":
            task.cancel()
        await asyncio.wait({task})
        del task
        gc.collect()
        await asyncio.sleep(0)
    finally:
        loop.set_exception_handler(None)
    assert seen == []
    expected = ["closing the thing failed: ValueError('boom')"] if ending == "error" else []
    assert [r.getMessage() for r in caplog.records if r.name == logger.name] == expected
    assert all(r.levelno == logging.DEBUG for r in caplog.records if r.name == logger.name)
