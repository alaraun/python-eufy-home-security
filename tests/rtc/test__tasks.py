"""``rtc/_tasks.py``: cancelling a background task without losing the caller's own cancel."""

from __future__ import annotations

import asyncio

import pytest

from eufy_home_security.rtc._tasks import cancel_and_wait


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
