"""``rtc/_tasks.py``: cancelling a background task without losing the caller's own cancel."""

from __future__ import annotations

import asyncio
import gc
import logging
import weakref
from collections.abc import AsyncIterator, Callable, Coroutine
from typing import Any

import pytest

from eufy_home_security.rtc import _tasks as _tasks_module
from eufy_home_security.rtc._tasks import (
    cancel_and_reap,
    cancel_and_wait,
    finish,
    log_failure,
    run_to_end,
)
from tests.awaited_close import ALL_WAYS, Close

LOGGER = logging.getLogger("tests.rtc.reap")


async def converts_its_cancel(release: asyncio.Event | None = None) -> None:
    """Runs until cancelled, then fails instead (after ``release`` when given)."""
    try:
        await asyncio.Event().wait()
    except asyncio.CancelledError:
        if release is not None:
            await release.wait()
        raise ValueError("cancel turned into an error") from None


def reaped_lines(caplog: pytest.LogCaptureFixture) -> list[tuple[int, str]]:
    return [(r.levelno, r.getMessage()) for r in caplog.records if r.name == LOGGER.name]


@pytest.fixture
async def loop_errors() -> AsyncIterator[list[dict[str, Any]]]:
    """What reaches the running loop's exception handler."""
    seen: list[dict[str, Any]] = []
    asyncio.get_running_loop().set_exception_handler(lambda _loop, ctx: seen.append(ctx))
    yield seen
    asyncio.get_running_loop().set_exception_handler(None)


async def settle() -> None:
    gc.collect()
    await asyncio.sleep(0)
    await asyncio.sleep(0)


CONVERTED = (logging.DEBUG, "closing it failed: ValueError('cancel turned into an error')")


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


async def test_cancel_and_reap_reads_an_error_the_cancel_turns_into(
    loop_errors: list[dict[str, Any]], caplog: pytest.LogCaptureFixture
) -> None:
    """A task that fails on its cancel: the error is not raised to the closer, it is read
    and logged at DEBUG, nothing reaches the loop's exception handler."""
    caplog.set_level(logging.DEBUG, logger=LOGGER.name)
    task = asyncio.get_running_loop().create_task(converts_its_cancel())
    await asyncio.sleep(0)
    await cancel_and_reap([task], LOGGER, "closing it")
    assert reaped_lines(caplog) == [CONVERTED]  # logged by the time the wait returns
    ref = weakref.ref(task)
    del task
    await settle()
    assert loop_errors == []
    assert ref() is None  # the once-per-task guard keeps no reaped task alive


@pytest.mark.parametrize("ending", ["cancelled", "failed-before", "returned-before"])
async def test_cancel_and_reap_logs_only_an_error(
    loop_errors: list[dict[str, Any]], caplog: pytest.LogCaptureFixture, ending: str
) -> None:
    """A task that ends by the cancel or had returned logs nothing; one that had already
    failed logs its error once."""
    caplog.set_level(logging.DEBUG, logger=LOGGER.name)

    async def work() -> None:
        if ending == "cancelled":
            await asyncio.Event().wait()
        if ending == "failed-before":
            raise ValueError("early")

    task = asyncio.get_running_loop().create_task(work())
    await asyncio.sleep(0)
    await cancel_and_reap([task], LOGGER, "closing it")
    assert task.done()
    del task
    await settle()
    assert loop_errors == []
    expected = [(logging.DEBUG, "closing it failed: ValueError('early')")]
    assert reaped_lines(caplog) == (expected if ending == "failed-before" else [])


async def test_a_cancel_of_the_closer_still_reads_the_error(
    loop_errors: list[dict[str, Any]], caplog: pytest.LogCaptureFixture
) -> None:
    """The closer is cancelled while it waits: its cancel is raised, and the error the task
    ends with later is still read and logged."""
    caplog.set_level(logging.DEBUG, logger=LOGGER.name)
    release = asyncio.Event()
    task = asyncio.get_running_loop().create_task(converts_its_cancel(release))
    await asyncio.sleep(0)
    closer = asyncio.get_running_loop().create_task(cancel_and_reap([task], LOGGER, "closing it"))
    await asyncio.sleep(0)
    closer.cancel()
    await asyncio.wait({closer})
    assert closer.cancelled()
    assert not task.done()
    release.set()
    await asyncio.wait({task})
    del task
    await settle()
    assert loop_errors == []
    assert reaped_lines(caplog) == [CONVERTED]


async def test_cancel_and_reap_waits_until_every_task_ended(
    loop_errors: list[dict[str, Any]], caplog: pytest.LogCaptureFixture
) -> None:
    """The closer returns only after the last task ended, not after the first."""
    caplog.set_level(logging.DEBUG, logger=LOGGER.name)
    release = asyncio.Event()
    loop = asyncio.get_running_loop()
    quick = loop.create_task(converts_its_cancel())
    slow = loop.create_task(converts_its_cancel(release))
    await asyncio.sleep(0)
    closer = loop.create_task(cancel_and_reap([quick, slow], LOGGER, "closing it"))
    for _ in range(5):
        await asyncio.sleep(0)
    assert quick.done()
    assert not slow.done()
    assert not closer.done()
    release.set()
    async with asyncio.timeout(1):
        await closer
    assert slow.done()
    del quick, slow
    await settle()
    assert loop_errors == []
    assert reaped_lines(caplog) == [CONVERTED, CONVERTED]


async def test_a_task_reaped_by_two_closers_is_logged_once(
    loop_errors: list[dict[str, Any]], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger=LOGGER.name)
    task = asyncio.get_running_loop().create_task(converts_its_cancel())
    await asyncio.sleep(0)
    await asyncio.gather(
        cancel_and_reap([task], LOGGER, "closing it"),
        cancel_and_reap([task], LOGGER, "closing it"),
    )
    del task
    await settle()
    assert loop_errors == []
    assert reaped_lines(caplog) == [CONVERTED]


async def test_cancel_and_reap_of_no_task_returns() -> None:
    async with asyncio.timeout(1):
        await cancel_and_reap([], LOGGER, "closing it")


async def test_a_cancel_during_finish_reads_the_tasks_own_error(
    loop_errors: list[dict[str, Any]],
) -> None:
    release = asyncio.Event()
    inner = asyncio.create_task(converts_its_cancel(release))
    await asyncio.sleep(0)
    inner.cancel()
    outer = asyncio.create_task(finish(inner))
    await asyncio.sleep(0)
    outer.cancel()
    await asyncio.sleep(0)
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await outer
    del inner
    await settle()
    assert loop_errors == []


@pytest.mark.parametrize("fails", [False, True])
async def test_a_close_runs_past_every_cancel_and_then_ends_cancelled(
    loop_errors: list[dict[str, Any]], caplog: pytest.LogCaptureFixture, fails: bool
) -> None:
    caplog.set_level(logging.DEBUG, logger=LOGGER.name)
    release, steps = asyncio.Event(), []

    async def close() -> None:
        steps.append("begun")
        await release.wait()
        steps.append("ended")
        if fails:
            raise ValueError("cancel turned into an error")

    closer = asyncio.create_task(run_to_end(close(), LOGGER, "closing it"))
    await asyncio.sleep(0)
    for _ in range(3):
        closer.cancel()
        await asyncio.sleep(0)
        assert not closer.done()
    release.set()
    await asyncio.wait({closer})
    assert closer.cancelled()
    assert steps == ["begun", "ended"]
    await settle()
    assert reaped_lines(caplog) == ([CONVERTED] if fails else [])
    assert loop_errors == []


async def test_a_close_begins_at_once_and_raises_its_own_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger=LOGGER.name)
    steps: list[str] = []

    async def close() -> None:
        steps.append("begun")
        raise ValueError("boom")

    coro = run_to_end(close(), LOGGER, "closing it")
    with pytest.raises(ValueError, match="boom"):
        coro.send(None)  # no turn of the loop
    assert steps == ["begun"]
    assert reaped_lines(caplog) == []


@pytest.mark.parametrize("through", ALL_WAYS)
@pytest.mark.parametrize("nested", [False, True], ids=["close", "close in a close"])
@pytest.mark.parametrize("ends", ["wait", "reap"])
async def test_a_close_does_not_wait_for_the_task_that_waits_for_it(
    through: Callable[[Close], Coroutine[Any, Any, None]], nested: bool, ends: str
) -> None:
    """It still waits for every other task it ends, and that task ends cancelled after it."""
    steps: list[str] = []
    release = asyncio.Event()

    async def slow() -> None:
        try:
            await asyncio.Event().wait()
        finally:
            await release.wait()
            steps.append("other ended")

    async def end() -> None:
        if ends == "wait":
            await cancel_and_wait(waiting)
            await cancel_and_wait(other)
        else:
            await cancel_and_reap([waiting, other], LOGGER, "it")
        steps.append("closed")

    async def outer() -> None:
        await run_to_end(end(), LOGGER, "closing the part")

    async def runs() -> None:
        await through(lambda: run_to_end(outer() if nested else end(), LOGGER, "closing it"))
        steps.append("ran on")

    other = asyncio.create_task(slow())
    waiting = asyncio.create_task(runs())
    await asyncio.sleep(0.01)
    assert steps == []
    release.set()
    done, _ = await asyncio.wait({waiting}, timeout=2)
    assert done
    assert waiting.cancelled()
    assert steps == ["other ended", "closed"]


@pytest.mark.parametrize("fails", [False, True])
async def test_a_task_cancelled_by_a_close_without_a_wait_does_not_run_on(
    caplog: pytest.LogCaptureFixture, fails: bool
) -> None:
    caplog.set_level(logging.DEBUG, logger=LOGGER.name)
    steps: list[str] = []

    async def close() -> None:
        await cancel_and_wait(task)
        if fails:
            raise ValueError("cancel turned into an error")

    async def closes() -> None:
        try:
            await run_to_end(close(), LOGGER, "closing it")
            steps.append("ran on")
        finally:
            await asyncio.sleep(0)  # no second cancel is due
            steps.append("ended")

    task = asyncio.create_task(closes())
    await asyncio.wait({task})
    assert task.cancelled()
    assert steps == ["ended"]
    assert reaped_lines(caplog) == ([CONVERTED] if fails else [])


async def test_outside_a_close_a_task_is_cancelled_at_once() -> None:
    task = asyncio.create_task(asyncio.Event().wait())
    await asyncio.sleep(0)
    loop = asyncio.get_running_loop()
    waiting = asyncio.Task(cancel_and_wait(task), loop=loop, eager_start=True)
    assert task.cancelling() == 1
    await waiting


async def test_only_the_close_a_task_waits_for_leaves_it_out() -> None:
    """Another close, the same one run again later and a task the close started wait for it."""
    steps: list[str] = []
    began = asyncio.Event()

    async def closes_then_ends_slowly() -> None:
        await run_to_end(start_one(), LOGGER, "closing it")
        began.set()
        try:
            await asyncio.Event().wait()
        finally:
            try:  # both cancel it, one a loop step after the other
                await finish(asyncio.create_task(asyncio.sleep(0.01)))
            finally:
                steps.append("ended")

    async def start_one() -> None:
        started.append(asyncio.create_task(later()))

    async def later() -> None:
        await began.wait()
        await cancel_and_wait(task)
        steps.append("the started task waited")

    async def close() -> None:
        await cancel_and_wait(task)
        steps.append("the later close waited")

    started: list[asyncio.Task[None]] = []
    task = asyncio.create_task(closes_then_ends_slowly())
    async with asyncio.timeout(2):
        await began.wait()
        await run_to_end(close(), LOGGER, "closing it")
        await started[0]
    assert steps[0] == "ended"
    assert sorted(steps[1:]) == ["the later close waited", "the started task waited"]


async def test_a_finished_close_keeps_no_task_alive() -> None:
    async def close() -> None:
        await asyncio.sleep(0)

    async def closes() -> None:
        await run_to_end(close(), LOGGER, "closing it")

    task = asyncio.create_task(closes())
    await task
    gone = weakref.ref(task)
    del task
    await settle()
    assert gone() is None
    assert not _tasks_module._CALLERS
