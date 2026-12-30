"""Ending a background task from the code that owns it."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import weakref
from collections.abc import Callable, Collection, Coroutine
from typing import Any

_CALLERS: weakref.WeakKeyDictionary[asyncio.Task[Any], weakref.ref[asyncio.Task[Any]]] = (
    weakref.WeakKeyDictionary()
)
"""The task that waits for each close :func:`run_to_end` runs."""


def cancel_awaitable(task: asyncio.Task[Any]) -> bool:
    """Cancel ``task``; whether it can be waited for. Not from a close ``task`` itself waits
    for, directly or by awaiting the task that does: its cancel then reaches the close's
    caller at once (after :func:`caller_waits`). Such a task ends, cancelled, after the
    close."""
    callers: list[asyncio.Task[Any]] = []
    at = asyncio.current_task()
    while at is not None and (caller := _CALLERS.get(at)) is not None:
        if (at := caller()) is not None:
            callers.append(at)
    before = [each.cancelling() for each in callers]
    task.cancel()
    return [each.cancelling() for each in callers] == before


async def caller_waits() -> None:
    """In a close, before it cancels a task (:func:`cancel_awaitable`): let the running loop
    step end. A task that started the close eagerly, however many eager tasks deep, awaits
    its caller only from then on. Outside a close this does not wait."""
    if asyncio.current_task() in _CALLERS:
        await asyncio.sleep(0)


async def cancel_and_wait(task: asyncio.Task[Any]) -> None:
    """Cancel ``task`` and wait until it ended, if it can be waited for
    (:func:`cancel_awaitable`); its cancellation is not raised, any other exception it ends
    with is. A cancel of the calling task that lands during the wait is raised once the task
    ended (it is not swallowed with the task's own)."""
    await caller_waits()
    current = asyncio.current_task()
    before = current.cancelling() if current is not None else 0
    if not cancel_awaitable(task):
        return
    with contextlib.suppress(asyncio.CancelledError):
        await task
    if current is not None and current.cancelling() > before:
        raise asyncio.CancelledError


async def finish(task: asyncio.Task[Any]) -> None:
    """Wait for ``task`` to end. A cancel meanwhile does not stop the wait; it is raised
    once the task has ended."""
    cancelled = False
    while not task.done():
        try:
            await asyncio.wait({task})
        except asyncio.CancelledError:
            cancelled = True
    if cancelled:
        if not task.cancelled():
            task.exception()  # read: the cancel wins over the task's own error
        raise asyncio.CancelledError


async def run_to_end(coro: Coroutine[Any, Any, None], logger: logging.Logger, what: str) -> None:
    """Run ``coro``, a close, in a task of its own, begun at once, and wait until it ended,
    however often the caller is cancelled meanwhile. The cancel is raised then, and an error
    of ``coro`` logged at DEBUG (:func:`log_failure`); without a cancel its error is raised.

    The caller may be a task ``coro`` ends, or one such a task awaits
    (:func:`cancel_awaitable`). ``coro`` never ends when such a task waits for the caller
    again once cancelled, as an :class:`asyncio.TaskGroup` with the caller in it does."""
    caller = asyncio.current_task()

    async def closing() -> None:
        this = asyncio.current_task()
        if this is not None and caller is not None:
            _CALLERS[this] = weakref.ref(caller)
        await coro

    task = asyncio.Task(closing(), loop=asyncio.get_running_loop(), eager_start=True)
    try:
        await finish(task)
    except asyncio.CancelledError:
        log_failure(logger, what)(task)
        raise
    task.result()


def log_failure(logger: logging.Logger, what: str) -> Callable[[asyncio.Task[Any]], None]:
    """A done callback that reads the task's error and logs it at DEBUG as ``<what> failed``,
    for a task whose error nobody else reads (a close that must not raise)."""

    def done(task: asyncio.Task[Any]) -> None:
        if not task.cancelled() and (exc := task.exception()) is not None:
            logger.debug("%s failed: %r", what, exc)

    return done


_REAPED: weakref.WeakSet[asyncio.Task[Any]] = weakref.WeakSet()


def cancel_reaped(task: asyncio.Task[Any], logger: logging.Logger, what: str) -> bool:
    """Cancel ``task`` and log the error it ends with at DEBUG (:func:`log_failure`), also
    one it raises in place of the cancel; logged once however often it is cancelled. For
    a task whose error nobody else reads. Returns whether it can be waited for
    (:func:`cancel_awaitable`)."""
    awaitable = cancel_awaitable(task)
    if task not in _REAPED:
        _REAPED.add(task)
        task.add_done_callback(log_failure(logger, what))
    return awaitable


async def cancel_and_reap(
    tasks: Collection[asyncio.Task[Any]], logger: logging.Logger, what: str
) -> None:
    """Cancel ``tasks`` (:func:`cancel_reaped`) and wait until all that can be waited for
    ended; none of their errors is raised. A cancel of the caller during the wait is raised;
    the errors are still read when the tasks end."""
    await caller_waits()
    if waited := [task for task in tasks if cancel_reaped(task, logger, what)]:
        await asyncio.wait(waited)
