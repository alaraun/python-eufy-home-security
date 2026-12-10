"""Ending a background task from the code that owns it."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import weakref
from collections.abc import Callable, Collection
from typing import Any


async def cancel_and_wait(task: asyncio.Task[Any]) -> None:
    """Cancel ``task`` and wait until it ended; its cancellation is not raised, any other
    exception it ends with is. A cancel of the calling task that lands during the wait
    is raised once the task ended (it is not swallowed with the task's own)."""
    current = asyncio.current_task()
    before = current.cancelling() if current is not None else 0
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await task
    if current is not None and current.cancelling() > before:
        raise asyncio.CancelledError


def log_failure(logger: logging.Logger, what: str) -> Callable[[asyncio.Task[Any]], None]:
    """A done callback that reads the task's error and logs it at DEBUG as ``<what> failed``,
    for a task whose error nobody else reads (a close that must not raise)."""

    def done(task: asyncio.Task[Any]) -> None:
        if not task.cancelled() and (exc := task.exception()) is not None:
            logger.debug("%s failed: %r", what, exc)

    return done


_REAPED: weakref.WeakSet[asyncio.Task[Any]] = weakref.WeakSet()


def cancel_reaped(task: asyncio.Task[Any], logger: logging.Logger, what: str) -> None:
    """Cancel ``task`` and log the error it ends with at DEBUG (:func:`log_failure`), also
    one it raises in place of the cancel; logged once however often it is cancelled. For
    a task whose error nobody else reads."""
    task.cancel()
    if task not in _REAPED:
        _REAPED.add(task)
        task.add_done_callback(log_failure(logger, what))


async def cancel_and_reap(
    tasks: Collection[asyncio.Task[Any]], logger: logging.Logger, what: str
) -> None:
    """Cancel ``tasks`` (:func:`cancel_reaped`) and wait until all ended; none of their
    errors is raised. A cancel of the caller during the wait is raised; the errors are
    still read when the tasks end."""
    for task in tasks:
        cancel_reaped(task, logger, what)
    if tasks:
        await asyncio.wait(tasks)
