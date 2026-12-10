"""Ending a background task from the code that owns it."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable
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
