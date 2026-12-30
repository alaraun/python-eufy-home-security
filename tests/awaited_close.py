"""The ways a task can await a close that ends the task."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine
from typing import Any

type Close = Callable[[], Coroutine[Any, Any, None]]


async def itself(close: Close) -> None:
    await close()


async def a_task(close: Close) -> None:
    await asyncio.create_task(close())


async def a_gather(close: Close) -> None:
    await asyncio.gather(close())


async def an_eager_task(close: Close) -> None:
    """The close begins before anything awaits its task."""
    await asyncio.Task(close(), loop=asyncio.get_running_loop(), eager_start=True)


async def an_eager_task_in_an_eager_task(close: Close) -> None:
    await an_eager_task(lambda: an_eager_task(close))


async def an_eager_gather(close: Close) -> None:
    loop = asyncio.get_running_loop()
    await asyncio.gather(asyncio.Task(close(), loop=loop, eager_start=True))


WAYS = (itself, a_task, an_eager_task)
ALL_WAYS = (*WAYS, a_gather, an_eager_task_in_an_eager_task, an_eager_gather)
