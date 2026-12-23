"""Run a coroutine on an event loop whose clock jumps to the next timer.

:func:`run_virtual` lets a test cover hours of the client's timers at once: a loop with nothing
ready moves its clock instead of sleeping. Work handed to a thread runs on the spot, so the clock
never moves past it. For code whose only peers are in the process (:class:`FakeCloud`).
"""

from __future__ import annotations

import asyncio
import selectors
from collections.abc import Callable, Coroutine
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any


class _Selector(selectors.DefaultSelector):
    """Reports what is ready now; a wait moves :attr:`now` on instead."""

    now = 1000.0

    def select(self, timeout: float | None = None) -> list[tuple[selectors.SelectorKey, int]]:
        ready = super().select(0)
        if not ready:
            if timeout is None:
                raise RuntimeError("nothing is ready and no timer is set: the test would hang")
            self.now += max(0.0, timeout)
        return ready


class _Inline(ThreadPoolExecutor):
    def submit[T](self, fn: Callable[..., T], /, *args: Any, **kwargs: Any) -> Future[T]:
        done: Future[T] = Future()
        try:
            done.set_result(fn(*args, **kwargs))
        except Exception as err:
            done.set_exception(err)
        return done


class VirtualLoop(asyncio.SelectorEventLoop):
    def __init__(self) -> None:
        self._virtual = _Selector()
        super().__init__(self._virtual)
        self.set_default_executor(_Inline(1))

    def time(self) -> float:
        return self._virtual.now


def run_virtual[T](main: Coroutine[Any, Any, T]) -> T:
    """Run ``main`` on a :class:`VirtualLoop`; fails when it leaves a task behind."""

    async def checked() -> T:
        result = await main
        left = asyncio.all_tasks() - {asyncio.current_task()}
        assert not left, f"tasks left running: {left}"
        return result

    with asyncio.Runner(loop_factory=VirtualLoop) as runner:
        return runner.run(checked())
