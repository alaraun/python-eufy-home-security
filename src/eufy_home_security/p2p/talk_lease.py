"""One talk on a live view, whatever carries it: start, talk limit, stop.

:class:`TalkLease` runs a talk as the eufy app does: the start command, then the speaker, at
most ``limit`` seconds of it, the speaker closed, then the stop command, once, also after a
start the camera refused. **[declared: eufy app]**; see docs/protocol/media.md, *Talkback*.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Protocol

from ..exceptions import EufySecurityError, UnsupportedError

_LOGGER = logging.getLogger(__name__)

TALK_ENDED = "The talkback stream has ended"


class LeasedSpeaker(Protocol):
    """What a lease needs of its speaker."""

    @property
    def active(self) -> bool: ...

    def close(self, reason: str = ...) -> None: ...


class TalkLease[S: LeasedSpeaker]:
    """One talk with ``speaker``. ``send_start`` sends the start command and waits for its
    answer, calling its argument once the command goes out; ``send_stop`` sends the stop and
    waits for its answer (None: the app sends none). ``limit``: seconds the talk may last
    after the start."""

    def __init__(
        self,
        speaker: S,
        *,
        send_start: Callable[[Callable[[], None]], Awaitable[None]] | None,
        send_stop: Callable[[], Awaitable[None]] | None,
        limit: float | None,
        log_name: str,
    ) -> None:
        self._speaker = speaker
        self._start = send_start
        self._stop = send_stop
        self._limit = limit
        self._log_name = log_name
        self._start_sent = False
        self._stopping: asyncio.Task[None] | None = None
        self._timer: asyncio.TimerHandle | None = None

    @contextlib.asynccontextmanager
    async def hold(self) -> AsyncIterator[S]:
        """Run the talk: the start on entry, the stop on exit, cancellation included. An
        error of the stop is raised unless the block already raises one."""
        try:
            if self._start is not None:
                await self._start(self._mark_sent)
            if not self._speaker.active:
                raise UnsupportedError(TALK_ENDED)
            if self._limit is not None:
                loop = asyncio.get_running_loop()
                self._timer = loop.call_later(self._limit, self._reach_limit, self._limit)
            yield self._speaker
        except BaseException:
            with contextlib.suppress(EufySecurityError):
                await self._finish()
            raise
        else:
            await self._finish()

    def end(self, reason: str) -> asyncio.Task[None]:
        """Close the speaker with ``reason`` and send the stop now, unless it went out
        already: the exit, the limit and a closing view share one stop. Returns the task that
        sends it, started before this returns."""
        self._cancel_timer()
        self._speaker.close(reason)
        if self._stopping is None:
            loop = asyncio.get_running_loop()
            self._stopping = asyncio.Task(self._send_stop(), loop=loop, eager_start=True)
        return self._stopping

    def abandon(self, reason: str) -> None:
        """Close the speaker with ``reason``; no stop is sent from here on."""
        self._cancel_timer()
        self._speaker.close(reason)
        self._stop = None

    def _mark_sent(self) -> None:
        self._start_sent = True

    def _cancel_timer(self) -> None:
        if self._timer is not None:
            self._timer.cancel()

    def _reach_limit(self, seconds: float) -> None:
        _LOGGER.debug("%s: talkback reached its %.0f s limit", self._log_name, seconds)
        self.end(f"Talkback reached its {seconds:.0f} s limit")

    async def _finish(self) -> None:
        await self.end(TALK_ENDED)

    async def _send_stop(self) -> None:
        if self._start_sent and self._stop is not None:
            await self._stop()


__all__ = ["TALK_ENDED", "LeasedSpeaker", "TalkLease"]
