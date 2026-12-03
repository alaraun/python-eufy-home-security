"""Bounded, time-driven repetition of an accessory's native alarm test."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Final

REPEAT_INTERVAL_S: Final = 3.0
MAX_DURATION_S: Final = 30.0

type CanSend = Callable[[], bool]
type Pulse = Callable[[CanSend], Awaitable[float | None]]
type Stop[T] = Callable[[], Awaitable[T]]


class ManagedAlarm[T]:
    """One bounded operation, independent of native alarm state.

    ``pulse`` checks its predicate immediately before transmission, under
    the transport's command lock. It returns the monotonic transmission
    time after a successful command outcome, or None if nothing was sent.

    ``is_current`` checks the original connection and device binding.
    Both command callbacks must refuse automatic reconnection and stale
    bindings. ``stop`` must check these again before transmission.

    The owner serialises operations and preserves an outstanding command's
    receipt wait. It requests interruption through ``request_stop`` rather
    than cancelling the operation task.

    The scheduler bounds START submissions, not physical sound or transport
    completion time. Neither successful receipts nor the operation's
    lifetime confirm continuous audible output.
    """

    def __init__(
        self,
        pulse: Pulse,
        stop: Stop[T],
        is_current: Callable[[], bool],
        *,
        duration: float = MAX_DURATION_S,
    ) -> None:
        if not 0 < duration <= MAX_DURATION_S:
            raise ValueError("managed alarm duration outside the permitted range")

        self._pulse = pulse
        self._stop = stop
        self._is_current = is_current
        self._duration = duration
        self._stop_requested = asyncio.Event()
        self._started = False
        self._force_cleanup = False
        self.stop_result: T | None = None

    def request_stop(self, *, force_cleanup: bool = False) -> None:
        """Prevent further STARTs without abandoning an outstanding receipt.

        An explicit native STOP also requests cleanup when no START was sent.
        It never overrides the original connection and binding safeguards.
        """
        self._force_cleanup = self._force_cleanup or force_cleanup
        self._stop_requested.set()

    def recheck_binding(self) -> None:
        """Wake the operation when its original binding is no longer current."""
        if not self._is_current():
            self.request_stop()

    def _eligible(self) -> bool:
        return not self._stop_requested.is_set() and self._is_current()

    @staticmethod
    def _now() -> float:
        return asyncio.get_running_loop().time()

    def _can_send(self, deadline: float) -> bool:
        return self._eligible() and self._now() < deadline

    async def _wait_until(self, when: float) -> bool:
        if not self._eligible():
            return False

        delay = when - self._now()
        if delay > 0:
            try:
                async with asyncio.timeout(delay):
                    await self._stop_requested.wait()
            except TimeoutError:
                pass

        return self._eligible()

    async def run(self) -> None:
        """Run once, followed by one best-effort cleanup STOP when current."""
        if self._started:
            raise RuntimeError("managed alarm operation already started")

        self._started = True

        may_have_sent = False

        try:
            if not self._eligible():
                return

            initial_deadline = self._now() + REPEAT_INTERVAL_S
            may_have_sent = True

            sent_at = await self._pulse(lambda: self._can_send(initial_deadline))

            if sent_at is None:
                may_have_sent = False
                if self._eligible():
                    raise TimeoutError("initial managed alarm START was not sent")
                return

            expires_at = sent_at + self._duration
            scheduled_at = sent_at + REPEAT_INTERVAL_S

            while scheduled_at < expires_at and self._eligible():
                # Do not replay a slot missed during a previous command.
                if scheduled_at < self._now():
                    scheduled_at += REPEAT_INTERVAL_S
                    continue

                if not await self._wait_until(scheduled_at):
                    break

                deadline = min(
                    scheduled_at + REPEAT_INTERVAL_S,
                    expires_at,
                )

                if not self._can_send(deadline):
                    scheduled_at += REPEAT_INTERVAL_S
                    continue

                def can_send(deadline: float = deadline) -> bool:
                    return self._can_send(deadline)

                sent_at = await self._pulse(can_send)

                if sent_at is None:
                    scheduled_at += REPEAT_INTERVAL_S
                else:
                    # Preserve minimum spacing between actual transmissions.
                    scheduled_at = sent_at + REPEAT_INTERVAL_S

            if self._eligible():
                await self._wait_until(expires_at)

        finally:
            # Never reconnect just to stop an obsolete operation.
            if (may_have_sent or self._force_cleanup) and self._is_current():
                self.stop_result = await self._stop()
