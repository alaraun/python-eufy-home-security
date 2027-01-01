"""A managed accessory alarm: an accessory's alarm test repeated for a bounded time
(:class:`ManagedAlarms`, :meth:`Station.async_start_managed_alarm`)."""

from __future__ import annotations

import asyncio
import functools
import logging
import math
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from .._logging import redact_serial
from ..events import EventBus, ManagedAlarmChanged, ManagedAlarmEnd
from ..exceptions import (
    EufySecurityError,
    ManagedAlarmActiveError,
    ManagedAlarmEndedError,
    StationUnreachableError,
)
from ..p2p.session import CommandOutcome
from ..rtc._tasks import caller_waits, cancel_awaitable

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ManagedAlarm:
    """A running managed alarm (:attr:`Station.managed_alarm`): the device, its duration
    and spacing in seconds, and when it started and ends (UTC, the host clock)."""

    device_sn: str
    duration: float
    interval: float
    started_at: datetime
    ends_at: datetime


class ManagedOwner(Protocol):
    """The station members a :class:`ManagedAlarms` uses."""

    _bus: EventBus
    _log_name: str

    @property
    def serial(self) -> str: ...


class AlarmCommands(Protocol):
    """The device alarm requests a :class:`ManagedAlarms` sends (the alarm test's own)."""

    async def trigger_device_alarm(self, device_sn: str) -> CommandOutcome: ...

    async def stop_device_alarm(self, device_sn: str) -> CommandOutcome: ...


@dataclass(slots=True)
class _Run:
    state: ManagedAlarm
    begin: float
    """The start on the event loop's clock; start ``n`` is due at ``begin + n * interval``."""
    deadline: float
    """The end on the event loop's clock."""
    started: asyncio.Future[None]
    """Done after the first start's result, or at the end when that never came."""
    end: tuple[ManagedAlarmEnd, EufySecurityError | None] | None = None
    """Set once the repeat stops: why, and the error that ended it."""
    failure: BaseException | None = None
    closing: bool = False
    """The station closes: no final stop, also for an end that came first."""
    announced: bool = False
    stop_outcome: CommandOutcome | None = None
    stop_error: EufySecurityError | None = None

    def ended(self) -> bool:
        """Whether the repeat stopped (``end`` set); a call, so each read is fresh."""
        return self.end is not None


class ManagedAlarms:
    """A station's managed alarm: at most one at a time, its requests sent in turn by
    one task."""

    def __init__(self, station: ManagedOwner, alarms: AlarmCommands) -> None:
        self._station = station
        self._alarms = alarms
        self._run: _Run | None = None
        self.task: asyncio.Task[None] | None = None
        """The running repeat; None when none runs."""

    @property
    def state(self) -> ManagedAlarm | None:
        """See :attr:`Station.managed_alarm`."""
        return None if self._run is None else self._run.state

    async def start(self, device_sn: str, duration: float, interval: float) -> ManagedAlarm:
        """See :meth:`Station.async_start_managed_alarm` (the arguments already checked)."""
        if self._run is not None:
            running = self._run.state.device_sn
            raise ManagedAlarmActiveError(
                f"{redact_serial(running)}: a managed alarm already runs on this station",
                device_sn=running,
            )
        loop = asyncio.get_running_loop()
        now = datetime.now(UTC)
        state = ManagedAlarm(device_sn, duration, interval, now, now + timedelta(seconds=duration))
        begin = loop.time()
        run = _Run(state, begin, begin + duration, loop.create_future())
        self._run = run
        # Eager: the run is inside its own end handling before anything else can end it.
        self.task = asyncio.Task(self._repeat(run), loop=loop, eager_start=True)
        self.task.add_done_callback(functools.partial(self._done, run))
        try:
            await asyncio.shield(run.started)
        except asyncio.CancelledError:
            run.started.cancel()  # no one waits for the answer: not to be logged unread
            if self._run is run:
                self.end(ManagedAlarmEnd.STOPPED)
            raise
        return state

    async def stop(self, device_sn: str) -> CommandOutcome | None:
        """See :meth:`Station.async_stop_managed_alarm`."""
        run = self._run
        if run is None or run.state.device_sn != device_sn:
            return None
        task = self.end(ManagedAlarmEnd.STOPPED)
        if task is not None:
            await asyncio.wait({task})  # a cancelled caller leaves the stop to finish
        if run.stop_error is not None:
            raise run.stop_error
        if run.stop_outcome is None:  # the station closed first: no stop was sent
            raise self._closed_error(run)
        return run.stop_outcome

    def end(
        self, reason: ManagedAlarmEnd, error: EufySecurityError | None = None
    ) -> asyncio.Task[None] | None:
        """Stop the repeat for ``reason`` (no further start) unless it already stopped;
        the task then sends the final stop. Returns the task to wait for."""
        run, task = self._run, self.task
        if run is not None and task is not None and run.end is None:
            run.end = (reason, error)
            # From inside the run's own request (the session reporting a loss while it
            # connects for it) the task sees ``run.end`` when that request returns.
            if task is not asyncio.current_task():
                task.cancel()
        return task

    def on_connection_lost(self, error: EufySecurityError | None) -> None:
        """The station's session went down: the managed alarm ends as failed."""
        if self._run is None:
            return
        if error is None:
            error = StationUnreachableError(
                f"{self._station._log_name}: the session went down during a managed alarm"
            )
        self.end(ManagedAlarmEnd.FAILED, error)

    async def close(self) -> None:
        """End the managed alarm without a stop (the session closes) and wait for it."""
        if self._run is not None:
            self._run.closing = True  # a stop or loss before the end below sends no stop either
        await caller_waits()
        task = self.end(ManagedAlarmEnd.CLOSED)
        if task is not None and cancel_awaitable(task):  # also a final stop in flight
            await asyncio.wait({task})

    async def _repeat(self, run: _Run) -> None:
        """The run: its starts, then the one final stop (none when closed). :meth:`_done`
        clears and announces its end."""
        outside = False
        try:
            await self._starts(run)
        except asyncio.CancelledError:
            outside = run.end is None
            if outside:
                run.end = (ManagedAlarmEnd.CLOSED, None)
        except EufySecurityError as err:
            run.failure = err
            if run.end is None:
                run.end = (ManagedAlarmEnd.FAILED, err)
        except Exception as err:
            _LOGGER.exception("%s: managed alarm failed", self._station._log_name)
            run.failure = err
            if run.end is None:
                run.end = (ManagedAlarmEnd.FAILED, None)
        if run.end is None:
            run.end = (ManagedAlarmEnd.DURATION, None)
        if run.end[0] is not ManagedAlarmEnd.CLOSED:
            if run.closing:  # the close came in the same step as this end
                run.stop_error = self._closed_error(run)
            else:
                await self._final_stop(run)
        if outside:
            raise asyncio.CancelledError

    async def _starts(self, run: _Run) -> None:
        """Start ``n`` at ``begin + n * interval`` while that is before the end, a slot a
        slow start ran past skipped; a start in flight at the end is given up. Returns at
        the end."""
        loop = asyncio.get_running_loop()
        interval = run.state.interval
        slot = 0
        while (due := run.begin + slot * interval) < run.deadline:
            if run.ended():
                return  # ended inside this task outside a send (an on-event subscriber)
            await asyncio.sleep(due - loop.time())
            if loop.time() >= run.deadline:
                return  # woken late: no start after the end
            bound = asyncio.timeout_at(run.deadline)
            try:
                async with bound:
                    await self._alarms.trigger_device_alarm(run.state.device_sn)
            except TimeoutError:
                if bound.expired():
                    return
                raise
            if run.ended():
                return
            if not run.started.done():
                run.started.set_result(None)
                run.announced = True
                self._emit(run, on=True)
            slot = max(slot + 1, math.ceil((loop.time() - run.begin) / interval))
        await asyncio.sleep(run.deadline - loop.time())

    async def _final_stop(self, run: _Run) -> None:
        sn = run.state.device_sn
        try:
            run.stop_outcome = await self._alarms.stop_device_alarm(sn)
        except EufySecurityError as err:
            run.stop_error = err
            _LOGGER.warning(
                "%s: the managed alarm's stop for %s failed: %s",
                self._station._log_name,
                redact_serial(sn),
                err,
            )
        except asyncio.CancelledError:
            run.stop_error = self._closed_error(run)
            raise

    def _done(self, run: _Run, _task: asyncio.Task[None]) -> None:
        """The run's task ended, however: clear the state, answer the start call, and
        announce the end once it was announced on."""
        reason, error = run.end or (ManagedAlarmEnd.CLOSED, None)
        if self._run is run:
            self._run = None
            self.task = None
        if not run.started.done():
            sn = run.state.device_sn
            run.started.set_exception(
                run.failure
                or error
                or ManagedAlarmEndedError(
                    f"{redact_serial(sn)}: the managed alarm ended ({reason}) before its"
                    " first start was taken",
                    reason=reason,
                    device_sn=sn,
                )
            )
        _LOGGER.info(
            "%s: managed alarm for %s ended: %s",
            self._station._log_name,
            redact_serial(run.state.device_sn),
            reason,
        )
        if run.announced:
            self._emit(run, on=False, reason=reason, error=error or run.stop_error)

    def _closed_error(self, run: _Run) -> StationUnreachableError:
        sn = run.state.device_sn
        return StationUnreachableError(
            f"{redact_serial(sn)}: the station closed before the managed alarm's stop was taken",
            device_sn=sn,
        )

    def _emit(
        self,
        run: _Run,
        *,
        on: bool,
        reason: ManagedAlarmEnd | None = None,
        error: EufySecurityError | None = None,
    ) -> None:
        self._station._bus.emit(
            ManagedAlarmChanged(
                station_sn=self._station.serial,
                device_sn=run.state.device_sn,
                on=on,
                reason=reason,
                error=error,
            )
        )
