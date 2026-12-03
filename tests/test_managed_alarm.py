"""Offline tests of the managed accessory alarm scheduler."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import pytest

from eufy_home_security.station.managed_alarm import CanSend, ManagedAlarm


@dataclass
class Rig:
    now: float = 0.0
    current: bool = True
    starts: list[float] = field(default_factory=list)
    stops: list[float] = field(default_factory=list)
    attempts: int = 0
    initial_receipt_delay: float = 0.0
    second_queue_delay: float = 0.0
    fail_at: int | None = None
    disconnect_at: int | None = None

    def is_current(self) -> bool:
        return self.current

    async def pulse(self, can_send: CanSend) -> float | None:
        self.attempts += 1

        if self.attempts == 2:
            self.now += self.second_queue_delay

        if not can_send():
            return None

        sent_at = self.now
        self.starts.append(sent_at)

        if self.attempts == 1:
            self.now += self.initial_receipt_delay

        if self.attempts == self.disconnect_at:
            self.current = False

        if self.attempts == self.fail_at:
            raise RuntimeError("synthetic receipt failure")

        return sent_at

    async def stop(self) -> None:
        self.stops.append(self.now)


def operation_for(
    monkeypatch: pytest.MonkeyPatch,
    rig: Rig,
    *,
    duration: float = 30.0,
) -> ManagedAlarm[None]:
    operation = ManagedAlarm(
        rig.pulse,
        rig.stop,
        rig.is_current,
        duration=duration,
    )

    async def wait_until(when: float) -> bool:
        if not operation._eligible():
            return False
        rig.now = max(rig.now, when)
        return operation._eligible()

    monkeypatch.setattr(operation, "_now", lambda: rig.now)
    monkeypatch.setattr(operation, "_wait_until", wait_until)
    return operation


async def test_three_second_schedule(monkeypatch: pytest.MonkeyPatch) -> None:
    rig = Rig()
    operation = operation_for(monkeypatch, rig)

    await operation.run()

    assert rig.starts == list(range(0, 30, 3))
    assert rig.stops == [30.0]


async def test_shorter_duration(monkeypatch: pytest.MonkeyPatch) -> None:
    rig = Rig()
    operation = operation_for(monkeypatch, rig, duration=10.0)

    await operation.run()

    assert rig.starts == [0.0, 3.0, 6.0, 9.0]
    assert rig.stops == [10.0]


async def test_duration_shorter_than_interval(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = Rig()
    operation = operation_for(monkeypatch, rig, duration=1.0)

    await operation.run()

    assert rig.starts == [0.0]
    assert rig.stops == [1.0]


@pytest.mark.parametrize(
    "duration",
    [0.0, -1.0, 30.1, float("inf"), float("nan")],
)
def test_invalid_duration(duration: float) -> None:
    rig = Rig()

    with pytest.raises(ValueError, match="duration"):
        ManagedAlarm(
            rig.pulse,
            rig.stop,
            rig.is_current,
            duration=duration,
        )


async def test_missed_slots_are_not_replayed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = Rig(initial_receipt_delay=7.0)
    operation = operation_for(monkeypatch, rig)

    await operation.run()

    assert rig.starts == [0.0, *range(9, 30, 3)]
    assert rig.stops == [30.0]


async def test_late_queued_start_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = Rig(second_queue_delay=3.0)
    operation = operation_for(monkeypatch, rig, duration=10.0)

    await operation.run()

    assert rig.starts == [0.0, 6.0, 9.0]
    assert rig.stops == [10.0]


async def test_spacing_uses_actual_transmission_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = Rig(second_queue_delay=1.0)
    operation = operation_for(monkeypatch, rig, duration=12.0)

    await operation.run()

    assert rig.starts == [0.0, 4.0, 7.0, 10.0]
    assert rig.stops == [12.0]


async def test_no_start_after_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = Rig(second_queue_delay=20.0)
    operation = operation_for(monkeypatch, rig, duration=10.0)

    await operation.run()

    assert rig.starts == [0.0]
    # A blocked transport can delay cleanup, but not authorise another START.
    assert rig.stops == [23.0]


async def test_receipt_failure_stops_operation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = Rig(fail_at=2)
    operation = operation_for(monkeypatch, rig)

    with pytest.raises(RuntimeError, match="synthetic receipt failure"):
        await operation.run()

    assert rig.starts == [0.0, 3.0]
    assert rig.stops == [3.0]


async def test_connection_loss_never_reconnects_for_stop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = Rig(disconnect_at=2)
    operation = operation_for(monkeypatch, rig)

    await operation.run()

    assert rig.starts == [0.0, 3.0]
    assert rig.stops == []


async def test_stop_before_start(monkeypatch: pytest.MonkeyPatch) -> None:
    rig = Rig()
    operation = operation_for(monkeypatch, rig)
    operation.request_stop()

    await operation.run()

    assert rig.starts == []
    assert rig.stops == []


async def test_operation_cannot_be_reused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig = Rig()
    operation = operation_for(monkeypatch, rig)

    await operation.run()

    with pytest.raises(RuntimeError, match="already started"):
        await operation.run()

    assert rig.starts == list(range(0, 30, 3))
    assert rig.stops == [30.0]


async def test_manual_stop_interrupts_sleep() -> None:
    entered = asyncio.Event()
    starts: list[float] = []
    stops: list[float] = []

    async def pulse(can_send: CanSend) -> float | None:
        assert can_send()
        sent_at = asyncio.get_running_loop().time()
        starts.append(sent_at)
        entered.set()
        return sent_at

    async def stop() -> None:
        stops.append(asyncio.get_running_loop().time())

    operation = ManagedAlarm(pulse, stop, lambda: True)

    task = asyncio.create_task(operation.run())
    await asyncio.wait_for(entered.wait(), 1.0)

    operation.request_stop()
    await asyncio.wait_for(task, 1.0)

    assert len(starts) == 1
    assert len(stops) == 1


async def test_manual_stop_preserves_pending_receipt() -> None:
    entered = asyncio.Event()
    release = asyncio.Event()
    starts: list[float] = []
    stops: list[float] = []

    async def pulse(can_send: CanSend) -> float | None:
        assert can_send()
        sent_at = asyncio.get_running_loop().time()
        starts.append(sent_at)
        entered.set()
        await release.wait()
        return sent_at

    async def stop() -> None:
        stops.append(asyncio.get_running_loop().time())

    operation = ManagedAlarm(pulse, stop, lambda: True)

    task = asyncio.create_task(operation.run())
    await asyncio.wait_for(entered.wait(), 1.0)

    operation.request_stop()

    assert not task.done()
    assert stops == []

    release.set()
    await asyncio.wait_for(task, 1.0)

    assert len(starts) == 1
    assert len(stops) == 1
