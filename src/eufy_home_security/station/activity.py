"""Counter-only per-camera activity observations; no recording history requests.

A rising counter emits one aggregate observation (with its delta), not one event
per counted item. First positive values, reconnects and missing values rebaseline.
Zero holds an established positive baseline until the next positive reading.
A lower recovery is treated as a reset to zero; an initial zero never establishes
a baseline.
SecurityEvent pushes are separate and never generate counted-events observations.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Protocol

from ..devices.types import model_for_serial
from ..events import DetectedEventsCounted, RecordedEventsCounted

if TYPE_CHECKING:
    from . import StationState


_Baseline = tuple[int, bool] | None


def _step(old: _Baseline, new: int | None) -> tuple[_Baseline, int]:
    """Return the next baseline and observed rise for one counter."""
    if new is None:
        return None, 0
    if new == 0:
        return (None if old is None else (old[0], True)), 0
    if old is None:
        return (new, False), 0
    value, held = old
    if held and new < value:
        return (new, False), new
    return (new, False), max(new - value, 0)


class ActivityStation(Protocol):
    @property
    def serial(self) -> str: ...


class StationActivity:
    """Observe the station's existing parameter snapshots without extra I/O."""

    def __init__(
        self,
        station: ActivityStation,
        emit: Callable[[DetectedEventsCounted | RecordedEventsCounted], None],
    ) -> None:
        self._station = station
        self._emit = emit
        self._previous: dict[str, tuple[_Baseline, _Baseline]] = {}
        self._closed = False

    def reopen(self) -> None:
        """Clear counter baselines at startup or after a station link loss."""
        self._closed = False
        self._previous.clear()

    def observe(self, state: StationState) -> None:
        """Report camera deltas unless explicitly offline.

        A missing online flag (None) is unknown, not an offline report.
        """
        if self._closed:
            return
        next_values: dict[str, tuple[_Baseline, _Baseline]] = {}
        now = datetime.now(UTC)
        for device in state.devices.values():
            serial = device.serial
            if serial is None or device.online is False:
                continue
            model = model_for_serial(serial)
            # Known non-camera devices are excluded. An uncatalogued camera
            # may still report 1192/1193 and should not be excluded.
            if model is not None and not model.has_camera:
                continue
            detected_old, recorded_old = self._previous.get(serial, (None, None))
            detected_base, detected_delta = _step(detected_old, device.detected_events)
            recorded_base, recorded_delta = _step(recorded_old, device.recorded_events)
            next_values[serial] = (detected_base, recorded_base)
            if detected_delta:
                self._emit(
                    DetectedEventsCounted(
                        station_sn=self._station.serial,
                        device_sn=serial,
                        count=detected_delta,
                        observed_at=now,
                    )
                )
            if recorded_delta:
                self._emit(
                    RecordedEventsCounted(
                        station_sn=self._station.serial,
                        device_sn=serial,
                        count=recorded_delta,
                        observed_at=now,
                    )
                )
        # A missing/offline device or missing counter never causes a false delta.
        self._previous = next_values

    async def close(self) -> None:
        """Shut down the observer (no tasks or background workers to cancel)."""
        self._closed = True
        self._previous.clear()
