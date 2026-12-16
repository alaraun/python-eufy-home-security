"""Camera counter and motion timestamp observations; no additional I/O.

A rising counter emits one aggregate observation (with its delta), not one event
per counted item. First positive values, reconnects and missing values rebaseline.
Zero holds an established positive baseline until the next positive reading.
A lower recovery is treated as a reset to zero; an initial zero never establishes
a baseline.
SecurityEvent pushes are separate and never generate counted-events observations.

Motion activity observes advances in reported PIR timestamps. The first usable
reading after startup or reconnect establishes a baseline; missing, zero and
backward timestamps do not replace it. Reports from different origins share
the same baseline.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from time import time
from typing import TYPE_CHECKING, Protocol

from ..devices.model_settings import settings_of
from ..devices.support import Evidence, Support
from ..devices.types import model_for_serial
from ..events import DetectedEventsCounted, MotionActivity, RecordedEventsCounted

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


def motion_activity_support(product_code: str | None) -> Evidence:
    """Support for observing the last-motion property declared by the eufy app."""
    if "sensor_motion_trigger_time" in settings_of(product_code or ""):
        return Evidence(
            Support.DECLARED,
            "eufy app declares sensor_motion_trigger_time",
            "library observes advances of the reported timestamp",
        )
    return Evidence(Support.UNKNOWN, "model does not declare sensor_motion_trigger_time")


class ActivityStation(Protocol):
    @property
    def serial(self) -> str: ...

    def motion_activity_support(self, device_sn: str) -> Evidence: ...


class StationActivity:
    """Observe the station's existing parameter snapshots without extra I/O."""

    def __init__(
        self,
        station: ActivityStation,
        emit: Callable[[DetectedEventsCounted | RecordedEventsCounted | MotionActivity], None],
    ) -> None:
        self._station = station
        self._emit = emit
        self._previous: dict[str, tuple[_Baseline, _Baseline]] = {}
        self._previous_motion: dict[str, int] = {}
        self._motion_since = time()
        self._closed = False

    def reopen(self) -> None:
        """Clear activity baselines at startup or after a station link loss."""
        self._closed = False
        self._previous.clear()
        self._previous_motion.clear()
        self._motion_since = time()

    def observe(
        self,
        state: StationState,
        *,
        pir_report_times: Mapping[int, float] | None = None,
    ) -> None:
        """Report camera deltas and PIR timestamp advances unless explicitly offline.

        A missing online flag (None) is unknown, not an offline report.
        """
        if self._closed:
            return
        next_values: dict[str, tuple[_Baseline, _Baseline]] = {}
        next_motion: dict[str, int] = {}
        now = datetime.now(UTC)
        for device in state.devices.values():
            serial = device.serial
            if serial is None or device.online is False:
                continue
            previous_motion = self._previous_motion.get(serial)
            if previous_motion is not None:
                next_motion[serial] = previous_motion
            if pir_report_times is not None:
                reported_at = pir_report_times.get(device.channel)
                current_motion = device.pir_event_ms
                if (
                    reported_at is not None
                    and reported_at >= self._motion_since
                    and current_motion is not None
                    and current_motion > 0
                    and (previous_motion is None or current_motion > previous_motion)
                    and self._station.motion_activity_support(serial).support is not Support.UNKNOWN
                ):
                    next_motion[serial] = current_motion
                    if previous_motion is not None:
                        self._emit(
                            MotionActivity(
                                station_sn=self._station.serial,
                                device_sn=serial,
                                event_time_ms=current_motion,
                                observed_at=now,
                            )
                        )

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
        # A missing/offline device rebaselines on its return. Invalid motion values
        # on a present, eligible device leave its last usable baseline intact.
        self._previous = next_values
        self._previous_motion = next_motion

    async def close(self) -> None:
        """Shut down the observer (no tasks or background workers to cancel)."""
        self._closed = True
        self._previous.clear()
        self._previous_motion.clear()
