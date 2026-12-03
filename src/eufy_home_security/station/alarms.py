"""A station's alarm state and its devices' own alarms (:class:`StationAlarms`)."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from typing import Protocol

from .._logging import redact_serial
from ..cloud.models import CloudDevice
from ..devices.device_alarm import AlarmRequest, DeviceAlarm, DeviceAlarms, frames_read_by_type
from ..devices.device_alarm import device_alarms as alarms_for
from ..devices.device_alarm import render as render_alarm
from ..devices.recipes import ConnectType
from ..devices.station_config_support import StationFeature
from ..events import AlarmChanged, DeviceAlarmChanged, EventBus
from ..exceptions import DeviceBusyError, StationUnreachableError, UnsupportedError
from ..models import STATION_CHANNEL
from ..p2p.alarm import AlarmFrame
from ..p2p.session import CommandOutcome, StationSession
from ..p2p.xzyh import FrameType
from .base import own_channel
from .managed_alarm import MAX_DURATION_S, CanSend, ManagedAlarm

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AlarmWaits:
    """The waits a :class:`StationAlarms` reads, as ``station`` holds them when asked
    (``SIREN_EXPIRY_MARGIN_S``, ``ALARM_TEST_EXPIRY_S``, ``ACCESSORY_ALARM_WINDOW_S``)."""

    siren_expiry_margin: float
    alarm_test_expiry: float
    accessory_alarm_window: float


class AlarmsOwner(Protocol):
    """The station members a :class:`StationAlarms` uses."""

    device: CloudDevice
    sub_devices: tuple[CloudDevice, ...]
    session: StationSession
    _bus: EventBus
    _log_name: str

    @property
    def serial(self) -> str: ...

    def channel_for(self, device_sn: str) -> int: ...

    def sub_device(self, device_sn: str) -> CloudDevice: ...

    def _product_code(self, serial: str) -> str | None: ...

    def _connect_type_of(self, device_sn: str) -> ConnectType: ...

    def _require_action(self, feature: StationFeature) -> None: ...

    def _answered(self, command: int, outcome: CommandOutcome) -> CommandOutcome: ...

    def _alarm_waits(self) -> AlarmWaits: ...


class _ManagedPulseSkippedError(Exception):
    """The scheduler withdrew permission before transmission."""


class StationAlarms:
    """A station's alarm state and the own alarms (siren, light) of its devices.

    It keeps the last station alarm transition and each channel's device-siren state
    with its expiry, takes the device-siren frames, announces
    :class:`~..events.DeviceAlarmChanged` and sends the device alarm requests.
    """

    def __init__(self, station: AlarmsOwner) -> None:
        self._station = station
        self.alarm: AlarmChanged | None = None
        """The last alarm transition (:attr:`Station.last_alarm`)."""
        self.sirens: dict[int, bool] = {}
        """The device-siren state per channel (:meth:`Station.device_alarm_on`)."""
        self.siren_expiry: dict[int, asyncio.TimerHandle] = {}
        """The pending off of each channel whose siren is on (:data:`~.SIREN_EXPIRY_MARGIN_S`)."""
        self._managed: dict[str, tuple[ManagedAlarm[CommandOutcome], asyncio.Task[None]]] = {}
        self._managed_closing = False
        self._native_alarm_calls: dict[str, int] = {}
        self.alarm_tests: set[int] = set()
        """The channels whose on state is an accessory's alarm test this library started
        (its receipt), not a siren frame's."""

    def device_alarms(self, device_sn: str) -> tuple[DeviceAlarm, ...]:
        """See :meth:`Station.device_alarms`."""
        alarms = self._device_alarms_of(device_sn)
        return () if alarms is None else alarms.choices

    def device_alarm_default(self, device_sn: str) -> DeviceAlarm | None:
        """See :meth:`Station.device_alarm_default`."""
        alarms = self._device_alarms_of(device_sn)
        return None if alarms is None else alarms.default

    def device_alarm_test(self, device_sn: str) -> bool:
        """See :meth:`Station.device_alarm_test`."""
        alarms = self._device_alarms_of(device_sn)
        return alarms is not None and alarms.alarm_test

    def _device_alarms_of(self, device_sn: str) -> DeviceAlarms | None:
        if all(
            d.device_sn != device_sn for d in (self._station.device, *self._station.sub_devices)
        ):
            return None
        return alarms_for(
            self._station._product_code(device_sn), self._station._connect_type_of(device_sn)
        )

    def device_alarm_on(self, device_sn: str) -> bool | None:
        """See :meth:`Station.device_alarm_on`."""
        alarms = self._device_alarms_of(device_sn)
        if alarms is None:
            return None
        if alarms.station_tone:
            return None if self.alarm is None else self.alarm.alarming
        try:
            return self.sirens.get(self._alarm_channel(device_sn))
        except UnsupportedError:
            return None

    def _alarm_channel(self, device_sn: str) -> int:
        """The channel ``device_sn``'s alarm is addressed on: a hub's own on channel 0, as
        SET_TONE_FILE does; else :meth:`Station.channel_for`."""
        if device_sn == self._station.serial and own_channel(self._station.device) is None:
            return 0
        return self._station.channel_for(device_sn)

    def on_alarm_frame(self, frame: AlarmFrame) -> None:
        """Take a device-siren frame's state for its channel; an on state expires after
        its time left plus :data:`~.SIREN_EXPIRY_MARGIN_S`, the next counted frame on that
        channel replaces or cancels the expiry. On an accessory's channel
        (:meth:`_accessory_channel`) the frame's type alone sets the state, and its time
        left is :data:`~.ACCESSORY_ALARM_WINDOW_S`, whatever the frame carries."""
        if frame.param_id != FrameType.SIREN_NOTIFY:
            return
        waits = self._station._alarm_waits()
        by_type = self._accessory_channel(frame.channel)
        on = frame.state(by_type=by_type)
        left = waits.accessory_alarm_window if by_type else frame.seconds_left
        if on is None:
            return
        self._expire_after(frame.channel, left + waits.siren_expiry_margin if on else None)
        self._set_siren(frame.channel, on, frame.values[0])

    def _accessory_channel(self, channel: int) -> bool:
        """Whether a device here whose frames the app reads by type
        (:func:`~..devices.device_alarm.frames_read_by_type`) is on ``channel``. A sensor
        without an alarm of its own may count: its state is never read."""
        for device in (self._station.device, *self._station.sub_devices):
            sn = device.device_sn
            if not frames_read_by_type(self._station._product_code(sn)):
                continue
            try:
                if self._alarm_channel(sn) == channel:
                    return True
            except UnsupportedError:
                continue
        return False

    def on_alarm_test(self, channel: int, *, start: bool) -> None:
        """Take the station's receipt of an accessory's alarm test (the app's result for
        it) as its state on ``channel``: a start reads on until the station's off frame on
        that channel, the stop's receipt, or :data:`~.ALARM_TEST_EXPIRY_S`. An on state a
        siren frame set stays with the frames: a start keeps its expiry, a stop leaves it
        on (the stop ends only the test)."""
        if start:
            if self.sirens.get(channel) is True and channel not in self.alarm_tests:
                return
            self._expire_after(channel, self._station._alarm_waits().alarm_test_expiry)
            self._set_siren(channel, True, None, alarm_test=True)
        elif channel in self.alarm_tests:
            self._expire_after(channel, None)
            self._set_siren(channel, False, None, alarm_test=True)

    def _expire_after(self, channel: int, seconds: float | None) -> None:
        """Replace ``channel``'s pending off with one due in ``seconds`` (None: none)."""
        timer = self.siren_expiry.pop(channel, None)
        if timer is not None:
            timer.cancel()
        if seconds is not None:
            self.siren_expiry[channel] = asyncio.get_running_loop().call_later(
                seconds, self._expire_siren, channel
            )

    def _expire_siren(self, channel: int) -> None:
        # A loop callback: an error is logged, the state is set before the emit.
        try:
            self.siren_expiry.pop(channel, None)
            self._set_siren(channel, False, None, alarm_test=channel in self.alarm_tests)
        except Exception:
            _LOGGER.exception(
                "%s: siren expiry on channel %d failed", self._station._log_name, channel
            )

    def _set_siren(
        self, channel: int, on: bool, event_type: int | None, *, alarm_test: bool = False
    ) -> None:
        """Store ``channel``'s siren state; announce a change for the devices it reports
        (an unseen channel counts as off), and an on state that stays on but stops being
        an alarm test's (a siren frame taking a running test over); ``alarm_test`` marks
        the state as an alarm test's (:attr:`alarm_tests`)."""
        was = self.sirens.get(channel, False)
        was_test = channel in self.alarm_tests
        self.sirens[channel] = on
        if on and alarm_test:
            self.alarm_tests.add(channel)
        else:
            self.alarm_tests.discard(channel)
        if was == on and was_test == (channel in self.alarm_tests):
            return

        def reported(alarms: DeviceAlarms, device_sn: str) -> bool:
            if alarms.station_tone:
                return False
            try:
                return self._alarm_channel(device_sn) == channel
            except UnsupportedError:
                return False

        self.emit_device_alarms(reported, on, event_type, datetime.now(UTC), alarm_test=alarm_test)

    def emit_device_alarms(
        self,
        reports: Callable[[DeviceAlarms, str], bool],
        on: bool,
        event_type: int | None,
        at: datetime,
        *,
        alarm_test: bool = False,
    ) -> None:
        """Emit :class:`~..events.DeviceAlarmChanged` for every device here with an alarm
        whose state ``reports(alarms, device_sn)`` says changed."""
        for device in (self._station.device, *self._station.sub_devices):
            alarms = self._device_alarms_of(device.device_sn)
            if alarms is None or not reports(alarms, device.device_sn):
                continue
            self._station._bus.emit(
                DeviceAlarmChanged(
                    station_sn=self._station.serial,
                    device_sn=device.device_sn,
                    on=on,
                    alarm=alarms.choice_for(event_type) if on else None,
                    event_type=event_type,
                    alarm_test=alarm_test,
                    at=at,
                )
            )

    def managed_alarm_running(self, device_sn: str) -> bool:
        """Whether a managed operation owns this device, including cleanup.

        This is operation state, not a claim that the accessory is sounding.
        """
        return device_sn in self._managed

    async def run_managed_alarm(
        self,
        device_sn: str,
        *,
        duration: float = MAX_DURATION_S,
        timeout: float | None = None,
    ) -> None:
        """Run or join a bounded operation on an already connected accessory.

        Duplicate requests share the existing operation without extending
        its duration. Cancelling a waiter does not cancel the owned task.
        Explicit interruption is through ``stop_managed_alarm``.

        Internal API: the station lifecycle must be integrated before
        exposing this operation to callers.
        """
        if self._managed_closing:
            raise StationUnreachableError("station is closing")

        if not 0 < duration <= MAX_DURATION_S:
            raise ValueError("managed alarm duration outside the permitted range")

        if self._native_alarm_calls.get(device_sn, 0):
            raise DeviceBusyError(
                "a native alarm request is in progress",
                device_sn=device_sn,
            )

        existing = self._managed.get(device_sn)

        if existing is None:
            operation = self._new_managed_alarm(
                device_sn,
                duration=duration,
                timeout=timeout,
            )
            task = asyncio.create_task(self._run_managed_alarm(device_sn, operation))
            self._managed[device_sn] = (operation, task)
            task.add_done_callback(self._managed_finished)
        else:
            _, task = existing

        await asyncio.shield(task)

    async def _run_managed_alarm(
        self,
        device_sn: str,
        operation: ManagedAlarm[CommandOutcome],
    ) -> None:
        """Retain ownership until the operation and its cleanup finish."""
        try:
            await operation.run()
        finally:
            self._managed.pop(device_sn, None)

    def _managed_finished(self, task: asyncio.Task[None]) -> None:
        """Observe failures even when every original waiter has cancelled."""
        if not task.cancelled() and (error := task.exception()) is not None:
            _LOGGER.warning(
                "%s: managed alarm operation failed",
                self._station._log_name,
                exc_info=error,
            )

    async def stop_managed_alarm(self, device_sn: str) -> bool:
        """Interrupt and await the existing operation, without another STOP.

        Returns False when there is no managed operation to interrupt.
        Exceptions from the operation or its cleanup are propagated.
        """
        existing = self._managed.get(device_sn)
        if existing is None:
            return False

        operation, task = existing
        operation.request_stop()
        await asyncio.shield(task)
        return True

    def recheck_managed_bindings(self) -> None:
        """Invalidate obsolete bindings without waiting for the next pulse."""
        for operation, _ in self._managed.values():
            operation.recheck_binding()

    async def close_managed_alarms(self) -> None:
        """Request all managed stops and drain their tasks before closing the link."""
        self._managed_closing = True
        pending = tuple(self._managed.values())

        for operation, _ in pending:
            operation.request_stop()

        if not pending:
            return

        # The task completion callbacks already report individual failures.
        draining = asyncio.gather(
            *(task for _, task in pending),
            return_exceptions=True,
        )

        try:
            await asyncio.shield(draining)
        except asyncio.CancelledError:
            # Do not abandon outstanding receipts on ordinary cancellation
            # of the close caller.
            await asyncio.shield(draining)
            raise

    def _new_managed_alarm(
        self,
        device_sn: str,
        *,
        duration: float = MAX_DURATION_S,
        timeout: float | None = None,
    ) -> ManagedAlarm[CommandOutcome]:
        """Bind a managed sound operation to an existing connection and paired device.

        Internal construction only: the caller owns serialisation, interruption
        and task lifetime. No connection is opened here.
        """
        station = self._station
        session = station.session
        alarms = self._device_alarms_of(device_sn)

        if (
            device_sn == station.serial
            or alarms is None
            or not alarms.alarm_test
            or DeviceAlarm.SOUND not in alarms.start
            or DeviceAlarm.SOUND not in alarms.stop
        ):
            raise UnsupportedError(
                "managed sound requires a paired accessory alarm test",
                device_sn=device_sn,
            )

        channel = station.channel_for(device_sn)

        if not 0 <= channel < STATION_CHANNEL:
            raise UnsupportedError(
                "managed alarm requires a valid accessory channel",
                device_sn=device_sn,
            )

        firmware = station.sub_device(device_sn).firmware_versions
        product = station._product_code(device_sn)
        connect_type = station._connect_type_of(device_sn)

        def binding_matches() -> bool:
            matches = [
                device
                for device in station.sub_devices
                if device.device_sn == device_sn or device.channel == channel
            ]
            return (
                len(matches) == 1
                and matches[0].device_sn == device_sn
                and matches[0].channel == channel
                and matches[0].firmware_versions == firmware
                and station._product_code(device_sn) == product
                and station._connect_type_of(device_sn) == connect_type
                and self._device_alarms_of(device_sn) == alarms
            )

        if not binding_matches():
            raise UnsupportedError(
                "managed alarm requires an unambiguous device binding",
                device_sn=device_sn,
            )

        if not session.connected:
            raise StationUnreachableError("managed alarm requires an existing connection")

        generation = session.link_generation
        start_request = alarms.start[DeviceAlarm.SOUND]
        stop_request = alarms.stop[DeviceAlarm.SOUND]
        valid = True

        def is_current() -> bool:
            nonlocal valid
            valid = (
                valid
                and station.session is session
                and session.connected
                and session.link_generation == generation
                and binding_matches()
            )
            return valid

        async def send(
            request: AlarmRequest,
            *,
            start: bool,
            before_send: Callable[[], None],
        ) -> CommandOutcome:
            def received() -> None:
                if is_current():
                    self.on_alarm_test(channel, start=start)

            outcome = await session.async_send_alarm(
                request.command,
                render_alarm(request.params, channel=channel),
                channel=channel,
                on=start,
                timeout=timeout,
                receipt_result=True,
                on_receipt=received,
                expected_link_generation=generation,
                before_send=before_send,
            )

            if outcome is CommandOutcome.APPLIED:
                received()

            if outcome is not CommandOutcome.DELIVERED:
                station._answered(request.command, outcome)

            return outcome

        async def pulse(can_send: CanSend) -> float | None:
            sent_at: float | None = None

            def before_send() -> None:
                nonlocal sent_at
                if not can_send():
                    raise _ManagedPulseSkippedError
                sent_at = asyncio.get_running_loop().time()

            try:
                await send(start_request, start=True, before_send=before_send)
            except _ManagedPulseSkippedError:
                return None

            if sent_at is None:
                raise RuntimeError("managed alarm completed without a transmission timestamp")
            return sent_at

        async def stop() -> CommandOutcome:
            def before_send() -> None:
                if not is_current():
                    raise StationUnreachableError("managed alarm binding is no longer current")

            return await send(stop_request, start=False, before_send=before_send)

        return ManagedAlarm(
            pulse,
            stop,
            is_current,
            duration=duration,
        )

    async def trigger_device_alarm(
        self,
        device_sn: str,
        alarm: DeviceAlarm | int | None = None,
        *,
        timeout: float | None = None,
    ) -> CommandOutcome:
        """See :meth:`Station.async_trigger_device_alarm`."""
        return await self._coordinated_device_alarm(device_sn, alarm, start=True, timeout=timeout)

    async def stop_device_alarm(
        self,
        device_sn: str,
        alarm: DeviceAlarm | int | None = None,
        *,
        timeout: float | None = None,
    ) -> CommandOutcome:
        """See :meth:`Station.async_stop_device_alarm`."""
        return await self._coordinated_device_alarm(device_sn, alarm, start=False, timeout=timeout)

    async def _coordinated_device_alarm(
        self,
        device_sn: str,
        alarm: DeviceAlarm | int | None,
        *,
        start: bool,
        timeout: float | None,
    ) -> CommandOutcome:
        """Keep native requests and a managed owner from competing for a device."""
        existing = self._managed.get(device_sn)

        if existing is not None:
            choice = self.device_alarm_default(device_sn) if alarm is None else alarm

            if start or choice != DeviceAlarm.SOUND:
                raise DeviceBusyError(
                    "a managed sound operation is in progress",
                    device_sn=device_sn,
                )

            operation, task = existing
            return await self._stop_owned_alarm(operation, task)

        self._native_alarm_calls[device_sn] = self._native_alarm_calls.get(device_sn, 0) + 1

        try:
            return await self._device_alarm(
                device_sn,
                alarm,
                start=start,
                timeout=timeout,
            )
        finally:
            remaining = self._native_alarm_calls[device_sn] - 1
            if remaining:
                self._native_alarm_calls[device_sn] = remaining
            else:
                self._native_alarm_calls.pop(device_sn)

    async def _stop_owned_alarm(
        self,
        operation: ManagedAlarm[CommandOutcome],
        task: asyncio.Task[None],
    ) -> CommandOutcome:
        """Share the managed cleanup and return its actual command outcome."""
        operation.request_stop(force_cleanup=True)

        try:
            await asyncio.shield(task)
        except Exception:
            # A START failure remains visible to the managed caller.
            # A native STOP caller can receive a successful cleanup outcome.
            if operation.stop_result is None:
                raise

        result = operation.stop_result
        if result is None:
            raise StationUnreachableError("managed alarm ended without a confirmed native STOP")

        return result

    async def _device_alarm(
        self,
        device_sn: str,
        alarm: DeviceAlarm | int | None,
        *,
        start: bool,
        timeout: float | None,
    ) -> CommandOutcome:
        if device_sn != self._station.serial:
            self._station.sub_device(device_sn)  # UnsupportedError when not paired here
        alarms = self._device_alarms_of(device_sn)
        if alarms is None:
            raise UnsupportedError(
                f"{redact_serial(device_sn)}: the eufy app offers this device no alarm",
                device_sn=device_sn,
            )
        try:
            choice = alarms.default if alarm is None else DeviceAlarm(alarm)
        except ValueError:
            choice = None
        request = None if choice is None else (alarms.start if start else alarms.stop).get(choice)
        if request is None:
            name = alarm if choice is None else choice.name
            raise UnsupportedError(
                f"{redact_serial(device_sn)}: the eufy app offers no {name} alarm here",
                device_sn=device_sn,
            )
        if device_sn == self._station.serial and own_channel(self._station.device) is None:
            self._station._require_action(StationFeature.SOUND_ALARM)
        channel = self._alarm_channel(device_sn)
        alarm_test = alarms.alarm_test
        outcome = await self._station.session.async_send_alarm(
            request.command,
            render_alarm(request.params, channel=channel),
            channel=channel,
            on=start,
            by_type=self._accessory_channel(channel),
            timeout=timeout,
            receipt_result=alarm_test,
            # At the receipt, so a request the station took sets the state even when
            # the call is cancelled before it returns.
            on_receipt=partial(self.on_alarm_test, channel, start=start) if alarm_test else None,
        )
        if alarm_test and outcome is CommandOutcome.DELIVERED:
            return outcome
        if alarm_test and outcome is CommandOutcome.APPLIED:
            # A 0x0547 reply or the siren frame came before the receipt: no receipt hook ran.
            self.on_alarm_test(channel, start=start)
        return self._station._answered(request.command, outcome)
