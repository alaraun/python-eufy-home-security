"""Explicit operations for a paired motion sensor."""

from __future__ import annotations

import asyncio
from typing import Final, Protocol

from ..devices.recipes import ConnectType
from ..devices.support import Evidence, Support
from ..exceptions import CommandNotAppliedError, UnsupportedError
from ..models import GuardMode
from ..p2p.param_notify import CMD_MOTION_SENSOR_WORK_MODE
from ..p2p.session import CommandOutcome, StationSession
from ..p2p.session.param_state import ParamOrigin
from .base import _NOT_PAIRED

CMD_MOTION_SENSOR_ENTER_TEST_MODE: Final = 1613
CMD_MOTION_SENSOR_EXIT_TEST_MODE: Final = 1610
MOTION_TEST_EXIT_VALUE: Final = 0x30303000
CMD_MOTION_SENSOR_LED: Final = 1607


class MotionSensorOwner(Protocol):
    """The station members used by motion sensor operations."""

    session: StationSession

    def _is_paired(self, device_sn: str) -> bool: ...

    def _product_code(self, serial: str) -> str | None: ...

    def _connect_type_of(self, device_sn: str) -> ConnectType: ...

    def _over_webrtc(self, device_sn: str, sends: str) -> str | None: ...

    def channel_for(self, device_sn: str) -> int: ...


class StationMotionSensor:
    """Motion sensor actions and their reported state, without background tasks."""

    def __init__(self, station: MotionSensorOwner) -> None:
        self._station = station
        self._lock = asyncio.Lock()

    def motion_test_mode_support(self, device_sn: str) -> Evidence:
        """Support for the motion sensor's alarm-affecting walk-test mode. Sync, no I/O."""
        if not self._station._is_paired(device_sn):
            return Evidence(Support.UNKNOWN, _NOT_PAIRED)
        if (
            self._station._product_code(device_sn) != "T8910"
            or self._station._connect_type_of(device_sn) is not ConnectType.HB2
        ):
            return Evidence(
                Support.UNKNOWN,
                "walk-test commands are recorded only for T8910 behind HomeBase 2",
            )
        reason = self._station._over_webrtc(device_sn, "sends walk-test commands to")
        if reason is not None:
            return Evidence(Support.UNKNOWN, reason)
        try:
            self._station.channel_for(device_sn)
        except UnsupportedError:
            return Evidence(Support.UNKNOWN, "no channel reported for the sensor")
        return Evidence(
            Support.DECLARED,
            "eufy app walk-test actions; contributor confirmed both commands "
            "and work-mode notifications on T8910 behind HomeBase 2",
            "alarm-affecting: enter only while disarmed; exit after testing",
        )

    def motion_test_mode(self, device_sn: str) -> bool | None:
        """Last reported walk-test state, or None before a usable report.

        This is cached notification state, not a live query or a guarantee that
        the state has not changed since the last report.
        """
        if self.motion_test_mode_support(device_sn).support is Support.UNKNOWN:
            return None
        key = (self._station.channel_for(device_sn), CMD_MOTION_SENSOR_WORK_MODE)
        if self._station.session.param_origins.get(key) is not ParamOrigin.NOTIFY:
            return None
        value = self._station.session.params.get(key)
        return value == "1" if value in ("0", "1") else None

    async def async_set_motion_test_mode(
        self,
        device_sn: str,
        enabled: bool,
        *,
        timeout: float = 15.0,
    ) -> CommandOutcome:
        """Enter or exit a motion sensor's walk-test mode. Alarm-affecting.

        Enter uses 1613 with the sensor channel in the payload. Exit uses
        ECB scalar 1610 with the captured value 0x30303000. Both require
        a fresh 1612 notification on the addressed channel.

        Entry requires a fresh disarmed-mode read. Exit remains available
        in other guard modes. A successful entry leaves test mode enabled;
        callers must exit after testing, including after an unconfirmed entry.
        """
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a bool")
        if not 0 < timeout < float("inf"):
            raise ValueError("timeout must be finite and positive")
        evidence = self.motion_test_mode_support(device_sn)
        if evidence.support is Support.UNKNOWN:
            raise UnsupportedError(evidence.source)

        async with self._lock:
            channel = self._station.channel_for(device_sn)
            disarmed = (GuardMode.OFF, GuardMode.DISARMED)
            if enabled:
                dump = await self._station.session.async_get_params(expect_channels=(channel,))
                if dump.guard_mode not in disarmed or dump.active_mode not in disarmed:
                    raise UnsupportedError("walk-test entry requires a disarmed station")

            key = (channel, CMD_MOTION_SENSOR_WORK_MODE)
            expected = "1" if enabled else "0"
            command = (
                CMD_MOTION_SENSOR_ENTER_TEST_MODE if enabled else CMD_MOTION_SENSOR_EXIT_TEST_MODE
            )
            confirmed: asyncio.Future[None] = asyncio.get_running_loop().create_future()
            before: float | None = None
            accepting_reports = False

            def reported() -> None:
                stamp = self._station.session.param_time(key)
                if (
                    accepting_reports
                    and not confirmed.done()
                    and stamp is not None
                    and (before is None or stamp > before)
                    and self._station.session.param_origins.get(key) is ParamOrigin.NOTIFY
                    and self._station.session.params.get(key) == expected
                ):
                    confirmed.set_result(None)

            def begin_report() -> None:
                nonlocal before, accepting_reports
                if enabled and (
                    self._station.session.guard_mode not in disarmed
                    or self._station.session.active_mode not in disarmed
                ):
                    raise UnsupportedError("walk-test entry requires a disarmed station")
                before = self._station.session.param_time(key)
                accepting_reports = True

            def begin() -> asyncio.Future[None]:
                begin_report()
                return confirmed

            unsubscribe = self._station.session.add_dump_listener(reported)
            try:
                if enabled:
                    await self._station.session.async_send_command(
                        command,
                        channel=channel,
                        value3=command,
                        payload={"channel": channel},
                        timeout=timeout,
                        confirm=begin,
                    )
                else:
                    await self._station.session.async_send_ecb_scalar(
                        command,
                        MOTION_TEST_EXIT_VALUE,
                        channel=channel,
                        timeout=timeout,
                        before_send=begin_report,
                    )
                try:
                    await asyncio.wait_for(confirmed, timeout=timeout)
                except TimeoutError as err:
                    raise CommandNotAppliedError(
                        command,
                        "no fresh walk-test mode confirmation",
                        device_sn=device_sn,
                    ) from err
                if self.motion_test_mode(device_sn) is not enabled:
                    raise CommandNotAppliedError(
                        command,
                        "walk-test mode no longer matches the requested state",
                        device_sn=device_sn,
                    )
                return CommandOutcome.APPLIED
            finally:
                unsubscribe()
                if not confirmed.done():
                    confirmed.cancel()

    def status_led_support(self, device_sn: str) -> Evidence:
        """Evidence for the separately reported motion sensor LED control."""
        station = self._station
        if not station._is_paired(device_sn):
            return Evidence(Support.UNKNOWN, _NOT_PAIRED)
        if (
            station._product_code(device_sn) != "T8910"
            or station._connect_type_of(device_sn) is not ConnectType.HB2
        ):
            return Evidence(
                Support.UNKNOWN,
                "LED control reported only on T8910 behind HomeBase 2",
            )
        reason = station._over_webrtc(device_sn, "sends LED commands to")
        if reason is not None:
            return Evidence(Support.UNKNOWN, reason)
        try:
            station.channel_for(device_sn)
        except UnsupportedError:
            return Evidence(Support.UNKNOWN, "no channel reported for the sensor")
        return Evidence(
            Support.REPORTED,
            "contributor write, independent read-back and physical LED observation "
            "on T8910 fw 2.0.1.1 behind HomeBase 2",
            "not a vendor-declared setting; no default writable entity implied",
        )

    def status_led(self, device_sn: str) -> bool | None:
        """Last locally reported LED state, without inventing a default."""
        if self.status_led_support(device_sn).support is Support.UNKNOWN:
            return None
        station = self._station
        key = (station.channel_for(device_sn), CMD_MOTION_SENSOR_LED)
        if station.session.param_origins.get(key) in (ParamOrigin.CLOUD, ParamOrigin.LOCAL_WRITE):
            return None
        value = station.session.params.get(key)
        return value == "1" if value in ("0", "1") else None

    async def async_set_status_led(
        self, device_sn: str, enabled: bool, *, timeout: float = 15.0
    ) -> CommandOutcome:
        """Explicit LED write, confirmed by an independent parameter read."""
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a bool")
        if not 0 < timeout < float("inf"):
            raise ValueError("timeout must be finite and positive")
        evidence = self.status_led_support(device_sn)
        if evidence.support is Support.UNKNOWN:
            raise UnsupportedError(evidence.source)

        async with self._lock:
            station = self._station
            channel = station.channel_for(device_sn)
            await station.session.async_send_ecb_scalar(
                CMD_MOTION_SENSOR_LED,
                int(enabled),
                channel=channel,
                timeout=timeout,
            )
            dump = await station.session.async_get_params(
                expect_channels=(channel,), timeout=timeout
            )
            raw = dump.devices.get(channel, {}).get(CMD_MOTION_SENSOR_LED)
            if raw != str(int(enabled)):
                raise CommandNotAppliedError(
                    CMD_MOTION_SENSOR_LED,
                    "LED state not confirmed by an independent parameter read",
                    device_sn=device_sn,
                )
            return CommandOutcome.APPLIED
