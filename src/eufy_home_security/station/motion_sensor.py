"""Explicit operations for a paired motion sensor."""

from __future__ import annotations

import asyncio
from typing import Final, Protocol

from .._logging import redact_serial
from ..devices.model_settings import declares_motion_test
from ..devices.support import Evidence, Support
from ..exceptions import CommandNotAppliedError, DeviceTimeoutError, UnsupportedError
from ..p2p.param_notify import CMD_MOTION_SENSOR_WORK_MODE
from ..p2p.session import CommandOutcome, StationSession
from ..p2p.session.param_state import ParamOrigin
from .base import _NOT_PAIRED

CMD_MOTION_SENSOR_ENTER_TEST_MODE: Final = 1613
CMD_MOTION_SENSOR_EXIT_TEST_MODE: Final = 1610
MOTION_TEST_EXIT_VALUE: Final = 0


class MotionSensorOwner(Protocol):
    """The station members used by motion sensor operations."""

    session: StationSession

    def _is_paired(self, device_sn: str) -> bool: ...

    def _product_code(self, serial: str) -> str | None: ...

    def _over_webrtc(self, device_sn: str, sends: str) -> str | None: ...

    def channel_for(self, device_sn: str) -> int: ...


class StationMotionSensor:
    """Motion sensor actions and their reported state, without background tasks."""

    def __init__(self, station: MotionSensorOwner) -> None:
        self._station = station
        self._lock = asyncio.Lock()

    def motion_test_mode_support(self, device_sn: str) -> Evidence:
        """Support for the motion sensor's walk-test mode. Sync, no I/O."""
        if not self._station._is_paired(device_sn):
            return Evidence(Support.UNKNOWN, _NOT_PAIRED)
        if not declares_motion_test(self._station._product_code(device_sn)):
            return Evidence(
                Support.UNKNOWN, "model does not declare motion-sensor walk-test support"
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
            "eufy app declares both test actions and sensor_motion_trigger_time; "
            "1612 confirmation reported on T8910 only",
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
        """Enter or exit a motion sensor's walk-test mode.

        Enter uses 1350 sub-command 1613 with value3=0 and the sensor channel
        in the payload; exit uses ECB scalar 1610 with value 0. Both require
        a fresh matching 1612 notification on the addressed channel
        (reported on T8910 only).
        The timeout covers sending and confirmation together after acquiring
        the motion-sensor operation lock: running out before the command went out raises
        :class:`DeviceTimeoutError`, after it :class:`CommandNotAppliedError`. A sensor on a
        channel the exit's scalar cannot carry raises :class:`DeviceChannelError`. Neither
        guard mode nor React to motion is a prerequisite.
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
                before = self._station.session.param_time(key)
                accepting_reports = True

            def begin() -> asyncio.Future[None]:
                begin_report()
                return confirmed

            unsubscribe = self._station.session.add_dump_listener(reported)
            try:
                try:
                    async with asyncio.timeout(timeout):
                        if enabled:
                            await self._station.session.async_send_command(
                                command,
                                channel=channel,
                                value3=0,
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
                        await confirmed
                except TimeoutError as err:
                    if not accepting_reports:  # nothing went out
                        if isinstance(err, DeviceTimeoutError):
                            raise
                        raise DeviceTimeoutError(
                            f"{redact_serial(device_sn)}: the walk-test command was not sent "
                            f"within {timeout:g} s",
                            device_sn=device_sn,
                        ) from err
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
