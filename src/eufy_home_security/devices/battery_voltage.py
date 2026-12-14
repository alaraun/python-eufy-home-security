"""A device's battery voltage from a raw battery value, where a user measured the scale.

Where a user compared a device's raw battery value (1101) against a multimeter,
the conversion is
recorded here per product code as data, graded :attr:`~.support.Support.REPORTED`; every
other product keeps its raw value only. See docs/how-to/home-assistant.md and
docs/reference/hardware-verification.md § Reported by users.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from ..models import PARAM_BATTERY
from .support import Evidence, Support

_RAW: Final = re.compile(r"[0-9]{1,9}")


@dataclass(frozen=True, slots=True)
class BatteryVoltageScale:
    """``offset_mv + step_mv * raw`` millivolts from the raw value of ``param``.

    A result outside ``min_mv..max_mv`` gives no voltage. The window's lower end leaves
    out the encoding's floor (the T8970: raw 0-3, 2.56-2.59 V), where a cell at or below
    the offset cannot be expressed; its upper end, values beyond the cell's range.
    """

    param: int
    offset_mv: int
    step_mv: int
    min_mv: int
    max_mv: int
    evidence: Evidence


BATTERY_VOLTAGE_SCALES: Final[Mapping[str, BatteryVoltageScale]] = MappingProxyType(
    {
        "T8910": BatteryVoltageScale(
            param=PARAM_BATTERY,
            offset_mv=0,
            step_mv=100,
            min_mv=2600,
            max_mv=3400,
            evidence=Evidence(
                Support.REPORTED,
                "six multimeter observations on five T8910 motion sensors "
                "fw 2.0.1.1 behind HomeBase 2, including a battery replacement "
                "on the same sensor with raw 1101 advancing from 30 to 32",
                "consistent with 100 mV per raw unit; exact quantisation "
                "and low-voltage behaviour are not established; "
                "2.6-3.4 V is a conservative library window",
            ),
        ),
        "T8970": BatteryVoltageScale(
            param=PARAM_BATTERY,
            offset_mv=2560,
            step_mv=10,
            min_mv=2600,
            max_mv=3400,
            evidence=Evidence(
                Support.REPORTED,
                "multimeter readings against param 1101 on two T8970 sirens fw 2.0.6.2 "
                "behind a HomeBase 2 (T8010) fw 3.4.2.6h with CR123A lithium cells, four "
                "points within 8 mV (issue #284)",
                "the eufy app reads 1101 as a raw value and shows no voltage; the window "
                "2.6-3.4 V is the library's",
            ),
        ),
    }
)
"""The recorded scales by product code (upper case)."""


def battery_voltage_scale(product_code: str | None) -> BatteryVoltageScale | None:
    """The recorded scale of ``product_code``; None for every other product."""
    return None if product_code is None else BATTERY_VOLTAGE_SCALES.get(product_code.upper())


def battery_voltage_raw(product_code: str | None, params: Mapping[int, str | None]) -> int | None:
    """The raw value the scale of ``product_code`` reads from ``params``; None without a
    scale, when the param is unreported, or not an unsigned decimal integer."""
    scale = battery_voltage_scale(product_code)
    raw = None if scale is None else params.get(scale.param)
    if raw is None or not _RAW.fullmatch(raw):
        return None
    return int(raw)


def battery_voltage(product_code: str | None, params: Mapping[int, str | None]) -> float | None:
    """The battery voltage in V of a device of ``product_code`` from its
    ``params``; None as :func:`battery_voltage_raw` and when the result lies outside the
    scale's window."""
    raw = battery_voltage_raw(product_code, params)
    scale = battery_voltage_scale(product_code)
    if raw is None or scale is None:
        return None
    millivolts = scale.offset_mv + scale.step_mv * raw
    if not scale.min_mv <= millivolts <= scale.max_mv:
        return None
    return millivolts / 1000
