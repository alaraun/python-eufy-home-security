from __future__ import annotations

import pytest

from eufy_home_security.devices.battery_voltage import (
    BATTERY_VOLTAGE_SCALES,
    battery_voltage,
    battery_voltage_raw,
    battery_voltage_scale,
)
from eufy_home_security.devices.model_settings import (
    battery_reads,
    bundled_codes,
    settings_of,
)
from eufy_home_security.devices.support import Support
from eufy_home_security.models import PARAM_BATTERY

from .verification_log import log_rows


@pytest.mark.parametrize(
    ("raw", "volts"),
    [("53", 3.09), ("62", 3.18), ("63", 3.19), ("71", 3.27), ("4", 2.6), ("84", 3.4)],
)
def test_a_t8970_reads_its_battery_voltage_from_1101(raw: str, volts: float) -> None:
    """2.56 V + 10 mV per unit of 1101: the reporter's four points, and both window ends."""
    assert battery_voltage("T8970", {PARAM_BATTERY: raw}) == volts
    assert battery_voltage_raw("T8970", {PARAM_BATTERY: raw}) == int(raw)


@pytest.mark.parametrize("raw", ["1", "3", "85", "255", "0", "12345"])
def test_a_raw_value_outside_the_cell_s_window_gives_no_voltage_but_keeps_the_raw(
    raw: str,
) -> None:
    """2.6-3.4 V is the window: raw 0-3 sit on the encoding's floor, 85 and up above it."""
    assert battery_voltage("T8970", {PARAM_BATTERY: raw}) is None
    assert battery_voltage_raw("T8970", {PARAM_BATTERY: raw}) == int(raw)


@pytest.mark.parametrize(
    "raw", [None, "", "x", "53.0", "-53", "+53", " 53", "\uff15\uff13", "1234567890"]
)
def test_a_missing_or_non_numeric_raw_value_gives_neither(raw: str | None) -> None:
    params = {PARAM_BATTERY: raw}
    assert battery_voltage("T8970", params) is None
    assert battery_voltage_raw("T8970", params) is None


def test_an_unreported_param_gives_neither() -> None:
    assert battery_voltage("T8970", {1601: "1"}) is None
    assert battery_voltage_raw("T8970", {}) is None


@pytest.mark.parametrize("code", [None, "T8960", "T8920", "T8160", "t8970x", "T89"])
def test_a_model_without_a_recorded_scale_has_no_voltage(code: str | None) -> None:
    """Models without a recorded conversion keep their raw value."""
    assert battery_voltage_scale(code) is None
    assert battery_voltage(code, {PARAM_BATTERY: "53"}) is None
    assert battery_voltage_raw(code, {PARAM_BATTERY: "53"}) is None


def test_the_product_code_is_matched_case_insensitively() -> None:
    assert battery_voltage("t8970", {PARAM_BATTERY: "53"}) == 3.09


def test_the_scale_is_graded_reported_never_declared_or_verified() -> None:
    scale = battery_voltage_scale("T8970")
    assert scale is not None
    assert scale.param == PARAM_BATTERY
    assert scale.evidence.support is Support.REPORTED
    assert "#284" in scale.evidence.source


def test_every_scale_is_for_a_bundled_model_without_a_conflicting_level_read() -> None:
    """A voltage parameter must not simultaneously be interpreted as a percentage."""
    for code, scale in BATTERY_VOLTAGE_SCALES.items():
        assert code in bundled_codes()
        assert all(read.param != scale.param for read in battery_reads(code))


def test_t8910_preserves_the_vendor_battery_property() -> None:
    assert "battery_value" in settings_of("T8910")
    assert "battery_value" not in settings_of("T8970")


def test_every_scale_has_a_reported_by_users_row() -> None:
    rows = log_rows()
    for code in BATTERY_VOLTAGE_SCALES:
        matches = [r for area, r in rows.items() if code in area and "battery voltage" in area]
        assert matches, code
        assert all(mark == "\u2013" for mark, _ in matches)


@pytest.mark.parametrize(
    ("raw", "volts"),
    [
        ("26", 2.6),
        ("30", 3.0),
        ("32", 3.2),
        ("34", 3.4),
    ],
)
def test_t8910_voltage_conversion(raw: str, volts: float) -> None:
    assert battery_voltage("T8910", {PARAM_BATTERY: raw}) == volts
    assert battery_voltage_raw("T8910", {PARAM_BATTERY: raw}) == int(raw)


@pytest.mark.parametrize("raw", ["0", "25", "35", "100", "255"])
def test_t8910_outside_voltage_window_preserves_raw_value(raw: str) -> None:
    assert battery_voltage("T8910", {PARAM_BATTERY: raw}) is None
    assert battery_voltage_raw("T8910", {PARAM_BATTERY: raw}) == int(raw)


@pytest.mark.parametrize("raw", [None, "", "invalid", "3.2", "-32"])
def test_t8910_invalid_voltage(raw: str | None) -> None:
    assert battery_voltage("T8910", {PARAM_BATTERY: raw}) is None
    assert battery_voltage_raw("T8910", {PARAM_BATTERY: raw}) is None


def test_t8910_voltage_evidence_is_reported() -> None:
    scale = battery_voltage_scale("T8910")
    assert scale is not None
    assert scale.evidence.support is Support.REPORTED
    assert scale.step_mv == 100
    assert scale.offset_mv == 0
