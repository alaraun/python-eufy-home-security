from __future__ import annotations

from eufy_home_security.devices.history_filter import (
    NATIVE_CAMERA_HISTORY_FILTER,
    native_camera_history_filter,
)
from eufy_home_security.devices.support import Support
from eufy_home_security.devices.types import MODELS, DeviceKind
from eufy_home_security.p2p.messages import (
    DB_QUERY_LOCAL_EVENTS,
    history_query_verb,
    lists_local_events,
)
from eufy_home_security.testing import SYNTHETIC

from .verification_log import VERIFIED_MARK, log_rows


def test_the_homebase_2_filter_is_graded_reported_never_declared_or_verified() -> None:
    evidence = native_camera_history_filter(SYNTHETIC.homebase2_station_sn)
    assert evidence is not None
    assert evidence.support is Support.REPORTED
    assert "#336" in evidence.source


def test_a_station_without_a_recorded_filter_has_none() -> None:
    assert native_camera_history_filter(SYNTHETIC.station_sn) is None
    assert native_camera_history_filter("T8021" + SYNTHETIC.station_sn[5:]) is None


def test_the_lookup_reads_the_product_code_case_insensitively() -> None:
    assert native_camera_history_filter(SYNTHETIC.homebase2_station_sn.lower()) is not None


def test_every_filter_station_is_a_10017_hub_that_lists_local_events() -> None:
    """``device_info`` exists on 10017 only; a 10011 station never gets a camera named."""
    for code in NATIVE_CAMERA_HISTORY_FILTER:
        serial = code + SYNTHETIC.station_sn[5:]
        assert MODELS[code].kind is DeviceKind.STATION
        assert history_query_verb(serial) == DB_QUERY_LOCAL_EVENTS
        assert lists_local_events(serial)


def test_every_filter_has_a_reported_by_users_row() -> None:
    rows = log_rows()
    for code in NATIVE_CAMERA_HISTORY_FILTER:
        matches = [r for area, r in rows.items() if code in area and "Camera filter" in area]
        assert matches, code
        assert all(mark == "\u2013" for mark, _ in matches)


def test_no_row_marks_a_filter_verified_before_its_grade_is() -> None:
    """A row naming the camera filter and the station is never ✓ while the filter is not
    graded verified."""
    rows = log_rows()
    for code, evidence in NATIVE_CAMERA_HISTORY_FILTER.items():
        names = (code, MODELS[code].name)
        marks = [
            mark
            for area, (mark, _) in rows.items()
            if "camera filter" in area.lower() and any(name in area for name in names)
        ]
        assert marks, code
        if evidence.support is not Support.VERIFIED:
            assert VERIFIED_MARK not in marks, code
