"""The station command rule that picks the WebRTC call of a live command."""

from __future__ import annotations

import pytest

from eufy_home_security.devices.rtc_routes import (
    EVENT_CALL_STATIONS,
    EVENT_SUB,
    KEYED_SOLO_STATIONS,
    LIVE_CALL_STATIONS,
    SOLO_STATIONS,
    RtcCommandRoute,
    command_route,
    is_solo,
    seals_commands,
    takes_live_command,
)
from eufy_home_security.exceptions import UnsupportedError

LIVE = RtcCommandRoute.LIVE_CALL
DATA = RtcCommandRoute.DATA_CALL
HB3 = "T8030P0000000001"
M8025 = "T8025P0000000001"


def _route(
    station: str,
    cmd: int,
    sub: int | None,
    mark: int,
    *,
    firmware: str | None = "3.8.0.0",
) -> RtcCommandRoute:
    return command_route(station_sn=station, firmware=firmware, cmd=cmd, sub_cmd=sub, mark=mark)


@pytest.mark.parametrize(
    ("station", "firmware", "takes"),
    [
        (HB3, "3.7.4.2", False),
        (HB3, "3.7.4.3", True),
        (HB3, None, False),
        ("T8223P0000000001", "3.3.7.5", False),
        ("T8223P0000000001", "3.3.7.6", True),
        ("T8224P0000000001", "3.4.7.5", False),
        ("T8224P0000000001", "3.4.7.6", True),
        (M8025, "9.9.9.9", False),
    ],
)
def test_a_station_takes_the_1700_open_on_the_live_call_above_its_firmware(
    station: str, firmware: str | None, takes: bool
) -> None:
    assert takes_live_command(station, firmware) is takes
    assert _route(station, 1700, 1000, 0, firmware=firmware) is (LIVE if takes else DATA)


def test_t8223_and_t8224_behind_a_homebase_3_open_on_the_live_call_and_stop_on_the_data_call() -> (
    None
):
    assert _route(HB3, 1700, 1000, 0) is LIVE
    assert _route(HB3, 1004, None, 0) is DATA


def test_t8223_and_t8224_behind_a_t8025_open_and_stop_on_the_data_call() -> None:
    assert _route(M8025, 1700, 1000, 0) is DATA
    assert _route(M8025, 1004, None, 0) is DATA


@pytest.mark.parametrize("sub", [1000, 1001, 1002])
def test_a_marked_1700_live_command_rides_the_live_call(sub: int) -> None:
    assert _route(M8025, 1700, sub, 1) is LIVE


@pytest.mark.parametrize("sub", [999, 1003, 6000, 6002])
def test_another_1700_rides_the_data_call_whatever_its_mark(sub: int) -> None:
    assert _route(HB3, 1700, sub, 1) is DATA


@pytest.mark.parametrize("cmd", [1005, 1006])
@pytest.mark.parametrize("station", [HB3, M8025, "T8215P0000000001", "T9000P0000000001"])
def test_a_bare_talkback_command_rides_the_live_call_only_when_marked(
    station: str, cmd: int
) -> None:
    assert _route(station, cmd, None, 0) is DATA
    assert _route(station, cmd, None, 1) is LIVE


SOLO = ("T8180", "T8172", "T8215", "T8170", "T86C1", "T8174", "T8L60", "T8217", "T8404")
LIVE_CALL = (*SOLO, "T8030", "T8N00", "T9000", "T7000", "T8040")
EVENT_CALL = ("T8N00", "T9000", "T7000")


def test_the_station_lists_are_the_declared_sets() -> None:
    assert frozenset(SOLO) == SOLO_STATIONS
    assert frozenset(LIVE_CALL) == LIVE_CALL_STATIONS
    assert frozenset(EVENT_CALL) == EVENT_CALL_STATIONS


@pytest.mark.parametrize("code", [*EVENT_CALL, "T8030", "T8025"])
def test_the_event_playback_rides_the_live_call_on_an_event_station_or_when_marked(
    code: str,
) -> None:
    station = f"{code}P0000000001"
    assert _route(station, 1700, EVENT_SUB, 0) is (LIVE if code in EVENT_CALL else DATA)
    assert _route(station, 1700, EVENT_SUB, 1) is LIVE


def test_no_rule_for_a_1700_without_a_sub_command() -> None:
    with pytest.raises(UnsupportedError, match="no route rule"):
        _route(HB3, 1700, None, 0)


@pytest.mark.parametrize("code", [*LIVE_CALL, "T8025", "T8223"])
@pytest.mark.parametrize("sub", [1003, 1004])
def test_the_1350_live_commands_ride_the_live_call_on_the_listed_stations(
    code: str, sub: int
) -> None:
    station = f"{code}P0000000001"
    assert _route(station, 1350, sub, 0) is (LIVE if code in LIVE_CALL else DATA)
    assert _route(station, 1350, sub, 1) is LIVE


def test_another_1350_rides_the_call_its_mark_names() -> None:
    assert _route(HB3, 1350, 1224, 0) is DATA
    assert _route(HB3, 1350, 1224, 1) is LIVE
    assert _route(HB3, 1350, None, 0) is DATA


@pytest.mark.parametrize("code", [*SOLO, "T8030", "T8025"])
def test_the_bare_stop_rides_the_live_call_on_a_solo_station(code: str) -> None:
    station = f"{code}P0000000001"
    assert is_solo(station, "9.9.9.9") is (code in SOLO)
    assert _route(station, 1004, None, 0, firmware=None) is (LIVE if code in SOLO else DATA)
    assert _route(station, 1004, None, 1) is LIVE


@pytest.mark.parametrize(
    ("code", "below", "from_"), [("T8223", "3.3.7.5", "3.3.7.6"), ("T8224", "3.4.7.5", "3.4.7.6")]
)
def test_a_keyed_solo_station_joins_when_it_seals_commands(
    code: str, below: str, from_: str
) -> None:
    assert code in KEYED_SOLO_STATIONS
    station = f"{code}P0000000001"
    assert not is_solo(station, below)
    assert _route(station, 1004, None, 0, firmware=below) is DATA
    assert is_solo(station, from_)
    assert _route(station, 1004, None, 0, firmware=from_) is LIVE


@pytest.mark.parametrize(
    ("station", "firmware", "seals"),
    [
        (HB3, "3.7.4.2", False),
        (HB3, "3.7.4.3", True),
        ("t8025p0000000001", "9.9.9.9", False),
        (HB3, None, False),
        (M8025, "9.9.9.9", False),
        ("T8010P0000000001", None, True),
    ],
)
def test_a_station_seals_commands_by_its_serial_and_version(
    station: str, firmware: str | None, seals: bool
) -> None:
    """The per-prefix bounds are :func:`commands_encrypted`'s (tests/rtc/test_config.py);
    here the station's serial and version string feed them."""
    assert seals_commands(station, firmware) is seals


@pytest.mark.parametrize(("cmd", "sub"), [(1003, None), (1004, 5), (1103, None)])
def test_no_rule_for_another_command(cmd: int, sub: int | None) -> None:
    with pytest.raises(UnsupportedError, match="no route rule"):
        _route(HB3, cmd, sub, 0)


@pytest.mark.parametrize("mark", [2, -1])
def test_a_mark_the_rule_does_not_take_raises(mark: int) -> None:
    with pytest.raises(UnsupportedError, match="rtcSendRoute"):
        _route(HB3, 1004, None, mark)


def test_the_station_code_is_read_case_blind() -> None:
    assert _route("t8030p0000000001", 1350, 1003, 0) is LIVE
