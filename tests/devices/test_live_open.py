"""The generated live-open table (devices/_live_open_data.py)."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from eufy_home_security.devices import live_open
from eufy_home_security.devices._live_open_data import (
    LIVE_OPEN_RTC,
    LIVE_ROUTE_RTC,
    LIVE_STOP_RTC,
)
from eufy_home_security.devices.live_open import (
    STATION_OPENS,
    LiveOpen,
    LiveStop,
    has_live_open,
    library_live_open,
    live_stop,
)
from eufy_home_security.devices.recipes import PARENT_CONNECT_TYPES, ConnectType
from eufy_home_security.devices.rtc_routes import HANDLER_MARKS
from eufy_home_security.devices.webrtc import RouteDevice, app_uses_webrtc, app_webrtc_only
from eufy_home_security.exceptions import UnsupportedError

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / ".work" / "cache" / "things_all"


def test_every_product_lists_every_connect_type() -> None:
    kinds = {ConnectType.SINGLE, *PARENT_CONNECT_TYPES.values()}
    table = live_open._TABLE
    assert table
    for code, modes in table.items():
        assert code == code.upper()
        assert set(modes) == kinds, code


@pytest.mark.parametrize(
    ("code", "connect", "mode"),
    [
        # the golden cases (tests/fixtures/thing_models)
        ("T8170", ConnectType.SINGLE, LiveOpen.SINGLE),
        ("T8410", ConnectType.SINGLE, LiveOpen.SINGLE_NO_EXT),
        ("T8410C", ConnectType.SINGLE, LiveOpen.SINGLE_NO_EXT),
        ("T8113", ConnectType.HB2, LiveOpen.STATION),
        ("T8142", ConnectType.HB2, LiveOpen.STATION),
        ("T8160", ConnectType.HB3, LiveOpen.STATION),
        # a standalone product whose handler sends the station open
        ("T8213", ConnectType.SINGLE, LiveOpen.STATION),
        # a standalone doorbell whose handler sends bare 1003 with cryptoKey
        ("T8203", ConnectType.SINGLE, LiveOpen.BARE),
        # the station open with mValue5 5, standalone and behind a station
        ("T8420", ConnectType.SINGLE, LiveOpen.STATION_V5),
        ("T8420", ConnectType.HB2, LiveOpen.STATION_V5),
        ("T8420", ConnectType.HB3, LiveOpen.STATION_V5),
        # a Wi-Fi camera whose handler keeps its 1700 open behind a station
        ("T8400", ConnectType.HB2, LiveOpen.SINGLE_NO_EXT),
        # the multi-camera open; behind a HomeBase 3 the form naming the moving lens
        ("T8172", ConnectType.HB3, LiveOpen.NVR_LENS),
        ("T8172", ConnectType.HB2, LiveOpen.NVR),
        ("T8215", ConnectType.HB3, LiveOpen.NVR),
        # the multi-camera open whose handler adds view mode -1 where the player names none
        ("T8217", ConnectType.HB2, LiveOpen.NVR_VIEW_MODE),
        ("T8217", ConnectType.M8025, LiveOpen.NVR_VIEW_MODE),
        ("T8217", ConnectType.HB3, LiveOpen.NVR),
        # an open the library does not implement (the handler's own standalone open)
        ("T8172", ConnectType.SINGLE, None),
    ],
)
def test_the_handlers_open(code: str, connect: ConnectType, mode: LiveOpen | None) -> None:
    assert live_open.live_open(code, connect) is mode
    assert live_open.live_open(code.lower(), connect) is mode


def test_the_library_sends_a_1700_open_on_its_own_session_and_behind_a_homebase() -> None:
    assert (
        library_live_open("T8400", ConnectType.SINGLE, over_webrtc=False) is LiveOpen.SINGLE_NO_EXT
    )
    assert library_live_open("T8400", ConnectType.HB3, over_webrtc=False) is LiveOpen.SINGLE_NO_EXT
    assert library_live_open("T8400", ConnectType.HB2, over_webrtc=False) is LiveOpen.SINGLE_NO_EXT
    assert library_live_open("T8600", ConnectType.HB3, over_webrtc=False) is LiveOpen.SINGLE_NO_EXT
    assert library_live_open("T8113", ConnectType.HB2, over_webrtc=False) is LiveOpen.STATION
    assert library_live_open("T8213", ConnectType.SINGLE, over_webrtc=False) is LiveOpen.STATION
    assert library_live_open("T8203", ConnectType.SINGLE, over_webrtc=False) is LiveOpen.BARE


@pytest.mark.parametrize("connect", [ConnectType.SINGLE, ConnectType.HB2, ConnectType.HB3])
def test_the_library_sends_the_station_open_with_mvalue5_wherever_the_station_open(
    connect: ConnectType,
) -> None:
    assert library_live_open("T8420", connect, over_webrtc=False) is LiveOpen.STATION_V5
    assert STATION_OPENS == {LiveOpen.STATION: 0, LiveOpen.STATION_V5: 5}


def test_the_library_sends_the_multi_camera_open_behind_a_homebase() -> None:
    assert library_live_open("T8172", ConnectType.HB3, over_webrtc=False) is LiveOpen.NVR_LENS
    assert library_live_open("T8172", ConnectType.HB2, over_webrtc=False) is LiveOpen.NVR
    assert library_live_open("T8172", ConnectType.HB3, over_webrtc=True) is None


@pytest.mark.parametrize(
    ("code", "connect", "mode"),
    [
        ("T8400", ConnectType.M8025, LiveOpen.SINGLE_NO_EXT),
        ("T8223", ConnectType.M8025, LiveOpen.SINGLE),
        ("T8172", ConnectType.M8025, LiveOpen.NVR),
        ("T8530", ConnectType.M8025, LiveOpen.BARE),
        ("T8400", ConnectType.HB1, LiveOpen.SINGLE_NO_EXT),
        ("T8172", ConnectType.M8021, LiveOpen.NVR),
    ],
)
def test_the_library_sends_the_handlers_open_behind_any_station_kind(
    code: str, connect: ConnectType, mode: LiveOpen
) -> None:
    assert live_stop(code, connect) is not None
    assert library_live_open(code, connect, over_webrtc=False) is mode


def test_behind_a_station_the_library_sends_every_open_whose_stop_is_recorded() -> None:
    kinds = set()
    for code, modes in live_open._TABLE.items():
        for connect, mode in modes.items():
            if connect is ConnectType.SINGLE:
                continue
            sent = mode in STATION_OPENS or live_stop(code, connect) is not None
            assert library_live_open(code, connect, over_webrtc=False) is (mode if sent else None)
            if sent and mode not in STATION_OPENS:
                kinds.add(connect)
    assert {ConnectType.HB1, ConnectType.HB2, ConnectType.HB3, ConnectType.M8025} <= kinds


def test_no_1700_open_behind_a_station_without_the_handlers_stop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(live_open, "_STOPS", {"T8400": {ConnectType.M8025: None}})
    assert live_open.live_open("T8400", ConnectType.M8025) is LiveOpen.SINGLE_NO_EXT
    assert library_live_open("T8400", ConnectType.M8025, over_webrtc=False) is None


@pytest.mark.parametrize(
    ("code", "connect"),
    [
        ("T8224", ConnectType.HB3),  # a 1700 open behind a station
        ("T8113", ConnectType.HB2),  # the station open
        ("T8400", ConnectType.SINGLE),  # on its own session
    ],
)
def test_no_open_where_the_app_streams_over_webrtc(code: str, connect: ConnectType) -> None:
    assert library_live_open(code, connect, over_webrtc=False) is not None
    assert library_live_open(code, connect, over_webrtc=True) is None


@pytest.mark.parametrize(
    ("code", "connect", "stop"),
    [
        ("T8600", ConnectType.HB3, LiveStop.STATION),
        ("T8400", ConnectType.HB3, LiveStop.STATION),
        ("T8200X", ConnectType.HB3, LiveStop.BARE),
        ("T8400", ConnectType.HB2, LiveStop.BARE),
        ("T8172", ConnectType.HB3, LiveStop.STATION),
        ("T8172", ConnectType.HB2, LiveStop.BARE),
        ("T8215", ConnectType.HB3, LiveStop.BARE),
        ("T8160", ConnectType.HB3, LiveStop.STATION),  # the station open
        ("T8160", ConnectType.M8025, LiveStop.STATION),
        ("T8160", ConnectType.HB2, LiveStop.BARE),
        ("T8203", ConnectType.HB3, LiveStop.BARE),
        ("T8203", ConnectType.M8025, LiveStop.BARE),
        ("T8420", ConnectType.M8025, LiveStop.STATION),  # station_v5
        ("T8400", ConnectType.SINGLE, None),
        (None, ConnectType.HB3, None),
    ],
)
def test_the_handlers_stop_after_its_open_behind_a_station(
    code: str | None, connect: ConnectType, stop: LiveStop | None
) -> None:
    assert live_stop(code, connect) is stop


def test_a_stop_is_recorded_for_every_open_behind_a_station() -> None:
    opens = {
        (code, connect)
        for code, modes in live_open._TABLE.items()
        for connect, mode in modes.items()
        if connect is not ConnectType.SINGLE and mode is not None
    }
    stops = {(code, connect) for code, row in live_open._STOPS.items() for connect in row}
    assert opens
    assert stops == opens


def test_an_unlisted_product_has_no_recorded_open() -> None:
    assert not has_live_open("T9999")
    assert not has_live_open(None)
    assert has_live_open("t8172")
    assert live_open.live_open("T9999", ConnectType.SINGLE) is None
    assert live_open.app_version()


def _generator() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "gen_live_open", ROOT / "scripts" / "gen_live_open.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("value5", "mode"), [(0, LiveOpen.STATION), (5, LiveOpen.STATION_V5), (4, None)]
)
def test_the_generator_tells_the_station_opens_apart_by_mvalue5(
    value5: int, mode: LiveOpen | None
) -> None:
    gen = _generator()
    library = gen._library_recipes(3)
    handler = {**library[LiveOpen.STATION], "params": {**library[LiveOpen.STATION]["params"]}}
    handler["params"]["mValue5"] = value5
    assert gen.classify(handler, library) is mode


@pytest.mark.parametrize(
    ("view_mode", "mode"), [(None, LiveOpen.NVR), (-1, LiveOpen.NVR_VIEW_MODE), (0, None)]
)
def test_the_generator_tells_a_handler_that_adds_a_view_mode_apart(
    view_mode: int | None, mode: LiveOpen | None
) -> None:
    gen = _generator()
    library = gen._library_recipes(3)
    nvr = library[LiveOpen.NVR]
    payload = dict(nvr["params"]["payload"])
    if view_mode is not None:
        payload["view_mode"] = view_mode
    handler = {**nvr, "params": {**nvr["params"], "payload": payload}}
    assert gen.classify(handler, library) is mode


@pytest.mark.parametrize("mode", sorted(live_open.NVR_OPENS))
def test_each_multi_camera_open_is_built_by_its_own_rule(mode: LiveOpen) -> None:
    player = {"userId": "u", "chn_list": '[{"cameraType":0,"sensor":1}]'}
    params = live_open.multi_camera_open(mode, channel=3, player=player).params
    assert params is not None
    payload = params["payload"]
    assert payload["camera_type"] == (1 if mode is LiveOpen.NVR_LENS else 0)
    assert payload.get("view_mode") == (-1 if mode is LiveOpen.NVR_VIEW_MODE else None)


def test_only_a_multi_camera_open_is_built_with_the_view() -> None:
    with pytest.raises(UnsupportedError, match="single"):
        live_open.multi_camera_open(LiveOpen.SINGLE, channel=3, player={})


def test_the_generator_classifies_bare_1003_crypto_key() -> None:
    gen = _generator()
    library = gen._library_recipes(0)
    handler = {"cmd": 1003, "params": {"cryptoKey": gen.KEY}}
    assert gen.classify(handler, library) is LiveOpen.BARE


@pytest.mark.needs_node
@pytest.mark.skipif(not CACHE.is_dir(), reason="needs the private thing-model cache")
def test_the_table_is_what_the_generator_writes() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_live_open.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_handlers_open_and_stop_over_webrtc() -> None:
    assert live_open.rtc_live_open("t8215", ConnectType.HB3) == (LiveOpen.NVR, LiveStop.BARE)
    assert live_open.rtc_live_marks("t8215", ConnectType.HB3) == (1, 1)
    assert live_open.rtc_live_open("T8174", ConnectType.M8025) == (LiveOpen.NVR, LiveStop.STATION)
    # Both marked for the data channel: the station's rule picks the call.
    for kind in (ConnectType.HB3, ConnectType.M8025):
        assert live_open.rtc_live_open("T8223", kind) == (LiveOpen.SINGLE_RTC, LiveStop.BARE)
        assert live_open.rtc_live_marks("T8224", kind) == (0, 0)
    # T8217 with the player's view mode, on the live call.
    assert live_open.rtc_live_open("T8217", ConnectType.HB3) == (LiveOpen.NVR, LiveStop.BARE)
    assert live_open.rtc_live_marks("T8217", ConnectType.HB3) == (1, 1)
    assert live_open.rtc_live_open("T9999", ConnectType.HB3) is None
    assert live_open.rtc_live_open(None, ConnectType.HB3) is None
    assert live_open.rtc_live_marks(None, ConnectType.HB3) is None


def test_every_recorded_rtc_command_has_a_route() -> None:
    gen = _generator()
    for code, opens in LIVE_OPEN_RTC.items():
        assert set(opens) == set(LIVE_ROUTE_RTC[code]), code
        for kind, marks in LIVE_ROUTE_RTC[code].items():
            assert set(marks) <= HANDLER_MARKS, (code, kind)
    assert gen.route_mark({"cmd": 1004}) is None


def _reached_over_webrtc(code: str, kind: str) -> bool:
    """Whether a ``code`` device behind any station of ``kind`` (a P2P station, at any of
    a spread of firmware versions) is one the app reaches over WebRTC: the only rows the
    runtime reads."""
    for prefix, connect in PARENT_CONNECT_TYPES.items():
        if connect != kind:
            continue
        for firmware in ("1.0.0.0", "3.8.7.4", "4.0.8.0", "9.9.9.9"):
            station = RouteDevice(
                serial=f"{prefix}P0000000001", product_code=prefix, firmware=firmware
            )
            child = RouteDevice(
                serial=f"{code}P000000002", product_code=code, station_serial=station.serial
            )
            if not app_webrtc_only(station) and app_uses_webrtc(child.serial, [station, child]):
                return True
    return False


def test_of_the_rows_a_handler_marks_for_the_data_channel_only_t8223_t8224_are_read() -> None:
    """The RTC run records every connect type's open and stop the library builds; the
    runtime reads a row only for a device the app reaches over WebRTC behind a P2P
    station. A data-change that makes another such row reachable fails here."""
    marked = {
        (code, str(kind))
        for code, per in LIVE_ROUTE_RTC.items()
        for kind, marks in per.items()
        if 0 in marks
    }
    read = {row for row in marked if _reached_over_webrtc(*row)}
    assert read == {(code, kind) for code in ("T8223", "T8224") for kind in ("HB3", "M8025")}
    assert {kind for _, kind in marked - read} == {"HB3", "NVR", "T9000"}


def test_every_rtc_open_has_its_stop() -> None:
    for code, opens in LIVE_OPEN_RTC.items():
        assert set(opens) == set(LIVE_STOP_RTC[code]), code
        assert ConnectType.SINGLE.value not in opens, code


def _rtc_rows(
    route_open: Any = 1, route_close: Any = 1, mode: LiveOpen = LiveOpen.NVR, **close: Any
) -> list[dict[str, Any]]:
    gen = _generator()
    library = gen._rtc_library("T8215P2", "T8030P0000000001", gen.VERSIONS[0])
    opened = {**library[mode], "rtcSendRoute": route_open, "webRtc": True}
    closed = {"cmd": 1004, "rtcSendRoute": route_close, **close}
    return [opened, closed]


OPEN_ID = "open_live_stream"
CLOSE_ID = "close_live_stream"


class _Harness:
    """Stands in for the Node harness: every request gets the row of its identifier."""

    def __init__(self, rows: list[dict[str, Any]], *, vary: tuple[str, ...] = ()) -> None:
        self.rows = rows
        self.vary = vary
        """The identifiers whose mark flips at the first firmware version."""

    def handler_file(self, cache: Path, code: str) -> Path:
        return cache / code

    def run_handler(self, handler: Path, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for request in requests:
            assert request["extra_value"] == {
                "parentExtraData": {"firmware_main_version": "9.9.9.9"}
            }
            row = self.rows[request["identifier"] == CLOSE_ID]
            if (
                request["identifier"] in self.vary
                and request["device"]["main_sw_version"] == "1.0.0.0"
            ):
                row = {**row, "rtcSendRoute": 1 - row["rtcSendRoute"]}
            out.append(row)
        return out


@pytest.mark.parametrize(
    ("rows", "vary", "want"),
    [
        (_rtc_rows(), (), ("nvr", "bare", (1, 1))),
        (_rtc_rows(route_open=0), (), ("nvr", "bare", (0, 1))),
        (_rtc_rows(route_close=0), (), ("nvr", "bare", (1, 0))),
        (_rtc_rows(0, 0, LiveOpen.SINGLE_RTC), (), ("single_rtc", "bare", (0, 0))),
        (_rtc_rows(route_open=None), (), None),
        (_rtc_rows(route_close=None), (), None),
        (_rtc_rows(), (OPEN_ID, CLOSE_ID), None),
        (_rtc_rows(), (OPEN_ID,), None),
        (_rtc_rows(), (CLOSE_ID,), None),
        (_rtc_rows(params={"channel": 1}, subCmd=1004), (), None),
    ],
    ids=[
        "media-call",
        "open-on-data",
        "close-on-data",
        "single-on-data",
        "open-unmarked",
        "close-unmarked",
        "by-firmware",
        "open-by-firmware",
        "close-by-firmware",
        "unbuilt-stop",
    ],
)
def test_the_generator_records_the_built_commands_and_their_marks(
    rows: list[dict[str, Any]], vary: tuple[str, ...], want: tuple[str, str, tuple[int, int]] | None
) -> None:
    gen = _generator()
    ctxs = {ConnectType.SINGLE: None, ConnectType.HB3: "T8030P0000000001"}
    opens, stops, marks = gen.generate_rtc(
        _Harness(rows, vary=vary), Path("x"), "T8215", "T8215P2", ctxs
    )
    got = (opens["HB3"], stops["HB3"], marks["HB3"]) if opens else None
    assert got == want


@pytest.mark.parametrize(
    "rows",
    [_rtc_rows(route_open=2), _rtc_rows(route_close=True), _rtc_rows(route_open="1")],
    ids=["two", "bool", "text"],
)
def test_the_generator_stops_on_a_mark_the_rule_does_not_take(rows: list[dict[str, Any]]) -> None:
    gen = _generator()
    ctxs = {ConnectType.SINGLE: None, ConnectType.HB3: "T8030P0000000001"}
    with pytest.raises(ValueError, match="rtcSendRoute"):
        gen.generate_rtc(_Harness(rows), Path("x"), "T8215", "T8215P2", ctxs)


def test_the_generator_stops_on_a_recorded_command_the_rule_does_not_decide(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A built open the station rule cannot route (a 1700 without a sub-command) stops
    the run instead of being recorded."""
    gen = _generator()
    monkeypatch.setattr(gen, "_rtc_library", lambda *_: {LiveOpen.SINGLE_RTC: {"cmd": 1700}})
    rows = [{"cmd": 1700, "rtcSendRoute": 0, "webRtc": True}, {"cmd": 1004, "rtcSendRoute": 0}]
    ctxs = {ConnectType.SINGLE: None, ConnectType.HB3: "T8030P0000000001"}
    with pytest.raises(UnsupportedError, match="no route rule"):
        gen.generate_rtc(_Harness(rows), Path("x"), "T8223", "T8223P2", ctxs)


def test_the_generator_stops_on_a_command_the_rule_does_not_decide() -> None:
    gen = _generator()
    with pytest.raises(UnsupportedError, match="no route rule"):
        gen.check_routes("T8030P0000000001", {"cmd": 1700}, {"cmd": 1004}, (0, 0))
    gen.check_routes(
        "T8030P0000000001",
        {"cmd": 1350, "params": {"cmd": 1003}},
        {"cmd": 1350, "subCmd": 1004},
        (0, 1),
    )
