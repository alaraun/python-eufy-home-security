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
from eufy_home_security.devices._live_open_data import LIVE_OPEN_RTC, LIVE_STOP_RTC
from eufy_home_security.devices.live_open import (
    STATION_OPENS,
    LiveOpen,
    LiveStop,
    has_live_open,
    library_live_open,
    live_stop,
)
from eufy_home_security.devices.recipes import PARENT_CONNECT_TYPES, ConnectType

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


def test_no_multi_camera_open_behind_another_station_kind() -> None:
    assert live_open.live_open("T8172", ConnectType.M8025) is LiveOpen.NVR
    assert live_stop("T8172", ConnectType.M8025) is LiveStop.STATION
    assert library_live_open("T8172", ConnectType.M8025, over_webrtc=False) is None


def test_no_1700_open_behind_a_station_without_the_handlers_stop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(live_open, "_STOPS", {"T8600": {ConnectType.HB3: None}})
    assert library_live_open("T8600", ConnectType.HB3, over_webrtc=False) is None


def test_no_1700_open_behind_another_station_kind() -> None:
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


def test_the_handlers_open_and_stop_on_the_live_call() -> None:
    assert live_open.rtc_live_open("t8215", ConnectType.HB3) == (LiveOpen.NVR, LiveStop.BARE)
    assert live_open.rtc_live_open("T8174", ConnectType.M8025) == (LiveOpen.NVR, LiveStop.STATION)
    # The data-channel route (T8223) and a form the library does not build (T8217).
    assert live_open.rtc_live_open("T8223", ConnectType.HB3) is None
    assert live_open.rtc_live_open("T8217", ConnectType.HB3) is None
    assert live_open.rtc_live_open("T9999", ConnectType.HB3) is None
    assert live_open.rtc_live_open(None, ConnectType.HB3) is None


def test_every_rtc_open_has_its_stop() -> None:
    for code, opens in LIVE_OPEN_RTC.items():
        assert set(opens) == set(LIVE_STOP_RTC[code]), code
        assert ConnectType.SINGLE.value not in opens, code


def _rtc_rows(route_open: int = 1, route_close: int = 1, **close: Any) -> list[dict[str, Any]]:
    gen = _generator()
    library = gen._nvr_recipes(gen.CHANNEL, gen.rtc_player(gen.CHANNEL))
    opened = {**library[LiveOpen.NVR].as_handler_dict(), "rtcSendRoute": route_open, "webRtc": True}
    closed = {"cmd": 1004, "rtcSendRoute": route_close, **close}
    return [opened, closed]


class _Harness:
    """Stands in for the Node harness: every request gets the row of its identifier."""

    def __init__(self, rows: list[dict[str, Any]], *, vary: bool = False) -> None:
        self.rows = rows
        self.vary = vary

    def handler_file(self, cache: Path, code: str) -> Path:
        return cache / code

    def run_handler(self, handler: Path, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for request in requests:
            assert request["extra_value"] == {
                "parentExtraData": {"firmware_main_version": "9.9.9.9"}
            }
            row = self.rows[request["identifier"] == "close_live_stream"]
            if self.vary and request["device"]["main_sw_version"] == "1.0.0.0":
                row = {**row, "rtcSendRoute": 0}
            out.append(row)
        return out


@pytest.mark.parametrize(
    ("rows", "vary", "want"),
    [
        (_rtc_rows(), False, ("nvr", "bare")),
        (_rtc_rows(route_open=0), False, None),
        (_rtc_rows(route_close=0), False, None),
        (_rtc_rows(), True, None),
        (_rtc_rows(params={"channel": 1}, subCmd=1004), False, None),
    ],
    ids=["media-call", "open-on-data", "close-on-data", "by-firmware", "unbuilt-stop"],
)
def test_the_generator_records_only_both_commands_on_the_live_call(
    rows: list[dict[str, Any]], vary: bool, want: tuple[str, str] | None
) -> None:
    gen = _generator()
    ctxs = {ConnectType.SINGLE: None, ConnectType.HB3: "T8030P0000000001"}
    opens, stops = gen.generate_rtc(_Harness(rows, vary=vary), Path("x"), "T8215", "T8215P2", ctxs)
    got = (opens["HB3"], stops["HB3"]) if opens else None
    assert got == want
