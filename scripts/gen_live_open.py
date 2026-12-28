"""Generate ``devices/_live_open_data.py``: which library live open each product's handler asks for.

For every cached product whose thing description has ``open_live_stream``, the vendor
handler runs offline (``scripts/thing_models.py`` harness, Node) once standalone and once
behind each station kind of ``PARENT_CONNECT_TYPES``, with the input the app's live player
gives it. Each recipe is compared with the library's builders; the file records, per
product and connect type, the :class:`~eufy_home_security.devices.live_open.LiveOpen`
whose recipe equals the handler's (the keys of ``HANDLER_UNUSED_KEYS`` aside), or null
when none does. A multi-camera open behind a HomeBase 3 must also match with the view
fields the app's player adds there (its view mode included,
:func:`~eufy_home_security.devices.live_view.player_view`), for every layout of a
two-lens camera; that run decides between its two forms, and decides alone where the
bare input matches no open. Behind a station, where the handler sends an open, its
``close_live_stream`` is recorded too, as the
:class:`~eufy_home_security.devices.live_open.LiveStop` it is, or null.

A second run gives the handler the app's WebRTC live player input behind each station
kind (its view mode as above) for every layout, with and without a lens list
(``RTC_VIEWS``), the station's firmware at or above every bound the handler compares
(``RTC_STATION_FIRMWARE``). Where the library builds both its open, in one form for every
layout, and its close, the same for every firmware version of the device, the open and
the stop are recorded in ``LIVE_OPEN_RTC`` and ``LIVE_STOP_RTC``, and the call each names
(``rtcSendRoute``, :func:`route_mark`) in ``LIVE_ROUTE_RTC``; the station's command rule
(:func:`~eufy_home_security.devices.rtc_routes.command_route`) decides the final route
from it at runtime. A mark the rule does not take, or a recorded command it does not
decide, stops the run. A third run does the same for each product the app reaches over
WebRTC as its own station (:func:`generate_solo_rtc`), at every firmware version its
handler or the command rule compares, and records it under ``SINGLE``. Runs on a
maintainer host only; nothing at runtime executes vendor code.

The table is a Python module, so reading it is an import and never file I/O on the
event loop.

    gen_live_open.py [--cache DIR] [--out FILE] [--check]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from types import ModuleType
from typing import Any

from eufy_home_security.devices.live_open import (
    NVR_OPENS,
    STATION_OPENS,
    LiveOpen,
    LiveStop,
    multi_camera_open,
)
from eufy_home_security.devices.live_view import (
    Lens,
    LensView,
    LiveView,
    live_view,
    player_input,
    player_view,
    rtc_player_input,
)
from eufy_home_security.devices.model_settings import product_code_of
from eufy_home_security.devices.recipes import (
    HANDLER_UNUSED_KEYS,
    PARENT_CONNECT_TYPES,
    ConnectType,
    close_live_stream,
    close_live_stream_station,
    open_live_stream_bare,
    open_live_stream_single,
    open_live_stream_station,
    open_live_stream_station_rtc,
)
from eufy_home_security.devices.rtc_routes import (
    HANDLER_MARKS,
    LIVE_COMMAND_FIRMWARE,
    RtcCommandRoute,
    command_route,
)
from eufy_home_security.devices.webrtc import RouteDevice, app_webrtc_only

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CACHE = ROOT / ".work" / "cache" / "things_all"
DEFAULT_OUT = ROOT / "src" / "eufy_home_security" / "devices" / "_live_open_data.py"
# the app build every generator's inputs come from: scripts/data/app_version.json
APP_VERSION = json.loads(
    (ROOT / "scripts" / "data" / "app_version.json").read_text(encoding="utf-8")
)["app_version"]
CHANNEL = 1
ACCOUNT = "0123456789abcdef0123456789abcdef01234567"
KEY = "0123456789ABCDEF" * 16
#: What the app's live player hands the handler when it starts playing.
PLAYER_INPUT: Mapping[str, Any] = {
    "key": KEY,
    "userId": ACCOUNT,
    "ClientOS": "ANDROID",
    "streamType": 0,
    "cameraType": 0,
    "entryType": 0,
}


RTC_STATION_FIRMWARE = "9.9.9.9"
"""The station firmware of the WebRTC run: at or above every bound a handler compares
for the live call's route."""
RTC_MSG_ID = 1
RTC_STREAM_TYPE = 2
"""The stream type of the WebRTC live player's input."""


def app_view(view: LiveView, serial: str, parent: str | None, version: str) -> LiveView:
    """``view`` as the app's player opens it on ``serial`` at firmware ``version`` behind
    the station ``parent`` (None: on its own)."""
    devices = [
        RouteDevice(
            serial=serial,
            product_code=product_code_of(None, serial),
            station_serial=parent,
            firmware=version,
        )
    ]
    if parent is not None:
        devices.append(RouteDevice(serial=parent, product_code=product_code_of(None, parent)))
    return player_view(view, serial, devices)


TWO_LENSES = (Lens(1, 0), Lens(1, 1))
"""The lens list the multi-camera runs give the player (a fixed and a moving lens)."""
RTC_VIEWS = tuple((lenses, view) for lenses in ((), TWO_LENSES) for view in LensView)
"""The lens list and layout of each WebRTC run: every layout the library can be asked for,
of a camera that lists no lenses and of one that lists two."""


def rtc_players(
    channel: int, serial: str, parent: str | None, version: str
) -> list[dict[str, Any]]:
    """The WebRTC live player's input for each of :data:`RTC_VIEWS` of ``channel`` on
    ``serial`` at firmware ``version`` behind ``parent`` (None: on its own;
    :func:`app_view`)."""
    return [
        rtc_player_input(
            account_id=ACCOUNT,
            view=app_view(live_view(channel, lenses, view), serial, parent, version),
            msg_id=RTC_MSG_ID,
        )
        for lenses, view in RTC_VIEWS
    ]


def _harness() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "thing_models", ROOT / "scripts" / "thing_models.py"
    )
    if spec is None or spec.loader is None:
        raise ImportError("scripts/thing_models.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["thing_models"] = module
    spec.loader.exec_module(module)
    return module


#: Firmware versions each request is run with; a product whose open depends on them is
#: recorded as null (the library would need the device's version to choose).
VERSIONS = ("1.0.0.0", "9.9.9.9")


def serial_for(code: str) -> str:
    """A synthetic serial whose product code is ``code`` (the serial rules can pick a
    variant by a later character, as a T8410C by index 6)."""
    for digit in "0123456789":
        serial = f"{code[:5]}P{digit}000054321"
        if product_code_of(None, serial) == code:
            return serial
    return f"{code[:5]}P2000054321"


def contexts() -> dict[ConnectType, str | None]:
    """Each connect type with a parent serial that yields it (None: standalone)."""
    out: dict[ConnectType, str | None] = {ConnectType.SINGLE: None}
    for prefix, kind in sorted(PARENT_CONNECT_TYPES.items()):
        out.setdefault(kind, f"{prefix}P0000000001")
    return out


def _library_recipes(channel: int) -> dict[LiveOpen, dict[str, Any]]:
    built = {
        **{
            mode: open_live_stream_station(
                channel=channel, account_id=ACCOUNT, key_hex=KEY, m_value5=value5
            )
            for mode, value5 in STATION_OPENS.items()
        },
        LiveOpen.SINGLE: open_live_stream_single(channel=channel, account_id=ACCOUNT, key_hex=KEY),
        LiveOpen.SINGLE_NO_EXT: open_live_stream_single(
            channel=channel, account_id=ACCOUNT, key_hex=KEY, ext_value=False
        ),
        LiveOpen.BARE: open_live_stream_bare(key_hex=KEY),
        **_nvr_recipes(channel, PLAYER_INPUT),
    }
    return {mode: recipe.as_handler_dict() for mode, recipe in built.items()}


NVR_ORDER = tuple(mode for mode in LiveOpen if mode in NVR_OPENS)
"""The multi-camera opens in the order a match is taken (their definition order: the
plain form first)."""


def _nvr_recipes(channel: int, player: Mapping[str, Any]) -> dict[LiveOpen, Any]:
    return {mode: multi_camera_open(mode, channel=channel, player=player) for mode in NVR_ORDER}


def _p2p_nvr_library(player: Mapping[str, Any]) -> dict[LiveOpen, dict[str, Any]]:
    """The multi-camera opens the library builds for the P2P player's input ``player``."""
    return {mode: r.as_handler_dict() for mode, r in _nvr_recipes(CHANNEL, player).items()}


def view_inputs(channel: int, serial: str, parent: str, version: str) -> list[dict[str, Any]]:
    """The player's input under the HomeBase 3 ``parent`` for each layout of a two-lens
    camera ``serial`` at firmware ``version`` (:func:`app_view`)."""
    return [
        player_input(
            account_id=ACCOUNT,
            key_hex=KEY,
            view=app_view(live_view(channel, TWO_LENSES, view), serial, parent, version),
            station_fields=True,
        )
        for view in LensView
    ]


def classify_views(
    handler_p2ps: list[Mapping[str, Any]],
    libraries: list[dict[LiveOpen, dict[str, Any]]],
    *,
    over_rtc: bool = False,
) -> LiveOpen | None:
    """The library open equal to the handler's in every layout, or None: ``libraries`` holds
    the opens the library builds for the input behind each of ``handler_p2ps``.
    ``over_rtc`` as :func:`classify`."""
    for mode in libraries[0]:
        if all(
            classify(p2p, {mode: library[mode]}, over_rtc=over_rtc) is mode
            for p2p, library in zip(handler_p2ps, libraries, strict=True)
        ):
            return mode
    return None


def _wanted(handler_p2p: Mapping[str, Any]) -> dict[str, Any]:
    """The handler's recipe without the keys the library does not act on; the
    ``webRtc`` flag too (it is checked before this)."""
    return {k: v for k, v in handler_p2p.items() if k not in HANDLER_UNUSED_KEYS and k != "webRtc"}


def classify(
    handler_p2p: Mapping[str, Any],
    library: Mapping[LiveOpen, dict[str, Any]],
    *,
    over_rtc: bool = False,
) -> LiveOpen | None:
    """The library open equal to the handler's, or None; an open the handler flags
    ``webRtc`` (its ``isSupportWebRtc`` lists the parent) is never one, unless it is
    ``over_rtc``."""
    if handler_p2p.get("webRtc") and not over_rtc:
        return None
    wanted = _wanted(handler_p2p)
    return next((mode for mode, recipe in library.items() if recipe == wanted), None)


def classify_stop(
    handler_p2p: Mapping[str, Any], channel: int, *, over_rtc: bool = False
) -> LiveStop | None:
    """The library stop the handler's ``close_live_stream`` is, or None: a bare 1004,
    or a 1350 command object of cmd 1004 naming ``channel``. ``over_rtc`` as
    :func:`classify`."""
    if handler_p2p.get("webRtc") and not over_rtc:
        return None
    wanted = _wanted(handler_p2p)
    if wanted == close_live_stream().as_handler_dict():
        return LiveStop.BARE
    if wanted == close_live_stream_station(channel).as_handler_dict():
        return LiveStop.STATION
    return None


def _one(values: list[Any]) -> Any:
    """The value every firmware version gave, or None when they differ."""
    return values[0] if values[0] is not None and len(set(values)) == 1 else None


def route_mark(handler_p2p: Mapping[str, Any]) -> int | None:
    """The handler's ``rtcSendRoute`` for this command. One that names none counts as 0,
    as the app reads it, where the handler flags the command ``webRtc``; elsewhere it is no
    WebRTC command (None). Raises :class:`ValueError` for a value the route rule does not
    take."""
    mark = handler_p2p.get("rtcSendRoute")
    if mark is None:
        return 0 if handler_p2p.get("webRtc") else None
    if isinstance(mark, bool) or mark not in HANDLER_MARKS:
        raise ValueError(f"rtcSendRoute {mark!r}: not a route the rule knows")
    return int(mark)


def _rtc_library(player: Mapping[str, Any]) -> dict[LiveOpen, dict[str, Any]]:
    """The opens the library builds for the WebRTC live player's input ``player``."""
    single = open_live_stream_single(
        channel=CHANNEL, account_id=ACCOUNT, key_hex=None, stream_type=RTC_STREAM_TYPE
    )
    station = open_live_stream_station_rtc(channel=CHANNEL, player=player)
    return {
        **{mode: r.as_handler_dict() for mode, r in _nvr_recipes(CHANNEL, player).items()},
        LiveOpen.SINGLE_RTC: single.as_handler_dict(),
        LiveOpen.STATION_RTC: station.as_handler_dict(),
    }


def routes_of(
    station: str,
    open_p2p: Mapping[str, Any],
    close_p2p: Mapping[str, Any],
    marks: tuple[int, int],
    firmware: str = RTC_STATION_FIRMWARE,
) -> tuple[RtcCommandRoute, RtcCommandRoute]:
    """The calls the command rule of ``station`` at ``firmware`` puts the open and the close
    on. Raises :class:`~eufy_home_security.exceptions.UnsupportedError` when it does not
    decide one."""

    def route(p2p: Mapping[str, Any], mark: int) -> RtcCommandRoute:
        sub = p2p.get("subCmd")
        if sub is None and isinstance(p2p.get("params"), Mapping):
            sub = p2p["params"].get("cmd")
        return command_route(
            station_sn=station,
            firmware=firmware,
            cmd=int(p2p["cmd"]),
            sub_cmd=None if sub is None else int(sub),
            mark=mark,
        )

    return route(open_p2p, marks[0]), route(close_p2p, marks[1])


def _rtc_request(
    identifier: str,
    payload: Mapping[str, Any],
    serial: str,
    parent: str,
    version: str,
    *,
    station_version: str = RTC_STATION_FIRMWARE,
) -> dict[str, Any]:
    return {
        "identifier": identifier,
        "payload": dict(payload),
        "device": {
            "device_sn": serial,
            "parent_sn": parent,
            "device_channel": CHANNEL,
            "main_sw_version": version,
        },
        "extra_value": {"parentExtraData": {"firmware_main_version": station_version}},
    }


def generate_rtc(
    tm: ModuleType, cache: Path, code: str, serial: str, ctxs: Mapping[ConnectType, str | None]
) -> tuple[dict[str, str | None], dict[str, str | None], dict[str, tuple[int, int]]]:
    """The open and stop of ``code`` over WebRTC per station kind, where the library
    builds both, and the call each names (see the module docstring)."""
    parents = {kind: parent for kind, parent in ctxs.items() if parent is not None}
    requests = []
    for parent in parents.values():
        for version in VERSIONS:
            run = (serial, parent, version)
            requests += [
                _rtc_request("open_live_stream", player, *run)
                for player in rtc_players(CHANNEL, *run)
            ]
            requests.append(_rtc_request("close_live_stream", {}, *run))
    p2ps = iter(tm.run_handler(tm.handler_file(cache, code), requests))
    opens: dict[str, str | None] = {}
    stops: dict[str, str | None] = {}
    marks: dict[str, tuple[int, int]] = {}
    for kind, parent in parents.items():
        open_rows: list[Mapping[str, Any]] = []
        close_rows: list[Mapping[str, Any]] = []
        modes: list[LiveOpen | None] = []
        for version in VERSIONS:
            libraries = [_rtc_library(p) for p in rtc_players(CHANNEL, serial, parent, version)]
            views = [next(p2ps) for _ in libraries]
            modes.append(classify_views(views, libraries, over_rtc=True))
            open_rows += views
            close_rows.append(next(p2ps))
        open_mark = _one([route_mark(p) for p in open_rows])
        stop_mark = _one([route_mark(p) for p in close_rows])
        if open_mark is None or stop_mark is None:
            continue
        mode = _one(modes)
        stop = _one([classify_stop(p, CHANNEL, over_rtc=True) for p in close_rows])
        if mode is not None and stop is not None:
            routes_of(parent, open_rows[0], close_rows[0], (open_mark, stop_mark))
            opens[kind.value], stops[kind.value] = mode.value, stop.value
            marks[kind.value] = (open_mark, stop_mark)
    return opens, stops, marks


_VERSION_TEXT = re.compile(r"""["'`](\d+\.\d+\.\d+\.\d+)["'`]""")


def solo_versions(serial: str, handler_text: str) -> tuple[str, ...]:
    """The firmware versions the standalone WebRTC run gives ``serial``: :data:`VERSIONS`,
    and each version its handler or :data:`LIVE_COMMAND_FIRMWARE` compares with the ones
    right below and above it."""
    bounds = {tuple(map(int, v.split("."))) for v in _VERSION_TEXT.findall(handler_text)}
    if (number := LIVE_COMMAND_FIRMWARE.get(serial[:5])) is not None:
        bounds.add(tuple(map(int, str(number))))
    found = {tuple(map(int, v.split("."))) for v in VERSIONS}
    for *head, last in bounds:
        found |= {(*head, near) for near in (last - 1, last, last + 1) if near >= 0}
    return tuple(".".join(map(str, v)) for v in sorted(found))


def generate_solo_rtc(
    tm: ModuleType, cache: Path, code: str, serial: str
) -> tuple[str, str, tuple[int, int]] | None:
    """The open and stop of ``code`` over WebRTC as its own station, and the call each names,
    where the library builds both at every firmware version the app reaches it at that way
    (:func:`solo_versions`, :func:`~eufy_home_security.devices.webrtc.app_webrtc_only`); None
    elsewhere and for a hub. A handler can mark a command by the station's own firmware: the
    recorded mark is then 0, and a version at which the command rule would not give the
    handler's route from it raises :class:`ValueError`."""
    if serial[:5] in PARENT_CONNECT_TYPES:
        return None
    handler = tm.handler_file(cache, code)
    versions = [
        version
        for version in solo_versions(serial, handler.read_text(encoding="utf-8"))
        if app_webrtc_only(RouteDevice(serial=serial, product_code=code, firmware=version))
    ]
    if not versions:
        return None
    requests = []
    for version in versions:
        run = (serial, serial, version)
        requests += [
            _rtc_request("open_live_stream", player, *run, station_version=version)
            for player in rtc_players(CHANNEL, serial, None, version)
        ]
        requests.append(_rtc_request("close_live_stream", {}, *run, station_version=version))
    p2ps = iter(tm.run_handler(handler, requests))
    modes: list[LiveOpen | None] = []
    stops: list[LiveStop | None] = []
    rows: list[tuple[str, Mapping[str, Any], Mapping[str, Any], tuple[int, int]]] = []
    for version in versions:
        libraries = [_rtc_library(p) for p in rtc_players(CHANNEL, serial, None, version)]
        views = [next(p2ps) for _ in libraries]
        close = next(p2ps)
        open_mark, stop_mark = _one([route_mark(p) for p in views]), route_mark(close)
        if open_mark is None or stop_mark is None:
            return None
        modes.append(classify_views(views, libraries, over_rtc=True))
        stops.append(classify_stop(close, CHANNEL, over_rtc=True))
        rows.append((version, views[0], close, (open_mark, stop_mark)))
    mode, stop = _one(modes), _one(stops)
    if mode is None or stop is None:
        return None
    recorded = (min(m[0] for *_, m in rows), min(m[1] for *_, m in rows))
    for version, opened, close, marks in rows:
        if routes_of(serial, opened, close, recorded, version) != routes_of(
            serial, opened, close, marks, version
        ):
            raise ValueError(f"{code} at {version}: the rule does not give the marks {marks}")
    return mode.value, stop.value, recorded


def generate(
    cache: Path,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Per product: the open per connect type, and the stop per station connect type
    where the handler sends an open; then the open and the stop on the live call per
    station kind (:func:`generate_rtc`) and as the product's own station
    (:func:`generate_solo_rtc`)."""
    tm = _harness()
    libraries = {channel: _library_recipes(channel) for channel in (0, CHANNEL)}
    ctxs = contexts()
    channels = [0 if parent is None else CHANNEL for parent in ctxs.values()]
    products: dict[str, dict[str, str | None]] = {}
    stops: dict[str, dict[str, str | None]] = {}
    rtc_opens: dict[str, dict[str, str | None]] = {}
    rtc_stops: dict[str, dict[str, str | None]] = {}
    rtc_marks: dict[str, dict[str, tuple[int, int]]] = {}
    for code in tm.cached_product_codes(cache):
        if "open_live_stream" not in tm.identifiers(tm.load_td(cache, code), "actions"):
            continue
        serial = serial_for(code)
        requests = []
        for identifier, payload in (("open_live_stream", PLAYER_INPUT), ("close_live_stream", {})):
            for version in VERSIONS:
                for parent in ctxs.values():
                    device: dict[str, Any] = {
                        "device_sn": serial,
                        "parent_sn": parent or serial,
                        "device_channel": 0 if parent is None else CHANNEL,
                        "main_sw_version": version,
                    }
                    requests.append(
                        {"identifier": identifier, "payload": dict(payload), "device": device}
                    )
        p2ps = tm.run_handler(tm.handler_file(cache, code), requests)
        rows = [p2ps[i * len(ctxs) : (i + 1) * len(ctxs)] for i in range(2 * len(VERSIONS))]
        opens = [
            [classify(p2p, libraries[ch]) for p2p, ch in zip(row, channels, strict=True)]
            for row in rows[: len(VERSIONS)]
        ]
        closes = [
            [classify_stop(p2p, ch) for p2p, ch in zip(row, channels, strict=True)]
            for row in rows[len(VERSIONS) :]
        ]
        modes = {
            kind: _one(list(found))
            for kind, found in zip(ctxs, zip(*opens, strict=True), strict=True)
        }
        if modes.get(ConnectType.HB3) in (*NVR_OPENS, None):
            modes[ConnectType.HB3] = _homebase3_views(tm, cache, code, serial, ctxs)
        products[code] = {kind.value: None if m is None else m.value for kind, m in modes.items()}
        behind = {
            kind.value: (None if (stop := _one(list(found))) is None else stop.value)
            for kind, found in zip(ctxs, zip(*closes, strict=True), strict=True)
            if kind is not ConnectType.SINGLE and modes[kind] is not None
        }
        if behind:
            stops[code] = behind
        rtc_open, rtc_stop, rtc_mark = generate_rtc(tm, cache, code, serial, ctxs)
        if (solo := generate_solo_rtc(tm, cache, code, serial)) is not None:
            single = ConnectType.SINGLE.value
            rtc_open = {single: solo[0], **rtc_open}
            rtc_stop = {single: solo[1], **rtc_stop}
            rtc_mark = {single: solo[2], **rtc_mark}
        if rtc_open:
            rtc_opens[code], rtc_stops[code], rtc_marks[code] = rtc_open, rtc_stop, rtc_mark
    return products, stops, rtc_opens, rtc_stops, rtc_marks


def _homebase3_views(
    tm: ModuleType, cache: Path, code: str, serial: str, ctxs: Mapping[ConnectType, str | None]
) -> LiveOpen | None:
    """The multi-camera open the handler of ``code`` sends behind a HomeBase 3 for
    every layout and firmware version, or None."""
    parent = ctxs[ConnectType.HB3]
    if parent is None:
        raise ValueError("no HomeBase 3 context")
    players = {version: view_inputs(CHANNEL, serial, parent, version) for version in VERSIONS}
    requests = [
        {
            "identifier": "open_live_stream",
            "payload": player,
            "device": {
                "device_sn": serial,
                "parent_sn": parent,
                "device_channel": CHANNEL,
                "main_sw_version": version,
            },
        }
        for version in VERSIONS
        for player in players[version]
    ]
    p2ps = tm.run_handler(tm.handler_file(cache, code), requests)
    per_version = len(LensView)
    found = [
        classify_views(
            p2ps[i * per_version : (i + 1) * per_version],
            [_p2p_nvr_library(player) for player in players[version]],
        )
        for i, version in enumerate(VERSIONS)
    ]
    return _one(found)


def _table(name: str, rows: Mapping[str, Mapping[str, str | None]]) -> list[str]:
    lines = [f"{name}: Final[dict[str, dict[str, str | None]]] = {{"]
    for code, values in rows.items():
        lines.append(f"    {json.dumps(code)}: {{")
        lines.extend(
            f"        {json.dumps(kind)}: {'None' if value is None else json.dumps(value)},"
            for kind, value in values.items()
        )
        lines.append("    },")
    lines.append("}")
    return lines


def _marks_table(rows: Mapping[str, Mapping[str, tuple[int, int]]]) -> list[str]:
    lines = ["LIVE_ROUTE_RTC: Final[dict[str, dict[str, tuple[int, int]]]] = {"]
    for code, values in rows.items():
        lines.append(f"    {json.dumps(code)}: {{")
        lines.extend(f"        {json.dumps(kind)}: ({a}, {b})," for kind, (a, b) in values.items())
        lines.append("    },")
    lines.append("}")
    return lines


def render(
    products: Mapping[str, Mapping[str, str | None]],
    stops: Mapping[str, Mapping[str, str | None]],
    rtc_opens: Mapping[str, Mapping[str, str | None]],
    rtc_stops: Mapping[str, Mapping[str, str | None]],
    rtc_marks: Mapping[str, Mapping[str, tuple[int, int]]],
) -> str:
    """The module text: one line per product and connect type, in table order."""
    lines = [
        '"""Generated by scripts/gen_live_open.py from the eufy app\'s product handlers; do not',
        "edit. Per product code and connect type, the library open (``LiveOpen`` value) that",
        "reproduces the handler's ``open_live_stream``, or None; and behind a station,",
        "where the handler sends an open, the library stop (``LiveStop`` value) its",
        "``close_live_stream`` is, or None. ``LIVE_OPEN_RTC`` and ``LIVE_STOP_RTC``: per",
        "product code and station kind (``SINGLE``: a product the app reaches over WebRTC as",
        "its own station), the open and the stop the handler sends over WebRTC, where the",
        "library builds both; ``LIVE_ROUTE_RTC``: the ``rtcSendRoute``",
        "the handler marks each with (open, stop), 0 where it names none on a command it",
        "flags ``webRtc``, or names the live call at some firmware versions only.",
        '"""',
        "",
        "from typing import Final",
        "",
        f"APP_VERSION: Final = {json.dumps(APP_VERSION)}",
        "",
        *_table("LIVE_OPEN", products),
        "",
        *_table("LIVE_STOP", stops),
        "",
        *_table("LIVE_OPEN_RTC", rtc_opens),
        "",
        *_table("LIVE_STOP_RTC", rtc_stops),
        "",
        *_marks_table(rtc_marks),
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate devices/_live_open_data.py.")
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--check", action="store_true", help="compare with --out, write nothing")
    args = parser.parse_args(argv)
    if (refused := _harness().node.node_refusal("gen_live_open")) is not None:
        return refused
    text = render(*generate(args.cache))
    if args.check:
        same = args.out.exists() and args.out.read_text(encoding="utf-8") == text
        print("up to date" if same else f"{args.out} differs")
        return 0 if same else 1
    args.out.write_text(text, encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
