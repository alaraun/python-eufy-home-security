"""Which live open the app's handler sends for a product, per connect type (generated data).

``_live_open_data.py`` is written by ``scripts/gen_live_open.py`` from the product handlers the eufy
app runs: for each product and connect type, the library's open whose recipe equals the handler's,
or none; behind a station, the stop the handler sends after that open; and per station kind, and
for a product the app reaches over WebRTC as its own station, the open and the stop the handler
sends on the call that carries each over WebRTC (as the handler marks it). A product the table does
not list (no cached handler, or no ``open_live_stream`` action) has no recorded open. Pure lookups:
no I/O.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Final

from ..exceptions import UnsupportedError
from ._live_open_data import (
    APP_VERSION,
    LIVE_OPEN,
    LIVE_OPEN_RTC,
    LIVE_ROUTE_RTC,
    LIVE_STOP,
    LIVE_STOP_RTC,
)
from .recipes import (
    ConnectType,
    Recipe,
    open_live_stream_nvr,
    open_live_stream_station_rtc,
)


class LiveOpen(StrEnum):
    """A live open the library sends exactly as a product's handler describes it."""

    STATION = "station"
    """1350/1003 command object with the plain payload
    (:func:`~.recipes.open_live_stream_station`); to a HomeBase 3 the library sends the
    app's T8030 fields as well, as the app's live player adds them."""
    STATION_V5 = "station_v5"
    """:attr:`STATION` whose command object carries ``mValue5`` 5 instead of 0."""
    SINGLE = "single"
    """1700 with sub-command 1000 and ``extValue`` (:func:`~.recipes.open_live_stream_single`).
    Behind a station it goes on the station's session with the camera's channel."""
    SINGLE_NO_EXT = "single_no_ext"
    """1700 with sub-command 1000, without ``extValue``."""
    SINGLE_RTC = "single_rtc"
    """1700 with sub-command 1000 as a handler builds it for the WebRTC live player:
    ``extValue``, stream type 2 and no media key (the call's own keys protect the
    video)."""
    STATION_RTC = "station_rtc"
    """1350/1003 command object as a handler builds the station open for the WebRTC live
    player: its payload carries the player's fields, the view's included, and no media key
    (:func:`~.recipes.open_live_stream_station_rtc`)."""
    BARE = "bare"
    """Bare 1003 frame carrying the channel (u32le) and the stream key
    (:func:`~.recipes.open_live_stream_bare`). Standalone it stops with a bare 1004 of
    four zero bytes; behind a station it goes on the station's session with the camera's
    channel and stops as :class:`LiveStop` records."""
    NVR = "nvr"
    """1350/1003 command object with the multi-camera payload that names the view
    (:func:`~.recipes.open_live_stream_nvr`; the lenses and layout from
    :mod:`.live_view`)."""
    NVR_LENS = "nvr_lens"
    """:attr:`NVR` whose ``camera_type`` names the moving lens of a one-lens view. Told
    apart from :attr:`NVR` where the view reaches the handler: behind a HomeBase 3 and over
    WebRTC; elsewhere the two send the same body and the table records :attr:`NVR`."""
    NVR_VIEW_MODE = "nvr_view_mode"
    """:attr:`NVR` whose payload names view mode -1 where the live player's input names
    none (or 0). Told apart from :attr:`NVR` where the player sends no view (behind a
    station other than a HomeBase 3); where it sends one the two send the same body and
    the table records :attr:`NVR`."""


NVR_OPENS: Final = frozenset({LiveOpen.NVR, LiveOpen.NVR_LENS, LiveOpen.NVR_VIEW_MODE})
"""The multi-camera opens."""

RTC_PLAYER_OPENS: Final = NVR_OPENS | {LiveOpen.STATION_RTC}
"""The 1350/1003 opens built from the WebRTC live player's input (:func:`rtc_player_open`)."""

STATION_OPENS: Final[Mapping[LiveOpen, int]] = MappingProxyType(
    {LiveOpen.STATION: 0, LiveOpen.STATION_V5: 5}
)
"""The 1350/1003 plain-payload opens and the ``mValue5`` each sends."""


class LiveStop(StrEnum):
    """The stop a product's handler sends after its open behind a station."""

    BARE = "bare"
    """A bare 1004 frame whose body is the camera's channel (u32)."""
    STATION = "station"
    """A 1350 command object of cmd 1004 naming the camera's channel."""


class LiveRoute(StrEnum):
    """How the library carries a device's live stream on its station
    (:meth:`~..station.Station.live_route`): live view, live image and live snapshot."""

    P2P = "p2p"
    """On the station's own session (its P2P link)."""
    RTC_CALL = "rtc_call"
    """On a WebRTC live call to the camera, beside the station's own link."""
    NONE = "none"
    """No live stream: the library sends the device no live open there."""


_TABLE: Final[Mapping[str, Mapping[ConnectType, LiveOpen | None]]] = MappingProxyType(
    {
        code: MappingProxyType(
            {
                ConnectType(kind): None if mode is None else LiveOpen(mode)
                for kind, mode in modes.items()
            }
        )
        for code, modes in LIVE_OPEN.items()
    }
)

_STOPS: Final[Mapping[str, Mapping[ConnectType, LiveStop | None]]] = MappingProxyType(
    {
        code: MappingProxyType(
            {
                ConnectType(kind): None if stop is None else LiveStop(stop)
                for kind, stop in stops.items()
            }
        )
        for code, stops in LIVE_STOP.items()
    }
)


_RTC: Final[Mapping[str, Mapping[ConnectType, tuple[LiveOpen, LiveStop]]]] = MappingProxyType(
    {
        code: MappingProxyType(
            {
                ConnectType(kind): (LiveOpen(mode), LiveStop(stop))
                for kind, mode in modes.items()
                if mode is not None and (stop := LIVE_STOP_RTC[code].get(kind)) is not None
            }
        )
        for code, modes in LIVE_OPEN_RTC.items()
    }
)


def multi_camera_open(mode: LiveOpen, *, channel: int, player: Mapping[str, Any]) -> Recipe:
    """The multi-camera open ``mode`` (one of :data:`NVR_OPENS`) of the camera on ``channel``
    for the live player's input ``player`` (:func:`~.recipes.open_live_stream_nvr`). Raises
    :class:`~..exceptions.UnsupportedError` for another open."""
    if mode not in NVR_OPENS:
        raise UnsupportedError(f"the {mode.value} live open is not a multi-camera open")
    return open_live_stream_nvr(
        channel=channel,
        player=player,
        camera_type_from_lens=mode is LiveOpen.NVR_LENS,
        default_view_mode=mode is LiveOpen.NVR_VIEW_MODE,
    )


def rtc_player_open(mode: LiveOpen, *, channel: int, player: Mapping[str, Any]) -> Recipe:
    """The open ``mode`` (one of :data:`RTC_PLAYER_OPENS`) of the camera on ``channel`` for the
    WebRTC live player's input ``player`` (:func:`~.live_view.rtc_player_input`). Raises
    :class:`~..exceptions.UnsupportedError` for another open."""
    if mode is LiveOpen.STATION_RTC:
        return open_live_stream_station_rtc(channel=channel, player=player)
    return multi_camera_open(mode, channel=channel, player=player)


def app_version() -> str:
    """The eufy app build whose handlers the table was generated from."""
    return APP_VERSION


def has_live_open(product_code: str | None) -> bool:
    """Whether the table lists ``product_code`` (its handler has a live open)."""
    return product_code is not None and product_code.upper() in _TABLE


def live_open(product_code: str | None, connect: ConnectType) -> LiveOpen | None:
    """The open the handler of ``product_code`` sends under ``connect``; None when the
    product is not listed or its handler sends an open the library does not implement
    (see :func:`has_live_open` to tell the two apart)."""
    if product_code is None:
        return None
    return _TABLE.get(product_code.upper(), {}).get(connect)


def live_stop(product_code: str | None, connect: ConnectType) -> LiveStop | None:
    """The stop the handler of ``product_code`` sends after its open behind a
    ``connect`` station; None where it sends no open there, or a stop the library does
    not implement."""
    if product_code is None:
        return None
    return _STOPS.get(product_code.upper(), {}).get(connect)


def library_live_open(
    product_code: str | None, connect: ConnectType, *, over_webrtc: bool
) -> LiveOpen | None:
    """The open the library sends for ``product_code`` under ``connect``: none where the
    eufy app streams the device over WebRTC (``over_webrtc``, from
    :func:`~.webrtc.app_uses_webrtc`), else the handler's (:func:`live_open`) where the
    library can send it there. On its own session (``SINGLE``) every :class:`LiveOpen`;
    behind a station of any kind the :data:`STATION_OPENS`, and a 1700, bare 1003 or
    multi-camera open where the library sends the handler's stop there
    (:func:`live_stop`): on the station's session, with the camera's channel in the frame
    header, as the eufy app sends it. None otherwise."""
    if over_webrtc:
        return None
    mode = live_open(product_code, connect)
    if connect is ConnectType.SINGLE or mode in STATION_OPENS:
        return mode
    if mode is None or live_stop(product_code, connect) is None:
        return None
    return mode


def rtc_live_open(
    product_code: str | None, connect: ConnectType
) -> tuple[LiveOpen, LiveStop] | None:
    """The open and the stop the handler of ``product_code`` sends behind a ``connect`` station, or
    on its own (``SINGLE``), over WebRTC, both built by the library; None where it sends one of them
    in a form the library does not build. Read only where the eufy app streams the device over
    WebRTC (:func:`~.webrtc.app_uses_webrtc`); :func:`rtc_live_marks` names the call each takes."""
    if product_code is None:
        return None
    return _RTC.get(product_code.upper(), {}).get(connect)


def rtc_live_marks(product_code: str | None, connect: ConnectType) -> tuple[int, int] | None:
    """The handler's ``rtcSendRoute`` of the open and of the stop :func:`rtc_live_open`
    names (1 the live call, 0 the data channel or no call named; the station's command rule,
    :func:`~.rtc_routes.command_route`, decides the call); None where that has none."""
    if product_code is None:
        return None
    return LIVE_ROUTE_RTC.get(product_code.upper(), {}).get(connect.value)
