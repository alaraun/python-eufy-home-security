"""A live view of a camera with one or more lenses, as the eufy app builds it (pure).

The app lists a camera's lenses from its parameter 9240 and opens a live view in one
of a few layouts: one lens, every lens stacked, or one lens with another inset. The
layout reaches the station in the multi-camera live open
(:func:`~.recipes.open_live_stream_nvr`) through the input the app's live player hands
the handler (:func:`player_input`), with the view mode the player adds
(:func:`player_view`). See ``docs/protocol/media.md`` § Multi-camera open.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import IntEnum, StrEnum
from types import MappingProxyType
from typing import Any, Final

from ..exceptions import UnsupportedError
from ..p2p._json import json_int, parse_json
from .app_models import APP_NO_VIEW_MODE
from .recipes import DEFAULT_VIEW_MODE, PIP_CORD_KEYS, StitchMode
from .types import serial_prefix
from .webrtc import RouteDevice, app_multi_live

LENS_LIST_PARAM: Final = 9240
"""The camera parameter that lists its lenses: a JSON list of ``{"type", "id"}``."""


class CameraId(IntEnum):
    """A lens by its id (the ``sensor`` of a channel-list entry)."""

    FIXED = 0
    MOVING = 1


@dataclass(frozen=True, slots=True)
class Lens:
    """One entry of a camera's lens list (:data:`LENS_LIST_PARAM`)."""

    type: int
    id: int


def parse_lenses(value: str | None) -> tuple[Lens, ...]:
    """The lenses a :data:`LENS_LIST_PARAM` value lists, in its order, as the app reads
    it: a missing ``type`` or ``id`` is 0, other keys are ignored, and no value, an
    empty one or one that does not decode as a whole (not a list, an entry not an
    object, a field not an integer) lists none."""
    if not value:
        return ()
    try:
        raw = parse_json(value)
    except ValueError:
        return ()
    if not isinstance(raw, list):
        return ()
    lenses = []
    for entry in raw:
        if not isinstance(entry, Mapping):
            return ()
        kind, ident = json_int(entry.get("type", 0)), json_int(entry.get("id", 0))
        if kind is None or ident is None:
            return ()
        lenses.append(Lens(kind, ident))
    return tuple(lenses)


class LensSource(StrEnum):
    """Where a camera's lens list came from."""

    STATION = "station"
    """The parameters its station reported (a dump), which the app merges into the
    device's parameters and which win over the cloud's copy."""
    CLOUD = "cloud"
    """The cloud's parameter snapshot of the device, when the station reported none."""
    NONE = "none"
    """Neither lists one: the camera shows one lens."""


@dataclass(frozen=True, slots=True, kw_only=True)
class LensReport:
    """A camera's lens list for diagnostics: how many lenses and from where."""

    count: int
    source: LensSource


class LensView(StrEnum):
    """The live view layouts the app offers for a camera."""

    MAIN = "main"
    """One lens: the fixed one (id 0)."""
    SUB = "sub"
    """One lens: the moving one (id 1)."""
    STACKED = "stacked"
    """Every lens, top to bottom."""
    PIP = "pip"
    """Picture in picture, at the app's default inset position."""


_LAYOUTS: Final[Mapping[LensView, tuple[StitchMode, CameraId]]] = MappingProxyType(
    {
        LensView.MAIN: (StitchMode.SINGLE, CameraId.FIXED),
        LensView.SUB: (StitchMode.SINGLE, CameraId.MOVING),
        LensView.STACKED: (StitchMode.STACKED, CameraId.FIXED),
        LensView.PIP: (StitchMode.PIP, CameraId.FIXED),
    }
)

PIP_STATION_VIDEO_TYPE: Final = 9
"""The ``station_video_type`` of a picture-in-picture view."""

PIP_CORD_DEFAULT: Final = (0.65, 0.7, 0.95, 0.9)
"""The app's default inset rectangle (x1, y1, x2, y2) as fractions of the picture."""


@dataclass(frozen=True, slots=True, kw_only=True)
class LiveView:
    """The parameters of one live view, as the eufy app passes them."""

    view: LensView
    stitch_mode: StitchMode
    chn_list: tuple[Mapping[str, int], ...]
    """One entry per lens shown: ``cameraType`` (0), ``chn``, ``index`` (its place),
    ``sensor`` (the lens id)."""
    audio_chn: int
    station_video_type: int
    pip_cord: tuple[float, float, float, float] | None
    view_mode: int | None = None
    """The view mode the player adds to the open's input (:func:`player_view`); None
    for none."""


class ViewMode(IntEnum):
    """The view modes a live player names in a live open (``view_mode``)."""

    DEFAULT = DEFAULT_VIEW_MODE
    SINGLE_MAIN = 0
    """The fixed lens alone."""
    SINGLE_SUB = 1
    """The moving lens alone."""
    PIP_SUB_BOTTOM_RIGHT = 5
    """The moving lens inset at the bottom right."""
    PIP_MAIN_BOTTOM_RIGHT = 9
    """The fixed lens inset at the bottom right."""
    STITCH_MAIN_TOP_SUB_BOTTOM = 12
    """Both lenses stacked, the fixed one on top."""
    STITCH_MAIN_BOTTOM_SUB_TOP = 13
    """Both lenses stacked, the moving one on top."""


_PIP_VIEW_MODES: Final[Mapping[int, ViewMode]] = MappingProxyType(
    {
        0: ViewMode.SINGLE_MAIN,
        1: ViewMode.SINGLE_SUB,
        5: ViewMode.PIP_MAIN_BOTTOM_RIGHT,
        PIP_STATION_VIDEO_TYPE: ViewMode.PIP_SUB_BOTTOM_RIGHT,
    }
)
"""A picture-in-picture view's mode by its ``station_video_type``; others DEFAULT."""


def default_lens_view(lenses: Sequence[Lens]) -> LensView:
    """The layout the app's live page opens in (upright): every lens stacked when the
    camera lists lenses, else the fixed one."""
    return LensView.STACKED if lenses else LensView.MAIN


def live_view(channel: int, lenses: Sequence[Lens], view: LensView) -> LiveView:
    """The app's live parameters for ``view`` of the camera on ``channel`` with
    ``lenses``. One lens names that lens; a layout of several names every listed lens
    (index 0 for the fixed one, 1 for the others), or the fixed one alone when the
    camera lists none."""
    stitch, camera = _LAYOUTS[view]
    if stitch is StitchMode.SINGLE:
        order = [(0, int(camera))]
    elif lenses:
        order = [(0 if lens.id == CameraId.FIXED else 1, lens.id) for lens in lenses]
    else:
        order = [(0, int(CameraId.FIXED))]
    return LiveView(
        view=view,
        stitch_mode=stitch,
        chn_list=tuple(
            MappingProxyType({"cameraType": 0, "chn": channel, "index": index, "sensor": sensor})
            for index, sensor in order
        ),
        audio_chn=channel,
        station_video_type=PIP_STATION_VIDEO_TYPE if stitch is StitchMode.PIP else int(camera),
        pip_cord=PIP_CORD_DEFAULT if stitch is StitchMode.PIP else None,
    )


MULTI_LIVE_SETTING: Final = "support_multiple_live_stream"
"""The property of a station model that shows several cameras in one live view (the app
offers its multi-camera page by it)."""

_APP_GRID: Final = ((3, StitchMode.MULTI_CAMERA),)
_GRIDS: Final[Mapping[str, tuple[tuple[int, StitchMode], ...]]] = MappingProxyType(
    {"T8N00": ((4, StitchMode.GRID_4), (9, StitchMode.GRID_9), (16, StitchMode.GRID_16))}
)
"""The layouts reported on a station model, by the most cameras each holds; every other
model gets what the app sends."""


def max_grid_cameras(product_code: str | None) -> int:
    """How many cameras :func:`grid_view` puts in one picture of a station model."""
    return _GRIDS.get(product_code or "", _APP_GRID)[-1][0]


def grid_view(channels: Sequence[int], product_code: str | None) -> LiveView:
    """One picture of the cameras on ``channels`` (the fixed lens of each) in their order,
    which the station of model ``product_code`` composes itself; silent. Raises
    :class:`ValueError` for no camera, one named twice, or more than
    :func:`max_grid_cameras`."""
    layouts = _GRIDS.get(product_code or "", _APP_GRID)
    stitch = next((mode for size, mode in layouts if len(channels) <= size), None)
    if not channels or stitch is None:
        raise ValueError(f"a live grid of this station shows 1 to {layouts[-1][0]} cameras")
    if len(set(channels)) != len(channels):
        raise ValueError("a live grid shows each camera once")
    return LiveView(
        view=LensView.MAIN,
        stitch_mode=stitch,
        chn_list=tuple(
            MappingProxyType(
                {"cameraType": 0, "chn": channel, "index": index, "sensor": int(CameraId.FIXED)}
            )
            for index, channel in enumerate(channels)
        ),
        audio_chn=-1,
        station_video_type=int(CameraId.FIXED),
        pip_cord=None,
        view_mode=int(ViewMode.DEFAULT),
    )


def multi_live_view_mode(view: LiveView) -> ViewMode:
    """The view mode of ``view`` in a multi-live open: a picture-in-picture view's by its
    ``station_video_type``, one lens by the lens at index 0 (the fixed one: SINGLE_MAIN),
    every lens stacked by the lens on top (the fixed one, or none listed:
    STITCH_MAIN_TOP_SUB_BOTTOM). Raises :class:`~..exceptions.UnsupportedError` for a
    view of several lenses none of which is at index 0, which names no view mode."""
    if view.stitch_mode is StitchMode.PIP:
        return _PIP_VIEW_MODES.get(view.station_video_type, ViewMode.DEFAULT)
    if not view.chn_list:
        single = view.stitch_mode is StitchMode.SINGLE
        return ViewMode.DEFAULT if single else ViewMode.STITCH_MAIN_TOP_SUB_BOTTOM
    top = next((e for e in view.chn_list if e["index"] == 0), None)
    if top is None:
        raise UnsupportedError("a live view with no lens at index 0 names no view mode")
    fixed = top["sensor"] == CameraId.FIXED
    if view.stitch_mode is StitchMode.SINGLE:
        return ViewMode.SINGLE_MAIN if fixed else ViewMode.SINGLE_SUB
    return ViewMode.STITCH_MAIN_TOP_SUB_BOTTOM if fixed else ViewMode.STITCH_MAIN_BOTTOM_SUB_TOP


def player_view(view: LiveView, serial: str, devices: Iterable[RouteDevice]) -> LiveView:
    """``view`` as the app's live player opens it on the device ``serial``, given
    ``devices`` (it and its station, :func:`~.webrtc.app_multi_live`): where the device
    reads as multi-live, as one lens (``stitch_mode`` SINGLE, the lens list kept) named by
    :func:`multi_live_view_mode`; elsewhere unchanged with view mode DEFAULT, or none on
    a serial of :data:`~.app_models.APP_NO_VIEW_MODE`. Declared (eufy app); see
    docs/protocol/media.md § Multi-camera open."""
    if app_multi_live(serial, devices):
        return replace(
            view, stitch_mode=StitchMode.SINGLE, view_mode=int(multi_live_view_mode(view))
        )
    none = serial_prefix(serial) in APP_NO_VIEW_MODE
    return replace(view, view_mode=None if none else int(ViewMode.DEFAULT))


def player_input(
    *, account_id: str, key_hex: str, view: LiveView, station_fields: bool
) -> dict[str, Any]:
    """The input the app's P2P live player hands a camera's handler for a live open.

    ``station_fields`` adds ``view``, which the player sends only to a HomeBase 3
    (:attr:`~..p2p.session.StationSession.homebase3`), with its ``view_mode`` when it has
    one (:func:`player_view`). ``key_hex`` is the client's media key.
    """
    out: dict[str, Any] = {
        "key": key_hex,
        "userId": account_id,
        "ClientOS": "ANDROID",
        "streamType": 0,
        "cameraType": 0,
        "entryType": 0,
    }
    if not station_fields:
        return out
    cord = (
        ""
        if view.pip_cord is None
        else _compact(dict(zip(PIP_CORD_KEYS, view.pip_cord, strict=True)))
    )
    fields = {
        "extValue": 1000,
        "chn_list": _compact([dict(e) for e in view.chn_list]),
        "audio_chn": view.audio_chn,
        "stitch_mode": int(view.stitch_mode),
        "station_video_type": view.station_video_type,
        "pip_cord": cord,
    }
    if view.view_mode is not None:
        fields["view_mode"] = view.view_mode
    return out | fields


def rtc_player_input(*, account_id: str, view: LiveView, msg_id: int) -> dict[str, Any]:
    """The input the app's WebRTC live player hands a camera's handler for a live open:
    stream type 2, ``extValue`` 1000, the view's fields as the P2P player sends a
    HomeBase 3, no media key (the call's own keys protect the video), and the station's
    message id ``msg_id``."""
    out = player_input(account_id=account_id, key_hex="", view=view, station_fields=True)
    del out["key"]
    return out | {"streamType": 2, "msg_id": msg_id}


def _compact(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"))
