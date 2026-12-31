"""Wire recipes: what the eufy app sends for a thing-model action, per device.

The app hard-codes no per-device command table. Per product code it downloads a
thing description (the actions, properties and events a model has) and a handler
script, ``<PN>Handle.mix.js``, whose parsers turn an action's input into a
*recipe*: the command, a sub-command, the parameters, and where the answer arrives.
A small native executor sends the recipe (see ``docs/reference/thing-models.md``).

This module holds the recipes the library uses, as pure builders whose output is
exactly the handler's for the same input. ``scripts/thing_models.py`` runs the
handlers offline and writes their output for fixed inputs to
``tests/fixtures/thing_models/``; the tests hold these builders to it, so a new
handler version shows up as a failing golden, not as a surprise on hardware.
:meth:`Recipe.plaintext` gives the bytes to send; framing and encryption are the
session's job (:meth:`~..p2p.session.StationSession.async_run_recipe`).
"""

from __future__ import annotations

import json
import math
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from types import MappingProxyType
from typing import Any, Final

from ..exceptions import ProtocolError, UnsupportedError
from ..p2p._json import json_int, parse_json
from ..p2p.xzyh import FrameType


class RecipeCommand(IntEnum):
    """The outer command of a recipe: which executor path sends it (the XZYH frame type)."""

    START_LIVE_STREAM = FrameType.START_REALTIME_MEDIA
    """Sent bare: the channel (u32le), then the stream key and a NUL (see
    :data:`BARE_OPEN_KEY_LEN`)."""
    STOP_LIVE_STREAM = FrameType.STOP_REALTIME_MEDIA
    """Sent bare: an XZYH frame of this type whose body is the camera's channel (u32le)."""
    SET_PAYLOAD = FrameType.CMD_TRANSFER
    """A command object with ``cmd`` = the sub-command (the station path)."""
    NOTIFY_PAYLOAD = FrameType.NOTIFY_PAYLOAD
    """Not sent: the frame type a notify-answered recipe waits for."""
    DOORBELL_PAYLOAD = FrameType.DOORBELL_PAYLOAD
    """``{"commandType": sub-command, "data": params}``: the standalone-device path."""


class SubCommand(IntEnum):
    """Sub-commands the library's recipes use (named as in the handlers' command-code table)."""

    SUB_CMD_START_LIVESTREAM = 1000
    START_LIVE_STREAM = 1003
    """The live open behind a station; the app's ``APP_CMD_START_REALTIME_MEDIA``."""
    INDOOR_ROTATE = 6030
    COMMAND_INDOOR_SPAN_SET_POINT = 6032
    COMMAND_INDOOR_SPAN_DEL_POINT = 6033
    COMMAND_INDOOR_SPAN_CRUISE_QUERY = 6034
    COMMAND_INDOOR_SPAN_CRUISE_PREVIEW = 6035
    COMMAND_APP_SPAN_PTZ_PIC = 6097
    COMMAND_APP_SET_DEFAULT_POSITION = 6242
    COMMAND_DUAL_CAMERA_ZOOM = 6203
    SUB_CMD_START_INTERCOM = 1001
    """Talkback start on a standalone device (a 1700 recipe)."""
    SUB_CMD_STOP_INTERCOM = 1002
    """Talkback stop on a standalone device (a 1700 recipe)."""


class PanTilt(IntEnum):
    """A one-step pan/tilt direction: the ``rotate_type`` of a 6030 recipe.

    Each value moves the camera one fixed step and stops; there is no separate
    stop command (on a T8170 the view shifts once and then holds). The name is the
    way the camera turns, which is the way the view moves: after ``LEFT`` the picture
    shows what was left of it.
    """

    LEFT = 1
    RIGHT = 2
    UP = 3
    DOWN = 4


class ResultFrom(IntEnum):
    """Where a recipe's answer arrives (the handler's ``ResultFrom``)."""

    CALLBACK = 0
    """The command's own receipt or reply."""
    NOTIFY = 1
    """A 1351 notify whose ``cmd`` is the recipe's ``notify_sub_cmd``, else its ``sub_cmd``."""
    PURE_NOTIFY = 2


class ConnectType(StrEnum):
    """How a device is reached: through which kind of station, or on its own."""

    HB1 = "HB1"
    HB2 = "HB2"
    HB3 = "HB3"
    HB4 = "HB4"
    M8020 = "M8020"
    M8021 = "M8021"
    M8022 = "M8022"
    M8023 = "M8023"
    M8024 = "M8024"
    M8025 = "M8025"
    T9000 = "T9000"
    T7000 = "T7000"
    NVR = "NVR"
    SINGLE = "SINGLE"
    """A standalone device: its own station."""


PARENT_CONNECT_TYPES: Final[Mapping[str, ConnectType]] = MappingProxyType(
    {
        "T8030": ConnectType.HB3,
        "T8010": ConnectType.HB2,
        "T8001": ConnectType.HB1,
        "T8020": ConnectType.M8020,
        "T8021": ConnectType.M8021,
        "T8022": ConnectType.M8022,
        "T8023": ConnectType.M8023,
        "T9000": ConnectType.T9000,
        "T8N00": ConnectType.NVR,
        "T7000": ConnectType.T7000,
        "T8025": ConnectType.M8025,
        "T8024": ConnectType.M8024,
        "T8040": ConnectType.HB4,
    }
)
"""The parent (station) serial prefix that makes a device a sub-device of that kind
(as the handler reads it); any other parent means a standalone device."""


def connect_type(parent_sn: str | None, device_sn: str | None) -> ConnectType:
    """How the device ``device_sn`` under the station ``parent_sn`` is reached.

    The handler's rule: the parent's serial prefix names the station kind; without both
    serials the device counts as standalone. The handler's outdoor-mode exception
    (param 6271) is not applied: no T8030, T8160, T8170 or T8910 dump carries 6271.
    """
    if parent_sn is None or device_sn is None:
        return ConnectType.SINGLE
    return PARENT_CONNECT_TYPES.get(parent_sn[:5], ConnectType.SINGLE)


@dataclass(frozen=True, slots=True, kw_only=True)
class Recipe:
    """One command as the app's handler describes it.

    ``params`` is sent as given (the handler's key order is kept). ``timeout`` is
    the handler's, in seconds, when it names one.
    """

    identifier: str
    cmd: int
    sub_cmd: int | None = None
    params: Mapping[str, Any] | None = None
    notify_cmd: int | None = None
    notify_sub_cmd: int | None = None
    """The ``cmd`` of the answering notify when it differs from :attr:`sub_cmd`;
    the T8170 handler names none, so the notify carries the sub-command itself."""
    result_from: ResultFrom = ResultFrom.CALLBACK
    timeout: float | None = None

    @property
    def answer_cmd(self) -> int | None:
        """The ``cmd`` of the 1351 notify that answers this recipe, if one does."""
        if self.result_from is ResultFrom.CALLBACK:
            return None
        return self.notify_sub_cmd if self.notify_sub_cmd is not None else self.sub_cmd

    def plaintext(self, channel: int = 0) -> bytes:
        """The bytes the executor encrypts into a frame of type :attr:`cmd`.

        A 1700 recipe is ``{"commandType": sub_cmd, "data": params}`` (``data``
        omitted without params); a bare 1004 is the camera's ``channel`` as u32le, as
        the app sends it (four zero bytes on a standalone device). A bare 1003 is that
        ``channel`` followed by ``cryptoKey`` and a NUL when the key has
        :data:`BARE_OPEN_KEY_LEN` characters, else the ``channel`` alone, as the app sends
        it.
        A bare talkback start or stop carries the camera channel as u32le, as a bare
        1004 does. This body also applies to a start recipe that carries a value.
        Raises :class:`~..exceptions.UnsupportedError` for a recipe shape the library
        does not send this way (1350 recipes go through ``async_send_command``).
        """
        if self.cmd == RecipeCommand.DOORBELL_PAYLOAD and self.sub_cmd is not None:
            body: dict[str, Any] = {"commandType": self.sub_cmd}
            if self.params is not None:
                body["data"] = dict(self.params)
            return json.dumps(body, separators=(",", ":")).encode()
        if self.cmd == RecipeCommand.START_LIVE_STREAM and self.params is not None:
            crypto_key = self.params.get("cryptoKey")
            if isinstance(crypto_key, str):
                bare = struct.pack("<I", channel)
                if len(crypto_key) == BARE_OPEN_KEY_LEN:
                    bare += crypto_key.encode("ascii") + b"\x00"
                return bare
        if self.cmd == RecipeCommand.STOP_LIVE_STREAM and self.params is None:
            return struct.pack("<I", channel)
        if self.cmd in (FrameType.START_TALKBACK, FrameType.STOP_TALKBACK):
            return struct.pack("<I", channel)
        raise UnsupportedError(f"recipe {self.identifier} (cmd {self.cmd}) has no direct encoding")

    def as_handler_dict(self) -> dict[str, Any]:
        """The recipe in the handler's own shape (the golden files' ``p2p`` object),
        without the fields the library does not use (:data:`HANDLER_UNUSED_KEYS`)."""
        out: dict[str, Any] = {"cmd": self.cmd}
        if self.sub_cmd is not None:
            out["subCmd"] = self.sub_cmd
        if self.timeout is not None:
            out["timeout"] = round(self.timeout * 1000)
        if self.notify_cmd is not None:
            out["notifyCmd"] = self.notify_cmd
        if self.notify_sub_cmd is not None:
            out["notifySubCmd"] = self.notify_sub_cmd
        if self.result_from is not ResultFrom.CALLBACK:
            out["resultFrom"] = int(self.result_from)
        if self.params is not None:
            out["params"] = dict(self.params)
        return out


HANDLER_UNUSED_KEYS: Final = frozenset(
    {
        "parsePayloadAction",
        "payloadFrom",
        "rtcSendRoute",
        "dropSameRequest",
        "condition",
        "handleErrorCode",
    }
)
"""Handler recipe keys the library does not act on: the JS result shaping, the WebRTC
route, the native request de-duplication, and ``handleErrorCode`` (the executor hands
an error result back to the handler's JS to interpret)."""

LIVE_OPEN_TIMEOUT: Final = 15.0
"""The handler's timeout for a live open (15000 ms)."""

BARE_OPEN_KEY_LEN: Final = 256
"""The ``cryptoKey`` length a bare 1003 open carries (an RSA-1024 modulus in hex); a key
of another length (an ECC public key) is left out of the frame, as the app does."""


def open_live_stream_bare(*, key_hex: str) -> Recipe:
    """Open live video with a bare 1003 frame carrying ``cryptoKey``
    (:attr:`~.live_open.LiveOpen.BARE`).

    ``key_hex`` is the stream key the client offers (:meth:`Recipe.plaintext` gives the
    frame body). Hardware results: ``docs/reference/hardware-verification.md``.
    """
    return Recipe(
        identifier="open_live_stream",
        cmd=RecipeCommand.START_LIVE_STREAM,
        params=MappingProxyType({"cryptoKey": key_hex}),
    )


def open_live_stream_single(
    *,
    channel: int,
    account_id: str,
    key_hex: str | None,
    entry_type: int = 0,
    camera_type: int = 0,
    stream_type: int = 0,
    ext_value: bool = True,
) -> Recipe:
    """Open live video on a standalone device (``openLiveStream1700``).

    ``key_hex`` is the RSA-1024 modulus of the stream key (None leaves ``encryptkey``
    out, as a handler builds the open for the WebRTC live player), ``account_id`` the
    station owner's id. ``ext_value`` False leaves out ``extValue``
    (:attr:`~.live_open.LiveOpen.SINGLE_NO_EXT`). Verified on a T8170: the
    HomeBase's 1350/1003 open is taken but never streams there.
    """
    params: dict[str, Any] = {
        "cmd": int(SubCommand.SUB_CMD_START_LIVESTREAM),
        "mChannel": channel,
        "account_id": account_id,
        "mValueStrSub": account_id,
        "mValue3": 0,
        "mValue5": 0,
        "restore": 0,
        "video_type": 12,
        **({} if key_hex is None else {"encryptkey": key_hex}),
        "entrytype": entry_type,
        "accountId": account_id,
        "camera_type": camera_type,
        "ivalue": 1,
    }
    if ext_value:
        params["extValue"] = 1000
    params["streamtype"] = stream_type
    return Recipe(
        identifier="open_live_stream",
        cmd=RecipeCommand.DOORBELL_PAYLOAD,
        sub_cmd=SubCommand.SUB_CMD_START_LIVESTREAM,
        timeout=LIVE_OPEN_TIMEOUT,
        params=MappingProxyType(params),
    )


def open_live_stream_station(
    *, channel: int, account_id: str, key_hex: str, m_value5: int = 0
) -> Recipe:
    """Open live video on a camera behind a station other than a HomeBase 3
    (``openLiveStream1350``, every camera handler's recipe for a HomeBase 2).

    A command object of cmd 1003 whose payload (:func:`station_live_payload`)
    carries no T8030 fields; ``m_value5`` is its ``mValue5``
    (:data:`~.live_open.STATION_OPENS`).
    """
    return _station_open(channel, account_id, station_live_payload(account_id, key_hex), m_value5)


def open_live_stream_station_rtc(*, channel: int, player: Mapping[str, Any]) -> Recipe:
    """The station open as a handler builds it for the WebRTC live player
    (:attr:`~.live_open.LiveOpen.STATION_RTC`): the command object of
    :func:`open_live_stream_station` whose payload is ``player``
    (:func:`~.live_view.rtc_player_input`), its stream, camera and entry type and its account
    under the payload's names, its lens list parsed, every other field as given. ``channel`` is
    the camera's; a ``mChannel`` of the player wins.
    """
    account_id = player["userId"]
    payload = {
        "streamtype": player["streamType"],
        "camera_type": player["cameraType"],
        "entrytype": player["entryType"],
        "accountId": account_id,
        "chn_list": _json_list(player.get("chn_list")),
        **{k: v for k, v in player.items() if k not in _STATION_INPUT_KEYS},
    }
    return _station_open(_coalesce(player.get("mChannel"), channel), account_id, payload)


_STATION_INPUT_KEYS: Final = frozenset(
    {"streamType", "cameraType", "entryType", "userId", "chn_list"}
)
"""Live-player input keys the station open maps to its own fields; every other key is
copied into its payload as given."""


def _station_open(
    channel: int, account_id: str, payload: Mapping[str, Any], m_value5: int = 0
) -> Recipe:
    """The command object of cmd 1003 of the station opens, around ``payload``."""
    return Recipe(
        identifier="open_live_stream",
        cmd=RecipeCommand.SET_PAYLOAD,
        sub_cmd=SubCommand.START_LIVE_STREAM,
        timeout=LIVE_OPEN_TIMEOUT,
        params=MappingProxyType(
            {
                "cmd": int(SubCommand.START_LIVE_STREAM),
                "mChannel": channel,
                "account_id": account_id,
                "mValue3": int(SubCommand.START_LIVE_STREAM),
                "mValueStrSub": account_id,
                "mValue5": m_value5,
                "payload": payload,
            }
        ),
    )


def station_live_payload(account_id: str, key_hex: str) -> dict[str, Any]:
    """The ``payload`` of :func:`open_live_stream_station`: the handler's fields for the
    app's input (stream, camera and entry type 0, no channel list); ``key_hex`` is the
    client's RSA modulus."""
    return {
        "streamtype": 0,
        "camera_type": 0,
        "entrytype": 0,
        "accountId": account_id,
        "chn_list": [],
        "key": key_hex,
        "ClientOS": "ANDROID",
    }


_NVR_INPUT_KEYS: Final = frozenset(
    {
        "streamType",
        "userId",
        "entryType",
        "chn_list",
        "mChannel",
        "stitch_mode",
        "station_video_type",
    }
)
"""Live-player input keys the multi-camera open maps to its own fields; every other key
is copied into its payload as given."""


DEFAULT_VIEW_MODE: Final = -1
"""The view mode a live player names by default (``view_mode``)."""


def open_live_stream_nvr(
    *,
    channel: int,
    player: Mapping[str, Any],
    camera_type_from_lens: bool = False,
    default_view_mode: bool = False,
) -> Recipe:
    """Open live video with the multi-camera payload (the handler's multi-camera live form): a
    command object of cmd 1003 built from ``player``, the input the app's live player hands the
    handler (:func:`~.live_view.player_input`). ``channel`` is the camera's.

    The payload names the view (``stitch_mode``, ``chn_list``, the picture-in-picture
    fields) and keeps the player's other keys. ``camera_type`` is 0 unless ``chn_list``
    has exactly one entry: then that entry's ``cameraType``, or with
    ``camera_type_from_lens`` its ``sensor`` when that is 1 or more
    (:attr:`~.live_open.LiveOpen.NVR_LENS`). ``default_view_mode`` sets the payload's
    ``view_mode`` to -1 where ``player`` names none, or 0
    (:attr:`~.live_open.LiveOpen.NVR_VIEW_MODE`).
    """
    chn_list = _json_list(player.get("chn_list"))
    camera_type: Any = 0
    if len(chn_list) == 1 and isinstance(entry := chn_list[0], Mapping):
        camera_type = _coalesce(entry.get("cameraType"), entry.get("sensor"))
        if camera_type_from_lens:
            sensor = entry.get("sensor")
            lens = isinstance(sensor, int | float) and sensor >= 1
            camera_type = sensor if lens else entry.get("cameraType")
    stitch_mode = player.get("stitch_mode")
    payload: dict[str, Any] = {
        "accountId": player.get("userId"),
        "streamtype": _coalesce(player.get("streamType"), 2),
        "camera_type": camera_type,
        "entrytype": _coalesce(player.get("entryType"), 0),
        "stitch_mode": _coalesce(stitch_mode, 1),
        "chn_list": chn_list,
        **{k: v for k, v in player.items() if k not in _NVR_INPUT_KEYS},
    }
    if stitch_mode == StitchMode.PIP:
        payload["station_video_type"] = json_int(player.get("station_video_type")) or 0
        if payload["station_video_type"] not in (0, 1) and player.get("pip_cord"):
            cord = parse_json(player["pip_cord"])
            payload["pip_cord"] = {k: math.floor(1000 * cord[k] + 0.5) for k in PIP_CORD_KEYS}
    if default_view_mode and not player.get("view_mode"):
        payload["view_mode"] = DEFAULT_VIEW_MODE
    return Recipe(
        identifier="open_live_stream",
        cmd=RecipeCommand.SET_PAYLOAD,
        sub_cmd=SubCommand.START_LIVE_STREAM,
        timeout=LIVE_OPEN_TIMEOUT,
        params=MappingProxyType(
            {
                "cmd": int(SubCommand.START_LIVE_STREAM),
                "mChannel": _coalesce(player.get("mChannel"), channel),
                "account_id": player.get("userId"),
                "mValue3": int(SubCommand.START_LIVE_STREAM),
                "mValue5": 0,
                "payload": payload,
            }
        ),
    )


class StitchMode(IntEnum):
    """How a live view lays out a camera's lenses (``stitch_mode``; the app's stitch
    types a live view picks)."""

    SINGLE = 1
    """One lens."""
    GRID_4 = 2
    """Up to four cameras, two by two."""
    GRID_9 = 3
    """Up to nine cameras, three by three."""
    GRID_16 = 4
    """Up to sixteen cameras, four by four."""
    STACKED = 5
    """Every lens, top to bottom."""
    MULTI_CAMERA = 6
    """Up to three cameras: what the app's multi-camera page sends."""
    PIP = 7
    """One lens with another inset (picture in picture)."""


PIP_CORD_KEYS: Final = ("x1", "y1", "x2", "y2")
"""The keys of a picture-in-picture inset rectangle (``pip_cord``), in order."""


def _coalesce(value: Any, default: Any) -> Any:
    """``value ?? default`` as the handler's JavaScript reads it."""
    return default if value is None else value


def _json_list(text: Any) -> list[Any]:
    """A JSON list given as a string, or ``[]`` for an empty or ``"null"`` one."""
    if not isinstance(text, str) or not text or text == "null":
        return []
    value = parse_json(text)
    return value if isinstance(value, list) else []


def close_live_stream() -> Recipe:
    """Stop live video: a bare 1004 (a standalone handler's recipe, and some handlers' behind
    a station)."""
    return Recipe(identifier="close_live_stream", cmd=RecipeCommand.STOP_LIVE_STREAM)


def close_live_stream_station(channel: int) -> Recipe:
    """Stop live video behind a station with a 1350 command object of cmd 1004 naming
    ``channel`` (the camera's), the form most handlers send behind a HomeBase 3 or a T8025.

    Sent as ``{account_id, cmd 1004, mChannel, mValue3 0, payload {channel}}``, without
    ``mValueStrSub``, ``mValue5`` or ``transaction``.
    """
    return Recipe(
        identifier="close_live_stream",
        cmd=RecipeCommand.SET_PAYLOAD,
        sub_cmd=RecipeCommand.STOP_LIVE_STREAM,  # 1004 as the 1350's sub-command
        params=MappingProxyType({"channel": channel}),
    )


MIN_ZOOM: Final = 1.0
"""The widest picture zoom (1x). The camera reports 1x as ``dstZoom`` 0 or 1."""
MAX_ZOOM: Final = 12.0
"""The largest picture zoom the library sends. Measured on a T8170: 1-12 give the zoom
asked for, within 10 %; the camera stops at about 14x, whatever is asked beyond."""


def set_picture_zoom(zoom: float) -> Recipe:
    """Zoom the picture to ``zoom`` (``set_picture_zoom``): a 1350 command object of
    cmd 6203 about the picture centre (``offset`` false, no window).

    The camera receipts it and echoes the parameters in a 6203 notify; the picture
    changes within about 3 s.
    """
    return Recipe(
        identifier="set_picture_zoom",
        cmd=RecipeCommand.SET_PAYLOAD,
        sub_cmd=SubCommand.COMMAND_DUAL_CAMERA_ZOOM,
        params=MappingProxyType(
            {
                "x": 0,
                "y": 0,
                "w": 0,
                "h": 0,
                "offset": False,
                "orgZoom": 0,
                "dstZoom": _js_number(zoom),
            }
        ),
    )


def reported_zoom(obj: Mapping[str, Any]) -> float | None:
    """The picture zoom a 6203 notify reports (``payload.dstZoom``, 0 read as 1x);
    None when ``obj`` is not one."""
    if json_int(obj.get("cmd")) != SubCommand.COMMAND_DUAL_CAMERA_ZOOM:
        return None
    payload = obj.get("payload")
    value = payload.get("dstZoom") if isinstance(payload, Mapping) else None
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        return None
    return max(float(value), MIN_ZOOM)


MAX_PRESET_SLOTS: Final = 5
"""How many preset slots a pan/tilt camera stores at once.

Measured on a T8170: a sixth :func:`store_preset` is receipted like any other and
stores nothing, so a store is only real once the read-back shows the slot in use.
"""


class PtzAction(StrEnum):
    """A preset slot edit a consumer offers, valued by the thing-model action that carries
    it (see :meth:`~..station.Station.ptz_action_support`)."""

    STORE = "set_preset_positions"
    """Store the current view in a slot."""
    DELETE = "delete_preset_positions"
    """Clear a slot."""
    SET_DEFAULT = "default_preset_positions"
    """Make a slot the one the camera returns to when idle."""
    SLOT_PICTURE = "get_preset_position_pic"
    """Read the picture the camera stored for a slot."""


def query_preset_positions(*, value: bool = True) -> Recipe:
    """Read the preset slots; answered by a 1351 notify carrying ``points``.

    ``value`` sends ``{"value": 0}`` as the T8170 handler does; False sends no data and
    names the notify's sub-command, as most other pan/tilt handlers do
    (:attr:`~.ptz.PtzForm.PLAIN`).
    """
    sub_cmd = SubCommand.COMMAND_INDOOR_SPAN_CRUISE_QUERY
    return Recipe(
        identifier="query_preset_positions",
        cmd=RecipeCommand.DOORBELL_PAYLOAD,
        sub_cmd=sub_cmd,
        notify_cmd=RecipeCommand.NOTIFY_PAYLOAD,
        notify_sub_cmd=None if value else sub_cmd,
        result_from=ResultFrom.NOTIFY,
        params=MappingProxyType({"value": 0}) if value else None,
    )


def goto_preset(index: int) -> Recipe:
    """Turn the camera to preset ``index`` (``set_ptz_cruise_preview``)."""
    return Recipe(
        identifier="set_ptz_cruise_preview",
        cmd=RecipeCommand.DOORBELL_PAYLOAD,
        sub_cmd=SubCommand.COMMAND_INDOOR_SPAN_CRUISE_PREVIEW,
        params=MappingProxyType({"value": index}),
    )


def preset_picture(index: int) -> Recipe:
    """The picture stored for preset ``index`` (``get_preset_position_pic``);
    answered by a 1351 notify."""
    return Recipe(
        identifier=PtzAction.SLOT_PICTURE.value,
        cmd=RecipeCommand.DOORBELL_PAYLOAD,
        sub_cmd=SubCommand.COMMAND_APP_SPAN_PTZ_PIC,
        notify_cmd=RecipeCommand.NOTIFY_PAYLOAD,
        result_from=ResultFrom.NOTIFY,
        params=MappingProxyType({"value": index}),
    )


def set_default_preset(index: int, *, confirm: bool = False) -> Recipe:
    """Make preset ``index`` the slot the camera returns to when idle
    (``default_preset_positions``): a 1350 command object of cmd 6242.

    ``confirm`` sends ``settingstate`` 1, the app's answer to a -502 refusal
    (its "set anyway?" dialog); 0 otherwise. The handler follows with a turn to the
    slot (6035) and its stored picture (6097); the library turns and reads back.
    """
    return Recipe(
        identifier=PtzAction.SET_DEFAULT.value,
        cmd=RecipeCommand.SET_PAYLOAD,
        sub_cmd=SubCommand.COMMAND_APP_SET_DEFAULT_POSITION,
        params=MappingProxyType({"index": index, "settingstate": int(confirm)}),
    )


def ptz_rotate(
    *, cmd_type: int, rotate_type: int, zoom: float = 1.0, zoom_ivalue: bool = True
) -> Recipe:
    """Pan or tilt (``ptz_action_control``). ``zoom_ivalue`` False sends ``cmd_type``
    and ``rotate_type`` only (:attr:`~.ptz.PtzForm.PLAIN`)."""
    params: dict[str, Any] = {"cmd_type": cmd_type, "rotate_type": rotate_type}
    if zoom_ivalue:
        params |= {"zoom": _js_number(zoom), "ivalue": -1}
    return Recipe(
        identifier="ptz_action_control",
        cmd=RecipeCommand.DOORBELL_PAYLOAD,
        sub_cmd=SubCommand.INDOOR_ROTATE,
        params=MappingProxyType(params),
    )


def pan_tilt(direction: PanTilt, *, zoom: float = 1.0, zoom_ivalue: bool = True) -> Recipe:
    """Move the camera one step in ``direction`` (the handler's ``ptz_action_control``).

    The recipe the app sends for a press on its pan/tilt pad: ``cmd_type`` 1,
    ``rotate_type`` the direction, ``ivalue`` -1 (left out with ``zoom_ivalue``
    False, as :func:`ptz_rotate`). Receipt only — the camera
    answers no result and holds the new position until it goes idle, when it
    returns to its default preset.
    """
    return ptz_rotate(cmd_type=1, rotate_type=int(direction), zoom=zoom, zoom_ivalue=zoom_ivalue)


def store_preset(index: int, *, confirm: bool = False) -> Recipe:
    """Store the camera's current view in preset slot ``index``
    (``set_preset_positions``): a 1700 recipe of sub-command 6032.

    ``confirm`` sends ``settingstate`` 1, the app's answer to a refusal dialog.
    Receipt only: read the slots back (6034) to see whether the slot took. A
    camera whose slots are full receipts the command and stores nothing, and a
    camera still moving answers code 1 — see
    :meth:`~..station.Station.async_store_preset`.
    """
    return Recipe(
        identifier=PtzAction.STORE.value,
        cmd=RecipeCommand.DOORBELL_PAYLOAD,
        sub_cmd=SubCommand.COMMAND_INDOOR_SPAN_SET_POINT,
        params=MappingProxyType({"settingstate": int(confirm), "value": index}),
    )


def delete_preset(index: int) -> Recipe:
    """Clear preset slot ``index`` (``delete_preset_positions``): 1700 / 6033,
    receipt only; confirm with a 6034 read-back."""
    return Recipe(
        identifier=PtzAction.DELETE.value,
        cmd=RecipeCommand.DOORBELL_PAYLOAD,
        sub_cmd=SubCommand.COMMAND_INDOOR_SPAN_DEL_POINT,
        params=MappingProxyType({"value": index}),
    )


def _js_number(value: float) -> float | int:
    """``value`` as JavaScript serialises it: a whole number without a fraction (the
    handler sends ``"zoom": 1``, where Python's JSON would write ``1.0``)."""
    number = float(value)
    return int(number) if number.is_integer() else number


@dataclass(frozen=True, slots=True, kw_only=True)
class PresetPosition:
    """One preset slot of a pan/tilt camera, as the camera reports it (6034)."""

    index: int
    enabled: bool
    zoom: int
    is_default: bool
    """The slot the camera returns to on its own when idle (after a turn, a preset
    image or tracking); set with :func:`set_default_preset`."""


def parse_preset_positions(payload: Mapping[str, Any]) -> tuple[PresetPosition, ...]:
    """The slots of a 6034 notify payload (``{"points": [...]}``), in index order.

    Raises :class:`~..exceptions.ProtocolError` for a payload without a points list
    or a point without an integer index.
    """
    points = payload.get("points")
    if not isinstance(points, Sequence) or isinstance(points, (str, bytes)):
        raise ProtocolError("preset reply carries no points list")
    slots: list[PresetPosition] = []
    for point in points:
        if not isinstance(point, Mapping) or not isinstance(point.get("index"), int):
            raise ProtocolError("preset reply has a point without an integer index")
        slots.append(
            PresetPosition(
                index=point["index"],
                enabled=bool(point.get("enable", 0)),
                zoom=int(point.get("zoom", 1)),
                is_default=bool(point.get("isdefault", 0)),
            )
        )
    return tuple(sorted(slots, key=lambda slot: slot.index))


def free_preset_slot(slots: Sequence[PresetPosition]) -> int | None:
    """The lowest slot index of ``slots`` not in use, or None when none can take a
    store: every index is in use, or :data:`MAX_PRESET_SLOTS` already are."""
    if sum(s.enabled for s in slots) >= MAX_PRESET_SLOTS:
        return None
    return min((s.index for s in slots if not s.enabled), default=None)
