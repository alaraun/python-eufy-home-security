"""Outbound request builders and inbound payload decoders.

The command channel carries a command object, a compact JSON object the app
serializes for every command::

    {"account_id", "cmd", "mChannel", "mValue3", "payload"}

with the request's ``transaction`` inside an object ``payload`` (:func:`device_msg`).
``account_id`` must be the station **owner's** cloud user id; the station drops,
in silence, a command bearing any other id. Two wire schemes coexist: modern
payload-object commands ride a GCM ``CMD_TRANSFER`` (0x0546) frame, while legacy
plain scalars ride an XZYH frame whose *type is the command id* with an
AES-128-ECB body (see :func:`encode_ecb_scalar_frame`).

Errors: a builder given an argument outside its domain (a bad channel, a
non-ASCII or over-long account id) raises :class:`ValueError`; a decoder given
bytes or JSON from the station that do not decode raises :class:`ProtocolError`
or returns None where its docstring says so — never any other exception.
"""

from __future__ import annotations

import base64
import json
import math
import struct
from collections.abc import Mapping, Sequence
from datetime import date
from typing import Any, NamedTuple

from ..devices._history_verb_data import HB3_GROUP, NO_LOCAL_EVENTS, QUERY_EVENT_LIST_CMD
from ..devices.history_filter import native_camera_history_filter
from ..devices.types import DeviceKind, model_for_serial
from ..events import is_station_recording_path
from ..exceptions import DeviceChannelError, ProtocolError, UnsupportedError
from ..models import STATION_CHANNEL, GuardMode
from . import crypto
from ._json import json_int, loads_json, raw_decode_json
from .params import GUARD_MODE_PARAM
from .xzyh import Frame, FrameCipher, FrameType, encode_frame

# ── command ids actually used by the client ──────────────────────────────────

CMD_START_REALTIME_MEDIA = 1003
CMD_DOWNLOAD_VIDEO = 1024
CMD_RECORD_VIEW = 1025
#: Also the parameter id (param_type) that reports the guard mode in a dump.
CMD_SET_ARMING = GUARD_MODE_PARAM
#: The event-database commands; each reply comes back as the XZYH frame type of
#: the same number, which is the canonical definition.
CMD_DATABASE = int(FrameType.DB_SYNC)
CMD_DATABASE_IMAGE = int(FrameType.MEDIA_DOWNLOAD)
CMD_CAMERA_PUSH_NOTIFY = 2037
#: Sound (``time_out`` seconds) or stop (0) the station's siren: a 1350 command object.
CMD_SET_TONE_FILE = 1201
CMD_SET_DEVS_TONE_FILE = 1202  # a device's own siren or light (see devices.device_alarm)
#: The siren durations (seconds) the eufy app sounds a station's alarm for with 1201.
SOUND_ALARM_SECONDS = (30,)
#: Events-DB query verb (inside a CMD_DATABASE) with an explicit ``device_info``
#: list, used for the ``event_record`` / person tables. On history it returns only
#: a subset of the records.
DB_QUERY = 10000
#: Station-wide calendar activity (declared by the app on standalone devices;
#: verified on HomeBase 3, reported on HomeBase 2). Both date bounds are inclusive.
DB_HISTORY_DATES = 10008

#: The history-list verb the app uses: with the app's field set
#: (:func:`history_query_payload`) it returns one page of ``count`` records of one
#: day, newest first; ``start_id`` pages back from a ``record_id``.
DB_QUERY_HISTORY = 10011
#: The history-list verb the app uses for every station outside its HomeBase 3 group
#: whose thing description does not name :data:`DB_QUERY_HISTORY` (a HomeBase 2, a
#: standalone camera; :func:`history_query_verb`): with the
#: app's field set (:func:`local_events_query_payload`) it returns one page of
#: ``count`` records of one day, newest first; the app pages from the oldest row's
#: ``start_time`` **[declared: app; the reply and its ``start_time`` paging verified
#: on a HomeBase 2]**. The library overlaps that second to retain tied rows
#: (its own paging rule, from a contributor's HomeBase 2 measurements).
DB_QUERY_LOCAL_EVENTS = 10017
#: The event-count verb: per device the number of events and the path of the newest
#: event's still (``crop_hb3_path``). A standalone T8170 answers it and not 10011;
#: its handler uses it for ``device_thumbnail_path`` and ``event_data_number``.
DB_EVENT_COUNT = 10013
HISTORY_RECORD_COUNTER = 100_000
"""A ``record_id`` is its day (``YYYYMMDD``) times this, plus a five-digit counter."""
HISTORY_RECORD_ID_MIN = 10_000_000 * HISTORY_RECORD_COUNTER
"""The smallest ``record_id`` that carries a day (day 10000000)."""


def record_id_day(record_id: int) -> date | None:
    """The day a ``record_id`` carries (``YYYYMMDD`` times :data:`HISTORY_RECORD_COUNTER`
    plus a counter), or None when it carries no valid calendar day."""
    if record_id < HISTORY_RECORD_ID_MIN:
        return None
    text = str(record_id // HISTORY_RECORD_COUNTER)
    if len(text) != 8:
        return None
    try:
        return date(int(text[:4]), int(text[4:6]), int(text[6:]))
    except ValueError:
        return None


#: "Get every parameter of every device." Rides a GCM PARAM_NOTIFY (0x044F) frame
#: whose subheader dev_type byte is 0xFF (the station). Two LE u32s: 0xFF, 0x387.
PARAM_QUERY_ALL = bytes.fromhex("ff00000087030000")
#: The same query as the eufy app sends it over WebRTC, there with subheader dev_type
#: 0: two LE u32s, 0xFF and 0x3A5. A HomeBase 3 answers both forms alike.
PARAM_QUERY_RTC = bytes.fromhex("ff000000a5030000")

#: Largest image a MEDIA_DOWNLOAD reply may carry (decoded bytes).
MAX_IMAGE_BYTES = 1024 * 1024
#: The padded base64 length of a :data:`MAX_IMAGE_BYTES` payload; checked before decoding.
_MAX_IMAGE_B64_LEN = (MAX_IMAGE_BYTES + 2) // 3 * 4
_URLSAFE_TO_STD = str.maketrans("-_", "+/")

#: A command receipt's body length on a HomeBase 3: ``int32le code`` + a 128-byte data
#: area (zero there); also the longest channel-0 reply read as a command result.
RECEIPT_LEN = 132
#: The same receipt from a standalone camera (a T8170): ``int32le code`` + 32 bytes.
STANDALONE_RECEIPT_LEN = 36
#: Receipt code: the station took the frame off its channel-0 queue (not "applied").
RECEIPT_TAKEN = 0
#: Receipt code: the station does not handle this command.
RECEIPT_NOT_HANDLED = -108
#: Result code ``INVALID_COMMAND``: the station takes no command of this form (a scalar
#: for a command it takes only as a payload object, or the other way round).
RESULT_INVALID_COMMAND = -103
#: Result code ``INVALID_ACCOUNT``: the station does not accept the account id the
#: command carried.
RESULT_INVALID_ACCOUNT = -104
#: Result code ``DEV_BUSY``: the device is busy; to a talkback start, another client is
#: talking to the camera.
RESULT_DEV_BUSY = -114
#: Receipt code: the station tried to wake the camera and failed (the camera's Wi-Fi).
RECEIPT_WAKE_FAILED = -204
#: Receipt codes meaning the camera, not the station, could not be reached.
CAMERA_WAKE_CODES = frozenset({-203, RECEIPT_WAKE_FAILED, -205})
#: Station result codes by name, spelled as in the eufy app (0, -100..-135, -203..-205;
#: declared).
P2P_ERROR_CODES: dict[int, str] = {
    0: "SUCCESSFUL",
    -100: "NULL_POINT",
    -101: "HAVE_CONNECT",
    -102: "MAX_HUB_CONNECT_NUM",
    RESULT_INVALID_COMMAND: "INVALID_COMMAND",
    RESULT_INVALID_ACCOUNT: "INVALID_ACCOUNT",
    -105: "WRITE_FLASH",
    -106: "NOT_FIND_DEV",
    -107: "INVALID_PARAM_LEN",
    -108: "WAIT_TIMEOUT",
    -109: "DEV_OFFLINE",
    -110: "INVALID_PARAM",
    -111: "OPEN_FILE_FAIL",
    -112: "HUB_UPDATEING",
    -113: "DEV_UPDATEING",
    RESULT_DEV_BUSY: "DEV_BUSY",
    -115: "NOT_FACE",
    -116: "PARAM_NO_CHANGE",
    -117: "POWER_LOW",
    -118: "NOT_TFCARD",
    -119: "TFCARD_FORMATING",
    -120: "GET_EXEC_RESULT",
    -121: "HIGHT_TEMPERATURE",
    -122: "SET_P2P_INFO",
    -123: "MAX_DEV_CONNECT_NUM",
    -124: "PIPE_FAIL",
    -125: "HUB_NON_ADMIN",
    -126: "PPCS_CONNECTING",
    -127: "PLAY_STOP",
    -128: "DEV_CLOSE",
    -129: "MODE_DISABLE",
    -130: "MAX_NAS_CONNECT_NUM",
    -131: "WAKEUP_CAMRA_TYPE",
    -132: "TFCARD_VOLUME_OVERFLOW",
    -133: "COMMAND_TIMEOUT",
    -134: "CONNECT_TIMEOUT",
    -135: "TFCARD_REPAIRING",
    -203: "XM_WIFI_DISCONNECT",
    RECEIPT_WAKE_FAILED: "XM_WIFI_WAKEUP_FAIL",
    -205: "XM_WIFI_TIMEOUT",
}
#: Receipt codes by name. Observed: 0, -108 and -204; 0 and -108 are named for what a
#: receipt means (eufy: ``SUCCESSFUL``, ``WAIT_TIMEOUT``).
RECEIPT_CODES: dict[int, str] = P2P_ERROR_CODES | {
    RECEIPT_TAKEN: "TAKEN",
    RECEIPT_NOT_HANDLED: "NOT_HANDLED",
}


#: Subheader byte 4 of the app's live open (1003); every other client frame has 0.
LIVE_OPEN_SUBHEADER_FLAG = 0x0A


def gcm_subheader(counter: int, dev_type: int = 0, *, flag: int = 0) -> bytes:
    """The 6-byte XZYH subheader for a GCM frame: ``[08, counter, dev_type, 08, flag, 0]``.

    Byte 3 repeats the cipher tag, as in every client frame the app sends.
    ``dev_type`` is the target channel (255 the station): the app puts the command's
    ``mChannel`` there, and a live open (1003) streams the camera it names.
    """
    tag = FrameCipher.GCM
    return bytes([tag, counter & 0xFF, dev_type & 0xFF, tag, flag & 0xFF, 0x00])


def native_recording_subheader(channel: int) -> bytes:
    """Six-byte static-ECB native recording subheader for the target camera."""
    if not 0 <= channel <= 255:
        raise ValueError("invalid recording camera channel")
    return bytes([1, 0, channel, 1, 0, 0])


def native_recording_frame(
    path: str, account_id: str, channel: int, key: bytes, *, command: int = CMD_DOWNLOAD_VIDEO
) -> bytes:
    """Native 1025 playback / 1024 download: ECB path + account string pair."""
    if command not in (CMD_DOWNLOAD_VIDEO, CMD_RECORD_VIEW):
        raise ValueError("invalid native recording command")
    if not is_station_recording_path(path):
        raise ValueError("not a validated station recording path")
    subheader = native_recording_subheader(channel)
    try:
        path_bytes, account_bytes = path.encode("ascii"), account_id.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("native recording strings must be ASCII") from exc
    if len(path_bytes) >= 128 or len(account_bytes) >= 128:
        raise ValueError("native recording request string exceeds 127 bytes")
    plaintext = bytes(5) + path_bytes.ljust(128, b"\0") + account_bytes.ljust(128, b"\0")
    return encode_frame(command, crypto.ecb_encrypt(key, plaintext), subheader)


def app_ping_frame(counter: int) -> bytes:
    """The app's 1139 PING: an empty frame, subheader ``[01, counter, FF, 0, 0, 0]``.

    The eufy app sends it every 3 s to a standalone device, which answers each on
    channel 2 and ends a live stream it is not pinged on, and about every 20 s to a
    HomeBase 3.
    """
    return encode_frame(FrameType.DEV_STATUS, b"", bytes([0x01, counter & 0xFF, 0xFF, 0, 0, 0]))


def conn_init_request() -> bytes:
    """The complete empty CONN_INIT XZYH frame (seq=1, flags 0xFF), as the app sends it."""
    # subheader = seq u16le (1) ‖ flags u8 (0xFF) ‖ 00 00 00
    subheader = struct.pack("<HB", 1, 0xFF) + b"\x00\x00\x00"
    return encode_frame(FrameType.CONN_INIT, b"", subheader)


def device_msg(
    account_id: str,
    cmd: int,
    payload: Mapping[str, Any] | Sequence[Any],
    *,
    channel: int = 0,
    value3: int = 0,
    transaction: str | None = None,
    media: bool = False,
    value5: int = 0,
    head: Mapping[str, Any] | None = None,
    transaction_on_bean: bool = False,
) -> bytes:
    """Serialize a command object to compact JSON bytes.

    ``payload`` is an object for nearly every command, but a list for the image
    download (cmd 1308 takes ``[{"file": path}]``) and a string for a lock's sealed
    request. ``media`` adds the fields the app sends on media commands only:
    ``mValueStrSub`` (the account id) and ``mValue5`` (``value5``). ``head`` holds fields written
    before ``account_id`` (a lock command's wrapped ``key``).

    ``transaction`` goes where the app's request client puts it (docs/protocol/commands.md): an
    object payload's last member (a ``transaction`` already there keeps its place and takes the
    value), nowhere with any other payload (the image fetch's list), and the command object's last
    member for a media command, whose request fields ride on the command object itself.
    ``transaction_on_bean`` keeps it as the command object's last member whatever the payload: the
    library's lock commands, for which the app sends none (docs/protocol/locks.md).
    """
    if transaction is not None and not (media or transaction_on_bean):
        if isinstance(payload, Mapping):
            payload = {**payload, "transaction": transaction}
        transaction = None
    obj: dict[str, Any] = {
        **(head or {}),
        "account_id": account_id,
        "cmd": cmd,
        "mChannel": channel,
        "mValue3": value3,
        "payload": payload,
    }
    if media:
        obj["mValueStrSub"] = account_id
        obj["mValue5"] = value5
    if transaction is not None:
        obj["transaction"] = transaction
    return json.dumps(obj, separators=(",", ":")).encode()


def arm_payload(mode: GuardMode, user_name: str) -> dict[str, Any]:
    """The ALARM_MODE (1224) payload object. ``user_name`` is free text."""
    return {"mode_type": int(mode), "user_name": user_name}


def tone_file_payload(seconds: int, user_name: str) -> dict[str, Any]:
    """The SET_TONE_FILE (1201) payload object: ``seconds`` 0 stops the siren."""
    return {"time_out": seconds, "user_name": user_name}


def database_query_payload(
    device_sns: Sequence[str],
    start_date: str,
    end_date: str,
    *,
    count: int = 100,
    table: str = "history_record_info",
    transaction: str,
) -> dict[str, Any]:
    """The inner CMD_DATABASE (1306) object, including the mandatory paging fields.

    Without ``start_id`` / ``end_id`` / ``need_ai`` / ``update_time`` / ``alarm_id``
    the station never answers at all — no error, just silence.
    """
    return {
        "cmd": DB_QUERY,
        "payload": {
            "count": count,
            "detection_type": 0,
            "device_info": [{"device_sn": sn} for sn in device_sns],
            "start_date": start_date,
            "end_date": end_date,
            "start_time": f"{start_date}000000",
            "event_type": 0,
            "flag": 0,
            "res_unzip": 1,
            "storage_cloud": -1,
            "ai_type": 0,
            "need_ai": 1,
            "start_id": 0,
            "end_id": 1,
            "update_time": 0,
            "alarm_id": 0,
        },
        "table": table,
        "transaction": transaction,
    }


def history_dates_payload(start_date: date, end_date: date, *, transaction: str) -> dict[str, Any]:
    """The station-wide calendar request (10008), with inclusive date bounds."""
    if start_date > end_date:
        raise ValueError("start_date must not be after end_date")
    return {
        "cmd": DB_HISTORY_DATES,
        "table": "history_record_info",
        "payload": {
            "start_date": start_date.isoformat().replace("-", ""),
            "end_date": end_date.isoformat().replace("-", ""),
        },
        "transaction": transaction,
    }


def decode_history_dates(obj: Mapping[str, Any], start_date: date, end_date: date) -> list[date]:
    """Decode the active station dates, not the number of rows on those dates.

    No dates: an empty list, the string ``"[]"`` or an empty one, null, or no ``data``.
    """
    data = obj.get("data")
    if isinstance(data, str):
        data = loads_json(data) if data.strip() else None
    if data is None:
        return []
    if not isinstance(data, list):
        raise ProtocolError("history dates reply does not contain a data list")
    days: set[date] = set()
    for item in data:
        if not isinstance(item, Mapping):
            raise ProtocolError("history dates reply contains an invalid item")
        raw = item.get("days")
        if not isinstance(raw, str) or len(raw) != 8 or not raw.isascii() or not raw.isdigit():
            raise ProtocolError("history dates reply contains an invalid date")
        try:
            day = date.fromisoformat(raw)
        except ValueError as err:
            raise ProtocolError("history dates reply contains an invalid date") from err
        if not start_date <= day <= end_date:
            raise ProtocolError("history dates reply contains a date outside the request")
        count = json_int(item.get("count"))
        if count is None or count < 0:
            raise ProtocolError("history dates reply contains an invalid activity flag")
        if count:
            days.add(day)
    return sorted(days)


def event_count_payload(transaction: str) -> dict[str, Any]:
    """The inner CMD_DATABASE (1306) object of an event-count query (10013)."""
    return {"cmd": DB_EVENT_COUNT, "table": "history_record_info", "transaction": transaction}


def history_query_payload(
    start_date: str,
    end_date: str,
    *,
    count: int = 30,
    start_id: int = 0,
    end_id: int = 1,
    table: str = "history_record_info",
    transaction: str,
) -> dict[str, Any]:
    """The inner CMD_DATABASE (1306) object for a history list, verb ``DB_QUERY_HISTORY``.

    Reproduces the field set the eufy app sends: no
    ``device_info`` (all devices at once), and string sentinels for the id/time
    fields it leaves blank. Dates are ``YYYYMMDD``; the app asks for one day as
    ``start_date`` = that day, ``end_date`` = the next. ``start_id`` 0 asks for the
    newest rows; a later page passes the previous reply's ``end_id`` (its oldest
    ``record_id``, which the next page repeats). ``end_id`` stays 1.
    """
    return {
        "cmd": DB_QUERY_HISTORY,
        "payload": {
            "count": count,
            "start_date": start_date,
            "end_date": end_date,
            "start_id": start_id,
            "end_id": end_id,
            "flag": 0,
            "need_ai": 1,
            "res_unzip": 1,
            "update_time": "0",
            "start_time": "0",
            "alarm_id": "",
        },
        "table": table,
        "transaction": transaction,
    }


def history_query_verb(serial: str) -> int:
    """The history-list verb the app sends the station ``serial`` **[declared: app]**:
    :data:`DB_QUERY_HISTORY` for a station of the app's HomeBase 3 group or one whose thing
    description names it (``query_event_list_cmd``), else :data:`DB_QUERY_LOCAL_EVENTS`.
    Both inputs are generated data (``devices/_history_verb_data.py``)."""
    code = serial[:5]
    if code in HB3_GROUP or QUERY_EVENT_LIST_CMD.get(code) == DB_QUERY_HISTORY:
        return DB_QUERY_HISTORY
    return DB_QUERY_LOCAL_EVENTS


def history_query_device(
    station_sn: str, device_sn: str | None, *, sensor_list: bool = True
) -> str | None:
    """The device to name in a history query's ``device_info``, if any.

    Only 10017 carries the field. A station with a recorded camera filter
    (:func:`~..devices.history_filter.native_camera_history_filter`: a HomeBase 2,
    **[reported]**) gets every device named, the library's own choice. On other 10017
    stations only a sensor's list names the sensor, as the app's sensor screens do
    **[declared: app]**; ``sensor_list=False`` (a lookup by reference, an image scan)
    names none there. The caller still picks the device's rows from the answer.
    """
    if device_sn is None or history_query_verb(station_sn) != DB_QUERY_LOCAL_EVENTS:
        return None
    if native_camera_history_filter(station_sn) is not None:
        return device_sn
    if not sensor_list:
        return None
    model = model_for_serial(device_sn)
    return device_sn if model is not None and model.kind is DeviceKind.SENSOR else None


def lists_local_events(serial: str) -> bool:
    """Whether the app asks the station ``serial`` for its local events
    **[declared: app]**: every station but a smart safe, a smart lock without a camera, a
    smart drop and a tracker (generated data, ``devices/_history_verb_data.py``), whose
    events the app shows from the cloud only."""
    return serial[:5] not in NO_LOCAL_EVENTS


def local_events_query_payload(
    start_date: str,
    end_date: str,
    *,
    count: int = 20,
    start_time: str = "0",
    device_sns: Sequence[str] = (),
    table: str = "history_record_info",
    transaction: str,
) -> dict[str, Any]:
    """The inner CMD_DATABASE (1306) object for a history list, verb
    ``DB_QUERY_LOCAL_EVENTS`` (10017), with the field set the eufy app sends for
    a station outside the HomeBase 3 group. ``device_sns`` fills ``device_info``,
    as the app's sensor screens send it (and the library for a camera on a station with a
    recorded camera filter, :func:`history_query_device`). Without them the query is
    station-wide. Dates are ``YYYYMMDD``;
    the app asks for one day as ``start_date`` = that day, ``end_date`` = the next,
    ``count`` 20. ``start_time`` ``"0"`` asks for the newest rows; the app passes the
    previous page's oldest ``start_time`` as :func:`history_cursor_time` renders it.
    The library's day walk instead asks from one second after the oldest start,
    dedupes by record id and expands ``count`` only when a full page adds no new id.
    """
    return {
        "cmd": DB_QUERY_LOCAL_EVENTS,
        "payload": {
            "count": count,
            **({"device_info": [{"device_sn": sn} for sn in device_sns]} if device_sns else {}),
            "start_date": start_date,
            "end_date": end_date,
            "start_time": start_time,
            "event_type": 0,
            "ai_type": 0,
            "storage_cloud": -1,
            "trigger_type": 0,
            "detection_type": 0,
            "flag": 0,
        },
        "table": table,
        "transaction": transaction,
    }


def history_cursor_time(start_time: str) -> str:
    """A row's ``start_time`` (``YYYY-MM-DD HH:MM:SS``) as the ``start_time`` cursor of
    the next :func:`local_events_query_payload` page: the app strips ``-``, space and
    ``:`` (``YYYYMMDDHHMMSS``)."""
    return start_time.replace("-", "").replace(" ", "").replace(":", "")


def flatten_history_rows(
    obj: Mapping[str, Any], table: str = "history_record_info"
) -> list[dict[str, Any]]:
    """The ``table`` rows from a ``DB_QUERY_HISTORY`` (10011) or
    ``DB_QUERY_LOCAL_EVENTS`` (10017) reply.

    Unlike the flat person/face dumps, a history reply nests the records one level
    down: ``data`` is a list of per-table wrappers (``table_name`` + a ``payload``
    list of rows). Besides the requested page of ``history_record_info`` the station
    appends its AI tables (crops, relations, head positions) and the **whole** person,
    face and body libraries to every page, so only the wrappers naming ``table`` (or
    naming no table) are kept. A wrapper that is already a bare row is tolerated.
    """
    records: list[dict[str, Any]] = []
    for entry in decode_database_rows(obj) or []:
        name = entry.get("table_name")
        if name is not None and name != table:
            continue
        inner = entry.get("payload")
        if isinstance(inner, list):
            records.extend(row for row in inner if isinstance(row, dict))
        elif "record_id" in entry:
            records.append(dict(entry))
    return records


def image_request_payload(path: str) -> list[dict[str, str]]:
    """The CMD_DATABASE_IMAGE (1308) payload — a list, unlike every other command."""
    return [{"file": path}]


# ── legacy ECB scalar commands ────────────────────────────────────────────────
#
# The app's send handler picks a frame form by command id (declared, eufy app; see
# docs/protocol/commands.md § Frame forms): the ECB scalar sets below, the channel-value
# set, the JSON-text set and the string set. A command in none of them is not sent: the
# handler's default case returns -103.

#: Value handler: body = ``[u32 value][char[128] account]``.
ECB_VALUE_CMDS = frozenset({1249, 1250, 1251, 1252})

#: Station handler: same body as ECB_VALUE_CMDS, but the header channel is forced to 255.
ECB_STATION_CMDS = frozenset(
    {
        1029,
        1034,
        1036,
        1043,
        1057,
        1203,
        1218,
        1219,
        1220,
        1221,
        1222,
        1223,
        CMD_SET_ARMING,
        1232,
        1234,
        1235,
        1237,
        1238,
        1248,
        1253,
        1257,
        1269,
        1800,
    }
)

#: Channel + value handler: body = ``[u32 channel][u32 value][char[128] account]``.
ECB_CHANNEL_VALUE_CMDS = frozenset(
    {
        1011,
        1015,
        1017,
        1019,
        1035,
        1045,
        1056,
        1145,
        1146,
        1152,
        1200,
        1207,
        1210,
        1213,
        1214,
        1226,
        1227,
        1229,
        1230,
        1233,
        1236,
        1240,
        1241,
        1243,
        1246,
        1272,
        1273,
        1275,
        1400,
        1401,
        1402,
        1403,
        1408,
        1409,
        1410,
        1412,
        1413,
        1506,
        1507,
        1607,
        1609,
        1610,
        1611,
        1702,
        1703,
        1704,
        1705,
        1706,
        1707,
        1708,
        1709,
    }
)

#: Channel + value handler without an account: body = ``[u32 channel][u32 value]``, sent
#: like the ECB scalars (frame type = cmd, the caller's channel in the header).
CHANNEL_VALUE_CMDS = frozenset({1013, 1202, 1205, 1206})


class EcbValueField(NamedTuple):
    """The handler body field an ECB scalar command's value is read from.

    ``flag``: the field is read as a switch, 1 for ``true``, the number 1 or the text
    ``"1"``/``"true"``/``"TRUE"``, else 0. Otherwise the field's own integer is the value.
    """

    name: str
    flag: bool = False


#: The body field each ECB scalar command takes its value from, whatever other fields
#: the handler's body carries (declared, eufy app). See docs/protocol/commands.md.
ECB_VALUE_FIELDS: dict[int, EcbValueField] = {
    1011: EcbValueField("enable", flag=True),
    1013: EcbValueField("value"),
    1015: EcbValueField("value"),
    1035: EcbValueField("switch", flag=True),
    1045: EcbValueField("ledStatus"),
    1145: EcbValueField("value"),
    1146: EcbValueField("value"),
    1200: EcbValueField("languageType"),
    1207: EcbValueField("enable"),
    1210: EcbValueField("value"),
    1214: EcbValueField("value"),
    CMD_SET_ARMING: EcbValueField("mode_type"),
    1230: EcbValueField("volume"),
    1235: EcbValueField("volume"),
    1240: EcbValueField("enable", flag=True),
    1241: EcbValueField("enable", flag=True),
    1243: EcbValueField("value"),
    1246: EcbValueField("mode"),
    1249: EcbValueField("duration"),
    1250: EcbValueField("interval"),
    1251: EcbValueField("enable", flag=True),
    1252: EcbValueField("type"),
    1253: EcbValueField("timeSystem"),
    1269: EcbValueField("open"),
    1272: EcbValueField("value"),
    1400: EcbValueField("open"),
    1401: EcbValueField("brightness"),
    1403: EcbValueField("switch", flag=True),
    1410: EcbValueField("colorTemperature"),
    1609: EcbValueField("value"),
    1702: EcbValueField("value"),
    1703: EcbValueField("value"),
    1704: EcbValueField("status"),
    1705: EcbValueField("quality"),
    1706: EcbValueField("voiceId"),
    1708: EcbValueField("volume"),
    1709: EcbValueField("value"),
}


def ecb_field_value(cmd: int, body: Mapping[str, object]) -> object:
    """The value ``cmd``'s field holds in a handler body, or None when ``cmd`` has no
    field in :data:`ECB_VALUE_FIELDS` or the body lacks it. A flag field gives 1 or 0 (a
    non-finite float 0); a number field its integer part (a float truncated, as the eufy app
    reads it), a str or bool as is. Raises ValueError for a number field holding a
    non-finite float or any other type."""
    spec = ECB_VALUE_FIELDS.get(cmd)
    raw = None if spec is None else body.get(spec.name)
    if spec is None or raw is None:
        return None
    if not spec.flag:
        if isinstance(raw, float) and math.isfinite(raw):
            return int(raw)
        if not isinstance(raw, str | int):
            raise ValueError(f"ECB command {cmd} needs an integer {spec.name!r}, got {raw!r}")
        return raw
    if isinstance(raw, str):
        return int(raw in ("1", "true", "TRUE"))
    if isinstance(raw, float) and not math.isfinite(raw):
        return 0
    if isinstance(raw, int | float):  # a bool too
        return int(int(raw) == 1)
    return 0


#: Fixed 128-byte account-id char field appended to every ECB scalar body.
_ECB_ACCOUNT_LEN = 128

#: The result codes a station returns in an ECB scalar reply, with their eufy names.
ECB_RESULT_CODES: dict[int, str] = {
    code: P2P_ERROR_CODES[code]
    for code in (0, RESULT_INVALID_COMMAND, RESULT_INVALID_ACCOUNT, -106, -110)
}


def is_ecb_scalar(cmd: int) -> bool:
    """True if ``cmd`` is sent as a legacy AES-ECB scalar (not a GCM payload object): one of
    the ECB sets or :data:`CHANNEL_VALUE_CMDS`."""
    return (
        cmd in ECB_VALUE_CMDS
        or cmd in ECB_STATION_CMDS
        or cmd in ECB_CHANNEL_VALUE_CMDS
        or cmd in CHANNEL_VALUE_CMDS
    )


# ── JSON-text and string commands ─────────────────────────────────────────────

#: JSON-text handler: frame type = the command id, body = a JSON document under the
#: session's cipher. The header channel byte is 255, the caller's channel for
#: :data:`JSON_TEXT_CALLER_CHANNEL_CMDS`. 1350 is the command transfer (``0x0546``).
JSON_TEXT_CMDS = frozenset(
    {1060, 1204, 1254, 1255, 1256, 1258, 1259, 1260, 1261, 1262, 1264, 1271, 1350, 1404}
)
JSON_TEXT_CALLER_CHANNEL_CMDS = frozenset({1204, 1271})

#: String + int handler: frame type = the command id, header channel 255, body
#: :func:`string_command_body`. 1215 is the time zone, 1414 dusk-to-dawn; the library
#: sends a 1025 playback on its media path.
STRING_CMDS = frozenset({1025, 1132, 1215, 1216, 1217, 1414})
_STRING_FIELD_LEN = 128
_STRING_NUMBER_MAX = 0xFFFF


def string_command_body(
    value: str, account_id: str, *, channel: int, number: int = 0, key_field: bool = False
) -> bytes:
    """The body of a string command: ``u16 number | 00 00 | u8 channel | char[128] value |
    char[128] account_id``, each string NUL-terminated within its field; with
    ``key_field`` (the WebRTC form) followed by the ``char[128]`` public-key field,
    zero-filled (declared, eufy app).

    Raises ``ValueError`` for a channel outside 0..255, a number outside 0..65535, or a
    value or account id that is not ASCII or does not fit its field (127 bytes).
    """
    if not 0 <= channel <= STATION_CHANNEL:
        raise ValueError(f"string command channel must be 0..255, got {channel}")
    if not 0 <= number <= _STRING_NUMBER_MAX:
        raise ValueError(f"string command number must be 0..65535, got {number}")
    fields = []
    for name, text in (("value", value), ("account id", account_id)):
        try:
            raw = text.encode("ascii")
        except UnicodeEncodeError:
            raise ValueError(f"string command {name} must be ASCII") from None
        if len(raw) >= _STRING_FIELD_LEN or b"\x00" in raw:
            raise ValueError(
                f"string command {name} is {len(raw)} bytes; the field holds "
                f"{_STRING_FIELD_LEN - 1} without NUL"
            )
        fields.append(raw.ljust(_STRING_FIELD_LEN, b"\x00"))
    if key_field:
        fields.append(bytes(_STRING_FIELD_LEN))
    return struct.pack("<HH", number, 0) + bytes([channel]) + b"".join(fields)


def string_command_number(body: bytes) -> int:
    """The number (the first u16) of a :func:`string_command_body`."""
    (number,) = struct.unpack_from("<H", body, 0)
    return int(number)


def decode_string_command_body(body: bytes) -> tuple[int, str, str]:
    """``(channel, value, account_id)`` of a :func:`string_command_body`; ValueError when
    ``body`` is not one."""
    if len(body) < 5 + 2 * _STRING_FIELD_LEN:
        raise ValueError("string command body too short")
    channel = body[4]
    value = body[5 : 5 + _STRING_FIELD_LEN].split(b"\x00", 1)[0]
    account = body[5 + _STRING_FIELD_LEN : 5 + 2 * _STRING_FIELD_LEN].split(b"\x00", 1)[0]
    return channel, value.decode("ascii"), account.decode("ascii")


def ecb_scalar_body(
    cmd: int, value: int, account_id: str, *, channel: int = STATION_CHANNEL
) -> tuple[int, bytes]:
    """The header channel and the plaintext body of the scalar command ``cmd``.

    Per family: :data:`ECB_STATION_CMDS` header 255, body ``[u32 value][char[128]
    account_id\\0]`` (132 bytes); :data:`ECB_CHANNEL_VALUE_CMDS` header ``channel``, body
    ``[u32 channel][u32 value][char[128] account_id\\0]`` (136 bytes);
    :data:`ECB_VALUE_CMDS` header ``channel``, body ``[u32 value][char[128]
    account_id\\0]``; :data:`CHANNEL_VALUE_CMDS` header ``channel``, body ``[u32
    channel][u32 value]`` (8 bytes, no account). The channel routes to the sub-device
    (255 = station); the account id is what the station authorises against.

    Raises :class:`UnsupportedError` for a command outside these families (the app never
    sends it this way), :class:`DeviceChannelError` (a :class:`ValueError` too) for a
    channel outside 0..50/255, :class:`ValueError` for an account id that is not ASCII or
    does not fit the 128-byte NUL-terminated field.
    """
    if not (0 <= channel <= 50 or channel == STATION_CHANNEL):
        raise DeviceChannelError(f"ECB scalar channel must be 0..50 or 255, got {channel}")
    try:
        acct = account_id.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError("ECB scalar account id must be ASCII") from None
    if len(acct) >= _ECB_ACCOUNT_LEN:
        raise ValueError(
            f"ECB scalar account id is {len(acct)} bytes; the field holds {_ECB_ACCOUNT_LEN - 1}"
        )
    if cmd in ECB_STATION_CMDS:
        channel = STATION_CHANNEL
        prefix = b""
    elif cmd in ECB_CHANNEL_VALUE_CMDS or cmd in CHANNEL_VALUE_CMDS:
        prefix = struct.pack("<I", channel)
    elif cmd in ECB_VALUE_CMDS:
        prefix = b""
    else:
        raise UnsupportedError(
            f"cmd {cmd} is not a legacy ECB scalar; the app sends it as a GCM "
            "payload-object command (or with a layout this builder does not model)"
        )
    body = prefix + struct.pack("<I", value & 0xFFFFFFFF)
    if cmd not in CHANNEL_VALUE_CMDS:
        body += acct + b"\x00" * (_ECB_ACCOUNT_LEN - len(acct))
    return channel, body


def encode_ecb_scalar_frame(
    static_key: bytes,
    cmd: int,
    value: int,
    account_id: str,
    *,
    channel: int = 255,
    seq: int = 0,
    encryption: int = crypto.FRAME_STATIC_ECB,
) -> bytes:
    """Build a legacy ECB scalar command frame (frame type == the command id).

    Layout: cleartext ``"XZYH" | type=cmd | len | 01 seq channel <encryption> 00 00``
    then the :func:`ecb_scalar_body` body under AES-128-ECB with ``static_key``
    (``encryption`` 1), or under an RSA session's key (``encryption`` 2); with
    ``encryption`` 0 the body goes in clear, unpadded. The channel byte is the family's
    header channel (:func:`ecb_scalar_body`). Raises what :func:`ecb_scalar_body` raises.
    """
    channel, body = ecb_scalar_body(cmd, value, account_id, channel=channel)
    body_wire = body if encryption == crypto.FRAME_PLAIN else crypto.ecb_encrypt(static_key, body)
    subheader = bytes([FrameCipher.ECB, seq & 0xFF, channel, encryption & 0xFF, 0x00, 0x00])
    return encode_frame(cmd, body_wire, subheader)


# ── inbound payload decoders ──────────────────────────────────────────────────


def decode_json_payload(plain: bytes) -> dict[str, Any] | None:
    """The leading JSON object in ``plain``, tolerating NUL padding and trailing bytes.

    None when there is no object, or it is not strict JSON (NaN/Infinity, nesting
    too deep).
    """
    try:
        obj, _ = raw_decode_json(plain.decode("utf-8", "replace"))
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def decode_command_receipt(frame: Frame) -> int | None:
    """The code of a GCM session's command receipt, or None when ``frame`` is not one.

    The station answers every GCM frame it takes from channel 0 (a ``0x0546``
    command, the ``0x044F`` parameter query, a command-id frame) with one frame of
    the request's own type on channel 0: GCM-tagged but **not ciphertext**, an
    ``int32le`` code followed by a data area (132 bytes from a HomeBase 3, 36 from a
    T8170), read as :func:`decode_command_result` reads it. It carries no command id,
    and the channel is the caller's to check: only a channel-0 frame is a receipt.
    """
    if frame.cipher != FrameCipher.GCM:
        return None
    return decode_command_result(frame.payload)


def decode_command_result(payload: bytes) -> int | None:
    """The result code of a channel-0 reply to a command, as the eufy app reads every
    one (declared; see docs/protocol/session-crypto.md): a payload of up to
    :data:`RECEIPT_LEN` bytes carries the ``int32le`` code at ``payload[0:4]``, read as
    is; a shorter one its bytes as the code's low bytes, the rest 0 (an empty one: 0).
    Nothing is decrypted: the encryption type and the bytes after the code are
    ignored. None for a longer payload."""
    if len(payload) > RECEIPT_LEN:
        return None
    return int(struct.unpack_from("<i", payload[:4].ljust(4, b"\0"))[0])


def decode_alarm_mode_notify(
    frame: Frame,
    *,
    static_key: bytes | None = None,
    session_key: bytes | None = None,
    clear: bool = False,
) -> int | None:
    """The guard-mode code from an ALARM_MODE (0x047F) notify.

    The station sends this frame under either per-frame cipher, named by subheader
    byte 0 — read it, never assume it:

    * GCM under the session key (0x08): the body is an
      8-byte little-endian u64 whose value is the guard mode (byte 0 holds it),
      same value space as the SET_ARMING command and the FCM ``arming`` field.
    * AES-128-ECB under the static serial key (0x01) — no IV, so a given mode
      always encrypts identically; the first LE u32 is the mode.
    * ``clear``: an RSA session's unencrypted body (ECB tag, encryption type 0); the
      first LE u32 is the mode.

    Returns None when the frame's cipher is unknown or its key was not supplied.
    """
    payload = frame.payload
    if clear:
        return int(struct.unpack_from("<I", payload, 0)[0]) if len(payload) >= 4 else None
    if frame.cipher == FrameCipher.GCM:
        if session_key is None or len(payload) < 28:
            return None
        try:
            plain = crypto.gcm_decrypt_broadcast(session_key, payload)
        except ProtocolError:
            return None
        return int.from_bytes(plain[:8], "little") if plain else None
    if frame.cipher == FrameCipher.ECB:
        if static_key is None or len(payload) < 16:
            return None
        block = crypto.ecb_decrypt(static_key, payload[:16])
        return int(struct.unpack_from("<I", block, 0)[0])
    return None


def decode_database_rows(obj: Mapping[str, Any]) -> list[dict[str, Any]] | None:
    """The row list from a DB_SYNC reply. The station sends ``"[]"`` (a string) for none.

    Only object rows are returned; anything else in the list is dropped.
    """
    if "data" not in obj:
        return None
    rows = obj["data"]
    if isinstance(rows, str):
        try:
            rows = loads_json(rows)
        except ProtocolError:
            return []
    if not isinstance(rows, list):
        return []
    return [row for row in rows if isinstance(row, dict)]


def decode_image_content(obj: Mapping[str, Any]) -> bytes | None:
    """The image bytes from a MEDIA_DOWNLOAD reply (URL-safe base64, padding optional).

    ``None`` when the reply carries no string ``content``. Content that is not
    strictly URL-safe base64, decodes to nothing, or would exceed
    :data:`MAX_IMAGE_BYTES` raises :class:`ProtocolError`. ASCII whitespace is
    ignored, so content wrapped in line breaks still decodes.
    """
    blob = obj.get("content")
    if not isinstance(blob, str):
        return None
    return _decode_image_b64(blob, empty_ok=False)


def decode_preset_picture(obj: Mapping[str, Any]) -> bytes | None:
    """The JPEG a 6097 preset-picture notify carries (``{"index", "data"}``).

    ``None`` when the payload has no string ``data``, and ``b""`` when the slot
    holds no picture: an empty ``data`` is the camera's answer for an empty slot,
    not a protocol error (verified on a T8170). Anything else is validated like
    :func:`decode_image_content`.
    """
    blob = obj.get("data")
    if not isinstance(blob, str):
        return None
    return _decode_image_b64(blob, empty_ok=True)


def _decode_image_b64(blob: str, *, empty_ok: bool) -> bytes:
    """Strict URL-safe base64 of an image payload, size-capped."""
    if len(blob) > 2 * _MAX_IMAGE_B64_LEN:
        raise ProtocolError(f"image reply exceeds {MAX_IMAGE_BYTES} bytes")
    blob = "".join(blob.split())
    if not blob and empty_ok:
        return b""
    padded = blob + "=" * (-len(blob) % 4)
    if len(padded) > _MAX_IMAGE_B64_LEN:
        raise ProtocolError(f"image reply exceeds {MAX_IMAGE_BYTES} bytes")
    if "+" in padded or "/" in padded:
        raise ProtocolError("image reply is not URL-safe base64")
    try:
        content = base64.b64decode(padded.translate(_URLSAFE_TO_STD), validate=True)
    except ValueError as err:
        raise ProtocolError("image reply is not valid base64") from err
    if not content and not empty_ok:
        raise ProtocolError("image reply has empty content")
    if len(content) > MAX_IMAGE_BYTES:
        raise ProtocolError(f"image reply exceeds {MAX_IMAGE_BYTES} bytes")
    return content
