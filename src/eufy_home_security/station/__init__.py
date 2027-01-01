"""High-level API for one station and the devices paired to it."""

from __future__ import annotations

import asyncio
import base64
import bisect
import contextlib
import ipaddress
import itertools
import logging
import math
import re
import time
from collections import Counter
from collections.abc import (
    AsyncIterator,
    Awaitable,
    Callable,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta, timezone, tzinfo
from typing import TYPE_CHECKING, Any, Final, Literal, cast
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .._logging import LogThrottle, redact_serial
from ..cloud.const import scope_country
from ..cloud.models import CloudDevice
from ..detection_delivery import (
    NOTIFICATION_FLAG,
    DetectionDelivery,
    DetectionDeliveryReport,
    detection_delivery,
)
from ..devices.battery_voltage import battery_voltage, battery_voltage_raw, battery_voltage_scale
from ..devices.capabilities import (
    Capability,
    DeviceProfile,
    kind_from_params,
    own_profile,
    profile_for_serial,
)
from ..devices.chimes import MiniBaseChime
from ..devices.conditions import ConditionUnit
from ..devices.device_alarm import DeviceAlarm
from ..devices.garage import GarageAction, GarageDoor, GarageDoorState
from ..devices.lights import Light, lights_from
from ..devices.live_open import (
    NVR_OPENS,
    LiveOpen,
    LiveRoute,
    LiveStop,
    has_live_open,
    library_live_open,
    live_stop,
    rtc_live_marks,
    rtc_live_open,
)
from ..devices.live_open import app_version as live_open_app_version
from ..devices.live_view import (
    LENS_LIST_PARAM,
    MULTI_LIVE_SETTING,
    Lens,
    LensReport,
    LensSource,
    LensView,
    LiveView,
    default_lens_view,
    grid_view,
    live_view,
    max_grid_cameras,
    parse_lenses,
    player_view,
)
from ..devices.locks import LockReading, LockState
from ..devices.model_settings import (
    PARENTLESS_ONLY,
    BatteryRead,
    SdStatusGroups,
    Setting,
    SettingKind,
    Value,
    WireCommand,
    WriteContext,
    WritePath,
    arms_by_scalar,
    battery_reads,
    body_with_account,
    declares_battery,
    has_battery_level,
    json_frame_text,
    load_device_data,
    mode_table_settings,
    product_code_of,
    sd_status_groups,
    settings_of,
    sort_settings,
)
from ..devices.quick_response import LIST_ACTION, QuickResponse
from ..devices.recipes import (
    MIN_ZOOM,
    ConnectType,
    PanTilt,
    PresetPosition,
    PtzAction,
    Recipe,
    RecipeCommand,
    connect_type,
    goto_preset,
)
from ..devices.rtc_routes import RtcCommandRoute, command_route, is_solo, seals_commands
from ..devices.settings import (
    VIEW_MODE_PARAM,
    Scope,
    mode_action_flags,
    report_value,
    scope_for_kind,
)
from ..devices.split_params import SplitPart
from ..devices.station_config_support import (
    StationFeature,
    adds_off_mode,
    is_station_model,
    restart_command,
    station_config_models,
)
from ..devices.station_config_support import config_support as station_config_support
from ..devices.support import Evidence, Support
from ..devices.talkback import (
    BLOCKER_SETTINGS,
    Talkback,
    TalkbackBlocker,
    TalkbackDuplex,
    TalkbackRoute,
    recipe_ids,
    talk_call,
    talkback_of,
    talkback_spec,
)
from ..devices.talkback import START_ACTION as TALKBACK_ACTION
from ..devices.timezones import TIMEZONE_DOMAIN, decode_zone
from ..devices.types import DeviceKind, DeviceModel, model_for_serial
from ..devices.variants import setting_in_use
from ..devices.webrtc import app_uses_webrtc, route_device
from ..events import (
    DETECTION_KINDS,
    MEDIA_PATH_PREFIX,
    NATIVE_MEDIA_ROOT,
    AlarmChanged,
    ConnectionChanged,
    DevicesChanged,
    DisconnectCause,
    Event,
    EventBus,
    EventCallback,
    HistoryRecord,
    ParamChanged,
    SecurityEvent,
    StationStateChanged,
    Unsubscribe,
    coerce_int,
    is_station_recording_path,
    is_station_still_path,
    row_time,
)
from ..exceptions import (
    CommandNotAppliedError,
    CommandUnsupportedError,
    CommunicationError,
    CurrentValueUnknownError,
    DeviceTimeoutError,
    EufySecurityError,
    ModelDataError,
    RecordNotFoundError,
    StillNotWrittenError,
    UnsupportedError,
    VideoEncryptedPictureError,
    ZoomRefusal,
)
from ..images import (
    IMAGE_SOURCES,
    JPEG_CONTENT_TYPE,
    CameraImage,
    ImageSource,
)
from ..lock_commands.actions import LockAction
from ..lock_commands.control import LockControl
from ..models import (
    DEV_STATUS_ONLINE,
    NOT_CHARGING_SOURCES,
    PARAM_BATTERY,
    PARAM_BATTERY_TEMPERATURE,
    PARAM_DETECTED_EVENTS,
    PARAM_DEV_STATUS,
    PARAM_DEV_UPGRADE,
    PARAM_DEVICE_NAME,
    PARAM_EMMC_USED_PERCENT,
    PARAM_FIRMWARE,
    PARAM_HUB_NAME,
    PARAM_HUB_UPGRADE,
    PARAM_LAN_IP,
    PARAM_PIR_EVENT_MS,
    PARAM_POWER_SOURCE,
    PARAM_RECORDED_EVENTS,
    PARAM_SD_INFO,
    PARAM_SENSOR_LOW_BATTERY,
    PARAM_SENSOR_PIR_SENSITIVITY,
    PARAM_SOLAR_INTENSITY,
    PARAM_STORAGE_STATUS,
    PARAM_SUB1G_RSSI,
    PARAM_WIFI_RSSI,
    PARAM_WORKING_DAYS,
    SIREN_ACTION_PARAMS,
    SOLAR_SOURCES,
    STATION_CHANNEL,
    SUBSYSTEM_FIRMWARE_PARAMS,
    E2EKey,
    GuardMode,
    ValueSource,
)
from ..network import LanPath, lan_path_for
from ..p2p.clip import ClipWriter, MediaClip, SectionCallback
from ..p2p.encoder import SETTLE_STANDALONE, SETTLE_STATION
from ..p2p.media import (
    VIDEO_ENCRYPTED_REASON,
    MediaFrame,
    MediaKeyType,
    Still,
    StillFormat,
    VideoCodec,
    media_key_type_for,
)
from ..p2p.messages import (
    CMD_SET_TONE_FILE,
    JSON_TEXT_CALLER_CHANNEL_CMDS,
    RECEIPT_NOT_HANDLED,
    SOUND_ALARM_SECONDS,
    record_id_day,
)
from ..p2p.mode_actions import MODE_TABLE_PARAMS, ModeTable, ModeTableField, action_mask
from ..p2p.params import (
    ACTIVE_MODE_PARAM,
    GUARD_MODE_PARAM,
    ParamDump,
    standalone_aliases,
)
from ..p2p.session import (
    STATION_HEADER_CHANNEL,
    CommandOutcome,
    DeviceEventSummary,
    RecipeReply,
    StationSession,
)
from ..p2p.session.media_stream import LiveStream, MediaStream
from ..p2p.session.param_state import ParamOrigin
from ..p2p.session.recorder import Purpose
from ..p2p.session.stats import SessionStats
from ..p2p.station_config_codecs import Schedule
from ..p2p.storage_info import (
    CMD_STORAGE,
    MEDIUM_STATE_BY_GROUP,
    MediumState,
    StorageInfo,
    StorageQuery,
    sd_status_group,
    storage_query,
)
from ..push.decode import push_clip_path
from ..recordings import DetectionRecording, DetectionRecordingState, RecordingsPage
from ..rtc._tasks import run_to_end
from ..station_config import ModeInfo, StationConfig, build_station_config, stored_device_params
from .activity import StationActivity, motion_activity_support
from .alarms import AlarmWaits, StationAlarms
from .base import _NOT_PAIRED, ParamReport, command_channel, own_channel
from .chimes import StationChimes
from .configuration import ConfigRules, StationConfiguration
from .garage import StationGarage
from .history import StationHistory
from .lock_control import LockCloud, StationLockControl
from .locks import StationLocks
from .managed_alarm import ManagedAlarm as ManagedAlarm
from .managed_alarm import ManagedAlarms
from .motion_sensor import StationMotionSensor
from .ptz import PtzWaits, StationPtz
from .quick_response import StationQuickResponse

if TYPE_CHECKING:
    from ..devices.online import OnlineReading
    from ..rtc.live_call import LiveCommand, RtcLiveOpener
    from ..rtc.station_live import LiveHold, LiveSlot, StationLiveOpener
    from ..storage import SessionCache

_LOGGER = logging.getLogger(__name__)

READBACK_ATTEMPTS = 3
READBACK_DELAY = 0.8
SPLIT_READBACK_WINDOW: Final = 5.0
"""Seconds after the station's result in which :meth:`Station._async_write_split` looks for
the new number in the parameter dump: a HomeBase 3 shows a camera's setting after 1-3 s."""
LENS_READ_TIMEOUT = 3.0
"""Seconds the parameter read before a multi-camera open waits for the station's reply
(:meth:`Station._read_lens_params`); the open goes ahead without it after that."""

MIN_TRACKING_CAMERAS: Final = 2
"""The fewest cameras the eufy app saves as the cross-camera tracking choice."""

CAMERA_IMAGE_DAYS = 7
"""Days of history :meth:`Station.async_camera_image` searches for a camera's newest event."""
RECORDINGS_DAYS = 2
"""Days :meth:`Station.async_list_recordings` covers by default: today and yesterday."""
SIREN_EXPIRY_MARGIN_S: Final = 2.0
"""Seconds past a device siren's reported time left before :meth:`Station.device_alarm_on`
reads it off without an end frame."""
ALARM_TEST_EXPIRY_S: Final = 15.0
"""Seconds after an accessory's alarm test start before :meth:`Station.device_alarm_on`
reads it off without the station's off frame (the test is reported to end within 10 s)."""
ACCESSORY_ALARM_WINDOW_S: Final = 25.0
"""Seconds after an accessory's on frame that the eufy app reads its alarm on; with
:data:`SIREN_EXPIRY_MARGIN_S`, the bound before :meth:`Station.device_alarm_on` reads it
off without the station's off frame on its channel."""
MANAGED_ALARM_INTERVAL_S: Final = 3.0
"""The default spacing of a managed alarm's alarm test starts
(:meth:`Station.async_start_managed_alarm`)."""
MANAGED_ALARM_MIN_INTERVAL_S: Final = 1.5
"""The shortest spacing a managed alarm takes."""
MANAGED_ALARM_MAX_INTERVAL_S: Final = 10.0
"""The longest spacing a managed alarm takes: an alarm test is reported to end within it."""
MANAGED_ALARM_MAX_DURATION_S: Final = 180.0
"""The longest a managed alarm runs."""
RECORDING_QUIET = 30.0
"""Seconds past a history row's end time before :meth:`Station.recording_settled` calls its
clip finished (clips of 6 to 37 s seen; a detection's row exists while it records)."""
RECORDING_MATCH_WINDOW: Final = (-10.0, 10.0)
"""Seconds a recording's start may lie before and after a detection's time to be that
detection's (:meth:`Station.async_recording_for_detection`). Inferred, not measured on a
HomeBase 2: on a HomeBase 3 a recording starts in the second of its detection's inner
time, and a cloud push without one carries a time about 3 s later."""
RECORDING_MATCH_RETRY: Final = 15.0
"""Seconds between two history listings while a detection's recording is not listed, or
listed without an end time."""
RECORDING_MATCH_GIVE_UP: Final = 180.0
"""Seconds after a detection when the search for its recording ends: the longest clip
length the eufy app offers (120 s), :data:`RECORDING_QUIET` and one more listing."""
RECORDING_MATCH_FRESH: Final = 5.0
"""Seconds a finished listing of a camera's recordings answers another look of that
camera (detections close in time share their listings), at most half of
:data:`RECORDING_MATCH_RETRY` and of the look's ``quiet``."""
STANDALONE_STILL_WINDOW: Final = (-15.0, 30.0)
"""Seconds a standalone device's newest still may lie before and after a detection's time
to be that detection's (its file name is the device's local second). The early limit rests
on the largest distance reported, 12 s before on a T8417, plus a margin of 3 s; the late one
is not measured (at most 6 s after has been seen)."""
STANDALONE_STILL_EARLY: Final = -2.0
"""A still named further before the detection than this may be an earlier detection's: it
counts only once the detection is :data:`STANDALONE_STILL_AGE` old."""
STANDALONE_STILL_AGE: Final = 12.0
"""Seconds a camera is given to write a detection's still (chosen, not measured)."""
PRESET_SETTLE_SECONDS: Final = 7.0
"""How long a preset image streams after the turn before its keyframe is kept: a T8170
reports its zoom about 2 s after the turn and stands still within 7 s."""
DEFAULT_PRESET_RESULT_WAIT: Final = 1.0
"""How long the default-preset write (6242) waits for a result after its receipt: a
T8170 receipts it within 0.1 s and never sends one, so the read-back confirms it."""
PRESET_STREAM_IDLE_SECONDS: Final = 12.0
"""A preset image's stream ends after this long without a frame (its ``settle`` when
longer): long enough for a T8170's turn between distant presets, which can send no frame
for more than 3 s, and shorter than a live view's ``MEDIA_LIVE_IDLE_TIMEOUT``, since the
capture holds the camera and its caller waits for the image."""
PTZ_SETTLE_SECONDS: Final = 1.5
"""How long a one-step pan/tilt (6030) takes to finish: a T8170's view moves for about
0.7 s, ending about 1.0 s after the send. A step sent 1.0 s after the previous one moves
a full step; one sent 0.5 s after it shortens the pair."""
FRESH_KEYFRAME_WINDOW: Final = 0.5
"""After a live stream's first keyframe, wait this long for a second one and prefer it:
a T8170 woken again may first replay its last keyframe of the previous stream (minutes
old) and follow it with a fresh one about 0.2 s later."""
RTC_IMAGE_CALL_TIMEOUT: Final = 290.0
"""Seconds a live call a live image opens for itself may take from its start to its
keyframe, then :class:`~..exceptions.DeviceTimeoutError` (library bound, above the sum of
its steps' bounds: the sign-in or the re-login after a 480, the station's
data call where the open rides it, the live call's answer, candidates and ICE, the open,
the first frame and the fresh-keyframe window). It also cuts the steps without a short
bound of their own: the owner id's cloud read, the end of the live views a re-login hangs
up, another open's data call, and a second one the open places when the first one ended
before it.
The call's live stop follows it (``rtc.live_call.STOP_TIMEOUT``)."""
_GRID_CHANNEL: Final = 20
"""The channel a live grid's open names, in the command and its header: the eufy app's
multi-camera page belongs to no camera."""
_GRID_STOP_CHANNEL: Final = 0
"""The channel a live grid's stop names, as the app's multi-camera page sends it."""
RTC_IMAGE_CALL_WAIT: Final = 310.0
"""Seconds a live view on a WebRTC live call waits at most for a live call a live image
opened for itself on that camera to end (library choice, above
:data:`RTC_IMAGE_CALL_TIMEOUT` and that call's live stop). The bound covers only that
wait, not the view's own open after it. That call ends once its connection is closed:
closing a TURN allocation on an unreachable TURN server can take 30 s and more, which this
bound does not cover (the view then raises although the call ends later)."""
RTC_LIVE_IMAGE_TIMEOUT: Final = 580.0
"""Seconds one live image of a camera on a WebRTC live call takes at most, from the ask to
its image or error (:meth:`Station.async_camera_image` with ``LIVE``, a live
:meth:`Station.async_snapshot`): the wait for a live view still opening there, a keyframe
from an open view and the image's own call (:data:`RTC_IMAGE_CALL_TIMEOUT`) with its live
stop, together (library bound: one of each at its own bound). Past it the image raises
:class:`~..exceptions.DeviceTimeoutError`, also where views keep ending before their
keyframe. The hang-up after it is local, except that closing a TURN allocation on an
unreachable TURN server can take 30 s and more."""
FULL_RESOLUTION_TIMEOUT: Final = 30.0
"""Seconds after the first keyframe a ``full_resolution`` live image waits at most for the
picture size to hold: a woken T8170 climbs 1280x720 -> 1920x1080 -> 2880x1616 at about
4.2, 8.4 and 12.7 s after the open."""

#: The plausible window for an epoch-ms device time: 2015-01-01 to 2100-01-01 UTC.
#: An epoch in seconds (10 digits) falls below it.
EPOCH_MS_RANGE = (1_420_070_400_000, 4_102_444_800_000)

type SerialSource = Literal["cloud"]


def _require_jpeg(still: Still, what: str) -> None:
    """Return for a JPEG ``still``; raise ``VideoEncryptedPictureError`` for a V8 still
    (Video Encryption) and ``UnsupportedError`` for any other non-JPEG."""
    if still.is_image:
        return
    if still.format is StillFormat.V8:
        raise VideoEncryptedPictureError(f"the {what} {VIDEO_ENCRYPTED_REASON}")
    raise UnsupportedError(f"the {what} is not a JPEG ({still.format})")


def _station_modes(
    dump: ParamDump, values: Mapping[int, str | None], cloud: Mapping[int, str]
) -> tuple[GuardMode | int | None, GuardMode | int | None]:
    """The station's selected and effective guard mode (1224, 1151).

    The held parameters' (a dump, a report, an applied arm), else the cloud copy's
    (``cloud``) where they lack the mode or hold this library's own value of it that the
    cloud changed after (``values``, :attr:`StationState.setting_params`, then holds the
    cloud's). The effective mode defaults to the selected one, except Schedule, which is
    never in force itself: without 1151 its effective mode is unknown (None).
    """
    if values.get(GUARD_MODE_PARAM) != dump.station.get(GUARD_MODE_PARAM):
        dump = ParamDump()
        dump.devices[STATION_CHANNEL] = {
            pid: cloud[pid] for pid in (GUARD_MODE_PARAM, ACTIVE_MODE_PARAM) if pid in cloud
        }
    mode, active = dump.guard_mode, dump.active_mode
    if active is None and mode != GuardMode.SCHEDULE:
        active = mode
    return mode, active


def _int_or_none(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _percent_or_none(value: str | None) -> int | None:
    number = _int_or_none(value)
    return number if number is not None and 0 <= number <= 100 else None


def _count_or_none(value: str | None) -> int | None:
    number = _int_or_none(value)
    return number if number is not None and number >= 0 else None


def _flag_or_none(value: str | None) -> bool | None:
    number = _int_or_none(value)
    return None if number not in (0, 1) else number == 1


def _text_or_none(value: object) -> str | None:
    text = str(value).strip() if value is not None else ""
    return text or None


def _ip_or_none(value: str | None) -> str | None:
    try:
        address = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return None
    return None if address.is_unspecified else str(address)


def _read(
    settings: Mapping[str, Setting],
    key: str,
    params: Mapping[int, str | None],
    stored: Mapping[int, str] | None = None,
) -> Value | None:
    """The public value of setting ``key`` in one block's ``params``: None when the
    block does not report it or the setting is not readable; ``UnsupportedError`` for a
    key the device does not have. A per-mode setting the block lacks reads ``stored``
    (:attr:`SubDeviceState.stored_mode_params`)."""
    setting = settings.get(key)
    if setting is None:
        raise UnsupportedError(f"unknown setting {key!r} for this device")
    if setting.read_param is None:
        return None
    raw = params.get(setting.read_param)
    if setting._mode_table is not None:
        if raw is None and stored is not None:
            raw = stored.get(setting.read_param)
        return report_value(raw) if setting._mode_table.flags is None else action_mask(raw)
    value = setting.decode(raw, params)
    if value is None and raw is not None and not raw.lstrip("-").isdigit():
        quality = report_value(raw, params.get(VIEW_MODE_PARAM))
        if quality is not None:
            # A multi-view camera reports base64 JSON with one quality per view; the
            # app caches the current view's quality as base64 of its digits.
            value = setting.decode(base64.b64encode(str(quality).encode()).decode())
    return value


def _epoch_ms_or_none(value: str | None) -> int | None:
    number = _int_or_none(value)
    low, high = EPOCH_MS_RANGE
    return number if number is not None and low <= number < high else None


@dataclass(frozen=True, slots=True, kw_only=True)
class SubDeviceState:
    """A paired camera or sensor as reported in the station's parameter dump.

    The dump carries no device type: ``kind`` comes from the serial's catalogued
    model, else from marker parameters on the block (``None`` when neither says).

    ``online`` is the one field that says whether the device is still reporting:
    every other value here is the station's last-known copy, which it keeps serving
    long after the device stops answering (a sensor offline for months still reports
    its last battery and signal).
    """

    channel: int
    serial: str | None
    serial_source: SerialSource | None = None
    """Where ``serial`` came from: ``"cloud"`` (the device list's channel). None with no
    serial: a channel the cloud list lacks (a device paired since it was fetched) or one
    two cloud devices claim."""
    kind: DeviceKind | None = None
    name: str | None
    battery: int | None
    """Battery level in %, from the parameters the model's settings file names (1101
    when it names none; 6001 first for a lock without a camera that is its own station,
    see :func:`~..devices.model_settings.battery_level`); None
    when the block reports none of them or a value the model reads as no level, and for
    a model whose settings, bundled or listed, declare no level
    (:meth:`Station.has_battery` False: a siren, a keypad, a mains-powered camera,
    or a device whose battery parameter represents voltage rather than a level)."""
    wifi_rssi: int | None = None
    """Wi-Fi signal in dBm (param 1142), reported by cameras."""
    sub1g_rssi: int | None = None
    """Sub-1 GHz signal in dBm (param 1141), the motion sensor's only signal; None
    when a Wi-Fi value is present and this one is 0 (not applicable)."""
    firmware: str | None
    """The firmware the device runs: for the device that sent the dump (a standalone device
    on its own channel) the dump's ``main_sw_version``; else the station's report for the
    device (param 7013); else the device's cloud record (``main_sw_version``), the only
    source for devices whose block has no 7013 (a motion sensor). None when none of them
    names one. The eufy app shows the dump's field, else the cloud record; the station's
    report comes before the record here because the cached record goes stale between
    device-list refreshes."""
    pir_event_ms: int | None = None
    """Param 1605 in epoch ms, which the app names ``MOTION_SENSOR_PIR_EVT``: read
    as the time of the last PIR event (declared; reported to advance on motion on
    a T8910 behind a HomeBase 2). It is not a last-seen time.
    None when absent or outside :data:`EPOCH_MS_RANGE`."""
    online: bool | None = None
    """Whether the station still reaches this device (param 1131). None when the
    block omits it, which is never a default: no answer is not the same as offline.

    The station keeps serving a departed device's last block, so this is the only
    field that separates "reporting" from "remembered" — the rest stay frozen at
    their last values. The station's own reachability is not part of it: a state
    exists because a dump arrived, and a closed session is signalled by
    :class:`~..events.ConnectionChanged`.

    A lock that is its own station reached on demand follows
    :meth:`EufySecurity.device_online` instead, ``offline_code`` included."""
    offline_code: int | None = None
    """The raw 1131 value when it is above 1 — an offline reason the app shows but
    whose codes it never names, so it is passed through unmapped. None when the
    device is online, plainly offline (0), or silent about it."""
    battery_temperature: int | None = None
    """Battery temperature (param 1138, °C by its range; the handlers give no unit)."""
    working_days: int | None = None
    """Days since the battery was last charged by USB (param 1191; the app's power
    manager "Working Days")."""
    detected_events: int | None = None
    """Events detected over the same period (param 1192, app "Detected Events")."""
    recorded_events: int | None = None
    """Events recorded over the same period (param 1193, app "Recordings")."""
    power_source: int | None = None
    """The raw charging-source code (param 2111): 0 or 2 not charging, 1 USB, 3 AC,
    4 built-in solar, 5 USB and built-in solar, 6/8 external solar panel, 7/12
    external and built-in solar (the thing descriptions; the code set varies by model),
    20 a connected panel (handler ``is_connected_solar_panel``)."""
    solar_intensity: int | None = None
    """Raw solar input (param 1309); 0 with no light or no panel. Its scale is model
    specific: some models' thing descriptions band it 0-20/20-40/40-85/85-100."""
    siren_actions: Mapping[GuardMode, int] = field(default_factory=dict)
    """The raw per-mode siren action (params 1509-1513, a bitmask of sirens), by mode;
    only the modes the block reports."""
    low_battery: bool | None = None
    """A sensor's or siren's low-battery flag (param 1601, handler ``sensor_is_low_power``)."""
    battery_voltage: float | None = None
    """Battery voltage in V, for a model with a recorded conversion of its raw battery
    value (:meth:`Station.battery_voltage_support`, graded *reported*: T8970 and T8910
    param 1101); None without a recorded conversion or param, or a raw value outside
    the conversion's window (:mod:`~..devices.battery_voltage`)."""
    battery_voltage_raw: int | None = None
    """The raw value :attr:`battery_voltage` is read from, also when it lies outside the
    window; None where :attr:`battery_voltage` has no conversion or the value is no
    unsigned integer."""
    upgrading: bool | None = None
    """Whether a firmware update is being installed (param 1134, the flag the eufy app's
    device card shows as upgrading); None when the block omits it."""
    pir_sensitivity_raw: int | None = None
    """Raw PIR sensitivity (1609). Use the model setting for its public level;
    T8910 maps raw 80, 53, 37, 18 and 8 to app levels 1 through 5."""
    params: Mapping[int, str | None] = field(repr=False)
    stored_mode_params: Mapping[int, str] = field(default_factory=dict, repr=False)
    """The per-mode action and delay values a pro-alarm station's stored mode tables
    (61300-61309) give this device, by param id, for the modes no block of the dump
    reports (:func:`~..station_config.stored_device_params`); the per-mode settings read
    them where :attr:`params` lacks the param."""
    settings: Mapping[str, Setting] = field(default_factory=dict, repr=False, compare=False)
    """This device's settings by key (:meth:`Station.settings_for`), resolved when the
    state is built."""

    @property
    def rssi(self) -> int | None:
        """The device's signal in dBm: Wi-Fi when reported, else sub-1 GHz."""
        return self.wifi_rssi if self.wifi_rssi is not None else self.sub1g_rssi

    @property
    def charging(self) -> bool | None:
        """Whether the battery is charging from any source (the handlers'
        ``charging_status``: every :attr:`power_source` but 0 and 2); None unreported."""
        if self.power_source is None:
            return None
        return self.power_source not in NOT_CHARGING_SOURCES

    @property
    def solar_charging(self) -> bool | None:
        """Whether :attr:`power_source` names a solar source (built-in or external
        panel, alone or with USB); None unreported."""
        if self.power_source is None:
            return None
        return self.power_source in SOLAR_SOURCES

    def pir_quiet_for(self, *, now_ms: int, max_age_s: float) -> bool:
        """Whether the last PIR event is older than ``max_age_s`` (opt-in, no default).

        False when there is no PIR event time. Graded *declared*: it rests on the app's
        name for param 1605, and is NOT an availability rule — a healthy sensor in a
        quiet spot has no recent PIR event.
        """
        if max_age_s < 0:
            raise ValueError("max_age_s must not be negative")
        if self.pir_event_ms is None:
            return False
        return now_ms - self.pir_event_ms > max_age_s * 1000

    def setting(self, key: str) -> Value | None:
        """The public value of setting ``key`` on this device's block (the setting's
        read codec); None when the block does not report it or the setting is not
        readable, never a default. Raises ``UnsupportedError`` for a key this device
        does not have (:attr:`settings`).
        """
        return _read(self.settings, key, self.params, self.stored_mode_params)


#: A station's own firmware-update flag: a hub's, then a standalone device's.
UPGRADE_PARAMS: Final = (PARAM_HUB_UPGRADE, PARAM_DEV_UPGRADE)

#: Parameters the library reads into :class:`StationState` itself rather than through
#: a setting, per scope. Coverage reports subtract them, so an "unread"
#: parameter means one nothing in the library reads at all.
STATE_PARAMS: Final[Mapping[Scope, frozenset[int]]] = {
    Scope.STATION: frozenset(
        {
            GUARD_MODE_PARAM,
            ACTIVE_MODE_PARAM,
            PARAM_LAN_IP,
            PARAM_EMMC_USED_PERCENT,
            PARAM_HUB_NAME,
            PARAM_STORAGE_STATUS,
            PARAM_SD_INFO,
            *UPGRADE_PARAMS,
            *SUBSYSTEM_FIRMWARE_PARAMS,
        }
    ),
    Scope.SUB_DEVICE: frozenset(
        {
            PARAM_BATTERY,
            PARAM_DEV_STATUS,
            PARAM_SUB1G_RSSI,
            PARAM_WIFI_RSSI,
            PARAM_DEVICE_NAME,
            PARAM_PIR_EVENT_MS,
            PARAM_FIRMWARE,
            PARAM_BATTERY_TEMPERATURE,
            PARAM_WORKING_DAYS,
            PARAM_DETECTED_EVENTS,
            PARAM_RECORDED_EVENTS,
            PARAM_POWER_SOURCE,
            PARAM_SOLAR_INTENSITY,
            *SIREN_ACTION_PARAMS.values(),
            PARAM_SENSOR_LOW_BATTERY,
            PARAM_SENSOR_PIR_SENSITIVITY,
            PARAM_DEV_UPGRADE,
        }
    ),
}


@dataclass(frozen=True, slots=True, kw_only=True)
class SettingsCoverage:
    """What one block of a dump and the device's model settings say about each other.

    The model settings decide which entities a consumer offers, and they are keyed on
    the model, not on the unit at hand — so they can claim a setting this unit
    never reports. This compares the two for a single dump and names the difference
    in both directions.

    Read it as a maintenance lead, never as a capability statement. Three measured
    reasons a row here does not mean what it looks like:

    * **A parameter can exist and not be served.** The station's own block does not
      carry 1158 ``ARM_DELAY_AWAY``, although the cloud's snapshot of the same
      station has a value for it. So ``unreported`` can mean
      "this query does not return it", not "the device lacks it".
    * **Presence does not mean ownership.** The hub mirrors its alarm policy onto
      every channel: the motion sensor reports all ten ``ALARM_DELAY_*`` and
      ``LEAVING_DELAY_*`` parameters, which are the hub's to manage, not a
      capability of a PIR sensor.
    * **A block is only what the station said this time.** An offline device may
      report a short block, so ``unreported`` is a question to ask of a device known
      to be ``online``, not a verdict on its own.
    """

    channel: int
    serial: str | None
    kind: DeviceKind | None
    online: bool | None = None
    """The block's :attr:`SubDeviceState.online`; None for the station, whose
    reachability the dump itself proves."""
    has_settings: bool
    """Whether the device's model has a settings file. False means the library claims
    nothing, so ``reported`` and ``unreported`` are both empty and every parameter
    lands in ``unread``."""
    reported: tuple[str, ...]
    """Readable settings whose parameter the block carries."""
    unreported: tuple[str, ...]
    """Readable settings the block does not carry — the model claims more than this
    device showed."""
    unread: tuple[int, ...]
    """Parameters the block carries that no setting reads and :data:`STATE_PARAMS`
    does not name — what the library ignores entirely."""

    @property
    def complete(self) -> bool:
        """Whether every readable setting of the model was actually reported."""
        return not self.unreported


@dataclass(frozen=True, slots=True, kw_only=True)
class StationState:
    """One consistent snapshot of a station, taken from a single parameter dump."""

    serial: str
    product_code: str | None = None
    """The station's product code (``T8030``); None when neither the cloud nor the serial
    names it."""
    guard_mode: GuardMode | int | None
    """The selected guard mode (param 1224): :attr:`GuardMode.SCHEDULE` while a schedule
    runs."""
    active_mode: GuardMode | int | None = None
    """The effective guard mode, the one in force (param 1151; ``guard_mode`` when the
    dump lacks it): a schedule slot's mode while Schedule is selected."""
    adds_off_mode: bool = False
    """Whether the eufy app adds the Off mode to this station's mode list
    (:func:`~..devices.station_config_support.adds_off_mode`): the station has a keypad."""
    firmware: str | None
    devices: Mapping[int, SubDeviceState]
    params: Mapping[int, str | None] = field(repr=False)
    name: str | None = None
    """The hub name (param 1216), else the cloud name."""
    lan_ip: str | None = None
    """The station's LAN address (param 1176), only when it parses as an IP literal."""
    sec_firmware: str | None = None
    """The secondary firmware (dump ``sec_sw_version``, else the cloud's)."""
    emmc_used_percent: int | None = None
    """Internal eMMC storage used, 0-100 (param 1190; 0 is a real value)."""
    storage_status: int | None = None
    """The raw storage status code (param 1135, ``GET_TFCARD_STATUS``)."""
    storage_groups: SdStatusGroups | None = field(default=None, repr=False)
    """How the station's model groups :attr:`storage_status`
    (:func:`~..devices.model_settings.sd_status_groups`, loaded by
    :meth:`Station.async_load_settings`); None: the library's table
    (:func:`~..p2p.storage_info.sd_status_group`). Part of equality: :attr:`storage_ok`
    reads it."""
    upgrading: bool | None = None
    """Whether the station is installing a firmware update: the first of
    :data:`UPGRADE_PARAMS` it reports (P2P dump, else the cloud's copy), the flag the eufy
    app's device card shows as upgrading; None when neither carries one."""
    sd_info: int | None = None
    """Param 1102 (``SDINFO``) as an integer. No vendor code decodes it; use
    :meth:`Station.async_get_storage` for disk figures."""
    subsystem_firmware: Mapping[int, str] = field(default_factory=dict)
    """The station's subsystem version strings by param id (5006-5012), as reported;
    no vendor code names the subsystems."""
    settings: Mapping[str, Setting] = field(default_factory=dict, repr=False, compare=False)
    """The station's own settings by key (:meth:`Station.settings_for`)."""
    settings_by_serial: Mapping[str, Mapping[str, Setting]] = field(
        default_factory=dict, repr=False, compare=False
    )
    """Every known device's settings (the station's own serial and each
    :attr:`Station.devices` serial), whether or not this dump has its block, so a key of
    an absent device reads ``None`` rather than raising."""
    settings_by_channel: Mapping[int, Mapping[str, Setting]] = field(
        default_factory=dict, repr=False, compare=False
    )
    """The same settings by the channel the cloud lists each device on."""
    serials_by_channel: Mapping[int, str] = field(default_factory=dict, repr=False)
    """The cloud serial on each channel the cloud lists a device on, whether or not this
    dump has the device's block (an offline battery camera, a sensor); a channel that two
    devices claim is absent, and so is :data:`~..models.STATION_CHANNEL`."""
    setting_params: Mapping[int, str | None] = field(default_factory=dict, repr=False)
    """The station's own parameters as its settings read them: :attr:`params`, and the
    cloud's copy (the device list's ``params``, the ``time_zone`` field for the time-zone
    setting) for every id :attr:`params` lacks. A value :attr:`params` holds only from
    this library's own write yields to a cloud value that changed after the write."""
    param_sources: Mapping[int, ValueSource] = field(default_factory=dict, repr=False)
    """Where each value of :attr:`setting_params` came from (P2P, NOTIFY or CLOUD)."""
    unreported_mode_params: frozenset[int] = field(
        default_factory=frozenset, repr=False, compare=False
    )
    """The per-mode action and delay parameters of a camera that is its own station
    (:data:`~..p2p.mode_actions.MODE_TABLE_PARAMS`) that :attr:`setting_params` has only from
    the cloud's copy or from this library's own write: the camera reports none of them. Empty
    for a hub, and for a camera reached on demand, whose state is the cloud's snapshot."""

    @property
    def cloud_param_ids(self) -> tuple[int, ...]:
        """The ids of :attr:`setting_params` taken from the cloud, sorted; ids only, for
        diagnostics (values can be private: mode names, schedules)."""
        return tuple(sorted(p for p, s in self.param_sources.items() if s is ValueSource.CLOUD))

    @property
    def storage_ok(self) -> bool | None:
        """Whether :attr:`storage_status` falls in the group the eufy app shows as normal,
        grouped by :attr:`storage_groups` (the station model's handler table), else by the
        library's table (0, 25 and 30); None unreported."""
        if self.storage_status is None:
            return None
        if self.storage_groups is None:
            group = sd_status_group(self.storage_status)
        else:
            group = self.storage_groups.group(self.storage_status)
        return MEDIUM_STATE_BY_GROUP.get(group) is MediumState.NORMAL

    def coverage(self) -> tuple[SettingsCoverage, ...]:
        """How this dump lines up with the model settings, station first, then each channel.

        The settings are keyed on the model, so they can claim a value a given unit
        never reports; this says where that happened, and which parameters the device
        reports that the library reads nowhere. It is a maintenance view, not a rule
        for building entities: a consumer that dropped an entity whenever a block
        omitted its parameter would make entities come and go with the dump.
        """
        station = SettingsCoverage(
            channel=STATION_CHANNEL,
            serial=self.serial,
            kind=None,
            **_coverage_of(Scope.STATION, self.params, self.settings),
        )
        return (
            station,
            *(
                SettingsCoverage(
                    channel=channel,
                    serial=d.serial,
                    kind=d.kind,
                    online=d.online,
                    **_coverage_of(Scope.SUB_DEVICE, d.params, d.settings),
                )
                for channel, d in sorted(self.devices.items())
            ),
        )

    def setting(
        self, key: str, *, device_sn: str | None = None, channel: int | None = None
    ) -> Value | None:
        """The public value of setting ``key``: the station's own (no target, its own
        serial, or channel 255) or a paired device's, by its cloud serial or its channel.

        A station setting reads the P2P dump, then the cloud's copy, then the setting's
        ``default`` (the value the eufy app shows when neither carries the parameter; a
        read-only status the device alone reports gets none); :meth:`setting_source` says
        which. A paired device's reads its dump block only.
        None when no source gives a value (a parameter carried in a form the setting
        cannot place gets no default), or the setting is not readable. Raises
        ``UnsupportedError`` for a key the addressed device does not have (an unknown
        device has none), and ``ValueError`` when both targets are given.
        """
        return self._sourced(key, device_sn, channel)[0]

    def setting_source(
        self, key: str, *, device_sn: str | None = None, channel: int | None = None
    ) -> ValueSource | None:
        """Where :meth:`setting` of the same arguments takes its value from; None when it
        is None. A paired device's value is always :attr:`ValueSource.P2P`. Raises as
        :meth:`setting`."""
        return self._sourced(key, device_sn, channel)[1]

    def _sourced(
        self, key: str, device_sn: str | None, channel: int | None
    ) -> tuple[Value | None, ValueSource | None]:
        if device_sn is not None and channel is not None:
            raise ValueError("pass at most one of device_sn or channel")
        if device_sn == self.serial or (device_sn is None and channel in (None, STATION_CHANNEL)):
            return self._station_setting(key)
        value = self._device_setting(key, device_sn, channel)
        return value, None if value is None else ValueSource.P2P

    def _station_setting(self, key: str) -> tuple[Value | None, ValueSource | None]:
        setting = self.settings.get(key)
        if setting is None:
            raise UnsupportedError(f"unknown setting {key!r} for this device")
        param = setting.read_param
        if param is None:
            return None, None
        if param in self.setting_params:
            value = _read(self.settings, key, self.setting_params)
            source = self.param_sources.get(param, ValueSource.P2P)
            return value, None if value is None else source
        if setting.default is None or setting._no_default:
            return None, None
        return setting.default, ValueSource.APP_DEFAULT

    def _device_setting(self, key: str, device_sn: str | None, channel: int | None) -> Value | None:
        if device_sn is not None:
            device = next((d for d in self.devices.values() if d.serial == device_sn), None)
            settings = self.settings_by_serial.get(device_sn, {})
        else:
            device = self.devices.get(cast(int, channel))
            settings = self.settings_by_channel.get(cast(int, channel), {})
        if device is not None:
            return device.setting(key)
        return _read(settings, key, {})


def _coverage_of(
    scope: Scope, params: Mapping[int, str | None], settings: Mapping[str, Setting]
) -> dict[str, Any]:
    """The :class:`SettingsCoverage` fields one block and its device's settings give."""
    reported: list[str] = []
    unreported: list[str] = []
    read_params: set[int] = set()
    for key, setting in settings.items():
        if setting.read_param is None:
            continue
        read_params.add(setting.read_param)
        (reported if setting.read_param in params else unreported).append(key)
    return {
        "has_settings": bool(settings),
        "reported": tuple(reported),
        "unreported": tuple(unreported),
        "unread": tuple(sorted(set(params) - read_params - STATE_PARAMS[scope])),
    }


@dataclass(frozen=True, slots=True, kw_only=True)
class RemoteStation:
    """A station included without local reach: its devices and cloud push events only.

    There is no P2P session, so no commands, settings, state dumps or media, and the
    guard mode is known only from a push after it changes. Its events arrive on
    ``EufySecurity.subscribe`` with its serial as ``station_sn``.
    """

    device: CloudDevice
    sub_devices: tuple[CloudDevice, ...] = ()

    @property
    def serial(self) -> str:
        return self.device.device_sn

    @property
    def name(self) -> str:
        return self.device.name


def device_channels(sub_devices: Sequence[CloudDevice]) -> frozenset[int]:
    """The station channels the given paired devices occupy."""
    return frozenset(d.channel for d in sub_devices if d.channel is not None)


def station_channels(device: CloudDevice, sub_devices: Sequence[CloudDevice]) -> frozenset[int]:
    """The channels a parameter read of ``device`` waits for: its paired devices', and a
    standalone station's own."""
    own = own_channel(device)
    return device_channels(sub_devices) | (frozenset() if own is None else {own})


def station_block_aliases(device: CloudDevice) -> dict[int, tuple[int, ...]]:
    """The session's ``block_aliases`` for ``device``: a standalone station's blocks go
    under 255 and its own channel (:func:`~..p2p.params.standalone_aliases`,
    :class:`~..p2p.params.OwnBlocks`)."""
    channel = own_channel(device)
    return {} if channel is None else standalone_aliases(device.device_type, channel)


def _still_time(path: str) -> str | None:
    """The station-local time a still's file name carries (``…/20260917112324_snapshot.jpg``),
    as ``YYYY-MM-DD HH:MM:SS`` like a history row's ``start_time``; None when it has none."""
    stamp = path.rsplit("/", 1)[-1][:14]
    if len(stamp) != 14 or not stamp.isdigit():
        return None
    return f"{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]} {stamp[8:10]}:{stamp[10:12]}:{stamp[12:14]}"


def _from_named_second(taken: str, name: object) -> str:
    """Seconds from the time ``name`` starts with (a push's session or clip) to ``taken``
    (:func:`_still_time`'s form), for the log; ``-`` when it names none."""
    named = _still_time(name) if isinstance(name, str) else None
    if named is None:
        return "-"
    try:
        gap = datetime.fromisoformat(taken) - datetime.fromisoformat(named)
    except ValueError:
        return "-"
    return f"{gap.total_seconds():+.0f}s"


def _image_start(text: str | None, offset: object, zone: tzinfo | None) -> datetime | None:
    """:func:`~..events.row_time` as an image's start: at a fixed UTC offset, since a time
    that keeps its zone compares by wall clock; None also for a time UTC cannot hold."""
    try:
        started = row_time(text, offset, zone)
        if started is None or (shift := started.utcoffset()) is None:
            return None
        return started.astimezone(timezone(shift))
    except (OverflowError, ValueError):
        return None


#: The longest root directory or file extension a media path's shape names.
_SHAPE_PART_MAX: Final = 12


def _shape_part(text: str) -> str | None:
    """``text`` when it is a letter then up to :data:`_SHAPE_PART_MAX` - 1 ASCII
    letters, digits or ``_`` (a firmware directory or extension, never a name or a
    stamp), else None."""
    plain = text.replace("_", "")
    if len(text) <= _SHAPE_PART_MAX and plain.isascii() and plain.isalnum():
        return text if text[0].isalpha() else None
    return None


#: The station roots under which a rejected path's layout is logged, masked.
_SHAPE_ROOTS: Final = (MEDIA_PATH_PREFIX, NATIVE_MEDIA_ROOT)
#: The most parts and characters a masked layout shows.
_LAYOUT_PARTS_MAX: Final = 8
_LAYOUT_LEN_MAX: Final = 120
_LAYOUT_TOKEN: Final = re.compile(r"([0-9]+)|([A-Za-z]+)|(.)", re.DOTALL)
#: The storage words a masked layout keeps (exact, case-sensitive letter runs).
_LAYOUT_WORDS: Final = (
    "media", "mmcblk", "sdcard", "hdd", "data", "Camera", "camera", "event", "events",
    "record", "records", "video", "snapshot", "snapshort", "snap", "thumb", "thumbs",
    "thumbnail", "pic", "pics", "image", "images", "face", "crop", "cache", "jpg", "dat",
    "zxvideo",
)  # fmt: skip


def _mask_token(token: re.Match[str]) -> str:
    """One run of a path part for :func:`_masked_layout`."""
    digits, letters, other = token.groups()
    if digits:
        return "N" * len(digits) if len(digits) <= 4 else f"N{{{len(digits)}}}"
    if letters:
        return letters if letters in _LAYOUT_WORDS else "a"
    return other if other in ("_", "-", ".") else "?"


def _masked_layout(root: str, rest: str) -> str:
    """``root`` and the layout of ``rest``: digit runs as ``N`` (``N{k}`` past four),
    letter runs kept only when they are one of :data:`_LAYOUT_WORDS`, every other
    letter run as ``a``, ``_ - .`` kept, anything else ``?``; at most
    :data:`_LAYOUT_PARTS_MAX` parts and :data:`_LAYOUT_LEN_MAX` characters. The result
    holds no letters but those words, ``a`` and ``N``, and no digits but run lengths, so
    no serial, stamp, id, name, label or e-mail address survives it."""
    parts = rest.split("/")
    masked = [
        "".join(_mask_token(t) for t in _LAYOUT_TOKEN.finditer(part))
        for part in parts[:_LAYOUT_PARTS_MAX]
    ]
    text = root + "/".join(masked) + ("/…" if len(parts) > _LAYOUT_PARTS_MAX else "")
    return text if len(text) <= _LAYOUT_LEN_MAX else text[:_LAYOUT_LEN_MAX] + "…"


def _path_shape(path: str) -> str:
    """A rejected media path's shape for a log line: under ``/zx/`` or ``/media/`` its
    masked layout (:func:`_masked_layout`), elsewhere its root directory and file
    extension only (``/sdcard/….jpg``, ``/… no extension``)."""
    for root in _SHAPE_ROOTS:
        if path.startswith(root):
            return _masked_layout(root, path.removeprefix(root))
    head, _, rest = path.removeprefix("/").partition("/")
    root_dir = _shape_part(head) if path.startswith("/") and rest else None
    name = path.rsplit("/", 1)[-1]
    ext = _shape_part(name.rpartition(".")[2]) if "." in name else None
    start = f"/{root_dir}/…" if root_dir else ("/…" if path.startswith("/") else "relative …")
    return f"{start}.{ext}" if ext else f"{start} no extension"


def _tally(counts: Counter[str]) -> str:
    """``counts`` as ``key n, key n`` (most first), or ``none``."""
    return ", ".join(f"{key} {n}" for key, n in counts.most_common()) or "none"


@dataclass(slots=True)
class _HistoryScan:
    """What a camera-image lookup read from the history, for the log line and the
    error when no row of the camera carries the media: counts, redacted serials,
    device types, field names and path shapes, nothing that identifies a record."""

    device_sn: str
    path_field: Literal["thumb_path", "storage_path"]
    read: int = 0
    camera: int = 0
    devices: Counter[str] = field(default_factory=Counter)
    device_types: Counter[str] = field(default_factory=Counter)
    skipped: Counter[str] = field(default_factory=Counter)
    shapes: Counter[str] = field(default_factory=Counter)
    camera_fields: set[str] = field(default_factory=set)
    other_fields: set[str] = field(default_factory=set)

    def usable(self, row: HistoryRecord) -> bool:
        """Whether ``row`` is the camera's and carries the media; counts it either way."""
        self.read += 1
        self.devices[redact_serial(row.device_sn) if row.device_sn else "none"] += 1
        kind = coerce_int(row.raw.get("device_type"))
        self.device_types["none" if kind is None else str(kind)] += 1
        carried = {key for key, value in row.raw.items() if value not in (None, "")}
        if row.device_sn != self.device_sn:
            self.other_fields |= carried
            self.skipped["no device" if row.device_sn is None else "other device"] += 1
            return False
        self.camera += 1
        self.camera_fields |= carried
        path = getattr(row, self.path_field)
        if (
            is_station_recording_path(path)
            if self.path_field == "storage_path"
            else is_station_still_path(path)
        ):
            return True
        if path is None:
            self.skipped[f"no {self.path_field}"] += 1
        else:
            self.skipped[f"{self.path_field} of another shape"] += 1
            self.shapes[_path_shape(path)] += 1
        return False

    def brief(self) -> str:
        """The counts for an error message."""
        own = {k: n for k, n in self.skipped.items() if k not in ("no device", "other device")}
        text = f"{self.read} record(s) read, {self.camera} of the camera"
        return f"{text}: {_tally(Counter(own))}" if own else text

    def summary(self) -> str:
        """The counts, devices, device types, path shapes and fields for a log line."""
        return (
            f"{self.read} record(s) read, {self.camera} of the camera; "
            f"devices {_tally(self.devices)}; device types {_tally(self.device_types)}; "
            f"skipped {_tally(self.skipped)}; {self.path_field} shapes {_tally(self.shapes)}; "
            f"fields of the camera's records {', '.join(sorted(self.camera_fields)) or 'none'}; "
            f"of other records {', '.join(sorted(self.other_fields)) or 'none'}"
        )


async def _fresh_keyframe(stream: MediaStream) -> bytes:
    """The data of :func:`_fresh_keyframe_frame`."""
    return (await _fresh_keyframe_frame(stream)).data


class _ViewOpen:
    """A live view opening on a WebRTC live call, from its ask to the end of its open. Made in
    the task that asks."""

    def __init__(self) -> None:
        self.done = asyncio.Event()
        self.hold: LiveHold | None = None
        """The station's one live call, once the open took it."""
        self._task = asyncio.current_task()
        self._cancels = self._task.cancelling() if self._task is not None else 0

    @property
    def ending(self) -> bool:
        """Whether the open was cancelled or failed, and only its teardown still runs."""
        if self._task is not None and self._task.cancelling() > self._cancels:
            return True
        return self.hold is not None and self.hold.ending


async def _within[T](
    deadline: float, step: Awaitable[T], late: Callable[[], DeviceTimeoutError]
) -> T:
    """``step``'s result; cancelled at ``deadline`` (the loop's clock), which raises
    ``late()``. Errors of ``step`` itself pass unchanged."""
    try:
        async with asyncio.timeout_at(deadline) as bound:
            return await step
    except TimeoutError:
        if bound.expired():
            raise late() from None
        raise


async def _fresh_keyframe_frame(stream: AsyncIterator[MediaFrame]) -> MediaFrame:
    """The stream's first keyframe, or the next one when it follows within
    :data:`FRESH_KEYFRAME_WINDOW` (the first was then a replayed, stale one)."""
    first: MediaFrame | None = None
    async for frame in stream:
        if frame.is_keyframe:
            first = frame
            break
    if first is None:
        raise DeviceTimeoutError("the stream ended before a keyframe arrived")
    try:
        async with asyncio.timeout(FRESH_KEYFRAME_WINDOW):
            async for frame in stream:
                if frame.is_keyframe:
                    return frame
    except (TimeoutError, EufySecurityError):
        pass  # no second keyframe in time, or the stream failed after the first: keep it
    return first


async def _held_size_keyframe(stream: MediaStream, settle: float, bound: float) -> MediaFrame:
    """The largest keyframe of a stream whose picture size has stopped changing.

    Starts from :func:`_fresh_keyframe_frame` (a replayed stale keyframe is skipped).
    A size change shows on a keyframe; the walk ends once the current size has held for
    ``settle`` seconds, ``bound`` seconds after the first keyframe, or when the stream
    ends or fails. It returns the keyframe that opened the latest run of the largest
    size seen: on a woken T8170 the last rung of its climb, not a replayed keyframe of
    the same size from its previous stream.
    """
    loop = asyncio.get_running_loop()
    best = await _fresh_keyframe_frame(stream)
    run_size = (best.width, best.height)
    run_since = loop.time()
    deadline = run_since + bound

    def area(frame: MediaFrame) -> int:
        return frame.width * frame.height

    try:
        async with asyncio.timeout_at(min(run_since + settle, deadline)) as scope:
            async for frame in stream:
                now = loop.time()
                if now - run_since >= settle:
                    break
                if not frame.is_keyframe or (frame.width, frame.height) == run_size:
                    continue
                run_size, run_since = (frame.width, frame.height), now
                if area(frame) >= area(best):
                    best = frame
                scope.reschedule(min(run_since + settle, deadline))
    except (TimeoutError, EufySecurityError):
        pass  # the size held (no frame since), the bound ran out, or the stream failed
    return best


def _without_parentless_only(settings: tuple[Setting, ...]) -> tuple[Setting, ...]:
    """``settings`` less those the eufy app offers only for a device without a parent
    (:data:`~..devices.model_settings.PARENTLESS_ONLY`)."""
    return tuple(s for s in settings if s.key not in PARENTLESS_ONLY)


@dataclass(frozen=True, slots=True)
class _CloudValue:
    """One value of the cloud's copy of a station parameter."""

    value: str
    updated_at: float | None
    """The cloud's ``update_time`` (epoch seconds), None when it gives none."""
    seen_at: float
    """When this library first saw the value as it stands (its own clock)."""

    def newer_than(self, written_at: float, *, whole_second: bool = False) -> bool:
        """Whether this value supersedes one this library wrote at ``written_at``: it
        changed on a refresh after the write, and the cloud does not date it before.
        ``whole_second`` takes the cloud's dates as the whole seconds they are: a value dated
        in the second of the write counts as newer, since :attr:`seen_at` already rules out
        one that was listed before the write."""
        dated_from = math.floor(written_at) if whole_second else written_at
        return self.seen_at > written_at and (
            self.updated_at is None or self.updated_at >= dated_from
        )


def _cloud_value(
    held: _CloudValue | None, value: str, updated_at: float | None, now: float
) -> _CloudValue:
    """``held`` when the cloud still reports it, else the value seen ``now``."""
    if held is not None and (held.value, held.updated_at) == (value, updated_at):
        return held
    return _CloudValue(value, updated_at, now)


class Station:
    """A HomeBase, or a device that is its own station, with its paired devices, reached over
    P2P or, with ``rtc``, over WebRTC."""

    def __init__(
        self,
        device: CloudDevice,
        session: StationSession,
        *,
        sub_devices: Sequence[CloudDevice] = (),
        cache: SessionCache | None = None,
        listed_settings: Callable[[str], Sequence[Setting]] | None = None,
        cloud_refresh: Callable[[], Awaitable[object]] | None = None,
        cloud_record: Callable[[], Awaitable[None]] | None = None,
        login_country: Callable[[], str | None] | None = None,
        lock_cloud: LockCloud | None = None,
        account_devices: Callable[[], Iterable[CloudDevice]] | None = None,
        rtc_live: RtcLiveOpener | StationLiveOpener | None = None,
        online_reading: Callable[[], OnlineReading | None] | None = None,
    ) -> None:
        """``listed_settings`` gives the read-only settings listed for a product code
        without a bundled file (the client's model scan); None lists nothing.
        ``cloud_refresh`` reads the cloud device list and applies it
        (:meth:`async_get_config` with ``refresh``); None reads no cloud.
        ``cloud_record`` does the same for a mode-table write that starts from the cloud's
        copy (:meth:`async_set_mode_actions`): it raises unless the cloud answered with this
        station's record just now; None refuses such a write.
        ``login_country`` gives the country the account logs in with (None: unknown).
        ``lock_cloud`` gives lock commands the account's user id, its display name (the
        sender they name) and the locks' public keys (the cloud client); None sends no lock
        command that needs them, and names the session's user as the sender.
        ``account_devices`` gives the account's listed devices, of every station, which a
        doorbell's MiniBase Chimes are found among (:meth:`chimes_for`); None searches the
        station's own records.
        ``rtc_live`` opens the WebRTC live call of a device the eufy app streams that way
        (:meth:`async_open_live`); None opens none.
        ``online_reading`` gives the online reading of a lock that is its own station reached
        on demand (``EufySecurity.device_online``), which its :attr:`SubDeviceState.online`
        follows; None reads the station's own report (param 1131), as every other device's.

        The session's :attr:`~..p2p.session.StationSession.command_channel` follows
        ``device`` (:func:`~.base.command_channel`), as on each :meth:`apply_cloud_device`.
        """
        self.device = device
        self.session = session
        session.command_channel = command_channel(device)
        self.sub_devices: tuple[CloudDevice, ...] = tuple(sub_devices)
        self._cache = cache
        self._listed_settings = listed_settings
        self._cloud_refresh = cloud_refresh
        self._cloud_record = cloud_record
        self._login_country = login_country
        self._account_list = account_devices
        self._rtc_live = rtc_live
        self._online_reading = online_reading
        self._log_name = redact_serial(device.device_sn)
        self._bus = EventBus()
        self._activity = StationActivity(self, self._bus.emit)
        self._ptz = StationPtz(self)
        self._quick_response = StationQuickResponse(self)
        self._chimes = StationChimes(self)
        self._throttle = LogThrottle()
        self._emitted_state: StationState | None = None
        self._configuration = StationConfiguration(self)
        self._settings_memo: dict[tuple[str, str], tuple[Setting, ...]] = {}
        """:meth:`settings_for` per ``(serial, product code)``."""
        self._sd_groups_memo: dict[str | None, SdStatusGroups | None] = {}
        """The model's ``SDINFO_EX`` grouping per product code (None: the library's table)."""
        self._cloud: dict[int, _CloudValue] = {}
        """The cloud list's copy of the station's own parameters (a station reached on
        demand files them in its session instead)."""
        self._listed_params: dict[int, _CloudValue] = {}
        """The same on every station, also one reached on demand: when this library first saw
        each value of the newest list."""
        self._cloud_time_zone: _CloudValue | None = None
        """The station entry's ``time_zone``."""
        self._event_still: tuple[str, float, str | None] | None = None
        """The still :meth:`_standalone_event_still` returned last: its path, and the offset
        and recording of the nearest event it was returned for."""
        self._lens_reads: dict[int, int] = {}
        """Per channel, the session's :attr:`~..p2p.session.StationSession.link_generation`
        a multi-camera open's parameter read counted for (:meth:`_read_lens_params`)."""
        self._lens_read_locks: dict[int, asyncio.Lock] = {}
        """Per channel, held while its parameter read runs, so concurrent opens share it."""
        self._open_views: dict[int, list[tuple[int, LiveStream, LensView]]] = {}
        """Per channel, the live views opened with a layout, in the order their opens were
        sent: (open order, stream, layout); a closed view's entry goes at the next record or
        read (:meth:`_open_lens_view`)."""
        self._open_order = itertools.count()
        """The order of each live open sent with a layout (:attr:`_open_views`)."""
        self._rtc_view_opens: dict[int, list[_ViewOpen]] = {}
        """Per channel, the live views opening on a WebRTC live call (:meth:`_rtc_view`)."""
        self._rtc_image_calls: dict[int, asyncio.Event] = {}
        """Per channel, the live call a live image opened for itself while it runs, set
        when it ends (:meth:`_rtc_live_image`)."""
        self._motion_sensor = StationMotionSensor(self)
        self._merge_locks: dict[tuple[int, int], asyncio.Lock] = {}
        """Per (channel, parameter), held by a setting write from its fresh read until
        its reply (:meth:`_merging`)."""
        self._alarms = StationAlarms(self)
        self._managed = ManagedAlarms(self, self._alarms)
        self._locks = StationLocks(self, self._bus)
        self._garage = StationGarage(self, self._bus)
        self._lock_control = StationLockControl(self, self._locks, cloud=lock_cloud)
        session.add_dump_listener(self._on_dump_complete)
        session.add_alarm_listener(self._alarms.on_alarm_frame)
        session.add_notify_listener(self._ptz.on_notify)
        session.add_notify_listener(self._garage.on_notify)
        session.add_notify_listener(self._lock_control.on_notify)
        session.add_channel_notify_listener(self._lock_control.on_status_notify)
        session.subscribe(self._on_session_event)
        self._history = StationHistory(self)

    # ── identity ─────────────────────────────────────────────────────────────

    @property
    def serial(self) -> str:
        return self.device.device_sn

    @property
    def name(self) -> str:
        return self.device.name

    @property
    def model(self) -> DeviceModel | None:
        return self.device.model

    @property
    def profile(self) -> DeviceProfile | None:
        return profile_for_serial(self.serial, self._product_code(self.serial))

    @property
    def lan_path(self) -> LanPath:
        """How this host reaches the station, for firewall and fixed-address advice.

        Read from the session at each call, so it follows the links: a link that needed
        a punch because the station's LAN reply was blocked adds
        :attr:`~.network.PathWarning.LAN_REPLY_BLOCKED`, a later LAN link removes it.
        """
        session = self.session
        return lan_path_for(
            self.device,
            search_host=session.search_host,
            local_port=session.local_port,
            learned_host=session.host,
            lan_reply_blocked=session.lan_reply_blocked,
        )

    @property
    def is_standalone(self) -> bool:
        """Whether this station is itself the device (a standalone camera), see
        :attr:`~..cloud.models.CloudDevice.is_standalone`. Its one parameter block is
        both :attr:`StationState.params` and ``StationState.devices[own channel]``,
        whose serial is the station's own."""
        return self.device.is_standalone

    @property
    def devices(self) -> tuple[CloudDevice, ...]:
        """Every device with a channel on this station, each with its own entities: the
        paired devices, and a standalone station itself (first) on its own channel.

        Build per-device entities (battery, signal, detections, camera) from this, not
        from :attr:`sub_devices`, which a standalone camera leaves empty. For a
        standalone station the device's serial is the station's own, so skip the
        entity keys the station view already has (firmware, model).
        """
        return (self.device, *self.sub_devices) if self.is_standalone else self.sub_devices

    def sub_device(self, device_sn: str) -> CloudDevice:
        for device in self.devices:
            if device.device_sn == device_sn:
                return device
        raise UnsupportedError(
            f"{redact_serial(device_sn)} is not paired to {self._log_name}", device_sn=device_sn
        )

    def settings_for(self, device_sn: str | None = None) -> tuple[Setting, ...]:
        """The settings of the station (``None``, or its own serial) or of a paired
        device: its model's settings and, for a paired device, the per-mode delays and
        actions of its kind (:func:`~..devices.model_settings.mode_table_settings`, section
        ``modes``), in :func:`~..devices.model_settings.sort_settings` order: by section,
        then the eufy app's page, group and order, then the name. A paired device's list
        leaves out the settings the eufy app offers only without a parent
        (:data:`~..devices.model_settings.PARENTLESS_ONLY`). A model the library has
        no settings file for lists the read-only settings of its cloud thing description
        when the client's model scan found one (``note`` "not in bundled data"), else
        ``()``.

        Sync and free of I/O once the model's file is loaded: :meth:`async_start`
        (:meth:`async_load_settings`) and :class:`~..client.EufySecurity` load every
        product code off the event loop. Raises ``UnsupportedError`` when ``device_sn``
        is not paired to this station.
        """
        serial = self.serial if device_sn in (None, self.serial) else device_sn
        if serial != self.serial:
            self.sub_device(serial)
        return self._settings_of(serial)

    def lights_for(self, device_sn: str | None = None) -> tuple[Light, ...]:
        """The lamps of the station (``None``, or its own serial) or of a paired device, in
        its context as :meth:`settings_for` resolves it (its own station, or behind this
        station's kind): one :class:`~..devices.lights.Light` per lamp the eufy app shows,
        with the settings it covers and their writability there. ``()`` for a device
        without a lamp or a settings file. Sync; raises ``UnsupportedError`` as
        :meth:`settings_for`.
        """
        settings = {setting.key: setting for setting in self.settings_for(device_sn)}
        serial = self.serial if device_sn in (None, self.serial) else device_sn
        code = self._product_code(serial)
        if code is None or not settings:
            return ()
        if serial == self.serial:
            return lights_from(settings, code, standalone=True)
        return lights_from(settings, code, self._connect_type_of(serial))

    def chimes_for(self, doorbell_sn: str) -> tuple[MiniBaseChime, ...]:
        """The MiniBase Chimes of the doorbell ``doorbell_sn`` (paired here, or the station
        itself), as the eufy app's MiniBase Chime screen lists them: one
        :class:`~..devices.chimes.MiniBaseChime` per chime the account owns, in serial order,
        with its switch, tone and volume from the doorbell's stored chime list (None before
        the doorbell reports it). ``()`` for a device without a chime list. Sync and free of
        I/O: call it again on :class:`~..events.StationStateChanged`, which follows every
        change of the list (a dump, a notify, a write). Raises ``UnsupportedError`` for a
        device not paired here.
        """
        return self._chimes.chimes_for(doorbell_sn)

    async def async_set_chime_tone(
        self, doorbell_sn: str, chime_sn: str, tone: int
    ) -> MiniBaseChime:
        """Set the ringtone of chime ``chime_sn`` on the doorbell ``doorbell_sn`` to
        ``tone`` (a key of :data:`~..devices.chimes.CHIME_TONES`); returns its descriptor.

        As the eufy app's chime screen: the doorbell's chime list is read fresh, the chime's
        entry takes the tone (and plays it when the chime is on), every other entry stays
        as stored and silent, stored chimes the doorbell no longer lists are kept, and the
        whole list goes out with the owner's id (1350 sub-command of the list's parameter).
        Writes to one doorbell's list run one after the other. Success is the doorbell's
        result, or, when it only takes the command, a read-back showing the chime's written
        switch, volume and tone; the station's state then holds the list. Raises ``ValueError`` for a tone outside the
        choices, ``UnsupportedError`` for a doorbell without a chime list, a chime it does not
        list or one written through its repeater (all before anything is sent), and
        :class:`~..exceptions.CurrentValueUnknownError` when the list cannot be read first
        (nothing sent), :class:`~..exceptions.CommandNotAppliedError` when the write does
        not show. Declared (eufy app), not tested on hardware.
        """
        return await self._chimes.async_set_tone(doorbell_sn, chime_sn, tone)

    async def async_set_chime_volume(
        self, doorbell_sn: str, chime_sn: str, volume: int
    ) -> MiniBaseChime:
        """Set chime ``chime_sn``'s volume (its descriptor's ``volume_min`` to
        ``volume_max``); otherwise as :meth:`async_set_chime_tone`."""
        return await self._chimes.async_set_volume(doorbell_sn, chime_sn, volume)

    async def async_set_chime_enabled(
        self, doorbell_sn: str, chime_sn: str, on: bool
    ) -> MiniBaseChime:
        """Switch chime ``chime_sn`` on or off for the doorbell's ring; otherwise as
        :meth:`async_set_chime_tone`. Switching on a chime past the doorbell model's limit
        of enabled chimes raises :class:`~..exceptions.ChimeLimitError` after the fresh read,
        before anything is written."""
        return await self._chimes.async_set_enabled(doorbell_sn, chime_sn, on)

    def _account_devices(self) -> Sequence[CloudDevice]:
        """The account's listed devices (``account_devices``), else the station's own."""
        if self._account_list is None:
            return (self.device, *self.sub_devices)
        return tuple(self._account_list())

    def has_setting(self, key: str, device_sn: str | None = None) -> bool | None:
        """Whether ``key`` is a setting of the station (``None``, or its own serial) or of
        the paired device ``device_sn`` in this release: in its :meth:`settings_for`
        list, with the per-mode settings of a paired device and without the settings the
        eufy app offers a paired device only without a parent.

        None when that list is empty, so unknown: a model without a settings file whose
        thing description the client's model scan has not listed (yet). Keep a stored
        entity then; on False, remove it (the release dropped or renamed the key).
        Sync; raises ``UnsupportedError`` as :meth:`settings_for`.
        """
        settings = self.settings_for(device_sn)
        if not settings:
            return None
        return any(setting.key == key for setting in settings)

    def setting_in_use(self, key: str, device_sn: str | None = None) -> bool | None:
        """Whether the eufy app uses setting ``key`` for the station (``None``, or its own
        serial) or the paired device ``device_sn``, of the members of its variant group
        (:attr:`~..devices.model_settings.Setting.variant_of`), decided as the app decides
        it (:func:`~..devices.variants.setting_in_use`).

        True for the member in use (a setting without variants is always in use), False
        for the others, None when the client cannot tell: the decision needs an input it
        lacks (the account's country, a parameter of the device before its first state or
        device list, or one the library cannot read). The inputs are the serials, the
        firmware of the device and of its station (a missing one compares as below every
        version, as in the app) and the device's parameters as last reported (P2P, then
        the cloud's copy), so the answer can change with a firmware update or a reported
        value. Offer the member in use and keep the others disabled. Sync; raises
        ``UnsupportedError`` as :meth:`settings_for` and for a key not in that list.
        """
        settings = {s.key: s for s in self.settings_for(device_sn)}
        if key not in settings:
            raise UnsupportedError(f"unknown setting {key!r} for this device")
        serial = self.serial if device_sn in (None, self.serial) else device_sn
        return setting_in_use(settings, key, self._condition_unit(serial))

    def _condition_unit(self, serial: str) -> ConditionUnit:
        """The paired device ``serial`` (this station's own serial: the station) as the
        thing-description conditions read it."""
        device = self.device if serial == self.serial else self.sub_device(serial)
        own = device is self.device
        parent = self.device if not own or device.station_sn in (None, serial) else None
        country = scope_country(device.region or "") or (
            self._login_country() if self._login_country is not None else None
        )
        return ConditionUnit(
            serial=serial,
            parent_serial=serial if own else self.serial,
            firmware=device.main_sw_version or "",
            parent_firmware=(parent.main_sw_version or "") if parent is not None else "",
            parent_listed=parent is not None,
            params=self._reported_params(device),
            country=country,
        )

    def _reported_params(self, device: CloudDevice) -> Mapping[int, str] | None:
        """``device``'s parameters as last reported: its P2P block over the cloud's copy;
        None when the client holds neither."""
        params = {p.param_id: p.value for p in device.cloud_params}
        state = self.state
        block: Mapping[int, str | None] | None = None
        if state is not None and device is self.device:
            block = state.setting_params
        elif state is not None and device.channel is not None:
            sub = state.devices.get(device.channel)
            block = None if sub is None else sub.params
        if block is None and not params:
            return None
        params.update({k: v for k, v in (block or {}).items() if v is not None})
        return params

    def _param_report(self, device: CloudDevice, param_id: int) -> ParamReport | None:
        """``device``'s value of ``param_id`` as last reported, where it came from and when:
        its P2P block (P2P or NOTIFY) over the cloud's copy (CLOUD); None when neither
        holds it."""
        state = self.state
        if state is not None and device is self.device:
            value = state.setting_params.get(param_id)
            if value is not None:
                source = state.param_sources.get(param_id, ValueSource.P2P)
                cloud = self._cloud.get(param_id)
                if source is ValueSource.CLOUD and cloud is not None:
                    return ParamReport(value, source, cloud.updated_at)
                return ParamReport(
                    value, source, self.session.param_time((STATION_CHANNEL, param_id))
                )
        elif state is not None and device.channel is not None:
            sub = state.devices.get(device.channel)
            value = None if sub is None else sub.params.get(param_id)
            if value is not None:
                key = (device.channel, param_id)
                origin = self.session.param_origins.get(key)
                return ParamReport(
                    value,
                    ValueSource.P2P if origin is None else origin.value_source,
                    self.session.param_time(key),
                )
        cloud_param = next((p for p in device.cloud_params if p.param_id == param_id), None)
        if cloud_param is None:
            return None
        return ParamReport(cloud_param.value, ValueSource.CLOUD, cloud_param.updated_at)

    def lock_state(self, device_sn: str) -> LockReading | None:
        """The lock state of ``device_sn`` (this station's own serial when it is a lock
        itself): its one merged reading of its lock-state parameter (a dump, a parameter
        notify, the device list's copy), cloud pushes about it and its own status reports
        (over this station or the MQTT broker), the newest report winning as
        :class:`~.locks.LockStates` describes. None for a device not graded
        :attr:`~..devices.capabilities.Capability.LOCK` or with nothing reported and no
        command taken yet. Each change emits :class:`~..events.LockStateChanged`. Sync; raises
        ``UnsupportedError`` when ``device_sn`` is not paired to this station.
        """
        self.sub_device(device_sn)
        return self._locks.reading(device_sn)

    def lock_control(self, device_sn: str) -> LockControl:
        """Whether this client can lock and unlock ``device_sn``, over which path, or why
        not (:class:`~..lock_commands.control.LockControl`): from the lock's command route,
        as the eufy app picks it. Sync; raises ``UnsupportedError`` when ``device_sn`` is not
        paired to this station."""
        return self._lock_control.control(device_sn)

    async def async_lock(self, device_sn: str, *, timeout: float | None = None) -> LockState:
        """Lock ``device_sn`` and return its state once the lock reports it locked.

        Sends the lock's P2P command form over this station's session and confirms by the
        lock's state, never by the station's or the lock's acknowledgement alone (see
        :class:`~.lock_control.StationLockControl`). It is sent whatever the lock's reading
        says, which can be old. A lock that already is locked confirms by its "already
        locked" answer or a state report; one that accepts and reports nothing is taken as
        locked after the whole state wait, on a connection that held, if its last report was
        locked, came in a push or on that connection and nothing puts it in doubt (never the
        device list's copy), and raises ``DeviceTimeoutError`` otherwise.
        The waits are the eufy app's: 20 s for the lock's answer, then 30 s for its state
        (the connect, public-key query and send before them have no bound of their own
        beyond the session's). ``timeout`` caps the whole call, those steps included, and
        each wait keeps its own default within it.

        Once the lock took the command it reads locking (unlocking) until a report ends the
        wait; a call that fails or is cancelled after that keeps it so until the lock's next
        report, at most ``LOCK_CONFIRM_TIMEOUT`` after the take.

        Raises before sending: ``UnsupportedError`` (no lock, no route, a route this library
        cannot send or one served over MQTT: use :meth:`EufySecurity.async_lock`),
        ``GuestAccessError`` (a guest account), ``DeviceBusyError`` (a command for this lock
        still waits). After: ``CommandRejectedError`` (the station or the lock refused it,
        with its code), ``LockNotMovedError`` (the lock reported a fault state),
        ``DeviceTimeoutError``.
        """
        return await self._lock_control.async_command(device_sn, LockAction.LOCK, timeout=timeout)

    async def async_unlock(self, device_sn: str, *, timeout: float | None = None) -> LockState:
        """Unlock ``device_sn``; as :meth:`async_lock`, confirmed by the unlocked state."""
        return await self._lock_control.async_command(device_sn, LockAction.UNLOCK, timeout=timeout)

    def note_lock_push(self, event: SecurityEvent) -> bool:
        """Take a cloud push about a lock of this station (its ``event_type``, as the eufy
        app sets its lock card from it); whether it set a state. The client calls it for
        every push it delivers."""
        return self._locks.on_push(event)

    def garage_doors(self, device_sn: str | None = None) -> tuple[GarageDoor, ...]:
        """The garage doors of the station (``None``, or its own serial) or of a paired
        device: one :class:`~..devices.garage.GarageDoor` per door its unit reports a
        motor or a sensor bound to, with its last reported state (opening or closing while
        a command of this client waits). ``()`` for a device not graded
        :attr:`~..devices.capabilities.Capability.GARAGE_DOOR` or reporting no binding
        yet. Sync; raises ``UnsupportedError`` when ``device_sn`` is not paired.
        """
        return self._garage.doors(self.sub_device(device_sn or self.serial))

    async def async_open_garage_door(
        self, device_sn: str, door: int, *, operate: bool = False, timeout: float | None = None
    ) -> GarageDoorState:
        """Open garage door ``door`` (1 or 2) of ``device_sn`` and wait until the door
        reports open; see :meth:`async_close_garage_door` (the wait, errors, a cancel)."""
        return await self._garage.async_move(
            device_sn, door, GarageAction.OPEN, operate=operate, timeout=timeout
        )

    async def async_close_garage_door(
        self, device_sn: str, door: int, *, operate: bool = False, timeout: float | None = None
    ) -> GarageDoorState:
        """Close garage door ``door`` (1 or 2) of ``device_sn`` and wait until the door
        reports closed.

        First reads the station's parameters, so the door's own state decides what is sent,
        not the cloud's copy or a report from before a lost notify. No command is sent when
        the read fails: an unanswered read, an unreachable station or a link lost meanwhile
        raises ``DoorStateReadError`` (a ``DeviceTimeoutError``), any other connect failure
        (a ``HandshakeError``, a cloud error of the key fetch) its own error. A camera whose
        answer lacks the door state keeps the last known one (the device list's copy only
        where it is dated after the camera's own last report), and a door a cancelled command
        still moves (below) is not read.

        Sends the eufy app's door command (the model's ``garage`` command: a body with the
        door's ``type`` and the account's nickname) on the device's channel. It confirms
        by a state report, as the app does (the app ends its wait on any door report of
        the device; the library on a report of this door): the receipt only says the
        device took it, so the call waits for the door's next state notify (meanwhile the door reads
        closing, or opening, with a :class:`~..events.GarageDoorChanged`). That report
        ends the wait whatever it says, and the door reads the reported state at once: the
        asked state returns it, another state (the door did not get there, or reads
        unknown) raises ``DoorNotMovedError`` naming it. Another report of the asked state
        (a parameter dump or notify) also returns, and a report of the device's other door
        is shown while the wait goes on. No report within ``timeout`` seconds (default
        :data:`~.garage.GARAGE_CONFIRM_TIMEOUT`, the app's wait) raises a plain
        ``DeviceTimeoutError``, and so does a command the device did not answer. A door that reads the asked state returns it and no command
        is sent, unless a cancelled command still moves the door (below).

        A door whose state is unknown raises ``DoorStateUnknownError`` unless ``operate``
        is set: then the app's operate command is sent, which runs the motor whichever way
        it moves the door, and the call returns the next known state the door reports.

        Raises before the read: ``UnsupportedError`` for a device without garage
        doors or a door without a bound motor, ``ValueError`` for another door number,
        ``DeviceBusyError`` while another door command of this client waits on the device
        (to reverse a moving door, cancel the waiting call first). Cancelling sends nothing:
        once the device took the open or close, the door reads opening or closing until a
        report of that door or of a new state, at most
        :data:`~.garage.GARAGE_CONFIRM_TIMEOUT` after the take (then its last report again,
        with a :class:`~..events.GarageDoorChanged`), and meanwhile the next open or close
        of that door is sent even where the last report is the asked state. The device took
        the command once the library processed its receipt: cancelled before that (or in
        the same instant as the receipt arrives), the door reads its last reported state. A refused
        command raises as :meth:`~..p2p.session.StationSession.async_run_recipe` does
        (``CommandRejectedError`` and its subclasses).
        """
        return await self._garage.async_move(
            device_sn, door, GarageAction.CLOSE, operate=operate, timeout=timeout
        )

    def has_battery(self, device_sn: str | None = None) -> bool | None:
        """Whether the device ``device_sn`` (the station itself for ``None``) has a
        battery level, as the eufy app decides whether to show one **[declared]**, for
        every kind: True when its settings list (:meth:`settings_for`) declares
        :data:`~..devices.model_settings.BATTERY_PROPERTY`, False when the list is
        known and declares none (a mains-powered camera, a wired doorbell, a siren, a
        keypad, most stations), whose block may still report ``battery`` and
        ``charging`` figures the app hides (:attr:`SubDeviceState.battery` is None for
        such a model). A low-battery flag
        (:attr:`SubDeviceState.low_battery`) is separate.

        A parameter with a recorded voltage conversion is not a percentage
        reading, even where the model declares battery_value (T8910).

        None when the model has no settings list or the serial no catalogued model.
        Sync; raises ``UnsupportedError`` as :meth:`settings_for`.
        """
        serial = self.serial if device_sn in (None, self.serial) else device_sn

        def settings() -> Iterator[Setting]:
            # Lazy: an uncatalogued serial returns None before settings_for can raise.
            yield from self.settings_for(serial)

        return has_battery_level(serial, self._product_code(serial), settings())

    def battery_voltage_support(self, device_sn: str) -> Evidence:
        """How :attr:`SubDeviceState.battery_voltage` of ``device_sn`` is known: the
        recorded conversion's grade (*reported* for the T8970 siren and T8910 motion
        sensor, from contributor multimeter readings), else ``UNKNOWN`` with the
        reason (the field stays None), also for a device not paired here. Build a voltage
        sensor only where it is not ``UNKNOWN``. Sync, no I/O.
        """
        if not self._is_paired(device_sn):
            return Evidence(Support.UNKNOWN, _NOT_PAIRED)
        code = self._product_code(device_sn)
        scale = battery_voltage_scale(code)
        if scale is None:
            return Evidence(
                Support.UNKNOWN,
                f"no battery voltage conversion recorded for {code or 'this model'}",
            )
        return scale.evidence

    def _battery_reads(self, serial: str | None) -> tuple[BatteryRead, ...]:
        """The parameters the block of ``serial`` gives its battery level in
        (:func:`~..devices.model_settings.battery_reads`); none where the model's settings
        (bundled or listed) declare no :data:`~..devices.model_settings.BATTERY_PROPERTY`."""
        if serial is None:
            return battery_reads(None)
        if declares_battery(serial, self._settings_of(serial)) is False:
            return ()
        return battery_reads(
            self._product_code(serial), standalone=serial == self.serial and self.is_standalone
        )

    def _settings_of(self, serial: str) -> tuple[Setting, ...]:
        """:meth:`settings_for` of ``serial``, paired or not (a dump can name a device
        the cloud does not list)."""
        code = self._product_code(serial)
        if code is None:
            return ()
        paired = serial != self.serial
        memo = self._settings_memo.get((serial, code))
        if memo is None:
            # The handler's codecs follow the device's context: the station itself is
            # its own parent, a paired device sits behind this station's kind.
            if serial == self.serial:
                bundled = settings_of(code, standalone=True)
            else:
                bundled = settings_of(code, self._connect_type_of(serial))
            if not bundled and self._listed_settings is not None:
                # Not memoised: a listing can arrive after the first lookup.
                listed = tuple(self._listed_settings(code))
                return _without_parentless_only(listed) if paired else listed
            memo = tuple(bundled.values())
            if memo and paired:
                memo = _without_parentless_only(memo)
                model = model_for_serial(serial)
                memo += self._mode_table_settings(scope_for_kind(model.kind if model else None))
            memo = sort_settings(memo)
            self._settings_memo[(serial, code)] = memo
        return memo

    def _mode_table_settings(self, scope: Scope) -> tuple[Setting, ...]:
        """The per-mode actions and delays of a paired device of ``scope``: on a station
        model on record, only those whose feature (mode tables, mode delays) the eufy
        app offers there; on any other station all of them."""
        settings = mode_table_settings(scope)
        code = self._product_code(self.serial)
        if code is None or code.upper() not in station_config_models():
            return settings
        offered = {
            feature: self.config_support(feature).support is not Support.UNKNOWN
            for feature in (StationFeature.MODE_TABLES, StationFeature.MODE_DELAYS)
        }
        return tuple(
            s
            for s in settings
            if offered[
                StationFeature.MODE_TABLES
                if s.read_param is not None
                and MODE_TABLE_PARAMS[s.read_param][1] is ModeTableField.ACTION
                else StationFeature.MODE_DELAYS
            ]
        )

    def setting(
        self, key: str, *, device_sn: str | None = None, channel: int | None = None
    ) -> Setting:
        """Setting ``key`` of the station (no target, or channel 255), of the paired
        device ``device_sn``, or of the device the cloud lists on ``channel``.

        Raises ``UnsupportedError`` for a key the addressed device does not have or a
        device that is not paired here, and ``ValueError`` when both targets are given.
        """
        serial = self._write_context(device_sn, channel).device_sn
        found = next((s for s in self.settings_for(serial) if s.key == key), None)
        if found is None:
            raise UnsupportedError(f"unknown setting {key!r} for this device")
        return found

    async def async_load_settings(self) -> None:
        """Load the model data of the station and every paired device
        (:func:`~..devices.model_settings.load_device_data`), and the station model's storage
        status grouping, off the event loop, so :meth:`settings_for`, the state and the
        capability grades never read package data."""
        devices = [(d.product_code, d.device_sn) for d in (self.device, *self.sub_devices)]
        await asyncio.to_thread(load_device_data, devices)
        await self._sd_status_groups()

    def _product_code(self, serial: str) -> str | None:
        """``serial``'s product code (:attr:`~..cloud.models.CloudDevice.product_code`):
        the cloud's ``device_new_pn``, else the serial's rule or catalogued model."""
        device = next((d for d in (self.device, *self.sub_devices) if d.device_sn == serial), None)
        return product_code_of(None, serial) if device is None else device.product_code

    def _settings_by_key(self, serial: str) -> Mapping[str, Setting]:
        return {s.key: s for s in self._settings_of(serial)}

    def _write_context(self, device_sn: str | None, channel: int | None) -> WriteContext:
        """The device a setting of ``device_sn`` (or the device on ``channel``) addresses.

        The station itself (no target, its own serial, or channel 255) is a standalone
        context: a hub on 255, a standalone camera on its own channel. A paired device is
        a station child on its channel. Raises ``ValueError`` when both targets are given
        and ``UnsupportedError`` for a device that is not paired here.
        """
        if device_sn is not None and channel is not None:
            raise ValueError("pass at most one of device_sn or channel")
        serial: str | None = device_sn
        if serial is None and channel not in (None, STATION_CHANNEL):
            cloud = self._cloud_by_channel().get(channel)
            if cloud is None:
                raise UnsupportedError(f"no paired device on channel {channel}")
            serial = cloud.device_sn
        if serial is None or serial == self.serial:
            own = own_channel(self.device)
            return WriteContext(
                standalone=True,
                channel=STATION_CHANNEL if own is None else own,
                device_sn=self.serial,
                station_sn=self.serial,
            )
        return WriteContext(
            standalone=False,
            channel=self.channel_for(serial),
            device_sn=serial,
            station_sn=self.serial,
        )

    async def _async_write(
        self, setting: Setting, value: object, ctx: WriteContext
    ) -> CommandOutcome:
        """Render ``value`` for ``ctx``, send it on the codec's path and, once sent, merge
        the values the write sets into the session's parameters (the next dump wins)."""
        return await self._async_send_write(setting, setting.encode(value, ctx), ctx)

    async def _async_send_write(
        self, setting: Setting, wire: WireCommand, ctx: WriteContext
    ) -> CommandOutcome:
        """Send a rendered write (:meth:`_async_send_wire`), then merge the values it sets,
        filed under ``ctx.channel``."""
        outcome = await self._async_send_wire(setting, wire, ctx)
        self.session.apply_local_params(ctx.channel, dict(wire.updates))
        return outcome

    async def _async_send_wire(
        self, setting: Setting, wire: WireCommand, ctx: WriteContext
    ) -> CommandOutcome:
        """Send a rendered write on its path. A 1350 or 1700 write to the station itself
        goes to :meth:`_command_target`."""
        params = dict(wire.params) if wire.params is not None else {}
        target = self._command_target(ctx.device_sn, ctx.channel)
        match wire.path:
            case WritePath.ECB:
                await self.session.async_send_ecb_scalar(
                    wire.cmd, cast(int, wire.value), channel=ctx.channel
                )
                outcome = CommandOutcome.APPLIED
            case WritePath.RECIPE_1700:
                recipe = Recipe(
                    identifier=setting.key,
                    cmd=RecipeCommand.DOORBELL_PAYLOAD,
                    sub_cmd=wire.cmd,
                    params=params,
                )
                outcome = (await self.session.async_run_recipe(recipe, channel=target)).outcome
            case WritePath.SUB_1350:
                if wire.account_members:
                    with self.session.connecting_for(Purpose.COMMAND):
                        await self.session.async_connect()
                    params = body_with_account(wire, self.session.account_id)
                outcome = await self.session.async_send_command(
                    wire.cmd, channel=target, payload=params
                )
            case WritePath.STRING:
                await self.session.async_send_string_command(
                    wire.cmd, cast(str, wire.text), channel=ctx.channel, number=wire.number
                )
                outcome = CommandOutcome.APPLIED
            case WritePath.JSON_FRAME:
                header = (
                    ctx.channel
                    if wire.cmd in JSON_TEXT_CALLER_CHANNEL_CMDS
                    else STATION_HEADER_CHANNEL
                )
                written = await self.session.async_send_json_frame(
                    wire.cmd,
                    lambda account: json_frame_text(wire, account),
                    header_channel=header,
                )
                outcome = CommandOutcome.APPLIED if written else CommandOutcome.DELIVERED
        return outcome

    def channel_for(self, device_sn: str) -> int:
        """The station slot (``device_channel``) a paired device is addressed on (a
        standalone station's own serial: its own channel)."""
        if device_sn == self.serial and (own := own_channel(self.device)) is not None:
            return own
        channel = self.sub_device(device_sn).channel
        if channel is None:
            raise UnsupportedError(
                f"the cloud reports no channel for {redact_serial(device_sn)}", device_sn=device_sn
            )
        return channel

    def _command_target(self, device_sn: str, channel: int) -> int:
        """The channel a 1350 command or recipe to ``device_sn`` (addressed on ``channel``)
        is sent to: 255 for this station itself, which the session names by its
        :attr:`~..p2p.session.StationSession.command_channel` like its station-level
        queries; ``channel`` for a paired device."""
        return STATION_CHANNEL if device_sn == self.serial else channel

    # ── lifecycle and events ─────────────────────────────────────────────────

    def subscribe(self, callback: EventCallback) -> Unsubscribe:
        """The session's events plus this station's own (:class:`~..events.DevicesChanged`,
        :class:`~..events.StationStateChanged`, :class:`~..events.StationConfigChanged`,
        :class:`~..events.CameraBusyChanged`,
        :class:`~..events.PresetsChanged`, :class:`~..events.ZoomChanged`,
        :class:`~..events.DeviceAlarmChanged`, :class:`~..events.LockStateChanged`,
        :class:`~..events.GarageDoorChanged`,
        :class:`~..events.DetectedEventsCounted`, :class:`~..events.RecordedEventsCounted`,
        :class:`~..events.MotionActivity`);
        returns the unsubscribe callable."""
        unsubscribes = (self.session.subscribe(callback), self._bus.subscribe(callback))

        def unsubscribe() -> None:
            for unsub in unsubscribes:
                unsub()

        return unsubscribe

    def update_sub_devices(self, sub_devices: Sequence[CloudDevice]) -> DevicesChanged | None:
        """Replace the paired devices (a newer cloud list) and the channels reads wait for.

        Emits and returns :class:`~..events.DevicesChanged` when a serial was added,
        removed or moved to another channel, or a kept device's record lists another
        firmware; None (and no event) otherwise. Reads the lock and garage grades of the
        devices: load their model data first (:meth:`async_load_settings`, or
        :func:`~..devices.model_settings.load_device_data` in a worker thread, as the client
        does), or the first read of a new model's file happens here, on the caller's thread.
        """
        old = {d.device_sn: d for d in self.sub_devices}
        new = {d.device_sn: d for d in sub_devices}
        self.sub_devices = tuple(sub_devices)
        self.session.expect_channels = self.channels
        self.session.paired_channels = device_channels(self.sub_devices)
        kept = new.keys() & old.keys()
        event = DevicesChanged(
            station_sn=self.serial,
            added=tuple(sorted(new.keys() - old.keys())),
            removed=tuple(sorted(old.keys() - new.keys())),
            moved=tuple(sorted(sn for sn in kept if new[sn].channel != old[sn].channel)),
            firmware=tuple(
                sorted(sn for sn in kept if new[sn].firmware_versions != old[sn].firmware_versions)
            ),
        )
        self._refresh_doors()
        if event == DevicesChanged(station_sn=self.serial):
            return None
        self._bus.emit(event)
        return event

    def _refresh_doors(self) -> None:
        """Take the lock and garage-door states the held parameters changed."""
        self._locks.refresh()
        self._garage.refresh()

    def _on_session_event(self, event: Event) -> None:
        if isinstance(event, AlarmChanged):
            self.note_alarm(event)
        if isinstance(event, ParamChanged):
            self._locks.on_param(event)
            self._garage.on_param(event)
        # Preserve activity baselines on idle closes; reset PTZ on any disconnect.
        if isinstance(event, ConnectionChanged) and not event.connected:
            self._managed.on_connection_lost(event.error)
            if event.cause is not DisconnectCause.IDLE:
                self._activity.reopen()
            for device_sn in list(self._ptz.zooms):
                self._ptz.keep_zoom(device_sn, MIN_ZOOM)

    def _on_dump_complete(self) -> None:
        self._refresh_doors()
        state = self.state
        if state is None:
            return
        pir_report_times = {
            channel: stamp
            for channel in state.devices
            if self.session.param_origins.get((channel, PARAM_PIR_EVENT_MS))
            is not ParamOrigin.LOCAL_WRITE
            and (stamp := self.session.param_time((channel, PARAM_PIR_EVENT_MS))) is not None
        }
        self._activity.observe(state, pir_report_times=pir_report_times)
        self._emit_state(state)

    def _emit_state(self, state: StationState) -> None:
        if state == self._emitted_state:
            return
        self._emitted_state = state
        self._bus.emit(StationStateChanged(station_sn=self.serial, state=state))
        self._configuration.emit_config_change(state)

    def refresh_state(self) -> None:
        """Emit :class:`~..events.StationStateChanged` when something other than a parameter
        changed the station's state: the ``online_reading`` it was built with."""
        if (state := self.state) is not None:
            self._emit_state(state)

    async def async_start(self) -> None:
        """Load the model settings, connect, take a baseline parameter dump, and keep the
        session healthy."""
        self._activity.reopen()
        await self.async_load_settings()
        await self.session.async_start()

    async def async_close(self) -> None:
        """End a managed alarm (no stop sent), close the session and the WebRTC live calls
        (``rtc_live``: their streams end, its signaling closes); forget the device-siren
        states and cancel their expiry and the held garage doors' and locks' expiry. A cancel
        of the caller does not cut it short: it is raised once the station is closed. A part
        that fails to close is raised after the others were closed."""
        await run_to_end(self._close(), _LOGGER, f"{self._log_name}: closing the station")

    async def _close(self) -> None:
        try:
            await self._managed.close()
            if self._rtc_live is not None and self._rtc_slot is not None:
                await self._rtc_live.close()  # its call is on the session's login
        finally:
            try:
                await self.session.async_close()
            finally:
                await self._activity.close()
                self._garage.close()
                self._locks.close()
                for timer in self._alarms.siren_expiry.values():
                    timer.cancel()
                self._alarms.siren_expiry.clear()
                self._alarms.sirens.clear()
                self._alarms.alarm_tests.clear()
                if self._rtc_live is not None:
                    await self._rtc_live.close()

    @property
    def connected(self) -> bool:
        """Whether the last :class:`~..events.ConnectionChanged` said connected and still holds."""
        return self.session.announced

    @property
    def alarming(self) -> bool:
        """Whether the station's alarm is sounding, as the last
        :class:`~..events.AlarmChanged` for it said; False before any. Under
        :class:`~..client.EufySecurity` it follows the account's alarm tracker (the
        station's alarm-tone frames, the cloud's alarm pushes, a disarm) and is already
        set when a subscriber receives the event. It is not re-read on reconnect: an
        alarm that ends while the session is down stays on until the next transition."""
        return self._alarms.alarm is not None and self._alarms.alarm.alarming

    @property
    def last_alarm(self) -> AlarmChanged | None:
        """The last :class:`~..events.AlarmChanged` for this station (its channel, event
        type, duration or stop source); None before any. A repeat of the state replaces
        all but ``authenticated``: that speaks for the state, as the change that set it did,
        the other fields are the last report's."""
        return self._alarms.alarm

    def note_alarm(self, change: AlarmChanged) -> None:
        """Record an alarm transition for this station (:attr:`alarming`).

        The station records its own session's at once; :class:`~..client.EufySecurity`
        records the ones its tracker makes from a push or a disarm before emitting
        them. A change for another station is ignored; one that repeats the state keeps the
        ``authenticated`` the state was set with (:attr:`last_alarm`). A transition is also a
        :class:`~..events.DeviceAlarmChanged` for every device here whose alarm is the
        station's tone (:meth:`device_alarm_on`).
        """
        if change.station_sn != self.serial:
            return
        held = self._alarms.alarm
        was = held is not None and held.alarming
        if held is not None and held.alarming == change.alarming:
            change = replace(change, authenticated=held.authenticated)
        self._alarms.alarm = change
        if change.alarming != was:
            self._alarms.emit_device_alarms(
                lambda alarms, _: alarms.station_tone, change.alarming, change.event_type, change.at
            )

    @property
    def last_error(self) -> EufySecurityError | None:
        """The last connection failure; cleared by the next answered probe, and a key
        failure also by the next successful handshake."""
        return self.session.last_error

    def stats(self) -> SessionStats:
        """Health counters of this station's session, JSON-safe and identifier-free, with
        the lens list of each camera sent a layout (a HomeBase 3's multi-camera open),
        by channel (:attr:`~..p2p.session.SessionStats.lens_lists_by_channel`), and what the
        newest WebRTC live call received (:attr:`~..p2p.session.SessionStats.rtc_live_call`)."""
        sent = sorted(
            (
                (d.channel, d)
                for d in self.sub_devices
                if d.channel is not None and self._sends_layout(d)
            ),
            key=lambda entry: entry[0],
        )
        lens_lists = {
            str(channel): LensReport(count=len(lenses), source=source)
            for channel, device in sent
            for lenses, source in (self._lens_list(device),)
        }
        live_call = None if self._rtc_live is None else self._rtc_live.last_call_stats()
        return replace(
            self.session.stats(), lens_lists_by_channel=lens_lists, rtc_live_call=live_call
        )

    # ── reads ────────────────────────────────────────────────────────────────

    async def async_update(self, *, wake: bool = False) -> StationState:
        """Read a fresh dump of the station and every paired device; returns :attr:`state`
        right after it (the same snapshot a :class:`~..events.StationStateChanged` carries).

        A station reached on demand (:attr:`connects_on_demand`) is not woken for it: the
        state it has (the cloud snapshot, pushes, the last session) is returned as is,
        unless there is none yet or ``wake`` asks for a live read.
        """
        if self.connects_on_demand and not wake and (state := self.state) is not None:
            return state
        dump = await self.session.async_get_params(expect_channels=self.channels)
        return self.state or self._state(dump)

    @property
    def max_sessions(self) -> int:
        """P2P sessions this library holds to the station at most; ``max_sessions - 1``
        live streams at once (see :attr:`~..p2p.session.StationSession.max_sessions`).
        Settable: ``ValueError`` outside :data:`~..p2p.session.MIN_STATION_SESSIONS` ..
        :data:`~..p2p.session.STATION_SESSION_LIMIT`. A lower value ends no stream."""
        return self.session.max_sessions

    @max_sessions.setter
    def max_sessions(self, value: int) -> None:
        self.session.max_sessions = value

    def video_codec(self, device_sn: str) -> VideoCodec | None:
        """The codec ``device_sn``'s latest keyframe picture showed (live, a capture, a
        trigger frame or a download), or None before any media of it in this run. A
        player can choose by it (WebRTC carries H.264 to every browser, HEVC not)."""
        return self.session.video_codec(self.channel_for(device_sn))

    @property
    def media_slot_camera(self) -> str | None:
        """Serial of the camera whose live view holds the station session's one media slot.

        ``None`` when the slot is free, when it holds a recording or playback (no camera),
        or when no cloud device maps to the slot's channel. Live views past the first run
        on their own extra sessions and do not hold this slot.

        A live still or preset capture on a HomeBase is a live open like any other: while
        this slot is busy it runs on an extra session, so a live view blocks it only when
        the session budget (:attr:`max_sessions`) is used up. Then the capture raises
        :class:`~..exceptions.LiveStreamLimitError`, or with ``wait`` waits for a stream to
        end; ending this camera's view frees the slot. A standalone camera has one stream:
        its own view blocks its captures.

        Point-in-time: the freed slot can be claimed by another live open before a capture
        takes it.
        """
        channel = self.session.media_slot_channel
        if channel is None:
            return None
        cloud = self._cloud_by_channel().get(channel)
        return cloud.device_sn if cloud is not None else None

    @property
    def connects_on_demand(self) -> bool:
        """Whether this station is reached only on demand (a battery device,
        :func:`~..devices.model_settings.reached_on_demand`, decided by the client when it
        builds the station): no held session, its state comes from the cloud snapshot and
        pushes, and every command connects, then the link closes after
        :data:`~..p2p.session.ON_DEMAND_IDLE_CLOSE` seconds idle."""
        return self.session.on_demand

    @property
    def has_cloud_copy(self) -> bool:
        """Whether a device-list entry gave this station any cloud values yet.

        Always True for a station reached on demand, whose cloud snapshot lives in
        its session (see :meth:`apply_cloud_device`).
        """
        return self.connects_on_demand or bool(self._cloud) or self._cloud_time_zone is not None

    def apply_cloud_device(self, device: CloudDevice) -> int:
        """Take a device-list entry as this station's record (:attr:`device`), and its
        parameter snapshot and ``time_zone`` as the station's cloud copy; returns how many
        values were news.

        The record carries the firmware every firmware-dependent decision reads (WebRTC
        routing and with it :meth:`live_support` and :meth:`ptz_support`, the storage
        query, :meth:`config_support`), so those follow the newest list applied. The
        copy is the second source of the station's settings
        (:attr:`StationState.setting_params`); the entry replaces the previous copy. A
        station reached on demand merges the snapshot into its session instead (see
        :meth:`~..p2p.session.StationSession.ingest_cloud_params`), where it is its state.
        A state the entry changed (by news, or by the record's firmware, second firmware or
        name) emits :class:`~..events.StationStateChanged` once the station has a state;
        another firmware or second firmware in the record also emits
        :class:`~..events.DevicesChanged` naming this station in ``firmware``.
        Only this station's own entry counts (an entry of another serial changes nothing).
        Paired devices normally report through the hub; after taking their records with
        :meth:`update_sub_devices`, also admit their declared last-motion timestamps from
        the device list, without merging their other cloud parameters.

        The record also sets the session's
        :attr:`~..p2p.session.StationSession.command_channel` (:func:`~.base.command_channel`).
        """
        if device.device_sn != self.serial:
            return 0
        old, self.device = self.device, device
        self.session.expect_channels = self.channels
        self.session.command_channel = command_channel(device)
        if device.main_sw_version != old.main_sw_version:
            # A paired device's per-mode settings follow config_support's firmware gate.
            self._settings_memo.clear()
        refirmed = device.firmware_versions != old.firmware_versions
        now = time.time()
        before = self._listed_params
        listed = self._listed_params = {
            p.param_id: _cloud_value(before.get(p.param_id), p.value, p.updated_at, now)
            for p in device.cloud_params
        }
        self._configuration.note_listed_params(
            {pid: v.value for pid, v in before.items()},
            {pid: v.value for pid, v in listed.items()},
            now,
        )
        cloud = {} if self.connects_on_demand else listed
        news = sum(1 for pid, v in cloud.items() if self._cloud.get(pid) != v)
        news += len(self._cloud.keys() - cloud.keys())
        zone = device.time_zone
        time_zone = None if zone is None else _cloud_value(self._cloud_time_zone, zone, None, now)
        news += time_zone != self._cloud_time_zone
        self._cloud, self._cloud_time_zone = cloud, time_zone
        if self.connects_on_demand:
            dev_type = device.device_type if self.is_standalone else STATION_CHANNEL
            written = {pid for pid in listed if self._wrote_mode_param(pid)}
            replaced = {pid for pid in written if self._replaces_held(pid, listed[pid])}
            news += self.session.ingest_cloud_params(
                dev_type,
                (
                    (p.param_id, p.value, p.updated_at)
                    for p in device.cloud_params
                    if p.param_id not in written - replaced
                ),
                replace=replaced,
            )
        self._on_dump_complete()
        news += self._apply_paired_motion_reports(now)
        if refirmed:
            self._bus.emit(DevicesChanged(station_sn=self.serial, firmware=(self.serial,)))
        return news

    def _apply_paired_motion_reports(self, observed_at: float) -> int:
        """File the paired sensors' reported last-motion times from this device list.

        The occurrence timestamp itself orders these reports: a cloud copy can carry a
        later occurrence even when its update_time predates a local read, or is absent.
        Use the list's observation time as the freshness stamp for this parameter only,
        so a fresh report can establish a new baseline after a reconnect. Do not replace
        a usable held timestamp with an older or invalid one. The normal dump observer
        deduplicates advances from every origin; no other child parameters are merged.
        """
        news = 0
        by_channel = self._cloud_by_channel()
        for child in self.sub_devices:
            channel = child.channel
            if (
                channel is None
                or channel == STATION_CHANNEL
                or by_channel.get(channel) is not child
                or self.motion_activity_support(child.device_sn).support is Support.UNKNOWN
            ):
                continue
            values = [
                value
                for param in child.cloud_params
                if param.param_id == PARAM_PIR_EVENT_MS
                and (value := _epoch_ms_or_none(param.value)) is not None
            ]
            if not values:
                continue
            current = max(values)
            key = (channel, PARAM_PIR_EVENT_MS)
            held = _epoch_ms_or_none(self.session.params.get(key))
            if held is not None and current < held:
                continue
            # A repeated fresh value may be the first reading after reconnect, but
            # is not news and cannot emit another activity event.
            accepted = self.session.ingest_cloud_params(
                channel, [(PARAM_PIR_EVENT_MS, str(current), observed_at)]
            )
            if current != held:
                news += accepted
        return news

    @property
    def state(self) -> StationState | None:
        """The station built from the session's merged parameters; None before the
        station's own block has arrived.

        Each parameter holds its latest value from any dump, pushed or read. A device
        block absent from a full read is gone (see
        :meth:`~..p2p.session.StationSession.add_dump_listener`).
        """
        dump = self.session.merged_params()
        return self._state(dump) if STATION_CHANNEL in dump.devices else None

    @property
    def channels(self) -> frozenset[int]:
        """The station channels of every paired device the cloud reports (and a
        standalone station's own channel)."""
        return station_channels(self.device, self.sub_devices)

    def _cloud_by_channel(self) -> dict[int, CloudDevice | None]:
        """The cloud device on each channel; None where two or more claim it (warned)."""
        by_channel: dict[int, CloudDevice | None] = {}
        own = own_channel(self.device)
        if own is not None:
            by_channel[own] = self.device
        for device in self.sub_devices:
            if device.channel is None:
                continue
            if device.channel in by_channel:
                by_channel[device.channel] = None
                if self._throttle.should_log(("duplicate channel", device.channel)):
                    _LOGGER.warning(
                        "%s: the cloud lists more than one device on channel %d; "
                        "its serial stays unknown",
                        self._log_name,
                        device.channel,
                    )
            else:
                by_channel[device.channel] = device
        return by_channel

    def _adds_off_mode(self, dump_firmware: str | None = None) -> bool:
        """:attr:`StationState.adds_off_mode` by the station's own firmware report, else
        the cloud's."""
        firmware = dump_firmware or self.device.main_sw_version
        return adds_off_mode(self.serial, firmware, [d.device_type for d in self.sub_devices])

    def _state(self, dump: ParamDump) -> StationState:
        cloud_by_channel = self._cloud_by_channel()
        blocks = {ch: params for ch, params in dump.devices.items() if ch != STATION_CHANNEL}
        station = dump.station
        own_settings = self._settings_by_key(self.serial)
        setting_params, param_sources = self._setting_params(station, own_settings)
        product_code = self._product_code(self.serial)
        stored = stored_device_params(setting_params, product_code, blocks)
        dump_firmware = _text_or_none(dump.meta.get("main_sw_version"))
        devices = {}
        reads: dict[int, tuple[BatteryRead, ...]] = {}
        for channel, params in blocks.items():
            cloud = cloud_by_channel.get(channel)
            serial: str | None
            source: SerialSource | None
            if cloud is not None:
                serial, source = cloud.device_sn, "cloud"
            else:
                serial, source = None, None
            model = model_for_serial(serial) if serial else None
            code = self._product_code(serial) if serial else None
            reads[channel] = self._battery_reads(serial)
            wifi_rssi = _int_or_none(params.get(PARAM_WIFI_RSSI))
            sub1g_rssi = _int_or_none(params.get(PARAM_SUB1G_RSSI))
            status = _int_or_none(params.get(PARAM_DEV_STATUS))
            online = None if status is None else status == DEV_STATUS_ONLINE
            offline_code = status if status is not None and status > DEV_STATUS_ONLINE else None
            if serial == self.serial and self._online_reading is not None:
                reading = self._online_reading()
                online = None if reading is None else reading.online
                offline_code = None if reading is None else reading.code
            devices[channel] = SubDeviceState(
                channel=channel,
                serial=serial,
                serial_source=source,
                kind=model.kind if model else kind_from_params(params),
                name=params.get(PARAM_DEVICE_NAME) or (cloud.name if cloud else None),
                battery=BatteryRead.first_level(reads[channel], params),
                wifi_rssi=wifi_rssi,
                sub1g_rssi=None if wifi_rssi is not None and sub1g_rssi == 0 else sub1g_rssi,
                firmware=(dump_firmware if serial == self.serial else None)
                or _text_or_none(params.get(PARAM_FIRMWARE))
                or (cloud.main_sw_version if cloud else None),
                pir_event_ms=_epoch_ms_or_none(params.get(PARAM_PIR_EVENT_MS)),
                online=online,
                offline_code=offline_code,
                battery_temperature=_int_or_none(params.get(PARAM_BATTERY_TEMPERATURE)),
                working_days=_count_or_none(params.get(PARAM_WORKING_DAYS)),
                detected_events=_count_or_none(params.get(PARAM_DETECTED_EVENTS)),
                recorded_events=_count_or_none(params.get(PARAM_RECORDED_EVENTS)),
                power_source=_count_or_none(params.get(PARAM_POWER_SOURCE)),
                solar_intensity=_count_or_none(params.get(PARAM_SOLAR_INTENSITY)),
                siren_actions={
                    mode: action
                    for mode, pid in SIREN_ACTION_PARAMS.items()
                    if (action := _count_or_none(params.get(pid))) is not None
                },
                low_battery=_flag_or_none(params.get(PARAM_SENSOR_LOW_BATTERY)),
                battery_voltage=battery_voltage(code, params),
                battery_voltage_raw=battery_voltage_raw(code, params),
                upgrading=_flag_or_none(params.get(PARAM_DEV_UPGRADE)),
                pir_sensitivity_raw=_count_or_none(params.get(PARAM_SENSOR_PIR_SENSITIVITY)),
                params=dict(params),
                stored_mode_params=stored.get(channel, {}),
                settings=self._settings_by_key(serial) if serial else {},
            )
        # Log lines on the session name a parameter by the device kind on its channel, and
        # show a battery value as a level only where the device's model reads one from it.
        self.session.channel_scopes.update(
            {ch: scope_for_kind(d.kind) for ch, d in devices.items() if d.kind is not None}
        )
        self.session.channel_battery_reads.update(reads)
        own = own_channel(self.device)
        alone = own is not None and cloud_by_channel.get(own) is self.device
        self.session.own_device_channel = (
            own if alone and not is_station_model(product_code) else None
        )
        guard_mode, active_mode = _station_modes(
            dump, setting_params, {pid: c.value for pid, c in self._cloud.items()}
        )
        return StationState(
            serial=self.serial,
            product_code=product_code,
            guard_mode=guard_mode,
            active_mode=active_mode,
            adds_off_mode=self._adds_off_mode(dump_firmware),
            firmware=dump_firmware or self.device.main_sw_version,
            devices=devices,
            params=dict(station),
            name=_text_or_none(station.get(PARAM_HUB_NAME)) or self.device.name,
            lan_ip=_ip_or_none(station.get(PARAM_LAN_IP)),
            sec_firmware=_text_or_none(dump.meta.get("sec_sw_version"))
            or self.device.sec_sw_version,
            emmc_used_percent=_percent_or_none(station.get(PARAM_EMMC_USED_PERCENT)),
            storage_status=_count_or_none(station.get(PARAM_STORAGE_STATUS)),
            storage_groups=self._sd_groups_memo.get(product_code),
            sd_info=_int_or_none(station.get(PARAM_SD_INFO)),
            upgrading=next(
                (_flag_or_none(setting_params[p]) for p in UPGRADE_PARAMS if p in setting_params),
                None,
            ),
            subsystem_firmware={
                pid: version
                for pid in SUBSYSTEM_FIRMWARE_PARAMS
                if (version := _text_or_none(station.get(pid))) is not None
            },
            settings=own_settings,
            setting_params=setting_params,
            param_sources=param_sources,
            unreported_mode_params=self._unreported_mode_params(product_code, param_sources),
            settings_by_serial={
                serial: self._settings_by_key(serial)
                for serial in dict.fromkeys((self.serial, *(d.device_sn for d in self.devices)))
            },
            settings_by_channel={
                channel: self._settings_by_key(cloud.device_sn)
                for channel, cloud in cloud_by_channel.items()
                if cloud is not None and channel != STATION_CHANNEL
            },
            serials_by_channel={
                channel: cloud.device_sn
                for channel, cloud in cloud_by_channel.items()
                if cloud is not None and channel != STATION_CHANNEL
            },
        )

    def _setting_params(
        self, station: Mapping[int, str], settings: Mapping[str, Setting]
    ) -> tuple[dict[int, str | None], dict[int, ValueSource]]:
        """:attr:`StationState.setting_params` and :attr:`StationState.param_sources` of
        the station block ``station``: the dump's value wins over the cloud's, except a
        value of this library's own write that the cloud changed after."""
        cloud = dict(self._cloud)
        zone_param = next(
            (s.read_param for s in settings.values() if s.domain == TIMEZONE_DOMAIN), None
        )
        if zone_param is not None and self._cloud_time_zone is not None:
            cloud.setdefault(zone_param, self._cloud_time_zone)
        values: dict[int, str | None] = {pid: c.value for pid, c in cloud.items()}
        sources = dict.fromkeys(values, ValueSource.CLOUD)
        origins = self.session.param_origins
        for pid, value in station.items():
            key = (STATION_CHANNEL, pid)
            origin = origins.get(key)
            if (
                origin is ParamOrigin.LOCAL_WRITE
                and pid in cloud
                and self._replaces_held(pid, cloud[pid])
            ):
                continue
            values[pid] = value
            sources[pid] = ValueSource.P2P if origin is None else origin.value_source
        return values, sources

    def _latest_own_param(self, pid: int) -> str | None:
        """The latest value of the station's own parameter ``pid`` by the dates, for a write
        that starts from the cloud's copy: the cloud's, unless the held one (this library's own
        write, a report of the station) is one the cloud has not replaced since."""
        key = (STATION_CHANNEL, pid)
        held = self.session.params.get(key)
        listed = next((p.value for p in self.device.cloud_params if p.param_id == pid), None)
        if held is None or self.session.param_origins.get(key) is ParamOrigin.CLOUD:
            return listed
        cloud = self._cloud.get(pid)
        if cloud is not None and self._replaces_held(pid, cloud):
            return cloud.value
        return held

    def _wrote_mode_param(self, pid: int) -> bool:
        """Whether the held value of the station's own ``pid`` is a per-mode parameter this
        library wrote, dated from the send."""
        origin = self.session.param_origins.get((STATION_CHANNEL, pid))
        return origin is ParamOrigin.LOCAL_WRITE and pid in MODE_TABLE_PARAMS

    def _replaces_held(self, pid: int, cloud: _CloudValue) -> bool:
        """Whether ``cloud`` is newer than the held value of the station's own ``pid``."""
        return cloud.newer_than(
            self.session.param_time((STATION_CHANNEL, pid)) or 0.0,
            whole_second=self._wrote_mode_param(pid),
        )

    def _unreported_mode_params(
        self, product_code: str | None, sources: Mapping[int, ValueSource]
    ) -> frozenset[int]:
        """:attr:`StationState.unreported_mode_params` of a state with ``sources`` as its
        :attr:`StationState.param_sources`."""
        if (
            self.connects_on_demand
            or own_channel(self.device) is None
            or is_station_model(product_code)
        ):
            return frozenset()
        origins = self.session.param_origins
        return frozenset(
            pid
            for pid in MODE_TABLE_PARAMS.keys() & sources.keys()
            if sources[pid] is ValueSource.CLOUD
            or origins.get((STATION_CHANNEL, pid)) is ParamOrigin.LOCAL_WRITE
        )

    # ── writes ───────────────────────────────────────────────────────────────

    async def async_set_guard_mode(self, mode: GuardMode | str | int) -> GuardMode | int:
        """Arm/disarm; returns the mode the station applied.

        The request takes the form the eufy app sends this station's model
        (:func:`~..devices.model_settings.arms_by_scalar`): the station scalar 1224 where
        its handler builds a bare 1224, else the 1350 payload object. The station's
        result code 0 is final, as the eufy app takes it; a positive code to the scalar over
        WebRTC is not: the station's report or a read-back must show the mode, else
        ``CommandNotAppliedError``
        (:meth:`~..p2p.session.StationSession.async_set_guard_mode`).

        Raises ``UnsupportedError`` before anything is sent for a station model on
        record whose guard mode is *unknown* (:meth:`config_support`: the T8021 and
        T8028), for a custom mode the station does not have while its mode list is
        known, and for :attr:`GuardMode.OFF` on a station the eufy app does not offer it on
        (:meth:`target_mode_name`). The name ``"off"`` is a disarm (:meth:`GuardMode.parse`).
        """
        guard = GuardMode.parse(mode)
        self._require_guard_mode()
        self.target_mode_name(guard)
        scalar = arms_by_scalar(self._product_code(self.serial))
        return await self.session.async_set_guard_mode(guard, scalar=scalar)

    def _require_guard_mode(self) -> None:
        """``UnsupportedError`` (nothing sent) where the station's model is a station
        model on record whose guard mode :meth:`config_support` grades ``UNKNOWN`` (no
        data for the model, a request the handler builds otherwise). A station whose
        model is not on record (no product code, a standalone camera) is not refused."""
        code = self._product_code(self.serial)
        if code is None or code.upper() not in station_config_models():
            return
        evidence = self.config_support(StationFeature.GUARD_MODE)
        if evidence.support is Support.UNKNOWN:
            raise UnsupportedError(
                f"guard_mode is not supported here: {evidence.source}", device_sn=self.serial
            )

    async def async_set_setting(
        self,
        key: str,
        value: object,
        *,
        device_sn: str | None = None,
        channel: int | None = None,
    ) -> CommandOutcome:
        """Write setting ``key`` of the station (no target, or channel 255), of the
        paired device ``device_sn`` or of the device on ``channel``; returns how far the
        write got (:class:`~..p2p.session.CommandOutcome`).

        ``value`` is validated (:meth:`~..devices.model_settings.Setting.validate`) and
        rendered for the device (station child or standalone) before anything is sent,
        then sent on the path the setting's codec names: an ECB scalar, a 1350 or 1700
        sub-command, or a GCM command of its own id. Once sent, the values the write
        sets are merged into the session's parameters, so :attr:`state` shows them
        until the next dump. Nothing is read back.

        A setting that shares its parameter's number with another one (a doorbell's
        streaming quality and video encoding format) changes its own part only: the number
        is read fresh, and after the write read back until the device reports it as
        written, so :attr:`state` shows what the device holds. Nothing is sent when the
        part is already as asked. Some doorbells never report the number locally: there the
        write starts from the last known value (the cloud's copy, a notify or this
        library's own write; 0 when there is none), is always sent, and the station's
        result confirms it. :class:`CurrentValueUnknownError` (nothing sent) when the fresh
        read lacks the device or a number an earlier dump carried, or the number is not one
        of the two settings; :class:`CommandNotAppliedError` when the read-back does not show
        the write within :data:`SPLIT_READBACK_WINDOW` seconds.

        A per-mode delay or action (:func:`~..devices.model_settings.mode_table_settings`)
        is written as that guard mode's whole table and confirmed by reading every value
        back; see :meth:`~.configuration.StationConfiguration.async_set_mode_table_value`
        for what that reads, refuses and moves.

        Raises ``UnsupportedError`` for a key the device does not have or a setting the
        library does not write (its ``note`` says why), ``ValueError`` for a value
        outside the domain or both targets, and the session's typed errors when the
        device rejects the write.
        """
        ctx = self._write_context(device_sn, channel)
        setting = self.setting(key, device_sn=device_sn, channel=channel)
        if not setting.writable:
            raise UnsupportedError(f"{key} is not writable: {setting.note or 'read-only'}")
        public = setting.validate(value)
        if setting._mode_table is not None:
            await self._configuration.async_set_mode_table_value(
                setting._mode_table, int(cast(int, public)), ctx.channel
            )
            return CommandOutcome.APPLIED
        async with self._merging(setting, ctx.channel):
            if setting._split is not None:
                return await self._async_write_split(setting, setting._split, public, ctx)
            ctx = await self._with_write_params(setting, ctx)
            if setting.bit is not None:
                current, dumped = await self._current_mask(setting, ctx)
                wanted = setting.mask_with(current, bool(public))
                if dumped and wanted == current:
                    return CommandOutcome.APPLIED
                return await self._async_send_write(setting, setting.encode_mask(wanted, ctx), ctx)
            return await self._async_write(setting, public, ctx)

    async def async_set_flag(
        self,
        key: str,
        flag: str,
        on: bool,
        *,
        device_sn: str | None = None,
        channel: int | None = None,
    ) -> int:
        """Turn one member of a ``FLAGS`` setting on or off (``detection_type_set``,
        member ``"3"`` = pets); returns the mask written (or already in effect).

        The current mask is read fresh, the member's bits are changed with every other
        bit kept, and the mask is written. Per-mode action masks go through
        :meth:`async_set_mode_action`. On a device that is its own station and whose dump
        never carried the mask, the change starts from the last known one (the cloud's copy,
        a notify or this library's own write) and is always sent, since that one may be old.
        Raises ``UnsupportedError`` for a key that is not a writable ``FLAGS`` setting,
        ``ValueError`` for an unknown member (both before anything is sent) and
        :class:`CurrentValueUnknownError` (nothing sent) when the current mask is not known.
        """
        ctx = self._write_context(device_sn, channel)
        setting = self.setting(key, device_sn=device_sn, channel=channel)
        if setting.kind is not SettingKind.FLAGS or not setting.writable:
            raise UnsupportedError(f"{key} is not a writable flags setting")
        setting.with_flag(0, flag, on=on)  # refuses an unknown member before any traffic
        async with self._merging(setting, ctx.channel):
            ctx = await self._with_write_params(setting, ctx)
            current, dumped = await self._current_mask(setting, ctx)
            wanted = setting.with_flag(current, flag, on=on)
            if not dumped or wanted != current:
                await self._async_write(setting, wanted, ctx)
        return wanted

    @contextlib.asynccontextmanager
    async def _merging(self, setting: Setting, channel: int) -> AsyncIterator[None]:
        """Hold, on ``channel``, the locks of the parameters ``setting``'s write merges
        into (:attr:`~..devices.model_settings.Setting.stored_params`) and of the one
        it is read from, until the write's reply: two writes of one parameter (two
        angles of a radar zone, a mode switch, two bits of a mask) then run one after
        the other, so neither starts from a read the other is about to overwrite.
        Writes of other parameters or channels take other locks."""
        params = set(setting.stored_params)
        if setting.read_param is not None:
            params.add(setting.read_param)
        async with contextlib.AsyncExitStack() as stack:
            for param in sorted(params):
                lock = self._merge_locks.setdefault((channel, param), asyncio.Lock())
                await stack.enter_async_context(lock)
            yield

    async def _with_write_params(self, setting: Setting, ctx: WriteContext) -> WriteContext:
        """``ctx`` with the current values of the parameters ``setting``'s write takes
        (:attr:`~..devices.model_settings.Setting.write_params`): from the session's
        parameters, else from a fresh read. Raises :class:`CurrentValueUnknownError` when
        the device does not report one, since the handler would send null in its place.
        A parameter the write merges into
        (:attr:`~..devices.model_settings.Setting.stored_params`) comes from a fresh read
        only, so that the merge keeps what the device holds now; one the device does not
        report is left out (the write starts from its default). A fresh read without the
        device's channel at all raises :class:`CurrentValueUnknownError` before anything is
        sent, since the merge would then start from the default over what it holds."""
        needed = setting.write_params
        stored = setting.stored_params
        if not needed and not stored:
            return ctx
        block = self.session.merged_params().devices.get(ctx.channel, {})
        fresh: Mapping[int, str] = {}
        if stored or not needed <= block.keys():
            dump = await self.session.async_get_params(expect_channels=(ctx.channel,))
            if stored and ctx.channel not in dump.devices:
                param = min(stored)
                raise CurrentValueUnknownError(
                    param,
                    f"{setting.key}: the device on channel {ctx.channel} does not report its "
                    f"parameters, so parameter {param} cannot be merged; refusing to write "
                    "it blind",
                )
            fresh = dump.devices.get(ctx.channel, {})
            block = {**block, **fresh}
        missing = sorted(needed - block.keys())
        if missing:
            raise CurrentValueUnknownError(
                missing[0],
                f"{setting.key}: the write takes parameter {missing[0]}, which the device "
                f"on channel {ctx.channel} does not report; refusing to send it without",
            )
        params = {p: block[p] for p in needed}
        params.update({p: fresh[p] for p in stored if p in fresh})
        return replace(ctx, params=params)

    async def _async_write_split(
        self, setting: Setting, split: SplitPart, value: Value, ctx: WriteContext
    ) -> CommandOutcome:
        """Write ``value`` as ``setting``'s part of its parameter's number, the other part as
        :meth:`_split_number` gives it (see :meth:`async_set_setting`).

        Where the dump carries the number, the write is confirmed by reading it back and
        nothing is filed before: the read-back brings the value for every setting of the
        number at once. Where it does not, the known number may be old: the write is always
        sent, confirmed by the station's result and filed as every other setting's."""
        param = cast(int, setting.read_param)
        stored, dumped = await self._split_number(setting, param, ctx)
        if stored is not None and split.own(stored) is None:
            raise CurrentValueUnknownError(
                param,
                f"{setting.key}: parameter {param} on channel {ctx.channel} holds {stored!r}, "
                "not a number of the two settings it stands for; refusing to write over it",
            )
        held = {} if stored is None else {param: stored}
        wire = setting.encode(value, replace(ctx, params=held))
        if not dumped:
            return await self._async_send_write(setting, wire, ctx)
        wanted = dict(wire.updates)[param]
        if wanted == stored:
            return CommandOutcome.APPLIED
        await self._async_send_wire(setting, wire, ctx)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + SPLIT_READBACK_WINDOW
        while True:
            last = loop.time() >= deadline
            raw = (await self._split_block(param, ctx) or {}).get(param)
            if raw == wanted:
                return CommandOutcome.APPLIED
            if last:
                break
            await asyncio.sleep(READBACK_DELAY)

        def shown(number: str) -> str:
            own = setting.decode(number)
            return f"{number!r} ({'unknown' if own is None else setting.label(own) or own})"

        now = "is not reported" if raw is None else f"holds {shown(raw)}"
        raise CommandNotAppliedError(
            param,
            f"{setting.key}: the station accepted the change, but parameter {param} on "
            f"channel {ctx.channel} {now}, not {shown(wanted)}",
        )

    async def _split_number(
        self, setting: Setting, param: int, ctx: WriteContext
    ) -> tuple[str | None, bool]:
        """The number or bit mask ``setting`` shares with others, and whether the device's
        dump carries it, from a fresh read.

        Where no dump ever carried it, it is the last known value (:meth:`_param_report`:
        the cloud's copy, a notify, this library's own write), or None when there is none:
        a shared number then counts as 0 as in the eufy app, a mask is refused. A read without
        the device, or without a number an earlier dump carried, is incomplete: it is repeated,
        then :class:`CurrentValueUnknownError`."""
        carried = self.session.dump_has_carried(ctx.channel, param)
        for attempt in range(READBACK_ATTEMPTS):
            if attempt:
                await asyncio.sleep(READBACK_DELAY)
            block = await self._split_block(param, ctx)
            if block is not None and param in block:
                return block[param], True
            if block is not None and not carried:
                own = ctx.device_sn == self.serial
                device = self.device if own else self.sub_device(ctx.device_sn)
                known = self._param_report(device, param)
                return None if known is None else known.value, False
        raise CurrentValueUnknownError(
            param,
            f"{setting.key}: the device on channel {ctx.channel} does not report parameter "
            f"{param}, which holds another setting too; refusing to write it blind",
        )

    async def _split_block(self, param: int, ctx: WriteContext) -> Mapping[int, str] | None:
        """The device's parameters from a fresh read; None when it lacks the device. Any
        frame of a device that is its own station can complete the channel: there the read
        also waits (bounded) for ``param``."""
        own = ctx.device_sn == self.serial
        dump = await self.session.async_get_params(
            expect_channels=(ctx.channel,),
            expect_params={ctx.channel: (param,)} if own else None,
        )
        return dump.devices.get(ctx.channel)

    async def _current_mask(self, setting: Setting, ctx: WriteContext) -> tuple[int, bool]:
        """The mask ``setting``'s parameter holds now, and whether the device's dump carries
        it, from a fresh read; raises :class:`CurrentValueUnknownError` when it is not known,
        since a mask written blind would clear the bits other settings own.

        A device that is its own station may never carry the parameter in a dump (a T8410's
        detection types, 6045): there it is the last known value, as :meth:`_split_number`
        takes it."""
        param = setting.read_param
        current, dumped = None, True
        if param is not None:
            if ctx.standalone and own_channel(self.device) is not None:
                raw, dumped = await self._split_number(setting, param, ctx)
                current = report_value(raw)
            else:
                current = await self._read_back(param, ctx.channel)
        if current is None or current < 0:
            raise CurrentValueUnknownError(
                param or 0,
                f"{setting.key}: the station does not report the current mask on channel "
                f"{ctx.channel}; refusing to write the whole mask blind",
            )
        return current, dumped

    # ── mode tables: bulk edits ──────────────────────────────────────────────

    def _config_rules(self) -> ConfigRules:
        """The read-back waits and the cross-camera minimum as ``station`` holds them now,
        where tests and consumers patch them (:class:`~.configuration.StationConfiguration`
        asks each time it reads them)."""
        return ConfigRules(
            readback_attempts=READBACK_ATTEMPTS,
            readback_delay=READBACK_DELAY,
            min_tracking_cameras=MIN_TRACKING_CAMERAS,
        )

    async def async_set_mode_actions(
        self,
        mode: GuardMode | str | int,
        changes: Mapping[str, Mapping[str, bool]],
        *,
        entry_s: int | None = None,
        exit_s: int | None = None,
        entry_devices: Mapping[str, bool] | None = None,
        exit_devices: Mapping[str, bool] | None = None,
        expect_revision: int | None = None,
    ) -> ModeTable:
        """Change several devices' actions (and the delays) of one guard mode with one
        mode-table write; returns the table now in effect.

        ``changes`` maps a paired device's serial to ``{flag: on}`` for the flags of
        its kind, cloud type and serial (:func:`~..devices.settings.mode_action_flags`), for
        example ``{cam_sn: {"record": True, "camera_siren": False}, sensor_sn: {"notification":
        True}}``. A flag is on as the app's checkbox is ticked: ``motion_sensor_respond``
        True clears its bit (:data:`~..p2p.mode_actions.MODE_ACTION_INVERTED`), and
        turning it off also turns the sensor's ``notification`` and ``station_alarm`` off
        in the same write, as the app does (:data:`~..p2p.mode_actions.MODE_ACTION_CLEARS`).
        The delays follow the app's delay screen (one value per mode):
        ``entry_s`` / ``exit_s`` set the alarm (entry) / leaving (exit) delay of every
        device that has it on afterwards (0 turns it off on all), one of the app's
        choices :data:`~..p2p.mode_actions.MODE_DELAY_CHOICES`, and ``entry_devices``
        / ``exit_devices`` turn it on or off per serial; see
        :meth:`~..p2p.mode_actions.ModeTable.with_count_down`.

        A camera or doorbell that is its own station (no HomeBase) takes its own serial
        with ``record`` and ``notification`` only, and no delay. Its other bits and the
        mode's delays are written back as read; a device paired to it, a mode neither it nor
        the cloud's copy has and a mode with a siren accessory set are refused, and so is a
        mode whose delay or siren trigger the fresh read lacks while an earlier read or the
        cloud's copy has it on (the table would turn it off; one no copy has on goes out as
        0). A mode the camera never reports starts from the cloud's copy: the device list is
        fetched right before the write, whose typed errors come out with nothing sent, the
        camera's zero receipt confirms the write where no dump carries the action, and the
        list is fetched once more. Declared: not seen accepted by such a camera.

        The whole mode is read fresh once, every change is applied to it with every other
        bit and value kept, the table is sent once (``SET_ALL_ACTION``) and every value
        confirmed by read-back. On a pro-alarm station (T8020, T8023, T8024, T8026) whose
        devices report no per-mode params, the table is read from the station's stored copy
        (61300-61309) and the write confirmed against it
        (:meth:`~.configuration.StationConfiguration._async_write_stored_mode_table`).
        Nothing is sent when the table already holds the result, nor for an empty edit
        (which returns the current table). Single-flag writes
        (:meth:`async_set_mode_action`, :meth:`async_set_setting`) share the station's
        mode-table lock, so concurrent writes keep each other's bits. ``expect_revision`` is
        checked against the configuration of the fresh read
        (:class:`~..exceptions.ConfigChangedError`, nothing sent, when it differs in more
        than ``sources``).

        Raises, before anything is sent: ``UnsupportedError`` when the station's mode
        tables (for ``changes``) or delays are *unknown* (:meth:`config_support`), for a
        mode without per-device actions (Schedule, Off, Disarmed, Geofence) or for which
        the station stores no table, a serial not paired to this station, a device of no
        catalogued kind, a flag its kind, cloud type and serial do not have, a station with a
        device in the table whose kind has no catalogued actions (it may be a siren accessory,
        whose triggers a library table clears) or delays the table cannot carry unchanged;
        ``ValueError`` for a flag value that is not a bool, a flag turned on that a flag
        turned off in the same edit clears, a delay that is not one of
        ``MODE_DELAY_CHOICES``, or a delay change :meth:`with_count_down` refuses;
        :class:`CurrentValueUnknownError` when a device is missing from the fresh read or
        does not report its mask. After sending: :class:`CommandNotAppliedError` naming
        the device and flag (or delay) the read-back does not show, and the session's
        typed errors.
        """
        return await self._configuration.async_set_mode_actions(
            mode,
            changes,
            entry_s=entry_s,
            exit_s=exit_s,
            entry_devices=entry_devices,
            exit_devices=exit_devices,
            expect_revision=expect_revision,
        )

    async def async_set_mode_delays(
        self,
        mode: GuardMode | str | int,
        *,
        entry_s: int | None = None,
        exit_s: int | None = None,
        entry_devices: Mapping[str, bool] | None = None,
        exit_devices: Mapping[str, bool] | None = None,
        expect_revision: int | None = None,
    ) -> ModeTable:
        """:meth:`async_set_mode_actions` with delay changes only (one table write)."""
        return await self._configuration.async_set_mode_delays(
            mode,
            entry_s=entry_s,
            exit_s=exit_s,
            entry_devices=entry_devices,
            exit_devices=exit_devices,
            expect_revision=expect_revision,
        )

    # ── station configuration writes ─────────────────────────────────────────

    async def async_create_custom_mode(
        self,
        name: str,
        *,
        icon: int | None = None,
        detail: str | None = None,
        expect_revision: int | None = None,
    ) -> ModeInfo:
        """Add a custom mode named ``name`` in the first free of Custom 1-3; returns it.

        ``icon`` is the app's ``iconType`` (0-7, default
        :data:`~..p2p.station_config_codecs.DEFAULT_MODE_ICON`), ``detail`` the mode's
        description. The mode list (1256) is read fresh, the new entry added and the whole
        list written (``operate_type`` 100); see
        :meth:`~.configuration.StationConfiguration._async_write_mode_list` for how it is
        confirmed. The new mode gets the app's actions for an added mode (record and
        notification), and the station seeds its device table: cameras record and notify,
        sensors notify, no delays.

        Raises, before anything is sent: ``UnsupportedError`` when the station's custom
        modes are *unknown* (:meth:`config_support`) or its mode list cannot be known;
        ``ValueError`` (a message a UI can show) when all three custom modes exist, the
        name is empty, longer than 30 characters or already used, or the icon or detail
        is out of range; :class:`~..exceptions.ConfigChangedError` when ``expect_revision``
        differs from the fresh read's.
        """
        return await self._configuration.async_create_custom_mode(
            name, icon=icon, detail=detail, expect_revision=expect_revision
        )

    async def async_rename_custom_mode(
        self,
        mode: GuardMode | str | int,
        name: str,
        *,
        icon: int | None = None,
        expect_revision: int | None = None,
    ) -> ModeInfo:
        """Rename custom mode ``mode`` (and change its icon when ``icon`` is given);
        returns it. One 1256 write (``operate_type`` 102) of the whole list, read fresh.

        Raises before anything is sent: ``UnsupportedError`` as
        :meth:`async_create_custom_mode`; ``ValueError`` for a built-in mode, a custom
        mode the station does not have, or a name or icon the app refuses;
        :class:`~..exceptions.ConfigChangedError` for a stale ``expect_revision``.
        """
        return await self._configuration.async_rename_custom_mode(
            mode, name, icon=icon, expect_revision=expect_revision
        )

    async def async_delete_custom_mode(
        self, mode: GuardMode | str | int, *, expect_revision: int | None = None
    ) -> None:
        """Delete custom mode ``mode``: one 1256 write (``operate_type`` 101) of the
        whole list without it, read fresh.

        Raises before anything is sent: ``UnsupportedError`` as
        :meth:`async_create_custom_mode`; ``ValueError`` for a built-in mode or one the
        station does not have; :class:`~..exceptions.ModeInUseError` (its ``reason`` a
        sentence a UI can show) when the mode is the station's current mode or the one
        in force, a schedule slot uses it or it is the schedule's mode outside every
        slot; :class:`~..exceptions.ConfigChangedError` for a stale ``expect_revision``.
        """
        return await self._configuration.async_delete_custom_mode(
            mode, expect_revision=expect_revision
        )

    async def async_set_schedule(
        self,
        schedule: Schedule,
        *,
        default_mode: GuardMode | str | int | None = None,
        expect_revision: int | None = None,
    ) -> tuple[Schedule | None, GuardMode | None]:
        """Replace the weekly schedule (1254, whole) and, when ``default_mode`` is given
        and differs, the mode outside every slot (1257); returns both as
        :attr:`config` shows them after the write.

        Build ``schedule`` from :class:`~..p2p.station_config_codecs.ScheduleSlot` entries:
        their ``ValueError`` (an end before the start, overlapping slots, a mode no slot can
        use) is the message a UI shows. The configuration is read fresh under the station's
        mode-list lock; nothing is sent for a part that already holds the value. The
        schedule goes as a JSON frame of type 1254, as the app sends it, confirmed as
        :meth:`~.configuration.StationConfiguration._async_confirm_param` says (a HomeBase
        3's dump does not carry it); the default as the app's scalar 1257 write, confirmed
        by the dump. A schedule change is alarm-affecting while Schedule is the selected
        mode.

        Raises before anything is sent: ``UnsupportedError`` when the schedule is
        *unknown* on the station (:meth:`config_support`); ``ValueError`` for a
        ``schedule`` that is not a :class:`Schedule`, a default no schedule can name, or
        a slot or default whose mode the station does not have (a custom mode it does
        not list); :class:`~..exceptions.ConfigChangedError` for a stale
        ``expect_revision``.
        """
        return await self._configuration.async_set_schedule(
            schedule, default_mode=default_mode, expect_revision=expect_revision
        )

    async def async_set_cross_camera_cameras(
        self, serials: Iterable[str] | None, *, expect_revision: int | None = None
    ) -> tuple[str, ...]:
        """Choose the cameras cross-camera tracking follows (1072); ``None`` chooses every
        camera of the station. Returns the choice :attr:`config` shows after the write.

        One write of the whole list (a 1350 sub-command whose payload is the list, as
        the app's handler sends it), read fresh under the station's cross-camera lock
        and confirmed by the parameter dump; nothing is sent when the station already
        holds the choice. The tracking switches (1065, 1069, 1070) are settings
        (:attr:`~..station_config.StationConfig.setting_keys`).

        Raises before anything is sent: ``UnsupportedError`` when cross-camera tracking
        is *unknown* on the station or a serial is not in :meth:`cross_camera_eligible`
        (a sensor, a keypad, another station's camera) or, for ``None``, when fewer than
        :data:`MIN_TRACKING_CAMERAS` are eligible; ``ValueError`` for a choice of fewer than
        :data:`MIN_TRACKING_CAMERAS` (the eufy app saves no smaller one) or a serial listed
        twice; :class:`~..exceptions.ConfigChangedError` for a stale
        ``expect_revision``.
        """
        return await self._configuration.async_set_cross_camera_cameras(
            serials, expect_revision=expect_revision
        )

    async def async_set_cross_camera_groups(
        self, groups: Iterable[Iterable[str]], *, expect_revision: int | None = None
    ) -> tuple[tuple[str, ...], ...]:
        """Replace the cross-camera tracking groups (1073), each a list of camera
        serials; returns the groups :attr:`config` shows after the write. Written and
        confirmed as :meth:`async_set_cross_camera_cameras` (``[{"value": [serial,
        ...]}, ...]``); ``[]`` removes every group.

        Raises before anything is sent: ``UnsupportedError`` when tracking groups are
        *unknown* on the station or a serial is not in :meth:`cross_camera_eligible`;
        ``ValueError`` for an empty group or a camera listed twice (in one group or in
        two); :class:`~..exceptions.ConfigChangedError` for a stale ``expect_revision``.
        """
        return await self._configuration.async_set_cross_camera_groups(
            groups, expect_revision=expect_revision
        )

    def cross_camera_eligible(self) -> tuple[str, ...]:
        """The serials of the paired devices cross-camera tracking can follow, by channel:
        the cameras and doorbells the eufy app offers in its camera list
        (:func:`~..devices.station_config_support.cross_camera_candidate`). The rule
        :meth:`async_set_cross_camera_cameras` and :meth:`async_set_cross_camera_groups`
        check a serial against, and what ``None`` chooses. No I/O."""
        return self._configuration.cross_camera_eligible()

    def target_mode_name(self, mode: GuardMode) -> str | None:
        """The name this station gives ``mode``, for a write that targets it (the guard
        mode, an arming-group member); None while its mode list is not known (no
        state yet, or no source carries the list).

        Raises ``UnsupportedError`` for a custom mode the known list does not define, and
        for Off unless the eufy app offers it on this station: its mode list holds Off, or
        the app adds it (:attr:`StationState.adds_off_mode`).
        """
        return self._configuration.target_mode_name(mode)

    async def async_set_mode_action(
        self,
        mode: GuardMode | str | int,
        flag: str,
        on: bool,
        *,
        device_sn: str | None = None,
        channel: int | None = None,
    ) -> int:
        """Turn one action of a paired device on or off for one guard mode — "sound this
        camera's siren in Away" is ``("away", "camera_siren", True)``; returns the mask now
        in effect.

        The setting is the device kind's ``<kind>_action_<mode>`` (``camera_action_away``),
        whose ``flags`` name the actions. The current mask is read fresh, one bit is
        changed with every other bit kept, and the mode table is written and confirmed by
        read-back; nothing is written when the flag is already as asked. Turning
        ``motion_sensor_respond`` off also turns ``notification`` and ``station_alarm``
        off (see :meth:`async_set_mode_actions`). A library write of the mask is proven
        on hardware; of the flag names, ``record``, ``notification`` and
        ``motion_sensor_respond`` are checked against the app display.

        Raises ``UnsupportedError`` where :meth:`config_support` grades mode tables
        *unknown*, for a mode without per-device actions (Schedule,
        Off, Disarmed, Geofence), a device whose kind is unknown or has no catalogued
        actions, or a flag its kind, cloud type and serial do not name (all before anything is
        sent); :class:`CurrentValueUnknownError` when the current mask cannot be read; and
        ``ValueError`` when both or neither target is given.
        """
        return await self._configuration.async_set_mode_action(
            mode, flag, on, device_sn=device_sn, channel=channel
        )

    # ── station configuration ────────────────────────────────────────────────

    @property
    def config(self) -> StationConfig | None:
        """The configuration of :attr:`state` (no I/O); None before the station's own
        block has arrived. See :class:`~..station_config.StationConfig`."""
        return self._configuration.config

    async def async_get_config(self, *, refresh: bool = False) -> StationConfig:
        """The station's configuration: modes, mode tables, schedule, cross-camera
        tracking, alarm and time settings, with sources and a revision.

        Built from :attr:`state` (the session's parameters and the cloud's copy); a
        station without a state yet is read first (:meth:`async_update`). ``refresh``
        reads the parameters fresh, waking a station reached on demand, then the cloud
        device list once (read-only) when the client gave this station that read. Raises
        the typed errors of those reads.
        """
        return await self._configuration.async_get_config(refresh=refresh)

    async def _read_back(self, param_id: int, channel: int) -> int | None:
        # A single dump can end before a camera's block arrives; retry a few times.
        for attempt in range(READBACK_ATTEMPTS):
            dump = await self.session.async_get_params(expect_channels=(channel,))
            block = dump.devices.get(channel, {})
            raw = block.get(param_id)
            if raw is not None:
                return report_value(raw, block.get(VIEW_MODE_PARAM))
            if attempt + 1 < READBACK_ATTEMPTS:
                await asyncio.sleep(READBACK_DELAY)
        return None

    # ── media and history ────────────────────────────────────────────────────

    async def async_fetch_image(self, path: str) -> bytes:
        """The bytes of :meth:`async_fetch_still`, whatever their format."""
        return await self.session.async_fetch_image(path)

    async def async_fetch_still(self, path: str, *, timeout: float | None = None) -> Still:
        """Download a still (an event's ``thumb_path`` or ``crop_path``) with its format.

        Check ``is_image`` before showing it: obfuscated stills are returned, not raised.
        """
        return await self.session.async_fetch_still(path, timeout=timeout)

    async def async_open_live(
        self,
        device_sn: str | None = None,
        *,
        channel: int | None = None,
        preset: int | None = None,
        wait: bool = False,
        lens_view: LensView | None = None,
        **kwargs: Any,
    ) -> LiveStream:
        """Open a paired camera's live stream (by serial or channel). Wakes a battery camera.

        On a HomeBase, a stream opened while the station session's slot is busy runs on an
        extra session, up to ``session.max_sessions - 1`` live streams; past that
        :class:`~..exceptions.LiveStreamLimitError`, or with ``wait`` a wait for a
        stream to end (see :meth:`~..p2p.session.StationSession.async_open_live`).

        With ``preset`` (needs ``device_sn``), the camera is first turned to that stored
        slot and the stream is opened straight after, so a battery camera stays awake
        through the turn; the first frames may show it turning. Checked before anything
        is sent, as :meth:`async_goto_preset`, and refused before the turn where the open
        would be (below); a go-to the camera refuses raises and opens nothing.

        A device the library sends no live open (where the eufy app streams it over
        WebRTC, or opens it in a way the library does not implement; see
        :meth:`live_support`) raises :class:`~..exceptions.UnsupportedError` before
        anything is sent.

        The open offers the media key the app would (:meth:`media_key_type`); pass
        ``media_key`` to override it.

        A camera whose handler sends the multi-camera open
        (:data:`~..devices.live_open.NVR_OPENS`) gets the layout ``lens_view`` of its
        lenses (:meth:`lenses`); without it the one the app's live page opens in
        (:func:`~..devices.live_view.default_lens_view`). Only a HomeBase 3 is sent the
        layout, as the app does; other stations and cameras ignore it.

        A device the eufy app streams over WebRTC behind this station opens on a
        WebRTC live call where the library sends its handler's open and stop there
        (:meth:`live_support`; needs ``EufySecurity(..., rtc=True)`` and the ``rtc``
        extra), its open carrying the layout as above (from the lens list the station
        holds). That stream is a :class:`~..rtc.live_stream.RtcLiveStream`, iterated and
        closed like a P2P :class:`~..p2p.session.media_stream.MediaStream` (both are a
        :class:`~..p2p.session.media_stream.LiveStream`); ``wait`` and the media key do
        not apply to it, and ``preset`` raises :class:`~..exceptions.UnsupportedError`.
        It opens after a live call a live image opened for itself on that camera ends,
        or raises :class:`~..exceptions.DeviceTimeoutError` when that call outlasts
        :data:`RTC_IMAGE_CALL_WAIT` (:meth:`async_camera_image`), which also counts the
        close of that call's connection (a TURN allocation on an unreachable TURN server
        can take 30 s and more to close). A station the eufy app reaches only over WebRTC
        carries one live call at a time: while another view is open or opening there, of any
        camera, the open raises :class:`~..exceptions.LiveCallBusyError` at once, and it
        waits as above for a live image's call of any camera, a view being closed and an
        open that was cancelled or failed.
        """
        ch = self._media_channel(device_sn, channel)
        device = self._device_on_channel(ch)
        if device is not None and preset is None and self._rtc_route(device.device_sn):
            return await self._rtc_view(device, ch, lens_view)
        if preset is not None:
            if device_sn is None:
                raise ValueError("preset needs device_sn")
            slot_channel = self._ptz.stored_slot(device_sn, preset)
            self._ptz.refuse_while_capturing(device_sn)
            self._refuse_live(device_sn)
            await self._ptz_recipe(
                goto_preset(preset), self._command_target(device_sn, slot_channel)
            )
        return await self._session_live(ch, wait=wait, lens_view=lens_view, **kwargs)

    @property
    def live_grid_cameras(self) -> int:
        """How many cameras the station shows in one live view
        (:meth:`async_open_live_grid`); 0 where it shows no such view. A station the eufy
        app reaches over WebRTC and whose model declares
        :data:`~..devices.live_view.MULTI_LIVE_SETTING`, by which the app offers its
        multi-camera page."""
        if self._rtc_slot is None or MULTI_LIVE_SETTING not in self._settings_by_key(self.serial):
            return 0
        return max_grid_cameras(self._product_code(self.serial))

    async def async_open_live_grid(self, device_sns: Sequence[str]) -> LiveStream:
        """One live stream of several paired cameras side by side, in the given order.

        The station composes the picture (:func:`~..devices.live_view.grid_view`), so it
        takes the station's one live call however many cameras it shows. It is silent and
        stands for no single camera's view: a live image of a camera in it raises
        :class:`~..exceptions.LiveCallBusyError`, as that of any other camera. The open is
        the station's own, whatever cameras it names.

        Raises :class:`~..exceptions.UnsupportedError` for a station without a grid
        (:attr:`live_grid_cameras`) and when one of the cameras has no WebRTC live view
        here, :class:`ValueError` for an empty list, a camera named twice or more than
        :attr:`live_grid_cameras`, all before anything is sent; else what
        :meth:`async_open_live` raises."""
        if not self.live_grid_cameras:
            raise UnsupportedError("the station shows no live view of several cameras")
        channels = [self.channel_for(sn) for sn in device_sns]
        view = grid_view(channels, self._product_code(self.serial))
        for sn in device_sns:
            if self._rtc_route(sn) is None:
                raise UnsupportedError(
                    f"{redact_serial(sn)}: "
                    + (self._live_refusal(sn, rtc=True) or "no WebRTC live call for this device"),
                    device_sn=sn,
                )
        device = self._device_on_channel(channels[0])
        if device is None:
            raise UnsupportedError(_NOT_PAIRED, device_sn=device_sns[0])
        return await self._rtc_view(device, _GRID_CHANNEL, view)

    async def _session_live(
        self, channel: int, *, lens_view: LensView | None = None, **kwargs: Any
    ) -> MediaStream:
        """The session's live open on ``channel``: the open the device's handler sends
        (:meth:`live_open`), the media key the app offers (:meth:`media_key_type`), and
        for a multi-camera open the view (``lens_view``, see :meth:`async_open_live`; its
        lens list read as :meth:`_read_lens_params` says). A device the library sends no
        open (:meth:`_live_refusal`) raises :class:`~..exceptions.UnsupportedError` before
        anything is sent."""
        device = self._device_on_channel(channel)
        mode = stop = view = None
        if device is not None:
            self._refuse_live(device.device_sn)
            mode = self._live_open_of(device.device_sn)
            stop = live_stop(
                self._product_code(device.device_sn), self._connect_type_of(device.device_sn)
            )
            if mode in NVR_OPENS:
                await self._read_lens_params(channel)
                lenses, source = self._lens_list(device)
                view = self._app_live_view(device, channel, lenses, lens_view)
                _LOGGER.debug(
                    "%s: channel %d view %s, lens list %s (%d)",
                    self._log_name,
                    channel,
                    view.view.value,
                    source.value,
                    len(lenses),
                )
        kwargs.setdefault("media_key", self.media_key_type(channel))
        order = next(self._open_order)
        stream = await self.session.async_open_live(
            channel, live_open=mode, live_stop=stop, live_view=view, **kwargs
        )
        if view is not None:
            self._record_view(channel, order, stream, view.view)
        return stream

    def _app_live_view(
        self, device: CloudDevice, channel: int, lenses: Sequence[Lens], lens_view: LensView | None
    ) -> LiveView:
        """The live view ``lens_view`` of ``device`` (default:
        :func:`~..devices.live_view.default_lens_view`) as the app's player opens it
        (:func:`~..devices.live_view.player_view`)."""
        view = live_view(channel, lenses, lens_view or default_lens_view(lenses))
        devices = map(route_device, (self.device, *self.sub_devices))
        return player_view(view, device.device_sn, devices)

    def _still_open_views(self, channel: int) -> list[tuple[int, LiveStream, LensView]]:
        """``channel``'s recorded live views that are still open, in open order; the
        closed ones are dropped from the record."""
        views = [v for v in self._open_views.get(channel, ()) if not v[1].closed]
        if views:
            self._open_views[channel] = views
        else:
            self._open_views.pop(channel, None)
        return views

    def _record_view(self, channel: int, order: int, stream: LiveStream, view: LensView) -> None:
        """Record live view ``stream`` on ``channel`` with its layout ``view``, at its open's
        place (``order``, taken as the open was sent): an open that completes after a later
        one does not stand for the layout sent last."""
        views = self._still_open_views(channel)
        bisect.insort(views, (order, stream, view), key=lambda v: v[0])
        self._open_views[channel] = views

    def _open_lens_view(self, channel: int) -> LensView | None:
        """The layout of the live view on ``channel`` whose open was sent last among those
        still open, as that open sent it; None when none is open or its open sent no
        layout. A second stream on a busy channel and a later view closed first leave the
        earlier view's layout in force."""
        views = self._still_open_views(channel)
        return views[-1][2] if views else None

    def lenses(self, device_sn: str) -> tuple[Lens, ...]:
        """The lenses ``device_sn`` lists (:data:`~..devices.live_view.LENS_LIST_PARAM`),
        as the app reads its device's parameters: the value the station reported, else
        the cloud's snapshot (:class:`~..devices.live_view.LensSource`). ``()`` for an
        unknown device or none listed; a cache load keeps no paired device's snapshot
        until the next device-list fetch."""
        device = next(
            (d for d in (self.device, *self.sub_devices) if d.device_sn == device_sn), None
        )
        return () if device is None else self._lens_list(device)[0]

    def _sends_layout(self, device: CloudDevice) -> bool:
        """Whether ``device``'s live open carries a layout: a multi-camera open behind a
        HomeBase 3, the only station the app sends one."""
        return self.session.homebase3 and self._live_open_of(device.device_sn) in NVR_OPENS

    async def _read_lens_params(self, channel: int) -> None:
        """Read the station's parameters before the open of a camera sent a layout
        (:meth:`_sends_layout`) when the session holds none of ``channel``'s: at most once
        per channel and connection, and not while the camera's wake backs off. Concurrent
        opens of a channel wait for one read. A read the station answered, or left
        unanswered for :data:`LENS_READ_TIMEOUT` on a working link, counts for the
        connection; one that did not reach the station, or was cancelled, does not. A
        failed read leaves the cloud's lens list, or none."""
        async with self._lens_read_locks.setdefault(channel, asyncio.Lock()):
            if not self._lens_read_due(channel):
                return
            try:
                await self.session.async_get_params(
                    timeout=LENS_READ_TIMEOUT, expect_channels=(channel,)
                )
            except DeviceTimeoutError as err:
                # Asking again on this link would delay every open by the same wait.
                _LOGGER.debug(
                    "%s: lens list read unanswered: %s; using the cloud/none", self._log_name, err
                )
            except EufySecurityError as err:
                _LOGGER.debug(
                    "%s: lens list read failed: %s; using the cloud/none", self._log_name, err
                )
                return
            self._lens_reads[channel] = self.session.link_generation

    def _lens_read_due(self, channel: int) -> bool:
        """Whether :meth:`_read_lens_params` reads for ``channel`` now."""
        device = self._device_on_channel(channel)
        session = self.session
        return not (
            device is None
            or not self._sends_layout(device)
            or (session.connected and self._lens_reads.get(channel) == session.link_generation)
            or session.wake_backoff_left(channel) > 0
            or any(dev == channel for dev, _ in session.params)
        )

    def _lens_list(self, device: CloudDevice) -> tuple[tuple[Lens, ...], LensSource]:
        """``device``'s lens list and its source (see :meth:`lenses`). A station value
        that does not parse lists none, as the app's decode of it does; a cloud value the
        session holds (newest snapshot) comes before the device's own copy."""
        channel = self._channel_of(device)
        if channel is not None:
            key = (channel, LENS_LIST_PARAM)
            held = self.session.params.get(key)
            if held is not None:
                cloud = self.session.param_origins.get(key) is ParamOrigin.CLOUD
                return parse_lenses(held), LensSource.CLOUD if cloud else LensSource.STATION
        value = next((p.value for p in device.cloud_params if p.param_id == LENS_LIST_PARAM), None)
        if value is None:
            return (), LensSource.NONE
        return parse_lenses(value), LensSource.CLOUD

    def _channel_of(self, device: CloudDevice) -> int | None:
        """The channel ``device`` is addressed on (the station's own when standalone)."""
        return own_channel(device) if device is self.device else device.channel

    def _device_on_channel(self, channel: int) -> CloudDevice | None:
        """The device addressed on ``channel`` (the station itself when standalone)."""
        return next(
            (d for d in (self.device, *self.sub_devices) if self._channel_of(d) == channel),
            None,
        )

    def _is_paired(self, device_sn: str) -> bool:
        """Whether ``device_sn`` is this station or a device paired to it."""
        return any(d.device_sn == device_sn for d in (self.device, *self.sub_devices))

    def _connect_type_of(self, device_sn: str) -> ConnectType:
        """How the app reaches ``device_sn``: on its own (this station's own serial when
        standalone) or through this station."""
        if device_sn == self.serial and self.is_standalone:
            return ConnectType.SINGLE
        return connect_type(self.serial, device_sn)

    def app_uses_webrtc(self, device_sn: str) -> bool:
        """Whether the eufy app reaches ``device_sn`` (this station or a device paired to
        it) over WebRTC rather than P2P (:func:`~..devices.webrtc.app_uses_webrtc`, from
        the thing descriptions, the serials and the firmware of this station and its
        devices). That is the app's route, not the library's: :meth:`live_route` says how
        the library carries the device's live stream."""
        return app_uses_webrtc(device_sn, map(route_device, (self.device, *self.sub_devices)))

    def live_route(self, device_sn: str) -> LiveRoute:
        """How the library carries a live stream of ``device_sn`` here (live view,
        ``LIVE`` image, live snapshot): :attr:`~..devices.live_open.LiveRoute.RTC_CALL` on
        a WebRTC live call (:meth:`_rtc_route`), else
        :attr:`~..devices.live_open.LiveRoute.P2P` on this station's session.
        :attr:`~..devices.live_open.LiveRoute.NONE` where it opens none: a device not
        paired here, an open the library refuses (:meth:`live_support` then says why) or,
        without a live call, a session whose link carries no media (a WebRTC station link).
        A paired device with no live stream of its own (a sensor, the station itself) reads
        ``P2P``, as :meth:`live_support` treats a model without a recorded open: the library
        still tries its open."""
        if not self._is_paired(device_sn) or self._live_refusal(device_sn, rtc=True) is not None:
            return LiveRoute.NONE
        if self._rtc_route(device_sn) is not None:
            return LiveRoute.RTC_CALL
        return LiveRoute.P2P if self.session.carries_media else LiveRoute.NONE

    def _live_open_of(self, device_sn: str) -> LiveOpen | None:
        """The live open the library sends ``device_sn``."""
        return library_live_open(
            self._product_code(device_sn),
            self._connect_type_of(device_sn),
            over_webrtc=self.app_uses_webrtc(device_sn),
        )

    def _over_webrtc(self, device_sn: str, sends: str) -> str | None:
        """The reason the library does not send ``device_sn`` what the eufy app ``sends``
        (a phrase such as ``"streams"``) where the app reaches it over WebRTC
        (:meth:`app_uses_webrtc`), every command included; None where it does not."""
        if not self.app_uses_webrtc(device_sn):
            return None
        return (
            f"the eufy app {sends} a {self._product_code(device_sn)} {self._where(device_sn)} "
            "over WebRTC, which this library does not implement"
        )

    def _where(self, device_sn: str) -> str:
        """How a reason names ``device_sn``'s connection: on its own or behind a station."""
        connect = self._connect_type_of(device_sn)
        return (
            "on its own" if connect is ConnectType.SINGLE else f"behind a {connect.value} station"
        )

    @property
    def _rtc_slot(self) -> LiveSlot | None:
        """The one live call of a station reached only over WebRTC
        (:class:`~..rtc.station_live.LiveSlot`); None where live calls have no such limit."""
        slot: LiveSlot | None = getattr(self._rtc_live, "slot", None)
        return slot

    def _outdated_link(self, device_sn: str) -> str | None:
        """Why a device that is its own station has no live view until the client is built
        again: the eufy app reaches it over WebRTC from a firmware on, and the record moved
        across that bound after its station was built, so the station's link is of the other
        kind. None for any other device."""
        if self._rtc_live is None or self._connect_type_of(device_sn) is not ConnectType.SINGLE:
            return None
        over_webrtc = self.app_uses_webrtc(device_sn)
        if over_webrtc == (self._rtc_slot is not None):
            return None
        listed, built = ("WebRTC", "P2P") if over_webrtc else ("P2P", "WebRTC")
        return (
            f"the eufy app streams a {self._product_code(device_sn)} on its own over {listed} "
            f"at its listed firmware, and this station was built over {built}: build the "
            "client again"
        )

    def _rtc_route(self, device_sn: str) -> tuple[LiveOpen, LiveStop] | None:
        """The open and stop the library sends ``device_sn`` on a WebRTC live call: where
        the eufy app streams it over WebRTC (:meth:`app_uses_webrtc`), behind this station or
        as its own, and the library builds the open and stop its handler sends there
        (:func:`~..devices.live_open.rtc_live_open`), given a live-call opener
        (``rtc_live``) and a link of that kind (:meth:`_outdated_link`). None otherwise."""
        if self._rtc_live is None or not self.app_uses_webrtc(device_sn):
            return None
        if self._outdated_link(device_sn) is not None:
            return None
        return rtc_live_open(self._product_code(device_sn), self._connect_type_of(device_sn))

    async def _rtc_view(
        self, device: CloudDevice, channel: int, lens_view: LensView | LiveView | None
    ) -> LiveStream:
        """A live view of ``device`` on a WebRTC live call (:meth:`_rtc_open`). A live
        image never places a call beside a live view of that camera: a call a live image
        opened for itself on ``channel`` ends first (waited for at most
        :data:`RTC_IMAGE_CALL_WAIT`, then :class:`~..exceptions.DeviceTimeoutError`), and a
        live image asked while this open is under way waits for it and takes its keyframe
        from this call (:meth:`_rtc_live_image`). A ``lens_view`` that is a
        :class:`~..devices.live_view.LiveView` is a grid (:meth:`async_open_live_grid`), the
        view of no camera.

        A station with one live call (:attr:`_rtc_slot`) raises
        :class:`~..exceptions.LiveCallBusyError` at once while another view is open or
        opening there; the wait is then for a live image's call of any camera, for the stop
        of a view being closed, or for the teardown of an open that was cancelled or failed."""
        slot = self._rtc_slot
        if slot is not None and self._rtc_viewed(slot):
            slot.refuse()
        opening = _ViewOpen()
        torn_down = self._rtc_teardowns()
        opens = self._rtc_view_opens.setdefault(channel, [])
        opens.append(opening)
        awaited = f"a live image's call on channel {channel}"
        try:
            try:
                async with asyncio.timeout(RTC_IMAGE_CALL_WAIT):
                    if slot is not None:
                        if torn_down or (slot.holder is not None and not slot.holder.image):
                            awaited = "the live view before this one"
                        if torn_down or slot.holder is not None:
                            _LOGGER.debug(
                                "%s: live view on channel %d waits for the end of %s",
                                self._log_name,
                                channel,
                                awaited,
                            )
                        for other in torn_down:
                            await other.done.wait()
                        while slot.holder is not None:
                            await slot.wait_freed()
                        opening.hold = slot.take(channel, image=False)
                    else:
                        while (image_call := self._rtc_image_calls.get(channel)) is not None:
                            await image_call.wait()
            except TimeoutError:
                raise DeviceTimeoutError(
                    f"{awaited} did not end within {RTC_IMAGE_CALL_WAIT:g}s",
                    device_sn=device.device_sn,
                ) from None
            return await self._rtc_open(device, channel, lens_view, opening.hold)
        finally:
            opening.done.set()
            opens.remove(opening)
            if not opens:
                del self._rtc_view_opens[channel]

    def _rtc_teardowns(self) -> list[_ViewOpen]:
        """The live view opens that were cancelled or failed and are still torn down."""
        return [o for opens in self._rtc_view_opens.values() for o in opens if o.ending]

    def _rtc_viewed(self, slot: LiveSlot) -> bool:
        """Whether a live view is open on the station's one live call, or an open goes on."""
        opens = [o for opens in self._rtc_view_opens.values() for o in opens]
        if any(not o.ending for o in opens):
            return True
        return slot.viewing and all(o.hold is not slot.holder for o in opens)

    async def _rtc_open(
        self,
        device: CloudDevice,
        channel: int,
        lens_view: LensView | LiveView | None,
        hold: LiveHold | None = None,
    ) -> LiveStream:
        """The live view of ``device`` on a WebRTC live call (:meth:`_rtc_route`), in the
        layout ``lens_view`` of its lenses as :meth:`_session_live` opens it, from the lens
        list the station holds (no parameter read). ``hold``: the station's one live call,
        taken for this open (:attr:`_rtc_slot`); the station's session connects first, and
        the hold is released when this raises."""
        try:
            if hold is not None:
                hold.connecting = asyncio.current_task()
                await self.session.async_connect()
                hold.connecting = None
            return await self._rtc_placed(device, channel, lens_view, hold)
        except BaseException:
            if hold is not None:
                hold.release()
            raise

    async def _rtc_placed(
        self,
        device: CloudDevice,
        channel: int,
        lens_view: LensView | LiveView | None,
        hold: LiveHold | None,
    ) -> LiveStream:
        """:meth:`_rtc_open` on the login as it is. A grid takes the open and stop of the
        station's own handler, not those of a camera in it."""
        from ..rtc.live_call import (  # noqa: PLC0415 - the rtc package, on use only
            ENCRYPTING_STATIONS,
            rtc_open_command,
            rtc_stop_command,
        )

        grid = lens_view if isinstance(lens_view, LiveView) else None
        code = self._product_code(device.device_sn if grid is None else self.serial)
        connect = self._connect_type_of(device.device_sn)
        opener = self._rtc_live
        route = self._rtc_route(device.device_sn) if grid is None else rtc_live_open(code, connect)
        marks = rtc_live_marks(code, connect)
        if opener is None or route is None or marks is None:
            raise UnsupportedError(
                self._live_refusal(device.device_sn, rtc=True)
                or "no WebRTC live call for this device"
            )
        mode, stop = route
        firmware = self.device.main_sw_version

        def route_of(mark: int) -> Callable[[Recipe], RtcCommandRoute]:
            def decide(recipe: Recipe) -> RtcCommandRoute:
                return command_route(
                    station_sn=self.serial,
                    firmware=firmware,
                    cmd=int(recipe.cmd),
                    sub_cmd=None if recipe.sub_cmd is None else int(recipe.sub_cmd),
                    mark=mark,
                )

            return decide

        account_id = await opener.account_id()
        if isinstance(lens_view, LiveView):
            view = lens_view
        else:
            lenses, _source = self._lens_list(device)
            view = self._app_live_view(device, channel, lenses, lens_view)
        _LOGGER.debug(
            "%s: live open %s on a WebRTC live call, channel %d, %s stop",
            self._log_name,
            mode.value,
            channel,
            stop.value,
        )

        def open_command(msg_id: int) -> LiveCommand:
            return rtc_open_command(
                mode,
                channel,
                account_id,
                view,
                msg_id,
                route_of=route_of(marks[0]),
                solo=is_solo(self.serial, firmware),
            )

        encrypted = self.serial[:5] in ENCRYPTING_STATIONS
        on_slot: dict[str, Any] = {}
        if hold is not None:
            from ..rtc.station_live import seals_frames  # noqa: PLC0415 - as above

            encrypted = seals_frames(self.serial, firmware)
            on_slot["hold"] = hold
        stop_channel = channel if grid is None else _GRID_STOP_CHANNEL
        stop_command = rtc_stop_command(stop, stop_channel, account_id, route_of=route_of(marks[1]))
        order = next(self._open_order)
        stream = await opener.open(
            channel=channel,
            open_command=open_command,
            stop_command=replace(stop_command, channel=stop_channel),
            encrypted=encrypted,
            sealed=seals_commands(self.serial, firmware),
            **on_slot,
        )
        if grid is None:
            self._record_view(channel, order, stream, view.view)
        return stream

    def _live_refusal(self, device_sn: str, *, rtc: bool = False) -> str | None:
        """Why the library sends ``device_sn`` no live open on this station, or None when
        it sends one: the eufy app streams the device over WebRTC (unless ``rtc`` and the
        library opens a WebRTC live call for it, :meth:`_rtc_route`), the device's handler
        opens it there in a way the library does not implement, or the station's link is not
        the kind the device's firmware needs (:meth:`_outdated_link`). The one decision
        behind :meth:`live_support`'s ``UNKNOWN`` and every refused live open."""
        if (outdated := self._outdated_link(device_sn)) is not None:
            return outdated
        if rtc and self._rtc_route(device_sn) is not None:
            return None
        if self._rtc_slot is not None and self.app_uses_webrtc(device_sn):
            return (
                f"the eufy app streams a {self._product_code(device_sn)} "
                f"{self._where(device_sn)} over WebRTC with a live open this library does "
                "not send"
            )
        routed = self._over_webrtc(device_sn, "streams")
        if routed is not None:
            return routed
        code = self._product_code(device_sn)
        if self._live_open_of(device_sn) is None and has_live_open(code):
            return (
                f"the eufy app opens a {code} live stream {self._where(device_sn)} in a way "
                "this library does not implement"
            )
        return None

    def _refuse_live(self, device_sn: str) -> None:
        """Raise ``UnsupportedError`` with :meth:`_live_refusal`'s reason; nothing is sent."""
        reason = self._live_refusal(device_sn)
        if reason is not None:
            raise UnsupportedError(reason)

    def live_support(self, device_sn: str) -> Evidence:
        """How well a live stream of ``device_sn`` is supported (live view, live image).

        ``UNKNOWN`` with the reason for a device not paired here, and wherever the library
        refuses the open: where the eufy app streams the device over WebRTC
        (:meth:`app_uses_webrtc`) and the library opens no WebRTC live call for it, the
        device's handler opens it there in a way the library does not implement, or a
        firmware update moved a device on its own between P2P and WebRTC after this station
        was built (:class:`~..events.DevicesChanged` names it in ``firmware``; a client built
        again reaches it the other way).
        ``DECLARED`` where the library opens the WebRTC live call (:meth:`_rtc_route`;
        the live image comes from it too). Otherwise
        :attr:`~..devices.support.Support.VERIFIED` from the model's profile; else
        ``DECLARED`` when the library sends the open the device's handler sends under
        this station (:func:`~..devices.live_open.library_live_open`, generated from the
        eufy app's handlers); else the model profile's own entry, or ``UNKNOWN`` for a
        model without a recorded open, whose open the library still tries.
        """
        if not self._is_paired(device_sn):
            return Evidence(Support.UNKNOWN, _NOT_PAIRED)
        refusal = self._live_refusal(device_sn, rtc=True)
        if refusal is not None:
            return Evidence(Support.UNKNOWN, refusal)
        if (route := self._rtc_route(device_sn)) is not None:
            code = self._product_code(device_sn)
            return Evidence(
                Support.DECLARED,
                f"the eufy app streams a {code} {self._where(device_sn)} over WebRTC; its "
                f"handler's open and stop over WebRTC are the library's "
                f"{route[0].value} open and {route[1].value} stop "
                f"(eufy app {live_open_app_version()})",
            )
        profile = own_profile(device_sn)
        listed = None if profile is None else profile.capabilities.get(Capability.LIVE_STREAM)
        if listed is not None and listed.support is Support.VERIFIED:
            return listed
        code = self._product_code(device_sn)
        mode = self._live_open_of(device_sn)
        if mode is not None:
            connect = self._connect_type_of(device_sn)
            return Evidence(
                Support.DECLARED,
                f"the {code} handler's open_live_stream under {connect.value} is the "
                f"library's {mode.value} open (eufy app {live_open_app_version()})",
            )
        return listed or Evidence(
            Support.UNKNOWN, f"no live open recorded for {code or 'this model'}"
        )

    def preset_image_support(self, device_sn: str) -> Evidence:
        """How well :meth:`async_preset_image` is supported for ``device_sn``: it turns the
        camera to a preset and takes the picture from live video, so it needs both. The
        weaker of :meth:`ptz_support` for
        :attr:`~..devices.capabilities.Capability.PTZ_PRESETS` and :meth:`live_support`,
        with that one's reason (presets first on a tie). Where this is ``UNKNOWN`` because
        of either, the call raises ``UnsupportedError`` before the camera turns, except
        for a model without a recorded live open, which it still tries.
        """
        grades = tuple(Support)
        return max(
            (self.ptz_support(device_sn, Capability.PTZ_PRESETS), self.live_support(device_sn)),
            key=lambda evidence: grades.index(evidence.support),
        )

    def ptz_support(self, device_sn: str, capability: Capability) -> Evidence:
        """How well pan/tilt (:attr:`~..devices.capabilities.Capability.PTZ_CONTROL`),
        presets (``PTZ_PRESETS``) or picture zoom (``PTZ_ZOOM``) of ``device_sn`` is
        supported through this station.

        ``UNKNOWN`` with the reason for a device not paired here, when the device's
        thing description lacks an action of the capability
        (:data:`~..devices.capabilities.PTZ_ACTIONS`), where the eufy app sends the
        device's commands over WebRTC (:meth:`app_uses_webrtc`), or where the library
        does not send an action as the device's handler does under this station
        (:mod:`..devices.ptz`, generated from the eufy app's handlers); else
        :attr:`~..devices.support.Support.VERIFIED` from the model's profile; else
        ``DECLARED``. A model without recorded handler actions keeps its profile's own
        entry. Where this is ``UNKNOWN``, the capability's methods raise
        ``UnsupportedError`` before sending. Raises ``ValueError`` for a capability that
        is not one of the three.
        """
        return self._ptz.ptz_support(device_sn, capability)

    def ptz_action_support(self, device_sn: str, action: PtzAction) -> Evidence:
        """How well the preset slot edit ``action`` (store, delete, default change, slot
        picture) of ``device_sn`` is supported through this station.

        ``UNKNOWN`` with the reason when a capability the action needs
        (:data:`~..devices.capabilities.PTZ_ACTION_NEEDS`) is ``UNKNOWN`` under
        :meth:`ptz_support`, or when the device's thing description does not declare the
        action or the library does not send it as the device's handler does under this
        station (:mod:`..devices.ptz`); else :attr:`~..devices.support.Support.VERIFIED`
        from the model's profile; else ``DECLARED``. A model without recorded handler
        actions takes the weakest grade of the capabilities it needs. Where this is
        ``UNKNOWN``, the action's method raises
        :class:`~..exceptions.PtzActionUnsupportedError` (the action) or
        ``UnsupportedError`` (a capability) before sending.
        """
        return self._ptz.ptz_action_support(device_sn, action)

    def talkback(self, device_sn: str) -> Talkback | None:
        """Talkback to ``device_sn`` as the eufy app does it, from the generated table
        (:mod:`..devices.talkback`): whether the app offers it (the start action's
        conditions for this device, the account's country among them), the route (WebRTC
        where :meth:`app_uses_webrtc`, else P2P), the handler's start and stop under this
        station (over WebRTC with the call each rides, by this station's command rule), the
        speaker mode and codec, the audio format, and ``target``: this
        station's serial and the device's channel, the camera the descriptor may talk to
        (None where the cloud reports no channel). None for a device not paired here or
        whose thing description declares no talkback. Sync, no I/O."""
        if not self._is_paired(device_sn):
            return None
        spec = talkback_spec(self._product_code(device_sn))
        if spec is None:
            return None
        descriptor = talkback_of(
            spec,
            self._condition_unit(device_sn),
            self._connect_type_of(device_sn),
            over_webrtc=self.app_uses_webrtc(device_sn),
        )
        if descriptor.route is TalkbackRoute.WEBRTC:
            calls = [
                None if r is None else talk_call(r, self.serial, self.device.main_sw_version)
                for r in (descriptor.start, descriptor.stop)
            ]
            descriptor = replace(descriptor, start_call=calls[0], stop_call=calls[1])
        try:
            channel = self.channel_for(device_sn)
        except UnsupportedError:
            return descriptor
        return replace(descriptor, target=(self.session.serial, channel))

    def talkback_support(self, device_sn: str) -> Evidence:
        """How well talkback to ``device_sn`` is described for the library (:meth:`talkback`).

        ``UNKNOWN`` with the reason for a device not paired here, one whose thing
        description declares no talkback, where the eufy app does not offer it to this
        device or the client cannot tell (the account's country unknown), where the app
        talks to it over WebRTC and the library opens no live call to it (:meth:`live_route`),
        where the handler's start or stop has no library form,
        where the mode is unknown or half duplex over P2P declares a codec other than AAC-LC
        (no audio format described), and where the cloud reports no channel for the device
        (the descriptor names no camera). Otherwise ``DECLARED`` (generated from the eufy
        app's thing descriptions and handlers), in full or half duplex (push-to-talk): not
        verified on hardware. A switched-off speaker or microphone is state, not support:
        :meth:`talkback_blockers`.
        """
        if not self._is_paired(device_sn):
            return Evidence(Support.UNKNOWN, _NOT_PAIRED)
        code = self._product_code(device_sn)
        name = code or "this model"
        talk = self.talkback(device_sn)
        if talk is None:
            return Evidence(
                Support.UNKNOWN, f"the {name} thing description declares no {TALKBACK_ACTION}"
            )
        on_live_call = self._rtc_route(device_sn) is not None
        if (talk.supported_rtc_format if on_live_call else talk.supported_p2p_format) is None:
            if talk.offered is not True:
                unit = self._condition_unit(device_sn)
                return Evidence(
                    Support.UNKNOWN,
                    f"the eufy app offers talkback on a {name} only under its {TALKBACK_ACTION} "
                    f"conditions ({'cannot tell' if talk.offered is None else 'not met'}: "
                    f"country {unit.country or 'unknown'})",
                )
            routed = self._over_webrtc(device_sn, "talks to")
            if routed is not None and not on_live_call:
                return Evidence(Support.UNKNOWN, routed)
            if not talk.skip_command and (talk.start is None or talk.stop is None):
                return Evidence(
                    Support.UNKNOWN,
                    f"the {name} handler starts or stops talkback {self._where(device_sn)} in a "
                    "way this library does not implement",
                )
            # Past the route check only the mode, and over P2P the half-duplex codec, leave
            # the format unset (talkback_of).
            if talk.duplex is TalkbackDuplex.HALF:
                audio = (
                    "audio the client cannot tell"
                    if talk.codec is None
                    else f"{talk.codec.value} audio"
                )
                return Evidence(
                    Support.UNKNOWN,
                    f"the eufy app talks to a {name} in half duplex with {audio}, which this "
                    "library does not send",
                )
            return Evidence(
                Support.UNKNOWN,
                f"the eufy app talks to a {name} in an unknown mode, whose audio this library "
                "does not describe",
            )
        if talk.target is None:
            return Evidence(Support.UNKNOWN, f"the cloud reports no channel for this {name}")
        commands = (
            "without a start or stop command"
            if talk.skip_command or talk.start is None or talk.stop is None
            else f"with start {recipe_ids(talk.start)} and stop {recipe_ids(talk.stop)}"
        )
        mode = "half duplex (push-to-talk)" if talk.push_to_talk else "full duplex"
        return Evidence(
            Support.DECLARED,
            f"the eufy app talks to a {name} {self._where(device_sn)} over "
            f"{'WebRTC' if on_live_call else 'P2P'} in {mode} "
            f"{commands} (declared, eufy app; not verified on hardware)",
        )

    def talkback_blockers(self, device_sn: str) -> tuple[TalkbackBlocker, ...]:
        """The device settings that keep the eufy app's bottom-menu talk button from
        starting talkback on ``device_sn``, from the state already read (no I/O), in
        :class:`TalkbackBlocker` order: ``SPEAKER_OFF`` while ``speaker_on_off`` reads off,
        ``MICROPHONE_OFF`` while ``microphone_on_off`` does (the app then says audio is
        disabled). The app's hold-to-talk button does not check them.

        A switch reads as the app reads it: the device's P2P block over the cloud's copy,
        and the model's default (the thing description's) where neither reports it; a
        default of off is a blocker until the device reports on. Empty before the
        station's state is read, for a device not paired here, and for a setting the
        model does not have (the app reads it as on). Talkback itself does not check
        them: show the reason, or hide the control, before a press.
        """
        if self.state is None:
            return ()
        device = next(
            (d for d in (self.device, *self.sub_devices) if d.device_sn == device_sn), None
        )
        if device is None:
            return ()
        params = self._reported_params(device) or {}
        settings = self._settings_by_key(device_sn)
        blockers: list[TalkbackBlocker] = []
        for key, blocker in BLOCKER_SETTINGS.items():
            setting = settings.get(key)
            if setting is None or setting.read_param is None:
                continue
            reported = params.get(setting.read_param)
            value = setting.default if reported is None else setting.decode(reported, params)
            if value is False:
                blockers.append(blocker)
        return tuple(blockers)

    def quick_response_support(self, device_sn: str) -> Evidence:
        """How well playing a doorbell quick response on ``device_sn``
        (:meth:`async_play_quick_response`) is supported through this station.

        ``UNKNOWN`` with the reason for a device not paired here, when the device's thing
        description does not declare the play action, the eufy app offers it only under
        conditions the device does not meet (for some doorbells the station kinds and each
        one's lowest firmware; a missing firmware is below every bound), its handler sends
        no play request, or the eufy app reaches the device over WebRTC
        (:meth:`app_uses_webrtc`). Otherwise ``DECLARED``
        (generated from the eufy app's thing descriptions and handlers,
        :mod:`..devices.quick_response`): the play is not verified on hardware. Where this
        is ``UNKNOWN``, the quick-response methods raise
        :class:`~..exceptions.QuickResponseUnsupportedError` before sending.
        """
        return self._quick_response.support(device_sn)

    def quick_response_list_support(self, device_sn: str) -> Evidence:
        """How well reading ``device_sn``'s quick responses (:meth:`async_quick_responses`)
        is supported: as :meth:`quick_response_support`, and ``UNKNOWN`` also for a device
        that holds no list (its thing description declares no list action) or whose list
        action's own conditions fail. A device without a list still plays a response by
        its id."""
        return self._quick_response.support(device_sn, LIST_ACTION)

    def quick_responses(self, device_sn: str) -> tuple[QuickResponse, ...] | None:
        """``device_sn``'s quick responses as last read by :meth:`async_quick_responses`;
        None before the first read. Sync, no I/O."""
        return self._quick_response.cached(device_sn)

    async def async_quick_responses(self, device_sn: str) -> tuple[QuickResponse, ...]:
        """Read the quick responses ``device_sn`` holds, in its order, and keep them for
        :meth:`quick_responses`.

        A 1350 query answered by a 1351 notify carrying the list (**[declared: eufy app]**);
        a list notify naming another device's channel is skipped. A list the eufy app would
        show as empty (an entry without a usable id, name or path) is read as no responses,
        with a throttled warning. Raises
        :class:`~..exceptions.QuickResponseUnsupportedError` before sending (see
        :meth:`quick_response_list_support`), :class:`~..exceptions.CommandRejectedError`
        (:class:`~..exceptions.CommandUnsupportedError`,
        :class:`~..exceptions.AccountRejectedError`) for a refusing command receipt, and
        :class:`~..exceptions.DeviceTimeoutError` when no list arrives in time.
        """
        return await self._quick_response.async_list(device_sn)

    async def async_play_quick_response(self, device_sn: str, voice_id: int) -> None:
        """Play quick response ``voice_id`` on the doorbell ``device_sn``.

        The ECB scalar 1706 carrying ``voice_id`` on the device's channel (**[declared:
        eufy app]**). Returns when the station's result code is 0: the station took the
        command; nothing reports that the doorbell played it. Any 32-bit int is sent; take
        ids from :meth:`async_quick_responses`, as the eufy app does. Raises ``ValueError``
        for another ``voice_id``, :class:`~..exceptions.QuickResponseUnsupportedError`
        before sending (see :meth:`quick_response_support`),
        :class:`~..exceptions.CommandRejectedError` with the station's result code
        (:class:`~..exceptions.CommandUnsupportedError` for -103,
        :class:`~..exceptions.AccountRejectedError` for -104), and
        :class:`~..exceptions.CommandNotAppliedError` or
        :class:`~..exceptions.DeviceTimeoutError` when no result comes back.
        """
        await self._quick_response.async_play(device_sn, voice_id)

    def motion_activity_support(self, device_sn: str) -> Evidence:
        """Support for local motion timestamp observations. Sync, no I/O."""
        if not self._is_paired(device_sn):
            return Evidence(Support.UNKNOWN, _NOT_PAIRED)
        return motion_activity_support(self._product_code(device_sn))

    def motion_test_mode_support(self, device_sn: str) -> Evidence:
        """Support for walk-test mode. Sync, no I/O."""
        return self._motion_sensor.motion_test_mode_support(device_sn)

    def motion_test_mode(self, device_sn: str) -> bool | None:
        """Last reported walk-test state, not a live query."""
        return self._motion_sensor.motion_test_mode(device_sn)

    async def async_set_motion_test_mode(
        self, device_sn: str, enabled: bool, *, timeout: float = 15.0
    ) -> CommandOutcome:
        """Enter or exit walk-test mode with fresh work-mode confirmation.

        The timeout covers the send and confirmation together after the
        motion-sensor operation lock is acquired. Neither guard mode nor
        React to motion is a prerequisite.
        """
        return await self._motion_sensor.async_set_motion_test_mode(
            device_sn, enabled, timeout=timeout
        )

    def config_support(self, feature: StationFeature) -> Evidence:
        """How well the station configuration ``feature`` is supported on this station:
        :func:`~..devices.station_config_support.config_support` for its product code,
        serial and the firmware of its device-list record (a station below the app's
        firmware gate is ``UNKNOWN``, and so are the mode tables of a camera on its own
        that the app reaches only over WebRTC).
        ``feature.alarm_affecting`` says whether a write needs the user's confirmation.
        """
        return station_config_support(
            self._product_code(self.serial),
            feature,
            firmware=self.device.main_sw_version,
            serial=self.serial,
        )

    @property
    def local_events(self) -> Evidence:
        """Whether this station pushes its cameras' detections over the P2P session:
        the :attr:`~..devices.capabilities.Capability.LOCAL_EVENTS` entry of the
        station's own model, else ``UNKNOWN`` with the reason.

        A standalone camera's is its own model's entry; :meth:`local_detections_for`
        grades each device of the station. Only ``VERIFIED`` means detections arrive
        over the LAN; for any other grade a consumer needs cloud push
        (``EufySecurity.async_start(push=True)``) to receive them.
        """
        profile = own_profile(self.serial)
        listed = None if profile is None else profile.capabilities.get(Capability.LOCAL_EVENTS)
        return listed or Evidence(
            Support.UNKNOWN,
            f"no local event push recorded for {self._product_code(self.serial) or 'this model'}",
        )

    def local_detections_for(self, device_sn: str) -> Evidence:
        """Whether this station pushes ``device_sn``'s detections over the P2P session:
        the :class:`~..events.SecurityEvent` detections of that device, a motion
        sensor's ``msg_type`` 14 motion included.

        Not covered: a doorbell's ring, a lock's events, and the station's alarm
        (``msg_type`` 10) and arming (``msg_type`` 9) pushes; a station sends no alarm
        or arming push over P2P but reports the same facts in other frames (see
        ``docs/protocol/events.md`` § Station pushes: arming and alarm, § Alarm over P2P).

        :attr:`local_events` for every device of a station whose own grade is not
        ``VERIFIED``. Behind a ``VERIFIED`` station, a model the eufy app shows as a
        camera (:attr:`~..devices.types.DeviceModel.has_camera`: a video doorbell or
        video lock too) takes its own model's ``VERIFIED`` entry (a standalone camera
        itself: :attr:`local_events`), else the station's grade with a source naming the
        extension; any other device (the station itself without a camera, a sensor, a
        keypad, a lock without a camera, an uncatalogued model) is ``UNKNOWN``, so its
        detections need cloud push. ``UNKNOWN`` for a device not paired here.
        """
        if not self._is_paired(device_sn):
            return Evidence(Support.UNKNOWN, _NOT_PAIRED)
        station = self.local_events
        if station.support is not Support.VERIFIED:
            return station
        model = model_for_serial(device_sn)
        if model is None or not model.has_camera:
            code = self._product_code(device_sn) or "this model"
            if device_sn == self.serial:
                return Evidence(
                    Support.UNKNOWN,
                    f"{code} has no camera: no detections of its own",
                    "its alarm and guard-mode changes arrive as other P2P frames",
                )
            return Evidence(
                Support.UNKNOWN,
                f"no local detection push recorded for {code}",
                "the station's local push is verified for camera detections only; this "
                "device's detections arrive through cloud push",
            )
        profile = own_profile(device_sn)
        own = None if profile is None else profile.capabilities.get(Capability.LOCAL_EVENTS)
        if own is not None and own.support is Support.VERIFIED:
            return own
        return Evidence(
            station.support,
            f"{station.source}; extended to {model.model}, which the eufy app shows as a camera",
            station.note,
        )

    def detection_delivery(
        self,
        device_sn: str,
        *,
        mode: GuardMode | int | None = None,
        config: StationConfig | None = None,
    ) -> DetectionDeliveryReport:
        """Whether this station sends ``device_sn``'s detection pushes in the guard mode
        in force, or in ``mode`` (:func:`~..detection_delivery.detection_delivery`): the
        Notification bit of the device's action in that mode's table. Off holds every
        detection push of the device back, over P2P and through the cloud, while the mode
        is in force.

        Without ``mode`` the answer is for the mode in force: the session's latest (a
        dump, a mode report, a push), else the configuration's. With ``mode`` it is for
        that mode, read from the same table the station applies once the mode is in
        force, whether or not it is in force now. Every camera, doorbell and sensor whose
        kind has the Notification action (:func:`~..devices.settings.mode_action_flags`) is graded;
        the station itself, a keypad, a device of unknown kind, a device on a channel the
        cloud lists for several devices and a device not paired here are ``UNKNOWN``.
        No I/O. Refresh on :class:`~..events.GuardModeChanged`,
        :class:`~..events.StationConfigChanged` and :class:`~..events.DevicesChanged`.

        ``config`` is a configuration already built from this station (:attr:`config`);
        without one, each call builds it from :attr:`state`. A coordinator grading every
        device per refresh builds it once and passes it to each call.
        """
        device = next(
            (d for d in (self.device, *self.sub_devices) if d.device_sn == device_sn), None
        )
        if device is None:
            return DetectionDeliveryReport(
                device_sn=device_sn,
                delivery=DetectionDelivery.UNKNOWN,
                mode=None,
                action=None,
                sending_modes=(),
                reason=_NOT_PAIRED,
            )
        channel = self._channel_of(device)
        kind = None if channel is None else self._configuration._kind_on(channel)
        flags = mode_action_flags(scope_for_kind(kind), device.device_type)
        state = self.state
        if config is None:
            config = None if state is None else build_station_config(state)
        if mode is None:
            mode = self.session.active_mode
        if mode is None and config is not None:
            mode = config.effective_mode
        return detection_delivery(
            config,
            device_sn,
            mode=mode,
            has_notification_action=NOTIFICATION_FLAG in flags,
            state=state,
            channel=channel,
        )

    def media_key_type(self, channel: int) -> MediaKeyType:
        """The media key the app offers the camera on ``channel``: ECC when the camera's
        cloud param 1103 is 128 or more, else RSA (:func:`~..p2p.media.media_key_type_for`).
        A channel without a known device gets RSA."""
        device = self._device_on_channel(channel)
        return media_key_type_for(None if device is None else device.camera_info)

    async def async_open_recording(
        self,
        path: str,
        device_sn: str | None = None,
        *,
        channel: int | None = None,
        wait: bool = False,
        **kwargs: Any,
    ) -> MediaStream:
        """Play a stored recording (an event's ``.zxvideo`` path) recorded by that camera."""
        return await self.session.async_open_recording(
            path, self._media_channel(device_sn, channel), wait=wait, **kwargs
        )

    async def async_snapshot(
        self,
        device_sn: str | None = None,
        *,
        channel: int | None = None,
        recording: str | None = None,
        wait: bool = False,
        **kwargs: Any,
    ) -> bytes:
        """One full-resolution picture as one decodable Annex-B keyframe in the camera's
        codec (HEVC or H.264: :func:`~..p2p.media.picture_codec` tells which).

        With ``recording`` it is :meth:`async_trigger_frame`: the recording's first
        keyframe, the moment that triggered the event, taken on a short-lived session
        (the camera stays asleep; ``wait`` does not apply, such calls queue per
        station). Without it the camera is woken and its next keyframe is returned
        from this station's session: the second keyframe when one follows the first
        within :data:`FRESH_KEYFRAME_WINDOW`, since a camera woken again may first
        replay a keyframe of its previous stream. A live snapshot opens live video as
        :meth:`async_open_live` does: on a HomeBase with the slot busy it runs on an extra
        session, and past the session budget it raises
        :class:`~..exceptions.LiveStreamLimitError`; a standalone camera with its stream
        open raises :class:`~..exceptions.CommunicationError`. With ``wait`` it waits for
        a stream to end instead. On a station whose session carries no media (a WebRTC
        station link, :attr:`~..p2p.session.StationSession.carries_media`) the form with
        ``recording``, and the live one of a camera without a WebRTC live call, raise
        :class:`~..exceptions.UnsupportedError` before anything is sent.

        A camera streamed over a WebRTC live call (:meth:`live_route`) gives its live
        snapshot from that call, as the eufy app's live player takes one: the keyframe a
        ``LIVE`` :meth:`async_camera_image` returns (from the open live view, else from a
        call opened for it), with no picture size to it; ``wait`` and the other options do
        not apply. It is then a capture as that image is: it joins a ``LIVE`` image
        running for the camera, emits :class:`~..events.CameraBusyChanged`, makes a PTZ
        command or a preset capture of the camera raise
        :class:`~..exceptions.DeviceBusyError` while it runs, and a live view asked
        meanwhile opens after its own call ends. A cancel of the caller does not stop it:
        it runs on up to :data:`RTC_LIVE_IMAGE_TIMEOUT`, so cap such a snapshot with that
        bound, not a P2P snapshot's. Behind a station reached only over WebRTC it raises
        :class:`~..exceptions.LiveCallBusyError` at once while a live view of another camera
        is open or opening there.
        """
        ch = self._media_channel(device_sn, channel)
        if recording is not None:
            return await self.session.async_trigger_frame(recording, ch, **kwargs)
        device = self._device_on_channel(ch)
        if device is not None and self._rtc_route(device.device_sn) is not None:
            return (await self._rtc_capture(device, ch)).data
        stream = await self._session_live(ch, wait=wait, **kwargs)
        async with stream:
            return await _fresh_keyframe(stream)

    async def async_trigger_frame(
        self,
        path: str,
        device_sn: str | None = None,
        *,
        channel: int | None = None,
        trailing_frames: int = 0,
        keyframe_number: int = 1,
        first_frame_timeout: float | None = None,
        e2e_key: E2EKey | None = None,
    ) -> bytes:
        """A recording's selected keyframe as Annex-B, by path, in the
        camera's codec (:func:`~..p2p.media.picture_codec` tells which).

        Played on a short-lived second session that is closed as soon as the frames
        are in, so this station's session is neither flooded nor stalled (see
        :meth:`~..p2p.session.StationSession.async_trigger_frame`). ``trailing_frames``
        appends up to that many following P-frames. ``keyframe_number`` chooses
        the 1-based keyframe, falling back to the last one in a shorter recording. Raises
        :class:`~..exceptions.UnsupportedError` before anything is sent on a station whose
        session carries no media (:attr:`~..p2p.session.StationSession.carries_media`).
        ``e2e_key`` is the key the recording's history row names
        (:attr:`~..events.HistoryRecord.e2e_key`): the user's PIN key raises
        :class:`~..exceptions.PinProtectedKeyError` before anything is sent.
        """
        return await self.session.async_trigger_frame(
            path,
            self._media_channel(device_sn, channel),
            trailing_frames=trailing_frames,
            keyframe_number=keyframe_number,
            first_frame_timeout=first_frame_timeout,
            e2e_key=e2e_key,
        )

    async def async_event_trigger_frame(
        self,
        event: SecurityEvent,
        *,
        trailing_frames: int = 0,
        keyframe_number: int = 1,
        first_frame_timeout: float | None = None,
    ) -> bytes:
        """The selected keyframe of an event's recording (:meth:`async_trigger_frame`).

        ``keyframe_number`` is 1-based, defaults to the first keyframe and falls back
        to the last one in a shorter recording.

        The camera is the event's ``device_sn`` when it is paired here, else its
        ``channel``. Raises :class:`~..exceptions.UnsupportedError`, before anything is
        sent, when the event has no ``video_path``, names another station, names no
        camera this station can address, or the station's session carries no media (a
        WebRTC station link).
        """
        if event.video_path is None:
            raise UnsupportedError("the event carries no recording (video_path)")
        self._require_own_event(event)
        _, channel = self._event_camera(event)
        return await self.async_trigger_frame(
            event.video_path,
            channel=channel,
            trailing_frames=trailing_frames,
            keyframe_number=keyframe_number,
            first_frame_timeout=first_frame_timeout,
        )

    async def async_event_thumbnail(
        self, event: SecurityEvent, *, timeout: float | None = None
    ) -> Still:
        """An event's thumbnail (the 640x360 still the app lists), with its format.

        The push's own ``thumb_path`` when it carried one bound to the event;
        otherwise the ``thumb_path`` of the event's history row, found by
        ``record_id`` with one query. On fw 3.8.7.4 a push's attached records
        describe an earlier event, so the history row is the usual source. Check
        ``is_image`` before showing the still.

        Raises :class:`~..exceptions.UnsupportedError`, before anything is sent, when
        the event names another station or carries neither a ``thumb_path`` nor a
        ``record_id`` with a day; :class:`~..exceptions.StillNotWrittenError` when the
        history has no row for it or the row has no thumbnail yet (the station writes
        it when the clip is saved: retry later); :class:`~..exceptions.RecordNotFoundError`
        when the row is another camera's or its thumbnail path is not a still's
        (:func:`~..events.is_station_still_path`).
        ``timeout`` bounds the history query and the still fetch each; None gives each
        its own default (:data:`~..p2p.session.HISTORY_QUERY_TIMEOUT`,
        :data:`~..p2p.session.STILL_FETCH_TIMEOUT`).

        On a standalone device (its detections come by cloud push, with no path or
        record) the device's newest event still (event-count query, waking it) is
        returned when its time falls within :data:`STANDALONE_STILL_WINDOW` of the
        event's; :class:`~..exceptions.StillNotWrittenError` when it is older or may be an
        earlier event's (not written yet: retry later),
        :class:`~..exceptions.RecordNotFoundError` when it is newer (a later detection
        replaced it).
        While the database is not ready, the event-count query is retried
        until ``timeout`` (15 seconds by default), then raises
        :class:`~..exceptions.DeviceTimeoutError`. Other commands to that
        camera wait while the query is in progress.
        """
        self._require_own_event(event)
        if self.session.standalone and event.thumb_path is None:
            return await self._standalone_event_still(event, timeout=timeout)
        path = event.thumb_path
        if path is not None:
            _LOGGER.debug("%s: event thumbnail from the push's bound path", self._log_name)
        else:
            record_id = event.record_id
            if not record_id or record_id_day(record_id) is None:
                raise UnsupportedError("the event carries no thumbnail and no record_id")
            started = time.monotonic()
            row = await self.session.async_history_record(record_id, timeout=timeout)
            if row is None:
                outcome = "none"
            elif (
                event.device_sn is not None
                and row.device_sn is not None
                and row.device_sn != event.device_sn
            ):
                outcome = "another camera's"
            elif not row.thumb_path:
                outcome = "no thumbnail yet"
            elif not is_station_still_path(row.thumb_path):
                outcome = "no valid thumbnail path"
            else:
                outcome = "found"
            _LOGGER.debug(
                "%s: event thumbnail: history record %s in %.2fs",
                self._log_name,
                outcome,
                time.monotonic() - started,
            )
            if outcome in ("none", "no thumbnail yet"):
                # No record id in the message: consumers log it.
                raise StillNotWrittenError(f"the event's history record: {outcome}")
            if outcome != "found":
                raise RecordNotFoundError(f"the event's history record: {outcome}")
            path = cast(str, cast(HistoryRecord, row).thumb_path)
        return await self.async_fetch_still(path, timeout=timeout)

    async def async_event_image(
        self,
        event: SecurityEvent,
        source: ImageSource = ImageSource.TRIGGER_FRAME,
        *,
        full_resolution: bool = False,
    ) -> CameraImage:
        """One image of a detection, from ``source`` (see :data:`~..images.IMAGE_SOURCES`).

        * ``THUMBNAIL``: :meth:`async_event_thumbnail`, a JPEG.
        * ``TRIGGER_FRAME``: :meth:`async_event_trigger_frame`, the recording's first
          keyframe at full resolution (its :attr:`~..images.CameraImage.codec`); the camera stays asleep. Not on a
          standalone device (it lists no recordings, see :meth:`image_sources`).
        * ``LIVE``: a live keyframe of the event's camera now; wakes a battery
          camera. ``full_resolution`` as for :meth:`async_camera_image`.

        Each source fails on its own: a consumer that wants "the thumbnail at once, then
        the HD frame" calls it twice. Raises what the underlying call raises, and
        :class:`~..exceptions.UnsupportedError` before anything is sent for an event of
        another station, naming no paired camera, a source :meth:`image_sources` does
        not list for the camera, or (thumbnail) a still that is not a plain JPEG:
        :class:`~..exceptions.VideoEncryptedPictureError`, a subclass, for a still the
        account's Video Encryption protects.
        """
        self._require_own_event(event)
        device_sn, channel = self._event_camera(event)
        self._refuse_source(device_sn, source)
        if source is ImageSource.THUMBNAIL:
            still = await self.async_event_thumbnail(event)
            _require_jpeg(still, "event's thumbnail")
            return CameraImage(
                source=source,
                device_sn=device_sn,
                data=still.data,
                content_type=JPEG_CONTENT_TYPE,
                record_id=event.record_id or None,
            )
        if source is ImageSource.TRIGGER_FRAME:
            data = await self.async_event_trigger_frame(event)
            return CameraImage.keyframe(
                source=source,
                device_sn=device_sn,
                data=data,
                record_id=event.record_id or None,
            )
        return await self._live_image(device_sn, channel, full_resolution=full_resolution)

    def image_sources(self, device_sn: str) -> tuple[ImageSource, ...]:
        """The :class:`~..images.ImageSource` values :meth:`async_camera_image` and
        :meth:`async_event_image` can serve for ``device_sn``: all three behind a station
        reached over P2P; on a standalone device ``THUMBNAIL`` and ``LIVE``, since it lists
        no recordings (no trigger frame). ``LIVE`` only where the library sends the device
        a live open: not where the open is refused (:meth:`live_support` is then
        ``UNKNOWN`` with the reason). On a station whose session link carries no media (a
        WebRTC station link, :attr:`~..p2p.session.StationSession.carries_media`) no
        ``TRIGGER_FRAME`` (:attr:`~..images.ImageSourceInfo.needs_media`), and ``LIVE`` only
        for a camera with a WebRTC live call (:meth:`live_route`). Offer only these; the
        others raise :class:`~..exceptions.UnsupportedError` before anything is sent."""
        self.channel_for(device_sn)  # raises for a device not paired here
        return tuple(s for s in ImageSource if self._source_refusal(device_sn, s) is None)

    def _source_refusal(self, device_sn: str, source: ImageSource) -> str | None:
        """Why this station serves no ``source`` image of ``device_sn``, or None when it
        does: the one decision behind :meth:`image_sources` and the image calls' refusals.
        A standalone device lists no recordings; a live image needs a live open
        (:meth:`_live_refusal`); a source that rides media needs a link that carries it."""
        if source is ImageSource.TRIGGER_FRAME and self.session.standalone:
            return (
                f"{redact_serial(device_sn)} is a standalone device: it lists no recordings, "
                "so there is no trigger frame (use THUMBNAIL or LIVE)"
            )
        if source is ImageSource.LIVE and (
            (reason := self._live_refusal(device_sn, rtc=True)) is not None
        ):
            return reason
        on_call = source is ImageSource.LIVE and self._rtc_route(device_sn) is not None
        if IMAGE_SOURCES[source].needs_media and not (self.session.carries_media or on_call):
            return f"a {source} image needs media, which this station's WebRTC link does not carry"
        return None

    def _refuse_source(self, device_sn: str, source: ImageSource) -> None:
        """Raise ``UnsupportedError`` with :meth:`_source_refusal`'s reason; nothing is sent."""
        if (reason := self._source_refusal(device_sn, source)) is not None:
            raise UnsupportedError(reason, device_sn=device_sn)

    async def async_camera_image(
        self,
        device_sn: str,
        source: ImageSource = ImageSource.TRIGGER_FRAME,
        *,
        days: int = CAMERA_IMAGE_DAYS,
        wait: bool = True,
        full_resolution: bool = False,
        keyframe_number: int = 1,
    ) -> CameraImage:
        """An image of a paired camera on demand, without waiting for a detection.

        ``THUMBNAIL`` and ``TRIGGER_FRAME`` come from the camera's newest recorded event
        in the station's history (today in the station's time zone, the host's where it is
        not known, then day by day back over ``days`` days); the camera stays asleep.
        ``LIVE`` is a live keyframe now and wakes a battery camera.
        The image's ``record_id``, ``recorded_at`` and ``started_at`` say which event it
        shows.
        ``keyframe_number`` selects the 1-based recording keyframe for
        ``TRIGGER_FRAME`` only; the default is the original first keyframe. Values
        other than 1 with ``LIVE`` or ``THUMBNAIL`` raise :class:`ValueError`.

        A standalone camera's ``THUMBNAIL`` uses its event-count query. While
        the database is not ready, the query is retried for up to 15 seconds,
        then raises :class:`~..exceptions.DeviceTimeoutError`. Other commands
        to that camera wait while the query is in progress.

        ``wait`` applies to ``LIVE`` only (see :meth:`async_snapshot`): past the session
        budget it waits up to the first-frame timeout for a stream to end (the default),
        or with ``wait=False`` raises :class:`~..exceptions.LiveStreamLimitError` at once.

        A ``LIVE`` image carries its picture ``width`` and ``height``. By default it is
        the first fresh keyframe, which on a woken standalone camera is the small first
        rung of its climb (1280x720 on a T8170). With ``full_resolution`` the stream is
        held until the picture size stops changing for the settle window
        (:data:`~..p2p.encoder.SETTLE_STANDALONE` on a standalone camera, else
        :data:`~..p2p.encoder.SETTLE_STATION`), at most :data:`FULL_RESOLUTION_TIMEOUT`
        after the first keyframe, and the largest size's keyframe is returned; the
        camera stays awake that long.

        A camera streamed over a WebRTC live call (:meth:`live_support`) gives a ``LIVE``
        image from that call: the next keyframe of the newest live view open on its channel
        (no second call), else a fresh keyframe of a call opened for the image and ended
        after it, which wakes a battery camera. A live image never places a call beside a
        live view of that camera: an image asked while a view opens waits for that view, and
        a view asked while the image's own call runs opens after it ends. Its frames carry
        no picture size: no ``width`` and ``height``, and ``wait`` and ``full_resolution``
        do not apply. Behind a station reached only over WebRTC, which carries one live call
        at a time, it raises :class:`~..exceptions.LiveCallBusyError` at once while a live
        view of another camera is open or opening there, and waits its turn behind another
        camera's live image. Such an image takes at most :data:`RTC_LIVE_IMAGE_TIMEOUT`, then
        :class:`~..exceptions.DeviceTimeoutError` (:meth:`live_route` names the route).

        Raises :class:`~..exceptions.UnsupportedError` for a device not paired here or a
        source :meth:`image_sources` does not list for it (before anything is sent), and
        :class:`~..exceptions.RecordNotFoundError` when the history holds no event of the
        camera with that media in the window (for example after a format). A thumbnail
        that is not a plain JPEG raises :class:`~..exceptions.UnsupportedError`
        (:class:`~..exceptions.VideoEncryptedPictureError`, a subclass, for a still the
        account's Video Encryption protects).
        """
        if days < 1:
            raise ValueError("days must be at least 1")
        if keyframe_number < 1:
            raise ValueError("keyframe_number must be at least 1")
        if source is not ImageSource.TRIGGER_FRAME and keyframe_number != 1:
            raise ValueError("keyframe_number requires TRIGGER_FRAME source")
        channel = self.channel_for(device_sn)
        self._refuse_source(device_sn, source)
        if source is ImageSource.LIVE:
            return await self._live_image(
                device_sn, channel, wait=wait, full_resolution=full_resolution
            )
        if self.session.standalone:
            return await self._standalone_image(device_sn)
        zone = await self._image_zone()
        row = await self._newest_camera_record(device_sn, source, days, zone)
        started_at = _image_start(row.start_time, row.raw.get("time_zone"), zone)
        if source is ImageSource.THUMBNAIL:
            still = await self.async_fetch_still(cast(str, row.thumb_path))
            _require_jpeg(still, "record's thumbnail")
            return CameraImage(
                source=source,
                device_sn=device_sn,
                data=still.data,
                content_type=JPEG_CONTENT_TYPE,
                record_id=row.record_id or None,
                recorded_at=row.start_time,
                started_at=started_at,
            )
        data = await self.async_trigger_frame(
            cast(str, row.storage_path),
            channel=channel,
            keyframe_number=keyframe_number,
            e2e_key=row.e2e_key,
        )
        return CameraImage.keyframe(
            source=source,
            device_sn=device_sn,
            data=data,
            record_id=row.record_id or None,
            recorded_at=row.start_time,
            started_at=started_at,
        )

    async def _standalone_event_still(
        self, event: SecurityEvent, *, timeout: float | None
    ) -> Still:
        """A standalone device's newest event still, when it is ``event``'s.

        No push is known to name its still on every device, so the still's time decides
        (:data:`STANDALONE_STILL_WINDOW`). One further before the event than
        :data:`STANDALONE_STILL_EARLY` may be an earlier event's: it counts only once the
        event is :data:`STANDALONE_STILL_AGE` old, and not when it was already returned for
        an earlier event, unless it lies nearer to this one or both belong to one recording
        (``unique_id``, else ``dedupe_key``).
        """
        if event.event_time_ms is None:
            raise UnsupportedError("the event carries no time to match a still to")
        device_sn = event.device_sn or self.serial
        started = time.monotonic()
        summary = await self.session.async_event_summary(device_sn, timeout=timeout)
        path = summary.newest_still
        stamp = None if path is None else _still_time(path)
        if path is None or stamp is None:
            raise RecordNotFoundError(
                f"{redact_serial(device_sn)} has no dated event still", device_sn=device_sn
            )
        zone = await self.async_device_zone()
        taken = datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S").replace(tzinfo=zone)
        offset = taken.timestamp() - event.event_time_ms / 1000
        early, late = STANDALONE_STILL_WINDOW
        _LOGGER.debug(
            "%s: newest still is %+.1fs from the event, %s from its session, %s from its clip"
            " (found in %.2fs)",
            self._log_name,
            offset,
            _from_named_second(stamp, event.session_id),
            _from_named_second(stamp, push_clip_path(event.raw)),
            time.monotonic() - started,
        )
        if offset < early:
            raise StillNotWrittenError("the event's still is not written yet", offset=offset)
        if offset > late:
            raise RecordNotFoundError("a later event's still replaced the event's")
        recording = event.unique_id or event.dedupe_key
        known_path, nearest, owner = self._event_still or (None, 0.0, None)
        if offset < STANDALONE_STILL_EARLY and (
            time.time() - event.event_time_ms / 1000 < STANDALONE_STILL_AGE
            or (path == known_path and recording != owner and offset < -abs(nearest))
        ):
            raise StillNotWrittenError(
                "the event's still is not written yet: the newest may be an earlier event's",
                offset=offset,
            )
        still = await self.async_fetch_still(path, timeout=timeout)
        if path != known_path or abs(offset) < abs(nearest):
            self._event_still = (path, offset, recording)
        return still

    async def async_device_zone(self) -> tzinfo | None:
        """The time zone this station's clock follows; None when the station names none, or
        one this host does not know.

        It is the ``timezone_set`` the station reported (a standalone device's own block, a
        hub's station block), else its cloud entry's ``time_zone``. A HomeBase reports none,
        so its zone is the cloud entry's: it may be wrong, and a change shows up to an hour
        late (:data:`~..cloud.const.CLOUD_STATE_REFRESH`), later while the cloud gives no
        device list. Nothing is sent and nothing is woken: it answers before the first
        connect too, and for a station asleep or reached on demand.

        A station lists its history by the days of this zone, so a sync of its recordings
        passes it as ``zone`` (:meth:`async_list_recordings`). A standalone device's still
        names and the times of a history row without an offset are local to it.
        """
        state = self.state
        zone_id: object = None
        if state is not None:
            with contextlib.suppress(UnsupportedError):
                zone_id = state.setting("timezone_set", channel=own_channel(self.device))
        if not isinstance(zone_id, str):
            zone_id = decode_zone(self.device.time_zone)
        if zone_id is None:
            return None
        try:
            return await asyncio.to_thread(ZoneInfo, zone_id)  # reads the zone file
        except (ZoneInfoNotFoundError, ValueError):
            return None

    async def _image_zone(self) -> tzinfo | None:
        """:meth:`async_device_zone` for an image call, which does not fail for a zone that
        cannot be read, whatever a damaged zone file raises: None then too, the host's."""
        with contextlib.suppress(Exception):
            return await self.async_device_zone()
        return None

    async def _standalone_image(self, device_sn: str) -> CameraImage:
        """A standalone device's thumbnail: its newest still by the event-count query
        (10013), which it answers where it does not answer the history list."""
        summary = await self.session.async_event_summary(device_sn)
        if summary.newest_still is None:
            raise RecordNotFoundError(
                f"{redact_serial(device_sn)} has no event still", device_sn=device_sn
            )
        still = await self.async_fetch_still(summary.newest_still)
        _require_jpeg(still, "newest still")
        stamp = _still_time(summary.newest_still)
        return CameraImage(
            source=ImageSource.THUMBNAIL,
            device_sn=device_sn,
            data=still.data,
            content_type=JPEG_CONTENT_TYPE,
            recorded_at=stamp,
            started_at=_image_start(stamp, None, await self._image_zone()),
        )

    async def _newest_camera_record(
        self, device_sn: str, source: ImageSource, days: int, zone: tzinfo | None
    ) -> HistoryRecord:
        """The newest history record of ``device_sn`` carrying ``source``'s media path,
        looked for from today in ``zone`` (the station's; None: the host's) back.

        Use the station's native camera filter where supported, and count all fresh
        returned rows for diagnostics even if the station ignores it. Rows come
        newest first, so the page holding the first usable row is the last one asked.

        When there is none, a DEBUG line (once per 5 minutes for the same counts) says
        what the rows held, and the error carries the counts.
        """
        if source is ImageSource.THUMBNAIL:
            scan = _HistoryScan(device_sn, "thumb_path")
        else:
            scan = _HistoryScan(device_sn, "storage_path")
        today = datetime.now(zone).date()
        for back in range(days):
            day = (today - timedelta(days=back)).strftime("%Y%m%d")
            row = await self.session.async_scan_camera_history(day, device_sn, keep=scan.usable)
            if row is not None:
                return row
        summary = scan.summary()
        if self._throttle.should_log(("history miss", device_sn, source, summary)):
            _LOGGER.debug(
                "%s: no %s of %s in %d day(s) of history: %s",
                self._log_name,
                source,
                redact_serial(device_sn),
                days,
                summary,
            )
        raise RecordNotFoundError(
            f"no {source} of {redact_serial(device_sn)} in the last {days} day(s) of history "
            f"({scan.brief()})",
            device_sn=device_sn,
        )

    async def _live_image(
        self,
        device_sn: str,
        channel: int,
        *,
        wait: bool = True,
        full_resolution: bool = False,
    ) -> CameraImage:
        device = self._device_on_channel(channel)
        if device is not None and self._rtc_route(device.device_sn) is not None:
            return await self._rtc_capture(device, channel)

        async def capture() -> CameraImage:
            stream = await self._session_live(channel, wait=wait)
            async with stream:
                if full_resolution:
                    held = SETTLE_STANDALONE if self.session.standalone else SETTLE_STATION
                    frame = await _held_size_keyframe(stream, held, FULL_RESOLUTION_TIMEOUT)
                else:
                    frame = await _fresh_keyframe_frame(stream)
                with stream.keep_open():  # not reclaimed as unread during the read
                    await self._ptz.refresh_presets_while_awake(device_sn)  # before the stop
            _LOGGER.debug(
                "%s: live image of %s: %dx%d",
                self._log_name,
                redact_serial(device_sn),
                frame.width,
                frame.height,
            )
            return CameraImage.keyframe(
                source=ImageSource.LIVE,
                device_sn=device_sn,
                data=frame.data,
                codec=frame.codec,
                width=frame.width or None,
                height=frame.height or None,
            )

        self._refuse_live(device_sn)
        return await self._ptz.run_capture(device_sn, None, capture)

    async def _rtc_capture(self, device: CloudDevice, channel: int) -> CameraImage:
        """:meth:`_rtc_live_image` as the one capture holding ``device``."""
        return await self._ptz.run_capture(
            device.device_sn, None, lambda: self._rtc_live_image(device, channel)
        )

    async def _rtc_live_image(self, device: CloudDevice, channel: int) -> CameraImage:
        """A live image of ``device`` from its WebRTC live call (:meth:`_rtc_route`): the
        next keyframe of the newest live view open on ``channel``, as the app takes one
        from its open live player (no second call; the view runs on). A view still
        opening there is waited for first, and a view that ends before its keyframe
        leaves the image to the next choice. Without a view, a fresh keyframe of a live
        call opened for the image and ended after it, as a P2P live image is taken; a
        view asked meanwhile opens after that call (:meth:`_rtc_view`). The frames of a
        live call carry no picture size, so the image has none. The whole image takes at
        most :data:`RTC_LIVE_IMAGE_TIMEOUT`, then
        :class:`~..exceptions.DeviceTimeoutError`."""
        from ..rtc.live_call import STOP_TIMEOUT  # noqa: PLC0415 - the rtc package, on use only
        from ..rtc.live_stream import RtcLiveStream  # noqa: PLC0415 - the rtc package, on use only

        loop = asyncio.get_running_loop()
        deadline = loop.time() + RTC_LIVE_IMAGE_TIMEOUT - STOP_TIMEOUT  # the own call's stop

        def late() -> DeviceTimeoutError:
            return DeviceTimeoutError(
                f"no live image on channel {channel} within {RTC_LIVE_IMAGE_TIMEOUT:g}s",
                device_sn=device.device_sn,
            )

        slot = self._rtc_slot
        frame: MediaFrame | None = None
        while frame is None:
            views = [
                v for _, v, _ in self._still_open_views(channel) if isinstance(v, RtcLiveStream)
            ]
            if views:
                with views[-1].keyframes() as tap:
                    frame = await _within(deadline, anext(tap, None), late)
            elif opens := self._rtc_view_opens.get(channel):
                await _within(deadline, opens[0].done.wait(), late)
            elif slot is not None and self._rtc_viewed(slot):
                slot.refuse()
            elif slot is not None and (torn_down := self._rtc_teardowns()):
                await _within(deadline, torn_down[0].done.wait(), late)
            elif slot is not None and slot.holder is not None:
                await _within(deadline, slot.wait_freed(), late)
            else:
                frame = await self._rtc_own_call_keyframe(device, channel, deadline, late)
        _LOGGER.debug(
            "%s: live image of %s from %s live call",
            self._log_name,
            redact_serial(device.device_sn),
            "the open" if views else "its own",
        )
        return CameraImage.keyframe(
            source=ImageSource.LIVE, device_sn=device.device_sn, data=frame.data, codec=frame.codec
        )

    async def _rtc_own_call_keyframe(
        self,
        device: CloudDevice,
        channel: int,
        deadline: float,
        late: Callable[[], DeviceTimeoutError],
    ) -> MediaFrame:
        """A fresh keyframe of a live call opened on ``channel`` for a live image and ended
        after it; a live view asked meanwhile waits for its end (:meth:`_rtc_view`). The
        open and the keyframe take at most :data:`RTC_IMAGE_CALL_TIMEOUT`, and end at
        ``deadline`` (the loop's clock) with ``late()`` when it comes first; the live stop
        follows either way."""
        call_deadline = asyncio.get_running_loop().time() + RTC_IMAGE_CALL_TIMEOUT

        def call_late() -> DeviceTimeoutError:
            return DeviceTimeoutError(
                f"a live image's call on channel {channel} took more than "
                f"{RTC_IMAGE_CALL_TIMEOUT:g}s",
                device_sn=device.device_sn,
            )

        if call_deadline < deadline:
            deadline, late = call_deadline, call_late
        slot = self._rtc_slot
        hold = None if slot is None else slot.take(channel, image=True)
        ended = self._rtc_image_calls[channel] = asyncio.Event()
        try:
            stream = await _within(deadline, self._rtc_open(device, channel, None, hold), late)
            async with stream:
                return await _within(deadline, _fresh_keyframe_frame(stream), late)
        finally:
            del self._rtc_image_calls[channel]
            ended.set()

    # ── pan/tilt presets ─────────────────────────────────────────────────────

    def _ptz_waits(self) -> PtzWaits:
        """The pan/tilt waits as ``station`` holds them now, where tests and consumers
        patch them (:class:`~.ptz.StationPtz` asks each time it waits)."""
        return PtzWaits(
            default_preset_result=DEFAULT_PRESET_RESULT_WAIT,
            preset_stream_idle=PRESET_STREAM_IDLE_SECONDS,
        )

    def presets(self, device_sn: str) -> tuple[PresetPosition, ...] | None:
        """Camera ``device_sn``'s preset slots as last read, enabled or not; None when
        never read. No I/O: the slots are read by :meth:`async_refresh_presets`, and
        again whenever the camera is awake for an image (see :class:`~..events.PresetsChanged`)."""
        return self._ptz.presets(device_sn)

    def default_preset(self, device_sn: str) -> int | None:
        """The slot camera ``device_sn`` returns to on its own when idle, from the last
        read of :meth:`presets`; None when never read or no slot is the default."""
        return self._ptz.default_preset(device_sn)

    async def async_set_default_preset(
        self, device_sn: str, preset: int, *, confirm: bool = False
    ) -> tuple[PresetPosition, ...]:
        """Make slot ``preset`` the one camera ``device_sn`` returns to when idle, and
        turn the camera there now, as the app does. Wakes a battery camera.

        The camera receipts the write and sends no result, so the slots are read back
        (:meth:`presets`, :class:`~..events.PresetsChanged`) and the write counts only
        when the read shows the slot as default: otherwise
        :class:`~..exceptions.CommandNotAppliedError`. A camera that refuses with
        code -502 wants ``confirm`` (the app's "set anyway?" dialog). Raises
        :class:`~..exceptions.PtzActionUnsupportedError` for a model without the default
        action (:meth:`ptz_action_support`), ``UnsupportedError`` for one without presets
        or a slot the last read showed empty, and :class:`~..exceptions.DeviceBusyError`
        while a capture holds the camera (the turn would spoil its image).
        """
        return await self._ptz.async_set_default_preset(device_sn, preset, confirm=confirm)

    def zoom(self, device_sn: str) -> float | None:
        """Camera ``device_sn``'s picture zoom as last reported (1.0 = 1x); None until it
        reports one. Kept from the camera's 6203 reports: the echo of
        :meth:`async_set_zoom` and the report after each go-to and live open. Set to 1.0
        when the session goes down: the camera is idle then, and idle resets the zoom.
        Changes are announced as :class:`~..events.ZoomChanged`."""
        return self._ptz.zoom(device_sn)

    async def async_set_zoom(self, device_sn: str, zoom: float) -> None:
        """Zoom camera ``device_sn``'s picture to ``zoom`` (1x to :meth:`max_zoom`) about
        its centre. Wakes a battery camera.

        Returns at the camera's receipt; the camera echoes the zoom within about 0.1 s
        (:meth:`zoom`) and the picture follows within about 3 s, in a running live
        stream too. A T8170 streams from 2.5x up at a smaller size (2304x1296 instead
        of 2880x1616), so a live view's size changes when the zoom crosses 2x-2.5x.
        The zoom lasts while the camera is awake and in view: a go-to, the idle return
        to the default preset and a reopened live view each reset it to the preset's
        own zoom (1x for most). Send it while a view is open.

        Raises :class:`~..exceptions.ZoomRefusedError` (an ``UnsupportedError``) with the
        reason :meth:`zoom_refusal` gives for the same state; ``ValueError`` for a zoom
        outside :data:`~..devices.recipes.MIN_ZOOM` .. :meth:`max_zoom`; and
        :class:`~..exceptions.DeviceBusyError` while a capture holds the camera. Nothing
        is sent for these.
        """
        return await self._ptz.async_set_zoom(device_sn, zoom)

    def zoom_refusal(self, device_sn: str) -> ZoomRefusal | None:
        """Why :meth:`async_set_zoom` would refuse ``device_sn``'s zoom now, or None when
        it would send it (a zoom in range, no capture running); no I/O, from the device's
        last reported parameters and the live views open. The same decision
        :meth:`async_set_zoom` raises :class:`~..exceptions.ZoomRefusedError` with:

        * :attr:`~..exceptions.ZoomRefusal.NO_ZOOM`: :meth:`ptz_support` grades
          ``PTZ_ZOOM`` ``UNKNOWN`` (no zoom, not paired, or reached over WebRTC).
        * :attr:`~..exceptions.ZoomRefusal.DUAL_VIEW`: dual view where the product's
          data ties zoom to single view (:func:`~..devices.ptz.zoom_view_gate`, read
          through the product's own ``view_mode`` read rule; a view mode not reported, or
          a ``view_mode`` without a read rule, reads as not dual, as in the app).
        * :attr:`~..exceptions.ZoomRefusal.UNREADABLE_VIEW_MODE`: a view mode that read
          rule cannot place.
        * :attr:`~..exceptions.ZoomRefusal.FIXED_LENS_VIEW`: a camera that lists lenses
          (:meth:`lenses`) while its open live view (the one opened last among those
          still open) shows the fixed lens alone
          (:attr:`~..devices.live_view.LensView.MAIN`).

        The answer changes with the camera's view-mode reports and with each live open
        and close. Raises like :meth:`channel_for` for a device it cannot address.
        """
        return self._ptz.zoom_refusal(device_sn)

    def zoom_levels(self, device_sn: str) -> tuple[int, ...]:
        """The zoom levels the eufy app offers for ``device_sn`` (its 1x/3x buttons,
        :func:`~..devices.ptz.zoom_levels`); ``()`` for a model that declares no zoom."""
        return self._ptz.zoom_levels(device_sn)

    def max_zoom(self, device_sn: str) -> float:
        """The largest zoom :meth:`async_set_zoom` accepts for ``device_sn``: the largest
        of :meth:`zoom_levels`, as in the eufy app; :data:`~..devices.recipes.MAX_ZOOM`
        where the zoom of the device's own product is verified on hardware over that
        range (:meth:`ptz_support` ``VERIFIED`` from that product's profile; another
        product on its serial prefix keeps its levels) or the model declares no levels."""
        return self._ptz.max_zoom(device_sn)

    def is_capturing(self, device_sn: str) -> bool:
        """Whether a live or preset image of ``device_sn`` is being taken (see
        :class:`~..events.CameraBusyChanged`)."""
        return self._ptz.is_capturing(device_sn)

    async def async_refresh_presets(self, device_sn: str) -> tuple[PresetPosition, ...]:
        """Read camera ``device_sn``'s preset slots from the camera. Wakes a battery camera.

        Stores them (:meth:`presets`) and emits :class:`~..events.PresetsChanged` when
        they differ from the last read. Raises ``UnsupportedError`` for a camera whose
        model has no pan/tilt presets.
        """
        return await self._ptz.async_refresh_presets(device_sn)

    # ── pan/tilt control ─────────────────────────────────────────────────────

    async def async_pan_tilt(
        self, device_sn: str, direction: PanTilt, *, settle: float | None = None
    ) -> None:
        """Move camera ``device_sn`` one step in ``direction``. Wakes a battery camera.

        The camera receipts the move and sends no result, so this waits ``settle``
        seconds (None: :data:`PTZ_SETTLE_SECONDS`) for it to finish rather than
        confirming anything. The new position
        lasts only while the camera is awake: once idle it returns to its default
        preset on its own (:meth:`default_preset`). Keep it with
        :meth:`async_save_preset` while the camera is still awake.

        Raises ``UnsupportedError`` for a model without pan/tilt control,
        :class:`~..exceptions.DeviceBusyError` while a capture holds the camera, and
        :class:`~..exceptions.CommandRejectedError` when the camera refuses the step (a
        camera still moving answers code 1 to the step and to its one resend).
        """
        return await self._ptz.async_pan_tilt(
            device_sn, direction, settle=PTZ_SETTLE_SECONDS if settle is None else settle
        )

    async def async_goto_preset(
        self, device_sn: str, preset: int, *, settle: float | None = None
    ) -> None:
        """Turn camera ``device_sn`` to stored slot ``preset``. Wakes a battery camera.

        No image is taken and no stream is opened. The camera receipts the turn and
        sends no result, so this waits ``settle`` seconds (None:
        :data:`PRESET_SETTLE_SECONDS`) for it to stand still rather than confirming
        anything; ``settle=0`` returns at the receipt. A live stream of
        the camera keeps running across the turn. The position lasts only while the
        camera is awake: once idle (about 7 s without traffic) it returns to its default
        preset on its own, and a running live view keeps it awake.

        Raises ``UnsupportedError`` for a model without presets or a slot the last read
        showed empty, :class:`~..exceptions.DeviceBusyError` while a capture holds the
        camera, and :class:`~..exceptions.CommandRejectedError` when the camera refuses the
        turn (code 1 while it still moves, to the turn and its one resend); nothing is sent
        for the first two.
        """
        return await self._ptz.async_goto_preset(
            device_sn, preset, settle=PRESET_SETTLE_SECONDS if settle is None else settle
        )

    async def async_store_preset(
        self, device_sn: str, preset: int, *, confirm: bool = False
    ) -> tuple[PresetPosition, ...]:
        """Store camera ``device_sn``'s current view in slot ``preset``, and read back.

        The camera receipts the write and sends no result, so the slots are read
        back and the write counts only when the slot shows as enabled:
        :class:`~..exceptions.CommandNotAppliedError` otherwise. A camera whose slots
        are **full stores nothing while still receipting the command** — a T8170 keeps
        at most :data:`~..devices.recipes.MAX_PRESET_SLOTS` — so free one with
        :meth:`async_delete_preset` first. ``confirm`` sends the app's
        "set anyway?" answer.

        Raises :class:`~..exceptions.PtzActionUnsupportedError` for a model without the
        store action (:meth:`ptz_action_support`), ``UnsupportedError`` for one without
        pan/tilt control and presets or a slot outside the camera's range, and
        :class:`~..exceptions.DeviceBusyError` while a capture holds the camera (the view
        is the capture's, not the one to keep); nothing is sent for these.
        """
        return await self._ptz.async_store_preset(device_sn, preset, confirm=confirm)

    async def async_save_preset(
        self,
        device_sn: str,
        *,
        preset: int | None = None,
        make_default: bool = False,
        confirm: bool = False,
    ) -> PresetPosition:
        """Store camera ``device_sn``'s current view as a preset and return its slot,
        as read back. Wakes a battery camera.

        ``preset=None`` picks the lowest free slot (:meth:`free_preset`) from a fresh
        read, so a slot stored elsewhere since the last read is never overwritten. A
        named ``preset`` is stored as asked, in use or not (that it then holds the new
        view is not confirmed on hardware). ``make_default`` then makes the slot
        the default (:meth:`async_set_default_preset`); ``confirm`` is passed to both
        writes. Store the view while the camera is still awake at it (within a few
        seconds of :meth:`async_pan_tilt`, or while a live view runs): an idle camera
        is back at its default.

        Raises :class:`~..exceptions.CommandNotAppliedError` when the camera already
        holds :data:`~..devices.recipes.MAX_PRESET_SLOTS` slots (before sending, when
        the last read shows it) or the read-back does not show the store or the
        default; :class:`~..exceptions.PtzActionUnsupportedError` for a model without the
        store action (or, with ``make_default``, the default action);
        ``UnsupportedError`` for one without presets or a slot outside the camera's range; :class:`~..exceptions.DeviceBusyError` while a capture
        holds the camera. Only the store and default writes change the camera.
        """
        return await self._ptz.async_save_preset(
            device_sn, preset=preset, make_default=make_default, confirm=confirm
        )

    def free_preset(self, device_sn: str) -> int | None:
        """The slot :meth:`async_save_preset` would store into, from the last read of
        :meth:`presets`; None when never read or when no slot can take a store (the
        camera holds :data:`~..devices.recipes.MAX_PRESET_SLOTS`). No I/O."""
        return self._ptz.free_preset(device_sn)

    async def async_delete_preset(self, device_sn: str, preset: int) -> tuple[PresetPosition, ...]:
        """Clear slot ``preset`` of camera ``device_sn``, and read the slots back.

        Clearing the default slot clears its default flag too: :meth:`default_preset`
        is None until :meth:`async_set_default_preset` names another slot.

        Raises :class:`~..exceptions.CommandNotAppliedError` when the read-back still
        shows the slot in use, :class:`~..exceptions.PtzActionUnsupportedError` for a
        model without the delete action, and ``UnsupportedError`` for one without pan/tilt
        control and presets or a slot outside the camera's range; nothing is sent for
        these.
        """
        return await self._ptz.async_delete_preset(device_sn, preset)

    async def async_preset_picture(self, device_sn: str, preset: int) -> bytes | None:
        """The JPEG camera ``device_sn`` stored for slot ``preset``, or None when empty.

        The camera's own thumbnail of the slot, taken when the slot was stored — it
        shows the slot's view without turning the camera there. Wakes a battery camera
        but does not move it. Raises :class:`~..exceptions.PtzActionUnsupportedError`
        for a model without the slot picture action, ``UnsupportedError`` for one without
        pan/tilt control and presets or a slot outside the camera's range; nothing is
        sent for these.
        """
        return await self._ptz.async_preset_picture(device_sn, preset)

    async def _ptz_recipe(self, recipe: Recipe, channel: int) -> RecipeReply:
        """Run a preset/pan-tilt recipe. A busy result (a camera still moving answers code
        1, verified on a T8170) is sent once more by the session, as for every command."""
        return await self.session.async_run_recipe(recipe, channel=channel)

    async def async_preset_image(
        self, device_sn: str, preset: int, *, settle: float | None = None, wait: bool = False
    ) -> CameraImage:
        """A live image of camera ``device_sn`` turned to preset slot ``preset``.

        Turns the camera, opens live video at once (a battery camera sleeps about 7 s
        after its last traffic, so the stream keeps it awake while it turns), and keeps
        the first keyframe that arrives ``settle`` seconds after the open (None:
        :data:`PRESET_SETTLE_SECONDS`). The camera stays at the preset only
        while it is awake: once idle it returns to its default slot on its own
        (:meth:`default_preset`, :meth:`async_set_default_preset`).

        One capture holds a camera at a time: a call for the same preset while one runs
        gets that capture's image; any other capture of the camera raises
        :class:`~..exceptions.DeviceBusyError` at once, before anything is sent
        (:class:`~..events.CameraBusyChanged` reports the state). Raises
        ``UnsupportedError`` for a model without presets, for a slot the last read
        showed empty, or where the library sends the camera no live open
        (:meth:`preset_image_support`), each before the camera turns. The live open is
        :meth:`async_open_live`'s: past the session budget
        it raises :class:`~..exceptions.LiveStreamLimitError` at once (the default), or
        with ``wait`` waits up to the first-frame timeout for a stream to end.
        """
        return await self._ptz.async_preset_image(
            device_sn, preset, settle=PRESET_SETTLE_SECONDS if settle is None else settle, wait=wait
        )

    def _event_camera(self, event: SecurityEvent) -> tuple[str, int]:
        """The paired camera an event names: its ``device_sn``, else its ``channel``; on a
        standalone camera, the camera itself."""
        if event.device_sn == self.serial and (own := own_channel(self.device)) is not None:
            return self.serial, own
        by_serial = {d.device_sn: d.channel for d in self.devices}
        by_channel = {d.channel: d.device_sn for d in self.devices}
        if event.device_sn is not None and by_serial.get(event.device_sn) is not None:
            return event.device_sn, cast(int, by_serial[event.device_sn])
        if event.channel is not None and event.channel in by_channel:
            return by_channel[event.channel], event.channel
        raise UnsupportedError("the event names no camera paired to this station")

    def _require_own_event(self, event: SecurityEvent) -> None:
        if event.station_sn is not None and event.station_sn != self.serial:
            raise UnsupportedError(
                f"the event belongs to {redact_serial(event.station_sn)}, not {self._log_name}",
                device_sn=event.station_sn,
            )

    def _media_channel(self, device_sn: str | None, channel: int | None) -> int:
        if channel is not None and device_sn is None:
            return channel
        if device_sn is not None and channel is None:
            return self.channel_for(device_sn)
        raise ValueError("pass exactly one of device_sn or channel")

    async def async_query_events(
        self,
        start_date: str,
        end_date: str,
        *,
        device_sns: Sequence[str] | None = None,
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        """The station's own event records between two ``YYYYMMDD`` dates."""
        sns = list(device_sns) if device_sns is not None else [d.device_sn for d in self.devices]
        return await self.session.async_query_events(sns, start_date, end_date, **kwargs)

    async def async_get_storage(self, *, timeout: float | None = None) -> StorageInfo:
        """Read the storage record: internal disk, external disk and eMMC figures.

        Read-only (the app's HDD screen). The query is the one the eufy app sends this
        model (:func:`~..p2p.storage_info.storage_query`, by serial and the listed
        firmware): the ``1307`` record on the HomeBase 3 family, the ``1307`` / ``11020``
        disk list on a HomeBase 4 class station (declared, its unknown fields None,
        :func:`~..p2p.storage_info.parse_disk_list`), ``55000`` on a HomeBase 2
        from firmware 3.3.7.7, and ``SDINFO_EX`` (``1144``) on a standalone camera, an
        older HomeBase 2 and the small HomeBases, which sets
        :attr:`~..p2p.storage_info.StorageInfo.emmc` alone (the device's SD card or eMMC;
        a medium that is not usable is a result with ``usable`` False, not an error; the
        status grouped as the model's handler groups it,
        :func:`~..devices.model_settings.sd_status_groups`, else, a malformed file too, by
        the library's table). A model the app asks nothing raises
        :class:`CommandUnsupportedError` without sending. Wakes a battery camera. The
        result is also kept as :attr:`storage`.
        """
        query = storage_query(
            self.serial, self.device.main_sw_version, standalone=self.session.standalone
        )
        if query is StorageQuery.SD_INFO:
            return await self.session.async_get_sd_info(
                timeout=timeout, group=await self._sd_status_group()
            )
        if query is StorageQuery.HUB_STORAGE:
            return await self.session.async_get_hub_storage(timeout=timeout)
        if query is StorageQuery.DISK_LIST:
            return await self.session.async_get_disk_list(timeout=timeout)
        if query is StorageQuery.NONE:
            raise CommandUnsupportedError(
                CMD_STORAGE, RECEIPT_NOT_HANDLED, "the eufy app asks this station no storage query"
            )
        return await self.session.async_get_storage(timeout=timeout)

    async def _sd_status_group(self) -> Callable[[int], int]:
        """How the station's model groups an ``SDINFO_EX`` status
        (:meth:`_sd_status_groups`, with the device's parameters as last reported for a
        model that groups its status parameter); for a model without one, or whose file
        is malformed, the library's table (:func:`~..p2p.storage_info.sd_status_group`),
        the library's choice."""
        groups = await self._sd_status_groups()
        if groups is None:
            return sd_status_group
        return lambda status: groups.group(status, self._reported_params(self.device))

    async def _sd_status_groups(self) -> SdStatusGroups | None:
        """The station model's storage status grouping
        (:func:`~..devices.model_settings.sd_status_groups`); None for a model without
        one, or whose file is malformed (logged once). Read off the event loop and
        memoised per product code."""
        code = self._product_code(self.serial)
        if code not in self._sd_groups_memo:
            try:
                found = await asyncio.to_thread(sd_status_groups, code)
            except ModelDataError as err:
                found = None
                if self._throttle.should_log(("sd status groups", code)):
                    _LOGGER.warning(
                        "%s: the storage status grouping of model %s is unreadable (%s); "
                        "grouping by the library's table",
                        self._log_name,
                        code,
                        err,
                    )
            self._sd_groups_memo[code] = found
        return self._sd_groups_memo[code]

    # ── station actions: restart, sound and stop the alarm ───────────────────

    async def async_restart(self, *, timeout: float | None = None) -> CommandOutcome:
        """Restart the station (the eufy app's Restart; verified on a T8030, declared on
        the other models).

        Sends the model's restart request
        (:func:`~..devices.station_config_support.restart_command`, an ECB station scalar
        with value 0) and returns ``APPLIED`` once the station answered it. The station
        then drops the session while it boots: :attr:`state` and every call fail with the
        session's typed errors until the session reconnects on its normal path (the
        supervisor of :meth:`async_start`, or the next call's connect), and a
        :class:`~..events.ConnectionChanged` reports both edges. Raises ``UnsupportedError``
        before sending where :meth:`config_support` grades
        :attr:`~..devices.station_config_support.StationFeature.RESTART` ``UNKNOWN``,
        :class:`CommandRejectedError` for a non-zero result, :class:`CommandNotAppliedError`
        when the station acknowledged it but never answered, and
        :class:`DeviceTimeoutError` without even an ACK.
        """
        evidence = self.config_support(StationFeature.RESTART)
        command = restart_command(self._product_code(self.serial))
        if evidence.support is Support.UNKNOWN or command is None:
            raise UnsupportedError(f"no restart: {evidence.source}")
        # Every model's request is an ECB station scalar without a sub-command.
        await self.session.async_send_ecb_scalar(command[0], 0, timeout=timeout)
        return CommandOutcome.APPLIED

    def _require_action(self, feature: StationFeature) -> None:
        """Raise ``UnsupportedError`` with the reason where :meth:`config_support` grades
        ``feature`` ``UNKNOWN`` on this station; nothing is sent."""
        evidence = self.config_support(feature)
        if evidence.support is Support.UNKNOWN:
            raise UnsupportedError(f"no {feature.value}: {evidence.source}")

    @staticmethod
    def _answered(command: int, outcome: CommandOutcome) -> CommandOutcome:
        """``outcome`` when the station answered; an ACK alone raises ``CommandNotAppliedError``."""
        if outcome is not CommandOutcome.APPLIED:
            raise CommandNotAppliedError(command, f"command {command} acknowledged, never answered")
        return outcome

    async def async_trigger_alarm(
        self, seconds: int = 30, *, timeout: float | None = None
    ) -> CommandOutcome:
        """Sound the station's own siren for ``seconds`` (the eufy app's alarm action;
        verified on a T8030, declared on the other models). **Alarm-affecting.**

        ``seconds`` is one of :data:`~..p2p.messages.SOUND_ALARM_SECONDS` (``ValueError``
        otherwise). Returns ``APPLIED`` once the station answered SET_TONE_FILE (1201)
        or its alarm-tone frame shows the siren on (a HomeBase 3 answers only that way);
        the siren also shows as :class:`~..events.AlarmChanged`.
        Raises ``UnsupportedError`` before sending where :meth:`config_support` grades
        :attr:`~..devices.station_config_support.StationFeature.SOUND_ALARM` ``UNKNOWN``,
        :class:`CommandRejectedError` for a non-zero result, :class:`CommandNotAppliedError`
        when the station acknowledged it but never answered, and
        :class:`DeviceTimeoutError` without even an ACK.
        """
        if seconds not in SOUND_ALARM_SECONDS:
            raise ValueError(f"alarm seconds must be one of {SOUND_ALARM_SECONDS}, not {seconds!r}")
        self._require_action(StationFeature.SOUND_ALARM)
        outcome = await self.session.async_set_tone_file(seconds, timeout=timeout)
        return self._answered(CMD_SET_TONE_FILE, outcome)

    async def async_stop_alarm(self, *, timeout: float | None = None) -> CommandOutcome:
        """Stop the station's siren, whether sounded by :meth:`async_trigger_alarm` or by
        an alarm (SET_TONE_FILE with 0 seconds; verified on a T8030, declared on the
        other models).
        **Alarm-affecting.** Refuses, returns and raises as :meth:`async_trigger_alarm`."""
        self._require_action(StationFeature.SOUND_ALARM)
        outcome = await self.session.async_set_tone_file(0, timeout=timeout)
        return self._answered(CMD_SET_TONE_FILE, outcome)

    # ── device alarms: a camera's own siren and light ──────────────────────────

    def _alarm_waits(self) -> AlarmWaits:
        """The alarm waits as ``station`` holds them now, where tests and consumers patch
        them (:class:`~.alarms.StationAlarms` asks each time it sets an expiry)."""
        return AlarmWaits(
            siren_expiry_margin=SIREN_EXPIRY_MARGIN_S,
            alarm_test_expiry=ALARM_TEST_EXPIRY_S,
            accessory_alarm_window=ACCESSORY_ALARM_WINDOW_S,
        )

    def device_alarms(self, device_sn: str) -> tuple[DeviceAlarm, ...]:
        """The alarm choices the eufy app's alarm button offers for ``device_sn`` (a
        device paired here, or this station): its own siren, light or both, by its model
        and how it is reached (:mod:`~..devices.device_alarm`; declared: eufy app, not
        verified on hardware). Empty when the app offers the device none, or when
        ``device_sn`` is neither this station nor paired to it.

        Choices that send the same start and stop requests are one choice (the app's
        default where it is among them): a HomeBase's own serial whose choices all send
        the station siren request of :meth:`async_trigger_alarm` offers sound only."""
        return self._alarms.device_alarms(device_sn)

    def device_alarm_default(self, device_sn: str) -> DeviceAlarm | None:
        """The choice the app preselects for ``device_sn``; None when it offers none or
        ``device_sn`` is neither this station nor paired to it."""
        return self._alarms.device_alarm_default(device_sn)

    def device_alarm_test(self, device_sn: str) -> bool:
        """Whether ``device_sn``'s alarm is an accessory's short alarm test (a siren, a
        sensor: :attr:`~..devices.device_alarm.DeviceAlarms.alarm_test`), by the model
        and connect type :meth:`device_alarms` reads; False where :meth:`device_alarms`
        is empty and for any other alarm (a camera's, the station tone). No I/O.

        Its :meth:`async_trigger_device_alarm` sounds the test once, and an on state the
        test set is announced with ``alarm_test`` (:class:`~..events.DeviceAlarmChanged`).
        """
        return self._alarms.device_alarm_test(device_sn)

    def device_alarm_on(self, device_sn: str) -> bool | None:
        """Whether ``device_sn``'s own alarm (siren, light or both) is on, from the frames
        the eufy app reads it from; None before any, where :meth:`device_alarms` is
        empty, for a paired device without a channel, and after :meth:`async_close`.
        Each transition is announced as :class:`~..events.DeviceAlarmChanged`.

        A device whose alarm request is SET_TONE_FILE (1201) sounds the station's alarm
        tone: its state is the station's alarm (:attr:`alarming`, None before any
        :class:`~..events.AlarmChanged`), as for a HomeBase's own serial, with its rules
        (no countdown: it stays on until the next transition). Any other device reads the
        device-siren frames (``0x04B2``) on its channel as the app does
        (:attr:`~..p2p.alarm.AlarmFrame.alarm_state`): on for an on type with time left,
        off for an off type (0, 1, 15/16/17) with none; other frames and parameter dumps
        change nothing. An on state reads off when its time left plus
        :data:`SIREN_EXPIRY_MARGIN_S` passes without another frame on that channel (an
        end frame lost, or sent while the session was down). On the channel of a model
        the app files as a sensor (:func:`~..devices.device_alarm.frames_read_by_type`:
        sirens, sensors) the time left is not read: an on type reads on (a siren a station
        rule sounds is reported ``[53, 0]``) with :data:`ACCESSORY_ALARM_WINDOW_S` as its
        time left, an off type off; the station's own alarm end does not end it. An accessory's alarm test
        (:attr:`~..devices.device_alarm.DeviceAlarms.alarm_test`) reads on from the
        receipt of :meth:`async_trigger_device_alarm` until the station's off frame on its
        channel (the test ended), the stop's receipt, or :data:`ALARM_TEST_EXPIRY_S`
        (``alarm_test`` in the event); an on state a siren frame set stays with the
        frames, through a test's start and its stop's receipt, and a siren frame on
        during a test takes the state over, announced again (on, ``alarm_test`` False)."""
        return self._alarms.device_alarm_on(device_sn)

    async def async_trigger_device_alarm(
        self,
        device_sn: str,
        alarm: DeviceAlarm | int | None = None,
        *,
        timeout: float | None = None,
    ) -> CommandOutcome:
        """Sound ``device_sn``'s own alarm (``alarm``, default the app's preselected
        choice) as the eufy app's alarm button does: for the 30 s the app uses on a
        camera, and on an accessory (a siren, a sensor) as the app's short alarm test
        (1826, about 5-6 s, no duration sent; reported on a HomeBase 2 with a T8970
        siren, declared: eufy app elsewhere). **Alarm-affecting.**

        Sends the start request the device's handler builds for its model and connect
        type: SET_DEVS_TONE_FILE (1202) or an accessory's 1826 on the device's channel,
        or SET_TONE_FILE (1201); the stop request may use another command (an
        accessory's 1871 or 61017). Returns ``APPLIED`` once the station answered the
        command, or once the frame of the command sent shows the alarm on: for 1201 the
        alarm-tone frame on any channel, for any other command the device-siren frame
        (``0x04B2``) on the device's channel, read as :meth:`device_alarm_on` reads it
        (by its type alone on a Sensor-category model's channel); a transport ACK alone
        is never success.

        An accessory's alarm test (:attr:`~..devices.device_alarm.DeviceAlarms.alarm_test`)
        is sent with the app's body (``transaction`` inside ``payload``) and completes as
        the app's does, on the station's receipt: the app's result for this request is
        receipt code 0, returned as ``DELIVERED`` (sent and taken by the station, the
        test's sound not confirmed); a 0x0547 reply or the siren frame arriving first
        still returns ``APPLIED``, and :meth:`device_alarm_on` reads it on until the
        test ends. Its stop ends only that test; a station-run alarm (the HomeBase's
        alarm, a camera's alarm, a mode's alarm) ends with :meth:`async_stop_alarm`, the
        camera's own :meth:`async_stop_device_alarm` or a mode change.

        A HomeBase's own serial is its station siren, refused like
        :meth:`async_trigger_alarm`. Raises ``UnsupportedError`` before sending when
        ``device_sn`` is neither this station nor paired to it, when the app offers the
        device no alarm or not ``alarm`` (:meth:`device_alarms`; an int that is no
        :class:`DeviceAlarm` too), :class:`CommandRejectedError` for a non-zero result
        or receipt, :class:`CommandNotAppliedError` when the station acknowledged it but
        no confirmation came (for an alarm test: no receipt), and
        :class:`DeviceTimeoutError` without even an ACK.
        """
        return await self._alarms.trigger_device_alarm(device_sn, alarm, timeout=timeout)

    async def async_stop_device_alarm(
        self,
        device_sn: str,
        alarm: DeviceAlarm | int | None = None,
        *,
        timeout: float | None = None,
    ) -> CommandOutcome:
        """Stop ``device_sn``'s own alarm with the stop request of ``alarm`` (default the
        app's preselected choice); confirmed by the frame of the command sent showing it
        off, or for an accessory's alarm test by the station's receipt (``DELIVERED``),
        which ends only that test. **Alarm-affecting.** Refuses, returns and raises as
        :meth:`async_trigger_device_alarm`.

        On the device of a running managed alarm (:meth:`async_start_managed_alarm`) with
        its choice (``alarm`` None or the default) it ends that alarm instead, with its one
        stop, as :meth:`async_stop_managed_alarm` (``timeout`` unused)."""
        if alarm in (None, self.device_alarm_default(device_sn)):
            outcome = await self._managed.stop(device_sn)
            if outcome is not None:
                return outcome
        return await self._alarms.stop_device_alarm(device_sn, alarm, timeout=timeout)

    @property
    def managed_alarm(self) -> ManagedAlarm | None:
        """The managed alarm running on this station
        (:meth:`async_start_managed_alarm`); None when none runs. No I/O."""
        return self._managed.state

    async def async_start_managed_alarm(
        self, device_sn: str, duration: float, *, interval: float = MANAGED_ALARM_INTERVAL_S
    ) -> ManagedAlarm:
        """Sound ``device_sn``'s alarm test again and again for ``duration`` seconds: an
        opt-in managed alarm for an accessory whose only alarm is the eufy app's short
        alarm test (:meth:`device_alarm_test`; a siren, a sensor). **Alarm-affecting.**

        The station has no sustained alarm for such a device: the library sends the
        test's start every ``interval`` seconds from the first (by the clock, not the
        receipts) while ``duration`` runs, then the test's stop once. ``duration`` is a
        hard bound: no start is sent after it, a start still waiting for its result then
        is given up, and the stop follows at its end. A start slower than ``interval``
        does not bunch the next ones: a time it ran past is skipped. The sound is
        intermittent: each test sounds a few seconds, and a start during a running test
        does not make it continuous (reported by a user on a T8970 behind a HomeBase 2 at
        spacings of 1.5 to 6 s; not verified). The requests are the alarm test's own
        (:meth:`async_trigger_device_alarm`, :meth:`async_stop_device_alarm`), sent one
        at a time by one task; nothing else is sent, the security mode is not changed.

        ``duration`` is in (0, :data:`MANAGED_ALARM_MAX_DURATION_S`], ``interval`` in
        [:data:`MANAGED_ALARM_MIN_INTERVAL_S`, :data:`MANAGED_ALARM_MAX_INTERVAL_S`]
        (default :data:`MANAGED_ALARM_INTERVAL_S`); ``ValueError`` otherwise. Raises
        ``UnsupportedError`` when :meth:`device_alarm_test` is False for ``device_sn`` and
        :class:`~..exceptions.ManagedAlarmActiveError` while one runs on this station
        (for any device; it runs on), each before anything is sent.

        Returns once the first start was taken (:meth:`async_trigger_device_alarm`'s
        result), with :attr:`managed_alarm`. When the managed alarm ends before that, no
        managed alarm runs and no event comes; this call raises the first start's error
        or the session's (after one stop was tried), or
        :class:`~..exceptions.ManagedAlarmEndedError` for a stop, the end of ``duration``
        (each after its one stop) or :meth:`async_close` (no stop).

        It ends after ``duration``, on :meth:`async_stop_managed_alarm` or the device's
        own :meth:`async_stop_device_alarm` (one stop each), when a later start fails or
        the session goes down (one stop tried; nothing is resent or resumed after a
        reconnect), when this call is cancelled before it returns, and on
        :meth:`async_close` (no stop). :class:`~..events.ManagedAlarmChanged` announces it
        on and off, with the reason; :class:`~..events.DeviceAlarmChanged` keeps reporting
        each alarm test.
        """
        if isinstance(duration, bool) or not isinstance(duration, int | float):
            raise ValueError(f"managed alarm duration must be seconds, not {duration!r}")
        if not 0 < duration <= MANAGED_ALARM_MAX_DURATION_S:
            raise ValueError(
                f"managed alarm duration must be in (0, {MANAGED_ALARM_MAX_DURATION_S}] s,"
                f" not {duration!r}"
            )
        if isinstance(interval, bool) or not isinstance(interval, int | float):
            raise ValueError(f"managed alarm interval must be seconds, not {interval!r}")
        if not MANAGED_ALARM_MIN_INTERVAL_S <= interval <= MANAGED_ALARM_MAX_INTERVAL_S:
            raise ValueError(
                f"managed alarm interval must be in [{MANAGED_ALARM_MIN_INTERVAL_S},"
                f" {MANAGED_ALARM_MAX_INTERVAL_S}] s, not {interval!r}"
            )
        if not self.device_alarm_test(device_sn):
            raise UnsupportedError(
                f"{redact_serial(device_sn)}: the eufy app offers this device no alarm test",
                device_sn=device_sn,
            )
        return await self._managed.start(device_sn, float(duration), float(interval))

    async def async_stop_managed_alarm(self, device_sn: str) -> CommandOutcome | None:
        """End ``device_sn``'s managed alarm (:meth:`async_start_managed_alarm`): no
        further start (a start waiting for its result is given up), then the alarm test's
        stop once. **Alarm-affecting.** Returns the stop's outcome and raises its error as
        :meth:`async_stop_device_alarm`; the managed alarm has ended either way. Raises
        ``StationUnreachableError`` when :meth:`async_close` ended it before that stop's
        result. Returns None, sending nothing, when no managed alarm of ``device_sn``
        runs. A cancelled call leaves the stop to be sent."""
        return await self._managed.stop(device_sn)

    @property
    def storage(self) -> StorageInfo | None:
        """The last storage record read or pushed; None until one arrived.

        The station pushes a record when a format finishes and whenever another client
        reads it, each announced as :class:`~..events.StorageChanged`.
        """
        return self.session.storage

    async def async_event_summaries(
        self, *, timeout: float | None = None
    ) -> tuple[DeviceEventSummary, ...]:
        """Every device's retained-history count and newest still, in one query (10013).

        Includes non-video rows and separate items per sensor identifier.
        A reply without rows is retried, not read as zero counts.
        See :meth:`~..p2p.session.StationSession.async_event_summaries`.
        """
        return await self.session.async_event_summaries(timeout=timeout)

    async def async_list_history_dates(
        self, start_date: date, end_date: date, *, timeout: float | None = None
    ) -> list[date]:
        """The station's active history dates (10008), sorted, both bounds inclusive.

        One successful station-wide query, including dates with non-video history.
        Unanswered requests are resent within the timeout.
        See :meth:`~..p2p.session.StationSession.async_list_history_dates`.
        """
        return await self.session.async_list_history_dates(start_date, end_date, timeout=timeout)

    async def async_list_history(
        self, start_date: str, end_date: str | None = None, **kwargs: Any
    ) -> list[HistoryRecord]:
        """History records across all devices from ``start_date`` to ``end_date``
        (``YYYYMMDD``, both included), newest first; paged like the app (see
        :meth:`~..p2p.session.StationSession.async_list_history`)."""
        return await self._history.list_history(start_date, end_date, **kwargs)

    async def async_history_record(self, record_id: int) -> HistoryRecord | None:
        """The history row of one ``record_id`` (one query), or None when the station has
        none. Raises :class:`~..exceptions.UnsupportedError`, before sending, on a
        standalone device (it lists no history) and for an id that carries no day; on
        every station a listed row is looked up by its
        :attr:`~..events.HistoryRecord.ref` (:meth:`async_history_record_by_ref`)."""
        return await self._history.history_record(record_id)

    async def async_history_record_by_ref(
        self, ref: str, *, device_sn: str | None = None, timeout: float | None = None
    ) -> HistoryRecord:
        """The history row a listed row's :attr:`~..events.HistoryRecord.ref` names, on
        every station (a HomeBase 2's ids carry no day: the ref carries the station day
        and start time); the row carries the same ``ref``. One history query, or on a
        station paged by start time at most two
        (:meth:`~..p2p.session.StationSession.async_find_history_record`).

        ``ref`` is the text as the library gave it; with ``device_sn`` it must be a
        row of that camera. ``timeout`` bounds each query (None:
        :data:`~..p2p.session.HISTORY_QUERY_TIMEOUT`); none is resent.

        Raises before anything is sent: :class:`~..exceptions.RecordingRefError` (a
        ``ValueError``) for a ref that does not check out for this station (and
        ``device_sn``) or one that does not parse; ``UnsupportedError`` for a
        ``device_sn`` not paired here and on a standalone device. Raises
        :class:`~..exceptions.RecordNotFoundError` when the station no longer lists
        that row (deleted, or that id now belongs to another camera) and, on a station
        paged by start time, for a row behind a full page of rows that started in
        its own second (of the same camera when native filtering is applied, or of
        any device in a station-wide answer).
        """
        return await self._history.history_record_by_ref(ref, device_sn=device_sn, timeout=timeout)

    async def async_list_recordings(
        self,
        device_sn: str | None = None,
        *,
        days: int = RECORDINGS_DAYS,
        since: datetime | None = None,
        limit: int | None = None,
        before: int | None = None,
        until: date | None = None,
        zone: tzinfo | None = None,
        timeout: float | None = None,
    ) -> list[HistoryRecord]:
        """The recordings on the station's disk, newest first: the history rows with a
        valid :attr:`~..events.HistoryRecord.video_path`, of ``device_sn`` (None: every
        camera paired here).

        Covers today and ``days - 1`` days back, one history query per day and page;
        with ``since``, only rows that started at or after it, and days before its day
        are not asked. The camera is not woken. A standalone device lists no recordings:
        an empty list.

        ``zone`` (None: the host's) says which day is today and which day a ``datetime``
        given as ``since`` or ``until`` falls on; each day asked is the station's local day
        of that date, and no day after today is listed. A list view may pass the consumer's
        zone (the host's can differ, as in a container on UTC). A sync that keeps a mark
        passes the station's (:meth:`async_device_zone`) on every call, the consumer's only
        when that is None, or it can lose recordings for good, whether or not the rows carry
        an offset: with a ``zone`` behind the station's, the station's new day is not asked
        before midnight in ``zone``, and a mark moved on meanwhile passes its rows; with a
        ``zone`` ahead, ``since`` falls on a later day than the station's, and the rest of
        the station's day is not asked.

        Pages (for a list view, prefer :meth:`async_list_recordings_page`, whose cursor
        works on every station): ``limit`` stops the walk as soon as that many rows are
        found, so only the days (and pages) up to the last row are asked; ``before`` (the
        ``record_id`` of the previous page's last row; deprecated in favour of that
        cursor) starts below that row, in its day. A page shorter than ``limit`` means
        the window holds no more; a full page may be followed by an empty one. ``until``
        starts the walk at that day: its rows and older ones (a later day counts as
        today; a ``datetime`` as its day in ``zone``). ``days`` still counts back from
        today, so an ``until`` before the window lists nothing. ``before`` wins over
        ``until``. Raises :class:`ValueError`, before anything is sent, for ``days`` or
        ``limit`` below 1 and a ``before`` that carries no day
        (:func:`~..p2p.messages.record_id_day`).

        ``timeout`` bounds each history query (None:
        :data:`~..p2p.session.HISTORY_QUERY_TIMEOUT`); an unanswered one is asked once
        more, then :class:`~..exceptions.DeviceTimeoutError` is raised.

        A detection's row exists while its clip still records: download a row once
        :meth:`recording_settled` says so.
        """
        return await self._history.list_recordings(
            device_sn,
            days=days,
            since=since,
            limit=limit,
            before=before,
            until=until,
            zone=zone,
            timeout=timeout,
        )

    async def async_list_recordings_page(
        self,
        device_sn: str | None = None,
        *,
        limit: int,
        days: int = RECORDINGS_DAYS,
        cursor: str | None = None,
        until: date | None = None,
        page_days: int | None = None,
        zone: tzinfo | None = None,
        timeout: float | None = None,
    ) -> RecordingsPage:
        """One page of :meth:`async_list_recordings` (the same rows, window and
        ``timeout``): up to ``limit`` recordings, newest first, and the cursor of the
        next page.

        ``cursor`` (None: the first page) is a page's ``next_cursor`` handed back as it
        came: opaque text, JSON-safe, the same for the same position of the same listing
        (station and ``device_sn``). The page starts after the row it names, or at the
        day it names when the last page ended on a day boundary; ``cursor`` wins over
        ``until`` (the day the first page starts at, as in :meth:`async_list_recordings`).
        ``page_days`` bounds the days one page asks (None: the rest of the window).
        ``zone`` is read as in :meth:`async_list_recordings` (the consumer's for a list
        view, the station's for a sync): pass the same one for every page, since the window
        counts back from its today.

        ``next_cursor`` is None when the window holds no more: a full page names its
        last row (the next page may be empty), or its last row with a ``record_id``
        when rows without one end it (those may then come again); a short page that
        stopped at ``page_days`` with window days left names the day before the ones it
        asked.
        Positions are the station's own days (the day a row's id carries, else the day
        its query named), never the host's.

        Raises before anything is sent: :class:`~..exceptions.RecordingCursorError` (a
        ``ValueError``) for a cursor that does not check out for that station and camera
        or one that does not parse; :class:`ValueError` for ``limit``, ``days`` or
        ``page_days`` below 1; ``UnsupportedError`` for a device not paired here. A
        standalone device lists none: an empty page without a cursor.
        """
        return await self._history.list_recordings_page(
            device_sn,
            limit=limit,
            days=days,
            cursor=cursor,
            until=until,
            page_days=page_days,
            zone=zone,
            timeout=timeout,
        )

    def needs_recording_match(self, event: SecurityEvent) -> bool:
        """Whether ``event`` is a camera detection whose recording only
        :meth:`async_wait_recording_for_detection` can find: an event of this station
        (not a standalone device) with a time and a :data:`~..events.DETECTION_KINDS`
        detection, naming no recording (no ``video_path``, no ``record_id``), of a
        paired device whose model has a camera (:attr:`~..devices.types.DeviceModel.has_camera`)
        or is unknown, whose detections this station does not send over P2P
        (:meth:`local_detections_for` not ``VERIFIED``).

        A catalogued camera of a HomeBase 3 sends its detections over P2P with their
        recording named, so they never need the match; a model the library does not know
        counts as a camera whose detections the station does not send, so they do.
        """
        if event.station_sn is not None and event.station_sn != self.serial:
            return False
        if self.is_standalone or event.event_time_ms is None:
            return False
        if event.video_path is not None or event.record_id:
            return False
        if event.detection not in DETECTION_KINDS:
            return False
        try:
            device_sn, _ = self._event_camera(event)
        except UnsupportedError:
            return False
        model = model_for_serial(device_sn)
        if model is not None and not model.has_camera:
            return False
        return self.local_detections_for(device_sn).support is not Support.VERIFIED

    async def async_recording_for_detection(
        self,
        event: SecurityEvent,
        *,
        quiet: float = RECORDING_QUIET,
        timeout: float | None = None,
    ) -> DetectionRecording:
        """Where the recording of a detection stands now: one look at the history, no
        waiting (:meth:`async_wait_recording_for_detection` waits).

        An event naming a ``record_id`` that carries a day is looked up by it (one
        query). Otherwise the event's camera's recordings are listed around the event's
        time and matched: the row named by the event's ``video_path``; else the row
        whose start lies within :data:`RECORDING_MATCH_WINDOW` of the event's time
        (bounds included), a row that ended before the event's time after every other,
        then the closest start, on a tie the one that began first, then the lower
        ``record_id``; else the row that holds that time (it began
        earlier and had not ended by then, or runs still), the latest start first. So a
        second detection of the same camera inside one clip gets that clip's row. The
        window is inferred, not measured on a HomeBase 2. The listing goes back from the
        event's day to the page holding a recording that started
        :data:`RECORDING_MATCH_GIVE_UP` before the event, or before the oldest detection of
        the camera whose search is still within that bound (rows come newest first: a busy
        day costs one page, not the whole day). Looks at one camera share a listing: one
        in flight, or one finished less than :data:`RECORDING_MATCH_FRESH` ago, answers
        every look it reaches back far enough for. Row times written without an offset
        are read in the station's zone (its ``timezone_set``, else its cloud entry's
        ``time_zone``, else the host's), in an hour that zone repeats as the reading
        nearer the event, and the days asked are the station's.

        The answer is ``SETTLED`` (the row's end lies ``quiet`` or more before the listing
        that read it began, as :meth:`recording_settled` says for that time: a listing
        slower than ``quiet`` settles no row that grew while it ran), ``RECORDING``
        (``retry_at``: the row's end plus ``quiet``, or :data:`RECORDING_MATCH_RETRY` from
        now while it has no end or once that time has passed; a row that ended before the
        event, which only matches when no other row in the window does, stays
        ``RECORDING``, asked again every :data:`RECORDING_MATCH_RETRY`, until
        :data:`RECORDING_MATCH_GIVE_UP` after the event, since the event's own row may
        still be listed; then it is ``SETTLED``) or
        ``NOT_LISTED`` (``retry_at``: :data:`RECORDING_MATCH_RETRY` from now; ``offset_s``:
        the camera's nearest listed recording). ``retry_at`` is never later than
        :data:`RECORDING_MATCH_GIVE_UP` after the event, and None past it.

        ``timeout`` bounds each history query (None:
        :data:`~..p2p.session.HISTORY_QUERY_TIMEOUT`). Raises
        :class:`~..exceptions.UnsupportedError`, before anything is sent, for an event of
        another station, naming no camera paired here, without a time (unless its
        ``record_id`` carries a day) and on a standalone device (it lists no history);
        :class:`~..exceptions.RecordNotFoundError` when its ``record_id`` names another
        camera's row.
        """
        self._require_own_event(event)
        device_sn, _ = self._event_camera(event)
        found, ended_s = await self._history.recording_for_detection(
            event,
            device_sn,
            window=RECORDING_MATCH_WINDOW,
            retry=RECORDING_MATCH_RETRY,
            give_up=RECORDING_MATCH_GIVE_UP,
            fresh=min(RECORDING_MATCH_FRESH, RECORDING_MATCH_RETRY / 2, quiet / 2),
            quiet=quiet,
            zone=await self.async_device_zone(),
            timeout=timeout,
        )
        # a NOT_LISTED answer naming the nearest row also gives that row's end ("?": none)
        ended = ""
        if found.state is DetectionRecordingState.NOT_LISTED and found.offset_s is not None:
            ended = ", ended ?" if ended_s is None else f", ended {ended_s:+.1f}s"
        _LOGGER.debug(
            "%s: recording of a detection of %s: %s, row %s, offset %s%s",
            self._log_name,
            redact_serial(device_sn),
            found.state,
            None if found.record is None else found.record.record_id,
            None if found.offset_s is None else f"{found.offset_s:+.1f}s",
            ended,
        )
        return found

    async def async_wait_recording_for_detection(
        self,
        event: SecurityEvent,
        *,
        quiet: float = RECORDING_QUIET,
        timeout: float | None = None,
    ) -> HistoryRecord | None:
        """The recording of a detection once it has settled, or None when none is
        listed by :data:`RECORDING_MATCH_GIVE_UP` after the event (or its row never
        settles by then).

        Asks :meth:`async_recording_for_detection` (same match, ``quiet`` and
        ``timeout``) and, until it answers ``SETTLED``, sleeps to its ``retry_at`` and
        asks again. The wait is the clip's length plus ``quiet`` plus at most one
        :data:`RECORDING_MATCH_RETRY`, never past :data:`RECORDING_MATCH_GIVE_UP` after
        the event (180 s), which is also when a row that ended before the event is taken
        when no other came; each ask lists the camera's recordings of those minutes, and
        the waits of one camera's detections share their listings. A
        second detection of the same camera inside one clip gets the same row. For the
        trigger frame and thumbnail pass :meth:`event_with_recording` to
        :meth:`async_event_image`. Cancel the call to stop waiting.

        A look that fails with a :class:`~..exceptions.CommunicationError` (the station
        unreachable, a query unanswered) is logged (once per 5 minutes) and asked again
        :data:`RECORDING_MATCH_RETRY` later, within the same bound; at the bound the wait
        returns None when some look was answered, and raises the last error when none
        was. An event without a time has no bound: its error is raised at once. Any
        other error of :meth:`async_recording_for_detection` (``UnsupportedError``,
        ``RecordNotFoundError``) is raised at once.
        """
        answered = False
        while True:
            try:
                found = await self.async_recording_for_detection(
                    event, quiet=quiet, timeout=timeout
                )
            except CommunicationError as err:
                retry_at = self._match_retry_after(event, err)
                if retry_at is None:
                    if answered:
                        return None
                    raise
            else:
                answered = True
                if found.state is DetectionRecordingState.SETTLED:
                    return found.record
                if found.retry_at is None:
                    return None
                retry_at = found.retry_at
            await asyncio.sleep(max(0.0, (retry_at - datetime.now(UTC)).total_seconds()))

    def _match_retry_after(self, event: SecurityEvent, err: CommunicationError) -> datetime | None:
        """When to look again for ``event``'s recording after a failed look:
        :data:`RECORDING_MATCH_RETRY` from now, no later than
        :data:`RECORDING_MATCH_GIVE_UP` after the event; None past that bound or without
        an event time."""
        if event.event_time_ms is None:
            return None
        now = datetime.now(UTC)
        bound = datetime.fromtimestamp(event.event_time_ms / 1000, UTC) + timedelta(
            seconds=RECORDING_MATCH_GIVE_UP
        )
        if now >= bound:
            return None
        retry_at = min(now + timedelta(seconds=RECORDING_MATCH_RETRY), bound)
        if self._throttle.should_log(("recording match failed", event.device_sn, event.channel)):
            _LOGGER.info(
                "%s: recording of a detection: listing failed (%s); asking again in %.0fs",
                self._log_name,
                err,
                (retry_at - now).total_seconds(),
            )
        return retry_at

    def event_with_recording(self, event: SecurityEvent, record: HistoryRecord) -> SecurityEvent:
        """``event`` naming ``record`` as its recording: its ``video_path``, its
        ``record_id`` when it has one, and its ``thumb_path`` when that is a valid still
        path. Pass it to :meth:`async_event_image` for the trigger frame
        (``TRIGGER_FRAME``) or the thumbnail. Raises :class:`ValueError` for a record of
        another camera or one without a recording.
        """
        device_sn, _ = self._event_camera(event)
        if record.device_sn != device_sn:
            raise ValueError("the record is another camera's")
        if record.video_path is None:
            raise ValueError("the record carries no recording")
        thumb = record.thumb_path
        return replace(
            event,
            video_path=record.video_path,
            record_id=record.record_id if record.record_id > 0 else event.record_id,
            thumb_path=thumb if is_station_still_path(thumb) else event.thumb_path,
        )

    @staticmethod
    def recording_settled(
        record: HistoryRecord, *, now: datetime | None = None, quiet: float = RECORDING_QUIET
    ) -> bool:
        """Whether ``record``'s clip looks finished: its end time lies ``quiet`` seconds
        (:data:`RECORDING_QUIET`) in the past. A row without times is not.

        A detection's row exists while its clip still records, so download only settled
        rows; :meth:`async_download_recording` reads the row again afterwards and
        :attr:`~..p2p.clip.MediaClip.complete` is False when it gained frames meanwhile.
        """
        return StationHistory.recording_settled(record, now=now, quiet=quiet)

    async def async_download_recording(
        self,
        record: HistoryRecord,
        write: ClipWriter,
        *,
        wait: bool = True,
        on_section: SectionCallback | None = None,
    ) -> MediaClip:
        """Download a history record's recording as one MPEG-TS clip into ``write``.

        The station plays it off its disk on an extra session (the camera is not woken;
        see :meth:`~..p2p.session.StationSession.async_download_recording`): about as fast
        as it was recorded or faster, the original video (HEVC or H.264) and AAC untouched. The clip
        carries the record's ``started_at``, ``record_id`` and its frame count, so
        :attr:`~..p2p.clip.MediaClip.complete` says whether everything arrived.

        A recording whose video codec changes midway is cut there (``ended_early``)
        unless ``on_section`` is passed: then the clip goes on as a new section from the
        keyframe of the other codec, a transport stream of its own, as the app starts a
        new file there, and ``on_section`` is awaited with each
        :class:`~..p2p.clip.ClipSection` (codec, size, byte offset) before its first byte
        reaches ``write``; :attr:`~..p2p.clip.MediaClip.sections` lists them all. Store one
        file per section (or split the stored clip at each ``byte_offset``).

        Raises :class:`~..exceptions.UnsupportedError`, before anything is sent, for a
        record without a valid recording path, of a device not paired here, on a
        standalone device, or on a station whose session carries no media (a WebRTC
        station link); :class:`~..exceptions.LiveStreamLimitError` past the session
        budget (with ``wait``, after waiting for a stream to end); otherwise what the
        playback raises.
        """
        return await self._history.download_recording(
            record, write, wait=wait, on_section=on_section
        )

    async def async_play_recording(
        self,
        record: HistoryRecord,
        write: ClipWriter,
        *,
        wait: bool = True,
        realtime: bool = True,
        on_section: SectionCallback | None = None,
    ) -> MediaClip:
        """Play a history record's recording for a viewer, as MPEG-TS into ``write``.

        The same TS as :meth:`async_download_recording` (the original video and AAC
        untouched), played with the app's playback command on an extra session and
        written as it arrives, from the first keyframe on, so a viewer starts without
        waiting for the whole clip (see
        :meth:`~..p2p.session.StationSession.async_play_recording`). With ``realtime``
        (the default) frames go at the recording's own pace, as a live window such as
        HLS needs it. Cancel the call to stop: the extra session closes and the station
        stops sending. A play never waits for a download of this station.

        With ``on_section`` a video-codec change goes on as a new section, as the app's
        player switches its decoder there (as for :meth:`async_download_recording`; start
        a new init segment, an HLS discontinuity, at each section after the first);
        without it the play ends there.

        Raises what :meth:`async_download_recording` raises.
        """
        return await self._history.play_recording(
            record, write, wait=wait, realtime=realtime, on_section=on_section
        )
