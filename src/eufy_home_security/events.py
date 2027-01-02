"""Events the library emits.

Security events arrive two ways — pushed by the station over local P2P, and
relayed by the eufy cloud over FCM — and both decode into the same
:class:`SecurityEvent`, tagged with its :class:`EventSource`. The two channels
overlap but are not interchangeable: P2P is about a second faster for camera
detections and works without internet; off the LAN a P2P session through the
station's rendezvous servers delivers P2P events too, and only the cloud carries
arming pushes (see ``docs/protocol/events.md``). The station's own
guard-mode reports over P2P become :class:`GuardModeChanged`, not a
:class:`SecurityEvent`. :class:`~.client.EufySecurity` de-duplicates across both
channels (:class:`EventDeduplicator`): each real occurrence is emitted once,
plus enrichment copies that add media paths, a picture or a more specific kind
(:attr:`SecurityEvent.enriches`); in a session's occurrence of kinds of their
own (a press, crying, a sound), the first push of each further kind is emitted
too, so one :attr:`SecurityEvent.dedupe_key` can carry several events with
``enriches`` False.

Subscribers receive the :data:`Event` union and return nothing; subscribing
returns a callable that unsubscribes (the Home Assistant convention).
"""

from __future__ import annotations

import logging
import math
import re
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from enum import IntEnum, StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, TypeGuard

from ._logging import LogThrottle, redact_serial
from .devices.locks import PUSH_METHODS, PUSH_STATES, PUSH_USER_EVENTS
from .devices.recipes import PresetPosition
from .devices.support import Evidence, Support
from .exceptions import (
    CipherUnusableError,
    CloudError,
    CommunicationError,
    DeviceTimeoutError,
    EufySecurityError,
    HandshakeError,
    RefreshCooldownError,
    UnsupportedConnInitError,
)
from .models import E2EKey, FrameCipher, GuardMode, ValueSource
from .p2p._json import parse_json

if TYPE_CHECKING:
    from .cloud.status import DeviceListSource
    from .devices.device_alarm import DeviceAlarm
    from .devices.garage import GarageDoorSource, GarageDoorState
    from .devices.lock_settings import LockSettings
    from .devices.locks import LockMethod, LockState, LockStateSource
    from .devices.online import OnlineSource
    from .p2p.storage_info import StorageInfo
    from .station import StationState

_LOGGER = logging.getLogger(__name__)


class EventSource(StrEnum):
    """Which channel delivered an event."""

    P2P = "p2p"
    CLOUD = "cloud"


class GuardModeOrigin(StrEnum):
    """What a :class:`GuardModeChanged` was taken from (see :class:`GuardModeTracker`)."""

    REPORT = "report"
    """The station's own state: over P2P its ``0x047F`` mode report, a parameter dump
    or notify, an arm's result or read-back; over the cloud the device list's copy of
    its parameters. Never dropped as stale."""
    PUSH = "push"
    """An arming push (:attr:`SecurityEvent.guard_mode`), cloud or P2P: dated by its
    event time, which can lie before the moment it arrives."""


_APP_PUSH_ENUM: Final = Evidence(Support.DECLARED, "eufy app push message enum")
_CUS_PUSH_MODE: Final = Evidence(
    Support.DECLARED, "eufy app CusPushMode", "no msg_type 16 push captured on any channel"
)
_ALARM_PUSH_SEEN: Final = Evidence(
    Support.VERIFIED,
    "live FCM capture",
    "alarm_type 3 and 25 at a trigger, 16 when stopped from the app; never sent over P2P",
)


class PushMessageType(IntEnum):
    """``msg_type``: the subsystem that raised a push (HomeBase-paired devices)."""

    SECURITY = 1
    TFCARD = 2
    DOOR_SENSOR = 3
    CAM_STATE = 4
    GSENSOR = 5
    BATTERY_LOW = 6
    BATTERY_HOT = 7
    LIGHT_STATE = 8
    ARMING = 9
    ALARM = 10
    BATTERY_FULL = 11
    REPEATER_RSSI_WEAK = 12
    UPGRADE_STATUS = 13
    MOTION_SENSOR = 14
    BAT_DOORBELL = 15
    ALARM_DELAY = 16
    HUB_BATT_POWERED = 17
    INDOOR = 18
    SMARTLOCK = 19
    LOCK = 20
    BBM_SOCK = 21
    DOOR_STATUS = 22
    HHD = 23

    @property
    def evidence(self) -> Evidence:
        """How this value is known: seen live, or only named by the app."""
        return _MESSAGE_TYPE_EVIDENCE.get(self, _APP_PUSH_ENUM)


_MESSAGE_TYPE_EVIDENCE: Final[Mapping[PushMessageType, Evidence]] = MappingProxyType(
    {
        PushMessageType.ARMING: Evidence(
            Support.VERIFIED, "live FCM capture", "never captured over P2P"
        ),
        PushMessageType.ALARM: _ALARM_PUSH_SEEN,
        PushMessageType.ALARM_DELAY: _CUS_PUSH_MODE,
        PushMessageType.INDOOR: Evidence(Support.VERIFIED, "live P2P and FCM capture"),
    }
)


class DetectionType(IntEnum):
    """``event_type``: what a camera detected."""

    MOTION = 3101
    PERSON = 3102
    DOORBELL_PRESS = 3103
    CRYING = 3104
    SOUND = 3105
    PET = 3106
    VEHICLE = 3107
    DOG = 3108
    DOG_LICK = 3109
    DOG_POOP = 3110
    IDENTITY_PERSON = 3111
    STRANGER_PERSON = 3112

    @property
    def evidence(self) -> Evidence:
        """How this value is known: seen live, or only named by the app."""
        return _DETECTION_EVIDENCE.get(self, _APP_PUSH_ENUM)


_SEEN_LIVE: Final = Evidence(Support.VERIFIED, "live P2P capture")
_DETECTION_EVIDENCE: Final[Mapping[DetectionType, Evidence]] = MappingProxyType(
    {
        DetectionType.PERSON: _SEEN_LIVE,
        DetectionType.VEHICLE: _SEEN_LIVE,
        DetectionType.IDENTITY_PERSON: _SEEN_LIVE,
    }
)


class ProductLine(StrEnum):
    """The eufy product line a cloud push is for: its ``app_tab``, which picks the eufy
    app's push handler. The three lines send one event body (see ``docs/protocol/events.md``)."""

    SECURITY = "eufy_security"
    """Security devices; also a push without ``app_tab`` or with an unlisted one."""
    BABY_CARE = "eufy_care"
    """Baby cameras, baby monitors and the baby sock."""
    PET = "eufy_pet"
    """Pet cameras."""


@dataclass(frozen=True, slots=True)
class ProductLineMeanings:
    """The codes a product line's pushes use with another meaning than the security one
    :class:`DetectionType` / :class:`PushMessageType` name, each mapped to that meaning."""

    event_types: Mapping[int, str]
    msg_types: Mapping[int, str]


#: Per product line, the ``event_type`` and ``msg_type`` codes the eufy app reads with
#: another meaning on that line's pushes (declared, eufy app). On such a push
#: :attr:`SecurityEvent.detection` / :attr:`SecurityEvent.message_type` are None and
#: ``event_type`` / ``msg_type`` keep the wire value. Every other code of these lines
#: either means what the security enums say or is no member of them.
PRODUCT_LINE_MEANINGS: Final[Mapping[ProductLine, ProductLineMeanings]] = MappingProxyType(
    {
        ProductLine.BABY_CARE: ProductLineMeanings(
            event_types=MappingProxyType(
                {3107: "baby left the safety zone", 3108: "baby entered the safety zone"}
            ),
            msg_types=MappingProxyType({20: "temperature alarm"}),
        ),
        ProductLine.PET: ProductLineMeanings(
            event_types=MappingProxyType(
                {
                    3103: "pet moving",
                    3107: "pet moving",
                    3111: "pet barking",
                    3112: "new pet diary entry",
                }
            ),
            msg_types=MappingProxyType({20: "temperature alarm"}),
        ),
    }
)


_PIR_MOTION_PUSH_EVIDENCE: Final = Evidence(
    Support.DECLARED,
    "eufy app notification text of a msg_type 14 push",
)


PUSH_KIND_EVIDENCE: Final = Evidence(
    Support.DECLARED,
    "eufy app notification text of a msg_type 1 push",
    "a named person, a fetch id or 3106/3107 decide the kind; on the short form, neither "
    "and no catalogued event_type is motion; not seen on hardware",
)
"""How :attr:`SecurityEvent.detection` is known when the ``msg_type`` 1 rule decides it."""

#: ``fetch_id`` values that name a kind rather than a face (the app's vehicle and pet).
FETCH_ID_VEHICLE: Final = "3107"
FETCH_ID_PET: Final = "3106"
_FETCH_ID: Final = re.compile(r"[0-9A-Fa-f]{1,16}")
_FACE_ID_MAX: Final = 2**63 - 1  # the app parses the id as a signed 64-bit long


class PushPictureSource(StrEnum):
    """A picture a push names, fetched from the cloud or the station, never the camera."""

    FACE = "face"
    """The face crop of the push's face id (:attr:`SecurityEvent.face_id`), from the cloud."""
    PIC_URL = "pic_url"
    """The push's ``pic_url``: an https URL, or a still on the station's disk."""


#: The kinds one camera detection can be classified as (a pet camera's dog kinds
#: included); pushes of one detection that name different ones are the same occurrence.
#: Every other kind is an occurrence of its own (see :attr:`SecurityEvent.dedupe_key`).
DETECTION_KINDS: Final = frozenset(
    {
        DetectionType.MOTION,
        DetectionType.PERSON,
        DetectionType.PET,
        DetectionType.VEHICLE,
        DetectionType.DOG,
        DetectionType.DOG_LICK,
        DetectionType.DOG_POOP,
        DetectionType.IDENTITY_PERSON,
        DetectionType.STRANGER_PERSON,
    }
)
#: The kinds that name a person.
PERSON_KINDS: Final = frozenset(
    {DetectionType.PERSON, DetectionType.IDENTITY_PERSON, DetectionType.STRANGER_PERSON}
)
# How specific a kind is: a later copy with a higher rank enriches the occurrence.
_KIND_RANK: Final[Mapping[DetectionType, int]] = MappingProxyType(
    {
        DetectionType.MOTION: 0,
        DetectionType.PERSON: 1,
        DetectionType.PET: 1,
        DetectionType.VEHICLE: 1,
        DetectionType.DOG: 1,
        DetectionType.DOG_LICK: 1,
        DetectionType.DOG_POOP: 1,
        DetectionType.STRANGER_PERSON: 2,
        DetectionType.IDENTITY_PERSON: 3,
    }
)


def _kind_rank(event: SecurityEvent) -> int:
    """How specific ``event``'s detection is (-1 for none or a kind outside the ranking:
    those are never an upgrade)."""
    detection = event.detection
    return -1 if detection is None else _KIND_RANK.get(detection, -1)


_DETECTION_KIND: Final = "detection"
_SESSION_KIND: Final = "own"


def _security_detection(event: SecurityEvent) -> DetectionType | None:
    """The event's :attr:`~SecurityEvent.detection` read as on a security push: only the
    cloud copy names the product line, so the key reads both copies alike."""
    return replace(event, product_line=None).detection


def _kind_token(event: SecurityEvent) -> str:
    """``detection`` for a camera detection, else the ``event_type`` (empty when None)."""
    if _security_detection(event) in DETECTION_KINDS:
        return _DETECTION_KIND
    return "" if event.event_type is None else str(event.event_type)


def _is_own_kind(token: str) -> bool:
    """Whether a :func:`_kind_token` names a kind of its own: a push with an ``event_type``
    that is no camera detection as read on a security push."""
    return token not in ("", _DETECTION_KIND)


_ARMING_USER_EVIDENCE: Final = Evidence(
    Support.DECLARED, "eufy app CusPushMode", "every FCM arming push captured carried user 2"
)


class EventScope(StrEnum):
    """Whether an event is about the station as a whole or about one device."""

    STATION = "station"
    """Arming, alarm and alarm-delay pushes (:data:`STATION_MESSAGE_TYPES`)."""
    DEVICE = "device"
    """Everything else: detections and device notifications."""


#: The ``msg_type`` values that describe the station, not one device.
STATION_MESSAGE_TYPES: Final = frozenset(
    {PushMessageType.ARMING, PushMessageType.ALARM, PushMessageType.ALARM_DELAY}
)


class AlarmPhase(StrEnum):
    """Where an alarm push puts the station's alarm."""

    TRIGGERED = "triggered"
    DELAY = "delay"
    """The entry delay is running (``alarm_delay`` seconds)."""
    STOPPED = "stopped"


class AlarmStopSource(IntEnum):
    """``alarm_type`` values (inner ``type`` on an alarm push) that end an alarm."""

    KEYPAD = 15
    APP = 16
    HOMEBASE = 17

    @property
    def evidence(self) -> Evidence:
        """APP was seen live (a cloud push and the P2P tone frame); the others are only
        named by the app."""
        return _ALARM_PUSH_SEEN if self is AlarmStopSource.APP else _CUS_PUSH_MODE


#: The event type of a tone or siren frame for an alarm the device itself stopped.
DEVICE_STOP: Final = 1
#: The alarm types that report an alarm off (a tone or siren frame's event type, an
#: alarm push's ``alarm_type``): 0 ended, 1 stopped by the device, the stop codes.
ALARM_OFF_TYPES: Final = frozenset({0, DEVICE_STOP, *AlarmStopSource})
#: The text a cloud alarm push without an inner ``type`` carries when the alarm was
#: turned off (matched case-sensitively, as the eufy app does on every product line).
ALARM_OFF_TEXT: Final = "turned off"


class ArmingSource(StrEnum):
    """Who changed the guard mode, from the arming push's ``user`` code."""

    KEYPAD = "keypad"
    KEY_FOB = "key_fob"
    APP = "app"
    """Any other ``user`` code (an FCM arming push carries 2)."""

    @property
    def evidence(self) -> Evidence:
        """Every member is DECLARED from the app; no keypad or key-fob arm was captured."""
        return _ARMING_USER_EVIDENCE

    @classmethod
    def for_user(cls, user: int | None) -> ArmingSource | None:
        """The source a ``user`` code maps to; None when the push named none."""
        if user is None:
            return None
        return _ARMING_USERS.get(user, cls.APP)


_ARMING_USERS: Final[Mapping[int, ArmingSource]] = MappingProxyType(
    {1: ArmingSource.KEYPAD, 5: ArmingSource.KEY_FOB}
)


def coerce_int(value: object) -> int | None:
    """A wire value as an int, or None when it is not one.

    Shared by every decoder of loosely typed station/cloud JSON. Accepts ints,
    integral finite floats and their string forms (``"12"``, ``"12.0"``). Rejects
    booleans (an ``int`` subclass that is never a count or code on the wire),
    fractional or non-finite numbers, and everything else.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text)
        except ValueError:
            try:
                value = float(text)
            except ValueError:
                return None
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return int(value)
    return None


def coerce_str(value: object) -> str | None:
    """A wire value as a non-empty, stripped string, or None.

    Numbers are rendered with ``str`` (a station sends ``start_time`` as either a
    formatted string or an epoch int, and a name field can arrive as a number);
    booleans, containers and blank strings are None.
    """
    if value is None or isinstance(value, (bool, dict, list, tuple)):
        return None
    text = str(value).strip()
    return text or None


# ── untrusted push fields ────────────────────────────────────────────────────
# A push payload is the station's (or, over P2P under ECB, anyone's on the LAN).
# Its paths become command payloads (a still fetch's ``file``, a playback's
# ``filepath``), so they are checked before they are lifted.

#: Every station media path starts here.
MEDIA_PATH_PREFIX: Final = "/zx/"
#: Root of a HomeBase 2's SD-card media (its recordings and stills).
NATIVE_MEDIA_ROOT: Final = "/media/"
#: Native SD-card recording directory prefix used by HomeBase 2.
NATIVE_RECORDING_PREFIX: Final = f"{NATIVE_MEDIA_ROOT}mmcblk0p1/Camera"
#: The longest media path accepted.
MEDIA_PATH_MAX: Final = 256
#: Suffix of a still (thumbnail, detection crop).
STILL_SUFFIX: Final = ".jpg"
#: Suffix of a recording.
RECORDING_SUFFIX: Final = ".zxvideo"
#: Event times outside [2020-01-01, 2100-01-01) were not produced by this hardware.
EVENT_TIME_MIN_MS: Final = 1_577_836_800_000
EVENT_TIME_MAX_MS: Final = 4_102_444_800_000
#: An event time further ahead of the host clock than this is rejected.
EVENT_TIME_MAX_SKEW_S: Final = 600.0
#: Names (device, person, user) are cut to this many characters.
NAME_MAX: Final = 64
#: The longest ``unique_id`` accepted (a captured one is 32 hex characters).
UNIQUE_ID_MAX: Final = 64

#: The ``SecurityEvent`` fields holding station media paths (an enrichment adds one).
MEDIA_PATH_FIELDS: Final = ("thumb_path", "crop_path", "video_path")

_CAMERA_DIR: Final = re.compile(r"Camera\d+")
#: One part of a HomeBase 2 still path: plain names joined by single inner dots.
_NATIVE_NAME: Final = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")
_UNIQUE_ID: Final = re.compile(rf"[\x21-\x7e]{{1,{UNIQUE_ID_MAX}}}")
_SKEW_LOG: Final = LogThrottle(interval=math.inf)  # once per process and channel


def wall_ms() -> int:
    """The host clock as epoch milliseconds."""
    return time.time_ns() // 1_000_000


def _utc_ms(ms: int) -> datetime:
    return datetime.fromtimestamp(ms / 1000, UTC)


def is_event_time_ms(value_ms: int) -> bool:
    """Whether an epoch-ms value lies in the plausible event-time range."""
    return EVENT_TIME_MIN_MS <= value_ms < EVENT_TIME_MAX_MS


def is_station_media_path(value: object, suffix: str) -> TypeGuard[str]:
    """Whether ``value`` is a plausible station media path ending in ``suffix``.

    It must start with :data:`MEDIA_PATH_PREFIX`, be at most :data:`MEDIA_PATH_MAX`
    characters of printable ASCII, and contain no ``..``.
    """
    return (
        isinstance(value, str)
        and value.startswith(MEDIA_PATH_PREFIX)
        and value.endswith(suffix)
        and len(value) <= MEDIA_PATH_MAX
        and value.isascii()
        and value.isprintable()
        and ".." not in value
    )


def is_station_recording_path(value: object) -> TypeGuard[str]:
    """A validated station recording path, including HomeBase 2 camera ``.dat`` files.

    HomeBase 2 records clips on its SD partition rather than under the newer
    station ``/zx`` media prefix. Permit the two observed filename formats,
    both with 14-digit timestamps, under two-digit camera directories only;
    never accept arbitrary ``/media`` paths.
    """
    if is_station_media_path(value, RECORDING_SUFFIX):
        return True
    if not isinstance(value, str):
        return False
    if (
        not value.startswith(NATIVE_RECORDING_PREFIX)
        or len(value) > MEDIA_PATH_MAX
        or not value.isascii()
        or not value.isprintable()
        or ".." in value
    ):
        return False
    camera_and_name = value.removeprefix(NATIVE_RECORDING_PREFIX)
    camera, separator, filename = camera_and_name.partition("/")
    return (
        separator == "/"
        and len(camera) == 2
        and camera.isdigit()
        and (
            # Standard camera clips: YYYYMMDDHHMMSS.dat
            (len(filename) == 18 and filename[:14].isdigit() and filename[14:] == ".dat")
            # HomeBase 2 Doorbell clips: A123_YYYYMMDDHHMMSS.dat
            or (
                len(filename) == 23
                and filename[0].isalpha()  # ASCII checked on the full path above
                and filename[1:4].isdigit()
                and filename[4] == "_"
                and filename[5:19].isdigit()
                and filename[19:] == ".dat"
            )
        )
    )


def is_station_still_path(value: object) -> TypeGuard[str]:
    """A validated station still path (a history row's ``thumb_path``).

    A ``/zx/`` still (:func:`is_station_media_path` with :data:`STILL_SUFFIX`), or a
    HomeBase 2 still under :data:`NATIVE_MEDIA_ROOT`: at most :data:`MEDIA_PATH_MAX`
    characters, two or more parts below the root, each plain names of ASCII letters,
    digits, ``_`` or ``-`` joined by single dots (no empty, ``.`` or ``..`` part), the
    last ending in ``.jpg``.
    """
    if is_station_media_path(value, STILL_SUFFIX):
        return True
    if (
        not isinstance(value, str)
        or not value.startswith(NATIVE_MEDIA_ROOT)
        or len(value) > MEDIA_PATH_MAX
    ):
        return False
    parts = value.removeprefix(NATIVE_MEDIA_ROOT).split("/")
    return (
        len(parts) >= 2
        and parts[-1].endswith(STILL_SUFFIX)
        and all(_NATIVE_NAME.fullmatch(part) for part in parts)
    )


def pic_url_kind(value: str | None) -> str | None:
    """Where a push's ``pic_url`` points: ``https`` (a cloud URL), ``station`` (a still
    on the station's disk, fetched like ``thumb_path``), ``other``; None when empty."""
    if not value:
        return None
    if value.startswith("https://"):
        return "https"
    if is_station_media_path(value, STILL_SUFFIX):
        return "station"
    return "other"


def camera_dir(path: str | None) -> str | None:
    """The ``CameraNN`` directory of a station media path, or None."""
    if path is None:
        return None
    return next((part for part in path.split("/") if _CAMERA_DIR.fullmatch(part)), None)


def payload_text(value: object) -> str | None:
    """A JSON string field as a stripped, non-empty string capped at :data:`NAME_MAX`."""
    if not isinstance(value, str):
        return None
    return value.strip()[:NAME_MAX] or None


class PushFieldReader:
    """Lifts and checks the fields of one push payload, collecting what it rejects.

    The P2P decoder and the cloud decoder read the same inner JSON through one
    reader, so both produce the same fields. A rejected value becomes None and its
    ``SecurityEvent`` field name lands in :attr:`rejected`.
    """

    def __init__(self, source: EventSource, *, now_ms: Callable[[], int] = wall_ms) -> None:
        self._source = source
        self._now_ms = now_ms
        self.rejected: set[str] = set()

    def guard_mode(self, inner: Mapping[str, Any], *, authenticated: bool = True) -> int | None:
        """``arming`` as the guard mode, or None.

        Call it after :meth:`event_time`. A push whose event time was rejected cannot
        be ordered, and an unauthenticated one (a P2P frame under ECB) could be forged,
        so neither may move the reported mode: its ``guard_mode`` is listed as rejected.
        """
        arming = coerce_int(inner.get("arming"))
        if arming is None:
            return None
        if not authenticated or "event_time_ms" in self.rejected:
            self.rejected.add("guard_mode")
            return None
        return arming

    def path(self, name: str, value: object, suffix: str) -> str | None:
        """A media path, or None (listed as rejected when present but invalid)."""
        if value is None or value == "":
            return None
        if is_station_media_path(value, suffix):
            return value
        self.rejected.add(name)
        return None

    def payload_time(self, inner: Mapping[str, Any]) -> int | None:
        """The inner payload's own event time (``trigger_time``, else ``create_time``), in
        epoch ms, validated like :meth:`event_time`; None when it names neither.

        Both channels carry the same inner payload, so a time taken from it is the same
        on both copies of an occurrence. The FCM *outer* ``event_time`` is not: it is
        about 3 s later than the inner ``create_time``.
        """
        trigger = coerce_int(inner.get("trigger_time"))
        return trigger if trigger is not None else coerce_int(inner.get("create_time"))

    def unique_id(self, value: object) -> str | None:
        """The recording's ``unique_id``: printable ASCII without spaces, at most
        :data:`UNIQUE_ID_MAX` characters; None when absent or empty, rejected otherwise."""
        if value is None or value == "":
            return None
        if isinstance(value, str) and _UNIQUE_ID.fullmatch(value):
            return value
        self.rejected.add("unique_id")
        return None

    def fetch_id(self, value: object) -> str | None:
        """The short-key ``i``: 1-16 hex digits (a face id, or 3106/3107); None when absent
        or empty, rejected otherwise."""
        text = coerce_str(value)
        if text is None:
            return None
        if _FETCH_ID.fullmatch(text):
            return text
        self.rejected.add("fetch_id")
        return None

    def session_id(self, value: object) -> str | None:
        """The push's ``session_id``, checked like :meth:`unique_id`."""
        text = coerce_str(value)
        if text is None:
            return None
        if _UNIQUE_ID.fullmatch(text):
            return text
        self.rejected.add("session_id")
        return None

    def record_id(self, value: object) -> int | None:
        """The occurrence's event-database ``record_id``: a positive int. ``0`` (no
        record) and absence are None; anything else is rejected."""
        if value is None or value == 0:
            return None
        record = coerce_int(value)
        if record is not None and record > 0:
            return record
        self.rejected.add("record_id")
        return None

    def event_time(self, value_ms: int | None) -> int | None:
        """An epoch-ms event time within the plausible range, else None (rejected).

        Call it on milliseconds: a cloud time in seconds must be converted first.
        """
        if value_ms is None:
            return None
        if not is_event_time_ms(value_ms):
            self.rejected.add("event_time_ms")
            return None
        now = self._now_ms()
        if value_ms - now > EVENT_TIME_MAX_SKEW_S * 1000:
            self.rejected.add("event_time_ms")
            if _SKEW_LOG.should_log(self._source):
                _LOGGER.warning(
                    "%s push event time %.0fs ahead of the host clock: time dropped "
                    "(a wrong host or station clock; logged once)",
                    self._source,
                    (value_ms - now) / 1000,
                )
            return None
        return value_ms

    def common(self, inner: Mapping[str, Any]) -> dict[str, Any]:
        """The ``SecurityEvent`` fields both channels lift the same way from ``inner``.

        ``alarm_type`` is the inner ``type``, lifted only on alarm and alarm-delay
        pushes (elsewhere ``type`` means something else). ``guard_mode`` is not
        included: read it with :meth:`guard_mode`, after the event time.

        ``nick_name`` is lifted on an IDENTITY_PERSON event, where the eufy app shows it as
        the recognised person, and on a lock push whose ``event_type`` is in
        :data:`~.devices.locks.PUSH_USER_EVENTS`, where it is the lock's user. On other
        pushes it can be an account's name and is left unlifted.
        """
        msg_type = coerce_int(inner.get("msg_type"))
        event_type = coerce_int(inner.get("event_type"))
        person_name = payload_text(inner.get("person_name"))
        if person_name is None and (
            event_type == DetectionType.IDENTITY_PERSON or event_type in PUSH_USER_EVENTS
        ):
            person_name = payload_text(inner.get("nick_name"))
        alarm = msg_type in (PushMessageType.ALARM, PushMessageType.ALARM_DELAY)
        return {
            "channel": coerce_int(inner.get("channel")),
            "device_name": payload_text(inner.get("name"))
            or payload_text(inner.get("device_name")),
            "msg_type": msg_type,
            "event_type": event_type,
            "person_name": person_name,
            "push_count": coerce_int(inner.get("push_count")),
            "short_form": "a" in inner,
            "alarm_type": coerce_int(inner.get("type")) if alarm else None,
            "alarm_delay": coerce_int(inner.get("alarm_delay")),
            "mode": coerce_int(inner.get("mode")),
            "arming_user": coerce_int(inner.get("user")),
            "user_name": payload_text(inner.get("user_name")),
            "unique_id": self.unique_id(inner.get("unique_id")),
            "session_id": self.session_id(inner.get("session_id")),
            "record_id": self.record_id(inner.get("record_id")),
            "fetch_id": self.fetch_id(inner.get("fetch_id")),
        }


def _frozen_raw(raw: Mapping[str, Any]) -> Mapping[str, Any]:
    """A read-only snapshot of ``raw``, so a frozen event never shares mutable state."""
    return raw if isinstance(raw, MappingProxyType) else MappingProxyType(dict(raw))


def _raw_field() -> Any:
    return field(
        default_factory=lambda: MappingProxyType({}), repr=False, compare=False, hash=False
    )


def _enum_or_none[E: IntEnum](enum: type[E], value: int | None) -> E | None:
    if value is None:
        return None
    try:
        return enum(value)
    except ValueError:
        return None


_ROW_TIME_FORMAT: Final = "%Y-%m-%d %H:%M:%S"
_ROW_OFFSET: Final = re.compile(r"([+-])(\d{2}):?(\d{2})")
_EPOCH_MS_MIN: Final = 100_000_000_000
"""An epoch value at or above this is milliseconds, below it seconds (year 5138 vs 1973)."""


def row_time(
    value: str | None, offset: object, zone: tzinfo | None = None, near: datetime | None = None
) -> datetime | None:
    """A history row time (``YYYY-MM-DD HH:MM:SS`` in the row's ``±HHMM`` offset, or an
    epoch in seconds or milliseconds) as an aware time; None when it does not parse. A
    time without a valid offset is read in ``zone`` (None: the host's), and in an hour
    that zone repeats as the reading nearer ``near`` (without ``near``, the first)."""
    if value is None:
        return None
    if value.isdigit():
        number = int(value)
        try:
            seconds = number / 1000 if number >= _EPOCH_MS_MIN else number
            return datetime.fromtimestamp(seconds, UTC)
        except (OverflowError, OSError, ValueError):
            return None
    try:
        naive = datetime.strptime(value, _ROW_TIME_FORMAT)  # noqa: DTZ007 - zoned below
    except ValueError:
        return None
    match = _ROW_OFFSET.fullmatch(offset) if isinstance(offset, str) else None
    if match is None:
        return _local_time(naive, zone, near)  # stations keep local time
    sign, hours, minutes = match.groups()
    delta = timedelta(hours=int(hours), minutes=int(minutes))
    if delta >= timedelta(hours=24):
        return _local_time(naive, zone, near)
    return naive.replace(tzinfo=timezone(-delta if sign == "-" else delta))


def _local_time(naive: datetime, zone: tzinfo | None, near: datetime | None) -> datetime:
    """``naive`` local time of ``zone`` (None: the host's): in an hour the zone repeats
    (a clock set back), the reading nearer ``near``, else the first."""
    if zone is None:
        first, second = naive.astimezone(), naive.replace(fold=1).astimezone()
    else:
        first, second = naive.replace(tzinfo=zone), naive.replace(tzinfo=zone, fold=1)
    if near is None or first.utcoffset() == second.utcoffset():
        return first
    return min((first, second), key=lambda moment: abs(moment - near)).astimezone(UTC)


@dataclass(frozen=True, slots=True, kw_only=True)
class SecurityEvent:
    """A detection, alarm or device notification from a station or the cloud.

    Only fields observed on the wire are lifted out; everything else stays in
    ``raw``. Paths (``thumb_path`` …) point at the station's own disk and are
    fetched over P2P; ``pic_url`` is a cloud URL.

    ``event_time_ms`` is when the device raised the event (epoch ms), not when it
    arrived: the cloud redelivers and reorders pushes, so order by it, not by
    arrival. ``raw`` is a read-only snapshot; it is ignored by equality and
    hashing, so two decodes of the same event compare equal.

    ``frame_cipher`` is the cipher of the P2P frame that carried the event, or None
    when it did not come over P2P (a cloud push); ``session_ecb`` is True for an ECB
    frame under an RSA session's key rather than the static key; see :attr:`authenticated`.
    ``short_form`` is True when the payload names its ``msg_type`` by the short key ``a``.

    Untrusted fields are checked before they are lifted: media paths must be
    station paths (:func:`is_station_media_path`), event times plausible and not
    far ahead of the host clock, names at most :data:`NAME_MAX` characters. A value
    that fails becomes None and its field name is listed in ``rejected_fields``.

    Station pushes (arming, alarm, alarm delay) carry ``guard_mode`` (``arming``: the
    **selected** mode, 2 while Schedule is selected), ``mode`` (the **effective** mode, in
    force: a schedule slot's mode under Schedule; see :class:`GuardModeChanged`),
    ``alarm_type`` (the inner ``type``),
    ``alarm_delay`` (seconds), ``arming_user`` (the raw ``user`` code) and
    ``user_name``. ``user_name`` is whatever the arming client sent: never an
    authenticated identity. Read them through :attr:`scope`, :attr:`alarm_phase`
    and :attr:`arming_source`, which apply the authentication rules.

    ``push_id`` is the cloud's ``span_id`` (None over P2P); the push listener
    de-duplicates redeliveries on it. ``unique_id`` (the station's id of the recording
    the push belongs to) and ``record_id`` (its event-database row) come from the inner
    payload, which is identical on both channels; ``session_id`` is the push's session,
    the same on every push of one detection (a doorbell press in the same recording has
    its own). :attr:`dedupe_key` names the occurrence across both channels. ``enriches`` is True on
    a later copy of an occurrence already delivered, admitted only because it adds something the
    earlier copies lacked (a media path, a more specific :attr:`detection`, a picture source; see
    :class:`EventDeduplicator`): update the existing occurrence, do not count a new detection. A
    later kind of its own in a session's occurrence (crying after a sound) is delivered with
    ``enriches`` False under the same :attr:`dedupe_key`, see :class:`EventDeduplicator`: one key
    can carry several events with ``enriches`` False.

    ``fetch_id`` is a short-key push's ``i``: the hex id of the face the station's AI
    matched (its picture: :meth:`~.client.EufySecurity.async_push_image`), or ``3106`` /
    ``3107`` for a pet / vehicle. With ``person_name`` it decides :attr:`detection`.

    ``product_line`` is the :class:`ProductLine` a cloud push is for (its ``app_tab``);
    None over P2P. On a baby-care or pet push the codes of
    :data:`PRODUCT_LINE_MEANINGS` name no :attr:`detection` / :attr:`message_type`.
    """

    source: EventSource
    station_sn: str | None = None
    device_sn: str | None = None
    channel: int | None = None
    device_name: str | None = None
    msg_type: int | None = None
    event_type: int | None = None
    event_time_ms: int | None = None
    guard_mode: int | None = None
    person_name: str | None = None
    thumb_path: str | None = None
    video_path: str | None = None
    crop_path: str | None = None
    pic_url: str | None = None
    push_id: str | None = None
    unique_id: str | None = None
    session_id: str | None = None
    record_id: int | None = None
    fetch_id: str | None = None
    frame_cipher: FrameCipher | None = None
    session_ecb: bool = False
    short_form: bool = False
    push_count: int | None = None
    alarm_type: int | None = None
    alarm_delay: int | None = None
    mode: int | None = None
    arming_user: int | None = None
    user_name: str | None = None
    product_line: ProductLine | None = None
    rejected_fields: frozenset[str] = frozenset()
    enriches: bool = field(default=False, compare=False)
    """Delivery metadata (see :class:`EventDeduplicator`); ignored by equality and hashing."""
    raw: Mapping[str, Any] = _raw_field()

    def __post_init__(self) -> None:
        object.__setattr__(self, "raw", _frozen_raw(self.raw))
        object.__setattr__(self, "rejected_fields", frozenset(self.rejected_fields))

    @property
    def dedupe_key(self) -> str | None:
        """The occurrence's key, the same on both channels and on every push of it.

        ``kind`` is ``detection`` for a camera detection (:data:`DETECTION_KINDS`), so a
        later push that classifies the same detection differently is the same occurrence,
        else the ``event_type`` (empty when None). The kind is read as on a security push
        whatever the product line: only the cloud copy names the line. A push of another
        kind (a doorbell press, crying, a sound, a code no enum names) is its own
        occurrence, also when it shares the recording's ``unique_id`` or the
        ``session_id`` of a detection: one per session whatever it names, as the eufy
        app's notifications are; the ``event_type`` only without a session.

        ``unique:<unique_id>`` for a detection (or a push naming no kind) when the payload
        carries a ``unique_id`` (both copies of a push do); for another kind
        ``unique:<unique_id>:own:<session_id>`` (the push's own session, so a press in a new
        session of one recording is another occurrence), and ``unique:<unique_id>:<kind>``
        without a session. Else ``session:<device_sn>:<session_id>`` when it carries a
        ``session_id``, with ``:own`` appended for another kind. Otherwise
        ``device_sn:event second:kind``, None without a device or a time: seconds,
        because an FCM time without an inner time is whole seconds while P2P
        ``trigger_time`` is milliseconds.
        """
        kind = _kind_token(self)
        own = ""
        if _is_own_kind(kind):
            own = f":{kind}" if self.session_id is None else f":{_SESSION_KIND}"
        if self.unique_id is not None:
            if own and self.session_id is not None:
                return f"unique:{self.unique_id}{own}:{self.session_id}"
            return f"unique:{self.unique_id}{own}"
        if self.device_sn is None:
            return None
        if self.session_id is not None:
            return f"session:{self.device_sn}:{self.session_id}{own}"
        if self.event_time_ms is None:
            return None
        return f"{self.device_sn}:{self.event_time_ms // 1000}:{kind}"

    @property
    def media_paths(self) -> frozenset[str]:
        """The names of the station media path fields this event carries."""
        return frozenset(name for name in MEDIA_PATH_FIELDS if getattr(self, name) is not None)

    @property
    def authenticated(self) -> bool:
        """Whether the event's origin is authenticated.

        True for a P2P frame under GCM (its tag was verified against the session
        key), for an ECB frame under an RSA session's key (``session_ecb``: only the
        cipher's owner could unwrap it), and for a cloud push (``frame_cipher`` None:
        TLS from eufy's servers). False for a P2P frame under the static ECB key,
        which anyone on the LAN can derive: such an event is still delivered, but must
        not drive a security decision (clearing an alarm, attributing an arm).

        This proves **origin, not freshness**: station → client GCM frames carry no
        sequence number, so a genuine frame can be replayed within one session.
        Order and de-duplicate by ``event_time_ms`` / ``dedupe_key``.
        """
        return self.frame_cipher is not FrameCipher.ECB or self.session_ecb

    @property
    def message_type(self) -> PushMessageType | None:
        """``msg_type`` as an enum, or None when unknown or read otherwise on the event's
        product line (:data:`PRODUCT_LINE_MEANINGS`)."""
        meanings = self._line_meanings()
        if meanings is not None and self.msg_type in meanings.msg_types:
            return None
        return _enum_or_none(PushMessageType, self.msg_type)

    def _line_meanings(self) -> ProductLineMeanings | None:
        """The codes the event's product line reads otherwise; None for a security push
        and over P2P."""
        if self.product_line is None:
            return None
        return PRODUCT_LINE_MEANINGS.get(self.product_line)

    @property
    def product_line_meaning(self) -> str | None:
        """The eufy app's meaning of a code the event's product line reads otherwise (its
        ``event_type``, else its ``msg_type``; :data:`PRODUCT_LINE_MEANINGS`), such as
        ``"baby left the safety zone"``; None for every other event."""
        meanings = self._line_meanings()
        if meanings is None:
            return None
        if self.event_type is not None and self.event_type in meanings.event_types:
            return meanings.event_types[self.event_type]
        if self.msg_type is not None:
            return meanings.msg_types.get(self.msg_type)
        return None

    @property
    def detection(self) -> DetectionType | None:
        """What was detected, as the eufy app names it; None when unknown.

        None for an ``event_type`` the event's product line reads otherwise (a baby
        leaving its safety zone, a pet barking: :data:`PRODUCT_LINE_MEANINGS`). Otherwise
        ``event_type`` as an enum, except on a ``msg_type`` 14 (MOTION_SENSOR) push
        (below) and on a ``msg_type`` 1 (SECURITY) push, whose
        kind the app takes from ``person_name`` and ``fetch_id`` first, in order:
        ``person_name`` → IDENTITY_PERSON; ``fetch_id`` ``3107`` or ``event_type``
        3107 → VEHICLE; ``fetch_id`` ``3106`` or 3106 → PET; any other ``fetch_id``
        (a face) → PERSON, or the ``event_type`` when that already names a person
        (3102, 3111, 3112). Without either the ``event_type`` stands: a 3102 push without
        a face id stays PERSON; with no ``event_type`` the eufy app names (absent or
        uncatalogued) a short-form push (``short_form``) is MOTION, unless its
        ``fetch_id`` was rejected (``rejected_fields``): a malformed face id is no empty
        one. A long-key push without a kind names none. Graded :data:`PUSH_KIND_EVIDENCE`;
        see :attr:`detection_evidence`.

        A ``msg_type`` 14 (MOTION_SENSOR) push is MOTION whatever its ``e`` and
        ``event_type`` say, as the eufy app shows it. A doorbell press (3103) stays
        DOORBELL_PRESS on any push, as the eufy app's lock and doorbell push paths take a
        press from the ``event_type`` alone. A code that sets a lock's state
        (:data:`~.devices.locks.PUSH_STATES`) names no detection on a SECURITY push,
        whatever its ``person_name`` and ``fetch_id`` say.
        """
        meanings = self._line_meanings()
        if meanings is not None and self.event_type in meanings.event_types:
            return None
        if self.msg_type == PushMessageType.MOTION_SENSOR:
            return DetectionType.MOTION
        wire = _enum_or_none(DetectionType, self.event_type)
        if self.msg_type != PushMessageType.SECURITY or wire is DetectionType.DOORBELL_PRESS:
            return wire
        if self.event_type in PUSH_STATES:
            return None
        if self.person_name is not None:
            return DetectionType.IDENTITY_PERSON
        if self.fetch_id is None:
            if wire is None and self.short_form and "fetch_id" not in self.rejected_fields:
                return DetectionType.MOTION
            return wire
        if FETCH_ID_VEHICLE in (self.fetch_id, str(self.event_type)):
            return DetectionType.VEHICLE
        if FETCH_ID_PET in (self.fetch_id, str(self.event_type)):
            return DetectionType.PET
        return wire if wire in PERSON_KINDS else DetectionType.PERSON

    @property
    def lock_method(self) -> LockMethod | None:
        """How a lock's push says it was locked or unlocked; None for every other event,
        a fault or offline push included.

        Read from :attr:`event_type` alone (:data:`~.devices.locks.PUSH_METHODS`; declared,
        eufy app), so it means something for a lock only.
        """
        return None if self.event_type is None else PUSH_METHODS.get(self.event_type)

    @property
    def detection_evidence(self) -> Evidence | None:
        """How :attr:`detection` is known: declared from the eufy app on a ``msg_type`` 14
        push; :data:`PUSH_KIND_EVIDENCE` when the ``msg_type`` 1 rule (``fetch_id``,
        ``person_name``, or neither: motion) changed it from the ``event_type``; else the
        value's own :attr:`DetectionType.evidence`; None without a detection."""
        detection = self.detection
        if detection is None:
            return None
        if self.msg_type == PushMessageType.MOTION_SENSOR:
            return _PIR_MOTION_PUSH_EVIDENCE
        if detection is not _enum_or_none(DetectionType, self.event_type):
            return PUSH_KIND_EVIDENCE
        return detection.evidence

    @property
    def face_id(self) -> int | None:
        """``fetch_id`` as the face id the cloud's face lookup takes, or None when it names
        no face (absent, ``3106``, ``3107``, or zero)."""
        if self.fetch_id is None or self.fetch_id in (FETCH_ID_VEHICLE, FETCH_ID_PET):
            return None
        face = int(self.fetch_id, 16)
        return face if 0 < face <= _FACE_ID_MAX else None

    @property
    def picture_sources(self) -> tuple[PushPictureSource, ...]:
        """The pictures this push names, in the eufy app's order (see
        :meth:`~.client.EufySecurity.async_push_image`)."""
        sources = []
        if self.face_id is not None:
            sources.append(PushPictureSource.FACE)
        if pic_url_kind(self.pic_url) in ("https", "station"):
            sources.append(PushPictureSource.PIC_URL)
        return tuple(sources)

    @property
    def scope(self) -> EventScope:
        """STATION for arming, alarm and alarm-delay pushes; DEVICE otherwise."""
        return EventScope.STATION if self.msg_type in STATION_MESSAGE_TYPES else EventScope.DEVICE

    @property
    def alarm_phase(self) -> AlarmPhase | None:
        """The alarm state an alarm push reports, or None.

        An ALARM push is STOPPED when ``alarm_type`` is an :class:`AlarmStopSource`,
        None for the other :data:`ALARM_OFF_TYPES` (0, 1: the eufy app reads such a push
        as neither a start nor a stop), else TRIGGERED; an ALARM_DELAY push is DELAY. A
        stop is reported only when :attr:`authenticated`: an unauthenticated stop is
        None (a forged ECB frame must not clear an alarm), with ``alarm_type`` still set.
        Verified over FCM for triggers (``alarm_type`` 3, 25) and the app's stop (16);
        the alarm-delay push is declared from the app. A cloud ALARM push without
        ``alarm_type`` is STOPPED when its message text (outer ``content``) contains
        :data:`ALARM_OFF_TEXT`, as the eufy app reads it (declared). For the alarm's state
        across both channels, use :class:`AlarmChanged`.
        """
        match self.message_type:
            case PushMessageType.ALARM_DELAY:
                return AlarmPhase.DELAY
            case PushMessageType.ALARM:
                if self.alarm_type is None and self._says_turned_off():
                    return AlarmPhase.STOPPED
                if self.alarm_type not in ALARM_OFF_TYPES:
                    return AlarmPhase.TRIGGERED
                if _enum_or_none(AlarmStopSource, self.alarm_type) is None:
                    return None
                return AlarmPhase.STOPPED if self.authenticated else None
            case _:
                return None

    def _says_turned_off(self) -> bool:
        """Whether a cloud push's message text names the alarm turned off."""
        content = self.raw.get("content") if self.source is EventSource.CLOUD else None
        return isinstance(content, str) and ALARM_OFF_TEXT in content

    @property
    def arming_source(self) -> ArmingSource | None:
        """Who changed the guard mode, on an authenticated ARMING push; else None.

        Declared from the app; a live arming push carries ``user`` 2 (APP).
        """
        if self.message_type is not PushMessageType.ARMING or not self.authenticated:
            return None
        return ArmingSource.for_user(self.arming_user)


@dataclass(frozen=True, slots=True, kw_only=True)
class HistoryRecord:
    """One row of the station's ``history_record_info`` table.

    This is a **query result** (from
    :meth:`~.p2p.session.StationSession.async_list_history`), not a live push — a
    different lifecycle from :class:`SecurityEvent`, so it is a separate type. The
    fields a consumer usually wants are lifted out; the arming
    context (``arm_mode``/``msg_type``/``user_name``) is parsed out of the row's
    ``str_extra`` JSON string. Everything else stays in ``raw``.

    Field types are normalised with :func:`coerce_int` / :func:`coerce_str`:
    ``start_time``/``end_time`` stay strings whatever the firmware sent (an epoch
    int becomes its decimal string), blank strings become None. ``raw`` is a
    read-only snapshot ignored by equality and hashing.
    """

    record_id: int
    device_sn: str | None = None
    station_sn: str | None = None
    start_time: str | None = None
    end_time: str | None = None
    storage_type: int | None = None
    thumb_path: str | None = None
    storage_path: str | None = None
    msg_type: int | None = None
    arm_mode: int | None = None
    user_name: str | None = None
    raw: Mapping[str, Any] = _raw_field()
    ref: str | None = field(default=None, compare=False, hash=False)
    """Opaque text that finds this row again on its station
    (:meth:`~.station.Station.async_history_record_by_ref`), set on the rows a history
    listing or lookup returns; None for a row it cannot find (no ``record_id``, no
    camera, or on a station paged by start time, no start time). URL-path-safe and
    JSON-safe; ignored by equality and hashing."""

    def __post_init__(self) -> None:
        object.__setattr__(self, "raw", _frozen_raw(self.raw))

    @property
    def message_type(self) -> PushMessageType | None:
        """``msg_type`` as an enum, or None when unknown."""
        return _enum_or_none(PushMessageType, self.msg_type)

    @property
    def video_path(self) -> str | None:
        """The row's validated recording (``storage_path``), if any."""
        path = self.storage_path
        return path if is_station_recording_path(path) else None

    @property
    def started_at(self) -> datetime | None:
        """``start_time`` as an aware time, in the row's own ``time_zone`` offset.

        The station writes local time with a ``±HHMM`` offset beside it; a row without a
        valid offset is read in the host's zone (stations keep local time). An epoch
        value (seconds or milliseconds) is UTC. None when it does not parse.
        """
        return row_time(self.start_time, self.raw.get("time_zone"))

    @property
    def ended_at(self) -> datetime | None:
        """``end_time`` as an aware time, read as :attr:`started_at`."""
        return row_time(self.end_time, self.raw.get("time_zone"))

    def times_near(
        self, near: datetime, zone: tzinfo | None = None
    ) -> tuple[datetime | None, datetime | None]:
        """:attr:`started_at` and :attr:`ended_at`, a time without a valid offset read in
        ``zone`` (the station's; None: the host's) and, in an hour that zone repeats (a
        clock set back), as the reading nearer ``near``."""
        offset = self.raw.get("time_zone")
        return (
            row_time(self.start_time, offset, zone, near),
            row_time(self.end_time, offset, zone, near),
        )

    @property
    def duration_s(self) -> float | None:
        """Seconds from :attr:`started_at` to :attr:`ended_at`; None when either is
        unknown or the end is before the start. Whole seconds: the row stores no
        fractions."""
        start, end = self.started_at, self.ended_at
        if start is None or end is None or end < start:
            return None
        return (end - start).total_seconds()

    @property
    def frame_count(self) -> int | None:
        """The recording's video frames as the row counts them (``frame_num``); a
        finished clip's playback delivers exactly this many. None when absent."""
        value = coerce_int(self.raw.get("frame_num"))
        return value if value is not None and value >= 0 else None

    @property
    def size_bytes(self) -> int | None:
        """The recording's size on the station's disk (``folder_size``); None when absent."""
        value = coerce_int(self.raw.get("folder_size"))
        return value if value is not None and value >= 0 else None

    @property
    def cipher_id(self) -> int | None:
        """The row's ``cipher_id``: the key the recording is encrypted under; None when
        the station sends no such column."""
        return coerce_int(self.raw.get("cipher_id"))

    @property
    def e2e_key(self) -> E2EKey | None:
        """The key an end-to-end encrypted recording needs, as :attr:`cipher_id` names it
        (declared, eufy app); None for a recording that is not end-to-end encrypted.

        A :attr:`~.models.E2EKeyType.PIN` key cannot be used by the library: playing or
        downloading such a recording raises :class:`~.exceptions.PinProtectedKeyError`.
        """
        return E2EKey.from_cipher_id(self.cipher_id)

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> HistoryRecord:
        """Parse one ``history_record_info`` row, unpacking its ``str_extra`` JSON."""
        extra: Mapping[str, Any] = {}
        raw_extra = row.get("str_extra")
        if isinstance(raw_extra, str) and raw_extra:
            try:
                parsed = parse_json(raw_extra)
            except ValueError:
                parsed = None
            if isinstance(parsed, Mapping):
                extra = parsed
        return cls(
            record_id=coerce_int(row.get("record_id")) or 0,
            device_sn=coerce_str(row.get("device_sn")),
            station_sn=coerce_str(row.get("station_sn")),
            start_time=coerce_str(row.get("start_time")),
            end_time=coerce_str(row.get("end_time")),
            storage_type=coerce_int(row.get("storage_type")),
            thumb_path=coerce_str(row.get("thumb_path")),
            storage_path=coerce_str(row.get("storage_path")),
            msg_type=coerce_int(extra.get("msg_type")),
            arm_mode=coerce_int(extra.get("arm_mode")),
            user_name=coerce_str(extra.get("user_name")),
            raw=row,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class GuardModeChanged:
    """A station's guard mode changed (or was first observed).

    A station has two modes. ``mode`` is the **selected** mode (param 1224, the cloud
    push's ``arming``): what the user chose, :attr:`GuardMode.SCHEDULE` while a schedule
    runs. ``active_mode`` is the **effective** mode (param 1151, the ``0x047F`` report,
    the cloud push's ``mode``): the mode in force, which is the schedule slot's mode
    while Schedule is selected and equals ``mode`` otherwise; None while unknown.
    Emitted once when either value changes.

    ``source`` is the channel that delivered it, ``origin`` what it was taken from: the
    station's own state (``REPORT``; with ``source`` P2P a live report) or an arming
    push (``PUSH``, either channel).

    ``authenticated`` speaks for the mode in force, not for the selected one: True when a
    frame or push of proven origin (:attr:`AlarmChanged.authenticated`; a parameter dump or
    notify also under an RSA session's own key, the cloud's copy too) named it, as a mode in
    force or by selecting a mode other than SCHEDULE. False when SCHEDULE was reported
    alone, since the mode in force is then the one held before; for a ``0x047F`` report of an
    RSA session; and for the result of this client's own arm. Not part of equality.
    """

    station_sn: str
    mode: GuardMode | int
    source: EventSource
    active_mode: GuardMode | int | None = None
    origin: GuardModeOrigin = GuardModeOrigin.REPORT
    authenticated: bool = field(default=False, compare=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class AlarmChanged:
    """A station's alarm started or ended.

    Emitted on transitions only, per station. Over P2P from the station's alarm-tone frame
    (``0x04B1``, param 1201): ``[event_type, seconds]`` on the triggering camera's channel starts
    it, ``[0, 0]`` ends it (the tone timed out, or a disarm), ``[16, 0]`` on the station's channel
    ends it from the app. Over the cloud from an ALARM push (``msg_type`` 10): ``alarm_type`` 3 or
    25 starts it, an authenticated 15/16/17 ends it; a push without ``alarm_type`` ends it when its
    message text contains :data:`ALARM_OFF_TEXT` (``stop_source`` None), else starts it.
    :class:`~.client.EufySecurity` passes both channels through one :class:`AlarmTracker`, so an
    alarm seen on both is one start and one end, and a change of guard mode to a disarmed mode ends
    an alarm too.

    ``channel`` is the frame's or push's channel (255 = the station), ``event_type``
    the tone's event type or the push's ``alarm_type`` (3 = the HomeBase alarm, 25 =
    the camera siren, or the stop code), ``duration_s`` the tone's length (P2P only),
    ``stop_source`` who ended it when known (never for a timeout or a disarm).

    ``at`` is when the library saw the change (UTC, the host clock); it is not part of
    equality. ``event_time`` is the time the change carries itself (UTC): an alarm
    push's :attr:`SecurityEvent.event_time_ms`, the station's trigger time where the
    push's payload names one; None for a P2P frame or a disarm, which carry none.

    ``authenticated`` says whether the frame or push behind this change proves its origin
    and the state: True for a P2P frame under GCM and for a cloud push; a disarm that ended
    the alarm passes on its own (:attr:`GuardModeChanged.authenticated`). False means it
    could be forged, not that it is: a genuine station can send its state under the static
    key, and the alarm frames of an RSA session always read False. True proves origin, not
    freshness: a recorded frame can be sent again within the session. Not part of equality.
    """

    station_sn: str
    alarming: bool
    source: EventSource
    channel: int | None = None
    event_type: int | None = None
    duration_s: int | None = None
    stop_source: AlarmStopSource | None = None
    at: datetime = field(default_factory=lambda: datetime.now(UTC), compare=False)
    event_time: datetime | None = None
    authenticated: bool = field(default=False, compare=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class AlarmDelayChanged:
    """A station's alarm delay started or ended: the countdown before an armed station
    sounds its alarm for a trigger (an entry sensor's door opened in Away).

    Over P2P from the station's alarm-delay frame (``0x048C``, param 1164),
    ``[alarm_type, seconds]``, as the eufy app reads it: an alarm type outside
    :data:`ALARM_OFF_TYPES` with time left starts the delay (``seconds`` until the alarm,
    a value above 1000 read as milliseconds), an off type with none ends it. The end is
    emitted only after a start; an alarm that starts (:class:`AlarmChanged`) ends the
    delay too, without an event of its own.

    ``channel`` is the frame's channel: 255 (the station) on a HomeBase 3. The frame does
    not name the triggering device; the parameter notify just before it names the sensor
    that moved, and the alarm's tone frame its channel once the alarm starts.

    ``at`` is when the library saw the frame (UTC, the host clock); not part of equality.
    ``authenticated``: the frame came under GCM (:attr:`AlarmChanged.authenticated`).
    """

    station_sn: str
    delaying: bool
    channel: int | None = None
    alarm_type: int | None = None
    """The trigger's alarm type (6: a sensor triggered); None for an end without one."""
    seconds: int | None = None
    """Seconds until the alarm sounds, on a start."""
    at: datetime = field(default_factory=lambda: datetime.now(UTC), compare=False)
    authenticated: bool = field(default=False, compare=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class DeviceAlarmChanged:
    """A device's own alarm (siren, light or both) turned on or off.

    Emitted by :class:`~.station.Station` once per transition of
    :meth:`~.station.Station.device_alarm_on`, for every device whose
    :meth:`~.station.Station.device_alarms` is not empty, and once more, on still True,
    when a siren frame takes over an on state an alarm test set (``alarm_test`` False); the
    state is already set when a subscriber receives it. Before the first report a device
    counts as off, so the ``[0, 0]`` frames of an arm or disarm emit nothing.

    ``alarm`` is the choice whose request sends the reported event type (a manual alarm from
    the library or the app), None for any other alarm (a detection's siren) and when off.
    ``event_type`` is the frame's or the station alarm's event type (see
    :class:`AlarmChanged`), None for a siren whose time left ran out without an end frame
    (for an accessory, whose frames carry no time the app reads, the window
    :data:`~.station.ACCESSORY_ALARM_WINDOW_S`). ``alarm_test`` is True when the change
    comes from an accessory's alarm test this library sent (its start's or stop's receipt,
    or the test's expiry), not from a siren frame: on means the short test is running, not
    that the siren sounds for an alarm; while the station is open the last event's
    ``alarm_test`` is the current one. ``at`` is when the library saw the change (UTC, the
    host clock); it is not part of equality.
    """

    station_sn: str
    device_sn: str
    on: bool
    alarm: DeviceAlarm | None = None
    event_type: int | None = None
    alarm_test: bool = False
    at: datetime = field(default_factory=lambda: datetime.now(UTC), compare=False)


class ManagedAlarmEnd(StrEnum):
    """Why a managed alarm ended (:class:`ManagedAlarmChanged`)."""

    DURATION = "duration"
    """Its duration ran out (a start then waiting for its result is given up); its stop
    was sent."""
    STOPPED = "stopped"
    """:meth:`~.station.Station.async_stop_managed_alarm`, the device's own
    :meth:`~.station.Station.async_stop_device_alarm`, or the start call cancelled after the
    on event; its stop was sent."""
    FAILED = "failed"
    """A start failed or the station's session went down; its stop was tried once."""
    CLOSED = "closed"
    """The station was closed; no stop was sent."""


@dataclass(frozen=True, slots=True, kw_only=True)
class ManagedAlarmChanged:
    """A managed alarm (:meth:`~.station.Station.async_start_managed_alarm`) turned on or off.

    On once its first alarm test start was taken, off once when it ended, after its final
    stop was sent or tried; ``reason`` says why (None when on). No event at all for one that
    ends before its first start was taken: the start call raises instead. ``error`` is the
    error that ended it (a start's, the session's) or, for an end by its duration or a stop,
    the final stop's (a ``StationUnreachableError`` when the station closed before that
    stop's result); None when there was none. Apart from :class:`DeviceAlarmChanged`, which
    keeps reporting each alarm test the managed alarm sends. ``at`` is when the library saw
    the change (UTC, the host clock); it is not part of equality.
    """

    station_sn: str
    device_sn: str
    on: bool
    reason: ManagedAlarmEnd | None = None
    error: EufySecurityError | None = field(default=None, compare=False)
    at: datetime = field(default_factory=lambda: datetime.now(UTC), compare=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class ParamChanged:
    """One station/sub-device parameter changed.

    ``channel`` is the parameter's ``dev_type``: 255 is the station itself, other
    values are paired sub-devices. ``source`` is what delivered the new value: ``P2P``
    a parameter dump, an alarm frame or this library's own write, ``NOTIFY`` the
    station's parameter notify (a status that moved between dumps, such as an entry
    sensor's door), ``CLOUD`` a cloud snapshot.
    """

    station_sn: str
    channel: int
    param_id: int
    old: str | None
    new: str | None
    source: ValueSource = ValueSource.P2P


class DisconnectCause(StrEnum):
    """Why a station session is down (see :class:`ConnectionChanged`)."""

    UNREACHABLE = "unreachable"
    """No discovery or handshake reply, or no local socket to reach the station with
    (including the local socket closing under an open session)."""
    KEY_REJECTED = "key_rejected"
    """The session key did not unwrap with the cipher key (``HandshakeError``), or a
    re-fetched key was rejected too (``KeyRejectedError``)."""
    KEY_UNUSABLE = "key_unusable"
    """The cipher's key cannot be used at all — it does not parse (``CipherUnusableError``).
    The cloud serves the same bytes on every fetch, so the library does not re-fetch it;
    the station is not at fault. Distinct from ``KEY_REJECTED`` (a stale but well-formed
    key)."""
    UNSUPPORTED = "unsupported"
    """The station's handshake reply has a form the library does not read
    (``UnsupportedConnInitError``): no key was fetched, and no key fetch or retry changes
    it. Distinct from ``KEY_REJECTED`` (a key that did not unwrap)."""
    PROBE_UNANSWERED = "probe_unanswered"
    """The link came up but the parameter probe went unanswered."""
    STATION_CLOSED = "station_closed"
    """The station sent a PPPP ``CLOSE``: it ended the session. A HomeBase ends a
    session of its own accord when a new one takes it over its session limit
    (:data:`~.p2p.session.STATION_SESSION_LIMIT` across all clients) or when it
    reboots."""
    LINK_SILENT = "link_silent"
    """No datagram from the station for 15 s on an open session: the station, or the
    network between, went quiet without a ``CLOSE``."""
    CREDENTIALS_UNAVAILABLE = "credentials_unavailable"
    """The credential provider failed (a cloud error: throttled, logged out …)."""
    CLOSED = "closed"
    """The library's own ``async_close``."""
    IDLE = "idle"
    """A station reached on demand, left idle: the session's idle close, or the station falling
    asleep with nothing in flight (a T8170 goes quiet about 7 s after its last
    command). Not an outage."""
    PROTOCOL = "protocol"
    """Any other library error."""

    @classmethod
    def for_error(cls, error: EufySecurityError) -> DisconnectCause:
        """The cause a connection failure maps to; never None (``PROTOCOL`` catches all)."""
        if isinstance(error, CipherUnusableError):
            return cls.KEY_UNUSABLE
        if isinstance(error, UnsupportedConnInitError):  # a HandshakeError, but no key at fault
            return cls.UNSUPPORTED
        if isinstance(error, HandshakeError):
            return cls.KEY_REJECTED
        if isinstance(error, CloudError):
            return cls.CREDENTIALS_UNAVAILABLE
        if isinstance(error, DeviceTimeoutError):
            return cls.PROBE_UNANSWERED
        if isinstance(error, CommunicationError):
            return cls.UNREACHABLE
        return cls.PROTOCOL


@dataclass(frozen=True, slots=True, kw_only=True)
class ConnectionChanged:
    """A station session came up, went down, or failed to come up.

    ``connected=False`` is emitted when an announced connection ends, and also when a
    first connect or a reconnect fails (on a station reached on demand: only a key
    failure, see :meth:`~.p2p.session.StationSession.async_connect`) — at most once per
    distinct ``(cause, type(error))`` per outage (for a
    :class:`~.exceptions.KeyRejectedError`, per distinct ``error.cause`` too), an outage
    lasting until the next ``connected=True``. ``cause`` is None only when connected.
    ``error`` is the failure (secret-free, like every library error) and is ignored by
    equality. On sessions
    built by :class:`~.client.EufySecurity`, a cloud error that
    :meth:`CloudProblem.covers` is delivered as a :class:`CloudProblem` instead, and
    ``error`` is None.
    """

    station_sn: str
    connected: bool
    reason: str = ""
    cause: DisconnectCause | None = None
    error: EufySecurityError | None = field(default=None, compare=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class CloudProblem:
    """A background cloud call failed: a credential refresh, the push-token upload or an
    MQTT certificate fetch (:meth:`~.client.EufySecurity.use_mqtt`), which never logs in.

    Emitted by :class:`~.client.EufySecurity` once per error type until the next
    successful cloud call or login (a key fetch, a token upload, ``async_login``,
    ``async_reauthenticate``). ``station_sn`` names the station whose credential
    refresh hit it; None for the push listener and the MQTT certificate. The error is
    account-level, so it is delivered here only: the station's ``ConnectionChanged``
    carries just the cause (``CREDENTIALS_UNAVAILABLE``, ``error=None``). The library's
    own cipher-refresh cooldown (:class:`~.exceptions.RefreshCooldownError`) is not a cloud
    problem and stays on ``ConnectionChanged.error``.
    """

    error: CloudError
    station_sn: str | None = None

    @staticmethod
    def covers(error: object) -> bool:
        """Whether ``error`` is reported as a :class:`CloudProblem`."""
        return isinstance(error, CloudError) and not isinstance(error, RefreshCooldownError)


@dataclass(frozen=True, slots=True, kw_only=True)
class PushChanged:
    """The cloud push listener started or stopped listening.

    ``running`` means the FCM client is listening (connected and registered). The
    listener never gives up: after it stops listening it retries with a capped
    back-off, and ``running=False`` stands until it listens again. Emitted by
    :class:`~.client.EufySecurity` on every change of ``running`` (a failed first start
    included, and ``async_close``), not once per retry; while not running, a failure of
    a new error type is emitted again. ``error`` is the failure (None for a clean stop)
    and is ignored by equality. As on :class:`ConnectionChanged`, a cloud error that
    :meth:`CloudProblem.covers` is delivered as a :class:`CloudProblem` instead, and
    ``error`` is None: ``EufySecurity.push_error`` always holds the last failure.
    """

    running: bool
    error: EufySecurityError | None = field(default=None, compare=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class MqttConnectionChanged:
    """The broker connection serving ``device_sns`` went up or down.

    Emitted by :class:`~.client.EufySecurity` after
    :meth:`~.client.EufySecurity.use_mqtt` on every change of one login scope's connection
    (:meth:`.EufyMqttAccount.add_connection_listener
    <eufy_home_security.mqtt.account.EufyMqttAccount.add_connection_listener>`); none for
    the state the account already has when it is handed over. ``device_sns`` names exactly
    the MQTT devices whose connection changed: up, those the scope serves now; down, those
    its last up named. Another scope's devices are not named; a device-set change of a scope
    reconnects it (its devices down, then up). While a device's connection is down a lock
    command over MQTT waits for it (10 s), then raises
    :class:`~.exceptions.CommunicationError`.
    """

    connected: bool
    device_sns: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class CredentialsRefreshed:
    """A station's credentials were re-fetched after its session key would not unwrap.

    At most one automatic refresh per station until a handshake succeeds, the slow
    retry window passes, or the latch is released (``async_reset_key_refresh``).
    Emitted only when the fetch returned the key the station's handshake uses (the RSA
    key for the RSA handshake, else the ECC key): a fetch that leaves an RSA station on
    its static key emits none.
    """

    station_sn: str
    cipher: bool
    """The cipher key was fetched."""
    owner_id: bool
    """The owner id (device list) was re-read."""
    login: bool
    """The refresh cost a login."""


@dataclass(frozen=True, slots=True, kw_only=True)
class AccountMismatch:
    """A station stamps its records with an account id other than the one the session sends.

    The station silently drops a command whose ``account_id`` it does not recognise,
    so arming and still fetches may fail without a rejection. Emitted by the station
    session at most once per connection, only from an authenticated (GCM) push whose
    ``rec_content[].account`` ids all differ (case-insensitively) from the session's.
    The observed id is never exposed, logged in clear or adopted: re-check which
    account serves the station (the owner's id is ``member.admin_user_id``).
    """

    station_sn: str


@dataclass(frozen=True, slots=True, kw_only=True)
class DevicesChanged:
    """A cloud device list changed the devices paired to a station already built, or the
    firmware of one of them, of the station, or of a listed device no built station serves.

    Emitted when a list applied to a built station changed something; never for the list the
    station is built from. A discovery (:meth:`~.client.EufySecurity.async_discover`) and
    the cloud-state refresh (:meth:`~.client.EufySecurity.async_refresh_cloud_state`) apply
    both the paired devices and the station's own record. Each field holds serials, sorted:
    ``added`` and ``removed`` against the previous list, ``moved`` for a serial whose
    channel changed, ``firmware`` for a device kept in the list, or the station itself,
    whose record lists another main or second firmware (``main_sw_version``,
    ``sec_sw_version``). A listed device no built station serves (a lock without a station,
    say; not one another account serves or one of a station the inclusion leaves out) whose
    record lists another firmware emits it with its own serial as ``station_sn`` and in
    ``firmware``, from either call, after the stations' events. A consumer that keys
    entities by serial reloads on this event rather than diffing the lists itself; the
    firmware-dependent support calls (``live_support``, ``ptz_support``,
    ``quick_response_support``, ``config_support``, ``setting_in_use``, ``lock_control`` …)
    can answer differently after it.
    """

    station_sn: str
    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    moved: tuple[str, ...] = ()
    firmware: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class StationsChanged:
    """A discovery after the first built a station, or no longer lists a built one.

    Emitted by :meth:`~.client.EufySecurity.async_discover` only when something
    changed. Each field holds station serials, sorted: ``added`` the stations (local or
    remote) this discovery built; ``removed`` built stations the device list no longer
    names, each reported once (they stay in ``stations`` until the client is rebuilt).
    ``source`` says how the list was obtained (``"fetched"``, ``"cache"``,
    ``"fallback"``, ``"unsent"``). A consumer reloads on it, as on
    :class:`DevicesChanged`.
    """

    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    source: DeviceListSource | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class DeviceListFetched:
    """A device list the cloud answered was applied to
    :attr:`~.client.EufySecurity.listed_devices`, whether or not anything in it changed.

    Emitted for each list a discovery, a cloud-state refresh or a session probe fetched, not
    for a cached one, once ``listed_devices`` holds it and before the :class:`DevicesChanged`
    and :class:`StationsChanged` of the same list. Only a fetched record carries
    :attr:`~.cloud.models.CloudDevice.mac_address`. ``left_out`` names the login scopes the
    list has no new answer of: their devices are the ones listed last. Two overlapping calls
    can tell the same list twice.
    """

    left_out: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class DetectedEventsCounted:
    """An observed increase in a camera's Detected Events counter (1192).

    Counter 1192 includes triggers the camera subsequently discards, so this is
    NOT an accepted or classified detection. A delta of N emits one event with
    ``count=N``, not N individually timestamped events. ``observed_at`` is
    the host observation time, not the actual trigger time. First positive readings after startup or loss of a baseline emit nothing.
    Zero holds a previous positive baseline; recovery reports the difference,
    or the new count if below the held baseline. Initial zero-to-positive
    transitions are not counted.
    """

    station_sn: str
    device_sn: str
    count: int
    observed_at: datetime


@dataclass(frozen=True, slots=True, kw_only=True)
class RecordedEventsCounted:
    """An observed increase in a camera's Recorded Events counter (1193).

    A delta of N emits one event with ``count=N``, not N individually
    timestamped recording events. ``observed_at`` is the host observation
    time. This is not proof that media has finished recording or is available
    for playback. First positive readings after startup or loss of a baseline emit nothing.
    Zero holds a previous positive baseline; recovery reports the difference,
    or the new count if below the held baseline. Initial zero-to-positive
    transitions are not counted.
    """

    station_sn: str
    device_sn: str
    count: int
    observed_at: datetime


@dataclass(frozen=True, slots=True, kw_only=True)
class MotionActivity:
    """An observed advance of a motion sensor's last PIR timestamp (1605).

    Derived from the sensor's last-motion time in existing reads, notifications
    or cloud parameter reports, not an eufy detection notification or a count of
    occurrences between reads. First readings and reconnects establish baselines.
    Duplicate, missing, zero and backward times do not emit or replace a baseline.
    """

    station_sn: str
    device_sn: str
    event_time_ms: int
    observed_at: datetime


@dataclass(frozen=True, slots=True, kw_only=True)
class StationStateChanged:
    """A completed parameter dump changed a station's built state.

    Emitted by :class:`~.station.Station` (not the session) once per completed dump,
    pushed or read, whose :attr:`~.station.Station.state` differs from the last one
    it emitted; a dump that changes nothing emits nothing. ``state`` is the whole
    snapshot, so a consumer replaces its data instead of patching per
    :class:`ParamChanged`.
    """

    station_sn: str
    state: StationState


@dataclass(frozen=True, slots=True, kw_only=True)
class StationConfigChanged:
    """A station's configuration (:class:`~.station_config.StationConfig`) changed.

    Emitted by :class:`~.station.Station` after a state update (a parameter dump, read
    or pushed, a cloud refresh, a write's read-back) whose configuration has another
    revision than the last one emitted, the first included; nothing when no field
    changed. ``fields`` names the changed fields (every field the first time); read the
    new configuration with :attr:`~.station.Station.config`.
    """

    station_sn: str
    revision: int
    fields: frozenset[str]


@dataclass(frozen=True, slots=True, kw_only=True)
class StorageChanged:
    """A station's storage record (disk and eMMC figures) changed.

    Emitted by the station's session for every ``1307`` / ``11001`` record whose parsed
    value differs from the last one it saw, the first included: the answer to
    :meth:`~.station.Station.async_get_storage`, another client's query (the station
    answers every session), and the record the station pushes when a format finishes.
    ``storage`` is the whole record.
    """

    station_sn: str
    storage: StorageInfo


@dataclass(frozen=True, slots=True, kw_only=True)
class CameraBusyChanged:
    """A camera started or finished a capture that holds it (a live or preset image).

    Emitted by :class:`~.station.Station`. While ``busy``, another capture on the same
    camera raises :class:`~.exceptions.DeviceBusyError` (the same capture, live or the
    same preset, joins it).
    """

    station_sn: str
    device_sn: str
    busy: bool


@dataclass(frozen=True, slots=True, kw_only=True)
class PresetsChanged:
    """A pan/tilt camera's preset slots differ from the ones the station last knew.

    Emitted by :class:`~.station.Station` whenever a preset query (explicit, or taken
    while the camera was awake anyway) returns other slots than the cached ones, the
    first read included. ``presets`` is every slot, enabled or not.
    """

    station_sn: str
    device_sn: str
    presets: tuple[PresetPosition, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class ZoomChanged:
    """A camera reported another picture zoom than the station last knew.

    Emitted by :class:`~.station.Station` for each 6203 report whose zoom differs, the
    first included: the echo of :meth:`~.station.Station.async_set_zoom`, and the report
    the camera sends after a go-to or a live open. ``zoom`` is the factor, 1.0 for 1x.
    """

    station_sn: str
    device_sn: str
    zoom: float


@dataclass(frozen=True, slots=True, kw_only=True)
class LockStateChanged:
    """A lock's reading was replaced: a report was taken into the lock's one merged
    reading (``EufySecurity.lock_state``).

    Emitted by :class:`~.client.EufySecurity` for a device graded
    :attr:`~.devices.capabilities.Capability.LOCK`, once per report taken, the first one
    included: its station's parameter dump or notify, the device list's parameters, a
    cloud push about it, or its own status report over its station or the MQTT broker
    (``source``). A report the reading does not take (older than it, a repeated value) emits
    nothing. ``changed`` is False when the state repeats the previous reading's (a report
    with another source, raw value or time); the reading is already set when a subscriber
    receives it. ``raw`` is the lock-state parameter's value of a parameter source (the code
    of the lock's own report), ``event_type`` the push's (see :mod:`~.devices.locks`),
    ``observed_at`` the reading's report time (:class:`~.devices.locks.LockReading`).
    ``station_sn`` is the station the lock is paired to, or its own serial; None for a lock
    no station of the client serves.
    """

    device_sn: str
    state: LockState
    source: LockStateSource
    station_sn: str | None = None
    raw: str | None = None
    event_type: int | None = None
    observed_at: float | None = None
    changed: bool = True


@dataclass(frozen=True, slots=True, kw_only=True)
class LockBatteryChanged:
    """The battery level of a lock no station of the client serves differs from the one the
    client last knew, the first level included (``EufySecurity.lock_battery``).

    Emitted by :class:`~.client.EufySecurity` from the device list's copy (``source``
    CLOUD) or the lock's own status report over the MQTT broker (LOCK). A repeated level
    emits nothing, though the reading takes its time. ``level`` is in %, ``observed_at``
    the reading's time (:class:`~.devices.locks.LockBattery`), ``station_sn`` always None
    (a station's lock reports its level in ``StationState.devices``).
    """

    device_sn: str
    level: int
    source: LockStateSource
    station_sn: str | None = None
    observed_at: float | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class LockSettingsChanged:
    """The device list names other settings for a lock than the client last knew, the first ones
    included (``EufySecurity.lock_settings``).

    Emitted by :class:`~.client.EufySecurity` when it takes a device list, the cached one at
    start included; the reading is already set when a subscriber receives it. ``settings`` are
    all of them (:class:`~.devices.lock_settings.LockSettings`), not only the changed ones. A
    list with the same settings emits nothing, though the reading takes its time.
    ``station_sn`` is the station the lock is paired to, or its own serial; None for a lock no
    station of the client serves.
    """

    device_sn: str
    settings: LockSettings
    station_sn: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class DeviceOnlineChanged:
    """Whether a lock the client holds no session to is online differs from the last reading
    (``EufySecurity.device_online``), the first one included.

    Emitted by :class:`~.client.EufySecurity`; the reading is already set when a subscriber
    receives it. ``online`` False: eufy lists the lock as offline, in two device lists fetched
    at least 60 s apart, and nothing was heard from it since; ``code`` is the reason its own
    status names, if any (another reason emits again). None: the newest list does not tell any
    more (``source`` and ``observed_at`` are None too); treat it as no known problem. The other
    fields are the reading's (:class:`~.devices.online.OnlineReading`). The broker connection of
    a lock served over MQTT is apart from this: :class:`MqttConnectionChanged`.
    """

    device_sn: str
    online: bool | None
    source: OnlineSource | None = None
    observed_at: float | None = None
    code: int | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class GarageDoorChanged:
    """A garage door's state differs from the one the station last knew.

    Emitted by :class:`~.station.Station` per door of a device graded
    :attr:`~.devices.capabilities.Capability.GARAGE_DOOR`: from the door-state parameter
    (``source`` P2P, NOTIFY or CLOUD, as :class:`ParamChanged` names it), from the
    device's door-state notify (NOTIFY), and opening or closing when this client sends a
    door command (COMMAND) until the door's next report; when the command's call is
    cancelled after the device took it, until a report of that door or of a new state, at
    most ``GARAGE_CONFIRM_TIMEOUT`` after the take. ``door`` is 1 or 2 (see
    :mod:`~.devices.garage`).
    """

    station_sn: str
    device_sn: str
    door: int
    state: GarageDoorState
    source: GarageDoorSource


# ── guard-mode ordering ──────────────────────────────────────────────────────

#: A guard-mode push whose event time is older than this is a redelivery, not news:
#: applying it would move the reported mode backwards.
GUARD_PUSH_MAX_AGE_SECONDS: Final = 300
#: A live guard-mode report stamps its station this long before it was received, so
#: the push announcing the same change (whole seconds, another clock, about 1 s after
#: the report) still passes, while a push about an earlier change cannot undo it.
GUARD_REPORT_SLACK_SECONDS: Final = 30


def as_guard_mode(code: int) -> GuardMode | int:
    """A guard-mode code as a :class:`GuardMode`, or the plain int when it is unknown."""
    try:
        return GuardMode(code)
    except ValueError:
        return code


class GuardModeTracker:
    """The one guard-mode ordering rule, per station, for both channels.

    :class:`~.client.EufySecurity` holds one for the account and passes every guard
    mode through it, whichever channel carried it:

    * a **push** (a :class:`SecurityEvent` with ``guard_mode``: a cloud arming push, or
      a P2P one, which the station does not send) is stale, and :meth:`admit_push`
      False, when its event time is more than :data:`GUARD_PUSH_MAX_AGE_SECONDS` old,
      or earlier (compared in whole seconds, as cloud times are) than the station's
      stamp. An admitted push moves the stamp to its event time. A push without an
      event time is admitted;
    * a **report** (the station's own state over P2P: a ``0x047F`` report, a
      parameter dump, an arm's result or read-back) is never stale. :meth:`note_report` moves the
      stamp to its receipt minus :data:`GUARD_REPORT_SLACK_SECONDS`, so a late push
      about an earlier change cannot move the mode back. Inside that bound
      :meth:`contradicts_report` names the pushes that only the station can settle;
    * :meth:`changed` says whether the pair of selected and effective mode differs
      from the last pair passed for the station, so the same change arriving on both
      channels is one change.

    Stamps only ever move forward. :attr:`stamps` is what to persist and :meth:`load`
    merges it back; the last modes and report times live only as long as this object.
    """

    def __init__(self, *, now_ms: Callable[[], int] = wall_ms) -> None:
        self._now_ms = now_ms
        self._stamps: dict[str, int] = {}
        self._modes: dict[str, tuple[GuardMode | int, GuardMode | int | None]] = {}
        self._reported_ms: dict[str, int] = {}
        """Station serial → when its own last report was received (epoch ms)."""

    @property
    def stamps(self) -> dict[str, int]:
        """A copy of station serial → the latest guard-mode time applied (epoch ms)."""
        return dict(self._stamps)

    def load(self, stored: object) -> None:
        """Merge persisted :attr:`stamps`; the later stamp wins, malformed entries are skipped."""
        if not isinstance(stored, Mapping):
            return
        for serial, ms in stored.items():
            if isinstance(serial, str) and isinstance(ms, int) and not isinstance(ms, bool):
                self._advance(serial, ms)

    def admit_push(self, event: SecurityEvent) -> bool:
        """Whether a guard-mode push is fresh enough to apply (see the class docstring)."""
        if event.guard_mode is None or event.event_time_ms is None:
            return True
        age_ms = self._now_ms() - event.event_time_ms
        if age_ms > GUARD_PUSH_MAX_AGE_SECONDS * 1000:
            _LOGGER.debug("dropping a %s guard-mode push %.0fs old", event.source, age_ms / 1000)
            return False
        if event.station_sn is None:
            return True
        last = self._stamps.get(event.station_sn)
        if last is not None and event.event_time_ms // 1000 < last // 1000:
            _LOGGER.debug(
                "dropping a %s guard-mode push older than the last mode applied", event.source
            )
            return False
        self._advance(event.station_sn, event.event_time_ms)
        return True

    def note_report(
        self, station_sn: str, source: EventSource, active_mode: GuardMode | int | None
    ) -> None:
        """The station's guard mode was reported just now: order later pushes after it.

        Only a report over P2P is the station's own word of this moment; the device list's
        copy (CLOUD) can be older than a push dated before its receipt. One that leaves the
        mode in force as held is no word on it: an arm to Schedule names only the selection."""
        now = self._now_ms()
        _, held = self._modes.get(station_sn, (None, None))
        if source is EventSource.P2P and active_mode != held:
            self._reported_ms[station_sn] = now
        self._advance(station_sn, now - GUARD_REPORT_SLACK_SECONDS * 1000)

    def contradicts_report(self, event: SecurityEvent) -> bool:
        """Whether an admitted push is dated before the station's own last report and names
        another mode in force than the one held.

        The clocks differ, so it is either a late push about an earlier change or a change
        the station did not report. The selected mode does not count: a ``0x047F`` report
        names only the mode in force, and the push of the same change completes it."""
        if event.station_sn is None or event.guard_mode is None or event.event_time_ms is None:
            return False
        if event.event_time_ms >= self._reported_ms.get(event.station_sn, 0):
            return False
        mode = as_guard_mode(event.guard_mode)
        _, held = self._modes.get(event.station_sn, (mode, None))
        return held is not None and held != self.active_mode(event.station_sn, mode, event.mode)

    def changed(
        self, station_sn: str, mode: GuardMode | int, active_mode: GuardMode | int | None
    ) -> bool:
        """Record the selected ``mode`` and the effective ``active_mode`` for the station;
        False when that pair is the one already recorded."""
        pair = (mode, active_mode)
        if self._modes.get(station_sn) == pair:
            return False
        self._modes[station_sn] = pair
        return True

    def active_mode(
        self, station_sn: str, mode: GuardMode | int, pushed: int | None
    ) -> GuardMode | int | None:
        """The effective mode that goes with the selected ``mode`` of a push.

        ``pushed`` is the push's own ``mode`` field and wins. Without one, the effective
        mode is ``mode`` itself outside Schedule, and the last one recorded for the
        station while Schedule is selected.
        """
        if pushed is not None:
            return as_guard_mode(pushed)
        if mode != GuardMode.SCHEDULE:
            return mode
        last = self._modes.get(station_sn)
        return None if last is None else last[1]

    def _advance(self, station_sn: str, ms: int) -> None:
        self._stamps[station_sn] = max(ms, self._stamps.get(station_sn, ms))


# ── alarm lifecycle ───────────────────────────────────────────────────────────

#: An alarm push older than this is a redelivery: an alarm tone lasts 30 s.
ALARM_PUSH_MAX_AGE_SECONDS: Final = GUARD_PUSH_MAX_AGE_SECONDS


class AlarmTracker:
    """The one alarm state per station, for both channels.

    :class:`~.client.EufySecurity` holds one for the account:

    * :meth:`report` takes an :class:`AlarmChanged` from a station session (the
      station's alarm frames, taken under any encryption: one in clear or under the
      static key proves nothing about its origin, see :attr:`AlarmChanged.authenticated`):
      applied at once, stamped with the host clock. One that repeats the known state changes
      nothing, whatever it proves;
    * :meth:`push` turns an ALARM push into an :class:`AlarmChanged`, or None. A push
      that is unauthenticated, older than :data:`ALARM_PUSH_MAX_AGE_SECONDS`, or older
      than the station's last transition (a late trigger after the alarm ended) is
      ignored, and so is one that repeats the state already known;
    * :meth:`disarmed` ends an alarm when the guard mode changes to a disarmed mode.

    Only transitions return True / an event. A cloud-only alarm that times out sends
    no push, so it stays on until a stop push or a disarm.
    """

    def __init__(self, *, now_ms: Callable[[], int] = wall_ms) -> None:
        self._now_ms = now_ms
        self._alarming: dict[str, bool] = {}
        self._stamps: dict[str, int] = {}

    def alarming(self, station_sn: str) -> bool:
        """Whether the station's alarm is on, as far as this tracker knows."""
        return self._alarming.get(station_sn, False)

    def report(self, change: AlarmChanged) -> bool:
        """Apply a transition the station reported; False when it is the known state."""
        return self._apply(change.station_sn, change.alarming, self._now_ms())

    def push(self, event: SecurityEvent) -> AlarmChanged | None:
        """The transition an alarm push makes, or None (see the class docstring)."""
        phase = event.alarm_phase
        station_sn = event.station_sn
        if (
            event.message_type is not PushMessageType.ALARM
            or phase not in (AlarmPhase.TRIGGERED, AlarmPhase.STOPPED)
            or station_sn is None
            or not event.authenticated
        ):
            return None
        now = self._now_ms()
        at = now if event.event_time_ms is None else event.event_time_ms
        last = self._stamps.get(station_sn)
        if now - at > ALARM_PUSH_MAX_AGE_SECONDS * 1000 or (last is not None and at < last):
            _LOGGER.debug("dropping a %s alarm push older than the alarm state", event.source)
            return None
        alarming = phase is AlarmPhase.TRIGGERED
        if not self._apply(station_sn, alarming, at):
            return None
        return AlarmChanged(
            station_sn=station_sn,
            alarming=alarming,
            source=event.source,
            channel=event.channel,
            event_type=event.alarm_type,
            stop_source=None if alarming else _enum_or_none(AlarmStopSource, event.alarm_type),
            at=_utc_ms(now),
            event_time=None if event.event_time_ms is None else _utc_ms(event.event_time_ms),
            authenticated=event.authenticated,
        )

    def disarmed(
        self, station_sn: str, source: EventSource, *, authenticated: bool = False
    ) -> AlarmChanged | None:
        """End the station's alarm on a disarm, whose ``authenticated`` the end takes; None
        when none was on."""
        now = self._now_ms()
        if not self._apply(station_sn, False, now):
            return None
        return AlarmChanged(
            station_sn=station_sn,
            alarming=False,
            source=source,
            at=_utc_ms(now),
            authenticated=authenticated,
        )

    def _apply(self, station_sn: str, alarming: bool, at_ms: int) -> bool:
        if self.alarming(station_sn) == alarming:
            return False
        self._alarming[station_sn] = alarming
        self._stamps[station_sn] = max(at_ms, self._stamps.get(station_sn, at_ms))
        return True


@dataclass(slots=True)
class _Occurrence:
    first_seen: float
    media: frozenset[str]
    pictures: frozenset[PushPictureSource]
    kinds: frozenset[DetectionType]
    rank: int
    codes: frozenset[int | None]


def _moment_key(event: SecurityEvent) -> str | None:
    """Device, event time in ms and kind (see :func:`_kind_token`): what the copies of
    one detection share when their ``unique_id`` differs. None without a device or a
    time."""
    if event.device_sn is None or event.event_time_ms is None:
        return None
    return f"moment:{event.device_sn}:{event.event_time_ms}:{_kind_token(event)}"


class EventDeduplicator:
    """Admits each real :class:`SecurityEvent` occurrence across channels, once per kind.

    A detection occurrence is admitted once; a session's occurrence of kinds of their
    own once per kind, so one :attr:`SecurityEvent.dedupe_key` can carry several events
    with ``enriches`` False (rules below). The key is :attr:`SecurityEvent.dedupe_key`
    (the payload's ``unique_id``, else its ``session_id``, else device, event second and
    kind; a kind outside :data:`DETECTION_KINDS`, such as a doorbell press, keys apart
    from the detection it shares an id with). A bounded ring remembers keys for
    ``max_age`` seconds of ``clock``, at most ``max_entries`` of them (oldest forgotten
    first); it lives as long as this object, so it survives session reconnects. Rules,
    in order:

    * a station-scope event (arming, alarm, alarm delay: a stop may reuse its alarm's
      time) or one without a key is always admitted and not remembered;
    * a ``push_count > 1`` copy whose key is new but whose device, event time (ms) and
      kind match a remembered occurrence is that occurrence: a standalone T8170
      sends a second push per detection with its own ``unique_id`` and the recording
      path, at the first push's ``trigger_time``;
    * a key not seen (or forgotten) is admitted — a ``push_count > 1`` repeat too, as
      its first copy may have been lost while a channel was down;
    * a seen key whose copy names a kind of its own (outside :data:`DETECTION_KINDS`)
      with an ``event_type`` no earlier copy of the occurrence carried (another kind of
      its own, such as a sound, came first in its session) is admitted as new, with
      ``enriches`` False, in any order of kinds: the eufy app ranks no such kinds and
      shows every push of a session as a notification of its own kind (crying after a
      sound, a press with its ring sound), replacing the session's notification. On a
      HomeBase 3's devices the app replaces the text without a new alert while that
      notification shows, so a new event there is the library's rule; its later pushes
      at the same moment match it as in the ``push_count > 1`` rule above;
    * a seen key whose copy adds something none of the earlier copies had is admitted
      as an **enrichment**, with :attr:`SecurityEvent.enriches` True: media paths
      (:data:`MEDIA_PATH_FIELDS`; the typical case is the P2P copy, with
      ``thumb_path`` / ``crop_path``, arriving after the cloud copy), a picture source
      (:attr:`SecurityEvent.picture_sources`), or a :attr:`SecurityEvent.detection`
      not delivered yet that is at least as specific as the most specific one so far
      (motion < person, pet, dog, vehicle < stranger < identified person). A less specific
      kind adds nothing;
    * anything else is dropped, counted in :attr:`dropped_repeats` when
      ``push_count > 1`` and in :attr:`dropped_duplicates` otherwise.
    """

    def __init__(
        self,
        *,
        max_entries: int = 256,
        max_age: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_entries < 1 or not max_age > 0:
            raise ValueError("max_entries and max_age must be positive")
        self._max_entries = max_entries
        self._max_age = max_age
        self._clock = clock
        self._seen: OrderedDict[str, _Occurrence] = OrderedDict()
        self._dropped_repeats = 0
        self._dropped_duplicates = 0

    @property
    def dropped_repeats(self) -> int:
        """Copies dropped that the station marked as re-announcements (``push_count > 1``)."""
        return self._dropped_repeats

    @property
    def dropped_duplicates(self) -> int:
        """Other copies dropped (the second channel's copy, a redelivery)."""
        return self._dropped_duplicates

    def admit(self, event: SecurityEvent) -> SecurityEvent | None:
        """The event to deliver (``event``, or its enrichment copy), or None to drop it."""
        key = event.dedupe_key
        if key is None or event.scope is EventScope.STATION:
            return event
        now = self._clock()
        while self._seen:
            oldest = next(iter(self._seen.values()))
            if now - oldest.first_seen < self._max_age:
                break
            self._seen.popitem(last=False)
        media = event.media_paths
        pictures = frozenset(event.picture_sources)
        rank = _kind_rank(event)
        kinds = frozenset() if event.detection is None else frozenset({event.detection})
        codes = frozenset({event.event_type})
        seen = self._seen.get(key)
        moment = _moment_key(event)
        if seen is None and moment is not None and (event.push_count or 0) > 1:
            seen = self._seen.get(moment)
            if seen is not None:
                self._seen[key] = seen  # later copies under this key are the same occurrence
        if seen is None:
            occurrence = _Occurrence(now, media, pictures, kinds, rank, codes)
            self._seen[key] = occurrence
            if moment is not None and moment != key:
                self._seen[moment] = occurrence
            while len(self._seen) > self._max_entries:
                self._seen.popitem(last=False)
            return event
        alert = _is_own_kind(_kind_token(event)) and not codes <= seen.codes
        seen.codes |= codes
        if alert:
            seen.media |= media
            seen.pictures |= pictures
            seen.kinds |= kinds
            if moment is not None and moment != key:
                self._seen.setdefault(moment, seen)  # the kind's later pushes match it too
                while len(self._seen) > self._max_entries:
                    self._seen.popitem(last=False)
            _LOGGER.debug("admitting a %s copy as a new alert of its occurrence", event.source)
            return event
        news = [
            reason
            for reason, new in (
                ("media path", not media <= seen.media),
                ("picture", not pictures <= seen.pictures),
                ("kind", not kinds <= seen.kinds and rank >= seen.rank),
            )
            if new
        ]
        if news:
            seen.media |= media
            seen.pictures |= pictures
            seen.kinds |= kinds
            seen.rank = max(seen.rank, rank)
            _LOGGER.debug(
                "admitting a %s copy as an enrichment (new %s)", event.source, ", ".join(news)
            )
            return replace(event, enriches=True)
        if event.push_count is not None and event.push_count > 1:
            self._dropped_repeats += 1
            reason = "repeat"
        else:
            self._dropped_duplicates += 1
            reason = "duplicate"
        _LOGGER.debug(
            "dropping a %s copy of %s:%s from %s: %s, seen %.1fs ago",
            event.source,
            event.msg_type,
            event.event_type,
            redact_serial(event.device_sn),
            reason,
            now - seen.first_seen,
        )
        return None


type Event = (
    SecurityEvent
    | GuardModeChanged
    | AlarmChanged
    | AlarmDelayChanged
    | DeviceAlarmChanged
    | ManagedAlarmChanged
    | ParamChanged
    | ConnectionChanged
    | CloudProblem
    | PushChanged
    | MqttConnectionChanged
    | CredentialsRefreshed
    | AccountMismatch
    | DevicesChanged
    | StationsChanged
    | DeviceListFetched
    | StationStateChanged
    | DetectedEventsCounted
    | RecordedEventsCounted
    | MotionActivity
    | StationConfigChanged
    | StorageChanged
    | CameraBusyChanged
    | PresetsChanged
    | ZoomChanged
    | LockStateChanged
    | LockBatteryChanged
    | LockSettingsChanged
    | DeviceOnlineChanged
    | GarageDoorChanged
)
type EventCallback = Callable[[Event], None]
type Unsubscribe = Callable[[], None]


class _Subscription:
    """One ``subscribe`` call. Identity, not the callback, is what unsubscribes."""

    __slots__ = ("active", "callback")

    def __init__(self, callback: EventCallback) -> None:
        self.callback = callback
        self.active = True


class EventBus:
    """Minimal synchronous fan-out. A failing subscriber is logged, never propagated.

    Every :meth:`subscribe` is its own subscription, even for a callable that is
    already subscribed; its unsubscribe removes only that one and is idempotent. A
    subscription removed while an event is being emitted does not receive it.
    """

    def __init__(self) -> None:
        self._subscriptions: list[_Subscription] = []

    def subscribe(self, callback: EventCallback) -> Unsubscribe:
        sub = _Subscription(callback)
        # Copy-on-write: an emit in progress keeps iterating its own snapshot.
        self._subscriptions = [*self._subscriptions, sub]

        def unsubscribe() -> None:
            if not sub.active:
                return
            sub.active = False
            self._subscriptions = [s for s in self._subscriptions if s is not sub]

        return unsubscribe

    def emit(self, event: Event) -> None:
        for sub in self._subscriptions:
            if not sub.active:
                continue
            try:
                sub.callback(event)
            except Exception:
                _LOGGER.exception("event subscriber %r failed", sub.callback)
