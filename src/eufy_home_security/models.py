"""Models shared across subsystems."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from types import MappingProxyType
from typing import Final

#: The station addresses itself on channel 255; sub-devices use their own channel.
STATION_CHANNEL = 255


class FrameCipher(IntEnum):
    """The per-frame cipher of a P2P frame, named by XZYH subheader byte 0.

    ``ECB`` (AES-128-ECB) uses the static key, which anyone on the LAN can derive
    from the serial and DID, and carries no integrity tag. ``GCM`` (AES-256-GCM)
    uses the per-connection session key, and its tag authenticates the origin.
    """

    ECB = 0x01
    GCM = 0x08


class GuardMode(IntEnum):
    """Station guard (arming) mode, as carried by command 1224 and param 1224."""

    AWAY = 0
    HOME = 1
    SCHEDULE = 2
    CUSTOM_1 = 3
    CUSTOM_2 = 4
    CUSTOM_3 = 5
    OFF = 6
    """All alarms off, a mode of its own beside ``DISARMED``. Written only to a station the
    eufy app offers it on, one with a keypad as a rule (see
    :attr:`~.station_config.StationConfig.settable_modes`)."""
    GEOFENCE = 47
    DISARMED = 63

    @property
    def is_disarmed(self) -> bool:
        """Whether the mode is a disarm (``DISARMED`` or ``OFF``)."""
        return self in (GuardMode.DISARMED, GuardMode.OFF)

    @property
    def label(self) -> str:
        """The mode's display name in sentence case (:data:`GUARD_MODE_LABELS`).

        A custom mode's own title lives in the station's mode list; see
        :attr:`~.station_config.StationConfig.modes`."""
        return GUARD_MODE_LABELS[self]

    @classmethod
    def parse(cls, value: str | int) -> GuardMode:
        """Parse a mode from its name (``"away"``, ``"custom_2"``, ``"off"``) or code.

        The name ``"off"`` is :attr:`DISARMED` (63), which every station takes; :attr:`OFF`
        is named by its code 6 or the member itself, so a mode saved to be restored is saved
        as its code, not its name. Raises :class:`ValueError` (listing the valid names) for
        anything else, including booleans — ``True`` is an ``int`` to Python, not a guard
        mode.
        """
        if isinstance(value, GuardMode):
            return value
        if isinstance(value, bool) or not isinstance(value, (int, str)):
            raise cls._invalid(value)
        if isinstance(value, int):
            return cls._from_code(value, value)
        text = value.strip().lower().replace("-", "_").replace(" ", "_")
        if text.isdigit():
            return cls._from_code(int(text), value)
        alias = _ALIASES.get(text, text)
        try:
            return cls[alias.upper()]
        except KeyError:
            raise cls._invalid(value) from None

    @classmethod
    def _from_code(cls, code: int, original: object) -> GuardMode:
        try:
            return cls(code)
        except ValueError:
            raise cls._invalid(original) from None

    @classmethod
    def _invalid(cls, value: object) -> ValueError:
        # A member whose name is an alias for another ("off") would mislead here.
        valid = ", ".join(m.name.lower() for m in cls if m.name.lower() not in _ALIASES)
        return ValueError(f"invalid guard mode {value!r}; valid: {valid}")


_ALIASES = {
    "armed_away": "away",
    "armed_home": "home",
    "custom1": "custom_1",
    "custom2": "custom_2",
    "custom3": "custom_3",
    "geofencing": "geofence",
    "disarm": "disarmed",
    "off": "disarmed",
}

GUARD_MODE_LABELS: Final[Mapping[GuardMode, str]] = MappingProxyType(
    {
        GuardMode.AWAY: "Away",
        GuardMode.HOME: "Home",
        GuardMode.SCHEDULE: "Schedule",
        GuardMode.CUSTOM_1: "Custom 1",
        GuardMode.CUSTOM_2: "Custom 2",
        GuardMode.CUSTOM_3: "Custom 3",
        GuardMode.OFF: "Off",
        GuardMode.GEOFENCE: "Geofencing",
        GuardMode.DISARMED: "Disarmed",
    }
)
"""Display name of every guard mode, the eufy app's English words in sentence case; a
custom mode's entry stands in when the station lists no title for it."""


class E2EKeyType(IntEnum):
    """Which key an end-to-end encrypted recording is wrapped for (declared, eufy app).

    See docs/protocol/media.md § End-to-end encrypted recordings.
    """

    PIN = 4
    """The user's own key pair from the app's video encryption: its private key leaves the
    phone only encrypted under the user's PIN, so the library cannot use it."""
    CIPHER = 5
    """The station owner's cloud cipher named by the key id: its RSA ``private_key`` from
    ``get_ciphers``, which the library fetches with the account's login."""


@dataclass(frozen=True, slots=True)
class E2EKey:
    """The key an end-to-end encrypted recording needs: its type and its key id (the
    PIN code id of a :attr:`E2EKeyType.PIN` key, the cipher id of a
    :attr:`E2EKeyType.CIPHER` key)."""

    key_type: E2EKeyType
    key_id: int

    @classmethod
    def from_cipher_id(cls, cipher_id: int | None) -> E2EKey | None:
        """The key a history row's ``cipher_id`` names: type in the top byte (4 or 9 the
        PIN key, 5 a cloud cipher), key id in the low byte; None for a row that is not
        end-to-end encrypted (no type byte) or names another type."""
        if cipher_id is None:
            return None
        key_type = _ROW_KEY_TYPES.get(cipher_id >> 24)
        if key_type is None:
            return None
        return cls(key_type, cipher_id & 0xFF)


#: History-row key types (``cipher_id`` top byte) per :class:`E2EKeyType` (declared,
#: eufy app): type 9 names the PIN key of the recording's version-9 records.
_ROW_KEY_TYPES = {4: E2EKeyType.PIN, 9: E2EKeyType.PIN, 5: E2EKeyType.CIPHER}


class ValueSource(StrEnum):
    """Where a station setting's value comes from (``StationState.setting_source``)."""

    P2P = "p2p"
    """The station's parameter dump over P2P, or a value this library wrote there."""
    CLOUD = "cloud"
    """The cloud's copy: the device list's ``params`` for the station, or its
    ``time_zone`` field for the time-zone setting."""
    APP_DEFAULT = "app_default"
    """Neither carries the parameter: the setting's ``default``, which the eufy app
    shows in that case."""
    NOTIFY = "notify"
    """The station's parameter notify: a value it pushed between dumps
    (docs/protocol/events.md § Parameter notifies)."""


# Parameter ids (param_type) every paired device reports in the station's dump.
# Names follow the app's CommandType enum; the guard-mode id lives with the dump
# model (``p2p.params.GUARD_MODE_PARAM``).
PARAM_BATTERY = 1101
PARAM_LOCK_BATTERY = 6001
"""The battery level of a lock on its own, which the eufy app also writes each level of the
lock's status report to."""
PARAM_DEV_STATUS = 1131
"""The sub-device's own online flag, which the eufy app names ``GET_DEV_STATUS``: ``1``
online, ``0`` offline, and anything above ``1`` offline with a reason code the app
renders but does not name. Only sub-device blocks carry it — the station's does not,
because a dump is itself proof the station answered."""
PARAM_HUB_STATUS = 1140
"""A station's own online status as the cloud reports it (``device_status`` on a station; cloud
only, never in a P2P block, and without an update time). The client reports a station's
reachability as its session state (:attr:`Station.connected`, ``ConnectionChanged``) instead; a
lock it holds no session to reads this one (``EufySecurity.device_online``)."""
PARAM_OUTDOOR_MODE = 6271
"""``1`` for a device in outdoor mode, reached directly instead of through its station."""
DEV_STATUS_ONLINE = 1
"""The one :data:`PARAM_DEV_STATUS` value that means online, as the eufy app reads it."""
PARAM_SUB1G_RSSI = 1141
"""Sub-1 GHz signal (dBm): the motion sensor's only signal; a camera reports 0 here."""
PARAM_WIFI_RSSI = 1142
PARAM_DEVICE_NAME = 1217
PARAM_PIR_EVENT_MS = 1605
"""Epoch ms on a motion sensor's block; the eufy app names it ``MOTION_SENSOR_PIR_EVT``."""
PARAM_FIRMWARE = 7013
PARAM_BATTERY_TEMPERATURE = 1138
"""Battery temperature; the handlers pass it through without a unit (°C by its range)."""
PARAM_WORKING_DAYS = 1191
"""Days since the camera's battery was last charged by USB (the app's power manager)."""
PARAM_DETECTED_EVENTS = 1192
PARAM_RECORDED_EVENTS = 1193
PARAM_SOLAR_INTENSITY = 1309
"""Raw solar input; a camera without a panel reports 0."""
PARAM_POWER_SOURCE = 2111
"""The charging source code (handlers' ``BATTERY_STATUS``; app ``SUB1G_REP_UNPLUG_POWER_LINE``)."""
NOT_CHARGING_SOURCES: Final = frozenset({0, 2})
"""Power-source codes the handlers read as not charging (``charging_status`` 0)."""
SOLAR_SOURCES: Final = frozenset({4, 5, 6, 7, 8, 12, 20})
"""Power-source codes the handlers or thing descriptions name as solar charging."""
SIREN_ACTION_PARAMS: Final[Mapping[GuardMode, int]] = MappingProxyType(
    {
        GuardMode.AWAY: 1509,
        GuardMode.HOME: 1510,
        GuardMode.CUSTOM_1: 1511,
        GuardMode.CUSTOM_2: 1512,
        GuardMode.CUSTOM_3: 1513,
    }
)
"""Per-mode siren action of a sub-device, one parameter per guard mode (declared: eufy app)."""
PARAM_SENSOR_LOW_BATTERY = 1601
"""Motion sensor low-battery flag (handler ``sensor_is_low_power``: 1 = low)."""
PARAM_SENSOR_PIR_SENSITIVITY = 1609
PARAM_DEV_UPGRADE = 1134
"""A device's firmware-update flag (``GET_DEV_UPGRADE``; handler ``is_device_upgrade``):
``1`` while a firmware update is being installed, which the eufy app's device card
shows as upgrading. A standalone device reports it on its own block."""
PARAM_HUB_UPGRADE = 1133
"""The same flag for a station itself (``GET_HUB_UPGRADE``)."""

# Parameter ids on the station's own block (dev_type 255).
PARAM_LAN_IP = 1176
PARAM_WIFI_MAC = 1071
"""The station's Wi-Fi MAC address (cloud record), 12 hex digits."""
PARAM_EMMC_USED_PERCENT = 1190
PARAM_HUB_NAME = 1216
PARAM_SUB_DEVICE_SERIALS = 1072
"""The cameras chosen for cross-camera tracking (base64 JSON list of serials; absent =
all the station's cameras). Not the paired devices: their serials come from the cloud."""
PARAM_SUB_DEVICE_ASSOCIATION = 1073
"""The cross-camera tracking groups (base64 JSON)."""
PARAM_SD_INFO = 1102
"""``SDINFO``: one integer the handlers never decode; use the storage record instead."""
PARAM_STORAGE_STATUS = 1135
"""``GET_TFCARD_STATUS``: the storage status code (0 = normal)."""
STORAGE_STATUS_NORMAL: Final = frozenset({0, 25, 30})
"""Storage status codes the handlers show as normal (their UI status 0); also group 0 of
the library's ``SDINFO_EX`` table (``p2p.storage_info.SD_STATUS_GROUPS``)."""
SUBSYSTEM_FIRMWARE_PARAMS: Final = tuple(range(5006, 5013))
"""Version strings of the station's subsystems; no vendor code names the subsystems."""

#: Parameters whose values identify the house or its devices: logs show them redacted.
IDENTIFYING_PARAMS = frozenset(
    {
        PARAM_DEVICE_NAME,
        PARAM_HUB_NAME,
        PARAM_SUB_DEVICE_SERIALS,
        PARAM_SUB_DEVICE_ASSOCIATION,
        PARAM_WIFI_MAC,
    }
)
