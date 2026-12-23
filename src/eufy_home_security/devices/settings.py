"""Setting scopes and units, and the per-mode settings of the station's mode tables.

The per-model settings come from the bundled model files (:mod:`.model_settings`). This
module holds what those files do not: which device a setting addresses
(:class:`Scope`), the units a numeric setting reports (:class:`SettingUnit`), and the
per-mode delays and action masks every paired camera, doorbell or sensor carries
(:data:`MODE_TABLE_SETTINGS`), written as a whole ``SET_ALL_ACTION`` table
(see ``p2p.mode_actions``).
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from ..exceptions import UnsupportedError
from ..models import STATION_CHANNEL, GuardMode
from ..p2p._json import parse_json
from ..p2p.mode_actions import (
    ACTION_FLAGS,
    FIELD_PARAMS,
    MODE_ACTION_CLEARS,
    MODE_DELAY_CHOICES,
    MODE_TABLE_MODES,
    OWN_STATION_ACTIONS,
    ModeTableField,
    action_mask,
    mode_action_bits,
    mode_action_on,
)
from ._device_alarm_data import DEVICE_ALARMS
from .app_models import APP_MODE_EDITOR_SERIALS, APP_MODE_EDITOR_TYPES, APP_MODELS
from .recipes import ConnectType
from .types import MODELS, DeviceKind


class Scope(StrEnum):
    """Which device a setting addresses."""

    STATION = "station"
    CAMERA = "camera"
    SENSOR = "sensor"
    DOORBELL = "doorbell"
    SUB_DEVICE = "sub_device"
    """Every paired device (cameras, doorbells and sensors alike), never the station itself."""


_KIND_SCOPES: Final[Mapping[DeviceKind, Scope]] = MappingProxyType(
    {
        DeviceKind.STATION: Scope.STATION,
        DeviceKind.CAMERA: Scope.CAMERA,
        DeviceKind.SENSOR: Scope.SENSOR,
        DeviceKind.DOORBELL: Scope.DOORBELL,
    }
)


def scope_for_kind(kind: DeviceKind | None) -> Scope:
    """The setting scope a device of ``kind`` is addressed as.

    A paired device of any other kind, or of unknown kind (``None``), is only known to
    be *some* sub-device: :data:`Scope.SUB_DEVICE`, to which only the settings every
    sub-device carries apply.
    """
    return Scope.SUB_DEVICE if kind is None else _KIND_SCOPES.get(kind, Scope.SUB_DEVICE)


SCOPE_DEFAULT_CHANNEL: Final[Mapping[Scope, int]] = MappingProxyType(
    {
        Scope.STATION: STATION_CHANNEL,
        Scope.CAMERA: 0,
        Scope.SENSOR: 0,
        Scope.DOORBELL: 0,
        Scope.SUB_DEVICE: 0,
    }
)
"""The channel used when the caller names none: the station addresses itself on
255; a sub-device is addressed on its own slot (``device_channel``), 0 by default."""


class SettingKind(StrEnum):
    """The value shape of a mode-table setting (see :attr:`SettingDef.kind`)."""

    NUMBER = "number"
    """An integer in ``value_range`` (one of ``values`` when it names any)."""
    FLAGS = "flags"
    """A bitmask with named single-bit ``flags``; unnamed bits must be preserved."""


class SettingUnit(StrEnum):
    """The physical unit of a numeric setting's value."""

    NONE = ""
    SECONDS = "s"
    MILLISECONDS = "ms"
    DAYS = "d"
    PERCENT = "%"


@dataclass(frozen=True, slots=True, kw_only=True)
class SettingDef:
    """One per-mode setting: a delay (``value_range``) or an action mask (``flags``).

    ``command_id`` is the parameter that reports the value; the write is the whole
    mode table (``SET_ALL_ACTION``), never a frame of its own.
    """

    key: str
    command_id: int
    scope: Scope
    name: str
    description: str
    unit: SettingUnit = SettingUnit.NONE
    value_range: tuple[int, int] | None = None
    values: tuple[int, ...] = ()
    """The only values a write takes, within ``value_range``; empty for any."""
    flags: Mapping[str, int] | None = None

    @property
    def read_param(self) -> int:
        """The parameter id that reports this setting's current value."""
        return self.command_id

    @property
    def kind(self) -> SettingKind:
        """FLAGS for an action mask, NUMBER for a delay."""
        return SettingKind.NUMBER if self.flags is None else SettingKind.FLAGS

    def applies_to(self, scope: Scope) -> bool:
        """Whether a device of ``scope`` carries this setting.

        A ``SUB_DEVICE`` setting applies to every scope but the station's.
        """
        if self.scope is Scope.SUB_DEVICE:
            return scope is not Scope.STATION
        return self.scope is scope

    def for_device_type(
        self, device_type: int | None, *, serial: str | None = None, own_station: bool = False
    ) -> SettingDef:
        """This setting as a device of cloud ``device_type`` (and ``serial``) carries it:
        an action mask names :func:`mode_action_flags` of its scope, type and serial (and
        of a device that is its ``own_station``); anything else is ``self``."""
        if self.flags is None:
            return self
        flags = mode_action_flags(self.scope, device_type, serial=serial, own_station=own_station)
        return self if flags == self.flags else replace(self, flags=flags)

    def decode_flags(self, raw: str | int) -> tuple[frozenset[str], int]:
        """A reported bitmask as the set of named flags that are on, plus the leftover
        bits no name covers (preserve those on every write). A flag of
        :data:`~..p2p.mode_actions.MODE_ACTION_INVERTED` is on while its bit is clear.

        ``raw`` reads as :func:`~..p2p.mode_actions.action_mask` (-119 is 137). Raises
        ``UnsupportedError`` for a setting that is not ``FLAGS`` and ``ValueError`` for a
        value that is no mask.
        """
        flags = self._flags()
        number = _bitmask(self.key, raw)
        names = frozenset(name for name in flags if mode_action_on(name, number))
        named = 0
        for bit in flags.values():
            named |= bit
        return names, number & ~named

    def with_flag(self, current: int, name: str, on: bool) -> int:
        """``current`` with the flag ``name`` turned on or off (its bit cleared to turn on
        a flag of :data:`~..p2p.mode_actions.MODE_ACTION_INVERTED`); every other bit is
        kept.

        Raises ``UnsupportedError`` for a setting that is not ``FLAGS`` or a flag name
        it does not name, and ``ValueError`` for a ``current`` that is no mask
        (:meth:`decode_flags`).
        """
        flags = self._flags()
        if name not in flags:
            known = f"known flags: {', '.join(flags)}" if flags else "no catalogued actions"
            raise UnsupportedError(f"{name!r} is not a flag of {self.key}; {known}")
        return mode_action_bits(name, _bitmask(self.key, current), on)

    def with_flags(self, current: int, changes: Mapping[str, bool]) -> int:
        """``current`` with every flag of ``changes`` turned on or off (:meth:`with_flag`),
        and, as the eufy app does, the flags
        :data:`~..p2p.mode_actions.MODE_ACTION_CLEARS` names for a flag turned off turned
        off too; every other bit is kept.

        Raises as :meth:`with_flag`, and ``ValueError`` when ``changes`` turns on a flag
        that a flag it turns off clears (a motion sensor set to ignore motion with its
        notification on).
        """
        mask = current
        for name, on in changes.items():
            mask = self.with_flag(mask, name, on)
        for name, on in changes.items():
            if on:
                continue
            for cleared in sorted(MODE_ACTION_CLEARS.get(name, frozenset())):
                if changes.get(cleared):
                    raise ValueError(
                        f"{self.key}: turning {name} off also turns {cleared} off; "
                        f"{cleared} cannot be turned on in the same write"
                    )
                if cleared in self._flags():
                    mask = self.with_flag(mask, cleared, False)
        return mask

    def _flags(self) -> Mapping[str, int]:
        if self.flags is None:
            raise UnsupportedError(f"setting {self.key!r} is a {self.kind}, not a bitmask of flags")
        return self.flags

    def decode(self, raw: str | int) -> int | str:
        """A reported value as an int; a value that is not an integer is returned unchanged."""
        try:
            return int(raw)
        except ValueError:
            return raw


#: The camera's view mode (``CMD_SET_VIDEO_AND_RECORD_TYPE``): 0 single view,
#: :data:`DUAL_VIEW` dual. Selects which view a per-view quality report applies to.
VIEW_MODE_PARAM: Final = 6243
DUAL_VIEW: Final = 12


def report_value(raw: str | None, view_mode: str | None = None) -> int | None:
    """A reported parameter value as an int: a decimal integer, or the current view's
    ``quality`` from a per-view base64 JSON report; None when it does not decode.

    A multi-view camera's quality parameters (a T8170's 2730) report base64 JSON with one
    quality per view, ``{"mode_0": {"quality": q}, "mode_1": {…}, "cur_mode": m}``; the
    value is the quality of the view ``view_mode`` (:data:`VIEW_MODE_PARAM`) selects, as
    the T8170's handler reads it.
    """
    if raw is None:
        return None
    try:
        return int(raw)
    except ValueError:
        pass
    try:
        text = raw.strip()
        report = parse_json(
            base64.b64decode(text + "=" * (-len(text) % 4), validate=True).decode("utf-8")
        )
    except (ValueError, binascii.Error):
        return None
    try:
        dual = view_mode is not None and int(view_mode) == DUAL_VIEW
    except ValueError:
        dual = False
    view = report.get("mode_1" if dual else "mode_0") if isinstance(report, dict) else None
    quality = view.get("quality") if isinstance(view, dict) else None
    if isinstance(quality, bool) or not isinstance(quality, int | str):
        return None
    try:
        return int(quality)
    except ValueError:
        return None


def _bitmask(key: str, raw: str | int) -> int:
    number = action_mask(raw)
    if number is None:
        raise ValueError(f"{raw!r} is not a bitmask for {key}")
    return number


_DELAY_DESCRIPTIONS: Final[Mapping[ModeTableField, str]] = MappingProxyType(
    {
        ModeTableField.ALARM_DELAY: "Alarm (entry) delay after this device triggers",
        ModeTableField.LEAVING_DELAY: "Leaving (exit) delay for this device after arming",
    }
)

_VIDEO_ACTIONS: Final = (
    "record",
    "camera_siren",
    "station_alarm",
    "notification",
    "report_monitor_center",
    "light_alarm",
)

MODE_ACTION_FLAGS: Final[Mapping[Scope, Mapping[str, int]]] = MappingProxyType(
    {
        # The app's per-mode actions of a camera: record, notification, its own siren, the
        # HomeBase alarm and the light; plus the monitoring-centre report every device gets.
        # No privacy or respond bit. The light depends on the camera's type and serial
        # (CAMERA_TYPE_ACTIONS, see mode_action_flags).
        Scope.CAMERA: MappingProxyType({name: ACTION_FLAGS[name] for name in _VIDEO_ACTIONS}),
        # A doorbell's: the camera's actions at most; which of them the app offers depends
        # on the doorbell's type (DOORBELL_TYPE_ACTIONS, see mode_action_flags).
        Scope.DOORBELL: MappingProxyType({name: ACTION_FLAGS[name] for name in _VIDEO_ACTIONS}),
        # The app's per-mode actions of a sensor: notification and the HomeBase alarm, plus
        # the monitoring-centre report; "respond" on a motion sensor only
        # (MOTION_SENSOR_DEVICE_TYPES, see mode_action_flags).
        Scope.SENSOR: MappingProxyType(
            {
                name: ACTION_FLAGS[name]
                for name in (
                    "station_alarm",
                    "notification",
                    "motion_sensor_respond",
                    "report_monitor_center",
                )
            }
        ),
    }
)
"""The named action bits per device scope; the other bits of a mask are kept on a write."""

MODE_ACTION_LABELS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "record": "Record video",
        "camera_siren": "Camera alarm",
        "station_alarm": "HomeBase alarm",
        "notification": "Notification",
        "privacy": "Privacy mode",
        "motion_sensor_respond": "React to motion",
        "report_monitor_center": "Monitoring center",
        "light_alarm": "Light alarm",
        "privacy_new": "Switch to privacy mode",
    }
)
"""The display title of every action flag (:data:`~..p2p.mode_actions.ACTION_FLAGS`), in
sentence case: the eufy app's title where it shows the action. A flag is on as the app's
checkbox is ticked (``motion_sensor_respond``: ticked while its bit is clear, see
:data:`~..p2p.mode_actions.MODE_ACTION_INVERTED`)."""


_SOUNDING_FLAGS: Final = frozenset({"camera_siren", "station_alarm", "light_alarm"})

MODE_ACTION_ALARM_AFFECTING: Final[frozenset[str]] = frozenset(
    {
        *_SOUNDING_FLAGS,
        *(f for f, cleared in MODE_ACTION_CLEARS.items() if cleared & _SOUNDING_FLAGS),
    }
)
"""The action flags whose change changes what sounds or flashes when the device
triggers: its own siren (``camera_siren``), the HomeBase alarm (``station_alarm``), the
light alarm (``light_alarm``), and ``motion_sensor_respond``, whose off also turns
``station_alarm`` off (:data:`~..p2p.mode_actions.MODE_ACTION_CLEARS`). Confirm a change
of one with the user first. The other flags (record, notification, privacy, the
monitoring-centre report) sound nothing."""


def mode_action_label(flag: str) -> str:
    """The display title of action ``flag``; ``UnsupportedError`` for an unknown flag."""
    try:
        return MODE_ACTION_LABELS[flag]
    except KeyError:
        raise UnsupportedError(
            f"unknown action flag {flag!r}; known: {', '.join(MODE_ACTION_LABELS)}"
        ) from None


#: The cloud device types of a motion sensor: the only sensors with the
#: ``motion_sensor_respond`` action.
MOTION_SENSOR_DEVICE_TYPES: Final = frozenset({10, 127})

_NO_FLAGS: Final[Mapping[str, int]] = MappingProxyType({})


def _row(scope: Scope, names: frozenset[str]) -> Mapping[str, int]:
    return MappingProxyType({n: b for n, b in MODE_ACTION_FLAGS[scope].items() if n in names})


_OTHER_SENSOR_FLAGS: Final = _row(
    Scope.SENSOR, frozenset(MODE_ACTION_FLAGS[Scope.SENSOR]) - {"motion_sensor_respond"}
)

_CAMERA_ACTIONS: Final = frozenset(_VIDEO_ACTIONS) - {"report_monitor_center"}

CAMERA_TYPE_ACTIONS: Final[Mapping[int, frozenset[str]]] = MappingProxyType(
    {
        **dict.fromkeys((1, 8, 9, 14, 15), _CAMERA_ACTIONS - {"light_alarm"}),
        **dict.fromkeys((19, 23, 24, 26, 49, 301, 302, 303, 311), _CAMERA_ACTIONS),
    }
)
"""Per cloud device type, the per-mode actions the eufy app offers a camera of that type
behind a station, besides the monitoring-centre report every device has (declared, eufy
app): the light alarm only for some of them. For a camera of another type the eufy app
decides the light alarm by the camera's serial (:func:`mode_action_flags`). A light alarm
bit reported for a camera without the flag is kept on every write."""

_CAMERA_TYPE_FLAGS: Final[Mapping[int, Mapping[str, int]]] = MappingProxyType(
    {
        device_type: _row(Scope.CAMERA, names | {"report_monitor_center"})
        for device_type, names in CAMERA_TYPE_ACTIONS.items()
    }
)

DOORBELL_TYPE_ACTIONS: Final[Mapping[int, frozenset[str]]] = MappingProxyType(
    {
        **dict.fromkeys((5, 93), frozenset({"record", "notification"})),
        **dict.fromkeys(
            (7, 16, 91, 94, 95, 96), frozenset({"record", "notification", "station_alarm"})
        ),
    }
)
"""Per cloud device type, the per-mode actions the eufy app offers a doorbell of that type
behind a station, besides the monitoring-centre report every device has (declared, eufy
app). A doorbell of another type has the whole doorbell row when its product has an alarm
of its own behind a station (a siren and light, :mod:`.device_alarm`), and otherwise, as
the eufy app reads and writes a device of a type it does not list,
:data:`DOORBELL_DEFAULT_ACTIONS`."""

DOORBELL_DEFAULT_ACTIONS: Final = frozenset({"notification", "station_alarm"})
"""The per-mode actions of a doorbell whose cloud type is unknown or in no list
(:data:`DOORBELL_TYPE_ACTIONS`, the device-alarm data), besides the monitoring-centre
report: the eufy app's default for any device it does not list (declared, eufy app)."""

_DOORBELL_TYPE_FLAGS: Final[Mapping[int, Mapping[str, int]]] = MappingProxyType(
    {
        device_type: _row(Scope.DOORBELL, names | {"report_monitor_center"})
        for device_type, names in DOORBELL_TYPE_ACTIONS.items()
    }
)

_DOORBELL_DEFAULT_FLAGS: Final = _row(
    Scope.DOORBELL, DOORBELL_DEFAULT_ACTIONS | {"report_monitor_center"}
)

_UNLIT_CAMERA_FLAGS: Final = _row(
    Scope.CAMERA, _CAMERA_ACTIONS - {"light_alarm"} | {"report_monitor_center"}
)

#: The eufy app's mode editor's sensor and doorbell rows, which come before its camera
#: rows and have no light alarm (declared, eufy app).
_SENSOR_DOORBELL_ROLES: Final = (
    "sensor_motion",
    "sensor_water_glass",
    "sensor_smoke",
    "sensor_entry",
    "sensor_panic_keyfob",
    "doorbell",
    "doorbell_battery",
    "doorbell_solo",
)

_MODE_EDITOR_SERIALS: Final = APP_MODE_EDITOR_SERIALS
_MODE_EDITOR_TYPES: Final = APP_MODE_EDITOR_TYPES
#: The serial prefixes the generated app data names (:data:`~.app_models.APP_MODELS`).
_APP_PREFIXES: Final = frozenset(row[0] for row in APP_MODELS)


def _fits(role: str, serial: str) -> bool:
    """Whether ``serial`` fits a clause of the mode editor's condition ``role``
    (:data:`~.app_models.APP_MODE_EDITOR_SERIALS`; a role without serials fits none)."""
    return any(
        serial.startswith(prefix)
        and len(serial) >= min_length
        and all(
            (len(serial) > index and serial[index] == char) is equal for index, char, equal in tests
        )
        for prefix, min_length, tests in _MODE_EDITOR_SERIALS.get(role, ())
    )


def _mode_editor_shows_light(device_type: int | None, serial: str) -> bool:
    """Whether the eufy app's per-station mode editor shows the light alarm on the row of
    a camera of cloud ``device_type`` (one :data:`CAMERA_TYPE_ACTIONS` does not list) and
    ``serial``: the editor's conditions in its order, the first that holds decides
    (declared, eufy app). A catalogued camera no condition names has none, as in the
    editor's last branch; a camera of a product the generated app data does not know (a
    newer product) keeps it, as without a serial."""
    serial = serial.strip().upper()
    if any(
        device_type in _MODE_EDITOR_TYPES.get(role, ()) or _fits(role, serial)
        for role in _SENSOR_DOORBELL_ROLES
    ):
        return False
    for group in ("indoor", "solo", "floodlight"):
        if _fits(group, serial):
            return _fits(f"{group}_light", serial)
    if _fits("delivery_box", serial):
        return False
    if serial[:5] not in _APP_PREFIXES:
        return True
    if not _fits("wall_light", serial) or _fits("wall_light_excluded", serial):
        return False
    return _fits("wall_light_light", serial)


def _alarm_behind_station(product_code: str) -> bool:
    """Whether the generated device-alarm table offers ``product_code`` an alarm of its
    own under a station's connect type (any but ``SINGLE``)."""
    groups = DEVICE_ALARMS.get(product_code.upper(), ())
    return any(kind != ConnectType.SINGLE for kinds, _ in groups for kind in kinds)


_DEVICE_ALARM_DOORBELL_TYPES: Final = frozenset(
    model.cloud_device_type
    for model in MODELS.values()
    if model.kind is DeviceKind.DOORBELL
    and model.cloud_device_type is not None
    and _alarm_behind_station(model.model)
)


_OWN_STATION_FLAGS: Final[Mapping[str, int]] = MappingProxyType(
    {name: ACTION_FLAGS[name] for name in OWN_STATION_ACTIONS}
)


def mode_action_flags(
    scope: Scope,
    device_type: int | None = None,
    *,
    serial: str | None = None,
    own_station: bool = False,
) -> Mapping[str, int]:
    """The named action bits of a device of ``scope`` with the cloud ``device_type`` and
    the serial ``serial``.

    Pass ``own_station=True`` for a device that is its own station (its serial is the
    station's: no HomeBase). A camera or doorbell then has ``record`` and
    ``notification`` only (:data:`~..p2p.mode_actions.OWN_STATION_ACTIONS`), whatever its
    type, and any other scope none. The rest describes a device paired to a station.

    :data:`MODE_ACTION_FLAGS` of the scope; for a camera of a type
    :data:`CAMERA_TYPE_ACTIONS` lists, those of its type; for another camera with a
    ``serial``, without ``light_alarm`` unless the eufy app's mode editor shows it for that
    serial (declared, eufy app; see :func:`_mode_editor_shows_light`); without a serial (or
    with an empty one) or with one of a product the generated app data does not know, every
    camera flag. For a sensor of a known type that is not a motion sensor's
    (:data:`MOTION_SENSOR_DEVICE_TYPES`), without ``motion_sensor_respond``. For a doorbell,
    those of its type (:data:`DOORBELL_TYPE_ACTIONS`), the whole row for a type whose
    catalogued doorbells have an alarm of their own, else (an unknown or unlisted type)
    :data:`DOORBELL_DEFAULT_ACTIONS`. Empty for a scope without per-mode actions.
    """
    if own_station:
        return _OWN_STATION_FLAGS if scope in (Scope.CAMERA, Scope.DOORBELL) else _NO_FLAGS
    if scope is Scope.DOORBELL:
        if device_type is not None and device_type in _DOORBELL_TYPE_FLAGS:
            return _DOORBELL_TYPE_FLAGS[device_type]
        if device_type in _DEVICE_ALARM_DOORBELL_TYPES:
            return MODE_ACTION_FLAGS[scope]
        return _DOORBELL_DEFAULT_FLAGS
    if scope is Scope.CAMERA:
        if device_type is not None and device_type in _CAMERA_TYPE_FLAGS:
            return _CAMERA_TYPE_FLAGS[device_type]
        if serial and serial.strip() and not _mode_editor_shows_light(device_type, serial):
            return _UNLIT_CAMERA_FLAGS
    known = device_type is not None
    if scope is Scope.SENSOR and known and device_type not in MOTION_SENSOR_DEVICE_TYPES:
        return _OTHER_SENSOR_FLAGS
    return MODE_ACTION_FLAGS.get(scope, _NO_FLAGS)


def _mode_suffix(mode: GuardMode) -> str:
    return mode.name.lower()


def _mode_title(mode: GuardMode) -> str:
    return mode.name.replace("_", " ").title()


def mode_action_key(mode: GuardMode, scope: Scope) -> str:
    """The key of a device's action bitmask for ``mode`` (``camera_action_away``).

    Raises ``UnsupportedError`` for a mode without an action table or a scope without
    named action bits (the station, a device of unknown kind).
    """
    if mode not in MODE_TABLE_MODES:
        raise UnsupportedError(f"guard mode {mode!r} has no per-device actions")
    if scope not in MODE_ACTION_FLAGS:
        raise UnsupportedError(f"a {scope} device has no catalogued per-mode actions")
    return f"{scope}_action_{_mode_suffix(mode)}"


def mode_delay_key(table_field: ModeTableField, mode: GuardMode) -> str:
    """The key of a per-mode delay (``alarm_delay_home``)."""
    if table_field is ModeTableField.ACTION or mode not in MODE_TABLE_MODES:
        raise UnsupportedError(f"no {table_field} delay for guard mode {mode!r}")
    return f"{table_field}_{_mode_suffix(mode)}"


MODE_TABLE_SETTINGS: Final[tuple[SettingDef, ...]] = (
    *(
        SettingDef(
            key=mode_delay_key(table_field, mode),
            command_id=FIELD_PARAMS[table_field][mode],
            scope=Scope.SUB_DEVICE,
            name=f"{table_field.replace('_', ' ').capitalize()} ({_mode_title(mode)})",
            description=(
                f"{_DELAY_DESCRIPTIONS[table_field]}, {_mode_title(mode)} mode: one value per "
                "mode, so a non-zero write also moves every device whose delay is on"
            ),
            unit=SettingUnit.SECONDS,
            value_range=(MODE_DELAY_CHOICES[0], MODE_DELAY_CHOICES[-1]),
            values=MODE_DELAY_CHOICES,
        )
        for table_field in _DELAY_DESCRIPTIONS
        for mode in sorted(MODE_TABLE_MODES, key=FIELD_PARAMS[table_field].__getitem__)
    ),
    *(
        SettingDef(
            key=mode_action_key(mode, scope),
            command_id=FIELD_PARAMS[ModeTableField.ACTION][mode],
            scope=scope,
            name=f"{scope.capitalize()} actions ({_mode_title(mode)})",
            description=(
                f"What this {scope} does when it triggers in {_mode_title(mode)} mode, a "
                "bitmask; bits outside the named flags are kept"
            ),
            flags=flags,
        )
        for scope, flags in MODE_ACTION_FLAGS.items()
        for mode in MODE_TABLE_MODES
    ),
)
"""The per-mode delays and action masks: one value per guard mode in the station's
mode table, carried by every paired camera, doorbell or sensor."""

_BY_KEY: Final[Mapping[str, SettingDef]] = MappingProxyType(
    {spec.key: spec for spec in MODE_TABLE_SETTINGS}
)


def mode_table_setting(key: str) -> SettingDef:
    """The mode-table setting ``key``; ``UnsupportedError`` lists the known keys."""
    try:
        return _BY_KEY[key]
    except KeyError:
        raise UnsupportedError(
            f"unknown mode-table setting {key!r}; known: {', '.join(sorted(_BY_KEY))}"
        ) from None
