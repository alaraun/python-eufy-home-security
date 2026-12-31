"""Per-model device settings from the bundled model files (``data/models/<PN>.json``).

A :class:`Setting` is one thing-description property of a model, keyed by the vendor
identifier, with its domain, labels and the write and read codecs of the vendor handler.
:meth:`Setting.encode` renders the write codec for a value into a :class:`WireCommand`;
:meth:`Setting.decode` turns a station parameter value back into the public value. The
file format and the placeholder forms are in docs/reference/models-schema.md.

:func:`settings_of` and the other readers of a model's file read package data on the first
call for a product code and memoise the result: call them off the event loop
(``asyncio.to_thread``) the first time. :func:`load_device_data` loads everything the
event-loop paths read for a device list: the client runs it in a worker thread at discovery
and at every refresh of the list, a station in :meth:`~..station.Station.async_load_settings`.
After that, a listed device's paths read no disk on the loop, for its product code and for
the code its serial alone names; any other code is a first read.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import copy
import functools
import importlib.resources
import json
import logging
import math
import operator
import re
import reprlib
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from importlib.resources.abc import Traversable
from types import MappingProxyType
from typing import Any, Final, cast

from .._logging import redact_serial
from ..exceptions import ModelDataError, UnsupportedError
from ..models import PARAM_BATTERY, PARAM_LOCK_BATTERY, PARAM_POWER_SOURCE
from ..p2p._json import json_int, parse_json
from ..p2p.mode_actions import ACTION_FLAGS
from .app_models import APP_PERIOD_PING
from .battery_voltage import battery_voltage_scale
from .conditions import Groups, groups_of
from .labels import setting_name
from .radar_zones import ANGLES, DISTANCES, MODES, parse_zone, zone_distance, zone_mode
from .recipes import ConnectType
from .sections import (
    MODES_SECTION,
    OTHER_SECTION,
    SETTING_SECTIONS,
    SettingSection,
    setting_section,
)
from .settings import (
    DUAL_VIEW,
    MODE_TABLE_SETTINGS,
    Scope,
    SettingDef,
    SettingUnit,
)
from .split_params import SplitPart, split_part
from .timezones import TIMEZONE_DOMAIN, decode_zone, encode_zone, time_zones, zone_ids
from .types import (
    BATTERY_CAMERA_CATEGORY,
    SMART_LOCK_CATEGORY,
    DeviceKind,
    connects_on_demand,
    model_for_serial,
    serial_product_code,
)

__all__ = [
    "BINARY_MEANINGS",
    "CHIME_SETTING",
    "DEFAULT_BATTERY_READS",
    "IDENTIFIER",
    "LOCK_BATTERY_READ",
    "OBJECT_SLOT",
    "PARENTLESS_ONLY",
    "BatteryRead",
    "JsonObject",
    "MissingMemberError",
    "SdStatusGroups",
    "SdStatusSource",
    "Setting",
    "SettingControl",
    "SettingKind",
    "SettingMeaning",
    "SettingRole",
    "SettingShown",
    "Value",
    "WireCommand",
    "WriteContext",
    "WritePath",
    "battery_level",
    "battery_reads",
    "body_with_account",
    "bundled_codes",
    "bundled_td_version",
    "canonical_code",
    "declares_battery",
    "declares_motion_test",
    "decode_object",
    "derived_form",
    "has_battery_level",
    "json_frame_text",
    "keepalive_window",
    "load_device_data",
    "members_read",
    "mode_table_settings",
    "object_slot",
    "product_code_of",
    "reached_on_demand",
    "sd_status_groups",
    "settings_of",
    "sort_settings",
    "typed_write",
    "unit_meaning",
]

type JsonObject = dict[str, Any]
"""A JSON object: an ``OBJECT`` setting's value."""
type Value = bool | int | float | str | JsonObject
type Recipe = Mapping[str, Any]

SCHEMA_VERSION: Final = 3
_LOGGER = logging.getLogger(__name__)

_DATA_PACKAGE: Final = "eufy_home_security.devices.data.models"
_INDEX: Final = "INDEX.json"  # the generator's list of the bundled codes
IDENTIFIER: Final = re.compile(r"[a-z0-9_]+")
"""A setting key: a vendor identifier this library lists."""
PARENTLESS_ONLY: Final = frozenset(
    {
        "timezone_set",
        "time_format_set",
        "switching_notification",
        "hb_connect_nas_switch",
        "hb_connect_nas_storage_type",
    }
)
"""Setting keys the eufy app offers only for a device without a parent station.

The app's settings screens gate each on the device having no parent: the time settings
(time zone, time format), the switching-notification block, and the edge connection that
leads to the NAS settings (with a parent that cell shows the parent's name and opens
nothing). A device paired to a station reports none of them.
"""
BATTERY_PROPERTY: Final = "battery_value"
"""The thing-description property of a model with a battery level.

The eufy app shows a device's battery level (and a camera's charging state) only when
its thing description has this property, for every kind: a mains-powered camera or a
wired doorbell, whose block reports a charging field too, gets a power-source icon
instead, and a siren, sensor, keypad or station without it shows at most its
low-battery flag. See :meth:`~..station.Station.has_battery` and :func:`battery_level`.
"""
BATTERY_DEVICE_FLAG: Final = "device_is_battery_device"
"""The setting whose declared default marks a model as a battery device **[declared]**: a
constant of the model's settings, read from no device. See :func:`reached_on_demand`.
"""
BATTERY_KINDS: Final = frozenset({DeviceKind.CAMERA, DeviceKind.DOORBELL, DeviceKind.LOCK})
"""The device kinds :func:`reached_on_demand` reads the battery-device flag of. Others that
declare it: a HomeBase with a backup battery, held for the devices paired to it; a sensor,
which reports through its station; the smart safes, on the eufy app's list.
"""
_BATTERY_PARAMS: Final = frozenset({PARAM_BATTERY, PARAM_POWER_SOURCE})
"""The parameters the cloud lists for a battery camera that is its own station. A mains one
can list the battery level alone; one paired to a HomeBase can list both."""
_PRODUCT_CODE: Final = re.compile(r"[A-Za-z0-9]{1,32}")
_SN_SLOTS: Final = frozenset({"$device_sn", "$station_sn"})
_PARAM_SLOT: Final = re.compile(r"\$param:(\d+):(int|str)")
OBJECT_SLOT: Final = re.compile(r"\$v((?:\.[A-Za-z0-9_]+)*):(json|b64json|str|flag|int)")
"""A template leaf of an ``OBJECT`` value: the value (or a member, ``$v.<member>:...``) as a
JSON object (``json``), as base64 of its compact JSON text (``b64json``), a scalar member
as text (``str``) or as a switch, 1 or 0 (``flag``)."""
ACCOUNT_SLOT: Final = "$account_id"
"""A template leaf the session fills with the owner's account id when it sends the frame."""
#: The write form of a radar zone distance: the stored zone with the value set (.radar_zones).
ZONE_FORM: Final = "$zone"
#: The write form of one part of a parameter that holds two settings: the stored number with
#: that part set (.split_params).
SPLIT_FORM: Final = "$split"
_BASE64_TEXT: Final = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_WHOLE_TEXT: Final = re.compile(r"-?[0-9]+")
"""A whole number's text: ASCII digits, maybe after a minus."""
_OBJECT_BODY: Final = "$v:json"
_OBJECT_DEPTH: Final = 32
_CUR_MODE: Final = "cur_mode"
_SECTION_ORDER: Final = MappingProxyType({s.id: s.order for s in SETTING_SECTIONS})
_SUB_1350: Final = 1350
_RECIPE_1700: Final = 1700


class SettingKind(StrEnum):
    """The value domain of a setting."""

    BOOL = "bool"
    ENUM = "enum"
    RANGE = "range"
    STRING = "string"
    OTHER = "other"
    FLAGS = "flags"
    """An int bitmask with named members (:attr:`Setting.flags`); several may be on."""
    OBJECT = "object"
    """A JSON object (:data:`JsonObject`), as the device stores it; written whole."""


class SettingControl(StrEnum):
    """The control a UI offers for a writable setting, decided by the generator."""

    SWITCH = "switch"
    """On/off (a ``BOOL``)."""
    SELECT = "select"
    """One of a few named choices (an ``ENUM``)."""
    SLIDER = "slider"
    """A ``RANGE`` of at most :data:`SLIDER_MAX_STEPS` steps."""
    BOX = "box"
    """A ``RANGE`` entered as a number: a duration, or too many steps for a slider."""
    TOGGLES = "toggles"
    """One on/off per member of a ``FLAGS`` mask."""
    TEXT = "text"
    """Free text (a ``STRING``)."""
    OBJECT = "object"
    """A whole JSON object (an ``OBJECT``): read it, change members, write it back."""


class SettingRole(StrEnum):
    """What a setting is to the user, from where the eufy app shows it."""

    SETTING = "setting"
    """A control: the library writes it through a ``control``, or the app offers it as one
    (``writable`` then says whether the library can write it)."""
    STATUS = "status"
    """A state the app shows and offers no control for: on the device card or home page
    (an entry sensor's door state, tamper, low battery) or as a row of a settings page.
    Read-only, or ``writable`` without a ``control`` (a write no app control offers)."""
    DIAGNOSTIC = "diagnostic"
    """A value the app shows nowhere and offers no control for (capability data,
    configuration JSON), or one the library already reports as a device state field
    (battery, online, counters)."""


class SettingShown(StrEnum):
    """Where the eufy app shows a setting, whatever its :class:`SettingRole`."""

    CARD = "card"
    """On the device card or the home page (an entry sensor's door state, a camera's
    battery), read there by the app."""
    PAGE = "page"
    """Only on a settings page: a page reads it or the app's layout places it there."""


class SettingMeaning(StrEnum):
    """What a setting's value stands for, so a consumer can type it without key names.

    Value meanings come from the unit (:func:`unit_meaning`: a duration, a percentage) or
    from the eufy app's own reading of the property (a temperature, a timestamp, a time of
    day). Binary meanings are the statuses the app's device card shows for a security
    sensor (declared, eufy app): ``True`` is the state the name gives (open, tampered,
    low battery, water, cold, ringing, smoke, fault, silenced, end of life). ``TESTING`` is
    the library's reading of a smoke sensor's two test members, which no card shows. A
    ``BOOL`` status carries one as :attr:`Setting.meaning`, a member of a ``FLAGS`` status
    in :attr:`Setting.flag_meanings`. None on a setting: no meaning the app gives.
    """

    DURATION = "duration"
    """A length of time in :attr:`Setting.unit`."""
    PERCENT = "percent"
    """A percentage (``unit`` ``%``)."""
    TEMPERATURE = "temperature"
    """A temperature in a scale (Celsius or Fahrenheit) the model's data does not give:
    ``unit`` stays None."""
    TIMESTAMP = "timestamp"
    """A point in time as integer milliseconds since the Unix epoch (UTC), as the device
    reports it (a ``STRING`` setting holds the digits); 0 or empty: none recorded."""
    TIME_OF_DAY = "time_of_day"
    """A local time of day as ``HH:MM`` text."""
    OPENING = "opening"
    """A door or window contact: ``True`` is open."""
    TAMPER = "tamper"
    """``True``: the device was taken off its mount or opened."""
    LOW_BATTERY = "low_battery"
    """``True``: the battery is low."""
    MOISTURE = "moisture"
    """``True``: water is detected."""
    COLD = "cold"
    """``True``: the temperature is below the device's low-temperature threshold."""
    SIREN_RINGING = "siren_ringing"
    """``True``: the siren is sounding."""
    SMOKE = "smoke"
    """``True``: smoke is detected."""
    PROBLEM = "problem"
    """``True``: the device reports a fault."""
    MUTED = "muted"
    """``True``: the device's alarm is silenced."""
    END_OF_LIFE = "end_of_life"
    """``True``: the device has reached the end of its service life."""
    TESTING = "testing"
    """``True``: a test is running (from the device's button or from the app); the
    library's reading of the member names, not a state the app's card shows."""


BINARY_MEANINGS: Final = frozenset(
    {
        SettingMeaning.OPENING,
        SettingMeaning.TAMPER,
        SettingMeaning.LOW_BATTERY,
        SettingMeaning.MOISTURE,
        SettingMeaning.COLD,
        SettingMeaning.SIREN_RINGING,
        SettingMeaning.SMOKE,
        SettingMeaning.PROBLEM,
        SettingMeaning.MUTED,
        SettingMeaning.END_OF_LIFE,
        SettingMeaning.TESTING,
    }
)
"""The meanings of a ``BOOL`` status or a ``FLAGS`` member: ``True`` is the named state."""

_UNIT_MEANINGS: Final[Mapping[SettingUnit, SettingMeaning]] = MappingProxyType(
    {
        SettingUnit.SECONDS: SettingMeaning.DURATION,
        SettingUnit.MILLISECONDS: SettingMeaning.DURATION,
        SettingUnit.DAYS: SettingMeaning.DURATION,
        SettingUnit.PERCENT: SettingMeaning.PERCENT,
    }
)


def unit_meaning(unit: SettingUnit | None) -> SettingMeaning | None:
    """The meaning a unit gives a value (a time unit: a duration), or None."""
    return None if unit is None else _UNIT_MEANINGS.get(unit)


#: The controls each kind may carry (a ``STRING`` with a :attr:`Setting.domain` is a select).
CONTROLS_BY_KIND: Final[Mapping[SettingKind, frozenset[SettingControl]]] = MappingProxyType(
    {
        SettingKind.BOOL: frozenset({SettingControl.SWITCH}),
        SettingKind.ENUM: frozenset({SettingControl.SELECT}),
        SettingKind.RANGE: frozenset({SettingControl.SLIDER, SettingControl.BOX}),
        SettingKind.FLAGS: frozenset({SettingControl.TOGGLES}),
        SettingKind.STRING: frozenset({SettingControl.TEXT, SettingControl.SELECT}),
        SettingKind.OTHER: frozenset(),
        SettingKind.OBJECT: frozenset({SettingControl.OBJECT}),
    }
)
SLIDER_MAX_STEPS: Final = 200


class WritePath(StrEnum):
    """How a rendered write reaches the device: the frame form the eufy app's send handler
    gives the command (docs/protocol/commands.md § Frame forms)."""

    ECB = "ecb"  # legacy AES-ECB scalar frame (frame type = cmd, body = [channel] value)
    SUB_1350 = "1350"  # GCM command 1350 carrying ``subCmd``
    RECIPE_1700 = "1700"  # handler recipe 1700 carrying ``subCmd``
    STRING = "string"  # string frame (frame type = cmd, body = number, channel, text, account)
    JSON_FRAME = "json"  # JSON-text frame (frame type = cmd, body = the params as JSON)


@dataclass(frozen=True, slots=True)
class WriteContext:
    """The device a write is rendered for: standalone or station child, its channel,
    serials, and its current parameters (``params``, id -> value) for ``$param`` leaves."""

    standalone: bool
    channel: int
    device_sn: str
    station_sn: str
    params: Mapping[int, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True, kw_only=True)
class WireCommand:
    """A rendered write.

    ``cmd`` is the id the session sends (``subCmd`` for 1350/1700). ``params`` is the
    rendered body object (None when the body is not an object); a ``JSON_FRAME`` or
    ``SUB_1350`` body's ``account_members`` hold :data:`ACCOUNT_SLOT` until
    :func:`body_with_account` fills them.
    ``value`` is the ECB scalar. ``text`` and ``number`` are a ``STRING`` write's text and
    first word. ``updates`` are the ``(param id, value)`` pairs the app writes to its
    parameter cache after a successful send.
    """

    path: WritePath
    cmd: int
    params: Mapping[str, Any] | None
    value: int | None
    updates: tuple[tuple[int, str], ...]
    text: str | None = None
    number: int = 0
    account_members: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True, kw_only=True)
class VariantRule:
    """A thing-description property the app may read in a primary setting's place:
    ``identifier`` (``<primary>__v<n>``), the setting that stands for it (``key``: the
    variant, the primary itself when the two are the same, None when the model's file
    has none) and its read conditions."""

    identifier: str
    key: str | None
    read_conditions: Groups


@dataclass(frozen=True, slots=True, kw_only=True)
class Setting:
    """One setting of a model: domain, labels, layout and the handler's codecs.

    Values are thing-description values: int for enum and range, bool for bool, str for
    string (a few enums have str values). An ``OBJECT`` setting's value is the JSON object
    the device stores (:data:`JsonObject`): :meth:`decode` reads it from the parameter
    (base64 of its JSON text, or the text), :meth:`validate` takes an object or its JSON
    text, and a write sends the whole object (``control`` ``OBJECT``), so change members of
    a fresh read and write that back. A ``RANGE`` with ``values`` takes only those
    (a per-mode delay: the app's choices, ``MODE_DELAY_CHOICES``). ``writable`` is False for read-only settings
    and for writes the library does not send; ``note`` then names why.

    ``control`` is the control a UI offers (None when not writable). A ``FLAGS``
    setting's value is the whole mask; ``flags`` maps each member to its bit (one or
    more bits) and ``labels`` titles the members. A ``BOOL`` with ``bit`` is one bit of a
    parameter other settings share: it reads ``raw & bit`` and is written by
    :meth:`mask_with` on the current mask, never blind (:meth:`encode` refuses).

    ``name`` is the eufy app's title for the setting where the app has one, else a title
    made from the key. ``variant_of`` is the key of the setting the app uses in this
    one's place on the same model (``record_resolution`` for ``record_resolution__v1``),
    or None: a variant reads the same parameter in another form or applies only under
    conditions the library does not evaluate. Offer a variant disabled by default.
    ``advanced`` marks a setting the eufy app puts behind a warning (``note`` gives it):
    offer it hidden by default.

    ``section`` is the id of the UI section the setting belongs to (an entry of
    :data:`~.sections.SETTING_SECTIONS`, :attr:`section_info`); a variant has its
    primary's. ``page`` is the eufy app screen the setting is on, ``group`` and ``order``
    its block and position there, where the app's layout names them.

    ``role`` says what the setting is to the user (:class:`SettingRole`): a control, a
    status the app shows, or a diagnostic value. A setting listed from a thing description
    alone (no bundled file) is a diagnostic. ``shown`` says where the app shows it
    (:class:`SettingShown`: device card or settings page), or None where it shows it
    nowhere. ``structured`` marks a value that is a JSON structure (an object or array,
    or its text, as the device reports it): never an entity's state.

    ``domain`` names a library table a ``STRING`` setting's values come from
    (:data:`~.timezones.TIMEZONE_DOMAIN`: the app's device time zones). Such a setting is
    a ``SELECT``: ``values`` are the table's ids, a write takes an id and sends the
    device form, and a read gives the id back (None when the device holds a value the
    table does not place).

    ``unit`` is the unit the eufy app's settings screen shows for the value, else the
    thing description's. ``meaning`` says what the value stands for
    (:class:`SettingMeaning`): from the model's data where the app gives the property one
    (a sensor status, a timestamp, a temperature), else from ``unit``; None for none.
    ``flag_meanings`` gives a ``FLAGS`` status's members a binary meaning: the state the
    app's device card shows for the member (a smoke sensor's ``alarm`` and ``highAlarm``:
    smoke), or the library's reading of its name (its test members: testing);
    :meth:`meaning_on` answers one meaning for a reported mask.
    """

    key: str
    product_code: str
    name: str
    kind: SettingKind
    values: tuple[Value, ...] = ()
    minimum: int | float | None = None
    maximum: int | float | None = None
    step: int | float | None = None
    unit: SettingUnit | None = None
    default: Value | None = None
    labels: Mapping[Value, str] = field(default_factory=lambda: MappingProxyType({}))
    writable: bool = False
    readable: bool = False
    group: str | None = None
    order: int | None = None
    page: str | None = None
    section: str = OTHER_SECTION
    role: SettingRole = SettingRole.SETTING
    shown: SettingShown | None = None
    structured: bool = False
    applies_when: tuple[str, Value] | None = None
    note: str | None = None
    variant_of: str | None = None
    advanced: bool = False
    control: SettingControl | None = None
    flags: Mapping[str, int] = field(default_factory=lambda: MappingProxyType({}))
    bit: int | None = None
    domain: str | None = None
    meaning: SettingMeaning | None = None
    flag_meanings: Mapping[str, SettingMeaning] = field(
        default_factory=lambda: MappingProxyType({})
    )
    _write: Recipe | None = field(default=None, repr=False)
    _write_table: Mapping[str, Recipe] | None = field(default=None, repr=False)
    _read_param: int | None = field(default=None, repr=False)
    _read_map: Mapping[str, Value] | None = field(default=None, repr=False)
    _read_fallback: Value | None = field(default=None, repr=False)
    _read_view: tuple[int | str | None, Mapping[str, Value]] | None = field(
        default=None, repr=False
    )
    """A per-view read: which view the report's quality comes from, and quality -> value."""
    _read_span: tuple[str, str, Mapping[str, Value]] | None = field(default=None, repr=False)
    """A timed value stored as end and start epochs: ``(end member, start member, duration
    in seconds -> value)``."""
    _read_members: Mapping[str, tuple[int, str | None]] | None = field(default=None, repr=False)
    """An object read from several parameters: member -> (parameter, its JSON member, or
    None for the parameter itself read as a switch)."""
    _read_member: str | None = field(default=None, repr=False)
    """The member read from a parameter that holds a JSON object (a plain value is read
    as it is)."""
    _read_zone: bool = field(default=False, repr=False)
    _zone_angle: int | None = field(default=None, repr=False)
    """A radar zone read (``read.zone``): the distance of this angle (1-8), or for None the
    Standard distance (:mod:`.radar_zones`)."""
    _zone_mode: bool = field(default=False, repr=False)
    """A radar zone read of the zone's mode instead (:func:`.radar_zones.zone_mode`)."""
    _split: SplitPart | None = field(default=None, repr=False)
    """The part of its parameter's number this setting is (``read.split``): the read map
    takes the part, and a write keeps the other one (:mod:`.split_params`)."""
    _stored_params: frozenset[int] = field(default=frozenset(), repr=False)
    _no_default: bool = field(default=False, repr=False)
    """A status only the device reports: unreported, it reads None, never ``default``."""
    _write_params: frozenset[int] = field(default=frozenset(), repr=False)
    _mode_table: SettingDef | None = field(default=None, repr=False)
    """The hand-written mode-table entry a mode-table setting is written through."""
    _variants: tuple[VariantRule, ...] = field(default=(), repr=False)
    """On a group's primary: the ``__v`` properties the app may read in its place."""
    _owner_members: frozenset[str] = field(default=frozenset(), repr=False)
    """Body members the write fills with the owner's id: an ``OBJECT`` read leaves them out."""

    @property
    def section_info(self) -> SettingSection:
        """The catalogue entry of :attr:`section`: its heading and display order."""
        return setting_section(self.section)

    @property
    def alarm_affecting(self) -> bool:
        """Whether a write changes how or whether the alarm sounds: a setting of an
        alarm-affecting section (:attr:`.sections.SettingSection.alarm_affecting`: the
        siren, alarm tone and volume, prompts, anti-theft, SOS and panic, the guard
        mode, schedule, keypad, and the per-mode delays and actions). Confirm such a
        write with the user first."""
        return self.section_info.alarm_affecting

    @property
    def read_param(self) -> int | None:
        """The parameter id that reports this setting's value; None when not readable."""
        return self._read_param

    @property
    def write_params(self) -> frozenset[int]:
        """The device parameters a write takes values from (``$param`` leaves): pass
        their current values in :attr:`WriteContext.params`."""
        return self._write_params

    @property
    def stored_params(self) -> frozenset[int]:
        """The device parameters a write merges into when they are reported (a ``$zone``
        write's stored radar zone, a ``$split`` write's number that holds another setting
        too): pass their current values in :attr:`WriteContext.params` where the device
        reports them; one it does not report stands for its default, as in the eufy app."""
        return self._stored_params

    def validate(self, value: object) -> Value:
        """``value`` as the setting's public value; raises ValueError outside the domain."""
        match self.kind:
            case SettingKind.BOOL:
                return _as_bool(value)
            case SettingKind.ENUM:
                return self._enum_value(value)
            case SettingKind.RANGE:
                return self._range_value(value)
            case SettingKind.FLAGS:
                mask = _mask(value) if not isinstance(value, bool) else None
                if mask is None:
                    raise ValueError(f"{self.key}: expected a non-negative int mask, got {value!r}")
                return mask
            case SettingKind.OBJECT:
                return _object_value(self.key, value)
            case SettingKind.STRING:
                if not isinstance(value, str):
                    raise ValueError(f"{self.key}: expected a string, got {value!r}")
                if self.domain is not None and value not in self.values:
                    raise ValueError(f"{self.key}: {value!r} is not one of its {self.domain} ids")
                return value
            case _:
                if not isinstance(value, bool | int | float | str):
                    raise ValueError(f"{self.key}: expected a scalar, got {value!r}")
                return value

    def label(self, value: Value) -> str | None:
        """The display title of an enum value, or None."""
        for known, title in self.labels.items():
            if _same(known, value):
                return title
        return None

    def decode(
        self, raw: str | None, block: Mapping[int, str | None] | None = None
    ) -> Value | None:
        """The public value of parameter value ``raw``; None when unreadable or unknown.

        ``block`` is the device's other parameters: a per-view read takes the view mode
        from it.
        """
        if raw is None or self._read_param is None:
            return None
        if self._read_members is not None:
            return members_read(self._read_members, {**(block or {}), self._read_param: raw})
        if self._zone_mode:
            return zone_mode(raw)
        if self._read_zone:
            distance = zone_distance(raw, self._zone_angle)
            return distance if self._in_values(distance) else None
        value = self._decode(raw) if self._read_member is None else self._member_value(raw)
        if value is None and self._read_span is not None:
            value = self._span_value(raw, *self._read_span)
        if value is None and self._read_view is not None:
            by, qualities = self._read_view
            quality = _view_quality(raw, by, block or {})
            mapped = None if quality is None else qualities.get(quality)
            if mapped is not None and (
                self.kind is not SettingKind.ENUM or self._in_values(mapped)
            ):
                return mapped
        return self._read_fallback if value is None else value

    def _member_value(self, raw: str) -> Value | None:
        """The value of :attr:`_read_member` of a stored JSON object (base64 of its text,
        or the text), read as the parameter's value is; a value that is no object is read
        as it is. None for an object without the member or one that is no scalar."""
        stored = decode_object(raw)
        if stored is None:
            return self._decode(raw)
        part = stored.get(cast(str, self._read_member))
        if part is None or not isinstance(part, bool | int | float | str):
            return None
        return self._decode(part if isinstance(part, str) else _compact_json(part))

    def _span_value(
        self, raw: str, end: str, start: str, by_duration: Mapping[str, Value]
    ) -> Value | None:
        """The value whose duration is the stored object's ``end - start`` (both ints)."""
        stored = decode_object(raw)
        if stored is None:
            return None
        to, since = stored.get(end), stored.get(start)
        if any(isinstance(x, bool) or not isinstance(x, int) for x in (to, since)):
            return None
        value = by_duration.get(str(cast(int, to) - cast(int, since)))
        return value if value is not None and self._in_values(value) else None

    def _decode(self, raw: str) -> Value | None:
        if self.domain is not None:
            return _domain_decode(self.domain, raw)
        if self.kind is SettingKind.OBJECT:
            stored = decode_object(raw)
            if stored is None or not self._owner_members:
                return stored
            return {k: v for k, v in stored.items() if k not in self._owner_members}
        if self.bit is not None or self.kind is SettingKind.FLAGS:
            mask = _mask(raw)
            if mask is None:
                return None
            return bool(mask & self.bit) if self.bit is not None else mask
        if self._read_map is not None:
            if self._split is not None and raw:
                part = self._split.own(raw)
                if part is None:
                    return None
                raw = str(part)
            mapped = self._read_map.get(raw)
            if mapped is None or (self.kind is SettingKind.ENUM and not self._in_values(mapped)):
                return None
            return mapped
        match self.kind:
            case SettingKind.BOOL:
                try:
                    return _as_bool(raw)
                except ValueError:
                    return None
            case SettingKind.ENUM:
                for candidate in (_number(raw), raw):
                    if candidate is not None and self._in_values(candidate):
                        return self._known(candidate)
                return None
            case SettingKind.RANGE:
                return _number(raw)
            case _:
                return raw

    def encode(self, value: object, ctx: WriteContext) -> WireCommand:
        """The wire command that writes ``value`` to the device ``ctx`` describes.

        Raises UnsupportedError when the setting is not writable and ValueError for a
        value outside the domain or one the codec has no rendering for.
        """
        if not self.writable:
            raise UnsupportedError(f"{self.key} is not writable: {self.note or 'read-only'}")
        if self.bit is not None:
            raise ValueError(f"{self.key} shares its parameter: write the current mask (mask_with)")
        public = self.validate(value)
        return self._encode_value(public, ctx)

    def encode_mask(self, mask: int, ctx: WriteContext) -> WireCommand:
        """The wire command that writes the whole shared ``mask`` of a ``bit`` setting
        (the result of :meth:`mask_with` on a fresh read)."""
        if not self.writable:
            raise UnsupportedError(f"{self.key} is not writable: {self.note or 'read-only'}")
        if self.bit is None or _mask(mask) is None:
            raise ValueError(f"{self.key}: not a bit setting, or {mask!r} is not a mask")
        return self._encode_value(int(mask), ctx)

    def mask_with(self, current: int, on: bool) -> int:
        """``current`` with this setting's bit set or cleared; every other bit kept."""
        if self.bit is None or _mask(current) is None:
            raise ValueError(f"{self.key}: not a bit setting, or {current!r} is not a mask")
        return (current | self.bit) if on else (current & ~self.bit)

    def decode_flags(self, raw: object) -> tuple[frozenset[str], int]:
        """The members of a ``FLAGS`` mask that are on (all of a member's bits set) and
        the bits no member names; ValueError for a value that is not a mask."""
        mask = _mask(raw)
        if self.kind is not SettingKind.FLAGS or mask is None:
            raise ValueError(f"{self.key}: {raw!r} is not a flags mask")
        on = frozenset(k for k, bits in self.flags.items() if mask & bits == bits)
        named = 0
        for bits in self.flags.values():
            named |= bits
        return on, mask & ~named

    def with_flag(self, current: int, flag: str, *, on: bool) -> int:
        """``current`` with member ``flag``'s bits set or cleared; every other bit kept."""
        if self.kind is not SettingKind.FLAGS or flag not in self.flags:
            raise ValueError(f"{self.key}: unknown flag {flag!r}; known: {sorted(self.flags)}")
        mask = _mask(current)
        if mask is None:
            raise ValueError(f"{self.key}: {current!r} is not a mask")
        bits = self.flags[flag]
        return (mask | bits) if on else (mask & ~bits)

    def flag_values(self, value: object) -> dict[str, bool] | None:
        """Each member of a ``FLAGS`` mask on (all its bits set) or off; ``value`` is the
        mask or its parameter text. None when it is no mask (unreported, malformed): text
        other than ASCII decimal digits (``""``, ``"-1"``, ``"0x81"``, ``"1e3"``) reads
        unknown, where the eufy app's card reads it as a number."""
        mask = _mask(value)
        if self.kind is not SettingKind.FLAGS or mask is None:
            return None
        return {k: mask & bits == bits for k, bits in self.flags.items()}

    def meaning_on(self, value: object, meaning: SettingMeaning | str) -> bool | None:
        """Whether any member :attr:`flag_meanings` gives ``meaning`` (a
        :class:`SettingMeaning` or its value) is on in ``value``, the mask or its parameter
        text; None when it is no mask, as :meth:`flag_values` reads it (unreported,
        malformed). ValueError for an unknown meaning or one no member carries."""
        meaning = SettingMeaning(meaning)
        members = [k for k, m in self.flag_meanings.items() if m == meaning]
        if not members:
            raise ValueError(f"{self.key}: no flags member means {meaning.value!r}")
        on = self.flag_values(value)
        return None if on is None else any(on[k] for k in members)

    def flag_label(self, flag: str) -> str:
        """The app's title of a ``FLAGS`` member, else the member key."""
        for known, title in self.labels.items():
            if str(known) == flag:
                return title
        return flag

    def _encode_value(self, public: Value, ctx: WriteContext) -> WireCommand:
        if self.domain is not None:
            return self._encode_domain(str(public), ctx)
        template = self._template(public)
        recipe = _render(
            template,
            public,
            channel=ctx.channel,
            device_sn=ctx.device_sn,
            station_sn=ctx.station_sn,
            params=ctx.params,
        )
        return _classify(template, recipe)

    def _encode_domain(self, public: str, ctx: WriteContext) -> WireCommand:
        """A domain setting's write: the device form of ``public`` as a string frame of
        the handler's command, with the handler's parameter-cache updates."""
        device = _domain_encode(cast(str, self.domain), public)
        template = self._template(device)
        recipe = _render(
            template,
            device,
            channel=ctx.channel,
            device_sn=ctx.device_sn,
            station_sn=ctx.station_sn,
            params=ctx.params,
        )
        return WireCommand(
            path=WritePath.STRING,
            cmd=int(recipe["cmd"]),
            params=None,
            value=None,
            updates=_updates(recipe),
            text=device,
        )

    def _render_recipe(self, value: Value, ctx: WriteContext) -> dict[str, Any]:
        """The full rendered recipe (every key of the template), for comparisons."""
        template = self._template(value)
        return _render(
            template,
            value,
            channel=ctx.channel,
            device_sn=ctx.device_sn,
            station_sn=ctx.station_sn,
            params=ctx.params,
        )

    def _template(self, value: Value) -> Recipe:
        key = _value_key(value)
        if self._write_table is not None:
            if key not in self._write_table:
                raise ValueError(f"value {key} not in the write table")
            return self._write_table[key]
        if self._write is not None:
            return self._write
        raise ValueError("setting has no write codec")

    def _in_values(self, value: Value) -> bool:
        return any(_same(v, value) for v in self.values)

    def _known(self, value: Value) -> Value:
        return next(v for v in self.values if _same(v, value))

    def _enum_value(self, value: object) -> Value:
        if isinstance(value, int | float | str) and not isinstance(value, bool):
            candidates: list[Value] = [value]
            if isinstance(value, str) and (number := _number(value)) is not None:
                candidates.append(number)
            for candidate in candidates:
                if self._in_values(candidate):
                    return self._known(candidate)
            if isinstance(value, str):
                for fold in (False, True):
                    for known, title in self.labels.items():
                        if title == value or (fold and title.casefold() == value.casefold()):
                            return known
        raise ValueError(f"{self.key}: {value!r} is not one of {list(self.values)}")

    def _range_value(self, value: object) -> int | float:
        number = _number(value) if isinstance(value, str) else value
        if isinstance(number, bool) or not isinstance(number, int | float):
            raise ValueError(f"{self.key}: expected a number, got {value!r}")
        lo, hi = self.minimum, self.maximum
        if lo is None or hi is None or not lo <= number <= hi:
            raise ValueError(f"{self.key}: {number} is outside {lo}..{hi}")
        if self.values and not self._in_values(number):
            raise ValueError(f"{self.key}: {number} is not one of {list(self.values)}")
        steps = (number - lo) / (self.step or 1)
        if not math.isclose(steps, round(steps), abs_tol=1e-9):
            raise ValueError(f"{self.key}: {number} is not on the {self.step} step from {lo}")
        return _intify(number)


# ── values ──────────────────────────────────────────────────────────────────


def _mask(raw: object) -> int | None:
    """``raw`` as a non-negative int bitmask (text: ASCII decimal digits), or None."""
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if raw >= 0 else None
    text = raw.strip() if isinstance(raw, str) else ""
    if text.isascii() and text.isdigit():
        return int(text)
    return None


def _same(a: object, b: object) -> bool:
    """Equality that keeps bools apart from numbers."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, int | float) and isinstance(b, int | float):
        return a == b
    return type(a) is type(b) and a == b


def _intify(x: int | float) -> int | float:
    return int(x) if float(x).is_integer() else x


def _number(raw: object) -> int | float | None:
    """``raw`` as a number (int when integral), or None."""
    if isinstance(raw, bool):
        return None
    try:
        x = float(str(raw).strip())
    except ValueError:
        return None
    return _intify(x) if math.isfinite(x) else None


_TRUE: Final = frozenset({"1", "true", "on"})
_FALSE: Final = frozenset({"0", "false", "off"})


def _as_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in _TRUE:
            return True
        if text in _FALSE:
            return False
    raise ValueError(f"not a bool: {value!r}")


def _value_key(value: Value) -> str:
    """The JSON-object key form of a public value (``"3"``, ``"true"``)."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _str_form(value: Value) -> str:
    """The string the handler writes for a value (bools as ``"0"``/``"1"``)."""
    if isinstance(value, bool):
        return str(int(value))
    return str(value)


def _plain_json(x: object, where: str, depth: int = 1) -> Any:
    """``x`` as plain JSON data (an integral float as an int); ValueError for anything
    JSON cannot hold and for nesting deeper than :data:`_OBJECT_DEPTH` (a value that
    contains itself included)."""
    if isinstance(x, Mapping | list | tuple) and depth > _OBJECT_DEPTH:
        raise ValueError(f"{where}: nested deeper than {_OBJECT_DEPTH} levels")
    if isinstance(x, Mapping):
        if not all(isinstance(k, str) for k in x):
            raise ValueError(f"{where}: an object key is not a string")
        return {k: _plain_json(v, where, depth + 1) for k, v in x.items()}
    if isinstance(x, list | tuple):
        return [_plain_json(v, where, depth + 1) for v in x]
    if isinstance(x, float):
        if not math.isfinite(x):
            raise ValueError(f"{where}: {x!r} is not a JSON number")
        return _intify(x)
    if x is None or isinstance(x, bool | int | str):
        return x
    raise ValueError(f"{where}: {x!r} is not JSON data")


def _object_value(key: str, value: object) -> JsonObject:
    """``value`` (a non-empty object, or the JSON text of one) as an ``OBJECT`` setting's
    value."""
    if isinstance(value, str):
        try:
            value = parse_json(value)
        except ValueError:
            raise ValueError(f"{key}: expected a JSON object, got {reprlib.repr(value)}") from None
    if not isinstance(value, Mapping):
        raise ValueError(f"{key}: expected a JSON object, got {reprlib.repr(value)}")
    if not value:
        raise ValueError(f"{key}: an empty object sets no member")
    plain: JsonObject = _plain_json(value, key)
    return plain


def _compact_json(x: Any) -> str:
    """``x`` as compact JSON text: no spaces, members in order, non-ASCII kept. The same
    text as ``JSON.stringify`` when no key is an integer (JavaScript lists those first),
    every integer lies within ±2**53 and every fraction between 1e-4 and 1e16 in
    magnitude; else the same value, spelled differently."""
    return json.dumps(x, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


class MissingMemberError(ValueError):
    """An object slot names a member the value lacks."""


def object_slot(slot: str, value: object) -> Any:
    """The rendering of an :data:`OBJECT_SLOT` leaf for the object ``value``: the value or
    its named member as JSON data (``json``), base64 of its compact JSON text (``b64json``),
    a scalar member as text (``str``: a string as is, a number or bool as its JSON text), as
    a switch (``flag``: 1 for true, the number 1 or the text ``"1"``/``"true"``/``"TRUE"``,
    else 0) or as an integer (``int``: a whole number or its digit text). ValueError for
    another leaf, a value that is no object, a member the value lacks, a
    ``str``/``flag``/``int`` of a member that is no scalar, or an ``int`` of one that is no
    whole number."""
    m = OBJECT_SLOT.fullmatch(slot)
    if m is None:
        raise ValueError(f"unknown placeholder {slot!r}")
    if not isinstance(value, Mapping):
        raise ValueError(f"{slot} of a non-object: {value!r}")
    part: Any = value
    for member in m[1].split(".")[1:]:
        if not isinstance(part, Mapping) or member not in part:
            raise MissingMemberError(f"{slot}: the value has no member {member!r}")
        part = part[member]
    if m[2] == "json":
        return copy.deepcopy(part)
    if m[2] == "b64json":
        return base64.b64encode(_compact_json(part).encode("utf-8")).decode("ascii")
    if part is None or not isinstance(part, bool | int | float | str):
        raise ValueError(f"{slot}: {part!r} is not a scalar")
    if m[2] == "flag":
        return _as_flag(part)
    if m[2] == "int":
        return _whole(slot, part)
    return part if isinstance(part, str) else _compact_json(part)


def _whole(slot: str, part: bool | int | float | str) -> int:
    """An integer member: an int, a float with no fraction or a digit text."""
    if isinstance(part, str) and _WHOLE_TEXT.fullmatch(part):
        return int(part)
    if isinstance(part, float) and part.is_integer():
        return int(part)
    if isinstance(part, int) and not isinstance(part, bool):
        return part
    raise ValueError(f"{slot}: {part!r} is not a whole number")


def _as_flag(raw: bool | int | float | str) -> int:
    """A switch as the eufy app reads one: 1 for true, the number 1 or the text
    ``"1"``/``"true"``/``"TRUE"``, else 0."""
    if isinstance(raw, str):
        return int(raw in ("1", "true", "TRUE"))
    if isinstance(raw, float) and not math.isfinite(raw):
        return 0
    return int(int(raw) == 1)


def derived_form(name: str, arg: Any, fill: Callable[[Any], Any]) -> Any:
    """A placeholder object of a write template built from rendered parts (``fill``):
    ``{"$format": [text, part, ...]}`` puts each part's text at the next ``%s`` of ``text``;
    ``{"$jsontext": template}`` is the compact JSON text of the rendered template;
    ``{"$each": [list slot, item template]}`` renders the item template once per object of
    the list, its ``$v`` slots (:data:`OBJECT_SLOT`) reading that object;
    ``{"$or": [slot, constant]}`` is the slot's rendering, or the constant when the value
    lacks the slot's member. ValueError for another name, a ``%s`` count that differs from
    the parts, a part that is no text or integer, or a list slot that renders to anything
    but a list of objects."""
    if name == "$jsontext":
        return _compact_json(fill(arg))
    if name == "$format" and isinstance(arg, list) and arg and isinstance(arg[0], str):
        pieces = arg[0].split("%s")
        if len(pieces) != len(arg):
            raise ValueError(
                f"$format {arg[0]!r} takes {len(pieces) - 1} parts, got {len(arg) - 1}"
            )
        out = [pieces[0]]
        for part, piece in zip(arg[1:], pieces[1:], strict=True):
            text = fill(part)
            if isinstance(text, bool) or not isinstance(text, str | int):
                raise ValueError(f"$format part {part!r} renders to {text!r}, not a text")
            out += [str(text), piece]
        return "".join(out)
    if name == "$each" and isinstance(arg, list) and len(arg) == 2:
        items = fill(arg[0])
        if not isinstance(items, list) or not all(isinstance(i, Mapping) for i in items):
            raise ValueError(f"$each over {items!r}, not a list of objects")
        return [_fill_item(arg[1], item) for item in items]
    if name == "$or" and isinstance(arg, list) and len(arg) == 2:
        try:
            return fill(arg[0])
        except MissingMemberError:
            return copy.deepcopy(arg[1])
    raise ValueError(f"unknown placeholder object {name!r}")


def _fill_item(template: Any, item: Mapping[str, Any]) -> Any:
    """An ``$each`` item template rendered for one list object."""
    if isinstance(template, Mapping):
        if any(isinstance(k, str) and k.startswith("$") for k in template):
            if len(template) != 1:
                raise ValueError(f"unknown placeholder object {sorted(template)}")
            ((name, arg),) = template.items()
            return derived_form(name, arg, lambda x: _fill_item(x, item))
        return {k: _fill_item(v, item) for k, v in template.items()}
    if isinstance(template, list):
        return [_fill_item(v, item) for v in template]
    if isinstance(template, str) and template.startswith("$"):
        return object_slot(template, item)
    return template


def body_with_account(wire: WireCommand, account_id: str) -> dict[str, Any]:
    """A write's body object with each of its ``account_members`` filled with
    ``account_id``; ValueError when the write has no body object."""
    if wire.params is None:
        raise ValueError(f"command {wire.cmd} has no body object")
    return {k: account_id if k in wire.account_members else v for k, v in wire.params.items()}


def typed_write(setting: Setting, value: object, ctx: WriteContext) -> WireCommand:
    """The wire command of a setting written only through its own API (the generic write
    refuses it and its ``note`` names that API): ``value`` validated and rendered by the
    setting's generated write for the device ``ctx`` describes. Raises UnsupportedError
    for any other setting or a write the library does not send, ValueError for a value
    outside the domain."""
    if setting.key not in _TYPED_WRITES or setting._write is None:
        raise UnsupportedError(f"{setting.key} has no API of its own")
    if (refusal := _first_refusal([setting._write])) is not None:
        raise UnsupportedError(f"{setting.key} is not writable: {refusal}")
    return setting._encode_value(setting.validate(value), ctx)


def json_frame_text(wire: WireCommand, account_id: str) -> bytes:
    """The body of a ``JSON_FRAME`` write: its params as compact JSON, each of its
    ``account_members`` filled with ``account_id``."""
    if wire.path is not WritePath.JSON_FRAME or wire.params is None:
        raise ValueError(f"command {wire.cmd} is not a JSON-text frame")
    return _compact_json(body_with_account(wire, account_id)).encode("utf-8")


def decode_object(raw: str) -> JsonObject | None:
    """A stored ``OBJECT`` value: base64 of a JSON object's text, or the JSON text itself,
    as the eufy app's handler reads it (base64 only in whole groups of four characters,
    padding included, no blanks). None for anything else."""
    text = raw
    if _BASE64_TEXT.fullmatch(text) is not None:
        try:
            text = base64.b64decode(text, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return None
    try:
        found = parse_json(text)
    except ValueError:
        return None
    return found if isinstance(found, dict) else None


# ── rendering ───────────────────────────────────────────────────────────────


def _render(  # noqa: C901
    template: Recipe,
    value: Value,
    *,
    channel: int,
    device_sn: str,
    station_sn: str,
    params: Mapping[int, str],
) -> dict[str, Any]:
    """Fill a write template's placeholders for ``value`` (docs/reference/models-schema.md).

    Raises ValueError for an unknown placeholder, a value the template does not map, or a
    ``$param`` leaf whose parameter ``params`` lacks (the handler would send null).
    """
    serials = {"$device_sn": device_sn, "$station_sn": station_sn}

    def fill(x: Any) -> Any:
        if isinstance(x, Mapping):
            if any(isinstance(k, str) and k.startswith("$") for k in x):
                return form(x)
            return {k: fill(v) for k, v in x.items()}
        if isinstance(x, list):
            return [fill(v) for v in x]
        if isinstance(x, str) and x.startswith("$"):
            return scalar(x)
        return x

    def scalar(slot: str) -> Any:
        if slot == "$v":
            return value
        if slot == "$v:str":
            return _str_form(value)
        if slot == "$v:int":
            if isinstance(value, float) and not value.is_integer():
                raise ValueError(f"$v:int of a fraction: {value!r}")
            if not isinstance(value, bool | int | float | str):
                raise ValueError(f"$v:int of a non-number: {value!r}")
            return int(value)
        if OBJECT_SLOT.fullmatch(slot):
            return object_slot(slot, value)
        if slot == "$channel":
            return channel
        if slot == ACCOUNT_SLOT:
            return slot  # filled when the write is sent (body_with_account)
        if slot in _SN_SLOTS:
            return serials[slot]
        if m := _PARAM_SLOT.fullmatch(slot):
            raw = params.get(int(m[1]))
            if raw is None:
                raise ValueError(f"parameter {m[1]} is not reported")
            if m[2] == "str":
                return raw
            try:
                return int(raw)
            except ValueError:
                raise ValueError(f"parameter {m[1]} is not an int: {raw!r}") from None
        raise ValueError(f"unknown placeholder {slot!r}")

    def form(x: Mapping[str, Any]) -> Any:
        if len(x) != 1:
            raise ValueError(f"unknown placeholder object {sorted(x)}")
        ((name, arg),) = x.items()
        if name == "$map" and isinstance(arg, Mapping):
            key = _value_key(value)
            if key not in arg:
                raise ValueError(f"value {key} not in $map")
            return arg[key]
        if name == "$affine" and isinstance(arg, list) and len(arg) == 2:
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise ValueError(f"$affine of a non-number: {value!r}")
            a, b = arg
            return _intify(round(a * value + b, 9))
        if name == ZONE_FORM:
            param, angle = _zone_form(arg)
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"$zone of a distance that is no int: {value!r}")
            return parse_zone(params.get(param)).with_distance(value, angle).body()
        if name == SPLIT_FORM:
            param, split, parts = _split_form(arg)
            key = _value_key(value)
            if key not in parts:
                raise ValueError(f"value {key} not in $split")
            return split.merge(params.get(param), parts[key])
        return derived_form(name, arg, fill)

    rendered: dict[str, Any] = fill(template)
    return rendered


def _view_quality(raw: str, by: int | str | None, block: Mapping[int, str | None]) -> str | None:
    """The quality a per-view report gives for the current view, as a decimal string.

    ``raw`` is base64 JSON ``{"mode_0": {"quality": q}, "mode_1": {…}, "cur_mode": m}``.
    ``by`` names the view: a parameter id (its value :data:`DUAL_VIEW` selects
    ``mode_1``, anything else ``mode_0``), ``"cur_mode"`` (0 or 1 selects ``mode_0``, any
    other int ``mode_1``) or None (``mode_0``). None when the report does not decode or
    lacks that view.
    """
    text = raw.strip()
    try:
        report = parse_json(
            base64.b64decode(text + "=" * (-len(text) % 4), validate=True).decode("utf-8")
        )
    except (ValueError, binascii.Error):
        return None
    if not isinstance(report, dict):
        return None
    second = False
    if by == _CUR_MODE:
        mode = _number(str(report.get(_CUR_MODE, 0)))
        second = mode is not None and mode not in (0, 1)
    elif isinstance(by, int):
        second = _number(str(block.get(by))) == DUAL_VIEW
    view = report.get("mode_1" if second else "mode_0")
    quality = view.get("quality") if isinstance(view, dict) else None
    if isinstance(quality, bool) or not isinstance(quality, int):
        return None
    return str(quality)


def members_read(
    members: Mapping[str, tuple[int, str | None]], block: Mapping[int, str | None]
) -> JsonObject:
    """An object assembled from several parameters, as the eufy app's handler reads it: a
    switch member is 1 or 0 (unreported: 0), a member of a parameter's JSON object its value
    there (absent, or the parameter unreported or no JSON object: ``""``)."""
    out: JsonObject = {}
    for name, (param, member) in members.items():
        raw = block.get(param)
        if member is None:
            out[name] = 0 if raw is None else _as_flag(raw)
            continue
        found = decode_object(raw) if raw is not None else None
        part = (found or {}).get(member)
        out[name] = part if isinstance(part, str | int | float) else ""
    return out


def _zone_form(arg: Any) -> tuple[int, int | None]:
    """A ``$zone`` form's ``(parameter, angle or None)``; ValueError for another shape."""
    if not isinstance(arg, Mapping) or set(arg) != {"param", "angle"}:
        raise ValueError(f"$zone is not {{param, angle}}: {arg!r}")
    param, angle = arg["param"], arg["angle"]
    if isinstance(param, bool) or not isinstance(param, int):
        raise ValueError(f"$zone parameter {param!r} is no id")
    if angle is not None and (isinstance(angle, bool) or angle not in range(1, len(ANGLES) + 1)):
        raise ValueError(f"$zone angle {angle!r} is not 1-{len(ANGLES)}")
    return param, angle


def _split_form(arg: Any) -> tuple[int, SplitPart, Mapping[str, int]]:
    """A ``$split`` form's ``(parameter, part, value key -> part value)``; ValueError for
    another shape."""
    if not isinstance(arg, Mapping) or not {"param", "map"} <= set(arg):
        raise ValueError(f"$split is not {{param, by, part, sizes, map}}: {arg!r}")
    param, parts = arg["param"], arg["map"]
    if type(param) is not int:
        raise ValueError(f"$split parameter {param!r} is no id")
    if not isinstance(parts, Mapping) or any(type(v) is not int for v in parts.values()):
        raise ValueError(f"$split map {parts!r} is not value -> part")
    return param, split_part({k: v for k, v in arg.items() if k not in ("param", "map")}), parts


def _template_forms(template: Recipe | None, form: str) -> list[Any]:
    """The argument of every ``form`` object (``$zone``, ``$split``) in ``template``."""
    found: list[Any] = []

    def walk(x: Any) -> None:
        if isinstance(x, Mapping):
            if set(x) == {form}:
                found.append(x[form])
                return
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)

    walk(template)
    return found


def _template_zones(templates: list[Recipe | None]) -> frozenset[int]:
    """The parameter ids of every well-formed ``$zone`` form in ``templates``."""
    found: set[int] = set()
    for template in templates:
        for arg in _template_forms(template, ZONE_FORM):
            with contextlib.suppress(ValueError):  # refused when rendered
                found.add(_zone_form(arg)[0])
    return frozenset(found)


def _checked_split(
    read: Mapping[str, Any] | None, templates: list[Recipe | None]
) -> SplitPart | None:
    """The part a setting is of its parameter's number (``read.split``), or None. ValueError
    unless each of its writes sets the same part of the same parameter: a write of the
    whole number would drop the other setting."""
    raw = None if read is None else read.get("split")
    split = None if raw is None else split_part(raw)
    wanted: set[tuple[int, SplitPart]] = set()
    if read is not None and split is not None:
        if not isinstance(read.get("map"), Mapping):
            raise ValueError("read.split without a map of its part")
        wanted.add((read["param"], split))
    for template in templates:
        written = {_split_form(arg)[:2] for arg in _template_forms(template, SPLIT_FORM)}
        if template is not None and written != wanted:
            raise ValueError(f"the write's $split {written} is not read.split {wanted}")
    return split


def _template_params(templates: list[Recipe | None]) -> frozenset[int]:
    """The parameter ids of every ``$param`` leaf in ``templates``."""
    found: set[int] = set()

    def walk(x: Any) -> None:
        if isinstance(x, Mapping):
            for v in x.values():
                walk(v)
        elif isinstance(x, list):
            for v in x:
                walk(v)
        elif isinstance(x, str) and (m := _PARAM_SLOT.fullmatch(x)):
            found.add(int(m[1]))

    for template in templates:
        walk(template)
    return frozenset(found)


def _channel_fields(template: Recipe) -> frozenset[str]:
    params = template.get("params")
    if not isinstance(params, Mapping):
        return frozenset()
    return frozenset(k for k, v in params.items() if v == "$channel")


def _updates(recipe: Mapping[str, Any]) -> tuple[tuple[int, str], ...]:
    out: list[tuple[int, str]] = []
    update = recipe.get("update")
    if isinstance(update, Mapping) and update.get("needUpdate"):
        cmd, param_value = update.get("cmd"), update.get("paramValue")
        if isinstance(cmd, int) and param_value is not None:
            out.append((cmd, _str_form(param_value)))
    ext = recipe.get("extUpdates")
    for item in ext if isinstance(ext, list) else ():
        if isinstance(item, Mapping):
            cmd, param_value = item.get("cmd"), item.get("paramValue")
            if isinstance(cmd, int) and param_value is not None:
                out.append((cmd, _str_form(param_value)))
    return tuple(out)


def _account_members(template: Recipe) -> tuple[str, ...]:
    """The body members a template fills with the owner's id (:data:`ACCOUNT_SLOT`)."""
    slots = template.get("params")
    return tuple(
        k for k, v in (slots.items() if isinstance(slots, Mapping) else ()) if v == ACCOUNT_SLOT
    )


def _classify(template: Recipe, recipe: Mapping[str, Any]) -> WireCommand:
    """The send path of a rendered P2P recipe: 1350 and 1700 by their ``subCmd``, a bare
    command by the frame form the eufy app's send handler gives it (:func:`_frame_form`).
    Raises ValueError for a body the form cannot carry or a command with no form."""
    cmd, sub, params = recipe["cmd"], recipe.get("subCmd"), recipe.get("params")
    updates = _updates(recipe)
    body = params if isinstance(params, Mapping) else None
    if params is not None and body is None and (sub is not None or not _is_ecb_scalar(cmd)):
        raise ValueError(f"command {cmd}: the body renders to {params!r}, not an object")
    if cmd == _SUB_1350 and isinstance(sub, int):
        return WireCommand(
            path=WritePath.SUB_1350,
            cmd=sub,
            params=body,
            value=None,
            updates=updates,
            account_members=_account_members(template),
        )
    if cmd == _RECIPE_1700 and isinstance(sub, int):
        return WireCommand(
            path=WritePath.RECIPE_1700, cmd=sub, params=body, value=None, updates=updates
        )
    if (refusal := _body_refusal(cmd, params, _channel_fields(template))) is not None:
        raise ValueError(refusal)
    match _frame_form(cmd):
        case WritePath.ECB:
            return WireCommand(
                path=WritePath.ECB,
                cmd=cmd,
                params=body,
                value=_ecb_scalar(cmd, template, params, body),
                updates=updates,
            )
        case WritePath.STRING:
            text = (body or {}).get(_TEXT_FIELD)
            if not isinstance(text, str):
                raise ValueError(f"string command {cmd}: {_TEXT_FIELD} is {text!r}, not a text")
            number = _int_field(cmd, (body or {}).get(_INT_FIELD, 0))
            return WireCommand(
                path=WritePath.STRING,
                cmd=cmd,
                params=None,
                value=None,
                updates=updates,
                text=text,
                number=number,
            )
        case WritePath.JSON_FRAME if body is not None:
            return WireCommand(
                path=WritePath.JSON_FRAME,
                cmd=cmd,
                params=body,
                value=None,
                updates=updates,
                account_members=_account_members(template),
            )
        case _:
            raise ValueError(f"no frame the eufy app sends for command {cmd}")


# Request fields a handler's params may set directly: they replace what the app's request
# builder reads from the command's own field (declared, eufy app).
_INT_FIELD: Final = "mValue"
_TEXT_FIELD: Final = "mValueStr"


def _ecb_scalar(cmd: int, template: Recipe, params: Any, body: Mapping[str, Any] | None) -> int:
    """An ECB command's value: the params' ``mValue`` when present, else the command's own
    field as the eufy app reads it, else the body's one value (maybe under several names, one
    of them as a bool; for a body that lacks its command's field the eufy app sends 0:
    library's choice). Handlers write some values as digit strings."""
    scalar: object = params
    if body is not None:
        scalar = body[_INT_FIELD] if _INT_FIELD in body else _ecb_field_value(cmd, body)
    if body is not None and scalar is None:
        channel = _channel_fields(template)
        fields = [v for k, v in body.items() if k not in channel]
        distinct = {json.dumps(int(v) if isinstance(v, bool) else v) for v in fields}
        if len(distinct) != 1:
            raise ValueError(f"ECB command {cmd}: the body holds no one value to send: {body!r}")
        scalar = fields[0]
    return _int_field(cmd, scalar)


def _int_field(cmd: int, raw: object) -> int:
    """An integer request field: an int, a bool as 0/1, or a digit string."""
    if isinstance(raw, str) and _WHOLE_TEXT.fullmatch(raw):
        return int(raw)
    if isinstance(raw, bool | int):
        return int(raw)
    raise ValueError(f"command {cmd} needs an integer value, got {raw!r}")


def _frame_form(cmd: int) -> WritePath | None:
    """The frame form of a bare command, or None when the eufy app sends none for it."""
    # Deferred: p2p.messages loads cryptography, which the light CLI modules must not.
    from ..p2p import messages  # noqa: PLC0415 - the tables' one definition

    if messages.is_ecb_scalar(cmd):
        return WritePath.ECB
    if cmd in messages.STRING_CMDS:
        return WritePath.STRING
    if cmd in messages.JSON_TEXT_CMDS and cmd != _SUB_1350:  # 1350 carries a sub-command
        return WritePath.JSON_FRAME
    return None


def _body_refusal(cmd: int, params: object, channel: frozenset[str]) -> str | None:
    """Why a bare command's body cannot go out in the command's frame form, or None.

    Reads only which members the body has, which a template's params and their rendering
    share, so a setting refused here is not writable and its encode raises the same text.
    A scalar body is left to the caller."""
    body = params if isinstance(params, Mapping) else None
    match _frame_form(cmd):
        case None:
            return f"no frame the eufy app sends for command {cmd}"
        case WritePath.STRING if params is None or (body is not None and _TEXT_FIELD not in body):
            return f"string command {cmd} needs its text in {_TEXT_FIELD}"
        case WritePath.JSON_FRAME if params is None:
            return f"JSON-text command {cmd} has no object body to send"
        case WritePath.ECB if body is not None and not set(body) - channel:
            return f"ECB command {cmd}: the body holds no value to send"
    return None


# ── refusals ───────────────────────────────────────────────────────────────

# Recipe keys of transports the library does not send, with the note a refused setting gets.
_TRANSPORTS: Final = (
    ("sendRequestUrl", "cloud request"),
    ("http", "cloud request"),
    ("multipleRequest", "multi-command write"),
    ("localParams", "app-local"),
    ("storeToLocal", "app-local"),
    ("ble", "Bluetooth"),
    ("mqttCmdCode", "MQTT"),
)
# Alarm state changes only through the dedicated guard-mode API.
_GUARD_MODE_KEY: Final = "arming_selected_mode"
_GUARD_MODE_NOTE: Final = "guard mode: use Station.async_set_guard_mode"

CHIME_SETTING: Final = "device_chime_minibase_chime_setting"
"""A doorbell's MiniBase Chime list (:mod:`.chimes`)."""

_TYPED_WRITES: Final[Mapping[str, str]] = MappingProxyType(
    {
        CHIME_SETTING: (
            "MiniBase Chimes: use Station.async_set_chime_tone, async_set_chime_volume and "
            "async_set_chime_enabled"
        )
    }
)
"""Settings written only through an API of their own, with the note naming it; their
generated write renders through :func:`typed_write`."""


def _refusal(template: Recipe, *, domain: bool = False) -> str | None:
    """Why the library does not send a write template, or None when it does. A ``domain``
    setting's string frame carries the domain's text, whatever the template's body."""
    for key, reason in _TRANSPORTS:
        if key in template:
            return reason
    cmd, sub, params = template.get("cmd"), template.get("subCmd"), template.get("params")
    if isinstance(cmd, bool) or not isinstance(cmd, int):
        return "no P2P command"
    if cmd == _RECIPE_1700 and "param_data" in template:
        return "1700 data body not supported"
    if sub is not None and (isinstance(sub, bool) or not isinstance(sub, int)):
        return "no P2P command"
    if sub is None and domain and _frame_form(cmd) is WritePath.STRING:
        return None
    if sub is None and (body := _body_refusal(cmd, params, _channel_fields(template))):
        return body
    if params is None or isinstance(params, Mapping):
        return None
    if params == _OBJECT_BODY:
        return None  # the body is the value's object
    if sub is None and _is_ecb_scalar(cmd):
        return None
    return "scalar body on a non-ECB command"


def _first_refusal(templates: list[Recipe | None], *, domain: bool = False) -> str | None:
    return next(
        (r for t in templates if t is not None and (r := _refusal(t, domain=domain)) is not None),
        None,
    )


# ── domains ────────────────────────────────────────────────────────────────


def _domain_values(domain: str) -> tuple[str, ...]:
    if domain == TIMEZONE_DOMAIN:
        return zone_ids()
    raise ValueError(f"unknown domain {domain!r}")


def _domain_encode(domain: str, value: str) -> str:
    if domain == TIMEZONE_DOMAIN:
        return encode_zone(value)
    raise ValueError(f"unknown domain {domain!r}")


def _domain_decode(domain: str, raw: str) -> str | None:
    if domain == TIMEZONE_DOMAIN:
        return decode_zone(raw)
    return None


def _is_ecb_scalar(cmd: int) -> bool:
    # Deferred: p2p.messages loads cryptography, which the light CLI modules must not.
    from ..p2p.messages import is_ecb_scalar  # noqa: PLC0415 - the table's one definition

    return is_ecb_scalar(cmd)


def _ecb_field_value(cmd: int, body: Mapping[str, Any]) -> object:
    from ..p2p.messages import ecb_field_value  # noqa: PLC0415 - deferred, see _is_ecb_scalar

    return ecb_field_value(cmd, body)


# ── order ───────────────────────────────────────────────────────────────────


def _placement_key(s: Setting) -> tuple[Any, ...]:
    """Within a section: the app's placement (page, group, order) first, then the name."""
    return (
        _SECTION_ORDER[s.section],
        s.page is None,
        s.page or "",
        s.group is None,
        s.group or "",
        s.order is None,
        s.order or 0,
        s.name.casefold(),
        s.key,
    )


def sort_settings(settings: Iterable[Setting]) -> tuple[Setting, ...]:
    """``settings`` in display order: by section (:attr:`SettingSection.order`), then the
    eufy app's placement where it gives one (page name, group, order; placed settings
    first), then the name (case-folded) and key. A variant follows its primary.
    """
    items = tuple(settings)
    by_key = {s.key: s for s in items}

    def key(s: Setting) -> tuple[Any, ...]:
        primary = by_key.get(s.variant_of) if s.variant_of is not None else None
        if primary is None:
            return (*_placement_key(s), 0)
        return (*_placement_key(primary), 1, s.name.casefold(), s.key)

    return tuple(sorted(items, key=key))


# ── mode tables ─────────────────────────────────────────────────────────────

# An action mask holds the app's action bits (p2p.mode_actions.ACTION_FLAGS).
_ACTION_MASK_MAX: Final = functools.reduce(operator.or_, ACTION_FLAGS.values())


def _mode_table_setting(spec: SettingDef) -> Setting:
    delay = spec.flags is None
    return Setting(
        key=spec.key,
        product_code="",
        name=spec.name,
        kind=SettingKind.RANGE,
        values=spec.values,
        minimum=spec.value_range[0] if delay and spec.value_range else 0,
        maximum=spec.value_range[1] if delay and spec.value_range else _ACTION_MASK_MAX,
        step=1,
        unit=SettingUnit.SECONDS if delay else None,
        meaning=SettingMeaning.DURATION if delay else None,
        writable=True,
        readable=True,
        section=MODES_SECTION,
        _read_param=spec.read_param,
        _mode_table=spec,
    )


_MODE_TABLE_SETTINGS: Final = tuple(_mode_table_setting(spec) for spec in MODE_TABLE_SETTINGS)


def mode_table_settings(scope: Scope) -> tuple[Setting, ...]:
    """The per-mode delays and action masks a device of ``scope`` carries: the
    hand-written mode-table entries of :mod:`.settings`, as settings."""
    return tuple(
        s
        for s in _MODE_TABLE_SETTINGS
        if s._mode_table is not None and s._mode_table.applies_to(scope)
    )


# ── loading ─────────────────────────────────────────────────────────────────


def _root() -> Traversable:
    """The directory of the bundled model files."""
    return importlib.resources.files(_DATA_PACKAGE)


def canonical_code(product_code: object) -> str | None:
    """``product_code`` in the one form models are keyed and files named by, or ``None``.

    Product codes match case-insensitively and canonicalise to upper case on every
    platform. The ASCII check runs before upper-casing, so a character whose upper case is
    ASCII (``"ß"`` → ``"SS"``) is refused. ``None`` for anything that is not a ``str`` of 1
    to 32 ASCII letters and digits. Never raises.
    """
    if not isinstance(product_code, str) or not _PRODUCT_CODE.fullmatch(product_code):
        return None
    return product_code.upper()


def product_code_of(device_new_pn: object, serial: str) -> str | None:
    """A device's product code: the cloud's ``device_new_pn`` (canonical), else the
    product a serial rule names (:func:`~.types.serial_product_code`), else the serial's
    catalogued model; ``None`` when none names one."""
    code = canonical_code(device_new_pn) or serial_product_code(serial)
    if code is not None:
        return code
    model = model_for_serial(serial)
    return model.model if model is not None else None


def load_device_data(devices: Iterable[tuple[str | None, str]]) -> None:
    """Load the bundled data the event-loop paths read for ``devices``, given as
    ``(product code, serial)`` pairs: the time-zone table, and per device the file of its
    product code and of the code its serial alone names (what
    :func:`~.capabilities.profile_for_serial` reads without a product code), the index with
    the first. Blocking (package data): a worker thread only. A malformed file is left for
    its reader to raise.
    """
    with contextlib.suppress(ModelDataError):
        time_zones()
    for product_code, serial in devices:
        for code in {product_code, product_code_of(None, serial)}:
            if code is not None:
                with contextlib.suppress(ModelDataError):
                    settings_of(code)


def declares_battery(serial: str, settings: Iterable[Setting]) -> bool | None:
    """Whether the device ``serial`` has a battery level, as the eufy app decides whether
    to show one **[declared]**, for every kind: True when ``settings`` (its settings list)
    has :data:`BATTERY_PROPERTY`, False when the list is not empty and lacks it.

    None when ``serial`` is of no catalogued model, and when ``settings`` is empty
    (unknown). A low-battery flag (a sensor's or siren's) is not this.
    """
    if model_for_serial(serial) is None:
        return None
    keys = {setting.key for setting in settings}
    return (BATTERY_PROPERTY in keys) if keys else None


def has_battery_level(
    serial: str, product_code: str | None, settings: Iterable[Setting]
) -> bool | None:
    """:func:`declares_battery`, False also for a model whose declared level is a voltage
    (:func:`battery_reads` ``()``)."""
    declared = declares_battery(serial, settings)
    return bool(battery_reads(product_code)) if declared is True else declared


def reached_on_demand(
    serial: str, product_code: str | None, listed_params: Iterable[int] = ()
) -> bool:
    """Whether the client reaches the station ``serial`` (model ``product_code``) only on
    demand, never over a held session, whether its link is P2P or WebRTC: it is on the eufy
    app's on-demand list (:func:`~.types.connects_on_demand`), or it is a camera, doorbell
    or lock (:data:`BATTERY_KINDS`) whose bundled settings, as its own station, give
    :data:`BATTERY_DEVICE_FLAG` the declared default True. A camera or doorbell without a
    bundled file is one too when the app files its model under
    :data:`~.types.BATTERY_CAMERA_CATEGORY`, or when ``listed_params``, the parameter ids
    the cloud lists for the unit (only of a device that is its own station), hold a battery
    level and a charging source.

    All but the app's list is the library's rule: the app holds no session while it is in
    the background, and its list leaves out newer battery models. The flag is the model's,
    not how a unit is powered. A model with a bundled file without the flag, or with a
    malformed one, keeps a held session, as does a lock without a file. Reads package data
    on the first call per model: call it off the event loop.
    """
    if connects_on_demand(serial):
        return True
    model = model_for_serial(serial)
    if product_code is None or model is None or model.kind not in BATTERY_KINDS:
        return False
    try:
        if (
            model.kind is not DeviceKind.LOCK
            and canonical_code(product_code) not in bundled_codes()
        ):
            return BATTERY_CAMERA_CATEGORY in model.categories or _BATTERY_PARAMS.issubset(
                listed_params
            )
        flag = settings_of(product_code, standalone=True).get(BATTERY_DEVICE_FLAG)
    except ModelDataError:
        _LOGGER.debug(
            "%s: the settings file of %s is malformed: held session",
            redact_serial(serial),
            product_code,
        )
        return False
    return flag is not None and flag.default is True


KEEPALIVE_PROPERTY: Final = "p2p_ping_timeout"
"""The setting whose declared default is a model's keep-alive window in seconds
(:func:`keepalive_window`) **[declared]**."""
KEEPALIVE_DEFAULT: Final = 300.0
"""The keep-alive window of a kept-alive model that declares none, as the eufy app's."""


def keepalive_window(product_code: str | None) -> float:
    """Seconds the eufy app keeps a device's link alive after its last command: 0 for a
    product it keeps no link alive for (not in :data:`~.app_models.APP_PERIOD_PING`, or no
    product code), else the model's declared :data:`KEEPALIVE_PROPERTY` default when it is
    a positive number, else :data:`KEEPALIVE_DEFAULT` (also with a malformed file).
    Declared (eufy app). Reads package data on the first call per model: call it off the
    event loop, or after :func:`load_device_data` loaded the model.
    """
    code = canonical_code(product_code)
    if code is None or code not in APP_PERIOD_PING:
        return 0.0
    try:
        setting = settings_of(code, standalone=True).get(KEEPALIVE_PROPERTY)
    except ModelDataError:
        return KEEPALIVE_DEFAULT
    default = None if setting is None else setting.default
    try:
        seconds = float(str(default))
    except ValueError:
        return KEEPALIVE_DEFAULT
    return seconds if seconds > 0 else KEEPALIVE_DEFAULT


@functools.cache
def bundled_codes() -> tuple[str, ...]:
    """The product codes with a bundled settings file, sorted, as the generator's
    ``INDEX.json`` lists them. Reads package data on the first call (memoised): call it
    off the event loop. Raises ModelDataError when the index is malformed."""
    try:
        data = json.loads(_root().joinpath(_INDEX).read_text(encoding="utf-8"))
        codes = data["codes"]
        if data.get("schema_version") != SCHEMA_VERSION or not isinstance(codes, list):
            raise ValueError(f"not a schema-{SCHEMA_VERSION} index")
        if not all(isinstance(c, str) and canonical_code(c) == c for c in codes):
            raise ValueError("a code is not canonical")
    except (OSError, UnicodeDecodeError, ValueError, KeyError, TypeError) as err:
        raise ModelDataError(f"{_INDEX}: {err}") from err
    return tuple(sorted(codes))


STANDALONE_CONTEXT: Final = "standalone"
"""The context name of a device that is its own station (``parent_sn`` = its serial)."""


def declares_motion_test(product_code: str | None) -> bool:
    """Whether the bundled model data declares motion-sensor walk-test support."""
    code = canonical_code(product_code)
    return code is not None and _load(code).motion_test


def settings_of(
    product_code: str, connect: ConnectType | None = None, *, standalone: bool = False
) -> Mapping[str, Setting]:
    """The settings of a model keyed by identifier; empty for a code without a file.

    The codecs follow the handler's context: ``standalone`` for a device that is its own
    station, else a device paired to a station of kind ``connect`` (None or ``SINGLE``:
    a parent of no station kind). Product codes match case-insensitively. Reads package
    data on the first call per code (memoised). Raises ModelDataError when the bundled
    file is malformed.
    """
    if not _PRODUCT_CODE.fullmatch(product_code):
        return MappingProxyType({})
    context = STANDALONE_CONTEXT if standalone else _context_name(connect)
    return _resolved(product_code.upper(), context)


def arms_by_scalar(product_code: str | None) -> bool:
    """Whether the eufy app arms a station of ``product_code`` with the station scalar
    1224 (``[u32 mode][char[128] account]``) rather than the 1350 payload object
    ``{mode_type, user_name}``: the handler's ``arming_selected_mode`` write of the
    device as its own station is a bare 1224, not 1350 carrying 1224 (declared, eufy
    app). False without a product code, a file or that write: the payload object is the
    default.
    """
    setting = settings_of(product_code or "", standalone=True).get(_GUARD_MODE_KEY)
    template = None if setting is None else setting._write
    # Deferred: p2p.messages loads cryptography, which the light CLI modules must not.
    from ..p2p.messages import CMD_SET_ARMING  # noqa: PLC0415 - the command's one definition

    return template is not None and template.get("cmd") == CMD_SET_ARMING


def _context_name(connect: ConnectType | None) -> str | None:
    return None if connect in (None, ConnectType.SINGLE) else cast(ConnectType, connect).value


def bundled_td_version(product_code: str) -> int | None:
    """The thing-description version a model's bundled file was generated from
    (``source.td_version``); None without a file or a version. Reads like
    :func:`settings_of` (same memo) and raises like it."""
    if not _PRODUCT_CODE.fullmatch(product_code):
        return None
    return _load(product_code.upper()).td_version


@dataclass(frozen=True, slots=True)
class BatteryRead:
    """One parameter a model's battery level is read from **[declared]** (the settings
    file's ``battery``, see docs/reference/models-schema.md)."""

    param: int
    levels: Mapping[str, int | None] = field(default_factory=lambda: MappingProxyType({}))
    """The level of each raw value the eufy app reads as another level than its number;
    None: no level."""

    def level(self, raw: str) -> int | None:
        """The level ``raw`` reads as; None for no level, a value that is no number, or a
        negative one (the eufy app's no-level value is -1)."""
        if raw in self.levels:
            return self.levels[raw]
        try:
            level = int(raw)
        except ValueError:
            return None
        return level if level >= 0 else None

    @staticmethod
    def first_level(reads: Iterable[BatteryRead], params: Mapping[int, str | None]) -> int | None:
        """The level of the first of ``reads`` that ``params`` report; None when they
        report none of them, or the first reported is no level."""
        read = BatteryRead.first_reported(reads, params)
        raw = None if read is None else params[read.param]
        return None if read is None or raw is None else read.level(raw)

    @staticmethod
    def first_reported(
        reads: Iterable[BatteryRead], params: Mapping[int, str | None]
    ) -> BatteryRead | None:
        """The first of ``reads`` that ``params`` report, whatever it reads as."""
        return next((read for read in reads if params.get(read.param) is not None), None)


DEFAULT_BATTERY_READS: Final = (BatteryRead(PARAM_BATTERY),)
"""The battery read of a model without a file, or whose file declares a level and names
no read: param 1101 as reported."""

LOCK_BATTERY_READ: Final = BatteryRead(
    PARAM_LOCK_BATTERY, MappingProxyType({"0": None, "255": None})
)
"""The battery read of a lock on its own, 0 and 255 being no level **[declared]**."""


def battery_reads(product_code: str | None, *, standalone: bool = False) -> tuple[BatteryRead, ...]:
    """The parameters a device of ``product_code`` reports its battery level in, first
    one first: ``()`` when its file declares no :data:`BATTERY_PROPERTY` (no level, as
    the eufy app shows none), else the file's ``battery``; :data:`DEFAULT_BATTERY_READS`
    without a code, a file or a ``battery`` in it. Reads like :func:`settings_of` (same
    memo) and raises like it. Parameters with a reported voltage
    conversion are excluded from percentage reads.

    ``standalone``: the device is paired to no station. A lock without a camera then reads
    :data:`LOCK_BATTERY_READ` first, as the eufy app's lock page does; its file's reads
    after it are the library's fallback for a lock that reports no such parameter.
    """
    if product_code is None or not _PRODUCT_CODE.fullmatch(product_code):
        return DEFAULT_BATTERY_READS
    model = _load(product_code.upper())
    if not model.entries:
        return DEFAULT_BATTERY_READS
    if BATTERY_PROPERTY not in model.entries:
        return ()
    reads = model.battery or DEFAULT_BATTERY_READS
    scale = battery_voltage_scale(product_code)
    if scale is not None:
        reads = tuple(read for read in reads if read.param != scale.param)
    if standalone and _is_smart_lock(product_code):
        others = (read for read in reads if read.param != LOCK_BATTERY_READ.param)
        return (LOCK_BATTERY_READ, *others)
    return reads


def _is_smart_lock(product_code: str) -> bool:
    model = model_for_serial(product_code)
    return model is not None and SMART_LOCK_CATEGORY in model.categories


def battery_level(
    product_code: str | None, params: Mapping[int, str | None], *, standalone: bool = False
) -> int | None:
    """The battery level of a device of ``product_code`` from its reported ``params``,
    as the eufy app reads it: the first of :func:`battery_reads` the device reports,
    through its levels. None when it reports none, or no level, and for a model whose
    file declares no :data:`BATTERY_PROPERTY`."""
    return BatteryRead.first_level(battery_reads(product_code, standalone=standalone), params)


class SdStatusSource(StrEnum):
    """What a model's ``SDINFO_EX`` grouping is read from (``sd_status_groups.from``)."""

    ANSWER = "answer"
    """The handler's parse of the answer **[declared]**."""
    STATUS_PROPERTY = "status_property"
    """The grouping the handler applies to the device's status parameter, for a model
    whose parse of the answer reads no status: the library's choice over a group that
    ignores the status."""


class _StatusCodes(Mapping[int, int]):
    """A read-only status -> group mapping that copies, pickles and hashes (a
    ``MappingProxyType`` does none of these); equal to any mapping with the same items."""

    __slots__ = ("_items",)

    def __init__(self, codes: Mapping[int, int]) -> None:
        self._items = dict(codes)

    def __getitem__(self, status: int) -> int:
        return self._items[status]

    def __iter__(self) -> Iterator[int]:
        return iter(self._items)

    def __len__(self) -> int:
        return len(self._items)

    def __hash__(self) -> int:
        return hash(frozenset(self._items.items()))

    def __repr__(self) -> str:
        return repr(self._items)


@dataclass(frozen=True, slots=True)
class SdStatusGroups:
    """How a model's handler groups an ``SDINFO_EX`` (``1144``) status **[declared]**
    (the settings file's ``sd_status_groups``, see docs/reference/models-schema.md): its
    parse of the answer, or, where that parse reads no status, the grouping its status
    property applies (:attr:`source`)."""

    codes: Mapping[int, int]
    """The group of each status whose group is not :attr:`default`."""
    default: int
    """The group of every other status."""
    param: int | None = None
    """The device parameter the handler groups in place of the answer's status when the
    device lists it with a value; None when it groups the answer's status alone."""
    source: SdStatusSource = SdStatusSource.ANSWER
    """What the table is read from."""

    def __post_init__(self) -> None:
        # A copy the caller cannot change, which also copies and pickles with the state.
        object.__setattr__(self, "codes", _StatusCodes(self.codes))

    def group(self, status: int, params: Mapping[int, str | None] | None = None) -> int:
        """The group of the answer's ``status``, or, where :attr:`param` is set and the
        device's ``params`` hold it with a non-empty value, of that value's status (a
        value that is no decimal status: :attr:`default`)."""
        raw = None if self.param is None or params is None else params.get(self.param)
        if raw:
            parsed = json_int(raw.strip())
            return self.default if parsed is None else self.codes.get(parsed, self.default)
        return self.codes.get(status, self.default)


def sd_status_groups(product_code: str | None) -> SdStatusGroups | None:
    """How a device of ``product_code`` groups an ``SDINFO_EX`` status, as its handler
    does; None without a code, a file or a grouping in it (the caller's fallback applies).
    Reads like :func:`settings_of` (same memo) and raises like it."""
    if product_code is None or not _PRODUCT_CODE.fullmatch(product_code):
        return None
    return _load(product_code.upper()).sd_status


@dataclass(frozen=True, slots=True)
class LockStateRead:
    """The parameter a lock model reports its lock state in, per context **[declared]**
    (the settings file's ``lock``, see docs/reference/models-schema.md): its handler's
    read of ``smart_lock_onoff_status``, the raw code the eufy app maps to a state."""

    param: int
    """The parameter behind a station (the base context)."""
    contexts: Mapping[str, int] = field(default_factory=lambda: MappingProxyType({}))
    """The parameter of each context that reads another one (``standalone``: the lock
    is its own station)."""

    def param_for(self, connect: ConnectType | None = None, *, standalone: bool = False) -> int:
        """The parameter in a context named as :func:`settings_of` names it."""
        context = STANDALONE_CONTEXT if standalone else _context_name(connect)
        return self.param if context is None else self.contexts.get(context, self.param)


def lock_state_read(product_code: str | None) -> LockStateRead | None:
    """Where a device of ``product_code`` reports its lock state; None without a code, a
    file or a ``lock`` in it. Reads like :func:`settings_of` (same memo) and raises like
    it."""
    if product_code is None or not _PRODUCT_CODE.fullmatch(product_code):
        return None
    return _load(product_code.upper()).lock


@dataclass(frozen=True, slots=True)
class GarageParams:
    """The parameters and command of a garage-door model's doors **[declared]** (the
    settings file's ``garage``, see docs/reference/models-schema.md)."""

    state_param: int
    """The doors' state bits (``garage_door_on_off``'s read)."""
    motor_param: int
    """Which doors have a motor bound (``garage_door_binding_status``'s read)."""
    sensor_param: int
    """Which doors have a sensor bound (``garage_sensor_binding_status``'s read)."""
    cmd: int
    """The command a door command is sent with (``garage_door_on_off``'s write)."""
    sub_cmd: int
    """Its sub-command."""


def garage_params(product_code: str | None) -> GarageParams | None:
    """The door parameters and command of a device of ``product_code``; None without a
    code, a file or a ``garage`` in it. Reads like :func:`settings_of` (same memo) and
    raises like it."""
    if product_code is None or not _PRODUCT_CODE.fullmatch(product_code):
        return None
    return _load(product_code.upper()).garage


@dataclass(frozen=True, slots=True)
class _Model:
    entries: Mapping[str, Mapping[str, Any]]
    td_version: int | None
    battery: tuple[BatteryRead, ...] = ()
    sd_status: SdStatusGroups | None = None
    lock: LockStateRead | None = None
    garage: GarageParams | None = None
    motion_test: bool = False
    contexts: Mapping[str | None, Mapping[str, Setting]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    """The checked settings of the base (None) and of each context the file names."""


_NO_MODEL: Final = _Model(MappingProxyType({}), None)


@functools.cache
def _load(code: str) -> _Model:
    if code not in bundled_codes():
        return _NO_MODEL
    name = f"{code}.json"
    resource = _root().joinpath(name)
    if not resource.is_file():
        raise ModelDataError(f"{name}: listed in {_INDEX} but missing")
    try:
        data = json.loads(resource.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
        raise ModelDataError(f"{name}: {err}") from err
    try:
        entries = _entries(code, data)
        contexts = _contexts(code, entries)
        battery = _battery_of(data.get("battery", []))
        sd_status = (
            None if "sd_status_groups" not in data else _sd_status_of(data["sd_status_groups"])
        )
        lock = None if "lock" not in data else _lock_of(data["lock"])
        garage = None if "garage" not in data else _garage_of(data["garage"])
        motion_test = data.get("motion_test", False)
        if type(motion_test) is not bool:
            raise TypeError("motion_test is not a bool")
    except (KeyError, TypeError, ValueError) as err:
        raise ModelDataError(f"{name}: {err}") from err
    return _Model(
        MappingProxyType(entries),
        _source_version(data),
        battery,
        sd_status,
        lock,
        garage,
        motion_test,
        MappingProxyType(contexts),
    )


def _contexts(
    code: str, entries: Mapping[str, Mapping[str, Any]]
) -> dict[str | None, Mapping[str, Setting]]:
    """The checked settings of the base (None) and of each context the entries name. An
    entry no ``contexts`` item changes in a context is the base's setting there."""
    names = _context_names(entries)
    base = _parse(code, entries, None)
    contexts: dict[str | None, Mapping[str, Setting]] = {None: MappingProxyType(base)}
    for context in names:
        contexts[context] = MappingProxyType(_parse(code, entries, context, base))
    return contexts


def _param_id(raw: object, what: str) -> int:
    if type(raw) is not int or not 0 < raw < 2**16:
        raise ValueError(f"{what} {raw!r} is no parameter id")
    return raw


_CONTEXT_NAMES: Final = frozenset(
    {STANDALONE_CONTEXT, *(c.value for c in ConnectType if c is not ConnectType.SINGLE)}
)


def _lock_of(raw: object) -> LockStateRead:
    """The checked ``lock`` object of a settings file."""
    if not isinstance(raw, dict) or set(raw) != {"param", "contexts"}:
        raise TypeError("lock is not {param, contexts}")
    contexts = raw["contexts"]
    if not isinstance(contexts, dict) or not set(contexts) <= _CONTEXT_NAMES:
        raise TypeError("lock contexts are not context name -> parameter")
    by_context = {name: _param_id(p, f"lock param of {name}") for name, p in contexts.items()}
    return LockStateRead(_param_id(raw["param"], "lock param"), MappingProxyType(by_context))


def _garage_of(raw: object) -> GarageParams:
    """The checked ``garage`` object of a settings file."""
    if not isinstance(raw, dict) or set(raw) != {"state", "motors", "sensors", "control"}:
        raise TypeError("garage is not {state, motors, sensors, control}")
    control = raw["control"]
    if not isinstance(control, dict) or set(control) != {"cmd", "subCmd"}:
        raise TypeError("garage control is not {cmd, subCmd}")
    return GarageParams(
        _param_id(raw["state"], "garage state"),
        _param_id(raw["motors"], "garage motors"),
        _param_id(raw["sensors"], "garage sensors"),
        _param_id(control["cmd"], "garage control cmd"),
        _param_id(control["subCmd"], "garage control subCmd"),
    )


_STATUS_TEXT: Final = re.compile(r"-?(?:0|[1-9][0-9]*)")


def _sd_status_of(raw: object) -> SdStatusGroups:
    """The checked ``sd_status_groups`` object of a settings file."""
    if not isinstance(raw, dict):
        raise TypeError("sd_status_groups is not an object")
    if not {"codes", "default", "from"} <= set(raw) <= {"codes", "default", "from", "param"}:
        raise TypeError("sd_status_groups is not {codes, default, from, param}")
    default, codes, param = raw["default"], raw["codes"], raw.get("param")
    source = SdStatusSource(raw["from"])
    if type(default) is not int:
        raise ValueError(f"sd_status_groups default group {default!r} is no group")
    if not isinstance(codes, dict) or not all(
        isinstance(k, str) and _STATUS_TEXT.fullmatch(k) and type(v) is int
        for k, v in codes.items()
    ):
        raise TypeError("sd_status_groups codes are not status -> group")
    if param is not None and (type(param) is not int or not 0 < param < 2**16):
        raise ValueError(f"sd_status_groups param {param!r} is no parameter id")
    if param is not None and source is not SdStatusSource.ANSWER:
        raise ValueError(f"sd_status_groups param {param} on a table not read from the answer")
    return SdStatusGroups({int(k): v for k, v in codes.items()}, default, param, source)


def _battery_of(items: object) -> tuple[BatteryRead, ...]:
    """The checked ``battery`` list of a settings file."""
    if not isinstance(items, list):
        raise TypeError("battery is not a list")
    reads: list[BatteryRead] = []
    for item in items:
        if not isinstance(item, dict) or set(item) - {"param", "levels"}:
            raise TypeError("a battery read is not {param, levels}")
        param, levels = item.get("param"), item.get("levels", {})
        if type(param) is not int or not 0 < param < 2**16:
            raise ValueError(f"battery param {param!r} is no parameter id")
        if not isinstance(levels, dict) or not all(
            v is None or type(v) is int for v in levels.values()
        ):
            raise TypeError(f"battery levels of {param} are not text -> level or null")
        if any(r.param == param for r in reads):
            raise ValueError(f"battery param {param} listed twice")
        reads.append(BatteryRead(param, MappingProxyType(dict(levels))))
    return tuple(reads)


def _resolved(code: str, context: str | None) -> Mapping[str, Setting]:
    """The settings of ``code`` in ``context`` (None: the base), as checked and built
    when the file was loaded; a context the file does not name reads the base."""
    model = _load(code)
    if not model.entries:
        return MappingProxyType({})
    return model.contexts.get(context, model.contexts[None])


def _source_version(data: Mapping[str, Any]) -> int | None:
    source = data.get("source")
    version = source.get("td_version") if isinstance(source, dict) else None
    return version if isinstance(version, int) and not isinstance(version, bool) else None


def _entries(code: str, data: Any) -> dict[str, dict[str, Any]]:
    """The checked top level of a settings file: its entries by identifier."""
    if not isinstance(data, dict):
        raise TypeError("not a JSON object")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"schema_version {data.get('schema_version')!r} is not {SCHEMA_VERSION}")
    if data.get("product_code") != code:
        raise ValueError(f"product_code {data.get('product_code')!r} is not {code}")
    entries = data["settings"]
    if not isinstance(entries, dict):
        raise TypeError("settings is not an object")
    if not all(isinstance(e, dict) for e in entries.values()):
        raise TypeError("a setting is not an object")
    return {k: e for k, e in entries.items() if IDENTIFIER.fullmatch(k)}


def _context_names(entries: Mapping[str, Mapping[str, Any]]) -> set[str]:
    """Every context the entries' ``contexts`` items name."""
    names: set[str] = set()
    for key, entry in entries.items():
        items = entry.get("contexts") or []
        if not isinstance(items, list):
            raise TypeError(f"{key}: contexts is not a list")
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("names"), list):
                raise TypeError(f"{key}: a contexts item has no names")
            if not isinstance(item.get("entry"), dict):
                raise TypeError(f"{key}: a contexts item has no entry")
            names.update(str(n) for n in item["names"])
    return names


def _changes(entry: Mapping[str, Any], context: str | None) -> bool:
    """Whether a ``contexts`` item of ``entry`` names ``context``."""
    return any(context in item["names"] for item in entry.get("contexts") or ())


def _in_context(entry: Mapping[str, Any], context: str | None) -> dict[str, Any]:
    """``entry`` with the fields its ``contexts`` item for ``context`` changes; a null
    field there is absent in that context."""
    out = {k: v for k, v in entry.items() if k != "contexts"}
    if context is None:
        return out
    for item in entry.get("contexts") or ():
        if context in item["names"]:
            for k, v in item["entry"].items():
                if v is None:
                    out.pop(k, None)
                else:
                    out[k] = v
    return out


def _parse(
    code: str,
    entries: Mapping[str, Mapping[str, Any]],
    context: str | None,
    base: Mapping[str, Setting] | None = None,
) -> dict[str, Setting]:
    """The checked settings of ``entries`` in ``context``; with ``base`` (the base
    context's settings), an entry the context does not change is taken from it."""
    settings = {
        key: base[key]
        if base is not None and not _changes(e, context)
        else _setting(code, key, _in_context(e, context))
        for key, e in entries.items()
    }
    for key, setting in settings.items():
        if setting.variant_of is None:
            continue
        primary = settings.get(setting.variant_of)
        if primary is None:
            raise ValueError(f"{key}: variant_of {setting.variant_of!r} is not a setting")
        if primary.section != setting.section:
            raise ValueError(f"{key}: section {setting.section!r} is not its primary's")
        if setting._variants:
            raise ValueError(f"{key}: a variant lists variants")
    for key, setting in settings.items():
        for rule in setting._variants:
            member = settings.get(rule.key) if rule.key is not None else None
            if (
                rule.key is not None
                and rule.key != key
                and (member is None or member.variant_of != key)
            ):
                raise ValueError(f"{key}: variant {rule.key!r} is not one of its variants")
    return settings


def _view_spec(view: Any) -> tuple[int | str | None, Mapping[str, Value]] | None:
    """A read's ``view`` object as ``(by, quality -> value)``; None when absent."""
    if view is None:
        return None
    if not isinstance(view, dict) or not isinstance(view.get("map"), dict):
        raise TypeError("read.view is not {by, map}")
    by = view.get("by")
    if not (by is None or by == _CUR_MODE or (isinstance(by, int) and not isinstance(by, bool))):
        raise ValueError(f"read.view.by {by!r}")
    qualities = {str(k): _scalar(v, "read view value") for k, v in view["map"].items()}
    return by, MappingProxyType(qualities)


def _span_spec(raw: Any) -> tuple[str, str, Mapping[str, Value]] | None:
    """A read's ``span`` (absent: None): ``{"member": end, "start": start, "map": {seconds:
    value}}``."""
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) != {"member", "start", "map"}:
        raise TypeError("read.span is not {member, start, map}")
    end, start, by = raw["member"], raw["start"], raw["map"]
    if not isinstance(end, str) or not isinstance(start, str) or not isinstance(by, dict):
        raise TypeError("read.span is not {member: text, start: text, map: object}")
    if not all(isinstance(k, str) and _WHOLE_TEXT.fullmatch(k) for k in by):
        raise ValueError(f"read.span map keys {sorted(by)} are not whole seconds")
    return end, start, MappingProxyType({k: _scalar(v, "read span value") for k, v in by.items()})


def _zone_read(
    raw: Any, kind: SettingKind, values: tuple[Value, ...]
) -> tuple[bool, int | None, bool]:
    """A read's ``zone`` (absent: no zone read) as ``(zone read, angle, mode read)``:
    ``{"angle": 1-8 or null}`` on an enum of radar distances, ``{"mode": true}`` on an
    enum of the zone's modes."""
    if raw is None:
        return False, None, False
    if isinstance(raw, dict) and set(raw) == {"mode"} and raw["mode"] is True:
        if kind is not SettingKind.ENUM or tuple(values) != MODES:
            raise ValueError(f"read.zone mode on a setting that is no enum of {list(MODES)}")
        return True, None, True
    if not isinstance(raw, dict) or set(raw) != {"angle"}:
        raise TypeError(f"read.zone is not {{angle}} or {{mode: true}}: {raw!r}")
    angle = raw["angle"]
    if angle is not None and (isinstance(angle, bool) or angle not in range(1, len(ANGLES) + 1)):
        raise ValueError(f"read.zone angle {angle!r} is not 1-{len(ANGLES)}")
    if kind is not SettingKind.ENUM or not values or not set(values) <= set(DISTANCES):
        raise ValueError(f"read.zone on a setting that is no enum of {list(DISTANCES)}")
    return True, angle, False


def _member_name(raw: Any) -> str | None:
    """A read's ``member`` (absent: None): the name of the stored object's member."""
    if raw is None:
        return None
    if not isinstance(raw, str) or not raw:
        raise TypeError(f"read.member is not a member name: {raw!r}")
    return raw


def _members_spec(raw: Any, kind: SettingKind) -> Mapping[str, tuple[int, str | None]] | None:
    """A read's ``members`` (absent: None), on an ``OBJECT`` only:
    ``{name: {"param": id, "as": "flag"}}`` or ``{name: {"param": id, "member": text}}``."""
    if raw is None:
        return None
    if kind is not SettingKind.OBJECT:
        raise ValueError("read.members on a setting that is no object")
    if not isinstance(raw, dict) or not raw:
        raise TypeError("read.members is not a non-empty object")
    out: dict[str, tuple[int, str | None]] = {}
    for name, spec in raw.items():
        param = spec.get("param") if isinstance(spec, dict) else None
        if isinstance(param, bool) or not isinstance(param, int):
            raise TypeError(f"read member {name!r} has no parameter")
        if spec.get("as") == "flag" and "member" not in spec:
            out[str(name)] = (param, None)
        elif isinstance(spec.get("member"), str) and "as" not in spec:
            out[str(name)] = (param, spec["member"])
        else:
            raise ValueError(f"read member {name!r}: {spec!r}")
    return MappingProxyType(out)


def _recipe(entry: Mapping[str, Any], key: str) -> Recipe | None:
    raw = entry.get(key)
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise TypeError(f"{key} is not an object")
    return MappingProxyType(raw)


def _table(entry: Mapping[str, Any], key: str) -> Mapping[str, Recipe] | None:
    raw = entry.get(key)
    if raw is None:
        return None
    if not isinstance(raw, dict) or not all(isinstance(r, dict) for r in raw.values()):
        raise TypeError(f"{key} is not an object of recipes")
    return MappingProxyType({k: MappingProxyType(r) for k, r in raw.items()})


def _scalar(raw: Any, what: str) -> Value:
    if not isinstance(raw, bool | int | float | str):
        raise TypeError(f"{what} is not a scalar: {raw!r}")
    return raw


def _optional_number(entry: Mapping[str, Any], key: str) -> int | float | None:
    raw = entry.get(key)
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int | float):
        raise TypeError(f"{key} is not a number")
    return raw


def _optional_str(entry: Mapping[str, Any], key: str) -> str | None:
    raw = entry.get(key)
    if raw is not None and not isinstance(raw, str):
        raise TypeError(f"{key} is not a string")
    return raw


def _unit(raw: Any) -> SettingUnit | None:
    if raw is None:
        return None
    try:
        return SettingUnit(raw)
    except ValueError:
        return None


def _join_note(note: str | None, extra: str) -> str:
    return extra if not note else f"{note}; {extra}"


def _control_fields(
    kind: SettingKind, entry: Mapping[str, Any], rw: bool
) -> tuple[SettingControl | None, Mapping[str, int], int | None]:
    """``control``, ``flags`` and ``bit`` of an entry, checked against its kind.

    An ``rw`` entry carries a control its kind allows (``OTHER`` none); ``flags`` names
    at least one member, each with a positive bit; ``bit`` is a single positive bit on
    a ``BOOL`` only.
    """
    raw = entry.get("control")
    control = None if raw is None else SettingControl(raw)
    allowed = CONTROLS_BY_KIND[kind]
    if rw and allowed and control not in allowed:
        raise ValueError(f"control {raw!r} for kind {kind.value}")
    if control is not None and control not in allowed:
        raise ValueError(f"control {raw!r} for kind {kind.value}")
    flags: dict[str, int] = {}
    if kind is SettingKind.FLAGS:
        members = entry.get("flags")
        if not isinstance(members, dict) or not members:
            raise ValueError("flags setting names no members")
        for name, bits in members.items():
            if isinstance(bits, bool) or not isinstance(bits, int) or bits <= 0:
                raise ValueError(f"flag {name!r} has no bit")
            flags[str(name)] = bits
    bit = entry.get("bit")
    if bit is not None and (
        kind is not SettingKind.BOOL
        or isinstance(bit, bool)
        or not isinstance(bit, int)
        or bit <= 0
        or bit & (bit - 1)
    ):
        raise ValueError(f"bit {bit!r} on a {kind.value} setting")
    return control, MappingProxyType(flags), bit


def _setting(code: str, key: str, entry: Any) -> Setting:
    if not isinstance(entry, dict):
        raise TypeError(f"{key}: not an object")
    try:
        return _build(code, key, entry)
    except (KeyError, TypeError, ValueError) as err:
        raise type(err)(f"{key}: {err}") from err


def _no_default(read: Any) -> bool:
    """A read's ``no_default`` flag (False when absent): a status only the device reports."""
    flag = read.get("no_default", False) if isinstance(read, dict) else False
    if not isinstance(flag, bool):
        raise TypeError("read.no_default is not a bool")
    return flag


def _flag(entry: dict[str, Any], name: str) -> bool:
    """An optional bool field (False when absent)."""
    value = entry.get(name, False)
    if not isinstance(value, bool):
        raise TypeError(f"{name} is not a bool")
    return value


def _structured(entry: dict[str, Any], kind: SettingKind) -> bool:
    """The ``structured`` flag; an ``OBJECT`` setting's file must set it."""
    structured = _flag(entry, "structured")
    if kind is SettingKind.OBJECT and not structured:
        raise ValueError("an object setting without structured")
    return structured


def _build(code: str, key: str, entry: dict[str, Any]) -> Setting:
    kind = SettingKind(entry["kind"])
    access = entry["access"]
    if access not in ("rw", "ro"):
        raise ValueError(f"access {access!r}")
    values = tuple(_scalar(v, "value") for v in entry.get("values") or ())
    by_key = {_value_key(v): v for v in values}
    labels_raw = entry.get("labels") or {}
    if not isinstance(labels_raw, dict):
        raise TypeError("labels is not an object")
    labels: dict[Value, str] = {}
    for k, title in labels_raw.items():
        number = _number(k)
        labels[by_key.get(k, k if number is None else number)] = str(title)
    read = entry.get("read")
    read_param: int | None = None
    read_map: dict[str, Value] | None = None
    read_fallback: Value | None = None
    read_view = None
    read_members = None
    read_span = None
    read_member = None
    zone: tuple[bool, int | None, bool] = (False, None, False)
    if read is not None:
        if not isinstance(read, dict) or not isinstance(read.get("param"), int):
            raise TypeError("read is not {param, map}")
        read_param = read["param"]
        if read.get("map") is not None:
            read_map = {str(k): _scalar(v, "read value") for k, v in read["map"].items()}
        read_view = _view_spec(read.get("view"))
        read_members = _members_spec(read.get("members"), kind)
        read_span = _span_spec(read.get("span"))
        read_member = _member_name(read.get("member"))
        zone = _zone_read(read.get("zone"), kind, values)
        if read.get("fallback") is not None:
            read_fallback = _scalar(read["fallback"], "read fallback")
    when = entry.get("applies_when")
    applies_when = None
    if when is not None:
        if not (isinstance(when, list) and len(when) == 2 and isinstance(when[0], str)):
            raise TypeError("applies_when is not [identifier, value]")
        applies_when = (when[0], _scalar(when[1], "applies_when value"))
    order = entry.get("order")
    if order is not None and (isinstance(order, bool) or not isinstance(order, int)):
        raise TypeError("order is not an int")
    section = entry["section"]
    if section not in _SECTION_ORDER:
        raise ValueError(f"section {section!r} is not in the catalogue")
    role = SettingRole(entry["role"])
    shown = None if entry.get("shown") is None else SettingShown(entry["shown"])
    default = entry.get("default")
    name = _optional_str(entry, "name")
    variant_of = _optional_str(entry, "variant_of")
    if variant_of is not None and (variant_of == key or not IDENTIFIER.fullmatch(variant_of)):
        raise ValueError(f"variant_of {variant_of!r}")
    advanced = _flag(entry, "advanced")
    structured = _structured(entry, kind)
    write = _recipe(entry, "write")
    table = _table(entry, "write_table")
    split = _checked_split(read, [write, *(table or {}).values()])
    writable = access == "rw"
    note = _optional_str(entry, "note")
    refusal = None
    if writable:
        if key == _GUARD_MODE_KEY:
            refusal = _GUARD_MODE_NOTE
        else:
            refusal = _TYPED_WRITES.get(key) or _first_refusal(
                [write, *(table or {}).values()], domain=entry.get("domain") is not None
            )
    if refusal is not None:
        writable, note = False, _join_note(note, refusal)
    control, flags, bit = _control_fields(kind, entry, access == "rw")
    flag_meanings = _flag_meanings(entry.get("flag_meanings"), flags)
    unit = _unit(entry.get("unit"))
    raw_meaning = _optional_str(entry, "meaning")
    meaning = unit_meaning(unit) if raw_meaning is None else SettingMeaning(raw_meaning)
    domain = _optional_str(entry, "domain")
    if domain is not None:
        if kind is not SettingKind.STRING or values:
            raise ValueError(f"domain {domain!r} on a {kind.value} setting with values")
        values = _domain_values(domain)
        if writable and control is not SettingControl.SELECT:
            raise ValueError(f"domain {domain!r} needs control select")
    elif kind is SettingKind.STRING and control is SettingControl.SELECT:
        raise ValueError("control select on a string setting needs a domain")
    return Setting(
        key=key,
        product_code=code,
        name=name or setting_name(key),
        kind=kind,
        values=values,
        minimum=_optional_number(entry, "min"),
        maximum=_optional_number(entry, "max"),
        step=_optional_number(entry, "step"),
        unit=unit,
        default=None if default is None else _scalar(default, "default"),
        labels=MappingProxyType(labels),
        writable=writable,
        readable=read_param is not None,
        group=_optional_str(entry, "group"),
        order=order,
        page=_optional_str(entry, "page"),
        section=section,
        role=role,
        shown=shown,
        structured=structured,
        applies_when=applies_when,
        note=note,
        variant_of=variant_of,
        advanced=advanced,
        control=control if writable else None,
        flags=flags,
        bit=bit,
        domain=domain,
        meaning=meaning,
        flag_meanings=flag_meanings,
        _write=write,
        _write_table=table,
        _read_param=read_param,
        _read_map=None if read_map is None else MappingProxyType(read_map),
        _read_fallback=_read_fallback(read_fallback, kind, values),
        _no_default=_no_default(read),
        _read_view=read_view,
        _read_span=read_span,
        _read_members=read_members,
        _read_member=read_member,
        _read_zone=zone[0],
        _zone_angle=zone[1],
        _zone_mode=zone[2],
        _write_params=_template_params([write, *(table or {}).values()]),
        _split=split,
        _stored_params=(
            _template_zones([write, *(table or {}).values()])
            if split is None or read_param is None
            else frozenset({read_param})
        ),
        _variants=_variant_rules(entry.get("variants")),
        _owner_members=frozenset(_account_members(write)) if write is not None else frozenset(),
    )


def _flag_meanings(raw: Any, flags: Mapping[str, int]) -> Mapping[str, SettingMeaning]:
    """A ``FLAGS`` setting's ``flag_meanings`` (absent: none): members of ``flags``, each
    with a binary meaning."""
    if raw is None:
        return MappingProxyType({})
    if not isinstance(raw, dict) or not raw:
        raise ValueError("flag_meanings is not an object naming members")
    out: dict[str, SettingMeaning] = {}
    for member, name in raw.items():
        meaning = SettingMeaning(name)
        if member not in flags or meaning not in BINARY_MEANINGS:
            raise ValueError(f"flag meaning {member!r}: {name!r}")
        out[member] = meaning
    return MappingProxyType(out)


def _read_fallback(
    value: Value | None, kind: SettingKind, values: tuple[Value, ...]
) -> Value | None:
    """A read's ``fallback``: the enum value read for any reported value outside the
    values (the app's screen shows it so); ValueError on another kind or another value."""
    if value is None:
        return None
    if kind is not SettingKind.ENUM or not any(_same(v, value) for v in values):
        raise ValueError(f"read fallback {value!r} is not one of the enum's values")
    return value


def _variant_rules(raw: Any) -> tuple[VariantRule, ...]:
    """A primary's ``variants`` (absent: none)."""
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise TypeError("variants is not a list")
    rules = []
    for item in raw:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise TypeError(f"variant {item!r} has no id")
        key = item.get("key")
        if key is not None and not isinstance(key, str):
            raise TypeError(f"variant {item['id']}: key is not a string")
        rules.append(
            VariantRule(
                identifier=item["id"],
                key=key,
                read_conditions=groups_of(item.get("read_conditions")),
            )
        )
    return tuple(rules)
