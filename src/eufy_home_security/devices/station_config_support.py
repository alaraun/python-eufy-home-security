"""Which station configuration features a station model offers, and how well that is proven.

``_station_config_data.py`` is written by ``scripts/gen_station_config.py`` from the eufy
app's thing descriptions and product handlers, its HomeBase capability table and a
Remote Config snapshot. Per station model and :class:`StationFeature` it holds a grade
(*declared* when the app offers the feature on the model and its handler builds the
request the library sends, else *unknown* with the reason) and the data a consumer
needs: where the model keeps its per-mode tables (:class:`ModeTableStorage`), the
cross-camera tracking times, the app's firmware gates and the restart command. A second
table grades the mode tables of each camera and doorbell as its own station (no HomeBase);
where the app reaches such a device only over WebRTC (:func:`~.webrtc.app_webrtc_only`, by
serial and firmware) they are *unknown* whatever the table says.
*Verified* entries are hardware facts, kept here and traced in
``docs/reference/hardware-verification.md``. Pure lookups: no I/O.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from ..models import GuardMode
from ..p2p.mode_actions import FIELD_PARAMS, ModeTableField
from ..p2p.station_config_codecs import (
    CUSTOM_MODES,
    PRO_ALARM_MODE_TABLE_PARAMS,
    STORED_MODE_TABLE_PARAMS,
)
from ._station_config_data import (
    APP_VERSION,
    CROSS_CAMERA_INTERVALS,
    FEATURES,
    MIN_FIRMWARE,
    MODE_TABLE_PARAMS,
    MODE_TABLE_STORAGE,
    OWN_STATION_MODE_TABLES,
    REMOTE_CONFIG_TEMPLATE,
    RESTART_COMMAND,
)
from .app_models import APP_NO_OFF_MODE, APP_OFF_MODE_FIRMWARE
from .capabilities import PROFILES, Capability
from .support import Evidence, Support
from .types import serial_prefix
from .versions import remote_build_reached
from .webrtc import RouteDevice, app_webrtc_only


class StationFeature(StrEnum):
    """A station configuration feature, one per section a station settings UI shows."""

    GUARD_MODE = "guard_mode"
    """Switch the guard mode (1224)."""
    CUSTOM_MODES = "custom_modes"
    """Add, rename and delete Custom 1-3 (1256)."""
    SCHEDULE = "schedule"
    """The weekly mode schedule (1254) and the mode outside every slot (1257)."""
    MODE_TABLES = "mode_tables"
    """Per mode, what each paired device, or a camera that is its own station, does on a
    trigger (1255 action flags)."""
    MODE_DELAYS = "mode_delays"
    """Per mode, the entry (alarm) and exit (leaving) delays (1255 count-downs)."""
    CROSS_CAMERA = "cross_camera"
    """Cross-camera tracking: on/off (1065), assistance (1069), continuous tracking time
    (1070), the chosen cameras (1072)."""
    CROSS_CAMERA_GROUPS = "cross_camera_groups"
    """Cross-camera tracking groups (1073)."""
    ARMING_GROUPS = "arming_groups"
    """The app's Group Control: house-level groups that set several stations' modes."""
    RESTART = "restart"
    """Restart the station."""
    SOUND_ALARM = "sound_alarm"
    """Sound and stop the station's alarm (1201)."""
    WORKING_MODE = "working_mode"
    """The Wi-Fi radio profile, Standard or Performance (1296)."""

    @property
    def alarm_affecting(self) -> bool:
        """Whether a write changes how or whether the station alarms: a consumer
        confirms it with the user first (the library does not prompt)."""
        return self in ALARM_AFFECTING


ALARM_AFFECTING: Final[frozenset[StationFeature]] = frozenset(
    {
        StationFeature.GUARD_MODE,
        StationFeature.SCHEDULE,
        StationFeature.MODE_TABLES,
        StationFeature.MODE_DELAYS,
        StationFeature.ARMING_GROUPS,
        StationFeature.RESTART,
        StationFeature.SOUND_ALARM,
    }
)
"""Features whose writes change the alarm: the guard mode now or by schedule or group,
what sounds or records per mode, the delays, the alarm itself, and a restart (the
station does not alarm while it boots)."""


class ModeTableStorage(StrEnum):
    """Where a station keeps each mode's table after a 1255 write (the param the app
    updates); :func:`mode_table_params` gives the param per mode."""

    ACTION_PARAMS = "action_params"
    """One action param per mode: 1239 Away, 1225 Home, 1148-1150 Custom 1-3, 1177
    Disarmed; the delays live in each device's own params."""
    HB3_TABLES = "hb3_tables"
    """The whole table per mode as base64 JSON: 1158 Away, 1157 Home, 1159-1161 Custom
    1-3, 1177 Disarmed (see :data:`~..p2p.station_config_codecs.STORED_MODE_TABLE_PARAMS`)."""
    PRO_ALARM = "pro_alarm"
    """The professional-alarm params: 61301 Away, 61300 Home, 61307-61309 Custom 1-3,
    61306 Disarmed (see :data:`~..p2p.station_config_codecs.PRO_ALARM_MODE_TABLE_PARAMS`).
    The eufy app reads these models' tables from the devices' own per-mode params, as
    with :attr:`ACTION_PARAMS`; the library falls back to the stored copy."""


#: Hardware facts: (model, feature) -> evidence, each traced in the verification log.
_VERIFIED: Final[Mapping[tuple[str, StationFeature], Evidence]] = MappingProxyType(
    {
        ("T8030", StationFeature.GUARD_MODE): PROFILES["T8030"].capabilities[
            Capability.GUARD_MODE_WRITE
        ],
        ("T8030", StationFeature.CUSTOM_MODES): Evidence(
            Support.VERIFIED,
            "live 1256 create, rename and delete, each confirmed and checked in the eufy "
            "app, T8030 HomeBase 3 fw 3.8.7.4",
            "the station seeds an added mode's tables (cameras record and notification, "
            "sensors notification)",
        ),
        ("T8030", StationFeature.SCHEDULE): Evidence(
            Support.VERIFIED,
            "live 1254 write of the weekly slots, confirmed, checked in the eufy app and "
            "restored, T8030 HomeBase 3 fw 3.8.7.4",
            "the mode outside every slot (1257) declared",
        ),
        ("T8030", StationFeature.CROSS_CAMERA): Evidence(
            Support.VERIFIED,
            "live 1072 write of the chosen cameras + read-back, checked in the eufy app and "
            "restored, T8030 HomeBase 3 fw 3.8.7.4",
            "the tracking switches (1065, 1069, 1070) are settings, not written here",
        ),
        ("T8030", StationFeature.CROSS_CAMERA_GROUPS): Evidence(
            Support.VERIFIED,
            "live 1073 write of the groups + read-back, checked in the eufy app and "
            "restored, T8030 HomeBase 3 fw 3.8.7.4",
        ),
        ("T8030", StationFeature.MODE_TABLES): Evidence(
            Support.VERIFIED,
            "live 1255 write + read-back of one device's action mask per mode, "
            "T8030 HomeBase 3 fw 3.8.7.4",
            "one mask per write; the flag names are declared; Custom 2 and 3 not written",
        ),
        ("T8030", StationFeature.MODE_DELAYS): Evidence(
            Support.VERIFIED,
            "live 1255 write + read-back of the Home, Away and Custom 1 entry and exit "
            "delays, T8030 HomeBase 3 fw 3.8.7.4",
            "Custom 2 and 3 declared",
        ),
        ("T8030", StationFeature.ARMING_GROUPS): Evidence(
            Support.VERIFIED,
            "live library create, rename, member change and delete of a group, each checked "
            "in the eufy app, and an activation with the HomeBase already in the group's "
            "mode, in a house with a T8030 HomeBase 3 fw 3.8.7.4",
            "an activation that changes the guard mode is declared",
        ),
        ("T8030", StationFeature.RESTART): Evidence(
            Support.VERIFIED,
            "live library restart (1034): the station answered, rebooted and its session "
            "came back, T8030 HomeBase 3 fw 3.8.7.4",
        ),
        ("T8030", StationFeature.SOUND_ALARM): Evidence(
            Support.VERIFIED,
            "live library 1201 sound (30 s) and stop, each confirmed by the station's "
            "alarm-tone frame, the siren heard and then silent, T8030 HomeBase 3 fw 3.8.7.4",
            "the station acknowledges 1201 without a result",
        ),
    }
)

#: Read-only hardware observations: the feature's data was read, nothing written.
_READ_SEEN: Final[Mapping[tuple[str, StationFeature], str]] = MappingProxyType(
    {
        ("T8030", StationFeature.ARMING_GROUPS): "the group list read for a house with a "
        "T8030; not written or activated",
    }
)

_STORAGE: Final[Mapping[str, ModeTableStorage]] = MappingProxyType(
    {code: ModeTableStorage(value) for code, value in MODE_TABLE_STORAGE.items()}
)
_MODE_PARAMS: Final[Mapping[str, Mapping[GuardMode, int]]] = MappingProxyType(
    {
        code: MappingProxyType({GuardMode(mode): param for mode, param in params.items()})
        for code, params in MODE_TABLE_PARAMS.items()
    }
)


def app_version() -> str:
    """The eufy app build whose thing descriptions and handlers the table comes from."""
    return APP_VERSION


def remote_config_template() -> int:
    """The template version of the Remote Config snapshot the firmware gates come from."""
    return REMOTE_CONFIG_TEMPLATE


def station_config_models() -> tuple[str, ...]:
    """Every station product code the table lists, sorted; a model without a thing
    description on record is listed with every feature *unknown*."""
    return tuple(FEATURES)


def own_station_models() -> tuple[str, ...]:
    """Every camera and doorbell product code whose mode tables have a grade for the
    device as its own station (:func:`config_support`), sorted."""
    return tuple(OWN_STATION_MODE_TABLES)


def _key(product_code: str | None) -> str | None:
    return None if product_code is None else product_code.upper()


def is_station_model(product_code: str | None) -> bool:
    """Whether the table lists ``product_code`` as a station model (a HomeBase, an NVR).
    A station of any other model is a device that is its own station (a camera without a
    HomeBase), whose mode tables hold its own entry."""
    return _key(product_code) in FEATURES


_NO_OWN_DELAYS: Final = (
    "the eufy app offers no entry or exit delay on a device that is its own station"
)
_OWN_STATION_NOTE: Final = "not seen accepted by a device that is its own station"
_OWN_OVER_WEBRTC: Final = (
    "the eufy app sends arming_config to a {} over WebRTC, which this library does not implement"
)


def _own_station_support(
    code: str | None, feature: StationFeature, serial: str | None, firmware: str | None
) -> Evidence:
    """The grade of ``feature`` on a station that is no station model: the generated one
    for the mode tables of a camera or doorbell the app reaches over P2P, else *unknown*."""
    if code is not None and code in OWN_STATION_MODE_TABLES:
        if feature is StationFeature.MODE_DELAYS:
            return Evidence(Support.UNKNOWN, _NO_OWN_DELAYS)
        if feature is StationFeature.MODE_TABLES:
            grade, source = OWN_STATION_MODE_TABLES[code]
            if Support(grade) is not Support.DECLARED:
                return Evidence(Support(grade), source)
            route = RouteDevice(serial=serial or "", product_code=code, firmware=firmware)
            if app_webrtc_only(route):
                return Evidence(Support.UNKNOWN, _OWN_OVER_WEBRTC.format(code))
            return Evidence(Support.DECLARED, source, _OWN_STATION_NOTE)
    return Evidence(Support.UNKNOWN, f"{code or 'this model'} is not a station model on record")


def _version(text: str) -> tuple[int, ...] | None:
    parts = text.strip().split(".")
    return tuple(int(p) for p in parts) if all(p.isdigit() for p in parts) else None


def min_firmware(product_code: str | None, feature: StationFeature) -> str | None:
    """The lowest station firmware the eufy app offers ``feature`` on, or None (no gate
    on record)."""
    code = _key(product_code)
    return None if code is None else MIN_FIRMWARE.get(code, {}).get(feature.value)


def config_support(
    product_code: str | None,
    feature: StationFeature,
    *,
    firmware: str | None = None,
    serial: str | None = None,
) -> Evidence:
    """How well ``feature`` is supported on a station of ``product_code``.

    *Verified* from a hardware check on that model; else the generated grade:
    *declared* when the eufy app offers the feature on the model and its handler builds
    the request the library sends, *unknown* with the reason otherwise. With
    ``firmware``, a station below the app's gate (:func:`min_firmware`) is *unknown*, a
    verified feature too; a firmware string that is not dotted numbers is not compared.

    The ``product_code`` of a camera or doorbell asks for that device as its own station
    (no HomeBase): :attr:`~StationFeature.MODE_TABLES` has a generated grade there, which
    covers the device's own entry, and every other feature is *unknown*. The grade is
    *unknown* too where the eufy app reaches the device only over WebRTC
    (:func:`~.webrtc.app_webrtc_only`), which can depend on its ``serial`` and
    ``firmware``: without a firmware the rule reads a version below every other, without a
    serial every serial condition as met. ``serial`` changes no station model's answer.
    """
    code = _key(product_code)
    if code is None or code not in FEATURES:
        return _own_station_support(code, feature, serial, firmware)
    verified = _VERIFIED.get((code, feature))
    grade, source = FEATURES[code][feature.value]
    support = Support(grade)
    gate = min_firmware(code, feature)
    if verified is not None and gate is None:
        return verified
    if support is Support.DECLARED and gate is not None and firmware is not None:
        have, need = _version(firmware), _version(gate)
        if have is not None and need is not None and have < need:
            return Evidence(
                Support.UNKNOWN,
                f"the eufy app offers {feature.value} on a {code} from firmware {gate}; "
                f"this station runs {firmware}",
            )
    if verified is not None:
        support, source = verified.support, verified.source
    notes = [n for n in (verified.note if verified else _READ_SEEN.get((code, feature)),) if n]
    if gate is not None:
        notes.append(f"the eufy app offers it from firmware {gate}")
    return Evidence(support, source, "; ".join(notes))


def mode_table_storage(product_code: str | None) -> ModeTableStorage | None:
    """Where the model keeps its per-mode tables; None when not on record. A camera or
    doorbell whose mode tables are supported on its own (:func:`config_support` without a
    firmware) keeps them in its own action params."""
    code = _key(product_code)
    if code is None:
        return None
    if code in FEATURES:
        return _STORAGE.get(code)
    own = config_support(code, StationFeature.MODE_TABLES)
    return ModeTableStorage.ACTION_PARAMS if own.support is Support.DECLARED else None


def mode_table_params(product_code: str | None) -> Mapping[GuardMode, int]:
    """The param holding each mode's table (Away, Home, Custom 1-3, Disarmed) on the
    model, as its handler updates it after a 1255 write; on a camera or doorbell that is
    its own station, the device's action params (no Disarmed). Empty when not on record."""
    if not is_station_model(product_code) and mode_table_storage(product_code) is not None:
        return FIELD_PARAMS[ModeTableField.ACTION]
    code = _key(product_code)
    return MappingProxyType({}) if code is None else _MODE_PARAMS.get(code, MappingProxyType({}))


def stored_mode_table_params(product_code: str | None) -> Mapping[GuardMode, int]:
    """The station params the library reads a stored copy of each mode's whole table
    from: 61300-61309 on a :attr:`ModeTableStorage.PRO_ALARM` model, else the HomeBase 3
    layout 1157-1161 / 1177 (every other model, and a model not on record)."""
    if mode_table_storage(product_code) is ModeTableStorage.PRO_ALARM:
        return PRO_ALARM_MODE_TABLE_PARAMS
    return STORED_MODE_TABLE_PARAMS


def max_custom_modes(product_code: str | None) -> int:
    """How many custom modes the model offers: 3 where :attr:`StationFeature.CUSTOM_MODES`
    is not *unknown*, else 0."""
    evidence = config_support(product_code, StationFeature.CUSTOM_MODES)
    return 0 if evidence.support is Support.UNKNOWN else len(CUSTOM_MODES)


def cross_camera_intervals(product_code: str | None) -> tuple[int, ...]:
    """The continuous tracking times (seconds) the model's thing description offers for
    1070, in the app's order; empty without cross-camera tracking."""
    code = _key(product_code)
    return () if code is None else CROSS_CAMERA_INTERVALS.get(code, ())


#: Serial prefixes the eufy app leaves out of a station's cross-camera camera list: its
#: sensors, keypads and sirens. The product handlers' filter, plus T870G, which the app's
#: own list also leaves out.
CROSS_CAMERA_EXCLUDED_PREFIXES: Final = frozenset(
    {
        "T8900", "T8910", "T8920", "T8931", "T8960", "T8970", "T870G", "T90C0", "T90E0",
        "T90F0", "T90G0", "T90K0", "T90M0", "T90P0", "T90R0", "T90R1", "T90S0",
    }
)  # fmt: skip
CROSS_CAMERA_ELIGIBLE_EVIDENCE: Final = Evidence(
    Support.DECLARED,
    f"eufy app {APP_VERSION}: the cross-camera camera list and the product handlers' "
    "device filter for 1072",
    "the app lists every device paired to the station except the excluded prefixes",
)


def cross_camera_candidate(serial: str | None) -> bool:
    """Whether a device paired to a station can be chosen for cross-camera tracking
    (1072, 1073): every device whose serial prefix the eufy app does not leave out
    (:data:`CROSS_CAMERA_EXCLUDED_PREFIXES`), as the app's list offers it."""
    if not serial:
        return False
    return serial_prefix(serial) not in CROSS_CAMERA_EXCLUDED_PREFIXES


def cross_camera_eligible(serials: Iterable[str | None]) -> tuple[str, ...]:
    """The serials of ``serials`` (the devices paired to one station) that cross-camera
    tracking can follow (:func:`cross_camera_candidate`), in their order."""
    return tuple(s for s in serials if s is not None and cross_camera_candidate(s))


#: The cloud ``device_type`` of a keypad paired to a station.
KEYPAD_DEVICE_TYPE: Final = 11


def adds_off_mode(serial: str, firmware: str | None, device_types: Iterable[int]) -> bool:
    """Whether the eufy app adds the Off guard mode (6) to a station's mode list when the
    list the station stores (param 1256) lacks it: a keypad is among the paired devices
    (their cloud ``device_types``), the station's ``firmware`` reaches
    :data:`~.app_models.APP_OFF_MODE_FIRMWARE` and its ``serial`` has no prefix of
    :data:`~.app_models.APP_NO_OFF_MODE`. Declared (eufy app)."""
    return (
        KEYPAD_DEVICE_TYPE in device_types
        and remote_build_reached(firmware or "", APP_OFF_MODE_FIRMWARE)
        and serial_prefix(serial) not in APP_NO_OFF_MODE
    )


def restart_command(product_code: str | None) -> tuple[int, int | None] | None:
    """The model handler's restart request: ``(cmd, sub-command or None)``; None when
    the model offers no restart."""
    code = _key(product_code)
    return None if code is None else RESTART_COMMAND.get(code)
