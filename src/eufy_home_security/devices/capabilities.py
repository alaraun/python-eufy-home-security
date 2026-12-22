"""What each device model can do, and how well that is proven.

A :class:`DeviceProfile` is the per-model answer to "may the library offer this?".
Hardware without a profile gets the generic profile for its kind, where every
capability is ``UNKNOWN`` — it degrades to "not offered", never to a guess.
:func:`profile_for_serial` adds only what the eufy app's own data declares for the
model (live video, pan/tilt/zoom, the doorbell ring).
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from ..exceptions import ModelDataError
from ..models import (
    PARAM_BATTERY,
    PARAM_DEVICE_NAME,
    PARAM_EMMC_USED_PERCENT,
    PARAM_FIRMWARE,
    PARAM_HUB_NAME,
    PARAM_LAN_IP,
    PARAM_PIR_EVENT_MS,
    PARAM_SUB1G_RSSI,
    PARAM_WIFI_RSSI,
    GuardMode,
)
from ..p2p.params import GUARD_MODE_PARAM
from .garage import garage_evidence
from .live_open import app_version, library_live_open
from .locks import lock_evidence
from .model_settings import product_code_of
from .ptz import app_version as ptz_app_version
from .ptz import ptz_form
from .recipes import PARENT_CONNECT_TYPES, ConnectType, PtzAction
from .support import Evidence, Support
from .types import MODELS, DeviceKind, DeviceModel, model_for_serial

_LOGGER = logging.getLogger(__name__)


class Capability(StrEnum):
    """A feature a device may offer."""

    GUARD_MODE_READ = "guard_mode_read"
    GUARD_MODE_WRITE = "guard_mode_write"
    PARAM_DUMP = "param_dump"
    LOCAL_EVENTS = "local_events"
    """Events pushed by the station over the P2P session."""
    CLOUD_EVENTS = "cloud_events"
    """Events relayed by the eufy cloud over FCM."""
    EVENT_HISTORY = "event_history"
    """The station's own event database, queried over P2P."""
    SNAPSHOT_FETCH = "snapshot_fetch"
    """An event's still image, fetched from the station's disk by path."""
    LIVE_KEYFRAME = "live_keyframe"
    LIVE_STREAM = "live_stream"
    RECORDING_DOWNLOAD = "recording_download"
    SETTINGS_WRITE = "settings_write"
    BATTERY = "battery"
    RSSI = "rssi"
    PIR_EVENT_TIME = "pir_event_time"
    """The time of a motion sensor's last PIR event (param 1605)."""
    PTZ_PRESETS = "ptz_presets"
    """Pan/tilt preset slots: read them, turn the camera to one, take its live image."""
    PTZ_CONTROL = "ptz_control"
    """Pan/tilt the camera by one step (6030); with :attr:`PTZ_PRESETS`, store or
    delete a slot (6032/6033)."""
    PTZ_ZOOM = "ptz_zoom"
    """Zoom the picture (6203) and follow the zoom the camera reports."""
    DOORBELL_RING = "doorbell_ring"
    """A doorbell button: its press arrives as
    :attr:`~..events.DetectionType.DOORBELL_PRESS` with the device's own serial, and the
    eufy app shows it as a ring (see :func:`ring_evidence`)."""
    LOCK = "lock"
    """A smart lock's state: locked, unlocked and the app's other lock states
    (:mod:`.locks`). Whether this client can lock and unlock a given lock depends on its
    command route, firmware and account: ask :meth:`~..client.EufySecurity.lock_control`."""
    GARAGE_DOOR = "garage_door"
    """The doors of a garage-door camera: their state and the open and close commands
    (:mod:`.garage`)."""


@dataclass(frozen=True, slots=True, kw_only=True)
class DeviceProfile:
    """The capabilities and readable parameters of one model.

    A model's settings come from its bundled settings file
    (:func:`~.model_settings.settings_of`), not from the profile.

    ``params`` names parameters of the device's block in the station's parameter
    dump (``dev_type`` 255 for the station, the channel for a sub-device).
    ``kind_markers`` are parameter ids whose presence on a block marks a device of
    this model's kind when its serial is unknown (see :func:`kind_from_params`).
    ``ptz_actions`` grades preset slot edits proven on the model's hardware; the
    others are graded from the generated data (``Station.ptz_action_support``).
    """

    model: str
    capabilities: Mapping[Capability, Evidence]
    params: Mapping[str, int]
    kind_markers: frozenset[int] = frozenset()
    ptz_actions: Mapping[PtzAction, Evidence] = MappingProxyType({})

    def support(self, capability: Capability) -> Support:
        """The support status of ``capability``; ``UNKNOWN`` when not listed."""
        evidence = self.capabilities.get(capability)
        return Support.UNKNOWN if evidence is None else evidence.support


_HB3 = "T8030 HomeBase 3"
_CAM3 = "T8160 eufyCam 3"

# Every VERIFIED entry is traced in docs/reference/hardware-verification.md
# (tests/devices/test_capabilities.py keeps the two in step).
_T8030 = DeviceProfile(
    model="T8030",
    capabilities=MappingProxyType(
        {
            Capability.PARAM_DUMP: Evidence(
                Support.VERIFIED, f"live P2P parameter dump, {_HB3} fw 3.8.6.0 and 3.8.7.4"
            ),
            Capability.GUARD_MODE_READ: Evidence(
                Support.VERIFIED,
                f"live: param 1224 in the parameter dump across app and P2P arms, {_HB3} fw 3.8.7.4",
                "a change is also reported over P2P (0x047f alarm-mode report); arming to the "
                "mode already in force is silent, so settle it by reading the dump",
            ),
            Capability.GUARD_MODE_WRITE: Evidence(
                Support.VERIFIED,
                f"live arm Away -> Home -> Away with dump read-back, {_HB3} fw 3.8.7.4",
                "commands must carry the station owner's account id",
            ),
            Capability.LOCAL_EVENTS: Evidence(
                Support.VERIFIED,
                f"live P2P push (cmd 2037) of camera detections, standalone probe client, {_HB3} fw 3.8.6.0 + {_CAM3}",
                "library delivery verified on fw 3.8.7.4 (verification log); guard-mode "
                "changes arrive as the separate 0x047f report",
            ),
            Capability.CLOUD_EVENTS: Evidence(
                Support.VERIFIED,
                f"live FCM delivery of arm/disarm: a standalone probe client, and through the library on {_HB3} "
                "fw 3.8.7.4 (about 1 s after the P2P report)",
                "the eufy app re-registering its push token can orphan ours: never the only "
                "source of state",
            ),
            Capability.EVENT_HISTORY: Evidence(
                Support.VERIFIED,
                f"live CMD_DATABASE 1306 query 10000 on history_record_info, {_HB3} fw 3.8.7.4",
                "a firmware update clears the history; query 10017 answers ERROR_NO_SUPPORT",
            ),
            Capability.SETTINGS_WRITE: Evidence(
                Support.VERIFIED,
                f"live write+read-back of time_system, {_HB3} fw 3.8.7.4",
                "the write+read-back proves the value persists; its meaning is confirmed by "
                "the eufy app showing the 24-hour clock while the station reported 1253 = 1 "
                "(seen in the eufy app)",
            ),
        }
    ),
    params=MappingProxyType(
        {
            "guard_mode": GUARD_MODE_PARAM,
            "name": PARAM_HUB_NAME,
            "lan_ip": PARAM_LAN_IP,
            "emmc_used_percent": PARAM_EMMC_USED_PERCENT,
            "sub_device_serials": 1072,
            "country_code": 14000,
        }
    ),
)

_T8010 = DeviceProfile(
    model="T8010",
    capabilities=MappingProxyType(
        {
            Capability.LOCAL_EVENTS: Evidence(
                Support.UNKNOWN,
                "no detection push over P2P observed from a T8010 HomeBase 2",
                "its cameras' detections arrive through cloud push",
            ),
        }
    ),
    params=MappingProxyType({}),
)

_T8160 = DeviceProfile(
    model="T8160",
    capabilities=MappingProxyType(
        {
            Capability.LOCAL_EVENTS: Evidence(
                Support.VERIFIED,
                f"live P2P push (cmd 2037) of person and vehicle detections, standalone probe client, {_CAM3} on {_HB3}",
            ),
            Capability.CLOUD_EVENTS: Evidence(
                Support.DECLARED,
                "app code relays detections over FCM",
                "not observed live: no detection happened during the FCM test window",
            ),
            Capability.SNAPSHOT_FETCH: Evidence(
                Support.VERIFIED,
                f"live IMAGE_NOTIFY 1308 fetch of a plain 640x360 JPEG, standalone probe client, {_CAM3} on "
                f"{_HB3} fw 3.8.6.0",
                "library fetch of thumb_path and crop_path verified on fw 3.8.7.4 (verification log)",
            ),
            Capability.LIVE_KEYFRAME: Evidence(
                Support.VERIFIED,
                f"live START_REALTIME_MEDIA 1003, 3840x2160 keyframe decoded, {_CAM3} on {_HB3}",
                "wakes a battery camera",
            ),
            Capability.LIVE_STREAM: Evidence(
                Support.VERIFIED,
                f"live HEVC 3840x2160 video + AAC audio decoded, {_CAM3} on {_HB3}",
                "few concurrent P2P sessions: idle extra sessions starve media opens",
            ),
            Capability.RECORDING_DOWNLOAD: Evidence(
                Support.VERIFIED,
                f"live DOWNLOAD_VIDEO 1024 of an event recording, {_CAM3} on {_HB3}",
            ),
            Capability.SETTINGS_WRITE: Evidence(
                Support.VERIFIED,
                f"live write+read-back, {_CAM3} on {_HB3} fw 3.8.7.4",
                "rests on pir_sensitivity, motion_sensitivity, retrigger_interval, clip_length, "
                "speaker_volume, streaming_quality and night_vision codes 0/1 (standalone probe "
                "client) and 2 and 3 (library), and power_mode codes 0-3 (library and a private "
                "probe, with the app label of each observed), written with read-back (keys as "
                "the verification log names them); the settings proven only by a write round "
                "trip are not part of the claim",
            ),
            Capability.BATTERY: Evidence(
                Support.VERIFIED, f"live parameter dump (param 1101), {_CAM3} fw 3.4.3.0"
            ),
            Capability.RSSI: Evidence(
                Support.VERIFIED, f"live parameter dump (param 1142), {_CAM3} fw 3.4.3.0"
            ),
        }
    ),
    params=MappingProxyType(
        {
            "battery": PARAM_BATTERY,
            "wifi_rssi": PARAM_WIFI_RSSI,
            "name": PARAM_DEVICE_NAME,
            "firmware": PARAM_FIRMWARE,
        }
    ),
    # SET_FLOODLIGHT_MANUAL_SWITCH / _BRIGHT_VALUE: present on a camera's block,
    # never on a sensor's. A camera without a light lacks them.
    kind_markers=frozenset({1400, 1401}),
)

_T8910_DUMPS = (
    "three live parameter dumps of a T8910 on a T8030 HomeBase 3 fw 3.8.7.4, from a "
    "sensor offline for months: the value never changed, so it is not proven to track"
)

_T8910 = DeviceProfile(
    model="T8910",
    capabilities=MappingProxyType(
        {
            Capability.BATTERY: Evidence(
                Support.DECLARED, "eufy app GET_BATTERY (param 1101)", _T8910_DUMPS
            ),
            Capability.RSSI: Evidence(
                Support.DECLARED,
                "eufy app GET_SUB1G_RSSI (param 1141), the sensor's only signal parameter",
                _T8910_DUMPS,
            ),
            Capability.PIR_EVENT_TIME: Evidence(
                Support.DECLARED,
                "eufy app MOTION_SENSOR_PIR_EVT (param 1605)",
                "epoch ms on the sensor's block in HomeBase 3 dumps; contributor "
                "observed advancing motion timestamps on T8910 fw 2.0.1.1 "
                "behind HomeBase 2; not a last-seen time",
            ),
        }
    ),
    params=MappingProxyType(
        {
            "battery": PARAM_BATTERY,
            "sub1g_rssi": PARAM_SUB1G_RSSI,
            "pir_event_ms": PARAM_PIR_EVENT_MS,
        }
    ),
    # MOTION_SENSOR_BAT_STATE, _PIR_EVT, _SET_PIR_SENSITIVITY: on a sensor's block only.
    kind_markers=frozenset({1601, PARAM_PIR_EVENT_MS, 1609}),
)


_T8170_SOLO = "T8170 Battery SoloCam, standalone, fw 3.3.5.4"

_T8170 = DeviceProfile(
    model="T8170",
    capabilities=MappingProxyType(
        {
            Capability.PARAM_DUMP: Evidence(
                Support.VERIFIED,
                f"live P2P parameter dump through the library, {_T8170_SOLO}",
                "the camera sleeps: it answers only once woken through its rendezvous servers",
            ),
            Capability.GUARD_MODE_READ: Evidence(
                Support.VERIFIED, f"live: param 1224 in the parameter dump, {_T8170_SOLO}"
            ),
            Capability.GUARD_MODE_WRITE: Evidence(
                Support.VERIFIED,
                f"live Disarmed -> Home -> Disarmed with dump read-back, {_T8170_SOLO}",
            ),
            Capability.LIVE_KEYFRAME: Evidence(
                Support.VERIFIED,
                f"live keyframe through the handler's 1700/1000 open, {_T8170_SOLO}",
                "the station's 1350/1003 open is taken but never streams on this camera",
            ),
            Capability.LIVE_STREAM: Evidence(
                Support.VERIFIED,
                f"live video through the handler's 1700/1000 open and bare 1004 stop, {_T8170_SOLO}",
            ),
            Capability.PTZ_PRESETS: Evidence(
                Support.VERIFIED,
                f"live preset query (6034) and go-to (6035) with a live image per preset, {_T8170_SOLO}",
                "the camera is left at the preset; read the slots while it is awake",
            ),
            Capability.PTZ_CONTROL: Evidence(
                Support.VERIFIED,
                f"live one-step pan/tilt (6030) and store/delete a slot (6032/6033), {_T8170_SOLO}",
                "at most 5 slots are stored; a store while full is receipted but does nothing",
            ),
            Capability.PTZ_ZOOM: Evidence(
                Support.VERIFIED,
                f"live picture zoom 1-12 (6203) with its echo, measured in the stream, {_T8170_SOLO}; "
                "4x and 8x also paired to a HomeBase 3 fw 3.8.7.4",
                "the library accepts 1-12; the camera caps near 14x; single view only; a go-to, "
                "the idle return or a reopened view resets it to 1x",
            ),
            Capability.SETTINGS_WRITE: Evidence(
                Support.VERIFIED,
                f"live write + independent dump read-back + restore through the library, "
                f"with the eufy app display checked, {_T8170_SOLO}",
                "rests on detection_sensitivity (6070), "
                "motion_detection_status (6040), led_on_off (6014), nightvision_type (1277), "
                "audio_recording_on_off (6012), ai_tracking_status (6016) and "
                "live_streaming_resolution (2730), app labels observed; disable_ptz_turn_switch "
                "(6248) and spotlight_switch (1400) round-tripped with the app label unobserved; "
                "the model's other settings are not part of "
                "the claim",
            ),
        }
    ),
    params=MappingProxyType({}),
    ptz_actions=MappingProxyType(
        {
            PtzAction.STORE: Evidence(
                Support.VERIFIED,
                f"live store into a slot (6032) with a preset read-back, {_T8170_SOLO}",
                "at most 5 slots are stored; a store while full is receipted but does nothing",
            ),
            PtzAction.DELETE: Evidence(
                Support.VERIFIED,
                f"live slot delete (6033) with a preset read-back, {_T8170_SOLO}",
            ),
            PtzAction.SET_DEFAULT: Evidence(
                Support.VERIFIED,
                f"live default change (6242) with a preset read-back and restore, {_T8170_SOLO}",
            ),
            PtzAction.SLOT_PICTURE: Evidence(
                Support.VERIFIED,
                f"live slot picture read (6097), decoded to the slot's JPEG, {_T8170_SOLO}",
            ),
        }
    ),
)

_T8161_HANDLER = "T8161 handler"

_T8161 = DeviceProfile(
    model="T8161",
    capabilities=MappingProxyType(
        {
            Capability.LOCAL_EVENTS: Evidence(
                Support.UNKNOWN,
                "no detection push over P2P observed from a T8161",
                "the push is the station's: Station.local_detections_for grades it per device",
            ),
            Capability.CLOUD_EVENTS: Evidence(
                Support.DECLARED, "app code relays detections over FCM"
            ),
            Capability.SNAPSHOT_FETCH: Evidence(
                Support.DECLARED,
                "the HomeBase's IMAGE_NOTIFY 1308 fetch, a station command, not per model",
            ),
            Capability.LIVE_KEYFRAME: Evidence(
                Support.DECLARED,
                f"{_T8161_HANDLER} open/close recipes equal the T8160's (1350/1003, "
                "1350/1004); the live open is the HomeBase's 1003",
                "wakes a battery camera",
            ),
            Capability.LIVE_STREAM: Evidence(
                Support.DECLARED,
                f"{_T8161_HANDLER} open/close recipes equal the T8160's (1350/1003, "
                "1350/1004); the live open is the HomeBase's 1003",
            ),
            Capability.RECORDING_DOWNLOAD: Evidence(
                Support.DECLARED,
                "the HomeBase's DOWNLOAD_VIDEO 1024, a station command, not per model",
            ),
            Capability.SETTINGS_WRITE: Evidence(
                Support.DECLARED, "the T8161 thing description and handler (its settings file)"
            ),
            Capability.BATTERY: Evidence(
                Support.DECLARED, f"{_T8161_HANDLER} battery_value reads param 1101"
            ),
            Capability.RSSI: Evidence(
                Support.DECLARED,
                f"{_T8161_HANDLER} device_wifi_signal_strength reads param 1142",
            ),
        }
    ),
    params=MappingProxyType(
        {
            "battery": PARAM_BATTERY,
            "wifi_rssi": PARAM_WIFI_RSSI,
            "name": PARAM_DEVICE_NAME,
            "firmware": PARAM_FIRMWARE,
        }
    ),
)

_T8410_RSA = "reached over the RSA session variant, CONN_INIT version 1; not verified on hardware"

_T8410 = DeviceProfile(
    model="T8410",
    capabilities=MappingProxyType(
        {
            Capability.LIVE_KEYFRAME: Evidence(
                Support.DECLARED,
                "T8410 handler open_live_stream: the 1700/1000 open without extValue, "
                "and a bare 1004 stop",
                _T8410_RSA,
            ),
            Capability.LIVE_STREAM: Evidence(
                Support.DECLARED,
                "T8410 handler open_live_stream: the 1700/1000 open without extValue, "
                "and a bare 1004 stop",
                _T8410_RSA,
            ),
            Capability.PTZ_CONTROL: Evidence(
                Support.DECLARED,
                "T8410 handler ptz_action_control: 1700/6030 with cmd_type and rotate_type "
                "only (no zoom, no ivalue)",
                "one pan/tilt step only: the handler has no preset or picture-zoom actions; "
                + _T8410_RSA,
            ),
        }
    ),
    params=MappingProxyType({}),
)


def _register(registry: dict[str, DeviceProfile], *profiles: DeviceProfile) -> None:
    for entry in profiles:
        if entry.model in registry:
            raise ValueError(f"duplicate device profile {entry.model}")
        registry[entry.model] = entry


_profiles: dict[str, DeviceProfile] = {}
_register(_profiles, _T8030, _T8010, _T8160, _T8910, _T8170, _T8161, _T8410)

PROFILES: Final[Mapping[str, DeviceProfile]] = MappingProxyType(_profiles)

_GUARD_WRITE_LIVE = Evidence(
    Support.VERIFIED,
    "live guard-mode transitions through the library, T8030 HomeBase 3 fw 3.8.7.4",
    "each reported over P2P (0x047f) and read back from the parameter dump",
)

GUARD_MODE_EVIDENCE: Final[Mapping[GuardMode, Evidence]] = MappingProxyType(
    {
        GuardMode.AWAY: _GUARD_WRITE_LIVE,
        GuardMode.HOME: _GUARD_WRITE_LIVE,
        GuardMode.CUSTOM_1: _GUARD_WRITE_LIVE,
        GuardMode.OFF: Evidence(
            Support.DECLARED,
            "eufy app: a mode of the station's stored list, or of a station with a keypad",
            "written only where the app offers it; its report by a station is reported by a "
            "user (HomeBase 2 with a keypad)",
        ),
        GuardMode.DISARMED: _GUARD_WRITE_LIVE,
    }
)
"""Guard modes with recorded evidence; a mode not listed has none recorded."""

_NO_PROFILE = Evidence(Support.UNKNOWN, "no profile for this model")

KIND_MARKERS: Final[Mapping[DeviceKind, frozenset[int]]] = MappingProxyType(
    {
        kind: frozenset().union(
            *(p.kind_markers for p in PROFILES.values() if MODELS[p.model].kind is kind)
        )
        for kind in DeviceKind
    }
)
"""Every profile's kind markers, merged per kind (measured on one camera and one
sensor model only)."""

FALLBACK_PROFILES: Final[Mapping[DeviceKind, DeviceProfile]] = MappingProxyType(
    {
        kind: DeviceProfile(
            model=f"generic {kind}",
            capabilities=MappingProxyType(dict.fromkeys(Capability, _NO_PROFILE)),
            params=MappingProxyType({}),
            kind_markers=KIND_MARKERS[kind],
        )
        for kind in DeviceKind
    }
)


def kind_from_params(params: Mapping[int, object]) -> DeviceKind | None:
    """The device kind a sub-device block's parameters mark, for a block without a
    catalogued serial; ``None`` when no kind or more than one kind is marked.

    Prefer :func:`~.types.model_for_serial` whenever the serial is known.
    """
    kinds = [kind for kind, markers in KIND_MARKERS.items() if not markers.isdisjoint(params)]
    return kinds[0] if len(kinds) == 1 else None


def own_profile(serial: str) -> DeviceProfile | None:
    """The hand-written profile of a serial's model (:data:`PROFILES`), else the
    generic profile of its kind; ``None`` for a serial whose model is not catalogued."""
    model = model_for_serial(serial)
    if model is None:
        return None
    return PROFILES.get(model.model, FALLBACK_PROFILES[model.kind])


_LIVE_CAPABILITIES: Final = (Capability.LIVE_STREAM, Capability.LIVE_KEYFRAME)
_CONNECT_TYPES: Final = (ConnectType.SINGLE, *dict.fromkeys(PARENT_CONNECT_TYPES.values()))

PTZ_ACTIONS: Final[Mapping[Capability, tuple[str, ...]]] = MappingProxyType(
    {
        Capability.PTZ_CONTROL: ("ptz_action_control",),
        Capability.PTZ_PRESETS: ("query_preset_positions", "set_ptz_cruise_preview"),
        Capability.PTZ_ZOOM: ("set_picture_zoom",),
    }
)
"""The thing-model actions each pan/tilt/zoom capability sends (:mod:`.ptz`). A slot
store, delete, picture or default change needs its own action besides
:attr:`Capability.PTZ_PRESETS`."""

PTZ_ACTION_NEEDS: Final[Mapping[PtzAction, tuple[Capability, ...]]] = MappingProxyType(
    {
        PtzAction.STORE: (Capability.PTZ_PRESETS, Capability.PTZ_CONTROL),
        PtzAction.DELETE: (Capability.PTZ_PRESETS, Capability.PTZ_CONTROL),
        PtzAction.SET_DEFAULT: (Capability.PTZ_PRESETS,),
        PtzAction.SLOT_PICTURE: (Capability.PTZ_PRESETS, Capability.PTZ_CONTROL),
    }
)
"""The capabilities a camera needs, besides the action itself, before the library sends
each preset slot edit."""


_GENERATED_PROFILES: dict[tuple[int, str, str], DeviceProfile] = {}


def _with_generated(profile: DeviceProfile, product_code: str, model: DeviceModel) -> DeviceProfile:
    """Memoised :func:`_build_with_doors` of :func:`_build_with_ring` of
    :func:`_build_with_ptz` of :func:`_build_with_live`, keyed by the (module-level,
    immortal) profile."""
    key = (id(profile), product_code, model.model)
    if key not in _GENERATED_PROFILES:
        _GENERATED_PROFILES[key] = _build_with_doors(
            _build_with_ring(
                _build_with_ptz(_build_with_live(profile, product_code), product_code), model
            ),
            product_code,
        )
    return _GENERATED_PROFILES[key]


def _build_with_live(profile: DeviceProfile, product_code: str) -> DeviceProfile:
    """``profile`` with live video graded ``DECLARED`` where the library sends the open the
    product's handler sends under some connect type, where the eufy app streams it over
    P2P (:mod:`.live_open`; whether it does is per device, :mod:`.webrtc`); an entry the
    profile grades itself (other than ``UNKNOWN``) stands. ``profile`` itself when
    nothing changes."""
    open_entries = [
        c
        for c in _LIVE_CAPABILITIES
        if profile.capabilities.get(c, Evidence(Support.UNKNOWN, "")).support is Support.UNKNOWN
    ]
    where = [
        ct.value
        for ct in _CONNECT_TYPES
        if library_live_open(product_code, ct, over_webrtc=False) is not None
    ]
    if not where or not open_entries:
        return profile
    evidence = Evidence(
        Support.DECLARED,
        f"the {product_code} handler's open_live_stream is the library's open under "
        f"{', '.join(where)} (eufy app {app_version()})",
        "depends on the station: Station.live_support answers for one device and station",
    )
    capabilities = dict(profile.capabilities)
    capabilities.update(dict.fromkeys(open_entries, evidence))
    return replace(profile, capabilities=MappingProxyType(capabilities))


def _build_with_ptz(profile: DeviceProfile, product_code: str) -> DeviceProfile:
    """``profile`` with each pan/tilt/zoom capability graded ``DECLARED`` where the
    library sends every action of it (:data:`PTZ_ACTIONS`) as the product's handler does,
    under one connect type (:mod:`.ptz`); an entry the profile grades itself (other than
    ``UNKNOWN``) stands. ``profile`` itself when nothing changes."""
    graded: dict[Capability, Evidence] = {}
    for capability, actions in PTZ_ACTIONS.items():
        if profile.support(capability) is not Support.UNKNOWN:
            continue
        where = [
            ct.value
            for ct in _CONNECT_TYPES
            if all(ptz_form(product_code, action, ct) is not None for action in actions)
        ]
        if where:
            graded[capability] = Evidence(
                Support.DECLARED,
                f"the {product_code} handler's {' and '.join(actions)} "
                f"{'is' if len(actions) == 1 else 'are'} the library's recipe under "
                f"{', '.join(where)} (eufy app {ptz_app_version()})",
                "depends on the station: Station.ptz_support answers for one device and station",
            )
    if not graded:
        return profile
    return replace(profile, capabilities=MappingProxyType({**profile.capabilities, **graded}))


#: The eufy app's product category of its video smart locks
#: (:attr:`~.types.DeviceModel.categories`).
VIDEO_SMART_LOCK_CATEGORY: Final = "VideoSmartLock"


def ring_evidence(model: DeviceModel) -> Evidence | None:
    """How a doorbell press of ``model`` is known to ring; ``None`` when the eufy app names
    no doorbell button for it.

    The eufy app shows a press (``event_type`` 3103) as a ring for a video doorbell (the
    model's kind, :attr:`DeviceKind.DOORBELL`) and, the same way, for a video smart lock
    (product category ``VideoSmartLock``): ring notification, live view on answer.
    """
    if model.kind is DeviceKind.DOORBELL:
        source = "eufy app: a video doorbell's press (event 3103) is a ring"
    elif VIDEO_SMART_LOCK_CATEGORY in model.categories:
        source = (
            f"eufy app product category {VIDEO_SMART_LOCK_CATEGORY}: the lock's doorbell press "
            "(event 3103) is a ring, as a video doorbell's"
        )
    else:
        return None
    return Evidence(
        Support.DECLARED,
        source,
        "the press arrives as DetectionType.DOORBELL_PRESS with the device's own serial",
    )


def _build_with_ring(profile: DeviceProfile, model: DeviceModel) -> DeviceProfile:
    """``profile`` with :attr:`Capability.DOORBELL_RING` graded by :func:`ring_evidence`;
    an entry the profile grades itself (other than ``UNKNOWN``) stands. ``profile``
    itself when nothing changes."""
    if profile.support(Capability.DOORBELL_RING) is not Support.UNKNOWN:
        return profile
    evidence = ring_evidence(model)
    if evidence is None:
        return profile
    return replace(
        profile,
        capabilities=MappingProxyType({**profile.capabilities, Capability.DOORBELL_RING: evidence}),
    )


def _build_with_doors(profile: DeviceProfile, product_code: str) -> DeviceProfile:
    """``profile`` with :attr:`Capability.LOCK` and :attr:`Capability.GARAGE_DOOR` graded
    from the model's file (:func:`~.locks.lock_evidence`, :func:`~.garage.garage_evidence`);
    an entry the profile grades itself (other than ``UNKNOWN``) stands. A file that fails to
    load grades neither (logged; the result is memoised). ``profile`` itself when nothing
    changes."""
    try:
        found = {
            Capability.LOCK: lock_evidence(product_code),
            Capability.GARAGE_DOOR: garage_evidence(product_code),
        }
    except ModelDataError as err:
        _LOGGER.warning("%s: no lock or garage grade: %s", product_code, err)
        return profile
    graded = {
        cap: evidence
        for cap, evidence in found.items()
        if evidence is not None and profile.support(cap) is Support.UNKNOWN
    }
    if not graded:
        return profile
    return replace(profile, capabilities=MappingProxyType({**profile.capabilities, **graded}))


def profile_for_serial(serial: str, product_code: str | None = None) -> DeviceProfile | None:
    """The profile for a serial's model, graded for the device's product code.

    ``product_code`` is the device's code (:attr:`~..cloud.models.CloudDevice.product_code`:
    its cloud ``device_new_pn``), the one its settings, lock and garage data are read by;
    without one, the code the serial alone names
    (:func:`~.model_settings.product_code_of` without a cloud code).

    A model in the catalog without its own profile gets the generic profile for
    its kind; a serial whose model is not catalogued at all returns ``None``
    (use ``FALLBACK_PROFILES`` for the kind the caller believes it has). Live video
    (:attr:`Capability.LIVE_STREAM`, :attr:`Capability.LIVE_KEYFRAME`) the profile does not
    grade is ``DECLARED`` when the library sends the product handler's live open under
    some connect type; whether it does under one station is
    :meth:`~..station.Station.live_support`. Pan/tilt, presets and zoom the profile does
    not grade are ``DECLARED`` the same way from the handler's actions
    (:data:`PTZ_ACTIONS`); under one station: :meth:`~..station.Station.ptz_support`.
    :attr:`Capability.DOORBELL_RING` is ``DECLARED`` for every model that rings
    (:func:`ring_evidence`), whatever the station. :attr:`Capability.LOCK` and
    :attr:`Capability.GARAGE_DOOR` are ``DECLARED`` where the model's file has a ``lock``
    or ``garage`` block; that reads the file like :func:`~.model_settings.settings_of` the
    first time: off the event loop, or after the client loaded the device list's models
    (:func:`~.model_settings.load_device_data`: both codes of every listed device).
    """
    profile = own_profile(serial)
    model = model_for_serial(serial)
    if profile is None or model is None:
        return None
    return _with_generated(profile, product_code_of(product_code, serial) or model.model, model)
