"""The entry point: one eufy account, its stations, and every event channel.

Typical use (Home Assistant passes its own session and a ``Store``)::

    async with aiohttp.ClientSession() as http:
        eufy = EufySecurity(http, email, password, store=JsonFileStore("~/.eufy.json"))
        await eufy.async_login()
        stations = await eufy.async_discover()
        eufy.subscribe(print)
        await eufy.async_start()
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import inspect
import logging
import math
import time
from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, fields, replace
from functools import partial
from ipaddress import IPv4Network
from types import MappingProxyType, TracebackType
from typing import TYPE_CHECKING, Any, Final, Literal, Self, cast

from ._logging import Identifier, LogThrottle, Secret, redact_serial, register_secret_bytes
from .cloud import arming
from .cloud.api import CipherKeys, EufyCloudApi, HttpSession, PasswordSource
from .cloud.const import CLOUD_STATE_REFRESH, FACES_BY_IDS_PATH, firmware_ota_type
from .cloud.models import (
    CloudDevice,
    CloudInvite,
    CountryTrial,
    DeviceListScopes,
    FirmwareUpdate,
    LoginCaptcha,
    PendingInvites,
)
from .cloud.status import CloudStatus, DeviceListSource
from .devices.lock_routes import LockForm, lock_route
from .devices.lock_settings import ListedLockSettings, LockSettings
from .devices.locks import (
    PUSH_STATES,
    LockBattery,
    LockReading,
    LockState,
    LockStateSource,
    kept_state_value,
)
from .devices.model_settings import (
    Setting,
    bundled_codes,
    bundled_td_version,
    canonical_code,
    has_battery_level,
    keepalive_window,
    load_device_data,
    reached_on_demand,
    settings_of,
)
from .devices.online import OnlineReading, OnlineSource
from .devices.quick_response import QuickResponse
from .devices.support import Evidence, Support
from .devices.td import parse_thing_description, td_version
from .devices.types import DeviceKind
from .devices.webrtc import app_webrtc_only, route_device
from .diagnostics import AccountReport, async_account_report
from .events import (
    AlarmChanged,
    AlarmTracker,
    CloudProblem,
    ConnectionChanged,
    CredentialsRefreshed,
    DeviceListFetched,
    DevicesChanged,
    Event,
    EventBus,
    EventCallback,
    EventDeduplicator,
    GuardModeChanged,
    GuardModeOrigin,
    GuardModeTracker,
    LockBatteryChanged,
    LockSettingsChanged,
    LockStateChanged,
    MqttConnectionChanged,
    PushChanged,
    PushPictureSource,
    SecurityEvent,
    StationsChanged,
    Unsubscribe,
    as_guard_mode,
    pic_url_kind,
)
from .exceptions import (
    CipherKeyMissingError,
    CipherUnavailableError,
    CloudError,
    CommunicationError,
    DeviceTimeoutError,
    EmptyResponseError,
    EufySecurityError,
    KeyExchangeRefusedError,
    KeyOverrideError,
    KeyOverrideRefusal,
    ModelDataError,
    MqttAccountRequiredError,
    NoCachedSessionError,
    ProtocolError,
    ServedByOtherAccountError,
    SessionReplacedError,
    StorageError,
    UnsupportedError,
    VideoEncryptedPictureError,
)
from .identity import StationClaims, is_device_serial
from .images import PushImage, picture_content_type
from .inclusion import Reach, StationChoice
from .lock_commands.actions import LockAction
from .lock_commands.control import TARGET_STATES, LockControl, LockPath, is_guest, refuse
from .lock_online import LockOnline
from .models import GuardMode
from .mqtt.selection import mqtt_devices
from .network import (
    LanPath,
    check_local_ports,
    extra_search_hosts,
    lan_address,
    lan_path_for,
    with_discovery,
)
from .p2p.crypto import CONN_INIT_ECC_VERSION, CONN_INIT_NO_CIPHER, ConnInit, opens_conn_init
from .p2p.did import Did
from .p2p.key_override import KeyOverride, StoredKeyOverride
from .p2p.media import StillFormat, classify_still, decode_still
from .p2p.pppp import BROADCAST, DISCOVERY_PORT
from .p2p.session import (
    DEFAULT_STATION_SESSIONS,
    ON_DEMAND_IDLE_CLOSE,
    CommandIdentity,
    CredentialProvider,
    E2EKeyProvider,
    P2PCredentials,
    StationSession,
    WakeProvider,
    _session_budget,
)
from .p2p.session.link import LinkHost, StationLink
from .p2p.transport import ConnectPath, PPPPTransport, Wake
from .rtc._tasks import cancel_and_reap, cancel_and_wait, run_to_end
from .rtc.config import RtcConfig, missing_inputs
from .station import (
    RemoteStation,
    Station,
    device_channels,
    station_block_aliases,
    station_channels,
)
from .station.locks import ListedLocks, LockStates, is_graded_lock, kept_battery_param
from .storage import SessionCache, Store

if TYPE_CHECKING:
    import aiohttp

    from .install import InstallState
    from .mqtt.account import EufyMqttAccount
    from .mqtt.locks import MqttLocks
    from .push.fcm import PushListener
    from .rtc.live_call import RtcLiveOpener
    from .rtc.station_live import StationLiveOpener

_LOGGER = logging.getLogger(__name__)

_UNSERVED_LOCK: Final = "no station session of this client serves the lock"
"""Why a listed lock whose route is its station's session takes no command here."""
_UNSERVED: Final = "served by no station this client runs"
"""Why a device no station of this client serves gets no quick-response call."""
_OTHER_ACCOUNT_LOCK: Final = "another eufy account of this process serves the lock"
"""Why a lock another account's client serves (see :class:`StationClaims`) takes no
command here."""
_LEFT_OUT_LOCK: Final = "its station is left out by the inclusion"
"""Why a lock paired to a station the inclusion leaves out takes no command here."""
_RTC_LINK_OPTIONS: Final = ("ice_factory", "signaling_port")
"""The ``_rtc_options`` seams a WebRTC station link takes; a live-call opener also takes
``heartbeat_interval``."""

RENDEZVOUS_PROBE_TIMEOUT = 5.0
"""Seconds a setup probe waits for one station's punch through its rendezvous servers
(:meth:`EufySecurity.async_station_choices`)."""
RENDEZVOUS_PROBE_CONCURRENCY = 4
"""Stations probed through their rendezvous servers at a time."""
RENDEZVOUS_PROBE_BUDGET = 20.0
"""Seconds all of a setup's rendezvous probes may take, DSK fetches included; a probe
still running then is cancelled and reports nothing."""

_SKIP_THROTTLE = LogThrottle()  # one line per skipped device, not one per discovery
_SCAN_KEY_REFUSED = (
    "the cloud refused this client's key identity after a new key exchange; "
    "listed at the next refresh"
)

type ModelState = Literal["bundled", "cloud-listed", "unknown"]
type SkipReason = Literal[
    "bad_serial", "bad_did", "webrtc_only", "rtc_unavailable", "no_did", "orphan"
]
type ServedBy = Literal["other_account", "mqtt", "remote", "none"]
type _TakenList = tuple[int, list[CloudDevice], tuple[str, ...] | None]
"""A device list after its order (:attr:`~.cloud.api.EufyCloudApi.device_list_order`), and the
login scopes it leaves out (:meth:`EufySecurity._scopes_left_out`)."""

_STATION_LINK_SKIPS: Final[frozenset[SkipReason]] = frozenset(
    {"bad_did", "webrtc_only", "rtc_unavailable"}
)
"""The skip reasons that concern only a station's link: a lock that is such a station and
takes lock and unlock over MQTT on its own is still served over MQTT, as the eufy app
locks it without a station link."""


@dataclass(frozen=True, slots=True)
class SkippedDevice:
    """A device on the account that the library builds nothing for (but a lock that is its
    own station, see below), and why.

    ``reason`` is ``"bad_serial"`` (its serial cannot name it in an id, see
    :func:`~.identity.is_device_serial`), ``"bad_did"`` (a station the library reaches over
    P2P whose P2P id local P2P does not accept, see :meth:`~.p2p.did.Did.parse`; the eufy
    app's P2P stack refuses it too; a WebRTC station's id is never checked),
    ``"webrtc_only"`` (a station the eufy app reaches only over WebRTC, see
    :func:`~.devices.webrtc.app_webrtc_only`, whose device-list entry lacks what the
    library's WebRTC link needs, or a device paired to one), ``"rtc_unavailable"`` (such a
    station that the library would build over WebRTC with the ``rtc`` extra installed and
    ``EufySecurity(..., rtc=True)``; or a device paired to one), ``"no_did"`` (its own parent but
    without a P2P id, so not a station: a non-security product, say) or ``"orphan"``
    (paired to a station that is not on the list, or was itself skipped). A lock that is
    no station and that the client serves over MQTT (graded
    :attr:`~.devices.capabilities.Capability.LOCK` and selected by
    :func:`~.mqtt.selection.is_mqtt_device`: a Wi-Fi lock, say) is never skipped for the
    last four reasons: see :attr:`EufySecurity.unserved_devices`. Such a lock that is its own
    station and takes lock and unlock over MQTT on its own
    (:func:`~.devices.lock_routes.lock_route`: a T8532 on its own, say) is skipped for
    ``"bad_did"``, ``"webrtc_only"`` or ``"rtc_unavailable"`` like any station (no station is
    built: no camera, settings or station events), yet the client serves its lock over MQTT
    (``served_by`` ``"mqtt"``), as the eufy app locks it without a station link.
    """

    device_sn_redacted: str
    """The serial through :func:`~._logging.redact_serial` (``"empty"`` for none)."""
    reason: SkipReason


@dataclass(frozen=True, slots=True)
class UnservedDevice:
    """A listed device no built station of this client serves, and what serves it.

    ``served_by`` is, the first that applies: ``"other_account"`` (another account in the process
    serves it, see :class:`~.identity.StationClaims`: it is a lock that would read ``"mqtt"``,
    paired to no station this client holds, whose claim another account holds, with the station it
    is paired to or by itself; or any other device whose station, or itself, is in
    :attr:`EufySecurity.stations_served_elsewhere`; that account's client serves it, this one keeps
    no lock state for it and refuses its commands with
    :class:`~.exceptions.ServedByOtherAccountError`),
    ``"none"`` (its station, or itself, is a station left out by the inclusion; this client keeps no
    lock state for such a lock and refuses its commands, see :meth:`EufySecurity.lock_control`),
    ``"mqtt"`` (a lock the client serves over MQTT: graded
    :attr:`~.devices.capabilities.Capability.LOCK`, selected by
    :func:`~.mqtt.selection.is_mqtt_device` and not in
    :attr:`EufySecurity.skipped_devices`, or in it as its own station skipped for its link
    while it takes lock and unlock over MQTT on its own (:class:`SkippedDevice`); this client
    keeps its state from the device list,
    pushes and, through :meth:`EufySecurity.use_mqtt`, its MQTT status reports, and
    :meth:`EufySecurity.lock_control` says whether it takes commands), ``"remote"`` (its
    station, or itself, is included as remote: :attr:`EufySecurity.remote_stations`) or
    ``"none"`` (nothing: any other device in :attr:`EufySecurity.skipped_devices`, among them an
    MQTT device that is no lock).

    An MQTT lock that is no station, paired to no station this client holds, that several accounts
    of the process list (one ``claims`` shared by their clients) is served by one client only
    (:meth:`~.identity.StationClaims.claim`): when another account holds the claim of the station it
    is paired to and lists the lock too (that account serves the lock with the station, which this
    client does not list, skips or waits for), that account's, whichever discovered first; else
    (that account does not list the lock, nobody holds the station, or it has none) the owner
    account's, then the first to discover it, which reads ``"mqtt"``. Another client reads
    ``"other_account"`` from the moment it loses a lock it holds by itself, even before its rebuild;
    a client that holds the lock with its station (built or remote) and loses the station keeps the
    station until its rebuild, as for any station, and serves the lock with it until then. When the
    serving client closes or its list no longer names the lock (or the station's account loses the
    station to one that does not list the lock), the others are told to rebuild (``on_change``) and
    the next to discover it serves it. A lock that is its own station this client skips is claimed
    by itself the same way, but an account that builds that station wins it, whichever discovered
    first and even from the owner's account; this client then reads ``"other_account"``.
    """

    device: CloudDevice
    served_by: ServedBy

    def as_redacted_dict(self) -> dict[str, Any]:
        """The device's :meth:`~.cloud.models.CloudDevice.as_redacted_dict` plus
        ``served_by``, for diagnostics."""
        return {**self.device.as_redacted_dict(), "served_by": self.served_by}


@dataclass(frozen=True, slots=True)
class ModelStatus:
    """How the library knows one product code of the account.

    ``state`` is ``"bundled"`` (a settings file ships with the library),
    ``"cloud-listed"`` (no file; the cloud thing description's settings are listed
    read-only) or ``"unknown"`` (no file and no listing). ``bundled_td_version`` is the
    thing-description version the bundled file was generated from, ``cloud_td_version``
    the version the cloud last reported; either is None when not known.
    """

    product_code: str
    state: ModelState
    bundled_td_version: int | None
    cloud_td_version: int | None

    @property
    def newer_vendor_data(self) -> bool:
        """Whether the cloud's thing description is newer than the bundled file's."""
        return (
            self.bundled_td_version is not None
            and self.cloud_td_version is not None
            and self.cloud_td_version > self.bundled_td_version
        )


def _ipv4_networks(networks: Iterable[object]) -> tuple[IPv4Network, ...]:
    """``networks`` as a tuple; ValueError when an entry is no :class:`IPv4Network`."""
    found: list[IPv4Network] = []
    for network in networks:
        if not isinstance(network, IPv4Network):
            raise ValueError(f"local_networks takes IPv4Network entries, not {network!r}")
        found.append(network)
    return tuple(found)


def _mapped_reaches(stations: Mapping[str, Reach | None]) -> dict[str, Reach]:
    """``stations`` converted to ``Reach``, None values left out; ValueError names the entry."""
    reaches: dict[str, Reach] = {}
    for serial, reach in stations.items():
        if reach is None:
            continue
        try:
            reaches[serial] = Reach(reach)
        except ValueError as exc:
            raise ValueError(f"stations[{redact_serial(serial)}]: {exc}") from None
    return reaches


def _account_codes(devices: Sequence[CloudDevice]) -> tuple[str, ...]:
    """The product codes of ``devices`` (canonical), deduplicated and sorted."""
    codes = {d.product_code for d in devices}
    return tuple(sorted(c for c in codes if c is not None))


def _load_settings(devices: Sequence[CloudDevice]) -> Mapping[str, float]:
    """Load the model data of every device (:func:`~.devices.model_settings.load_device_data`;
    blocking: package data, a worker thread only), so no path of a listed device reads disk
    on the loop.

    Returns :func:`_on_demand_stations` of ``devices``.
    """
    load_device_data((device.product_code, device.device_sn) for device in devices)
    return _on_demand_stations(devices)


def _on_demand_stations(devices: Iterable[CloudDevice]) -> Mapping[str, float]:
    """The serials of ``devices`` reached only on demand as their own station
    (:func:`~.devices.model_settings.reached_on_demand`), each with the seconds its link
    stays open after its last use: :data:`~.p2p.session.ON_DEMAND_IDLE_CLOSE` over P2P, the
    model's keep-alive window (:func:`~.devices.model_settings.keepalive_window`) over
    WebRTC. Blocking: package data, a worker thread only."""
    out: dict[str, float] = {}
    for device in devices:
        listed = (p.param_id for p in device.cloud_params) if device.is_station else ()
        if reached_on_demand(device.device_sn, device.product_code, listed):
            webrtc = device.is_station and app_webrtc_only(route_device(device))
            window = keepalive_window(device.product_code) if webrtc else ON_DEMAND_IDLE_CLOSE
            out[device.device_sn] = window
    return MappingProxyType(out)


def _bundled_version(code: str) -> int | None:
    """:func:`~.devices.model_settings.bundled_td_version`, None for a malformed file
    (which :meth:`Station.settings_for` reports)."""
    try:
        return bundled_td_version(code)
    except ModelDataError:
        return None


def _by_code(
    things: Sequence[Mapping[str, Any]], codes: Sequence[str]
) -> dict[str, Mapping[str, Any]]:
    """The first TD per asked code, matched by ``profile.product_code``."""
    out: dict[str, Mapping[str, Any]] = {}
    for td in things:
        profile = td.get("profile")
        code = canonical_code(profile.get("product_code")) if isinstance(profile, Mapping) else None
        if code is not None and code in codes and code not in out:
            out[code] = td
    return out


class EufySecurity:
    """A eufy Security account: cloud login, local stations, and merged events."""

    def __init__(
        self,
        session: HttpSession,
        email: str,
        password: PasswordSource | None,
        *,
        store: Store,
        country: str | Sequence[str] = "",
        timezone: str = "",
        region: str | None = None,
        scan_regions: bool = False,
        station_hosts: Mapping[str, str] | None = None,
        local_ports: Mapping[str, int] | None = None,
        claims: StationClaims | None = None,
        stations: Mapping[str, Reach | None] | Callable[[CloudDevice], Reach | None] | None = None,
        install: InstallState | None = None,
        deduplicate: bool = True,
        cloud_state_refresh: float = CLOUD_STATE_REFRESH,
        max_sessions: int = DEFAULT_STATION_SESSIONS,
        local_networks: Sequence[IPv4Network] | None = None,
        rtc: bool = False,
        _cloud_factory: Callable[..., EufyCloudApi] | None = None,
        _discovery_port: int | None = None,
        _rtc_options: Mapping[str, Any] | None = None,
    ) -> None:
        """``password`` may be None once a login has cached it (see ``SessionCache``).

        ``country`` (ISO 3166 alpha-2, e.g. Home Assistant's ``hass.config.country``) is
        the country the account logs in with, as the eufy app does; without it the one in
        use stays, else the host's IP country is used (see :class:`EufyCloudApi`). eufy
        lists a device only to a login with the country it is held under, so a sequence
        adds extra countries: the first is the login country, each further one logs in once
        more on its own home region and its devices join the list. ``timezone`` is the
        IANA zone the cloud requests carry (Home Assistant's ``hass.config.time_zone``;
        default UTC).

        Each country logs in on its home cloud region only (one login scope each); while
        no country is known, every region does. ``region`` pins the login country's
        scope to one cloud region (``eu``, ``us``). Each device keeps the scope that
        listed it; a scope that lists nothing is suspended until
        ``async_discover(rescan_regions=True)``, or, with ``scan_regions``, every
        device-list refresh asks every scope (see :class:`EufyCloudApi`). A country that
        eufy does not serve after a change leaves the ones before it in use
        (:attr:`~.cloud.status.CloudStatus.countries_waiting`).

        ``email`` must look like an e-mail address (not empty, with an ``@``), else
        ``ValueError`` before anything is read or sent: a login with it would only
        spend the login budget.

        ``max_sessions`` is how many P2P sessions this client holds to one station at
        most (:attr:`Station.max_sessions`, changeable later per station): the station
        session, one for trigger frames and the rest for live streams of a second and
        further cameras. A HomeBase 3 holds 9 across all clients, the app included.
        Outside :data:`~.p2p.session.MIN_STATION_SESSIONS` ..
        :data:`~.p2p.session.STATION_SESSION_LIMIT`: ``ValueError``.

        ``local_ports`` pins one local UDP port per station serial, so a firewall can
        admit each station's replies (see :mod:`.network`); stations not in it bind an
        ephemeral port. Two stations cannot share a pinned port (ValueError).

        ``local_networks`` are this host's directly connected IPv4 networks (Home
        Assistant's network adapters: each IPv4 address with its prefix), used instead
        of reading the interfaces (:mod:`.p2p.netif`, Linux only). They decide which
        punch-answered links count as ``"lan"``, the on-link punch grace, and
        :attr:`~.network.PathWarning.LAN_REPLY_BLOCKED`; with neither (not Linux, no
        ``local_networks``) there is no grace and no such warning. An empty list means
        this host has no network to treat as on-link: no grace, no warning, and a
        punched link counts as ``"rendezvous"`` (the interfaces are not read). An entry
        that is no :class:`~ipaddress.IPv4Network` raises ValueError.

        Pass one ``claims`` to every account of a process so that a station shared
        between accounts is served by exactly one of them. Likewise pass one
        ``install`` (:class:`~.install.InstallState`) to every account, so a request
        throttle the cloud answers one account with holds off the others too.

        ``stations`` selects stations (see :mod:`.inclusion`): a mapping by serial or a
        synchronous callable taking a station's :class:`CloudDevice` record. ``Reach.LOCAL``
        builds a :class:`Station`, ``Reach.REMOTE`` a :class:`RemoteStation`; a missing
        mapping entry, a None value or a callable returning None leaves the station out,
        together with its paired devices, without removing them from ``listed_devices``. Its
        push events are dropped. A lock that is its own station skipped for its link and
        served over MQTT is selected the same way (left out: not claimed, ``served_by``
        ``none``); :meth:`async_station_choices` does not list it, so a mapping built from
        the choices leaves it out. None as the argument includes every station locally.
        Every non-None mapping value and callable answer is converted to ``Reach``, so
        ``"local"`` and ``"remote"`` work too. An invalid mapping value raises ValueError
        here, at construction, naming its entry by the redacted serial.

        The callable must be free of I/O. Its first answer for each station serial
        is retained for the client's lifetime, including None. Newly discovered
        stations receive their own selection. Rebuild the client to change an
        existing selection. An invalid answer or a coroutine answer raises ValueError
        from ``async_discover``, and an exception from the callable propagates from
        it, both after ``listed_devices`` has been replaced.

        ``deduplicate`` (default) passes every :class:`SecurityEvent` from both channels
        through one :class:`~.events.EventDeduplicator` (:attr:`deduplicator`) before it is
        emitted, so an occurrence that arrives over P2P and over the cloud, or is
        re-announced, is emitted once (plus enrichment copies that add media paths, a
        picture or a more specific kind, see :attr:`SecurityEvent.enriches`; in a session's
        occurrence of kinds of their own, also the first push of each further kind, with
        ``enriches`` False under the same ``dedupe_key``). False emits every decoded copy.

        Guard mode, whatever ``deduplicate`` says, passes one account-wide
        :class:`~.events.GuardModeTracker` for both channels: a guard-mode push (cloud,
        or P2P) that is stale for its station is dropped, event and all, as is one dated
        before the station's own last report of another mode, while a held session can ask
        the station; a P2P report of the station's state is never dropped but orders the
        pushes after it; and a :class:`~.events.GuardModeChanged` is emitted only when the
        mode differs from the last one emitted for that station, so a change reported on
        both channels is emitted once, by the channel that delivered it first.

        The alarm lifecycle likewise passes one account-wide
        :class:`~.events.AlarmTracker`: a station's alarm tone frames over P2P and the
        cloud's alarm pushes become one :class:`~.events.AlarmChanged` per start and
        per end, and a change of guard mode to a disarmed mode ends an alarm.

        A station reached on demand (a battery device: on the eufy app's list, or a
        camera, doorbell or lock whose bundled settings declare it a battery device, or
        a camera or doorbell without bundled settings that shows other signs of one,
        :func:`~.devices.model_settings.reached_on_demand`) holds no session; the
        decision is taken when the station is built, and the setup probe of
        :meth:`async_station_choices` takes the same one. Its state comes from
        the cloud device list's parameter snapshot: kept in the cache, applied when the
        station is built, fetched once when :meth:`async_start` starts unless a list was
        fetched in this run, and again every ``cloud_state_refresh`` seconds (one
        device-list call for the account) while it runs; pushes update it in between.

        Every station with rendezvous servers (the cloud's ``app_conn``) can also be
        reached through them, as the eufy app connects: a station on another subnet
        behind a stateful gateway, or off the LAN. A station reached on demand runs it
        on every connect (it wakes the station); a held one beside LAN discovery from
        the first attempt when its DSK is cached (no cloud call) or its last link came
        through the servers, else once a LAN discovery attempt has failed. How each
        station's last link came up is kept in the cache (``stations.<serial>.link_path``),
        so it holds across restarts, with whether that link needed a punch because the
        station's LAN reply was blocked (``stations.<serial>.lan_reply_blocked``, see
        :attr:`~.network.PathWarning.LAN_REPLY_BLOCKED`). A link counts as rendezvous
        only when the station answered from outside this host's own networks. It costs one DSK per station from
        the cloud, cached until it expires. A station with no configured
        address and no private cloud ``local_ip`` is also searched at the LAN address it
        reports (:attr:`~.network.HostSource.DEVICE`).

        A station the eufy app reaches only over WebRTC
        (:func:`~.devices.webrtc.app_webrtc_only`) is built only with ``rtc`` True and the
        ``rtc`` extra installed: its session runs over a :class:`~.rtc.link.RtcLink`
        (commands, settings, parameters, history, notifications; no recordings), its
        cameras' live view over a live call beside it, its devices are built with it, and its
        P2P id is taken as given. It is held like a mains station, or reached on demand by the
        rule of a P2P station (a battery camera, doorbell or lock as its own station): its link
        connects for an operation and closes after the model's keep-alive window idle
        (:func:`~.devices.model_settings.keepalive_window`: the window the eufy app keeps the link
        of a product on its keep-alive list alive after a command; for any other product, which
        the app lets drop, at the first idle check after the operation). Otherwise it is skipped
        (:attr:`skipped_devices`, reason ``"rtc_unavailable"``); a lock that is such a station and
        takes MQTT on its own (a T8532 or T85M1 from firmware 2.0.0.0) still has its lock served
        over MQTT (:class:`SkippedDevice`). The WebRTC link is declared from the eufy app and
        verified on a HomeBase 3 for reading parameters and storage only: opt in to try it.

        ``_cloud_factory``, ``_discovery_port`` and ``_rtc_options`` are private seams for
        :mod:`eufy_home_security.testing` only: the factory is called like
        :class:`EufyCloudApi`, the port is the UDP port every station session searches on
        (instead of the PPPP discovery port), and the options are passed to every
        :class:`~.rtc.link.RtcLink` (its ICE factory and signaling ports).
        """
        if "@" not in email.strip():
            raise ValueError("not an e-mail address")
        self._session_source = session
        self.cache = SessionCache(store, email)
        self.cloud = (_cloud_factory or EufyCloudApi)(
            self._http_session,
            self.cache,
            email,
            password,
            country=country,
            timezone=timezone,
            region=region,
            scan_regions=scan_regions,
            install=install,
        )
        self._discovery_port = DISCOVERY_PORT if _discovery_port is None else _discovery_port
        self._rtc = rtc
        self._rtc_options = dict(_rtc_options or {})
        if cloud_state_refresh <= 0:
            raise ValueError("cloud_state_refresh must be positive")
        self._cloud_state_refresh = cloud_state_refresh
        self._cloud_state_task: asyncio.Task[None] | None = None
        self._trial_lock = asyncio.Lock()
        self._trial: asyncio.Task[tuple[tuple[str, ...], dict[str, CloudDevice]]] | None = None
        """The cloud calls of a running :meth:`async_try_countries`."""
        self._station_hosts = dict(station_hosts or {})
        check_local_ports(local_ports or {})
        self._max_sessions = _session_budget(max_sessions)
        self._local_ports = dict(local_ports or {})
        self._local_networks = None if local_networks is None else _ipv4_networks(local_networks)
        self._bus = EventBus()
        # One ring for the account, both channels; it outlives every session reconnect.
        self.deduplicator: EventDeduplicator | None = EventDeduplicator() if deduplicate else None
        # Guard-mode ordering for the account, both channels; its stamps persist in the
        # push section once the cache is loaded.
        self._guard = GuardModeTracker()
        self._guard_loaded = False
        # The alarm state of every station, both channels.
        self._alarms = AlarmTracker()
        # CloudProblem error types already emitted since the last cloud success.
        self._cloud_problems: set[type[CloudError]] = set()
        self._unsubs: list[Unsubscribe] = []
        self._push: PushListener | None = None
        self._push_running = False
        self._push_error: EufySecurityError | None = None
        # Serialises the stations' credential lookups: concurrent starts on a cold cache
        # would otherwise each fetch the device list, owner id and security realm.
        self._credentials_lock = asyncio.Lock()
        self._claims = claims
        self._included = (
            stations if stations is None or callable(stations) else _mapped_reaches(stations)
        )
        self._station_reaches: dict[str, Reach | None] = {}
        self.stations: dict[str, Station] = {}
        self.remote_stations: dict[str, RemoteStation] = {}
        # Stations on the account this instance does not serve: their pushes are dropped.
        self._not_served: frozenset[str] = frozenset()
        # Stations on this account that another account in the process serves.
        self.stations_served_elsewhere: tuple[CloudDevice, ...] = ()
        # Devices of the last device list that nothing is built for (see SkippedDevice).
        self.skipped_devices: tuple[SkippedDevice, ...] = ()
        # The serials of the last discovery's list the client serves over MQTT (see
        # UnservedDevice); _closed: async_close ran and no discovery since.
        self._mqtt_served: frozenset[str] = frozenset()
        # The locks of the last discovery's list claimed through ``claims`` by themselves
        # (StationClaims.claim): paired to none of its stations or to one another account
        # holds; empty without claims.
        self._claimed_locks: frozenset[str] = frozenset()
        # The stations of the last discovery's list the inclusion leaves out.
        self._left_out: frozenset[str] = frozenset()
        self._closed = False
        # Every device the last discovery's list named, by serial: stations built, served
        # elsewhere, remote, paired devices and skipped devices alike.
        self.listed_devices: Mapping[str, CloudDevice] = MappingProxyType({})
        self._mqtt_locks: MqttLocks | None = None
        self._mqtt_unlisten: Callable[[], None] | None = None
        self._mqtt_unwatch: Callable[[], None] | None = None
        # The lock state of listed locks no built station serves.
        self._listed_locks = ListedLocks(self._bus, self._listed_lock_devices)
        self._bus.subscribe(self._on_kept_lock_state)
        self._lock_settings = ListedLockSettings()
        # Whether each lock without a held session is online, and the fetches that takes.
        self._cloud_state_wake = asyncio.Event()
        self._lock_online = LockOnline(
            self._bus,
            self._online_scope,
            live=self._has_live_session,
            changed=self._online_changed,
            wake=self._cloud_state_wake.set,
        )
        self._kept_unsaved = False
        """A lock state :meth:`_keep_lock_states` wrote is not in the store yet."""
        self._taken: _TakenList = (0, [], None)
        """The newest device list a call has begun to apply."""
        self._list_fetched = False
        """A device list was fetched in this run (a discovery's, a cloud-state refresh's, a
        session probe's), so the listed locks' copies are not only the cached ones."""
        # Built stations the last discovery's list did not name (reported once each).
        self._unlisted: frozenset[str] = frozenset()
        self._discovered = False
        # The model scan (_async_scan_models): read-only settings listed from the cloud
        # TD per unbundled product code.
        self._scanned = False
        self._account_models: tuple[str, ...] = ()
        self._listed: dict[str, tuple[Setting, ...]] = {}
        self._cloud_td: dict[str, int] = {}
        # One line per (product code, reason) of the scan and per newer TD version.
        self._scan_throttle = LogThrottle(interval=math.inf)

    def _http_session(self) -> aiohttp.ClientSession:
        """The aiohttp session, resolving a factory on first use (see ``HttpSession``)."""
        source = self._session_source
        if callable(source):
            source = self._session_source = source()
        return source

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.async_close()

    # ── setup ────────────────────────────────────────────────────────────────

    async def async_login(
        self,
        *,
        verify_code: str | None = None,
        captcha_id: str | None = None,
        captcha_answer: str | None = None,
        login_id: str | None = None,
        force: bool = False,
        scope: str | None = None,
    ) -> None:
        """Log in (reusing a cached session unless ``force``). A password eufy refused before
        for the same countries is sent again only with ``force`` or an answer; one a waiting
        country refused also with that country's ``scope``.

        Raises ``LoginChallengeError`` for 2FA/captcha: call again with the answer
        (``async_new_captcha`` fetches another captcha picture without a login);
        ``LoginVerificationError`` when the cloud refuses a code answer. After another client
        took over the session (``SessionReplacedError``) only ``force`` logs in again — a
        user's decision.

        ``force`` with ``scope``, the ``scope`` of a ``SessionRejectedError``, replaces the
        session of that sign-in country alone; pass the same ``scope`` with an answer. A
        ``scope`` that is none of the account's (a removed country) raises
        ``NoCachedSessionError`` and logs in nowhere. See :meth:`EufyCloudApi.async_login`.
        """
        await self._ensure_cache_loaded()
        await self.cloud.async_login(
            verify_code=verify_code,
            captcha_id=captcha_id,
            captcha_answer=captcha_answer,
            login_id=login_id,
            force=force,
            scope=scope,
        )
        self._cloud_succeeded()

    async def async_new_captcha(
        self, *, login_id: str | None = None, scope: str | None = None
    ) -> LoginCaptcha:
        """A new picture for the pending captcha challenge, without a login: answer it
        with ``async_login(captcha_id=…, captcha_answer=…)``, with the same ``scope``, or
        with :meth:`async_try_countries` when that asked last. See
        :meth:`EufyCloudApi.async_new_captcha`.
        """
        await self._ensure_cache_loaded()
        return await self.cloud.async_new_captcha(login_id=login_id, scope=scope)

    async def async_try_countries(
        self,
        countries: str | Sequence[str] | None,
        *,
        verify_code: str | None = None,
        captcha_id: str | None = None,
        captcha_answer: str | None = None,
        login_id: str | None = None,
        login: bool = True,
    ) -> CountryTrial:
        """Try other login countries beside those in use, and say which devices would come
        and go with them.

        ``countries`` is what the ``country`` option would be (none: the login country in use
        alone). Each one is asked for its whole device list, after one login when no usable
        session of it is stored. The countries, sessions and device list in use stay as they
        are, and no event is emitted. The new sessions are kept, so a client started with these
        countries logs in to none of them again.

        A country eufy does not serve raises :class:`CountryRefusedError`. A code or captcha
        raises :class:`LoginChallengeError`: call again with the same ``countries`` and the
        answer. Without an answer the open question is raised again, with no other code
        e-mailed (``code_requested`` False). Before any login :class:`LoginLimitedError` is
        raised while a hold-off runs or the login budget has too few left, one for the answer
        to a question included. :class:`SessionReplacedError` while another client holds the
        session; :class:`NoCachedSessionError` before a first device list, or when the client
        is closed. Every other failure of the cloud is raised as well: a result is always
        whole. Two calls run one after the other.

        Without ``login`` nothing logs in, no answer is sent and no question is raised: a
        country with no usable session, or one eufy ended, raises
        :class:`NoCachedSessionError`, and the session is left for the next ordinary call (a
        removed country's is dropped, as by any call).
        """
        await self._load_cache()
        async with self._trial_lock:
            if self._closed:
                raise NoCachedSessionError("the client is closed; no country tried")
            self._trial = asyncio.create_task(
                self.cloud.async_try_countries(
                    countries,
                    verify_code=verify_code,
                    captcha_id=captcha_id,
                    captcha_answer=captcha_answer,
                    login_id=login_id,
                    login=login,
                )
            )
            try:
                codes, devices = await self._trial
            except asyncio.CancelledError:
                caller = asyncio.current_task()
                if caller is not None and caller.cancelling():
                    raise
                raise NoCachedSessionError("the client was closed") from None
            finally:
                self._trial = None
        listed = {d.device_sn: d for d in self.cloud.cached_devices() if d.device_sn}
        listed.update((sn, d) for sn, d in self.listed_devices.items() if sn)
        return CountryTrial(
            countries=codes,
            added=tuple(d for sn, d in devices.items() if sn not in listed),
            removed=tuple(d for sn, d in listed.items() if sn not in devices),
        )

    @property
    def session_replaced(self) -> bool:
        """Whether another client's login ended the cloud session (see ``async_login``)."""
        return self.cloud.session_replaced

    async def async_cloud_status(self) -> CloudStatus:
        """What a login would need and what the budget allows; never contacts the cloud."""
        await self._load_cache()
        return self.cloud.cloud_status()

    async def async_firmware_updates(self, *, refresh: bool = False) -> list[FirmwareUpdate]:
        """The firmware updates the cloud OTA offers, one per device that has one.

        Checks every HomeBase-attached device (the hub and each paired camera) with its
        own serial under the hub's firmware-kit type, and returns a
        :class:`~.cloud.models.FirmwareUpdate` for each that a newer version is available
        for — an empty list when everything is current (the usual case). A standalone
        battery camera is skipped: its OTA kit type is not established. Uses the cached
        device list unless ``refresh``.

        This is one cloud call per device, on the account's shared throttle, so run it on
        a slow timer (eufy publishes firmware rarely) rather than per start. It surfaces
        the download URL and checksum the moment eufy publishes an update, for a Home
        Assistant ``update`` entity.
        """
        await self._ensure_cache_loaded()
        devices = await self.cloud.async_get_devices(refresh=refresh)
        hubs = frozenset(d.device_sn for d in devices if d.is_station and not d.is_standalone)
        updates: list[FirmwareUpdate] = []
        for device in devices:
            hub = device.device_sn if device.is_station else device.station_sn
            version = device.main_sw_version
            if hub not in hubs or not version:
                continue
            update = await self.cloud.async_check_firmware(
                device.device_sn,
                ota_type=firmware_ota_type(hub),
                current_version_name=version,
            )
            if update is not None:
                updates.append(update)
        return updates

    async def async_cache_summary(self) -> dict[str, Any]:
        """A JSON-safe, secret-free view of the cache and the cloud status, for diagnostics.

        The cache part comes from :meth:`SessionCache.redacted_summary`: the stored
        version, the sections present, which cloud-session and push fields are held
        (names only), the device count, and per station (serial via
        :func:`redact_serial`) whether its owner account id and its cipher key are cached,
        with that station's refresh ages from :meth:`async_cloud_status`.
        ``cloud_status`` holds the account-wide rest of it (login need, hold-offs,
        login budget, refresh ages, and per cloud region its session expiry, device
        count, listing age, login ``country_code`` and whether it is suspended, and the
        login countries not in use). Never a password, token, key, openudid, owner or
        user id, push credential, full serial, DID or IP. Never contacts the cloud.
        """
        status = await self.async_cloud_status()
        per_station = {
            serial: {f.name: getattr(refresh, f.name) for f in fields(refresh)}
            for serial, refresh in status.stations.items()
        }
        summary = self.cache.redacted_summary(station_details=per_station)
        cloud_status: dict[str, Any] = {
            f.name: getattr(status, f.name) for f in fields(status) if f.name != "stations"
        }
        cloud_status["login_need"] = status.login_need.value
        cloud_status["regions"] = {
            region: {f.name: getattr(state, f.name) for f in fields(state)}
            for region, state in status.regions.items()
        }
        cloud_status["countries_waiting"] = {
            code: {f.name: getattr(state, f.name) for f in fields(state)}
            for code, state in status.countries_waiting.items()
        }
        summary["cloud_status"] = cloud_status
        return summary

    async def async_account_report(self, *, ciphers: bool = True) -> AccountReport:
        """Every device each eufy list names, with firmware and cipher state, for
        diagnostics: see :func:`~.diagnostics.async_account_report`.

        Read-only and login-free: it asks only regions whose session is held or cached,
        caches nothing and changes no station. ``ciphers`` adds one cipher-table sweep
        per station owner, and checks every swept ECC key against the last CONN_INIT reply
        a station's named key failed (:attr:`StationSession.rejected_conn_init`: kept
        after a later successful handshake, until the session is rebuilt), cipher ids only.
        A few cloud requests per region: call it when a user asks (a diagnostics download),
        not on a timer.
        """
        await self._ensure_cache_loaded()
        served = (
            frozenset(self.stations) | frozenset(self.remote_stations) if self._discovered else None
        )
        rejected = {
            serial: reply
            for serial, station in self.stations.items()
            if (reply := station.session.rejected_conn_init) is not None
        }
        return await async_account_report(
            self.cloud,
            self.cache,
            ciphers=ciphers,
            served_stations=served,
            rejected_replies=rejected,
            lock_online=self._lock_online,
            lock_dump_params={
                serial: params
                for station in self.stations.values()
                for serial, params in station._locks.dumped_params().items()
            },
        )

    async def async_pending_invites(self) -> list[CloudInvite]:
        """The invitations sent to the account that it has not accepted, in every region
        whose session is held or cached (see :meth:`EufyCloudApi.async_list_invites`).

        Login-free: a region without a session is not asked. A region whose request
        fails is skipped; the error is raised only when no region answered. The account
        sees a shared home's devices only once the invitation is accepted (in the eufy
        app or with :meth:`async_accept_invite`), so a consumer can tell the user so.
        Two cloud requests per region: call it
        when the device list comes back empty or on a user's request, not on a timer.
        :meth:`async_read_pending_invites` also names the login scopes the read covered.
        """
        read, errors = await self._read_pending_invites()
        if errors and not read.answered:
            raise errors[0]
        return list(read.invites)

    async def async_read_pending_invites(self) -> PendingInvites:
        """The invitations of :meth:`async_pending_invites` and the login scopes that
        answered, failed, were not asked (no session), are refused or are suspended, so a
        consumer can tell a complete read (:attr:`PendingInvites.complete`) from a partial
        one.

        Login-free, with the same requests; raises nothing for a scope's failure (each is
        logged at debug and named in ``failed``), only a cache load's error.
        """
        read, _errors = await self._read_pending_invites()
        return read

    async def _read_pending_invites(self) -> tuple[PendingInvites, list[EufySecurityError]]:
        """Ask every login scope with a session for its invitations; also the errors of
        the failed scopes, in order."""
        await self._ensure_cache_loaded()
        cloud = self.cloud
        scopes = cloud.login_scopes()
        asked = cloud.regions_with_session()
        refused = set(cloud.refused_regions())
        suspended = set(cloud.suspended_regions())
        listed = set(cloud.regions_to_list())
        invites: list[CloudInvite] = []
        answered: list[str] = []
        errors: dict[str, EufySecurityError] = {}
        for region in asked:
            try:
                invites += await cloud.async_list_invites(region, login=False)
            except EufySecurityError as err:
                _LOGGER.debug("pending invitations of the %s region not read: %r", region, err)
                errors[region] = err
            else:
                answered.append(region)
        unasked = [scope for scope in scopes if scope not in asked]
        read = PendingInvites(
            invites=tuple(invites),
            answered=tuple(answered),
            failed=tuple(errors),
            not_asked=tuple(
                scope
                for scope in unasked
                if scope in listed or not (scope in refused or scope in suspended)
            ),
            refused=tuple(scope for scope in unasked if scope in refused),
            suspended=tuple(
                scope
                for scope in unasked
                if scope in suspended and scope not in listed and scope not in refused
            ),
        )
        return read, list(errors.values())

    async def async_accept_invite(self, invite: CloudInvite, *, code: str | None = None) -> None:
        """Accept a pending invitation from :meth:`async_pending_invites`, with the code
        its inviter shared when it :attr:`~CloudInvite.needs_code` (see
        :meth:`EufyCloudApi.async_accept_invite` for the errors).

        Login-free: the invitation's region must hold a session, else
        :class:`NoCachedSessionError`. A :class:`SessionReplacedError` is latched as on every
        call (:attr:`session_replaced`, :meth:`async_cloud_status` ``login_need``
        ``REPLACED``). The shared devices appear from the next device-list refresh:
        ``async_discover(refresh=True)``.
        """
        await self._ensure_cache_loaded()
        await self.cloud.async_accept_invite(invite, code=code, login=False)

    async def async_reauthenticate(
        self,
        password: str,
        *,
        verify_code: str | None = None,
        captcha_id: str | None = None,
        captcha_answer: str | None = None,
        login_id: str | None = None,
        take_over: bool = False,
        scope: str | None = None,
    ) -> None:
        """One real login with ``password``, whatever the cache holds.

        The cached password is replaced only on success, and every station's key-refresh
        latch is released. ``scope``: the one login scope to log in to, as in
        :meth:`async_login`. See :meth:`EufyCloudApi.async_reauthenticate`.
        """
        await self._ensure_cache_loaded()
        await self.cloud.async_reauthenticate(
            password,
            verify_code=verify_code,
            captcha_id=captcha_id,
            captcha_answer=captcha_answer,
            login_id=login_id,
            take_over=take_over,
            scope=scope,
        )
        self._cloud_succeeded()

    async def async_reset_key_refresh(self, serial: str | None = None) -> None:
        """Release a station's key-refresh latch (None: every station).

        The release path after a ``KeyRejectedError``: the station's next rejected
        handshake may fetch its key once more (the per-station cipher cooldown still
        applies).
        """
        await self._ensure_cache_loaded()
        await self.cloud.async_reset_key_refresh(serial)

    def key_override(self, serial: str) -> KeyOverride | None:
        """The key override stored for a station (:meth:`async_enable_key_override`), by
        cipher ids; None without one. No I/O; read after the cache was loaded (a login or
        a discovery does)."""
        stored = self.cache.key_override(serial)
        return None if stored is None else stored.override

    async def async_enable_key_override(self, serial: str) -> KeyOverride:
        """Let a station whose named cipher's key does not open its handshake reply
        (``KeyRejectedError``) connect with the key of the same owner that does.

        The eufy app offers no such choice: call it only after the user agreed. It checks the
        reply the station's last connect was rejected on against the ECC keys held for
        stations of the same owner, then against the owner's cipher table
        (:meth:`EufyCloudApi.async_list_ciphers`: one ``get_ciphers`` request, login-free).
        The key that passes the reply's tag check is stored as the station's
        :class:`KeyOverride` and its key-refresh latch released, so the next attempt connects.
        A station that has an override already keeps it: nothing is checked or sent.

        Every later handshake still tries the named cipher's key first, and the override's
        only when that one fails the tag check. The override is dropped when the held copy of
        the named key opens the reply, the override's key fails, the station names another
        cipher or it has another owner. The named key is not fetched again while the override's
        works: a station whose named key eufy corrected returns to it only after
        :meth:`async_remove_key_override`.

        Raises :class:`KeyOverrideError` (``reason``) when there is nothing to override or no
        key fits, the cloud call's typed errors (:class:`NoCachedSessionError` without a
        usable cloud session) and :class:`StorageError` when the cache cannot be saved; no
        new override is stored then.
        """
        await self._ensure_cache_loaded()
        async with self._credentials_lock:
            stored = self.cache.key_override(serial)
            found = stored is None
            if stored is None:
                stored = await self._find_key_override(serial)
                self.cache.set_key_override(serial, stored)
            try:
                await self.cloud.async_reset_key_refresh(serial)  # saves the cache
            except BaseException:
                if found:
                    self.cache.drop_key_override(serial)  # not saved: no connect may use it
                raise
        override = stored.override
        if found:
            _LOGGER.info(
                "%s: key override stored: the station names cipher %d, cipher %d's key opens "
                "its reply",
                redact_serial(serial),
                override.named_cipher_id,
                override.used_cipher_id,
            )
        return override

    async def async_remove_key_override(self, serial: str) -> bool:
        """Forget a station's key override; whether one was stored. A session that is up
        stays up; the next handshake uses the named cipher's key alone and fetches it again
        when the held copy fails. After a :class:`StorageError` the override is still
        stored: call it again."""
        await self._ensure_cache_loaded()
        async with self._credentials_lock:
            stored = self.cache.key_override(serial)
            if not self.cache.drop_key_override(serial):
                return False
            try:
                await self.cache.async_save()
            except BaseException:
                if stored is not None:
                    self.cache.set_key_override(serial, stored)  # a repeated call removes it
                raise
        _LOGGER.info("%s: key override dropped: removed on request", redact_serial(serial))
        return True

    async def _find_key_override(self, serial: str) -> StoredKeyOverride:
        """The key of the station's owner that opens its rejected reply (see
        :meth:`async_enable_key_override`), or :class:`KeyOverrideError`."""
        reply = self._open_key_rejection(serial)
        owner = await self.cloud.async_get_station_owner_id(serial)
        own = self.cache.cipher_key(serial, reply.cipher_id)
        if own is not None and opens_conn_init(reply, own):
            raise _named_key_works(serial, reply.cipher_id)
        opening = _opening_keys(reply, self.cache.owner_ecc_cipher_keys(owner))
        if not opening:
            records = await self.cloud.async_list_ciphers(serial, owner, login=False)
            reply = self._open_key_rejection(serial)  # the station may have retried meanwhile
            opening = _opening_keys(reply, ((r.cipher_id, r.ecc_private_key) for r in records))
            if reply.cipher_id in opening:
                raise _named_key_works(serial, reply.cipher_id)
        if not opening:
            raise KeyOverrideError(
                f"no key of the owner of {redact_serial(serial)} opens its handshake reply",
                reason=KeyOverrideRefusal.NO_MATCHING_KEY,
                cipher_id=reply.cipher_id,
                device_sn=serial,
            )
        used, key = next(iter(opening.items()))
        return StoredKeyOverride(
            override=KeyOverride(named_cipher_id=reply.cipher_id, used_cipher_id=used),
            account_id=owner,
            ecc_private_key=key,
        )

    def _open_key_rejection(self, serial: str) -> ConnInit:
        """The reply the station's last connect was rejected on, or :class:`KeyOverrideError`."""
        station = self.stations.get(serial)
        session = None if station is None else station.session
        rejected = None if session is None else session.rejected_conn_init
        version = None if session is None else session.stats().conn_init_version
        if version is not None and version != CONN_INIT_ECC_VERSION:
            raise KeyOverrideError(
                f"{redact_serial(serial)} answers the legacy RSA handshake, whose reply a key "
                "cannot be checked against",
                reason=KeyOverrideRefusal.NOT_ECIES,
                device_sn=serial,
            )
        if session is None or rejected is None:
            raise KeyOverrideError(
                f"no rejected handshake reply of {redact_serial(serial)} is held",
                reason=KeyOverrideRefusal.NO_REJECTED_REPLY,
                device_sn=serial,
            )
        if session.open_key_rejection is None:
            raise _named_key_works(serial, rejected.cipher_id)
        return rejected

    async def _ensure_cache_loaded(self) -> None:
        """At the start of a public call: the cache loaded (:meth:`_load_cache`), and saved
        again if the client was closed, since a call begun after the close uses it on."""
        await self.cache.async_reopen()
        await self._load_cache()

    async def _load_cache(self) -> None:
        """Read the store before anything reads or writes the cache.

        Without it, a cloud call made before :meth:`async_login` would work from an
        empty document — minting a new ``openudid``, logging in again — and then
        overwrite the stored one.
        """
        if not self.cache.loaded:
            await self.cache.async_load()

    async def async_discover(
        self, *, refresh: bool = False, rescan_regions: bool = False
    ) -> list[Station]:
        """Build a :class:`Station` per HomeBase from the (cached) device list.

        ``refresh`` forces a fresh cloud fetch; otherwise the cached list is used
        when there is one, so a warm start needs no cloud call at all.
        ``rescan_regions`` fetches too and asks every login scope, the suspended
        ones included (see :meth:`EufyCloudApi.async_fetch_devices`). With
        ``claims``, only the stations this account wins are built; the others are
        listed in :attr:`stations_served_elsewhere`. Stations included as remote go to
        :attr:`remote_stations`; the returned list holds the local ones. Devices
        nothing can be built for are listed in :attr:`skipped_devices`, every device of
        the list in :attr:`listed_devices`, and how the list was obtained in
        :attr:`device_list_source`. A discovery after the first emits
        :class:`~.events.StationsChanged` when it built a station or the list no longer
        names a built one, and :class:`~.events.DevicesChanged` for a built station whose
        paired devices or firmware changed and for a listed device no built station serves
        whose firmware changed (:meth:`_apply_listed`). When another call applies a newer
        list meanwhile, that one is applied here too, not this discovery's own.
        """
        await self._ensure_cache_loaded()
        asked = time.monotonic()
        devices = await self.cloud.async_get_devices(refresh=refresh, rescan_regions=rescan_regions)
        left_out, order = self._scopes_left_out(), self.cloud.device_list_order
        first = not self._discovered
        self._discovered = True
        self._list_fetched = self._list_fetched or left_out is not None
        before = self.listed_devices
        self._closed = False
        taken, scan = (order, devices, left_out), refresh or rescan_regions
        while (done := await self._async_build_listed(taken, scan=scan)) is None:
            if self._closed:
                return []
            taken = self._taken
        candidates, built = done
        self._apply_listed(before)
        if left_out is not None:
            self._apply_online(devices, asked, left_out)
        self._report_stations_changed(first, built, candidates)
        await self._forget_link_paths({d.device_sn for d in candidates})
        await self._save_kept_lock_states()
        return list(self.stations.values())

    async def _async_build_listed(
        self, taken: _TakenList, *, scan: bool
    ) -> tuple[list[CloudDevice], frozenset[str]] | None:
        """Apply a discovery's list to the listed devices, the claims and the stations, and
        build the new ones. Returns the list's stations and the serials built before; None,
        with the rest of the list not applied, once a newer list was taken or the client
        closed."""
        order, devices, _ = taken
        mqtt_locks = await _mqtt_locks(devices)
        if self._overtaken(order) or self._closed:
            return None
        self._set_listed_devices({d.device_sn: d for d in devices}, taken)
        candidates, children, self.skipped_devices, skipped = _group(
            devices, self._rtc_skip, mqtt_locks
        )
        self._mqtt_served = mqtt_locks - skipped
        # A station's claim decides for the devices paired to it. The MQTT locks served
        # without a station this client builds (no station, or one it skips) are claimed
        # too: with an included station they are paired to that this account wins (so
        # another account that lists the lock alone leaves it to this one), else by
        # themselves (paired to none of the list's stations, or to one another account
        # holds: served without it; a skipped station of their own: an account that builds
        # it wins it); a lock paired to a station the inclusion leaves out is claimed by
        # nobody here.
        stations = {d.device_sn for d in candidates}
        included = [d for d in candidates if self._reach(d) is not None]
        left_out = stations - {d.device_sn for d in included}
        # A skipped lock station served over MQTT follows the inclusion as its station would.
        left_out |= {
            d.device_sn
            for d in devices
            if d.is_station
            and d.device_sn in self._mqtt_served
            and d.device_sn not in stations
            and self._reach(d) is None
        }
        self._left_out = frozenset(left_out)
        locks = [
            d
            for d in devices
            if d.device_sn in self._mqtt_served
            and d.device_sn not in stations
            and (d.station_sn or d.device_sn) not in left_out
        ]
        if self._claims is None:
            self._claimed_locks = frozenset()
            served: frozenset[str] = frozenset(d.device_sn for d in included)
        else:
            served = self._claims.claim(self.cache.account, included, locks)
            held_stations = served & stations
            self._claimed_locks = frozenset(
                d.device_sn for d in locks if (d.station_sn or d.device_sn) not in held_stations
            )
        self.stations_served_elsewhere = tuple(d for d in included if d.device_sn not in served)
        self._not_served = frozenset(
            d.device_sn for d in candidates if d.device_sn not in served
        ) | (left_out - stations)
        on_demand_stations = await asyncio.to_thread(_load_settings, devices)
        await self._async_scan_models(devices, refresh=scan)
        if self._overtaken(order) or self._closed:
            return None
        built = frozenset(self.stations) | frozenset(self.remote_stations)
        self._apply_to_built_stations(candidates, children)
        for device in candidates:
            serial = device.device_sn
            sub_devices = tuple(children.get(serial, ()))
            if serial in built or serial not in served:
                continue
            if self._reach(device) is Reach.REMOTE:
                self.remote_stations[serial] = RemoteStation(device=device, sub_devices=sub_devices)
                continue
            session = self._station_session(
                device, sub_devices, on_demand=on_demand_stations.get(serial)
            )
            station = Station(
                device,
                session,
                sub_devices=sub_devices,
                cache=self.cache,
                listed_settings=self._listed_settings,
                cloud_refresh=self._refresh_cloud_state,
                cloud_record=partial(self._read_station_record, serial),
                login_country=self._login_country_code,
                lock_cloud=self.cloud,
                # listed_devices is replaced on each discovery: read it at call time
                account_devices=lambda: self.listed_devices.values(),  # noqa: PLW0108
                rtc_live=self._rtc_live_opener(device, session),
                online_reading=partial(self.device_online, serial)
                if serial in on_demand_stations and is_graded_lock(device)
                else None,
            )
            station.apply_cloud_device(device)  # the cached snapshot, until a fresh one
            self.stations[serial] = station
            self._unsubs.append(station.subscribe(self._on_station_event))
        return candidates, built

    def _overtaken(self, order: int) -> bool:
        """Whether a newer device list than that of ``order`` was taken; asked right before
        a list is applied, with no await in between."""
        return self._taken[0] > order

    def _scopes_left_out(self) -> tuple[str, ...] | None:
        """The login scopes the last device list has no new answer of; None for a list that was
        not fetched."""
        scopes = self.cloud.device_list_scopes
        fetched = self.cloud.device_list_source == "fetched"
        return scopes.left_out if fetched and scopes is not None else None

    def _set_listed_devices(self, records: Mapping[str, CloudDevice], taken: _TakenList) -> None:
        """Take ``records`` as :attr:`listed_devices`: the one place a device list
        (``taken``, as :attr:`_taken`; a discovery's, a cloud-state refresh's) replaces the
        listed records, before the built stations take theirs. A fetched one is told
        (:class:`~.events.DeviceListFetched`)."""
        self._taken = taken
        self.listed_devices = MappingProxyType(dict(records))
        if (left_out := taken[2]) is not None:
            self._bus.emit(DeviceListFetched(left_out=left_out))

    def _apply_to_built_stations(
        self, candidates: Iterable[CloudDevice], children: Mapping[str, Sequence[CloudDevice]]
    ) -> int:
        """Apply a device list (:func:`_group`'s stations and their paired devices) to each
        built station: its paired devices follow the list in place
        (:meth:`Station.update_sub_devices`, :class:`~.events.DevicesChanged`), then its own
        record (:meth:`Station.apply_cloud_device`). Returns how many station values were
        news. A station not built yet is left to :meth:`async_discover`."""
        news = 0
        for device in candidates:
            station = self.stations.get(device.device_sn)
            if station is None:
                continue
            station.update_sub_devices(tuple(children.get(device.device_sn, ())))
            news += station.apply_cloud_device(device)
        return news

    def _station_session(
        self,
        device: CloudDevice,
        sub_devices: tuple[CloudDevice, ...],
        *,
        on_demand: float | None,
    ) -> StationSession:
        """The session of a station that :func:`_group` kept: over WebRTC for a station
        the eufy app reaches only that way (:meth:`_rtc_skip` let it through), else P2P.
        ``on_demand`` is the seconds the link of a station reached on demand stays open
        after its last use (:func:`_on_demand_stations`), None for a held one."""
        serial = device.device_sn
        common: dict[str, Any] = {
            "did": device.p2p_did,
            "on_demand": on_demand is not None,
            "idle_close": ON_DEMAND_IDLE_CLOSE if on_demand is None else on_demand,
            "expect_channels": station_channels(device, sub_devices),
            "block_aliases": station_block_aliases(device),
            "paired_channels": device_channels(sub_devices),
            "cloud_problems_reported": True,
            "max_sessions": self._max_sessions,
            "e2e_keys": self._e2e_key_provider(serial),
            "on_link_up": partial(self._lock_online.heard, serial, OnlineSource.SESSION),
        }
        if app_webrtc_only(route_device(device)):
            return StationSession(
                serial,
                self._credential_provider(serial),
                link_factory=self._rtc_link_factory(device),
                **common,
            )
        return StationSession(
            serial,
            self._credential_provider(serial),
            host=self._search_host(device),
            port=self._discovery_port,
            local_port=self._local_ports.get(serial, 0),
            wake_provider=self._wake_provider(device),
            key_refresh=_CachedKeyRefreshLatch(self.cache, serial),
            held_keys=self.cache.ecc_cipher_keys,
            key_override=_CachedKeyOverride(self.cache, serial),
            extra_hosts=extra_search_hosts(device, self._search_host(device)),
            connect_path=self.cache.link_path(serial),
            lan_reply_blocked=self.cache.lan_reply_blocked(serial),
            local_networks=self._local_networks,
            **common,
        )

    def _rtc_config(self, device: CloudDevice) -> RtcConfig | None:
        """The WebRTC inputs of ``device`` (a station): its device-list entry, the
        account's user id and this install's id; None when one is missing."""
        if missing_inputs(device.raw) or not (user_id := self.cloud.user_id):
            return None
        return RtcConfig.from_device(device.raw, user_id=user_id, app_id=self.cache.openudid)

    def _rtc_skip(self, device: CloudDevice) -> SkipReason | None:
        """Why a station the eufy app reaches only over WebRTC is not built (None: it is,
        over WebRTC): ``"webrtc_only"`` when its WebRTC inputs are missing,
        ``"rtc_unavailable"`` when only the opt-in (``rtc``) or the ``rtc`` extra is."""
        if self._rtc_config(device) is None:
            return "webrtc_only"
        if not self._rtc or not _rtc_extra_installed():
            return "rtc_unavailable"
        return None

    def _rtc_live_opener(
        self, device: CloudDevice, session: StationSession
    ) -> RtcLiveOpener | StationLiveOpener | None:
        """The WebRTC live-call opener of a station (``device``), for the devices the
        eufy app streams over WebRTC behind it, or the station itself: with ``rtc`` True,
        the ``rtc`` extra and the station's WebRTC inputs; else None. A station reached only
        over WebRTC places the calls on the login of its own ``session``, a P2P station on one
        of their own. Opens nothing until a live open asks."""
        if not self._rtc or not _rtc_extra_installed():
            return None
        config = self._rtc_config(device)
        if config is None:
            return None
        if app_webrtc_only(route_device(device)):
            from .rtc.link import RtcLink  # noqa: PLC0415 - the rtc package, for RTC stations only
            from .rtc.station_live import StationLiveOpener  # noqa: PLC0415 - as above

            if not isinstance(session.link, RtcLink):
                return None
            options = self._rtc_options_of("ice_factory", "heartbeat_interval")
            return StationLiveOpener(
                config, session.link, self._identity_provider(device.device_sn), **options
            )
        from .rtc.live_call import RtcLiveOpener  # noqa: PLC0415 - the rtc package, on use

        options = self._rtc_options_of(*_RTC_LINK_OPTIONS, "heartbeat_interval")
        return RtcLiveOpener(config, self._identity_provider(device.device_sn), **options)

    def _rtc_link_factory(self, device: CloudDevice) -> Callable[[LinkHost], StationLink]:
        """Builds the station's :class:`~.rtc.link.RtcLink` (its inputs as
        :meth:`_rtc_skip` checked them)."""
        from .rtc.link import RtcLink  # noqa: PLC0415 - the rtc package, for RTC stations only

        config = self._rtc_config(device)
        if config is None:  # _rtc_skip passed it: the inputs were there
            raise UnsupportedError("the station's WebRTC inputs are missing")
        identity = self._identity_provider(device.device_sn)
        options = self._rtc_options_of(*_RTC_LINK_OPTIONS)

        def firmware() -> int | None:
            """The firmware of the newest device list (an update changes it)."""
            listed = self._rtc_config(self._listed_device(device.device_sn) or device)
            return config.firmware if listed is None else listed.firmware

        def factory(session: LinkHost) -> StationLink:
            return RtcLink(session, config, identity, firmware=firmware, **options)

        return factory

    def _rtc_options_of(self, *keys: str) -> dict[str, Any]:
        """The private RTC seams among ``keys`` that ``_rtc_options`` sets."""
        return {k: v for k, v in self._rtc_options.items() if k in keys}

    def _identity_provider(self, station_sn: str) -> Callable[[], Awaitable[CommandIdentity]]:
        """Who a WebRTC station's commands name: its owner's account id and this
        account's user name; a cloud failure becomes a ``CloudProblem``, as for P2P."""

        async def provide() -> CommandIdentity:
            async with self._credentials_lock:
                await self._load_cache()
                try:
                    account_id = await self.cloud.async_get_station_owner_id(station_sn)
                except CloudError as err:
                    self._cloud_failed(err, station_sn)
                    raise
            return CommandIdentity(account_id=account_id, user_name=self.cloud.user_name)

        return provide

    async def _forget_link_paths(self, listed: Collection[str]) -> None:
        """Drop the kept link path of every station a whole device list (fetched now,
        or the cache of one) no longer names; a list the cloud did not answer whole
        (``"fallback"``, ``"unsent"``) drops none."""
        if self.device_list_source not in ("fetched", "cache"):
            return
        dropped = [
            serial
            for serial in self.cache.station_serials()
            if serial not in listed and self.cache.drop_link_path(serial)
        ]
        if dropped:
            await self.cache.async_save()

    def _note_link_path(self, serial: str) -> None:
        """Keep how a built station's link came up and whether its LAN reply was blocked,
        for its session after a restart (saved only when either changed)."""
        station = self.stations.get(serial)
        if station is None:
            return
        session = station.session
        path = session.connect_path
        if path is not None and self.cache.set_link_path(
            serial, path, lan_reply_blocked=session.lan_reply_blocked
        ):
            self.cache.schedule_save()

    def _note_own_key(self, serial: str) -> None:
        """Remember that a built station's session has a key of its own, and warn once when a
        later one has none (again after one that had)."""
        station = self.stations.get(serial)
        if station is None:
            return
        session = station.session
        if session.own_key:
            session.own_key_lost = False
            if self.cache.note_own_key(serial):
                self.cache.schedule_save()
        elif (
            session.own_key is False and not session.own_key_lost and self.cache.had_own_key(serial)
        ):
            session.own_key_lost = True
            _LOGGER.warning(
                "%s: the connection to this station had an encryption key of its own before and "
                "now has none: it still works, but anyone in the home network could read or "
                "imitate it. A firmware update or a change at eufy can be the reason; check the "
                "network for anything unusual and report this with the debug log",
                redact_serial(serial),
            )

    def _login_country_code(self) -> str | None:
        """The code of the country the account logs in with; None while unknown."""
        country = self.cloud.login_country
        return None if country is None else country.code

    @property
    def device_list_source(self) -> DeviceListSource | None:
        """How the last device list was obtained (:data:`~.cloud.status.DeviceListSource`):
        ``"fetched"`` is an answer of the cloud, of the scopes :attr:`device_list_scopes`
        names; None before the first list."""
        return self.cloud.device_list_source

    @property
    def device_list_scopes(self) -> DeviceListScopes | None:
        """The login scopes the last device list fetched in this run covers, and those it
        leaves out; None before the first."""
        return self.cloud.device_list_scopes

    def _report_stations_changed(
        self, first: bool, built: frozenset[str], candidates: Sequence[CloudDevice]
    ) -> None:
        """Emit :class:`StationsChanged` for the stations this discovery built and the
        built ones its list no longer names (once each); nothing on the first discovery."""
        now_built = frozenset(self.stations) | frozenset(self.remote_stations)
        unlisted = built - {d.device_sn for d in candidates}
        removed, self._unlisted = unlisted - self._unlisted, unlisted
        added = now_built - built
        if first or not (added or removed):
            return
        self._bus.emit(
            StationsChanged(
                added=tuple(sorted(added)),
                removed=tuple(sorted(removed)),
                source=self.cloud.device_list_source,
            )
        )

    # ── models without a bundled file ───────────────────────────────────────

    async def _async_scan_models(self, devices: Sequence[CloudDevice], *, refresh: bool) -> None:
        """Ask the cloud for the thing description of every product code of the account,
        in one request, on the first discovery and on every ``refresh``.

        A code without a bundled file gets its TD's settings listed read-only
        (:func:`~.devices.td.parse_thing_description`); a bundled code whose TD version
        is newer than the file's is logged once at INFO. The request never logs in.
        Every failure is logged once per code and reason and leaves the code unlisted;
        none is raised.
        """
        if self._scanned and not refresh:
            return
        self._scanned = True
        codes = _account_codes(devices)
        self._account_models = codes
        if not codes:
            return
        bundled = frozenset(await asyncio.to_thread(bundled_codes))
        missing = tuple(c for c in codes if c not in bundled)
        try:
            things = await self.cloud.async_get_thing_descriptions(codes)
        except NoCachedSessionError:
            self._scan_note(missing, "no cached cloud session", logging.INFO)
            return
        except KeyExchangeRefusedError:
            # The next ordinary call runs a new key exchange; the next refresh lists them.
            self._scan_note(missing, _SCAN_KEY_REFUSED, logging.INFO)
            return
        except EufySecurityError as err:
            # The message, never the class name: an internal error type is no user text.
            reason = str(err) or "cloud request failed"
            self._scan_note(missing, reason, logging.WARNING, kind=type(err))
            return
        found = _by_code(things, codes)
        for code in codes:
            td = found.get(code)
            if td is None:
                if code in missing:
                    self._scan_note((code,), "not in the cloud's reply", logging.INFO)
                continue
            version = td_version(td)
            if version is not None:
                self._cloud_td[code] = version
            if code in missing:
                try:
                    settings = parse_thing_description(code, td)
                except ValueError as err:
                    self._scan_note((code,), str(err), logging.WARNING)
                    continue
                self._listed[code] = tuple(sorted(settings.values(), key=lambda s: s.key))
            else:
                await self._note_newer(code, version)

    def _scan_note(
        self, codes: Sequence[str], reason: str, level: int, *, kind: object = None
    ) -> None:
        """Log that the thing descriptions of ``codes`` (unbundled ones) stay unlisted:
        once per code and ``kind`` (``reason`` when None)."""
        if not codes:
            _LOGGER.debug("model scan skipped: %s", reason)
            return
        for code in codes:
            if self._scan_throttle.should_log(("scan", code, reason if kind is None else kind)):
                _LOGGER.log(
                    level, "no settings listed for %s from its thing description: %s", code, reason
                )

    async def _note_newer(self, code: str, version: int | None) -> None:
        """Log once when the cloud's TD of bundled ``code`` is newer than the file's."""
        if version is None:
            return
        bundled = await asyncio.to_thread(_bundled_version, code)
        newer = bundled is not None and version > bundled
        if newer and self._scan_throttle.should_log(("newer", code, version)):
            _LOGGER.info(
                "vendor data for %s is newer than bundled (td %d > %d)", code, version, bundled
            )

    def model_status(self) -> tuple[ModelStatus, ...]:
        """One :class:`ModelStatus` per product code of the account, sorted by code;
        ``()`` before the first :meth:`async_discover`. Sync and free of I/O: discovery
        has loaded the bundled listing and every account model's file."""
        if not self._account_models:
            return ()
        bundled = frozenset(bundled_codes())
        out: list[ModelStatus] = []
        for code in self._account_models:
            state: ModelState
            if code in bundled:
                state = "bundled"
            elif code in self._listed:
                state = "cloud-listed"
            else:
                state = "unknown"
            version = _bundled_version(code) if code in bundled else None
            out.append(ModelStatus(code, state, version, self._cloud_td.get(code)))
        return tuple(out)

    def _listed_settings(self, product_code: str) -> tuple[Setting, ...]:
        """The settings listed from the cloud TD for ``product_code``; ``()`` for none."""
        return self._listed.get(product_code, ())

    def _wake_provider(self, device: CloudDevice, *, login: bool = True) -> WakeProvider:
        """A :class:`~.p2p.session.WakeProvider` for a station's rendezvous connect (every
        station; the session decides when it runs): its rendezvous servers (from the
        cloud entry) and a cached-or-fetched DSK. None without servers, and with
        ``cached_only`` None without a fresh cached DSK (no cloud call). A cloud failure
        becomes a ``CloudProblem`` and returns None, so the connect falls back to LAN
        discovery; a replaced session is raised (an on-demand station fails at once).
        Without ``login`` the DSK fetch never logs in."""
        cloud, serial = self.cloud, device.device_sn
        servers = device.rendezvous_servers

        async def provide(*, cached_only: bool = False) -> Wake | None:
            if not servers:
                return None
            await self._load_cache()
            if dsk := cloud.cached_dsk_key(serial):
                return Wake(servers=servers, dsk=dsk)  # no cloud call: no success either
            if cached_only:
                return None
            try:
                dsk = await cloud.async_get_dsk_key(serial, login=login)
            except SessionReplacedError as err:
                # No wake is possible until a human takes the session back: fail the
                # connect now rather than after a LAN search a sleeping camera ignores.
                self._cloud_failed(err, serial)
                raise
            except CloudError as err:
                self._cloud_failed(err, serial)
                return None
            self._cloud_succeeded()
            return Wake(servers=servers, dsk=dsk)

        return provide

    def _credential_provider(self, station_sn: str) -> CredentialProvider:
        """The station's credentials; a cloud failure inside it becomes a ``CloudProblem``.

        A forced refresh counts as a successful cloud call; it emits
        ``CredentialsRefreshed`` only when it returned the key the handshake uses (the
        RSA key after an RSA CONN_INIT, else the ECC key).
        """
        cloud, cache = self.cloud, self.cache

        async def provide(
            *, refresh: bool, cipher_id: int | None, keys_optional: bool = False
        ) -> P2PCredentials:
            async with self._credentials_lock:
                return await fetch(
                    refresh=refresh, cipher_id=cipher_id, keys_optional=keys_optional
                )

        async def fetch(
            *, refresh: bool, cipher_id: int | None, keys_optional: bool
        ) -> P2PCredentials:
            await self._load_cache()
            if cipher_id is None:
                cipher_id = cache.station_cipher_id(station_sn)
            elif cipher_id != cache.station_named_cipher_id(station_sn):
                # Stored before the fetch, so a failed fetch keeps the id the station named.
                cache.set_station_cipher_id(station_sn, cipher_id)
                await cache.async_save()
            owner_age = cache.seconds_since_refresh("owner")
            last_login = _last_login(cache)
            try:
                account_id = await cloud.async_get_station_owner_id(station_sn, refresh=refresh)
                # A station naming no cipher runs under its static key: nothing to fetch.
                keys = CipherKeys(ecc_private_key=None, rsa_private_key=None)
                if cipher_id != CONN_INIT_NO_CIPHER:
                    try:
                        keys = await cloud.async_get_cipher_keys(
                            station_sn, cipher_id, refresh=refresh
                        )
                    except (CipherUnavailableError, CipherKeyMissingError):
                        if not keys_optional:
                            raise
                        # The session runs under the static key: no problem to report.
                        _LOGGER.debug(
                            "%s: no key served for cipher %d; credentials without keys",
                            redact_serial(station_sn),
                            cipher_id,
                        )
                        return P2PCredentials(
                            account_id=account_id,
                            user_name=cloud.user_name,
                            ecc_private_key="",
                            cipher_id=cipher_id,
                        )
            except CloudError as err:
                self._cloud_failed(err, station_sn)
                raise
            if refresh:
                self._cloud_succeeded()
            # keys_optional marks the RSA handshake (CredentialProvider): announce a
            # refresh only when the key that handshake uses came back.
            if refresh and (keys.rsa_private_key if keys_optional else keys.ecc_private_key):
                age = cache.seconds_since_refresh("owner")
                self._bus.emit(
                    CredentialsRefreshed(
                        station_sn=station_sn,
                        cipher=True,
                        owner_id=age is not None and (owner_age is None or age < owner_age),
                        login=_last_login(cache) != last_login,
                    )
                )
            _LOGGER.debug(
                "%s: P2P credentials (refresh=%s): account_id %s, user_name %s, cipher %d key %s, "
                "RSA key %s",
                redact_serial(station_sn),
                refresh,
                Secret(account_id),
                Identifier(cloud.user_name),
                cipher_id,
                Secret(keys.ecc_private_key or ""),
                "held" if keys.rsa_private_key else "none",
            )
            return P2PCredentials(
                account_id=account_id,
                user_name=cloud.user_name,
                ecc_private_key=keys.ecc_private_key or "",
                cipher_id=cipher_id,
                rsa_private_key=keys.rsa_private_key,
            )

        return provide

    def _e2e_key_provider(self, station_sn: str) -> E2EKeyProvider:
        """The RSA key of the station owner's cloud cipher an end-to-end encrypted
        recording names (``get_ciphers``, as the eufy app fetches it); a cloud failure
        inside it becomes a ``CloudProblem``."""

        async def provide(key_id: int) -> str | None:
            await self._load_cache()
            try:
                keys = await self.cloud.async_get_cipher_keys(station_sn, key_id)
            except (CipherUnavailableError, CipherKeyMissingError):
                return None  # the recording's problem, not the account's
            except CloudError as err:
                self._cloud_failed(err, station_sn)
                raise
            return keys.rsa_private_key

        return provide

    def _cloud_failed(self, error: CloudError, station_sn: str | None) -> None:
        """Emit a ``CloudProblem`` for ``error``, once per error type until a cloud success."""
        if not CloudProblem.covers(error) or type(error) in self._cloud_problems:
            return
        self._cloud_problems.add(type(error))
        self._bus.emit(CloudProblem(error=error, station_sn=station_sn))

    def _cloud_succeeded(self) -> None:
        """A cloud call or login succeeded: the next failure of any type is news again."""
        self._cloud_problems.clear()

    def _on_push_token_upload(self, error: CloudError | None) -> None:
        if error is None:
            self._cloud_succeeded()
        else:
            self._cloud_failed(error, None)

    @property
    def push_running(self) -> bool:
        """Whether the cloud push listener is listening (see :class:`~.events.PushChanged`).

        False before ``async_start(push=True)``, while the listener restarts after it
        stopped listening, and after ``async_close``.
        """
        return self._push_running

    @property
    def push_error(self) -> EufySecurityError | None:
        """The last push start or restart failure; None while listening or after a clean stop."""
        return self._push_error

    def _on_push_listening(self, running: bool, error: EufySecurityError | None) -> None:
        """Track the listener's state; emit ``PushChanged`` on a change, not per retry."""
        previous = self._push_error
        changed = running != self._push_running or (
            not running and error is not None and type(error) is not type(previous)
        )
        self._push_running, self._push_error = running, error
        if not changed:
            return
        if isinstance(error, CloudError) and CloudProblem.covers(error):
            # Delivered as a CloudProblem (de-duplicated with the token upload's report).
            self._cloud_failed(error, None)
            error = None
        self._bus.emit(PushChanged(running=running, error=error))

    def _reach(self, device: CloudDevice) -> Reach | None:
        serial = device.device_sn
        if callable(self._included):
            if serial not in self._station_reaches:
                answer: Any = self._included(device)
                if inspect.iscoroutine(answer):
                    answer.close()
                    raise ValueError("stations callable must be synchronous")
                self._station_reaches[serial] = None if answer is None else Reach(answer)
            return self._station_reaches[serial]
        return Reach.LOCAL if self._included is None else self._included.get(serial)

    def _search_host(self, device: CloudDevice) -> str | None:
        return self._station_hosts.get(device.device_sn) or lan_address(device.local_ip)

    async def async_station_choices(
        self, *, timeout: float | None = None, port: int = DISCOVERY_PORT
    ) -> list[StationChoice]:
        """Every station on the account, with its reach after one LAN probe and, for
        the mains stations it did not find, one rendezvous probe.

        For a setup step that asks which stations to include (see :mod:`.inclusion`).
        Builds nothing and opens no session; the device list comes from the cache
        when there is one. Safe on a running account: the LAN probe is the one of
        :meth:`async_probe_lan`, so a station with a connected session is never
        searched and is reported local, at the session's host (``rendezvous`` True
        when its link came through the servers). A built station whose session is down
        is not punched either (its own reconnect may be punching it): ``rendezvous`` is
        True when its last link came through the servers, else None. A built station's
        last link is the one of this run, or before its first one the path stored from
        an earlier run.

        A station that did not answer the LAN probe and lists rendezvous servers is
        then punched through them (:meth:`~.p2p.transport.PPPPTransport.punch_probe`:
        its first ``PUNCH_PKT`` is success, then a ``CLOSE``; no session), and
        :attr:`~.inclusion.StationChoice.rendezvous` records the outcome. This needs
        the station's DSK (one cached ``get_dsk_keys``, never a login); a cloud failure
        is reported as a :class:`~.events.CloudProblem` and leaves that station's LAN
        result. A station reached on demand is never probed this way: the punch would
        wake a battery station. At most :data:`RENDEZVOUS_PROBE_CONCURRENCY` stations are
        probed at a time, each for :data:`RENDEZVOUS_PROBE_TIMEOUT`, all within
        :data:`RENDEZVOUS_PROBE_BUDGET`.
        """
        await self._ensure_cache_loaded()
        devices = await self.cloud.async_get_devices()
        candidates, children, self.skipped_devices, _ = _group(
            devices, self._rtc_skip, await _mqtt_locks(devices)
        )
        paths = [
            lan_path_for(
                device,
                search_host=self._search_host(device),
                local_port=self._local_ports.get(device.device_sn, 0),
            )
            for device in candidates
        ]
        on_demand = await asyncio.to_thread(_on_demand_stations, candidates)
        probed = await self._probe(paths, candidates, timeout=timeout, port=port)
        punched = await self._probe_rendezvous(
            [
                device
                for device, path in zip(candidates, probed, strict=True)
                if not path.answered
                and device.device_sn not in self.stations
                and device.device_sn not in on_demand
                and not app_webrtc_only(route_device(device))  # no P2P rendezvous
            ]
        )
        for serial, station in self.stations.items():
            if station.session.connect_path is ConnectPath.RENDEZVOUS:
                punched[serial] = True
        return [
            StationChoice(
                device=device,
                sub_devices=tuple(children.get(device.device_sn, ())),
                path=path,
                rendezvous=punched.get(device.device_sn),
                connects_on_demand=device.device_sn in on_demand,
            )
            for device, path in zip(candidates, probed, strict=True)
        ]

    async def _probe_rendezvous(self, devices: list[CloudDevice]) -> dict[str, bool | None]:
        """Whether each of ``devices`` answers a punch through its rendezvous servers,
        by serial; None for a station without servers or whose DSK cannot be fetched,
        and a station still probed at the budget's end is left out (see
        :meth:`async_station_choices`, which passes no station reached on demand)."""
        if not devices:
            return {}
        limit = asyncio.Semaphore(RENDEZVOUS_PROBE_CONCURRENCY)

        async def probe(device: CloudDevice) -> bool | None:
            async with limit:
                serial = redact_serial(device.device_sn)
                try:
                    wake = await self._wake_provider(device, login=False)()
                except SessionReplacedError:
                    wake = None  # reported as a CloudProblem by the provider
                if wake is None:
                    _LOGGER.debug("%s: no rendezvous probe (no servers or no DSK)", serial)
                    return None
                register_secret_bytes(wake.dsk)
                transport = PPPPTransport(on_chunk=_ignore, on_lost=_ignore)
                try:
                    await transport.punch_probe(
                        expected_did=Did.parse(device.p2p_did or ""),
                        wake=wake,
                        timeout=RENDEZVOUS_PROBE_TIMEOUT,
                    )
                except EufySecurityError as err:
                    _LOGGER.debug("%s: rendezvous probe unanswered: %s", serial, err)
                    return False
                finally:
                    transport.close(send_close=False)
                _LOGGER.debug("%s: rendezvous probe answered", serial)
                return True

        tasks = {device.device_sn: asyncio.create_task(probe(device)) for device in devices}
        pending: set[asyncio.Task[bool | None]] = set(tasks.values())
        try:
            _done, pending = await asyncio.wait(tasks.values(), timeout=RENDEZVOUS_PROBE_BUDGET)
        finally:
            # On the budget's end and on the caller's cancel alike: no probe outlives it.
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        if pending:
            _LOGGER.debug(
                "%d rendezvous probe(s) cut off after %.0fs", len(pending), RENDEZVOUS_PROBE_BUDGET
            )
        return {serial: task.result() for serial, task in tasks.items() if task not in pending}

    async def async_probe_lan(
        self, *, timeout: float | None = None, port: int = DISCOVERY_PORT
    ) -> list[LanPath]:
        """Each built station's :class:`LanPath`, with one LAN discovery folded in.

        Searches the broadcast address and every known station address at once (the
        :attr:`~.network.LanPath.host`: configured, the cloud's, or the one the station
        reports) and records where each station answered from. It opens no session and needs
        no cloud, so it suits a setup step (a pinned local port is not reused here:
        discovery binds an ephemeral one).

        Guarantee: a station with a connected session is never sent a LAN_SEARCH. It is
        reported from its session instead (answered, ``observed_ip`` = the session's
        host; ``answered`` None when that link needed a punch because its LAN reply was
        blocked), so the probe may run while the sessions are live. While any station of
        the account is connected no broadcast is sent either: only the known addresses
        of the stations that are not connected are searched, so a station without a
        known address is found only while nothing is connected.
        """
        stations = list(self.stations.values())
        return await self._probe(
            [station.lan_path for station in stations],
            [station.device for station in stations],
            timeout=timeout,
            port=port,
        )

    async def _probe(
        self,
        paths: list[LanPath],
        devices: list[CloudDevice],
        *,
        timeout: float | None,
        port: int,
    ) -> list[LanPath]:
        """``paths`` (one per device, same order) with one discovery folded in.

        Stations with a connected session are not searched (see :meth:`async_probe_lan`).
        """
        from .p2p.discovery import discover_stations  # noqa: PLC0415 - a setup-time call

        live = {
            serial: station.session
            for serial, station in self.stations.items()
            if station.session.connected
        }
        live_hosts = {session.host for session in live.values()}
        targets = {
            path.host
            for path in paths
            if path.host and path.serial not in live and path.host not in live_hosts
        }
        if not live:
            targets.add(BROADCAST)
        if all(path.serial in live for path in paths):
            targets.clear()

        async def search(target: str) -> list[Any]:
            try:
                return await discover_stations(timeout=timeout, port=port, target=target)
            except EufySecurityError as err:
                _LOGGER.debug("LAN probe of %s failed: %s", target, err)
                return []

        results = await asyncio.gather(*(search(target) for target in sorted(targets)))
        replies = [reply for found in results for reply in found]
        return [
            # A link whose LAN reply was blocked proves no reply: report it unprobed.
            replace(
                path,
                answered=None if path.lan_reply_blocked else True,
                observed_ip=live[path.serial].host,
            )
            if path.serial in live
            else with_discovery(path, device.p2p_did, replies)
            for path, device in zip(paths, devices, strict=True)
        ]

    # ── running ──────────────────────────────────────────────────────────────

    # ── locks ────────────────────────────────────────────────────────────────

    def use_mqtt(self, account: EufyMqttAccount | None) -> None:
        """Serve the lock commands of locks the eufy app reaches over MQTT through
        ``account`` (an :class:`~.mqtt.account.EufyMqttAccount` the consumer started for
        this account); None stops. Their status reports from the broker go into each
        lock's one merged reading (its station's, or the client's for a lock no station of
        this client serves: :class:`~.events.LockStateChanged` with ``station_sn`` None, and
        the battery level a report names, :meth:`lock_battery`),
        which a command reads and waits on; a lock another account of the process serves,
        or one paired to a station the inclusion leaves out, has no reading here, and its
        reports are dropped. Each command reads the
        account's user id and display name when it is sent, so this may come before the
        login. A cloud error of the account's certificate fetch (which never logs in) is
        reported as :class:`~.events.CloudProblem` (``station_sn`` None), each change of a
        scope's broker connection as :class:`~.events.MqttConnectionChanged` naming the
        devices it concerns.
        """
        if self._mqtt_locks is not None:
            self._mqtt_locks.close()
            self._mqtt_locks = None
        if self._mqtt_unlisten is not None:
            self._mqtt_unlisten()
            self._mqtt_unlisten = None
        if self._mqtt_unwatch is not None:
            self._mqtt_unwatch()
            self._mqtt_unwatch = None
            self._broker_missed(self.listed_devices)
        if account is not None:
            self._mqtt_unlisten = account.add_cloud_error_listener(self._on_mqtt_cloud_error)
            self._mqtt_unwatch = account.add_connection_listener(self._on_mqtt_connection)
            from .mqtt.locks import MqttLocks  # noqa: PLC0415 - the optional extra's module

            self._mqtt_locks = MqttLocks(
                account,
                user=self.cloud,
                states=self._lock_states,
                devices=self._listed_device,
                heard=lambda serial: self._lock_online.heard(serial, OnlineSource.MQTT),
            )

    def _on_mqtt_cloud_error(self, error: CloudError) -> None:
        self._cloud_failed(error, None)

    def _on_mqtt_connection(self, connected: bool, device_sns: tuple[str, ...]) -> None:
        if not connected:
            self._broker_missed(device_sns)
        self._bus.emit(MqttConnectionChanged(connected=connected, device_sns=device_sns))

    def _broker_missed(self, device_sns: Iterable[str]) -> None:
        """No broker connection reports ``device_sns`` now: told to every lock state kept,
        also of a lock another account serves meanwhile."""
        kept = (self._listed_locks, *(s._locks for s in self.stations.values()))
        for device_sn in device_sns:
            for states in kept:
                states.missed(device_sn)

    def _listed_device(self, device_sn: str) -> CloudDevice | None:
        return self.listed_devices.get(device_sn)

    def _apply_listed(self, before: Mapping[str, CloudDevice]) -> None:
        """Take a new :attr:`listed_devices` (``before``: the one it replaced) for the
        devices no built station serves: the locks among them read their state from the new
        copy, and each of :meth:`_listed_lock_devices` whose record lists another firmware
        than in ``before`` emits :class:`~.events.DevicesChanged` keyed by its own serial
        (a device a built station serves reports through that station). Then take the settings
        the copy names for every lock, a station's too."""
        self._listed_locks.refresh()
        for device in self._listed_lock_devices():
            old = before.get(device.device_sn)
            if old is not None and old.firmware_versions != device.firmware_versions:
                serial = device.device_sn
                self._bus.emit(DevicesChanged(station_sn=serial, firmware=(serial,)))
        self._take_lock_settings()

    def _take_lock_settings(self) -> None:
        """Read the settings of each lock :meth:`lock_settings` answers for from
        :attr:`listed_devices`, and emit the changed ones."""
        locks = [
            d
            for d in self.listed_devices.values()
            if is_graded_lock(d) and not is_guest(d) and self._lock_states(d.device_sn) is not None
        ]
        for serial, settings in self._lock_settings.take(locks):
            station = self.station_for(serial)
            self._bus.emit(
                LockSettingsChanged(
                    device_sn=serial,
                    settings=settings,
                    station_sn=None if station is None else station.serial,
                )
            )

    def _apply_online(
        self, devices: Iterable[CloudDevice], asked: float, left_out: Collection[str]
    ) -> None:
        """Read whether each lock of :meth:`_online_scope` is online from ``devices``, a list
        the cloud answered, asked for at ``asked``. The records of the scopes ``left_out`` of
        it are from an earlier list and say nothing."""
        listed = {d.device_sn: d for d in devices if d.region not in left_out}
        self._lock_online.apply(listed, asked=asked)

    def _online_scope(self) -> dict[str, CloudDevice]:
        """The locks :meth:`device_online` answers for, by serial: those whose state the client
        keeps itself (:meth:`_listed_lock_devices`) and those that are their own built station,
        reached on demand."""
        if self._closed:
            return {}
        own = (
            s.device
            for s in self.stations.values()
            if s.connects_on_demand and not self._served_elsewhere(s.device)
        )
        return {d.device_sn: d for d in (*self._listed_lock_devices(), *own) if is_graded_lock(d)}

    def _has_live_session(self, device_sn: str) -> bool:
        """Whether a link to the lock stands, its handshake answered
        (:attr:`.StationSession.connected`), announced or not."""
        station = self.stations.get(device_sn)
        return station is not None and station.session.connected

    def _online_changed(self, device_sn: str) -> None:
        if (station := self.stations.get(device_sn)) is not None:
            station.refresh_state()

    def _unserved_devices(self) -> list[CloudDevice]:
        """The listed devices no built station serves (:meth:`station_for` finds none)."""
        return [d for d in self.listed_devices.values() if self.station_for(d.device_sn) is None]

    def _listed_lock_devices(self) -> list[CloudDevice]:
        """The listed devices whose lock state the client keeps: those no built station
        serves, less those another account serves and those of a station the inclusion
        leaves out."""
        return [
            d
            for d in self._unserved_devices()
            if not self._served_elsewhere(d) and not self._is_left_out(d)
        ]

    def _copy_locks(self) -> list[CloudDevice]:
        """The listed locks whose state the client reads from the device list's copy
        (:meth:`_listed_lock_devices` whose model names a lock-state parameter): a lock no
        station of this client serves."""
        return [
            d for d in self._listed_lock_devices() if self._listed_locks.param_of(d) is not None
        ]

    def _on_kept_lock_state(self, event: Event) -> None:
        if isinstance(event, (LockStateChanged, LockBatteryChanged)) and (
            event.station_sn in (None, event.device_sn)
        ):
            self._keep_lock_states()

    def _keep_lock_states(self) -> None:
        """Write the last reading taken of each lock of :meth:`_copy_locks`, and of each lock that
        is its own built station reached on demand (no session reads it at start) and that no other
        account serves, into the cached device list as its lock-state parameter (its code and time),
        as the eufy app writes each status it receives into the lock's record: a warm start reads it
        at once. Every fetched list keeps it, the newer of it and the list's copy
        (:meth:`~.storage.SessionCache.set_devices`). A reading older than the cached value is
        written only when it was taken, or stayed, knowing that one
        (:meth:`~.station.locks.LockStates.known_before`); a station's reading that is the list's
        copy only when its cached entry carries another value. A
        listed device that is no longer such a lock (paired to a built station now, its own
        station's session held, served by another account, or left out by the inclusion, itself or
        with the station it is paired to) has its kept state dropped. The battery level of each
        lock of :meth:`_copy_locks` is kept the same way, in the parameter its entry gives the level
        in (:func:`~.station.locks.kept_battery_param`). In the store with the next
        save (the next fetch, :meth:`_save_kept_lock_states`, :meth:`async_close`)."""
        locks: list[tuple[CloudDevice, LockStates]] = [
            (d, self._listed_locks) for d in self._copy_locks()
        ]
        locks += [
            (s.device, s._locks)
            for s in self.stations.values()
            if s.connects_on_demand and not self._served_elsewhere(s.device)
        ]
        kept = {d.device_sn for d, _ in locks}
        for serial in self.listed_devices:
            if serial not in kept and self.cache.drop_device_params(serial):
                self._kept_unsaved = True
        for device in self._copy_locks():
            battery = self._listed_locks.battery(device.device_sn)
            param = kept_battery_param(device)
            if battery is not None and param is not None:
                level, at = str(battery.level), battery.observed_at
                if self.cache.set_device_param(device.device_sn, param, level, at):
                    self._kept_unsaved = True
        for device, states in locks:
            param = states.param_of(device)
            reading = states.taken(device.device_sn)
            value = None if reading is None else kept_state_value(reading)
            if param is None or value is None or reading is None:
                continue
            if self.cache.set_device_param(
                device.device_sn,
                param,
                value,
                reading.observed_at,
                known_before=states.known_before(device.device_sn),
                # An undated copy reads as dated when the session took it.
                copied=states is not self._listed_locks and reading.source is LockStateSource.CLOUD,
            ):
                self._kept_unsaved = True

    async def _save_kept_lock_states(self) -> None:
        """:meth:`_keep_lock_states`, saved when it changed what the fetch saved (a reading
        the merge of the fetched list did not give: a lock kept for the first time)."""
        self._keep_lock_states()
        if self._kept_unsaved:
            self._kept_unsaved = False
            await self.cache.async_save()

    def _is_left_out(self, device: CloudDevice) -> bool:
        """Whether ``device``'s station (or itself) is one the inclusion leaves out."""
        return (device.station_sn or device.device_sn) in self._left_out

    def _served_elsewhere(self, device: CloudDevice) -> bool:
        """Whether another account of the process serves ``device``: for a lock this client
        claims by itself, whether this client does not hold its claim now (another account
        holds it, with its station or by itself, or none does until this client's next
        discovery); for any other device, whether its station (or itself) is in
        :attr:`stations_served_elsewhere`. False after :meth:`async_close`."""
        if self._closed:
            return False
        if self._claims is not None and device.device_sn in self._claimed_locks:
            return self._claims.holder(device.device_sn) != self.cache.account
        station_sn = device.station_sn or device.device_sn
        return any(d.device_sn == station_sn for d in self.stations_served_elsewhere)

    def _serving_account(self, device: CloudDevice) -> str | None:
        """The account that serves ``device`` when :meth:`_served_elsewhere`: the holder of
        its own claim for a lock this client claims by itself (None: none holds it now),
        else its station's."""
        if self._claims is None:
            return None
        if device.device_sn in self._claimed_locks:
            return self._claims.holder(device.device_sn)
        return self._claims.holder(device.station_sn or device.device_sn)

    @property
    def unserved_devices(self) -> tuple[UnservedDevice, ...]:
        """The devices of the last discovery's list no built station of this client serves,
        in list order, each with what serves it (:class:`UnservedDevice`); ``()`` before
        the first discovery and after :meth:`async_close`."""
        if self._closed:
            return ()
        remote = frozenset(self.remote_stations)

        def served_by(device: CloudDevice) -> ServedBy:
            station_sn = device.station_sn or device.device_sn
            if self._served_elsewhere(device):
                return "other_account"
            if device.device_sn in self._claimed_locks:  # a lock this client holds by itself
                return "mqtt"
            if station_sn in self._not_served:  # left out by the inclusion
                return "none"
            if device.device_sn in self._mqtt_served:
                return "mqtt"
            if station_sn in remote:
                return "remote"
            return "none"

        return tuple(UnservedDevice(d, served_by(d)) for d in self._unserved_devices())

    def _lock_states(self, device_sn: str) -> LockStates | None:
        """The merged lock state of ``device_sn``: its station's, or the client's for a
        listed device no built station serves; None for a device not listed."""
        for station in self.stations.values():
            if station._locks.serves(device_sn):
                return station._locks
        return self._listed_locks if self._listed_locks.serves(device_sn) else None

    def _lock_of(self, device_sn: str) -> tuple[Station | None, CloudDevice, LockControl]:
        station = self.station_for(device_sn)
        # A hub's own serial is no device of its station (Station.devices): its list entry decides.
        if station is not None and (station.is_standalone or device_sn != station.serial):
            device = station.sub_device(device_sn)
            return station, device, station.lock_control(device_sn)
        listed = self._require_listed(device_sn)
        from .mqtt.locks import mqtt_lock_control  # noqa: PLC0415 - no aiomqtt needed

        control = mqtt_lock_control(listed)
        if self._served_elsewhere(listed):
            control = LockControl(form=control.form, path=None, reason=_OTHER_ACCOUNT_LOCK)
        elif self._is_left_out(listed):
            control = LockControl(form=control.form, path=None, reason=_LEFT_OUT_LOCK)
        elif control.path is LockPath.STATION:
            control = LockControl(form=control.form, path=None, reason=_UNSERVED_LOCK)
        return None, listed, control

    def lock_state(self, device_sn: str) -> LockReading | None:
        """The lock state of ``device_sn``: its one merged reading of every source (its
        station's reports, the device list's copy, pushes, its own status reports over its
        station or the MQTT broker; the newest report wins, see
        :class:`~.station.locks.LockStates`), whichever station serves it, or none. None
        before anything was reported or a command was taken, and for a device that is no
        lock. Each report taken emits :class:`~.events.LockStateChanged`. Sync; raises
        ``UnsupportedError`` for a device not listed.
        """
        states = self._lock_states(device_sn)
        if states is not None:
            return states.reading(device_sn)
        self._require_listed(device_sn)
        return None  # a built station's own serial, say

    def lock_battery(self, device_sn: str) -> LockBattery | None:
        """The battery level of the lock ``device_sn`` no built station of this client serves
        (:attr:`unserved_devices`), with its source and time: the device list's copy (the
        cached list's at start) or the level of the lock's own status report over the MQTT
        broker, whichever is newer. A silent lock keeps its last level; nothing is asked of
        the lock or the cloud for it. Each change emits
        :class:`~.events.LockBatteryChanged`.

        None while nothing was reported, for a lock without a level (:meth:`has_battery`
        False), a device that is no lock, a lock another account serves, and for a device a
        built station serves (its level is ``StationState.devices[...].battery``). Sync;
        raises ``UnsupportedError`` for a device not listed.
        """
        if self._listed_locks.serves(device_sn):
            return self._listed_locks.battery(device_sn)
        self._require_listed(device_sn)
        return None

    def lock_settings(self, device_sn: str) -> LockSettings | None:
        """The settings of the lock ``device_sn`` (auto-lock, wrong-try protection, sound, ...)
        as the last device list named them, whichever station serves it, or none. Read-only, and
        nothing is asked of the lock: a change shows after the next list
        (:meth:`async_refresh_cloud_state`, every ``cloud_state_refresh`` seconds by itself).
        Each changed reading emits :class:`~.events.LockSettingsChanged`.

        None for a lock no list named a setting for yet. The cached list at start names them for a
        lock that is its own station or on the eufy app's on-demand list
        (:func:`~.devices.connects_on_demand`); any other lock has them from the first fetched one.
        None also for a device that is no lock, for a guest of the lock (the eufy app shows a guest
        none of them) and where :meth:`lock_state` has no reading to give: a lock another account
        serves or one the inclusion leaves out. Sync; raises ``UnsupportedError`` for a device not
        listed."""
        if self._lock_states(device_sn) is not None:
            return self._lock_settings.reading(device_sn)
        self._require_listed(device_sn)
        return None

    def device_online(self, device_sn: str) -> OnlineReading | None:
        """Whether eufy lists the lock ``device_sn`` as online, by the eufy app's rule: a lock
        that is its own station by its own status, a paired one by its status and its station's
        (:func:`~.devices.online.listed_online`). For a lock this client holds no session to:
        one no built station serves (:attr:`unserved_devices` ``"mqtt"``, or paired to a station
        this client does not build) and one that is its own station reached on demand.

        Safer than the app's reading: ``online`` False needs a second device list that repeats
        the offline status, fetched 60 s later, and a message from the lock, a push it caused or
        a session with it reads online at once. None while no list was fetched in this run and
        when the list does not tell. Each change emits :class:`~.events.DeviceOnlineChanged`.
        The reading never holds a command back.

        None for every other device, whose reachability is
        :attr:`SubDeviceState.online <eufy_home_security.station.SubDeviceState.online>` (a
        paired device, a battery camera or doorbell on its own) or :attr:`Station.connected`
        (a station), for a lock another account serves and after :meth:`async_close`. The broker
        connection of a lock served over MQTT is a separate signal
        (:class:`~.events.MqttConnectionChanged`). Sync, no I/O."""
        return self._lock_online.reading(device_sn)

    def has_battery(self, device_sn: str) -> bool | None:
        """Whether the device ``device_sn`` has a battery level, by the rule of
        :meth:`~.station.Station.has_battery`, whichever station serves it, or none. None
        for a model without a settings list. Sync; raises ``UnsupportedError`` for a device
        not listed."""
        station = self.station_for(device_sn)
        if station is not None:
            return station.has_battery(device_sn)
        code = self._require_listed(device_sn).product_code
        settings: Iterable[Setting] = ()
        if code is not None:
            settings = settings_of(code, standalone=True).values() or self._listed_settings(code)
        return has_battery_level(device_sn, code, settings)

    def _require_listed(self, device_sn: str) -> CloudDevice:
        listed = self.listed_devices.get(device_sn)
        if listed is None:
            raise UnsupportedError(
                f"{redact_serial(device_sn)} is not in the device list", device_sn=device_sn
            )
        return listed

    def lock_control(self, device_sn: str) -> LockControl:
        """Whether this client can lock and unlock ``device_sn``, over which path (its
        station's session or the MQTT broker), or why not; decided from the lock's command
        route as the eufy app picks it. A lock on the MQTT path also needs
        :meth:`use_mqtt`; a lock on the station path whose station this client does not run,
        a lock another account of the process serves (``served_by`` ``"other_account"``,
        :class:`UnservedDevice`) and a lock paired to a station the inclusion leaves out are
        not writable. A lock of the MQTT route whose own station is skipped
        (:class:`SkippedDevice`) takes its commands over MQTT as any other. Sync; raises
        ``UnsupportedError`` for a device not listed."""
        return self._lock_of(device_sn)[2]

    async def async_lock(self, device_sn: str, *, timeout: float | None = None) -> LockState:
        """Lock ``device_sn`` over the path its route takes and return its state once the
        lock reports it locked (:meth:`~.station.Station.async_lock`: the waits, a lock
        already locked, a taken command's move, every error). Over MQTT the broker has the
        eufy app's 15 s to take the command before the 20 s answer wait. ``timeout`` caps
        the whole call; each wait keeps its own default within it. An MQTT lock without
        :meth:`use_mqtt` raises :class:`~.exceptions.MqttAccountRequiredError`; a lock on
        the station path whose station this client does not run, and a lock paired to a
        station the inclusion leaves out, raise ``UnsupportedError``; a lock another
        account of the process serves raises
        :class:`~.exceptions.ServedByOtherAccountError`. An MQTT command still waiting when
        another account takes the lock over takes no more of the lock's reports and ends in
        :class:`~.exceptions.DeviceTimeoutError`, though the lock may have moved.

        On the station path, a command that times out then reads the device list once, with
        no login and without waking the lock, if the caller's ``timeout`` still has time and
        the client is open. The asked state is returned when that copy is dated after the
        command began and shows it; otherwise the timeout is raised. A failed read raises
        the timeout, not the read's error. Behind a station whose dump or notify has named
        the lock's state the copy is not looked at, so the timeout stands."""
        return await self._lock_command(device_sn, LockAction.LOCK, timeout)

    async def async_unlock(self, device_sn: str, *, timeout: float | None = None) -> LockState:
        """Unlock ``device_sn``; as :meth:`async_lock`, confirmed by the unlocked state."""
        return await self._lock_command(device_sn, LockAction.UNLOCK, timeout)

    async def _lock_state_after_timeout(
        self,
        device_sn: str,
        action: LockAction,
        began: float,
        deadline: float | None,
    ) -> LockState | None:
        """The asked state from one device-list read after a station command timed out.

        None when the client is closed, a further fetch is not allowed, the caller's
        timeout has no time left, the read fails, or the copy is not dated after
        ``began`` or does not show the asked state. A cancel is raised. The read uses
        ``_refresh_cloud_state`` so a closed client is not opened again.
        """
        if self.cache.closed or not self._extra_fetch_allowed():
            return None
        left = None if deadline is None else deadline - time.monotonic()
        if left is not None and left <= 0:
            return None
        try:
            if left is None:
                await self._refresh_cloud_state(login=False)
            else:
                async with asyncio.timeout(left):
                    await self._refresh_cloud_state(login=False)
        except TimeoutError:
            return None
        except Exception as err:
            _LOGGER.debug(
                "%s: device list after a lock command failed: %s",
                redact_serial(device_sn),
                err,
            )
            return None
        reading = self.lock_state(device_sn)
        target = TARGET_STATES[action]
        if (
            reading is None
            or reading.source is not LockStateSource.CLOUD
            or reading.state is not target
            or reading.observed_at is None
            or reading.observed_at <= began
        ):
            return None
        return target

    async def _lock_command(
        self, device_sn: str, action: LockAction, timeout: float | None
    ) -> LockState:
        station, device, control = self._lock_of(device_sn)
        if station is None and self._served_elsewhere(device):
            raise ServedByOtherAccountError(
                f"{redact_serial(device_sn)}: {_OTHER_ACCOUNT_LOCK}",
                account=self._serving_account(device),
                device_sn=device_sn,
            )
        if control.path is LockPath.MQTT:
            if self._mqtt_locks is None:
                raise MqttAccountRequiredError(
                    f"{redact_serial(device_sn)} takes its commands over MQTT: start an "
                    "EufyMqttAccount and pass it to use_mqtt()",
                    device_sn=device_sn,
                )
            return await self._mqtt_locks.async_command(
                device, action, control=control, timeout=timeout
            )
        if station is None:  # an unserved lock's control names no station path
            refuse(control, device_sn)
        began = time.time()
        deadline = None if timeout is None else time.monotonic() + timeout
        try:
            if action is LockAction.LOCK:
                return await station.async_lock(device_sn, timeout=timeout)
            return await station.async_unlock(device_sn, timeout=timeout)
        except DeviceTimeoutError:
            confirmed = await self._lock_state_after_timeout(device_sn, action, began, deadline)
            if confirmed is None:
                raise
            return confirmed

    def station_for(self, device_sn: str) -> Station | None:
        """The built station whose serial is ``device_sn`` (a HomeBase, a standalone
        device) or that has ``device_sn`` paired; None when no station of :attr:`stations`
        is or serves it (before :meth:`async_discover`, or a device of a remote station).
        Sync; reads the stations the last discovery built."""
        return next(
            (
                s
                for s in self.stations.values()
                if s.serial == device_sn or any(d.device_sn == device_sn for d in s.sub_devices)
            ),
            None,
        )

    def _serving_station(self, device_sn: str) -> Station:
        """:meth:`station_for`; ``UnsupportedError`` when no built station serves it."""
        station = self.station_for(device_sn)
        if station is None:
            raise UnsupportedError(
                f"{redact_serial(device_sn)} is {_UNSERVED}", device_sn=device_sn
            )
        return station

    def quick_response_support(self, device_sn: str) -> Evidence:
        """:meth:`~.station.Station.quick_response_support` of the station serving
        ``device_sn``; ``UNKNOWN`` with that reason when no built station serves it, as a
        station answers for a device not paired to it."""
        station = self.station_for(device_sn)
        if station is None:
            return Evidence(Support.UNKNOWN, _UNSERVED)
        return station.quick_response_support(device_sn)

    def quick_response_list_support(self, device_sn: str) -> Evidence:
        """:meth:`~.station.Station.quick_response_list_support` of the station serving
        ``device_sn``; ``UNKNOWN`` as :meth:`quick_response_support`."""
        station = self.station_for(device_sn)
        if station is None:
            return Evidence(Support.UNKNOWN, _UNSERVED)
        return station.quick_response_list_support(device_sn)

    def quick_responses(self, device_sn: str) -> tuple[QuickResponse, ...] | None:
        """:meth:`~.station.Station.quick_responses` of the station serving ``device_sn``;
        None when no built station serves it."""
        station = self.station_for(device_sn)
        return None if station is None else station.quick_responses(device_sn)

    async def async_quick_responses(self, device_sn: str) -> tuple[QuickResponse, ...]:
        """:meth:`~.station.Station.async_quick_responses` on the station serving
        ``device_sn``; ``UnsupportedError`` when no built station serves it."""
        return await self._serving_station(device_sn).async_quick_responses(device_sn)

    async def async_play_quick_response(self, device_sn: str, voice_id: int) -> None:
        """:meth:`~.station.Station.async_play_quick_response` on the station serving
        ``device_sn``; ``UnsupportedError`` as :meth:`async_quick_responses`."""
        await self._serving_station(device_sn).async_play_quick_response(device_sn, voice_id)

    def subscribe(self, callback: EventCallback) -> Unsubscribe:
        """Receive events from every station and from cloud push."""
        return self._bus.subscribe(callback)

    async def async_start(
        self, *, p2p: bool = True, push: bool = True
    ) -> Mapping[str, EufySecurityError]:
        """Start local sessions and the push listener.

        Nothing here is fatal to the rest: a push registration that fails is
        logged and reported (:attr:`push_running`, :attr:`push_error` and a
        :class:`~.events.PushChanged`; call again later to retry it), and an
        unreachable station is logged while its supervisor keeps retrying in the
        background. Push never raises here.

        The stations connect concurrently: one station's failure or slow discovery
        neither delays nor cancels another's start. Their credential lookups are
        serialised, so stations on a cold cache share one device-list fetch.

        Returns the first-start error per station serial (empty when every station
        started). The same failure also arrives as a ``ConnectionChanged`` with its
        cause, emitted by the station's session.
        """
        errors: dict[str, EufySecurityError] = {}
        await self._ensure_cache_loaded()
        if push and self._push is None:
            # Imported here: the FCM stack is the slowest import and only `monitor`-style
            # callers need it.
            from .push.fcm import PushListener  # noqa: PLC0415

            listener = PushListener(
                self.cloud,
                self.cache,
                self._on_push,
                session=self._http_session(),
                on_token_upload=self._on_push_token_upload,
                on_listening=self._on_push_listening,
            )
            try:
                await listener.async_start()
            except Exception as err:
                # A typed error is an expected outage; anything else is a bug worth
                # a traceback. Either way the stations below still start.
                _LOGGER.warning(
                    "cloud push not started: %s",
                    err,
                    exc_info=not isinstance(err, EufySecurityError),
                )
                await _best_effort("stop the push listener", listener.async_stop)
                failure = (
                    err
                    if isinstance(err, EufySecurityError)
                    else CommunicationError(f"push listener did not start: {err!r}")
                )
                self._on_push_listening(False, failure)
            else:
                self._push = listener
                self._on_push_listening(True, None)
        if p2p:
            await self._start_cloud_state()
            stations = list(self.stations.values())
            outcomes = await asyncio.gather(
                *(station.async_start() for station in stations), return_exceptions=True
            )
            unexpected: BaseException | None = None
            for station, outcome in zip(stations, outcomes, strict=True):
                if isinstance(outcome, EufySecurityError):
                    errors[station.serial] = outcome
                    _LOGGER.warning(
                        "%s: local session not started: %s", redact_serial(station.serial), outcome
                    )
                elif isinstance(outcome, BaseException) and unexpected is None:
                    unexpected = outcome
            if unexpected is not None:
                raise unexpected  # a bug, not an outage: after every other start finished
        return errors

    async def async_close(self) -> None:
        """Stop everything and persist the cache.

        Best effort: one part failing to stop is logged and does not keep the rest
        running, and the cache is saved regardless. A cancel of the caller (an
        ``asyncio.timeout`` around the call) does not cut it short: it is raised once
        everything has ended.

        Once it returned, this client writes nothing more to its store: the store may be
        given to a new client or :func:`~.storage.async_forget_account`. A call still running
        then raises :class:`~.exceptions.StorageError` where it would save, a login the cloud
        answered included: that session is not kept. Only a public call begun after the close
        saves again (:meth:`async_login`, :meth:`async_discover` ...), so begin none once the
        store has another user.
        """
        await run_to_end(self._close(), _LOGGER, "closing the client")

    async def _close(self) -> None:
        """The close, in a task of its own. A cancel reaches it only when every task is
        cancelled (the loop ends): the part under way is then left to the next close."""
        try:
            self._closed = True
            if self._trial is not None:
                # Its login must not write to the store after this client's last save.
                trial = partial(cancel_and_reap, [self._trial], _LOGGER, "the country trial")
                await _ended("end the country trial", trial)
            self.use_mqtt(None)
            self._listed_locks.close()
            self._lock_online.clear()
            if self._cloud_state_task is not None:
                task, self._cloud_state_task = self._cloud_state_task, None
                await _ended("stop the cloud state refresh", partial(cancel_and_wait, task))
            if self._push is not None:
                push, self._push = self._push, None
                if not await _ended("stop the push listener", push.async_stop):
                    self._push = push
            self._on_push_listening(False, None)
            stations = list(self.stations.values())
            self.stations.clear()
            for station in stations:
                what = f"close {redact_serial(station.serial)}"
                if not await _ended(what, station.async_close):
                    self.stations[station.serial] = station
            if self._claims is not None:
                self._claims.release(self.cache.account)
            unsubs = list(self._unsubs)
            self._unsubs.clear()
            for unsub in unsubs:
                try:
                    unsub()
                except Exception:
                    _LOGGER.warning("unsubscribe failed while closing", exc_info=True)
        finally:
            await self.cache.async_close()

    async def async_probe_cloud_session(self) -> None:
        """Ask the cloud whether it still accepts this client's session; raises if not.

        One authenticated device-list fetch on the cached session (its account-wide,
        house and per-house lists: :meth:`EufyCloudApi.async_fetch_devices`), for a
        consumer to run on a long interval (hours) so a kick-out or a lapsed key identity that
        happens while nothing else talks to the cloud is noticed. The list it fetched is
        applied as by :meth:`async_refresh_cloud_state`; it wakes no station.

        It never falls back to the cached list. A failure is raised (and reported once
        as a :class:`~.events.CloudProblem`, as every cloud failure is):
        :class:`~.exceptions.SessionReplacedError` (without I/O once latched),
        :class:`~.exceptions.KeyExchangeRefusedError`, :class:`~.exceptions.AuthenticationError`,
        :class:`~.exceptions.RateLimitedError`, or :class:`~.exceptions.CommunicationError`
        when the cloud could not be reached. It costs a login only as every call does:
        once, and only when the cloud says the token expired; a lapsed key identity
        costs a key exchange, never a login. It asks the regions in use only; with every
        region suspended it sends nothing.
        """
        await self._ensure_cache_loaded()
        await self._apply_cloud_state(self.cloud.async_fetch_devices)

    async def async_refresh_cloud_state(self, *, login: bool = True) -> int:
        """Fetch the device list and apply it to each built station as :meth:`async_discover`
        does: its paired devices (:meth:`Station.update_sub_devices`: a device added, removed,
        moved or listing another firmware emits :class:`~.events.DevicesChanged`, a changed
        record is taken) and its own entry (:meth:`Station.apply_cloud_device`: an on-demand
        station's state, every station's cloud copy of its settings; another firmware emits
        :class:`~.events.DevicesChanged` too). The entries of :attr:`listed_devices` it names
        are replaced by the fresh ones (a lock no station serves reads its state from there), a
        built station's new paired devices are added and those that left its list dropped; a
        station that appears in or leaves the list waits for the next :meth:`async_discover`.
        A list the cloud answered emits :class:`~.events.DeviceListFetched` before any of these.
        Then a device no built station serves whose firmware changed emits
        :class:`~.events.DevicesChanged` (:meth:`_apply_listed`). Returns how many station
        values were news; wakes no station and fetches nothing without a station or such a lock
        (:meth:`_copy_locks`). When another call took a newer list meanwhile, that one is
        applied, not this call's own.

        Without ``login`` it costs no login on any path, not even a renewal: a login scope
        without a usable session, or whose session the cloud no longer accepts, is left out
        (:attr:`device_list_scopes` names it) and its devices stay as listed last;
        :class:`~.exceptions.NoCachedSessionError` when that leaves no scope.

        :meth:`async_start` runs it every ``cloud_state_refresh`` seconds while there is a station
        or such a lock, and once at start when a station has no cloud copy yet or no list was
        fetched in this run for an on-demand station or such a lock (see
        :meth:`_start_cloud_state`), as the eufy app refreshes its device list when it starts. A
        cloud failure is raised here, and in that loop reported as a :class:`~.events.CloudProblem`
        and retried at the next interval.
        """
        await self.cache.async_reopen()
        return await self._refresh_cloud_state(login=login)

    async def _refresh_cloud_state(self, *, login: bool = True) -> int:
        """:meth:`async_refresh_cloud_state` for a call already under way (a station's): it
        does not let a client closed meanwhile save again."""
        if not self.stations:
            # The lock gate reads the listed devices' model data: load it off the loop.
            codes = [(d.product_code, d.device_sn) for d in self.listed_devices.values()]
            await asyncio.to_thread(load_device_data, codes)
            if not self._copy_locks():
                return 0
        await self._load_cache()
        news, _ = await self._apply_cloud_state(
            partial(self.cloud.async_get_devices, refresh=True, login=login)
        )
        return news

    async def _read_station_record(self, serial: str) -> None:
        """Fetch the device list now and apply it as :meth:`async_refresh_cloud_state` does,
        for a write that starts from station ``serial``'s cloud copy: returns only when the
        cloud itself answered with that station's record. No cached list stands in, and no
        login is spent on it beyond the one a session the cloud ended early costs any call.

        Raises the fetch's typed errors (as :meth:`async_probe_cloud_session` lists them),
        :class:`~.exceptions.NoCachedSessionError` (nothing sent) without a usable session, and
        :class:`~.exceptions.CommunicationError` when the answer lacks the station.
        """
        await self._load_cache()
        cloud = self.cloud
        needed = {*cloud.regions_to_list(), cloud.device_region(serial)}
        without = needed - set(cloud.regions_with_session())
        if without and not cloud.session_replaced:
            raise NoCachedSessionError(
                f"no usable cloud session for {', '.join(sorted(without))}; not logging in"
            )
        _, answered = await self._apply_cloud_state(cloud.async_fetch_devices)
        if serial not in answered:
            raise CommunicationError(
                f"the cloud's device list has no current record of {redact_serial(serial)}",
                device_sn=serial,
            )

    async def _apply_cloud_state(
        self, fetch: Callable[[], Awaitable[list[CloudDevice]]]
    ) -> tuple[int, frozenset[str]]:
        """Apply the device list ``fetch`` returns as :meth:`async_refresh_cloud_state` says.
        Returns how many station values were news, and the built stations whose record the
        cloud answered just now: none for a list that is a cached one, and without those of a
        scope the list leaves out."""
        asked = time.monotonic()
        try:
            devices = await fetch()
        except CloudError as err:
            self._cloud_failed(err, None)
            raise
        left_out = self._scopes_left_out()
        answered, taken = devices, (self.cloud.device_list_order, devices, left_out)
        self._cloud_succeeded()
        await asyncio.to_thread(_load_settings, devices)  # a newly paired model, off the loop
        while self._overtaken(taken[0]):
            taken = self._taken
            devices = taken[1]
            await asyncio.to_thread(_load_settings, devices)
        self._list_fetched = self._list_fetched or left_out is not None
        candidates, children, _, _ = _group(devices, self._rtc_skip, self._mqtt_served, log=False)
        listed = self.listed_devices
        fetched = {d.device_sn for d in devices}
        # A device that left a built station's list goes with it; a station itself, and a
        # device no built station holds, stays until the next discovery.
        kept = {
            sn: d
            for sn, d in listed.items()
            if sn in fetched or sn in self.stations or d.station_sn not in self.stations
        }
        fresh = {d.device_sn: d for d in devices if d.device_sn in listed}
        paired = {d.device_sn: d for sn in self.stations for d in children.get(sn, ())}
        records = {**kept, **fresh, **paired}
        self._set_listed_devices(records, taken)  # before any DevicesChanged
        news = self._apply_to_built_stations(candidates, children)
        current = frozenset(
            d.device_sn
            for d in devices
            if left_out is not None
            and d.region not in left_out
            and (station := self.stations.get(d.device_sn)) is not None
            and station.device is d
        )
        self._apply_listed(listed)  # after the stations' DevicesChanged
        if left_out is not None:
            self._apply_online(answered, asked, left_out)
        await self._save_kept_lock_states()
        _LOGGER.debug("cloud state of %d station(s): %d new value(s)", len(self.stations), news)
        return news, current

    async def _start_cloud_state(self) -> None:
        """Start the cloud-state loop once, when there is a station or a lock no station
        serves (:meth:`_copy_locks`).

        Every station takes the settings its dump lacks from the device list, a station
        reached on demand its whole state, and such a lock its lock state; the loop
        refreshes that copy every ``cloud_state_refresh`` seconds. An on-demand station
        without any state yet (a cold cache), or a station without a cloud copy (a list
        cached without station parameters), is fetched before this returns, so a first
        ``async_update()`` finds state instead of waking the device. An on-demand station
        or such a lock whose list was not fetched and applied in this run (its state is the
        cached one, or none) is fetched by the loop's first
        round at once, as the eufy app refreshes its list when it starts, beside the
        stations' start: the cached state serves meanwhile. One fetch serves both. Otherwise
        the cached snapshot serves until the first interval ends.
        """
        if self._cloud_state_task is not None and not self._cloud_state_task.done():
            return
        locks = self._copy_locks()
        if not self.stations and not locks:
            return
        on_demand = [s for s in self.stations.values() if s.connects_on_demand]
        no_copy = [s for s in self.stations.values() if not s.has_cloud_copy]
        fetch_first = bool(locks or on_demand) and not self._list_fetched
        if no_copy or any(s.state is None for s in on_demand):
            await self._refresh_cloud_state_logged()
            fetch_first = False
        self._cloud_state_task = asyncio.get_running_loop().create_task(
            self._refresh_cloud_state_every(first=fetch_first), name="eufy-cloud-state"
        )

    async def _refresh_cloud_state_every(self, *, first: bool = False) -> None:
        """Fetch the list every ``cloud_state_refresh`` seconds, and in between when a lock's
        online reading wants it (:meth:`.LockOnline.next_fetch`). Such an extra fetch starts the
        interval again when it brought a list, else the regular one keeps its time."""
        online = self._lock_online
        if first:
            await self._refresh_cloud_state_logged()
        due = time.monotonic() + self._cloud_state_refresh
        while True:
            self._cloud_state_wake.clear()
            wanted = online.next_fetch()
            left = (due if wanted is None else min(due, wanted)) - time.monotonic()
            if left > 0:
                with contextlib.suppress(TimeoutError):
                    async with asyncio.timeout(left):
                        await self._cloud_state_wake.wait()
                continue
            extra = time.monotonic() < due
            online.begin_fetch()
            if extra:
                if not self._extra_fetch_allowed():
                    continue
                online.extra_fetches += 1
            fetched = await self._refresh_cloud_state_logged()
            if fetched or not extra:
                due = time.monotonic() + self._cloud_state_refresh

    def _extra_fetch_allowed(self) -> bool:
        """Whether a device-list fetch beyond the interval may go out now: no hold-off runs, and
        every scope it asks holds a usable session (one the cloud ended early is renewed, as by
        the regular refresh)."""
        cloud = self.cloud
        return (
            not cloud.session_replaced
            and cloud.cloud_status().request_hold_off is None
            and set(cloud.regions_to_list()) <= set(cloud.regions_with_session())
        )

    async def _refresh_cloud_state_logged(self) -> bool:
        """Refresh the cloud state; whether the cloud answered the device list. Nothing is
        asked once the client is closed (a start that was under way goes on)."""
        if self.cache.closed:
            return False
        try:
            await self.async_refresh_cloud_state()
        except EufySecurityError as err:
            _LOGGER.warning("cloud state refresh failed: %s", err)
            return False
        return self.cloud.device_list_source == "fetched"

    def _admit(self, event: SecurityEvent) -> SecurityEvent | None:
        """``event`` (or its enrichment copy) when it is news; None for a duplicate."""
        if self.deduplicator is None:
            return event
        admitted = self.deduplicator.admit(event)
        if admitted is None:
            _LOGGER.debug(
                "dropping a %s copy of an event already delivered (%s)",
                event.source,
                redact_serial(event.device_sn),
            )
        return admitted

    def _guard_tracker(self) -> GuardModeTracker:
        """The account's guard-mode ordering, merged with the persisted stamps once loaded."""
        if not self._guard_loaded and self.cache.loaded:
            self._guard_loaded = True
            self._guard.load(self.cache.section("push").get("guard_event_ms"))
        return self._guard

    def _store_guard_stamps(self) -> None:
        if self.cache.loaded:
            self.cache.section("push")["guard_event_ms"] = self._guard.stamps
            self.cache.schedule_save()

    def _on_station_event(self, event: Event) -> None:
        if isinstance(event, ConnectionChanged) and event.connected:
            self._note_link_path(event.station_sn)
            self._note_own_key(event.station_sn)
        if isinstance(event, SecurityEvent):
            self._deliver(event)
            return
        if isinstance(event, GuardModeChanged):
            # The station's own state (0x047F, a parameter dump, an arm's result or read-back):
            # never stale, and later pushes are ordered after it.
            tracker = self._guard_tracker()
            tracker.note_report(event.station_sn, event.source, event.active_mode)
            self._store_guard_stamps()
            if not tracker.changed(event.station_sn, event.mode, event.active_mode):
                _LOGGER.debug(
                    "%s: guard mode %r (in force %r) already delivered",
                    redact_serial(event.station_sn),
                    event.mode,
                    event.active_mode,
                )
                return
            self._emit_guard_mode(event)
            return
        if isinstance(event, AlarmChanged) and not self._alarms.report(event):
            return  # already known from the cloud
        self._bus.emit(event)

    def _on_push(self, event: SecurityEvent) -> None:
        event = self._push_device(event)
        device = self.listed_devices.get(event.device_sn) if event.device_sn else None
        claimed = device is not None and device.device_sn in self._claimed_locks
        if (event.station_sn in self._not_served and not claimed) or (
            device is not None and self._served_elsewhere(device)
        ):
            # Left out, or served by another account (which gets its own push); a lock
            # claimed by itself is decided by its own claim, not its station's.
            _LOGGER.debug("dropping a push for a device this account does not serve")
            return
        self._deliver(event)

    def _push_device(self, event: SecurityEvent) -> SecurityEvent:
        """``event`` with its station serial as the device when it names no device and the
        station is a listed standalone camera or lock (its own station); else ``event``
        unchanged. The eufy app reads a camera's pushes this way. Reading a lock's push
        the same way is this library's own rule."""
        if event.device_sn is not None or event.station_sn is None:
            return event
        listed = self.listed_devices.get(event.station_sn)
        if listed is None or not listed.is_standalone:
            return event
        model = listed.model
        if model is None or model.kind not in (DeviceKind.CAMERA, DeviceKind.LOCK):
            return event
        _LOGGER.debug(
            "push names no device: read as standalone %s %s",
            model.kind,
            redact_serial(event.station_sn),
        )
        return replace(event, device_sn=event.station_sn)

    def _deliver(self, event: SecurityEvent) -> None:
        """Emit a security event from either channel, then the guard-mode change it carries.

        A lock it says is online reads so before a ring or detection is emitted, but after the
        lock state a lock push carries, so that push shows no older state as online.

        An arming push's ``arming`` (``guard_mode``) is the selected mode and its ``mode``
        the effective one (see :class:`~.events.GuardModeChanged`).
        """
        tracker = self._guard_tracker()
        if event.guard_mode is not None:
            fresh = tracker.admit_push(event)
            self._store_guard_stamps()
            if self._report_stands(event) or not fresh:  # a stale one is asked about too
                return
        admitted = self._admit(event)
        if admitted is None:
            return
        names_state = admitted.event_type in PUSH_STATES
        if not names_state:
            self._lock_online.on_push(admitted)
        self._bus.emit(admitted)
        if not any(hub.note_lock_push(admitted) for hub in self.stations.values()):
            self._listed_locks.on_push(admitted)
        if names_state:
            self._lock_online.on_push(admitted)
        if (alarm := self._alarms.push(admitted)) is not None:
            self._emit_alarm(alarm)
        if admitted.guard_mode is None or not admitted.station_sn:
            return
        mode = as_guard_mode(admitted.guard_mode)
        active = tracker.active_mode(admitted.station_sn, mode, admitted.mode)
        station = self.stations.get(admitted.station_sn)
        if station is not None:
            station.session.note_guard_mode(mode, active)
        if tracker.changed(admitted.station_sn, mode, active):
            self._emit_guard_mode(
                GuardModeChanged(
                    station_sn=admitted.station_sn,
                    mode=mode,
                    active_mode=active,
                    source=admitted.source,
                    origin=GuardModeOrigin.PUSH,
                    # SCHEDULE alone leaves the mode in force as an earlier frame set it.
                    authenticated=admitted.authenticated
                    and (admitted.mode is not None or mode != GuardMode.SCHEDULE),
                )
            )

    def _report_stands(self, push: SecurityEvent) -> bool:
        """Whether the station's own report stays over ``push``, dated before it with another
        mode in force. Only when the station can be asked, which is then cued: a change it
        did not report shows with that read. Else the push may be the only word of it."""
        station = self.stations.get(push.station_sn or "")
        if (
            station is None
            or not self._guard_tracker().contradicts_report(push)
            or not station.session.cue_mode_read()
        ):
            return False
        _LOGGER.debug(
            "%s: dropping a %s guard-mode push dated before the station's own report of "
            "another mode; asking the station",
            redact_serial(station.serial),
            push.source,
        )
        return True

    def _emit_guard_mode(self, event: GuardModeChanged) -> None:
        """Emit a guard-mode change, then the end of an alarm that a disarm stops."""
        self._bus.emit(event)
        in_force = event.mode if event.active_mode is None else event.active_mode
        if isinstance(in_force, GuardMode) and in_force.is_disarmed:
            alarm = self._alarms.disarmed(
                event.station_sn, event.source, authenticated=event.authenticated
            )
            if alarm is not None:
                self._emit_alarm(alarm)

    def _emit_alarm(self, alarm: AlarmChanged) -> None:
        """Emit an alarm transition of the tracker, its station's state set first."""
        if (station := self.stations.get(alarm.station_sn)) is not None:
            station.note_alarm(alarm)
        self._bus.emit(alarm)

    # ── push pictures ────────────────────────────────────────────────────────

    async def async_push_image(
        self, event: SecurityEvent, source: PushPictureSource | None = None
    ) -> PushImage:
        """A picture the detection push ``event`` names, fetched as the eufy app does.

        * ``FACE``: the cloud's crop of the face the station matched
          (:attr:`SecurityEvent.face_id`): ``get_faces_by_ids``
          (:meth:`~.cloud.api.EufyCloudApi.async_get_faces`), then its ``face_url``.
        * ``PIC_URL``: the push's ``pic_url``, an https URL fetched from the cloud, or a
          still on the station's disk fetched over the station's session (a locally
          served station only).

        ``source`` None tries :attr:`SecurityEvent.picture_sources` in order (the app's:
        the face first) and returns the first that succeeds, raising the last failure.
        A picture the cloud serves in the eufy-obfuscated V1 or V2 format is decoded
        with its device's (else its station's) DID from the cached device list.
        Never wakes a camera and never logs in. Raises
        :class:`~.exceptions.UnsupportedError` when the push names no such picture (or a
        station path of a station not served here, or bytes that are no displayable
        picture and do not decode), its subclass
        :class:`~.exceptions.VideoEncryptedPictureError` for a picture protected by
        the account's Video Encryption, :class:`~.exceptions.EmptyResponseError` when
        the cloud keeps no picture of the face, and the typed errors of the cloud or
        station call.
        """
        sources = event.picture_sources
        if source is not None:
            if source not in sources:
                raise UnsupportedError(f"the push names no {source} picture")
            sources = (source,)
        if not sources:
            raise UnsupportedError("the push names no picture (no face id, no pic_url)")
        await self._ensure_cache_loaded()
        failure: EufySecurityError | None = None
        for candidate in sources:
            try:
                return await self._push_image(event, candidate)
            except EufySecurityError as err:
                _LOGGER.debug("push picture from %s failed: %s", candidate, err)
                failure = err
        raise cast(EufySecurityError, failure)

    async def _push_image(self, event: SecurityEvent, source: PushPictureSource) -> PushImage:
        serial = event.device_sn or event.station_sn
        region = self.cloud.device_region(serial) if serial else None
        face_id = event.face_id
        if source is PushPictureSource.FACE and face_id is not None and serial is not None:
            faces = await self.cloud.async_get_faces([face_id], serial, region=region, login=False)
            url = next((f.face_url for f in faces if f.face_id == face_id and f.face_url), None)
            if url is None:
                raise EmptyResponseError(
                    0, "the cloud keeps no picture of the push's face", endpoint=FACES_BY_IDS_PATH
                )
            data = await self.cloud.async_fetch_picture(url, region=region)
            data = self._decode_push_picture(data, source)
        elif source is PushPictureSource.PIC_URL and event.pic_url is not None:
            face_id = None
            if pic_url_kind(event.pic_url) == "https":
                data = await self.cloud.async_fetch_picture(event.pic_url, region=region)
                data = self._decode_push_picture(data, source)
            else:
                station = self.stations.get(event.station_sn or "")
                if station is None:
                    raise UnsupportedError(
                        "the push's picture is on a station not served locally here"
                    )
                data = (await station.async_fetch_still(event.pic_url)).data
        else:
            raise UnsupportedError(f"the push names no {source} picture")
        content_type = picture_content_type(data)
        if content_type is None:
            _log_undisplayable(source, data)
            raise UnsupportedError(f"the push's {source} picture is not a displayable image")
        return PushImage(
            source=source,
            device_sn=event.device_sn,
            data=data,
            content_type=content_type,
            face_id=face_id,
        )

    def _decode_push_picture(self, data: bytes, source: PushPictureSource) -> bytes:
        """``data`` with a V1 or V2 still decoded (:func:`~.p2p.media.decode_still`).

        The key's DID comes from the cached device list (:meth:`_picture_dids`); no
        cloud call. A V8 still raises :class:`VideoEncryptedPictureError`, a V1 or V2
        still that does not decode :class:`UnsupportedError`.
        """
        try:
            return decode_still(data, self._picture_dids)
        except VideoEncryptedPictureError:
            _log_undisplayable(source, data)
            raise
        except ProtocolError as err:
            _log_undisplayable(source, data)
            raise UnsupportedError(
                f"the push's {source} picture ({classify_still(data)}) did not decode: {err}"
            ) from err

    def _picture_dids(self, serial: str) -> list[str]:
        """The P2P DIDs that may key a picture of ``serial``, from the cached device list:
        the device's own, then its station's."""
        device = self.listed_devices.get(serial)
        if device is None:
            return []
        station = self.listed_devices.get(device.station_sn or "")
        return [entry.p2p_did for entry in (device, station) if entry and entry.p2p_did]

    # ── arming groups ────────────────────────────────────────────────────────

    async def async_arming_groups(self, house_id: str | None = None) -> arming.ArmingGroupList:
        """The arming groups (the eufy app's Group Control) of a house, in the cloud's order.

        ``house_id`` None is the house that holds this account's stations, ``ValueError``
        when they are in several. :class:`UnsupportedError` for the app's shared-devices
        view, a house no login scope lists, or a house the app arms with professional
        arming instead. Not cached: the house list, the house's device list and the
        groups are read each time; every arming-group call resolves the house this way.
        """
        house = await self._arming_house(house_id)
        return await self._arming_groups_of(house)

    async def async_create_arming_group(
        self,
        name: str,
        members: Mapping[str, GuardMode | int | str],
        house_id: str | None = None,
    ) -> arming.ArmingGroup:
        """Create a group of ``members`` (serial → the guard mode it takes on activation)
        in a house (``house_id`` as for :meth:`async_arming_groups`); returns it as listed.

        Refused before any write: a name the app refuses (:func:`~.cloud.arming.check_group_name`)
        or that another group of the house has, no member or a mode that cannot be a
        target (``ValueError``, both before any request); a member that is not a station
        or standalone device of the house, or a house already holding
        :data:`~.cloud.arming.MAX_GROUPS_PER_HOUSE` groups, a custom mode a member's
        station does not have while its mode list is known, or Off for a member whose
        station the eufy app does not offer it on (:class:`UnsupportedError`;
        :meth:`Station.target_mode_name`). A member's ``mode`` title is its station's
        name for the mode (a custom mode's own title) where known.
        :class:`ProtocolError` when the cloud accepts the group but does not list it.
        """
        trimmed = arming.check_group_name(name)
        targets = arming.target_modes(members)
        house = await self._arming_house(house_id)
        listing = await self._arming_groups_of(house)
        arming.check_unique_name(listing, trimmed)
        if len(listing.groups) >= arming.MAX_GROUPS_PER_HOUSE:
            raise UnsupportedError(
                f"the house already has {len(listing.groups)} arming groups "
                f"(at most {arming.MAX_GROUPS_PER_HOUSE})"
            )
        chosen = arming.build_members(house, targets, titles=self._member_titles(targets))
        await self.cloud.async_add_arming_group(
            house.house_id, trimmed, chosen, region=house.region
        )
        known = {group.group_id for group in listing.groups}
        after = await self._arming_groups_of(house)
        created = [g for g in after.groups if g.group_id not in known and g.name == trimmed]
        if len(created) != 1:
            raise ProtocolError("the cloud accepted the arming group but lists no new group")
        return created[0]

    async def async_update_arming_group(
        self,
        group_id: str,
        *,
        name: str | None = None,
        members: Mapping[str, GuardMode | int | str] | None = None,
        house_id: str | None = None,
    ) -> arming.ArmingGroup:
        """Rename group ``group_id`` and/or replace its whole member list; returns the
        group as listed afterwards.

        The cloud refuses an update without both the name and the members, so the one
        not given is sent as the group list reads it (a rename carries the current
        members with their stored mode names). The same refusals as
        :meth:`async_create_arming_group`, plus ``ValueError`` when neither ``name`` nor
        ``members`` is given and :class:`UnsupportedError` for a group the house does
        not have. A member keeping its mode keeps the mode name stored with it unless
        its station names the mode; one keeping Off needs no local station.
        """
        if name is None and members is None:
            raise ValueError("pass a name or members to update an arming group")
        trimmed = None if name is None else arming.check_group_name(name)
        targets = None if members is None else arming.target_modes(members)
        house = await self._arming_house(house_id)
        listing = await self._arming_groups_of(house)
        group = arming.find_group(listing, group_id)
        if trimmed is not None:
            arming.check_unique_name(listing, trimmed, group_id=group_id)
        chosen = (
            group.members
            if targets is None
            else arming.build_members(
                house, targets, group, titles=self._member_titles(targets, group.members)
            )
        )
        await self.cloud.async_update_arming_group(
            house.house_id,
            group_id,
            region=house.region,
            name=group.name if trimmed is None else trimmed,
            members=chosen,
        )
        return arming.find_group(await self._arming_groups_of(house), group_id)

    async def async_delete_arming_group(
        self, group_id: str, *, house_id: str | None = None
    ) -> None:
        """Delete group ``group_id``; :class:`UnsupportedError` for a group the house does
        not have (checked before the delete is sent)."""
        house = await self._arming_house(house_id)
        arming.find_group(await self._arming_groups_of(house), group_id)
        await self.cloud.async_delete_arming_group(house.house_id, group_id, region=house.region)

    async def async_arming_group_logs(
        self, group_id: str, *, house_id: str | None = None
    ) -> tuple[arming.ArmingGroupLog, ...]:
        """The activation records of group ``group_id``, in the cloud's order."""
        house = await self._arming_house(house_id)
        return await self.cloud.async_arming_group_logs(
            house.house_id, group_id, region=house.region
        )

    async def async_activate_arming_group(
        self, group_id: str, *, house_id: str | None = None
    ) -> arming.ArmingActivation:
        """Activate group ``group_id`` as the eufy app does. **This changes the alarm
        state** of every member at once (arms or disarms stations, with their sirens,
        delays and notifications): call it only on a user's explicit request.

        The activation is recorded in the cloud first; if that fails, its error is raised
        and no station is touched. Then each member gets its target mode, concurrently,
        through :meth:`Station.async_set_guard_mode` (no retry):
        :attr:`~.cloud.arming.ArmingOutcome.SKIPPED_OFFLINE` when its session is down
        (a station reached on demand is woken), ``ALREADY`` when it reports the target mode,
        else ``CHANGED`` with the mode it applied, or ``FAILED`` with the error, also
        for a member this client has no local station for (remote, served by another
        account, left out) or whose station does not have the target mode. Partial
        application is normal: :attr:`~.cloud.arming.ArmingActivation.complete` says
        whether every member is in its target mode.
        """
        house = await self._arming_house(house_id)
        group = arming.find_group(await self._arming_groups_of(house), group_id)
        await self.cloud.async_activate_arming_group(house.house_id, group_id, region=house.region)
        results = await asyncio.gather(*(self._arm_member(member) for member in group.members))
        _LOGGER.info(
            "arming group %r activated: %s",
            group.group_id,
            ", ".join(f"{redact_serial(r.device_sn)} {r.outcome}" for r in results) or "no members",
        )
        return arming.ArmingActivation(group=group, results=tuple(results))

    async def _arm_member(self, member: arming.ArmingGroupMember) -> arming.ArmingMemberResult:
        """One member's guard-mode write of an activation; never raises a library error."""

        def result(
            outcome: arming.ArmingOutcome,
            *,
            applied: GuardMode | int | None = None,
            error: EufySecurityError | None = None,
        ) -> arming.ArmingMemberResult:
            return arming.ArmingMemberResult(
                device_sn=member.device_sn,
                mode=member.mode,
                outcome=outcome,
                applied=applied,
                error=error,
            )

        mode = member.mode
        if not isinstance(mode, GuardMode):
            error = UnsupportedError(f"guard mode {int(mode)} cannot be written")
            return result(arming.ArmingOutcome.FAILED, error=error)
        station = self.stations.get(member.device_sn)
        if station is None:
            error = UnsupportedError(
                f"{redact_serial(member.device_sn)} has no local station in this client",
                device_sn=member.device_sn,
            )
            return result(arming.ArmingOutcome.FAILED, error=error)
        if not station.connected and not station.connects_on_demand:
            return result(arming.ArmingOutcome.SKIPPED_OFFLINE)
        state = station.state
        if state is not None and state.guard_mode == mode:
            return result(arming.ArmingOutcome.ALREADY)
        try:
            applied = await station.async_set_guard_mode(mode)
        except EufySecurityError as err:
            return result(arming.ArmingOutcome.FAILED, error=err)
        return result(arming.ArmingOutcome.CHANGED, applied=applied)

    def _member_titles(
        self, targets: Mapping[str, GuardMode], stored: Iterable[arming.ArmingGroupMember] = ()
    ) -> dict[str, str]:
        """Each target's mode name on its local station where that station's modes are
        known (:meth:`Station.target_mode_name`, which refuses a mode the station does not
        have). Off needs that station: without one the library cannot tell whether the eufy
        app offers it, and raises ``UnsupportedError``, except for a member of the group's
        ``stored`` ones that already has Off."""
        titles: dict[str, str] = {}
        kept_off = {member.device_sn for member in stored if member.mode == GuardMode.OFF}
        for serial, mode in targets.items():
            station = self.stations.get(serial)
            if station is None and mode is GuardMode.OFF and serial not in kept_off:
                raise UnsupportedError(
                    f"{redact_serial(serial)} has no local station in this client to check "
                    "for the Off mode (6)",
                    device_sn=serial,
                )
            if station is not None and (name := station.target_mode_name(mode)) is not None:
                titles[serial] = name
        return titles

    async def _arming_groups_of(self, house: arming.ArmingHouse) -> arming.ArmingGroupList:
        return await self.cloud.async_list_arming_groups(house.house_id, region=house.region)

    async def _arming_house(self, house_id: str | None) -> arming.ArmingHouse:
        """The house an arming-group call works on.

        ``house_id`` None picks the one house (of every login scope holding this
        account's stations) whose device list names one of them; stations in several
        houses is ``ValueError``. Refused with :class:`UnsupportedError`: the app's
        shared-devices view or an empty id, a house no scope lists (or none holding the
        stations), and a house with a model armed by the app's professional-arming flow
        (:data:`~.cloud.arming.PROFESSIONAL_ARMING_MODELS`).
        """
        await self._ensure_cache_loaded()
        if house_id is not None and house_id in ("", arming.SHARED_DEVICES_HOUSE_ID):
            raise UnsupportedError("arming groups belong to a house, not to shared devices")
        devices = await self.cloud.async_get_devices()
        own = {d.device_sn for d in devices if d.is_station}
        regions = sorted({d.region for d in devices if d.is_station and d.region})
        found: list[tuple[str, str, list[CloudDevice]]] = []
        for region in regions:
            for house in await self.cloud.async_list_houses(region):
                if house_id is not None and house.house_id != house_id:
                    continue
                listed = await self.cloud.async_list_house_devices(region, house.house_id)
                if house_id is None and not any(d.device_sn in own for d in listed):
                    continue
                found.append((house.house_id, region, listed))
        if not found:
            what = (
                "the house" if house_id is not None else "a house holding this account's stations"
            )
            raise UnsupportedError(f"no login scope lists {what}")
        if house_id is None and len(found) > 1:
            raise ValueError(f"this account's stations are in {len(found)} houses; pass house_id")
        chosen_id, region, listed = found[0]
        if arming.uses_professional_arming(d.device_sn for d in listed):
            raise UnsupportedError(
                "the house is armed with the eufy app's professional arming, not groups"
            )
        return arming.ArmingHouse(
            house_id=chosen_id,
            region=region,
            stations=frozenset(d.device_sn for d in listed if d.is_station),
        )


class _CachedKeyRefreshLatch:
    """The stale-key latch of one station, persisted in the session cache."""

    def __init__(self, cache: SessionCache, serial: str) -> None:
        self._cache = cache
        self._serial = serial

    def retry_blocked_for(self) -> float:
        return self._cache.key_refresh_slow_retry_left(self._serial)

    async def async_refreshed(self) -> None:
        self._cache.note_key_refresh(self._serial)
        await self._cache.async_save()

    async def async_accepted(self) -> None:
        if self._cache.clear_key_refresh(self._serial):
            _LOGGER.debug(
                "%s: key accepted; key-refresh latch cleared", redact_serial(self._serial)
            )
            await self._cache.async_save()


class _CachedKeyOverride:
    """The key override of one station, persisted in the session cache."""

    def __init__(self, cache: SessionCache, serial: str) -> None:
        self._cache = cache
        self._serial = serial

    def current(self) -> StoredKeyOverride | None:
        return self._cache.key_override(self._serial)

    async def async_drop(self, stored: StoredKeyOverride, reason: str) -> None:
        if self.current() != stored:
            return
        self._cache.drop_key_override(self._serial)
        _LOGGER.info("%s: key override dropped: %s", redact_serial(self._serial), reason)
        try:
            await self._cache.async_save()
        except StorageError as err:
            # The handshake goes on: a restart that reads the override back decides it again.
            _LOGGER.warning("session cache not saved: %s", err)


def _opening_keys(reply: ConnInit, keys: Iterable[tuple[int, str | None]]) -> dict[int, str]:
    """The (cipher id, ECC key) pairs of ``keys`` whose key opens ``reply``."""
    return {cid: key for cid, key in keys if key and opens_conn_init(reply, key)}


def _named_key_works(serial: str, cipher_id: int) -> KeyOverrideError:
    return KeyOverrideError(
        f"cipher {cipher_id}'s own key works for {redact_serial(serial)}: nothing to override",
        reason=KeyOverrideRefusal.NAMED_KEY_WORKS,
        cipher_id=cipher_id,
        device_sn=serial,
    )


def _last_login(cache: SessionCache) -> float | None:
    """The stamp of the latest recorded login attempt, if any."""
    logins = cache.recent_logins(math.inf)
    return logins[-1] if logins else None


def _group(
    devices: list[CloudDevice],
    rtc_skip: Callable[[CloudDevice], SkipReason | None],
    mqtt: Collection[str],
    *,
    log: bool = True,
) -> tuple[
    list[CloudDevice], dict[str, list[CloudDevice]], tuple[SkippedDevice, ...], frozenset[str]
]:
    """The stations in a device list, the devices paired to each, the skipped rest and the
    serials of the skipped devices nothing serves.

    A device whose serial cannot name it in an id (see
    :func:`~.identity.is_device_serial`) or a P2P station whose P2P id does not parse
    (:meth:`~.p2p.did.Did.parse`) is left out, with a warning: a consumer would
    otherwise fail on it while setting up every other device. A station the eufy app
    reaches only over WebRTC (its P2P id taken as given, whatever its form) is kept when
    ``rtc_skip`` names no reason for it; otherwise
    it is left out with a warning under that reason, and the devices paired to it
    quietly, under the same one. Any other station left out takes its devices with it
    (they are orphans). A device that is its own parent but has no P2P id is no station
    and is left out quietly. A device of ``mqtt`` (the locks the client serves over MQTT)
    that is no station and paired to no station of the list is neither a child nor skipped.
    One that is a station skipped for its link (``"bad_did"``, ``"webrtc_only"``,
    ``"rtc_unavailable"``) and takes lock and unlock over MQTT on its own
    (:func:`~.devices.lock_routes.lock_route`) is skipped, but its serial is not among those
    nothing serves: the client serves the lock over MQTT, as the eufy app locks it.
    Without ``log`` nothing is logged (a refresh that leaves the skip report to discovery).
    """
    skipped: list[SkippedDevice] = []
    skipped_serials: set[str] = set()

    def skip(device: CloudDevice, reason: SkipReason) -> None:
        label = redact_serial(device.device_sn) if device.device_sn else "empty"
        skipped.append(SkippedDevice(label, reason))
        lock_served = (
            reason in _STATION_LINK_SKIPS
            and device.device_sn in mqtt
            and lock_route(device.device_sn, behind_station=False) is LockForm.MQTT
        )
        if not lock_served:
            skipped_serials.add(device.device_sn)
        if not log or not _SKIP_THROTTLE.should_log((reason, device.device_sn)):
            return
        if reason in ("webrtc_only", "rtc_unavailable") and not device.is_station:
            level, why = logging.INFO, "its station is reached only over the eufy app's WebRTC"
        else:
            level, why = {
                "bad_serial": (logging.WARNING, "its serial is not letters and digits"),
                "bad_did": (logging.WARNING, "its P2P id is not one local P2P accepts"),
                "webrtc_only": (
                    logging.WARNING,
                    "the eufy app reaches this station only over WebRTC, and its device-list "
                    "entry lacks what the library's WebRTC link needs",
                ),
                "rtc_unavailable": (
                    logging.WARNING,
                    "the eufy app reaches this station only over WebRTC; the library's WebRTC "
                    "link needs the 'rtc' extra and EufySecurity(..., rtc=True) (CLI --rtc)",
                ),
                "no_did": (logging.INFO, "not a station (no P2P id) and paired to none"),
                "orphan": (logging.WARNING, "its station is not on the account's device list"),
            }[reason]
        if lock_served:
            why += "; its lock is served over MQTT"
        _LOGGER.log(level, "skipping device %s: %s", label, why)

    webrtc_only = {
        d.device_sn for d in devices if d.is_station and app_webrtc_only(route_device(d))
    }
    webrtc_skipped = {
        d.device_sn: reason
        for d in devices
        if d.device_sn in webrtc_only and (reason := rtc_skip(d)) is not None
    }
    usable = []
    for device in devices:
        if not is_device_serial(device.device_sn):
            skip(device, "bad_serial")
        elif device.is_station and device.device_sn in webrtc_skipped:
            skip(device, webrtc_skipped[device.device_sn])
        elif (
            device.is_station
            and device.device_sn not in webrtc_only  # a WebRTC link takes the id as given
            and not _did_parses(device.p2p_did)
        ):
            skip(device, "bad_did")
        else:
            usable.append(device)
    stations = [d for d in usable if d.is_station]
    serials = {d.device_sn for d in stations}
    children: dict[str, list[CloudDevice]] = {}
    for device in usable:
        if device.is_station:
            continue
        own_parent = not device.station_sn or device.station_sn == device.device_sn
        if not own_parent and device.station_sn in serials:
            children.setdefault(device.station_sn, []).append(device)
        elif device.device_sn in mqtt:
            continue
        elif own_parent:
            skip(device, "no_did")
        elif device.station_sn in webrtc_skipped:
            skip(device, webrtc_skipped[device.station_sn])
        else:
            skip(device, "orphan")
    return stations, children, tuple(skipped), frozenset(skipped_serials)


def _rtc_extra_installed() -> bool:
    """Whether the ``rtc`` extra (aioice) is importable."""
    return importlib.util.find_spec("aioice") is not None


async def _mqtt_locks(devices: list[CloudDevice]) -> frozenset[str]:
    """The serials of ``devices`` the client can serve over MQTT: the locks
    (:func:`~.station.locks.is_graded_lock`) the MQTT selection takes
    (:func:`~.mqtt.selection.mqtt_devices`). Both read bundled model data: off the loop."""

    def select() -> frozenset[str]:
        return frozenset(d.device_sn for d in mqtt_devices(devices) if is_graded_lock(d))

    return await asyncio.to_thread(select)


def _ignore(_value: object) -> None:
    """A transport callback for a punch probe, which carries no session."""


def _did_parses(did: str | None) -> bool:
    """Whether ``did`` is a P2P id a session can be built on."""
    try:
        Did.parse(did or "")
    except ProtocolError:
        return False
    return True


async def _best_effort(what: str, stop: Callable[[], Awaitable[None]]) -> None:
    """Await ``stop``; log (with traceback) rather than raise if it fails."""
    try:
        await stop()
    except Exception:
        _LOGGER.warning("could not %s", what, exc_info=True)


async def _ended(what: str, stop: Callable[[], Awaitable[None]]) -> bool:
    """:func:`_best_effort`, and whether ``stop`` ended: False when a cancel cut it short."""
    try:
        await _best_effort(what, stop)
    except asyncio.CancelledError:
        _LOGGER.debug("could not %s: cancelled", what)
        return False
    return True


def _log_undisplayable(source: PushPictureSource, data: bytes) -> None:
    """Log a push picture's format and size (never its header past the magic: it holds
    the device serial); an unknown format's first 4 bytes in hex."""
    fmt = classify_still(data)
    if fmt is StillFormat.UNKNOWN:
        _LOGGER.debug(
            "push %s picture not shown: format %s, %d bytes, first bytes %s",
            source,
            fmt,
            len(data),
            data[:4].hex(),
        )
    else:
        _LOGGER.debug("push %s picture not shown: format %s, %d bytes", source, fmt, len(data))
