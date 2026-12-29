"""A fake eufy cloud at the HTTP seam, a warm cache, and a real client wired to the fakes.

:class:`FakeCloud` answers the cloud requests the library makes (login, device list,
cipher keys, push token) below :class:`~..cloud.api.EufyCloudApi`'s envelope, so the
real session caching, throttle, hold-offs, owner-id rules and cache writes all run.
Only the HTTP round trip (and its MegaCrypto key exchange) is replaced.
"""

from __future__ import annotations

import contextlib
import contextvars
import functools
import itertools
import json
import logging
import time
from collections.abc import Awaitable, Callable, Coroutine, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, NoReturn, cast

from .._logging import redact_serial
from ..client import EufySecurity
from ..cloud import const
from ..cloud.api import EufyCloudApi, HttpSession, PasswordSource, _Identity
from ..cloud.crypto import gtoken
from ..devices.types import model_for_serial
from ..exceptions import (
    CloudApiError,
    CommunicationError,
    EufySecurityError,
    LoginLimitedError,
    RateLimitedError,
    RefreshCooldownError,
)
from ..inclusion import Reach
from ..models import PARAM_DEV_STATUS, PARAM_HUB_STATUS
from ..storage import MemoryStore, SessionCache, Store
from .station import FakeStation
from .synthetic import SYNTHETIC

if TYPE_CHECKING:
    import aiohttp

    from ..cloud.crypto import KeyExchange
    from ..cloud.models import CloudDevice

__all__ = [
    "FakeCloud",
    "build_eufy_security",
    "camera_device",
    "enum_property",
    "range_property",
    "security_device",
    "security_station",
    "station_device",
    "thing_description",
    "warm_store",
]

LOOPBACK = "127.0.0.1"
_AUTH_TOKEN = "synthetic-auth-token"  # noqa: S105 - a synthetic token
_SHARED_KEY = "synthetic-shared-key"
_KEY_IDENT = "synthetic-key-ident"
_DSK_KEY = "0123456789abcdef0123456789abcdef"  # a synthetic device session key
_DSK_TTL = 3600.0
_IDENTS = itertools.count(1)  # every key exchange mints a new identity, as the cloud's
_ARMING_PATHS = frozenset(
    {
        const.ARMING_GROUPS_PATH,
        const.ARMING_GROUP_ADD_PATH,
        const.ARMING_GROUP_UPDATE_PATH,
        const.ARMING_GROUP_DELETE_PATH,
        const.ARMING_GROUP_ACTIVATE_PATH,
        const.ARMING_GROUP_LOGS_PATH,
    }
)
_UNKNOWN_GROUP_CODE = 999_002  # a synthetic body code: the fake's refusal of an unknown group

# The region whose cluster the current request goes to.
_request_region: contextvars.ContextVar[str] = contextvars.ContextVar(
    "eufy_testing_request_region", default=const.DEFAULT_REGION
)

# The station whose owner id is being looked up, so its device-list request is named.
_owner_lookup: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "eufy_testing_owner_lookup", default=None
)

# A refusal's HTTP answer, kept on the error :meth:`FakeCloud.refusal` returns.
_ANSWER_ATTR = "_fake_cloud_answer"
# The shared key a replayed request is encrypted under (the library's body cipher needs hex).
_REPLAY_KEY = "0" * 32


@dataclass(frozen=True, slots=True)
class _HttpAnswer:
    """A cloud HTTP answer, replayed through the library's own answer handling."""

    status: int
    body: str = ""
    retry_after: float | None = None


# The answer the current request is replayed against, served by ``_FakeCloudApi._http``.
_replaying: contextvars.ContextVar[_HttpAnswer | None] = contextvars.ContextVar(
    "eufy_testing_replaying", default=None
)


class _ReplayResponse:
    """An ``aiohttp`` response carrying one :class:`_HttpAnswer`."""

    def __init__(self, answer: _HttpAnswer) -> None:
        self.status = answer.status
        self.headers = (
            {} if answer.retry_after is None else {"Retry-After": str(answer.retry_after)}
        )
        self._body = answer.body

    async def text(self) -> str:
        return self._body

    async def __aenter__(self) -> _ReplayResponse:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None


class _ReplaySession:
    """An ``aiohttp`` session whose every POST or GET gets one :class:`_HttpAnswer`."""

    def __init__(self, answer: _HttpAnswer) -> None:
        self._answer = answer

    def post(self, url: str, **kwargs: Any) -> _ReplayResponse:
        return _ReplayResponse(self._answer)

    def get(self, url: str, **kwargs: Any) -> _ReplayResponse:
        return _ReplayResponse(self._answer)


class _Refusal(Exception):  # noqa: N818 - a control-flow signal, not an error
    """Raised by :meth:`FakeCloud._answer` to have the API refuse with ``error``."""

    def __init__(self, error: EufySecurityError) -> None:
        super().__init__(error)
        self.error = error


def _answer_of(error: EufySecurityError) -> _HttpAnswer | None:
    """The cloud answer behind ``error``: a refusal's own, or a throttle code's."""
    answer = getattr(error, _ANSWER_ATTR, None)
    if isinstance(answer, _HttpAnswer):
        return answer
    if not isinstance(error, RateLimitedError):
        return None
    if error.code == const.HTTP_TOO_MANY_REQUESTS:
        return _HttpAnswer(error.code, retry_after=error.retry_after)
    if error.code in const.THROTTLE_CODES:
        return _HttpAnswer(200, json.dumps({"code": error.code, "msg": str(error)}))
    return None


def station_device(
    serial: str = SYNTHETIC.station_sn,
    *,
    did: str = SYNTHETIC.did,
    name: str = "Home Base",
    params: Mapping[int, str] | None = None,
    standalone: bool = False,
) -> dict[str, Any]:
    """A device-list entry for a station, as ``get_devs_list`` returns it; ``params``
    is the cloud's copy of station parameters (the mode list and schedule of
    :mod:`.station_config`, say). ``standalone``: a camera that is its own station, which
    names itself as its parent, on channel 0."""
    model = model_for_serial(serial)
    return {
        **({"parent_sn": serial, "device_channel": 0} if standalone else {}),
        "device_sn": serial,
        "device_type": model.cloud_device_type if model else None,
        "device_name": name,
        "p2p_did": did,
        "local_ip": SYNTHETIC.station_ip,
        "main_sw_version": "3.8.7.4",
        # A station's cloud entry always carries a parameter snapshot, its own status included
        # ("1", online: FakeCloud.set_online_status changes it).
        "params": _param_list({PARAM_HUB_STATUS: "1", **(params or {})}),
    }


def _param_list(params: Mapping[int, str]) -> list[dict[str, Any]]:
    return [{"param_type": param, "param_value": value} for param, value in params.items()]


def camera_device(
    serial: str = SYNTHETIC.camera_sn,
    *,
    station_sn: str = SYNTHETIC.station_sn,
    channel: int = 0,
    name: str = "Front",
) -> dict[str, Any]:
    """A device-list entry for a camera paired to ``station_sn`` on ``channel``."""
    model = model_for_serial(serial)
    return {
        "device_sn": serial,
        "device_type": model.cloud_device_type if model else None,
        "device_name": name,
        "parent_sn": station_sn,
        "device_channel": channel,
    }


def security_station(
    serial: str = SYNTHETIC.station_sn,
    *,
    did: str = SYNTHETIC.did,
    name: str = "Home Base",
    params: Mapping[int, str] | None = None,
) -> dict[str, Any]:
    """A security-realm ``get_hub_list`` entry for a station: it names itself in
    ``station_sn`` only, as the cloud's does."""
    model = model_for_serial(serial)
    return {
        "station_sn": serial,
        "station_name": name,
        "device_type": model.cloud_device_type if model else 0,
        "p2p_did": did,
        "main_sw_version": "2.1.6.9h",
        "main_hw_version": "P1",
        "params": _param_list(params or {}),
    }


def security_device(
    serial: str = SYNTHETIC.camera_sn,
    *,
    station_sn: str = SYNTHETIC.station_sn,
    channel: int = 0,
    name: str = "Front",
) -> dict[str, Any]:
    """A security-realm ``get_devs_list`` entry for a device paired to ``station_sn``."""
    model = model_for_serial(serial)
    return {
        "device_sn": serial,
        "device_name": name,
        "device_type": model.cloud_device_type if model else 0,
        "station_sn": station_sn,
        "device_channel": channel,
        "main_sw_version": "2.0.7.6",
    }


def thing_description(
    code: str, properties: list[dict[str, Any]], *, large_version: int = 1
) -> dict[str, Any]:
    """A synthetic thing description of ``code`` as ``get_things_list`` returns it."""
    return {
        "profile": {"product_code": code},
        "properties": properties,
        "large_version": large_version,
        "version": "1.0",
    }


def enum_property(
    identifier: str, choices: Mapping[int | str, str], *, default: int | str | None = None
) -> dict[str, Any]:
    """A synthetic TD enum property: ``choices`` maps each value to its vendor desc."""
    rows = [
        {"value": str(v), "desc": desc, "isDefault": "1" if v == default else "0"}
        for v, desc in choices.items()
    ]
    return {
        "identifier": identifier,
        "access_mode": "RW",
        "data_type": {"type": "enum", "specs": {"eunmList": rows}},  # vendor spelling
    }


def range_property(
    identifier: str,
    minimum: float,
    maximum: float,
    *,
    step: float | None = None,
    unit: str | None = None,
    default: float | None = None,
) -> dict[str, Any]:
    """A synthetic TD int property with a numeric range."""
    specs: dict[str, Any] = {"min": str(minimum), "max": str(maximum)}
    if step is not None:
        specs["step"] = str(step)
    if unit is not None:
        specs["unit"] = unit
    if default is not None:
        specs["defaultValue"] = str(default)
    return {
        "identifier": identifier,
        "access_mode": "RW",
        "data_type": {"type": "int", "specs": specs},
    }


@dataclass
class FakeCloud:
    """The eufy cloud as a test controls it; shared by every client built on it.

    ``devices`` are raw device-list entries. ``owner_ids`` names each station's owner
    (sent as a shared member's record: ``member.admin_user_id`` the owner, ``member_user_id``
    this account; a station without one is the account's own).
    ``cipher_keys`` holds each station's P2P ECC private key (hex) and
    ``rsa_cipher_keys`` its RSA one (the cloud's ``private_key``), served for every id
    in ``cipher_ids_held`` (None: any id); a station with neither, or a request naming
    no held id, gets the cloud's empty answer. ``cipher_ids_requested`` records the
    ids each ``get_ciphers`` request named, in order. ``login_error``, when set, is what a
    password login meets, refused as a ``call_errors`` entry is (see below). ``calls``
    records every request that reached the cloud: ``"login"``,
    ``"devices"``, ``"owner:<serial>"`` (a device-list request made to find a station's
    owner), ``"cipher:<serial>"``, ``"dsk:<serial>"``, ``"push_token"``, ``"things"``,
    with serials redacted. A request to a region other than ``region`` is recorded with
    ``@<region>`` appended (``"login@us"``, ``"devices@us"``).

    ``devices`` are listed by the ``region`` cluster; ``region_devices`` holds the
    device list of each other region (a region not in it answers ``{"devices": null}``,
    as a cluster holding none of the account's devices does). Every region
    serves the same account (``user_id``), as the real clusters do.

    ``houses`` are the ``house_infos`` the ``region`` cluster's house list answers, and
    ``house_devices`` each house id's own device list (a ``get_devs_list`` naming a
    house id; an empty ``house_id`` asks the account-wide list, ``devices``).
    ``security_stations`` and ``security_devices`` are the raw entries of
    the security realm's ``get_hub_list`` and ``get_devs_list`` in the ``region`` cluster
    (see :func:`security_station`, :func:`security_device`); other regions list none of
    these. ``cipher_records`` serves a cipher id the same keys for every station
    (``ecc_private_key``, ``private_key``), ahead of the per-station keys. These requests
    are recorded as ``"houses"``, ``"house:<house_id>"``, ``"security_stations"`` and
    ``"security_devices"``. ``house_invites`` and ``device_invites`` are the raw pending
    invitation entries (``house_invite_records``, ``invites``) of the ``region`` cluster,
    recorded as ``"house_invites"`` and ``"device_invites"``. An accept
    (``confirm_house_invited``, ``confirm_invite``) is recorded as ``"accept_house_invite"``
    or ``"accept_device_invite"``, its body in ``invite_accepts``, and removes the
    entries whose ``id`` it names from those lists, as the cloud does.

    ``things`` holds the thing description per product code that ``get_things_list``
    returns (see :func:`thing_description`); a code not in it is omitted from the reply.
    ``things_error``, when set, refuses every such request as a ``call_errors`` entry
    does; it is independent of ``call_errors``, which a things request never consumes.
    ``things_errors`` refuses, in order, the next such requests once each, ahead of
    ``things_error`` (``[refusal(463, 4404)]`` is one lapsed-key answer, met with one key
    exchange and a retry).

    ``arming_groups`` holds each house id's raw arming groups (``guard_list``
    ``data.groups``), served by the ``region`` cluster with ``arming_guided`` and changed
    by the requests as the cloud would: ``add_guard`` appends a group with a new
    ``group_id``, ``update_guard`` replaces its name and devices (refused with code
    10000 unless the body carries both, as the cloud does), ``delete_guard``
    removes it, and ``setup_guard`` sets its ``status`` ``"1"`` (the others ``"0"``) and
    puts a record first in ``arming_logs`` (each group id's ``get_guard_logs`` entries).
    ``arming_requests`` records each such request's path and body; ``calls`` records them
    as ``"arming:<path tail>"`` (``"arming:guard_list"``, ``"arming:setup_guard"``), and
    ``arming_errors`` refuses the next request of a path tail once.

    The login country lookups are answered from ``client_country`` (the IP country) and
    ``country_regions`` (each country's home region) and are not recorded in ``calls``;
    ``last_login_ab`` keeps each region's last login ``ab``, which a
    ``get_last_login_code`` request (recorded as ``"last_login_code"``) answers, and a
    ``get_client_real_code`` request on a session is recorded as ``"client_country"``.

    ``call_errors`` makes the cloud refuse: each entry refuses, in order, the next
    request that is not a login (after it is recorded in ``calls``), from inside the
    library's envelope, so the real session handling runs on it: a
    :class:`~..exceptions.SessionReplacedError` latches the session, and
    ``refusal(463, 4404)`` is the gateway's lapsed-key answer, which the library meets
    with one key exchange and a retry (so it takes two to make a call fail with
    :class:`~..exceptions.KeyExchangeRefusedError`). An entry from :meth:`refusal`, and
    a :class:`RateLimitedError` whose ``code`` is a throttle body code or HTTP 429, is
    that cloud answer run through the library's answer handling: the library's hold-off
    starts and the library's error is raised. Another :class:`RateLimitedError` holds
    off for its ``retry_after`` (the library's default when None, every region's logins
    for a :class:`LoginLimitedError`) and is raised as is; any other error is raised as
    is. ``dsk_keys`` holds each on-demand
    station's device session key; a station without one gets a synthetic key.
    """

    devices: list[dict[str, Any]] = field(
        default_factory=lambda: [station_device(), camera_device()]
    )
    region: str = const.DEFAULT_REGION
    """The region whose cluster lists ``devices``."""
    region_devices: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    """The device list of each other region; a region not in it lists none."""
    owner_ids: dict[str, str] = field(
        default_factory=lambda: {SYNTHETIC.station_sn: SYNTHETIC.account_id}
    )
    cipher_keys: dict[str, str] = field(default_factory=dict)
    rsa_cipher_keys: dict[str, str] = field(default_factory=dict)
    cipher_ids_held: set[int] | None = None
    cipher_records: dict[int, dict[str, str]] = field(default_factory=dict)
    houses: list[dict[str, Any]] = field(default_factory=list)
    house_devices: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    security_stations: list[dict[str, Any]] = field(default_factory=list)
    security_devices: list[dict[str, Any]] = field(default_factory=list)
    house_invites: list[dict[str, Any]] = field(default_factory=list)
    device_invites: list[dict[str, Any]] = field(default_factory=list)
    invite_accepts: list[dict[str, Any]] = field(default_factory=list)
    """The body of each invitation accept, in order."""
    cipher_ids_requested: list[int] = field(default_factory=list)
    login_error: EufySecurityError | None = None
    call_errors: list[EufySecurityError] = field(default_factory=list)
    dsk_keys: dict[str, str] = field(default_factory=dict)
    things: dict[str, dict[str, Any]] = field(default_factory=dict)
    things_error: EufySecurityError | None = None
    things_errors: list[EufySecurityError] = field(default_factory=list)
    things_requested: list[tuple[str, ...]] = field(default_factory=list)
    """The product codes of each ``get_things_list`` request, in order."""
    calls: list[str] = field(default_factory=list)
    key_exchanges: int = 0
    """Key exchanges run on this cloud (a login's, and a re-key's)."""
    user_id: str = SYNTHETIC.account_id
    """The logged-in account's own cloud user id."""
    ap_cloud_user_id: str | None = None
    """The login answer's ``ap_cloud_user_id``; None: the same as ``user_id``."""
    gtoken_refusals: list[str] = field(default_factory=list)
    """The path of each request refused because its ``gtoken`` is not the MD5 of
    ``user_id``: HTTP 401 with body code 401, as the gateway answers; not in ``calls``."""
    client_country: str | None = None
    """The host's IP country ``get_client_real_code`` names; None names none."""
    country_regions: dict[str, str] = field(default_factory=dict)
    """``estimate_domain``: each country's home region; another country names no cluster."""
    last_login_ab: dict[str, str] = field(default_factory=dict)
    """The ``ab`` of the last login per region (``get_last_login_code``)."""
    nick_name: str | None = None
    """The account's nickname, which a login and the profile (``get_profile``, recorded
    as ``"profile"``) answer; None answers them without one."""
    arming_groups: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    """Each house id's raw arming groups; the arming-group requests change them."""
    arming_guided: int = 2
    """``guard_list`` ``data.guided``."""
    arming_logs: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    """Each group id's raw activation records, newest first."""
    arming_requests: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    """(path, body) of every arming-group request, in order."""
    arming_errors: dict[str, EufySecurityError] = field(default_factory=dict)
    """Path tail (``"setup_guard"``) -> the refusal its next request meets, consumed
    once and served as a ``call_errors`` entry is."""
    faces: dict[int, dict[str, Any]] = field(default_factory=dict)
    """Raw ``get_faces_by_ids`` records by AI face id; a request (recorded as
    ``"faces"``, its body in ``face_requests``) is answered with those it names."""
    face_requests: list[dict[str, Any]] = field(default_factory=list)
    pictures: dict[str, bytes] = field(default_factory=dict)
    """Picture URL -> its bytes, served by ``async_fetch_picture`` (recorded as
    ``"picture"``); another https URL is refused with HTTP 404."""
    mqtt_answer: dict[str, Any] | None = None
    """The ``data`` of ``app/mqtt/register/iot`` (see
    :meth:`~.mqtt.MqttTestPki.register_answer`); None answers a success without data. A
    request is recorded as ``"mqtt_register"`` and in ``mqtt_requests``; ``call_errors``
    refuse it as any other request."""
    mqtt_requests: list[tuple[str, bool, dict[str, Any]]] = field(default_factory=list)
    """(host, whether the ``category``/``app-tab`` headers were sent, body) of each
    ``app/mqtt/register/iot`` request, in order."""
    enc_text: str | None = None
    """``enc_text`` of the account check every login sends first (``"sha2"``: the login
    wraps the password's SHA-256); None answers without it. The checks are counted in
    ``account_checks``, not recorded in ``calls``, and consume no ``call_errors``."""
    account_checks: int = 0
    lock_public_keys: dict[tuple[str, int], bytes] = field(default_factory=dict)
    """(lock serial, key type) -> the public key ``app/public_key/query`` answers (recorded
    as ``"public_key:<serial>"``); another pair is answered with no key."""

    @staticmethod
    def refusal(
        status: int, code: int | None = None, message: str = "", *, retry_after: float | None = None
    ) -> EufySecurityError:
        """The error the library raises for an answer of HTTP ``status`` with ``code`` in its body.

        Served from ``call_errors`` or as ``login_error``, the answer itself runs through
        the library's answer handling, with its side effects: HTTP 401 with the takeover
        code latches the session, any other 401 costs one login and a retry (on a session
        that is not accepted yet, docs/protocol/cloud.md: ``SessionRejectedError`` and no
        login; as ``login_error``: ``LoginRefusedError``), and HTTP 429 (``retry_after`` is
        its ``Retry-After``) or a throttle code starts the hold-off.
        Raises :class:`ValueError` for an answer the library accepts.
        """
        body = {"msg": message} if code is None else {"code": code, "msg": message}
        answer = _HttpAnswer(status, json.dumps(body), retry_after)
        error = _classify(answer)
        setattr(error, _ANSWER_ATTR, answer)
        return error

    @classmethod
    def for_stations(cls, *stations: FakeStation, **kwargs: Any) -> FakeCloud:
        """A cloud that lists each fake station (the synthetic camera under the first).

        Owner ids and cipher keys come from the fakes, so a session handshakes.
        """
        devices = [station_device(s.serial, did=str(s.did)) for s in stations]
        if stations:
            devices.append(camera_device(station_sn=stations[0].serial))
        return cls(
            devices=devices,
            owner_ids={s.serial: s.account_id for s in stations},
            cipher_keys={s.serial: s.ecc_private_key_hex for s in stations},
            rsa_cipher_keys={s.serial: s.rsa_private_key_pem for s in stations if s.rsa_session},
            **kwargs,
        )

    def set_station_params(
        self, serial: str, params: Mapping[int, str], *, update_time: float | None = None
    ) -> None:
        """Merge ``params`` into the cloud's copy of station ``serial``'s parameters (its
        device-list entry), replacing a parameter it already lists; the client sees them
        at its next device-list fetch. ``update_time`` (epoch seconds) dates them; None lists
        them without a date. Raises ``KeyError`` when no listed station has that serial."""
        entry = next(
            (d for d in self.devices if d.get("device_sn") == serial and "p2p_did" in d), None
        )
        if entry is None:
            raise KeyError("no station with that serial in the device list")
        dated = {} if update_time is None else {"update_time": update_time}
        merged = {p["param_type"]: p for p in entry.get("params", [])}
        merged |= {p["param_type"]: {**p, **dated} for p in _param_list(params)}
        entry["params"] = list(merged.values())

    def upload_params(self, station: FakeStation, *, at: float | None = None) -> None:
        """Take the parameters ``station`` leaves out of its dump
        (:attr:`.FakeStation.cloud_only_params`) into the cloud's copy, as after the camera's
        upload: a value that changed is dated ``at`` (default now), one that did not keeps its
        date. Until a test calls it, the copy is as old as the last call. Raises ``KeyError``
        when no listed station has that serial."""
        now = time.time() if at is None else at
        entry = next((d for d in self.devices if d.get("device_sn") == station.serial), {})
        listed = {p["param_type"]: p["param_value"] for p in entry.get("params", [])}
        values = {pid: value for block in station.params.values() for pid, value in block.items()}
        changed = {
            pid: values[pid]
            for pid in sorted(station.cloud_only_params & values.keys())
            if listed.get(pid) != values[pid]
        }
        self.set_station_params(station.serial, changed, update_time=now)

    def set_online_status(
        self, serial: str, *, hub_status: str | None = None, device_status: str | None = None
    ) -> None:
        """List ``serial`` (a station or a device) with these online statuses from the next
        device-list fetch on: ``hub_status`` its status as its own station (param 1140),
        ``device_status`` the one its station reports for it (param 1131), each with update
        time 0, as the cloud can list its own; None lists none. ``"1"`` is online, any other
        value offline. Its other parameters stay. Raises ``KeyError`` for an unlisted serial."""
        entry = next((d for d in self.devices if d.get("device_sn") == serial), None)
        if entry is None:
            raise KeyError("no device with that serial in the device list")
        statuses = {PARAM_HUB_STATUS: hub_status, PARAM_DEV_STATUS: device_status}
        entry["params"] = [
            *(p for p in entry.get("params", []) if p["param_type"] not in statuses),
            *(
                {"param_type": param, "param_value": value, "update_time": 0}
                for param, value in statuses.items()
                if value is not None
            ),
        ]

    def misfile_key(self, station: FakeStation, cipher_id: int) -> None:
        """Have the cloud hold ``station``'s own ECC key under ``cipher_id`` only and another
        key under the id the station names, so its handshake is rejected until
        :meth:`~..client.EufySecurity.async_enable_key_override`. The cloud holds no other
        cipher for it but those in ``cipher_records``, and :func:`warm_store` caches none."""
        if cipher_id == station.cipher_id:
            raise ValueError("the station names that cipher itself")
        self.cipher_keys.pop(station.serial, None)
        self.cipher_records[station.cipher_id] = {
            "ecc_private_key": FakeStation().ecc_private_key_hex
        }
        self.cipher_records[cipher_id] = {"ecc_private_key": station.ecc_private_key_hex}

    def make_api(
        self,
        session: HttpSession,
        cache: SessionCache,
        email: str,
        password: PasswordSource | None,
        **kwargs: Any,
    ) -> EufyCloudApi:
        """An :class:`EufyCloudApi` whose requests this fake answers (``_cloud_factory``)."""
        return _FakeCloudApi(self, session, cache, email, password, **kwargs)

    # ── answers ──────────────────────────────────────────────────────────────

    def devices_of(self, region: str) -> list[dict[str, Any]]:
        """The device list ``region``'s cluster answers."""
        return self.devices if region == self.region else self.region_devices.get(region, [])

    async def _answer(self, path: str, payload: Mapping[str, Any]) -> Any:  # noqa: C901
        region = _request_region.get()

        def note(call: str) -> None:
            self.calls.append(call if region == self.region else f"{call}@{region}")

        if path == const.LOCK_PUBLIC_KEY_PATH:
            serial = str(payload.get("device_sn"))
            note(f"public_key:{redact_serial(serial)}")
            self._raise_call_error()
            public = self.lock_public_keys.get((serial, int(payload.get("type", 0))))
            return None if public is None else {"public_key": public.hex()}
        if path == const.VALIDATE_EMAIL_PATH:
            self.account_checks += 1
            return {} if self.enc_text is None else {"enc_text": self.enc_text}
        if path == const.LOGIN_PATH:
            note("login")
            if self.login_error is not None:
                raise _Refusal(self.login_error)
            self.last_login_ab[region] = str(payload.get("ab"))
            nick = {} if self.nick_name is None else {"nick_name": self.nick_name}
            return {
                "auth_token": _AUTH_TOKEN,
                "ap_cloud_user_id": self.ap_cloud_user_id or self.user_id,
                "user_id": self.user_id,
                **nick,
            }
        if path == const.LAST_LOGIN_CODE_PATH:
            note("last_login_code")
            self._raise_call_error()
            return {"ab_code": self.last_login_ab.get(region, "").upper()}
        if path == const.PROFILE_PATH:
            note("profile")
            self._raise_call_error()
            nick = {} if self.nick_name is None else {"nick_name": self.nick_name}
            return {"user_id": self.user_id, **nick}
        if path == const.CLIENT_COUNTRY_PATH:
            note("client_country")
            self._raise_call_error()
            return {"ab_code": self.client_country or ""}
        if path == const.DEVICES_PATH and payload.get("house_id"):
            house_id = str(payload["house_id"])
            note(f"house:{house_id}")
            self._raise_call_error()
            listed = self.house_devices.get(house_id, []) if region == self.region else []
            return {"devices": [self._with_owner(d) for d in listed]}
        if path in {const.HOUSE_INVITES_PATH, const.DEVICE_INVITES_PATH}:
            house = path == const.HOUSE_INVITES_PATH
            note("house_invites" if house else "device_invites")
            self._raise_call_error()
            listed = (
                (self.house_invites if house else self.device_invites)
                if region == self.region
                else []
            )
            return {"house_invite_records" if house else "invites": list(listed)}
        if path in {const.HOUSE_INVITE_ACCEPT_PATH, const.DEVICE_INVITE_ACCEPT_PATH}:
            house = path == const.HOUSE_INVITE_ACCEPT_PATH
            note("accept_house_invite" if house else "accept_device_invite")
            self._raise_call_error()
            self.invite_accepts.append(dict(payload))
            if region == self.region:
                accepted = (
                    {payload.get("invite_id")}
                    if house
                    else {i.get("invite_id") for i in payload.get("invites", [])}
                )
                pending = self.house_invites if house else self.device_invites
                pending[:] = [e for e in pending if e.get("id") not in accepted]
            return None
        if path == const.HOUSES_PATH:
            note("houses")
            self._raise_call_error()
            return {"house_infos": list(self.houses) if region == self.region else []}
        if path in {const.SECURITY_STATIONS_PATH, const.SECURITY_DEVICES_PATH}:
            stations = path == const.SECURITY_STATIONS_PATH
            note("security_stations" if stations else "security_devices")
            self._raise_call_error()
            if region != self.region:
                return []
            return [
                self._with_owner(e, key="station_sn" if stations else "device_sn")
                for e in (self.security_stations if stations else self.security_devices)
            ]
        if path == const.DEVICES_PATH:
            owner_of = _owner_lookup.get()
            note(f"owner:{redact_serial(owner_of)}" if owner_of else "devices")
            self._raise_call_error()
            region_list = self.devices if region == self.region else self.region_devices.get(region)
            # A cluster that holds none of the account's devices answers a null list.
            return {
                "devices": None
                if region_list is None
                else [self._with_owner(d) for d in region_list]
            }
        if path == const.CIPHERS_PATH:
            serial = str(payload.get("station_sn"))
            note(f"cipher:{redact_serial(serial)}")
            self._raise_call_error()
            ids = [int(cid) for cid in payload["cipher_ids"]]
            self.cipher_ids_requested.extend(ids)
            keys = {
                name: value
                for name, value in (
                    ("ecc_private_key", self.cipher_keys.get(serial)),
                    ("private_key", self.rsa_cipher_keys.get(serial)),
                )
                if value is not None
            }
            held = [
                cid for cid in ids if self.cipher_ids_held is None or cid in self.cipher_ids_held
            ]
            records = [
                {"cipher_id": cid, **self.cipher_records[cid]}
                if cid in self.cipher_records
                else {"cipher_id": cid, **keys}
                for cid in ids
                if cid in self.cipher_records or (keys and cid in held)
            ]
            return records or None
        if path == const.DSK_KEYS_PATH:
            serial = str(payload.get("station_sns", [""])[0])
            note(f"dsk:{redact_serial(serial)}")
            self._raise_call_error()
            key = self.dsk_keys.get(serial, _DSK_KEY)
            return {"device_dsks": [{"dsk_key": key, "expiration": time.time() + _DSK_TTL}]}
        if path == const.PUSH_TOKEN_PATH:
            note("push_token")
            self._raise_call_error()
            return None
        if path == const.THINGS_PATH:
            note("things")
            codes = list(payload.get("product_codes") or [])
            self.things_requested.append(tuple(codes))
            if self.things_errors:
                raise _Refusal(self.things_errors.pop(0))
            if self.things_error is not None:
                raise _Refusal(self.things_error)
            return {"things_list": [self.things[c] for c in codes if c in self.things]}
        if path == const.MQTT_REGISTER_PATH:
            note("mqtt_register")
            self._raise_call_error()
            return None if self.mqtt_answer is None else dict(self.mqtt_answer)
        if path == const.FACES_BY_IDS_PATH:
            note("faces")
            self.face_requests.append(dict(payload))
            self._raise_call_error()
            ids = [int(face_id) for face_id in payload["ai_face_ids"]]
            return [dict(self.faces[i]) for i in ids if i in self.faces] or None
        if path in _ARMING_PATHS:
            tail = path.rsplit("/", 1)[-1]
            note(f"arming:{tail}")
            self.arming_requests.append((path, dict(payload)))
            self._raise_call_error()
            if (error := self.arming_errors.pop(tail, None)) is not None:
                raise _Refusal(error)
            return self._arming_answer(path, payload) if region == self.region else None
        raise CommunicationError(f"the fake cloud does not answer {path}")

    def _arming_answer(self, path: str, payload: Mapping[str, Any]) -> Any:
        """The ``region`` cluster's answer to an arming-group request, applied to the store."""
        house_id = str(payload.get("house_id"))
        groups = self.arming_groups.setdefault(house_id, [])
        group_id = str(payload.get("group_id"))
        group = next((g for g in groups if str(g.get("group_id")) == group_id), None)
        if path == const.ARMING_GROUPS_PATH:
            return {"guided": self.arming_guided, "groups": [dict(g) for g in groups]}
        if path == const.ARMING_GROUP_LOGS_PATH:
            return {"logs": list(self.arming_logs.get(group_id, []))}
        if path == const.ARMING_GROUP_ADD_PATH:
            groups.append(
                {
                    "group_id": f"group-{next(_IDENTS)}",
                    "group_name": payload["group_name"],
                    "status": "0",
                    "default": payload.get("default", 0),
                    "devices": [dict(d) for d in payload["devices"]],
                }
            )
            return None
        if group is None:
            # The cloud's code for an unknown group is not established; any refusal does.
            raise _Refusal(CloudApiError(_UNKNOWN_GROUP_CODE, "no such group", endpoint=path))
        if path == const.ARMING_GROUP_UPDATE_PATH:
            if "group_name" not in payload or "devices" not in payload:
                code = int(const.CloudCode.INPUT_PARAM_INVALID)
                raise _Refusal(CloudApiError(code, "Failed to request", endpoint=path))
            group["group_name"] = payload["group_name"]
            group["devices"] = [dict(d) for d in payload["devices"]]
        elif path == const.ARMING_GROUP_DELETE_PATH:
            groups.remove(group)
        else:  # setup_guard
            for other in groups:
                other["status"] = "1" if other is group else "0"
            record = {
                "group_id": group_id,
                "group_name": group.get("group_name", ""),
                "user_id": self.user_id,
                "user_name": payload.get("user_name", ""),
                "create_time": int(time.time()),
            }
            self.arming_logs.setdefault(group_id, []).insert(0, record)
        return None

    def _raise_call_error(self) -> None:
        if self.call_errors:
            raise _Refusal(self.call_errors.pop(0))

    def _with_owner(self, device: Mapping[str, Any], *, key: str = "device_sn") -> dict[str, Any]:
        entry = dict(device)
        owner = self.owner_ids.get(str(entry.get(key)))
        if owner is not None and owner != self.user_id:
            entry["member"] = {
                "admin_user_id": owner,
                "member_type": 1,
                "member_user_id": self.user_id,
            }
        return entry


class _FakeCloudApi(EufyCloudApi):
    """The real cloud client with the HTTP round trip answered by a :class:`FakeCloud`."""

    def __init__(self, fake: FakeCloud, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._fake = fake

    def _http(self) -> aiohttp.ClientSession:
        answer = _replaying.get()
        if answer is None:
            return super()._http()
        return cast("aiohttp.ClientSession", _ReplaySession(answer))

    async def _refuse(
        self,
        error: EufySecurityError,
        path: str,
        region: str,
        replay: Callable[[], Awaitable[object]],
    ) -> NoReturn:
        """Refuse a request with ``error``, with the side effects the cloud answer has.

        An error with a cloud answer behind it (:func:`_answer_of`) is that answer
        replayed through the library's own handling, which raises. Another throttle holds
        off for its ``retry_after`` (the library's default when None) and is raised as is.
        """
        answer = _answer_of(error)
        if answer is not None:
            token = _replaying.set(answer)
            try:
                await replay()
            finally:
                _replaying.reset(token)
            raise ValueError(f"HTTP {answer.status} {answer.body} is not a refusal")
        if isinstance(error, RateLimitedError) and not isinstance(error, RefreshCooldownError):
            login = isinstance(error, LoginLimitedError)
            default = const.LOGIN_HOLD_OFF_SECONDS if login else const.REQUEST_HOLD_OFF_SECONDS
            throttle = const.Throttle(login_only=login, seconds=error.retry_after or default)
            with contextlib.suppress(RateLimitedError):
                await self._hold_off(throttle, error.code, str(error), path, region=region)
        raise error

    async def async_get_station_owner_id(self, station_sn: str, *, refresh: bool = False) -> str:
        token = _owner_lookup.set(station_sn)
        try:
            return await super().async_get_station_owner_id(station_sn, refresh=refresh)
        finally:
            _owner_lookup.reset(token)

    async def _key_exchange(
        self,
        host: str,
        path: str,
        preset_key: str,
        *,
        auth: _Identity | None = None,
        region: str = const.DEFAULT_REGION,
    ) -> _Identity:
        self._fake.key_exchanges += 1
        return _Identity(
            key_ident=f"{_KEY_IDENT}-{next(_IDENTS)}", shared_key=_SHARED_KEY, region=region
        )

    async def async_fetch_picture(self, url: str, *, region: str | None = None) -> bytes:
        """Answered from ``pictures``; a URL that is not https is refused as the real
        client refuses it, any other unknown one with HTTP 404."""
        if not url.startswith("https://"):
            return await super().async_fetch_picture(url, region=region)
        self._fake.calls.append("picture")
        data = self._fake.pictures.get(url)
        if data is None:
            raise CloudApiError(404, "picture download refused (HTTP 404)", endpoint="picture")
        return data

    async def _lookup_client_country(self) -> str | None:
        """Answered from ``client_country``; no key exchange, nothing recorded in ``calls``."""
        return self._fake.client_country

    async def _lookup_home_region(self, country: str) -> str | None:
        """Answered from ``country_regions``; nothing recorded in ``calls``."""
        return self._fake.country_regions.get(country)

    async def _call(
        self,
        host: str,
        path: str,
        payload: Mapping[str, Any] | None,
        identity: _Identity,
        *,
        tolerate: frozenset[int] = frozenset(),
        category: bool = False,
        bootstrap: KeyExchange | None = None,
        preset_key: str | None = None,
        auth: _Identity | None = None,
        query: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any], Any]:
        self._raise_if_held_off(login=False)
        if path == const.MQTT_REGISTER_PATH:
            self._fake.mqtt_requests.append((host, category, dict(payload or {})))
        token = _request_region.set(identity.region)
        try:
            _body, headers = self._signed_request(
                replace(identity, shared_key=_REPLAY_KEY),
                {},
                category=category,
                bootstrap=None,
                preset_key=None,
                auth=None,
            )
            if "x-auth-token" in headers and headers.get("gtoken") != gtoken(self._fake.user_id):
                self._fake.gtoken_refusals.append(path)
                raise _Refusal(FakeCloud.refusal(401, 401, "gtoken not equal userid error"))
            data = await self._fake._answer(path, query if query is not None else payload or {})
        except _Refusal as refusal:
            # The library's envelope, answered with the refusal's HTTP answer.
            replay = functools.partial(
                super()._call,
                host,
                path,
                payload,
                replace(identity, shared_key=_REPLAY_KEY),
                tolerate=tolerate,
                category=category,
                bootstrap=bootstrap,
                preset_key=preset_key,
                auth=auth,
                query=query,
            )
            await self._refuse(refusal.error, path, identity.region, replay)
        finally:
            _request_region.reset(token)
        return int(const.CloudCode.SUCCESS), {"code": 0, "data": data}, data


def _no_http() -> aiohttp.ClientSession:
    raise CommunicationError(
        "eufy_home_security.testing fakes the cloud below HTTP and does not fake push: "
        "start the client with push=False"
    )


def _run_unsuspended[T](coro: Coroutine[Any, Any, T]) -> T:
    """Run a coroutine that never waits (the fake cloud and a memory store never do)."""
    try:
        coro.send(None)
    except StopIteration as done:
        return done.value  # type: ignore[no-any-return]
    coro.close()
    raise RuntimeError("warm_store: a cache writer suspended")


def _classify(answer: _HttpAnswer) -> EufySecurityError:
    """The error the library's answer handling raises for ``answer``, on a scratch cache."""
    cache = SessionCache(MemoryStore(), SYNTHETIC.email)
    api = _FakeCloudApi(FakeCloud(), _no_http, cache, SYNTHETIC.email, None)
    identity = _Identity(
        key_ident=_KEY_IDENT,
        shared_key=_REPLAY_KEY,
        auth_token=_AUTH_TOKEN,
        user_id=SYNTHETIC.account_id,
    )
    logger = logging.getLogger(EufyCloudApi.__module__)
    disabled, logger.disabled = logger.disabled, True  # no throttle warning: nothing was served
    token = _replaying.set(answer)
    try:
        _run_unsuspended(cache.async_load())
        _run_unsuspended(EufyCloudApi._call(api, "", "", None, identity))
    except EufySecurityError as error:
        return error
    finally:
        _replaying.reset(token)
        logger.disabled = disabled
    raise ValueError(f"HTTP {answer.status} {answer.body} is not a refusal")


async def _async_warm(api: EufyCloudApi, cache: SessionCache, cloud: FakeCloud) -> None:
    await cache.async_load()
    await api.async_login()
    for device in await api.async_get_devices():
        if not device.is_station:
            continue
        await api.async_get_station_owner_id(device.device_sn)
        if device.device_sn in cloud.cipher_keys or device.device_sn in cloud.rsa_cipher_keys:
            held = cloud.cipher_ids_held
            for cipher_id in [const.CIPHER_ID_P2P] if held is None else sorted(held):
                await api.async_get_cipher_keys(device.device_sn, cipher_id)
    await cache.async_save()


def warm_store(
    *,
    email: str,
    cloud: FakeCloud,
    country: str | Sequence[str] = "",
    region: str | None = None,
    scan_regions: bool = False,
) -> MemoryStore:
    """A store holding the cache document as after the first login against ``cloud``.

    That login asks every region once: ``cloud.region`` lists ``cloud.devices``, and a
    region listing none is suspended (see :class:`~..cloud.api.EufyCloudApi`).
    ``country``, ``region`` and ``scan_regions`` are the client's options of the same
    name: pass the ones the client under test gets, so its sessions match the cache.

    Written by the library's own cache writers (a password login, the device list,
    each station's owner id and cipher key), so it keeps the real layout. Nothing is
    recorded in ``cloud.calls`` or ``cloud.cipher_ids_requested``, and neither
    ``cloud.login_error`` nor ``cloud.call_errors`` is applied.
    """
    store = MemoryStore()
    scratch = replace(cloud, login_error=None, calls=[], cipher_ids_requested=[], call_errors=[])
    cache = SessionCache(store, email)
    api = scratch.make_api(
        _no_http,
        cache,
        email,
        SYNTHETIC.password,
        country=country,
        region=region,
        scan_regions=scan_regions,
    )
    _run_unsuspended(_async_warm(api, cache, scratch))
    return store


def build_eufy_security(
    *,
    email: str,
    store: Store,
    cloud: FakeCloud,
    stations: Mapping[str, FakeStation] | None = None,
    password: PasswordSource | None = SYNTHETIC.password,
    include: Mapping[str, Reach | None] | Callable[[CloudDevice], Reach | None] | None = None,
    **kwargs: Any,
) -> EufySecurity:
    """A real :class:`EufySecurity` wired to ``cloud`` and the fake ``stations``.

    Everything above the cloud's HTTP round trip and the stations' UDP port is the
    real library: cache, throttle, claims, inclusion, sessions, events. ``stations``
    maps serials to *started* fakes, reached on loopback; they must share one discovery
    port (the client searches every station on one port). ``include`` is passed on as
    the client's ``stations`` selection; other ``kwargs`` go to the client as they
    are. Push is not faked: call ``async_start(push=False)``.
    """
    fakes = dict(stations or {})
    ports = {fake.discovery_port for fake in fakes.values()}
    if 0 in ports:
        raise ValueError("start every FakeStation before building the client")
    if len(ports) > 1:
        raise ValueError("the fake stations must share one discovery port")
    hosts = dict.fromkeys(fakes, LOOPBACK) | dict(kwargs.pop("station_hosts", None) or {})
    factory: Callable[..., EufyCloudApi] = cloud.make_api
    return EufySecurity(
        _no_http,
        email,
        password,
        store=store,
        station_hosts=hosts,
        stations=include,
        _cloud_factory=factory,
        _discovery_port=ports.pop() if ports else None,
        **kwargs,
    )
