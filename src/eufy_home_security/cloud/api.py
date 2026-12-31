"""The eufy_mega cloud client: login, device list, cipher keys, owner id, push token.

One ``_call`` owns the envelope for both realms — header set, signing, body
encryption and the HTTP-200-with-a-body-``code`` check that this cloud reports
almost every failure as. Logging in is slow, rate-limited and locks the account
for 24 h after repeated failures, so the session, the per-station owner id and the
cipher keys are all cached; a login happens only on a miss, an expiry, or one
automatic retry when the server says the token has expired (or wants a re-key).
A credential rejection is never retried: every failed login counts toward the lock.
A throttling answer starts a persisted hold-off; until it ends every call (or, for a
login throttle, every login) is refused locally, and logins are capped per window.
Concurrent callers share one login (a lock with a re-check inside it), and every
change to the session is saved to the store at once.

The cloud runs one cluster per region (``eu``, ``us``). A login on either succeeds
for every account, but a cluster lists only the devices homed on it, so each region
holds its own session, every device remembers the region that listed it, and every
call about a device goes to that region.
"""

from __future__ import annotations

import asyncio
import contextlib
import copy
import json
import logging
import math
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, NamedTuple, NoReturn
from urllib.parse import urlencode, urlsplit

from .._logging import (
    Answer,
    Credential,
    Identifier,
    Payload,
    Secret,
    mask_tokens,
    redact,
    redact_serial,
    wire_logger,
)
from ..exceptions import (
    AuthenticationError,
    CipherKeyMissingError,
    CipherUnavailableError,
    CloudApiError,
    CloudError,
    CommunicationError,
    CountryRefusedError,
    EmptyResponseError,
    EufySecurityError,
    InviteCodeError,
    KeyExchangeRefusedError,
    LockKeyUnusableError,
    LoginChallengeError,
    LoginLimitedError,
    LoginRefusedError,
    LoginVerificationError,
    NoCachedSessionError,
    ProtocolError,
    RateLimitedError,
    RefreshCooldownError,
    SessionRejectedError,
    SessionReplacedError,
    StorageError,
    UnsupportedError,
    _PasswordUnsentError,
)
from ..p2p._json import parse_json
from ..storage import INSTALL_IDS_KEY, SessionCache, password_among, with_password
from . import arming, const, crypto
from ._redirects import async_request
from .arming import ArmingGroupList, ArmingGroupLog, ArmingGroupMember
from .const import DSK_REFRESH_MARGIN
from .models import (
    REGION_KEY,
    CipherRecord,
    CloudDevice,
    CloudFace,
    CloudHouse,
    CloudInvite,
    DeviceListScopes,
    FirmwareUpdate,
    LoginCaptcha,
    LoginCountry,
    MqttCertificate,
    parse_faces,
    security_device_entry,
)
from .status import (
    CloudStatus,
    CountryRefusal,
    CountryStatus,
    DeviceListSource,
    LoginNeed,
    RegionStatus,
    SessionState,
    StationRefreshStatus,
)

if TYPE_CHECKING:
    import aiohttp

    from ..install import InstallState

# A ready aiohttp session, or a factory that makes one on first use. A factory lets
# a caller (the CLI) defer importing aiohttp until a cloud call actually happens;
# Home Assistant passes its shared session directly. The ``type`` alias is lazy, so
# defining it does not evaluate the ``aiohttp`` reference.
type HttpSession = aiohttp.ClientSession | Callable[[], aiohttp.ClientSession]

_LOGGER = logging.getLogger(__name__)
_WIRE = wire_logger("cloud")

_SUCCESS: Final = int(const.CloudCode.SUCCESS)
_HTTP_429_THROTTLE: Final = const.Throttle(login_only=False, seconds=const.REQUEST_HOLD_OFF_SECONDS)
"""The hold-off an HTTP 429 answer starts (a request throttle)."""

_CHECK_TOLERATED: Final = (
    const.VERIFY_CODE_CODES | const.CAPTCHA_CODES | {const.CloudCode.DOMAIN_MISMATCH}
)
"""Account-check answer codes :meth:`EufyCloudApi._check_account` reads itself."""

_ALL_HOUSES: Final = ""
"""The ``house_id`` of the account-wide device list (the eufy app's "All Devices")."""

# Endpoints whose answer is logged as the count of this list only: their entries carry
# names, nicknames and locations (the full answer goes to the wire logger).
_SUMMARISED_LISTS: Final[Mapping[str, str]] = MappingProxyType(
    {
        const.DEVICES_PATH: "devices",
        const.HOUSES_PATH: "house_infos",
        const.HOUSE_INVITES_PATH: "house_invite_records",
        const.DEVICE_INVITES_PATH: "invites",
    }
)

# Endpoints whose answer carries a picture in this ``data`` field: logged as its length only.
_PICTURE_FIELDS: Final[Mapping[str, str]] = MappingProxyType({const.CAPTCHA_PATH: "item"})

type PasswordSource = str | Callable[[], Awaitable[str]]
"""The account password, or a coroutine function that produces it.

A callable is awaited only when a login is actually performed and no password is
cached — a cached session never needs it — so an interactive caller can prompt just
in time.
"""


@dataclass(slots=True)
class _Identity:
    """A MegaCrypto transport identity: the pair the gateway keeps its half of."""

    key_ident: str
    shared_key: str = field(repr=False)
    auth_token: str | None = field(default=None, repr=False)
    user_id: str | None = None
    """The login answer's ``user_id`` (:func:`_login_user_id`): what ``gtoken`` hashes, and
    the account's own id in commands, cipher queries and member records."""
    region: str = const.DEFAULT_REGION
    """The region whose cluster minted this identity and accepts it."""
    untried_until: float | None = None
    """Set by a login, cleared once the session is accepted
    (:meth:`EufyCloudApi._note_accepted`): epoch seconds until which a refusal of the
    session is no reason for another login."""

    @property
    def untried(self) -> bool:
        """Whether this login's session is not accepted yet and the wait for another login
        runs."""
        return _login_wait_left(self.untried_until) is not None

    def same_session(self, other: _Identity | None) -> bool:
        """Whether ``other`` is this login (a reload from the cache counts as the same)."""
        return (
            other is not None
            and other.region == self.region
            and other.key_ident == self.key_ident
            and other.auth_token == self.auth_token
        )


@dataclass(frozen=True, slots=True)
class _PendingLogin:
    """A login waiting for its e-mailed code: what the answer is sent inside, as the
    app does (docs/protocol/cloud.md § Login challenges)."""

    identity: _Identity
    """The challenge's key-exchange identity, carrying the pending token and user id."""
    client_public_key: str
    """The client public key of the challenge's password wrap."""
    secret: bytes = field(repr=False)
    """The ECDH secret the challenge's password was wrapped under."""
    ab: str
    """The ``ab`` the challenge's login sent."""
    expires_at: float
    """Epoch seconds after which the answer is a new login instead."""

    def to_cache(self) -> dict[str, Any]:
        """The ``cloud.pending_logins`` entry (credential-grade, like a cached session)."""
        return {
            "key_ident": self.identity.key_ident,
            "shared_key": self.identity.shared_key,
            "auth_token": self.identity.auth_token,
            "user_id": self.identity.user_id,
            "client_public_key": self.client_public_key,
            "secret": self.secret.hex(),
            "ab": self.ab,
            "expires_at": self.expires_at,
        }

    @classmethod
    def from_cache(cls, entry: object, region: str) -> _PendingLogin | None:
        """``entry`` as ``region``'s pending login; None when it is malformed."""
        if not isinstance(entry, Mapping):
            return None
        texts = [entry.get(key) for key in _PENDING_TEXT_FIELDS]
        expires_at = entry.get("expires_at")
        user_id = entry.get("user_id")
        if not all(isinstance(text, str) and text for text in texts) or not (
            isinstance(expires_at, (int, float)) and not isinstance(expires_at, bool)
        ):
            return None
        key_ident, shared_key, token, public_key, secret, ab = (str(text) for text in texts)
        try:
            secret_bytes = bytes.fromhex(secret)
        except ValueError:
            return None
        return cls(
            identity=_Identity(
                key_ident=key_ident,
                shared_key=shared_key,
                auth_token=token,
                user_id=user_id if isinstance(user_id, str) and user_id else None,
                region=region,
            ),
            client_public_key=public_key,
            secret=secret_bytes,
            ab=ab,
            expires_at=float(expires_at),
        )


_PENDING_TEXT_FIELDS: Final = (
    "key_ident",
    "shared_key",
    "auth_token",
    "client_public_key",
    "secret",
    "ab",
)
"""The string fields every ``cloud.pending_logins`` entry needs, in :meth:`_PendingLogin.from_cache` order."""


@dataclass(frozen=True, slots=True)
class _LoginRequest:
    """One ``passport/login`` to send (:meth:`EufyCloudApi._send_login`)."""

    identity: _Identity
    """The key-exchange identity the login is sent under."""
    wrapped: crypto.LoginPassword
    """The password wrap."""
    ab: str
    """The ``ab`` sent."""
    answer: Mapping[str, str] = field(repr=False)
    """The challenge answer fields."""


type _ScopeAnswer = tuple[int, list[Mapping[str, Any]]]
"""One login scope's raw device entries after the number they were asked for under."""

type _LoginAnswer = tuple[int, dict[str, Any], Any]
"""A login's ``(code, full response, decrypted data)`` (:meth:`EufyCloudApi._call`)."""


class _ChallengeAnswer(NamedTuple):
    """What a caller answers a login challenge with."""

    verify_code: str | None = None
    captcha_id: str | None = None
    captcha_answer: str | None = None
    login_id: str | None = None

    def __repr__(self) -> str:
        return f"_ChallengeAnswer(given={self.given})"

    @property
    def given(self) -> bool:
        return bool(self.verify_code or (self.captcha_id and self.captcha_answer))


_NO_ANSWER: Final = _ChallengeAnswer()


def _pending_token(data: object) -> tuple[str | None, str | None]:
    """The pending ``auth_token`` and user id (:func:`_login_user_id`) a verify-code
    challenge's login answer carries; ``(None, None)`` without a token."""
    token = data.get("auth_token") if isinstance(data, Mapping) else None
    if not isinstance(data, Mapping) or not isinstance(token, str) or not token:
        return None, None
    return token, _login_user_id(data)


def _login_user_id(data: Mapping[str, Any]) -> str | None:
    """The account's id in a login answer: ``user_id``, as the app takes it. The answer's
    ``ap_cloud_user_id`` can be another id, which the gateway refuses in ``gtoken``; it is
    used only when the answer has no ``user_id``."""
    user_id = data.get("user_id") or data.get("ap_cloud_user_id")
    return str(user_id) if user_id else None


class _CredentialsRejectedError(AuthenticationError):
    """A body code of :data:`~.const.AUTH_FAILURE_CODES`; ``code`` is that code."""

    def __init__(self, message: str, *, code: int) -> None:
        self.code = code
        super().__init__(message)


class _RekeyRequiredError(CloudApiError):
    """The gateway wants a new key exchange before it will serve this identity."""

    def __init__(
        self, code: int, message: str = "", *, endpoint: str = "", status: int = 200
    ) -> None:
        self.status = status
        # The ``ab`` of a login's region fallback this answer refused, else None.
        self.fallback_ab: str | None = None
        super().__init__(code, message, endpoint=endpoint)

    def refused(self) -> KeyExchangeRefusedError:
        """This answer as the public error of a re-key that did not help."""
        return KeyExchangeRefusedError(
            self.code, self.message, endpoint=self.endpoint, status=self.status
        )


class _ScopeRefusedError(CloudApiError):
    """The cloud refused an extra country's login: the scope is skipped until a rescan."""


class _SessionExpiredError(SessionRejectedError):
    """The server no longer accepts the auth token (one re-login is allowed)."""


def _no_session_error(region: str, err: CloudError) -> NoCachedSessionError:
    """The error of a call that may not log in when the cloud answers its session ended."""
    return NoCachedSessionError(
        f"the {region} cloud session is no longer accepted ({err}); not logging in"
    )


def _login_wait_left(until: object) -> float | None:
    """Seconds left until ``until``, the epoch time a session section keeps under
    :data:`_UNTRIED_KEY`; None when it is over, absent, or further ahead than this clock
    can have set it."""
    if not isinstance(until, (int, float)) or isinstance(until, bool):
        return None
    left = until - time.time()
    return left if 0 < left <= const.UNTRIED_SESSION_MAX_SECONDS else None


def _two_step(data: object) -> int:
    """``fa_info.step`` of a login answer: 26052 while two-step verification is pending."""
    info = data.get("fa_info") if isinstance(data, Mapping) else None
    step = info.get("step") if isinstance(info, Mapping) else None
    return step if isinstance(step, int) and not isinstance(step, bool) else 0


def _mapping(data: object, path: str) -> Mapping[str, Any]:
    """``data`` as a mapping, or :class:`ProtocolError` naming the endpoint."""
    if not isinstance(data, Mapping):
        raise ProtocolError(
            f"cloud response to {path} carried {type(data).__name__}, not an object"
        )
    return data


def _entries(data: object, path: str, key: str) -> list[Mapping[str, Any]]:
    """The mapping entries of ``data[key]``; none for a bare success or a null list,
    :class:`ProtocolError` when ``key`` holds something else."""
    if data is None:
        return []
    listed = _mapping(data, path).get(key)
    if listed is None:
        return []
    if not isinstance(listed, list):
        raise ProtocolError(f"cloud response to {path} has no {key} list")
    return [entry for entry in listed if isinstance(entry, Mapping)]


def _with_owner_codes(invites: list[CloudInvite]) -> list[CloudInvite]:
    """Device invitations, each without a code of its own taking the first one of another
    invitation from the same owner: the eufy app asks one code for an owner's invitations."""
    codes: dict[str, str] = {}
    for invite in invites:
        if invite.encrypted_data and invite.owner_user_id:
            codes.setdefault(invite.owner_user_id, invite.encrypted_data)
    return [
        replace(invite, encrypted_data=codes[invite.owner_user_id])
        if not invite.encrypted_data and invite.owner_user_id in codes
        else invite
        for invite in invites
    ]


@dataclass(frozen=True, slots=True)
class CipherKeys:
    """One station cipher's private keys as :meth:`CipherRecord.from_api` reads a
    ``get_ciphers`` entry, None when absent or blank: ``ecc_private_key`` (hex) unwraps
    an ECIES CONN_INIT, ``rsa_private_key`` (the cloud's ``private_key``, base64 PKCS#8)
    an RSA one."""

    ecc_private_key: str | None = field(repr=False)
    rsa_private_key: str | None = field(repr=False)


_COUNTRY_KEY: Final = "country"
"""``cloud.country``: the looked-up login country (``code``, ``source``, ``home_region``)."""
_AB_KEY: Final = "ab"
"""A cached session's ``ab``: what its login sent."""
_AB_WANTED_KEY: Final = "ab_wanted"
"""A cached session's settled ``ab``: what was asked for (differs after a refused country login)."""
_AB_OPEN_KEY: Final = "ab_open"
"""True while the login that asked for ``ab_wanted`` was refused otherwise than with a plain
body code (an unanswered challenge, HTTP 401): the library does not ask again by itself, and
a login a caller asks for sends it."""
_ENDED_KEY: Final = "ended"
"""A cached session section's record of why its session was dropped (a :class:`SessionState`)."""
_UNTRIED_KEY: Final = "untried_until"
"""A cached session's :attr:`_Identity.untried_until`; absent once the session is accepted.
Without a session: until when the library sends no login of its own after a refused one."""
_LOGIN_WAIT_KEY: Final = "login_wait"
"""The length in seconds of the wait :data:`_UNTRIED_KEY` ends: the next one is twice as
long, until a session is accepted or a caller asks for a login."""
_CODE_LOGIN_KEY: Final = "code_login"
"""True while the cloud has answered no whole device list on a session whose login needed an
e-mailed code (:meth:`EufyCloudApi._note_accepted`): the library does not replace it by a
login of its own, which would only have another code e-mailed. Absent otherwise."""
_NICK_NAME_KEY: Final = "nick_name"
"""The account nickname from a login answer or the profile, kept in the session section
it came with."""
_INSTALL_ID_KEY: Final = "install_id"
"""The install id a renamed scope's session was made with
(:meth:`EufyCloudApi._rename_scopes`), sent by its later logins too; absent for a scope that
was never renamed."""
_EXTRA_HOMES_KEY: Final = "extra_countries"
"""``cloud.extra_countries``: the home region of each country looked up as an extra or a
changed login country."""
_LISTED_KEY: Final = "listed"
"""``cloud.listed``: each scope's last device-list record (``devices``, ``at``)."""

_REFUSED_KEY: Final = "refused"
"""``cloud.refused``: per extra scope whose login the cloud refused, the body ``code``,
when (``at``) and the extra countries given then (``countries``). A country not in use yet
(:meth:`EufyCloudApi._countries_waiting`) also has its ``reason``, a :class:`CountryRefusal`,
and, when the library asks again by itself, from when on (``until``)."""
_REASON_KEY: Final = "reason"
_REFUSED_PASSWORDS_KEY: Final = "refused_passwords"
"""``cloud.refused_passwords``: per ``<region>:<country>`` of a waiting country, the slow salted
hashes (:func:`~..storage.with_password`) of the passwords eufy refused there."""

_CHALLENGES_KEY: Final = "challenges"
"""``cloud.challenges``: each scope with an unanswered login challenge, and the
``login_id`` its login answer carried (empty: none is declared)."""

_PENDING_KEY: Final = "pending_logins"
"""``cloud.pending_logins``: per scope, the :class:`_PendingLogin` a verify-code answer
is sent inside (:meth:`_PendingLogin.to_cache`), or the key identity a captcha answer is
sent under (``kind`` :data:`_CAPTCHA_KIND`, :meth:`EufyCloudApi._keep_captcha`)."""

_CAPTCHA_KIND: Final = "captcha"
"""The ``kind`` of a ``cloud.pending_logins`` entry that keeps a captcha challenge's key
identity; an entry without one is a verify-code :class:`_PendingLogin`."""

_SCOPED_KEYS: Final = (
    "sessions",
    _LISTED_KEY,
    "mqtt",
    _REFUSED_KEY,
    _CHALLENGES_KEY,
    _PENDING_KEY,
)
"""The sections of ``cloud`` kept by login scope that follow a scope's new name."""

_LOOKUP_TRANSIENT: Final = (CommunicationError, RateLimitedError)
"""Failures of a country lookup that leave the answer open: asked again later."""

_LOGIN_UNANSWERED: Final = (RateLimitedError, CommunicationError, KeyExchangeRefusedError)
"""Failures of an unattended login that say nothing about its country: asked again later."""

_QUESTIONS: Final = frozenset({CountryRefusal.VERIFY_CODE, CountryRefusal.CAPTCHA})
"""The refusals a login with someone to answer it can lift."""


def _country_code(value: object) -> str | None:
    """``value`` as an upper-case ISO 3166 alpha-2 code; None for anything else."""
    if not isinstance(value, str):
        return None
    code = value.strip().upper()
    return code if len(code) == 2 and code.isascii() and code.isalpha() else None


def _country_codes(option: str | Sequence[str]) -> tuple[str, ...]:
    """The ``country`` option as codes, first kept, repeats dropped; ``ValueError`` for
    anything that is not an ISO 3166 alpha-2 code."""
    values = [option] if isinstance(option, str) else list(option)
    codes: list[str] = []
    for value in values:
        if not value.strip():
            continue
        code = _country_code(value)
        if code is None:
            raise ValueError(f"country {value!r} is not a two-letter ISO 3166 code")
        if code not in codes:
            codes.append(code)
    return tuple(codes)


def _ab_code(data: object) -> str | None:
    """The ``ab_code`` of a passport answer, None when it carries none."""
    code = data.get("ab_code") if isinstance(data, Mapping) else None
    return code if isinstance(code, str) and code else None


def _renamed[T](entries: Mapping[str, T], names: Mapping[str, str]) -> dict[str, T]:
    """``entries`` by scope with each scope of ``names`` under its new name; an entry a new
    name had before is dropped."""
    gone = {*names, *names.values()}
    return {scope: entry for scope, entry in entries.items() if scope not in gone} | {
        new: entries[old] for old, new in names.items() if old in entries
    }


def _cached_country(cache: SessionCache) -> LoginCountry | None:
    """The login country cached by an earlier lookup, None when none is (or it is malformed)."""
    entry = cache.section("cloud").get(_COUNTRY_KEY) if cache.loaded else None
    if not isinstance(entry, dict):
        return None
    code, source, home = (
        _country_code(entry.get("code")),
        entry.get("source"),
        entry.get("home_region"),
    )
    if code is None or source not in {const.COUNTRY_SOURCE_OPTION, const.COUNTRY_SOURCE_IP}:
        return None
    return LoginCountry(
        code=code, source=str(source), home_region=home if home in const.REGIONS else None
    )


def _cached_extra_homes(cache: SessionCache) -> dict[str, str]:
    """The home region an earlier lookup found for each extra country."""
    entry = cache.section("cloud").get(_EXTRA_HOMES_KEY) if cache.loaded else None
    if not isinstance(entry, dict):
        return {}
    return {
        code: home
        for code, home in entry.items()
        if _country_code(code) == code and home in const.REGIONS
    }


class EufyCloudApi:
    """Async client for the eufy_mega ("eufy_security") cloud.

    The injected ``session`` and ``cache`` are never created here. Call
    :meth:`async_login` before anything else (it reuses cached sessions).

    Logins follow the app: one login per country, on that country's home cluster.
    A login lists only the devices its cluster holds for its ``ab`` country, so the
    countries decide what the account sees. The login country (:attr:`login_country`)
    is the first of ``country``, else the one in use, else the host's IP country; its home region
    (``estimate_domain``) is the login scope named by the region alone. Each further
    code of ``country`` is an extra country with its own session on its home region,
    the login scope ``<region>:<country>`` (:func:`~.const.scope`). A login sends its
    country as ``ab`` and every request carries it as the ``country`` header;
    ``timezone`` is the ``timezone`` header. While no country is known, every region
    is a scope, logged in with the region as ``ab`` and the header
    :data:`~.const.DEFAULT_COUNTRY`.

    ``region`` pins the login country's scope to that region and leaves out the extra
    countries homed elsewhere. A scope whose device lists are empty is *suspended*: no
    later fetch or login asks it again until a rescan (``rescan_regions=True``), or,
    with ``scan_regions``, every fetch asks every scope. Scopes stand where regions do
    everywhere (listings, suspension, sessions, :attr:`CloudDevice.region`); the login
    budget and login hold-offs count per cluster.

    Countries that change on a cache with a device list take over once eufy serves each new
    one (:meth:`_change_countries`): the stored sessions are renamed to their new scopes.
    """

    def __init__(
        self,
        session: HttpSession,
        cache: SessionCache,
        email: str,
        password: PasswordSource | None,
        *,
        country: str | Sequence[str] = "",
        timezone: str = "",
        region: str | None = None,
        scan_regions: bool = False,
        install: InstallState | None = None,
    ) -> None:
        """``install`` shares a request hold-off with the other accounts of the process.

        ``country`` is an ISO 3166 alpha-2 code (any case), or a sequence of them: the
        first is the login country, each further one an extra country with its own
        session on its home region (see the class docstring); anything else raises
        ``ValueError``. ``timezone`` an IANA zone name. ``region`` not in
        :data:`~.const.REGIONS`: ``ValueError``.
        """
        self._session = session
        self._cache = cache
        self._install = install
        self._email = email.strip()
        self._password = password
        cache.given_password = password
        self.by_user = False  # a person asks for the login: a password eufy refused is sent again
        codes = _country_codes(country)
        self._country_option = codes[0] if codes else None
        self._extra_countries: tuple[str, ...] = codes[1:]
        cache.countries_asked = ",".join((region or "", *codes[:1], *sorted(codes[1:])))
        self._extras_answered: set[str] = set()
        """The extra countries whose lookup eufy answered without a cluster in this process."""
        self._timezone = timezone or const.DEFAULT_TIMEZONE
        self.device_list_source: DeviceListSource | None = None
        """How the last device list was obtained (:data:`~.status.DeviceListSource`);
        None before the first."""
        self.device_list_order = 0
        """The number the last device list was stored under, read like
        :attr:`device_list_source`: a higher one is a newer list, 0 one of an earlier run. A
        list stored later never holds an older answer of a scope."""
        self.device_list_scopes: DeviceListScopes | None = None
        """The login scopes of the last device list fetched in this process, read like
        :attr:`device_list_source`; None before the first."""
        self._lists_stored = 0
        self._lists_asked = 0
        self._answers: dict[str, _ScopeAnswer] = {}
        """The device entries each login scope answered in this process, asked for last."""
        self._scopes_dropped_logged: set[str] = set()
        self._login_country: LoginCountry | None = None
        self._country_resolved = False
        """Whether a lookup of the login country answered in this process."""
        self._country_asked: LoginCountry | None = None
        """The login country looked up while another one stays in use; its ``home_region`` is
        None when eufy names no cluster for it."""
        self._tried: dict[str, _ScopeAnswer] = {}
        """The device entries of each waiting country's scope that eufy served."""
        self._refused_here: set[str] = set()
        """The scopes of waiting countries refused since the last rescan of this client."""
        self._asked_again: set[str] = set()
        """The scopes of :meth:`refused_regions` a rescan of this client asks again: they are
        in use as before, not waiting."""
        self._country_error: EufySecurityError | None = None
        """The last login country lookup's failure while it did not answer."""
        self._profile_answered = False
        """Whether a profile request (:meth:`async_get_nick_name`) was answered in this
        process, with or without a nickname, or refused by the cloud."""
        self._region_override = None if region is None else const.check_region(region)
        self._scan_regions = scan_regions
        self._identities: dict[str, _Identity] = {}
        """The live session identity per region."""
        self._challenge_region: str | None = None
        """The scope whose login raised this instance's last unanswered challenge."""
        self._trying: tuple[str, ...] = ()
        """The scopes a running :meth:`async_try_countries` tries, those in use included."""
        self._trial_asks: str | None = None
        """The scope whose question the last :meth:`async_try_countries` raised, until another
        login raises one."""
        self._login_lock = asyncio.Lock()
        self._dsk_fetches: dict[str, asyncio.Future[str]] = {}
        """The DSK fetch in flight per station (see :meth:`async_get_dsk_key`)."""
        self._lock_keys: dict[tuple[str, int], bytes] = {}
        """Lock public keys fetched, by (lock serial, key type)."""
        self._cipher_unavailable: dict[tuple[str, int], tuple[float, str | None, str]] = {}
        """(monotonic time, owner id source, owner id) of the last ``get_ciphers`` answer
        without a key per (station, cipher id), for the back-off. The source is None when
        the answer held records without a key, not none at all."""

    # ── public properties ────────────────────────────────────────────────────

    @property
    def user_id(self) -> str | None:
        """This account's own cloud user id (the login answer's ``user_id``), once logged in;
        of a removed country in use (:meth:`_removed_scopes`) also without a live session."""
        held = next((i.user_id for i in self._identities.values() if i.user_id), None)
        if held is None:
            for scope in self._removed_scopes():
                kept = self._cache.cloud_sessions().get(scope, {}).get("user_id")
                if isinstance(kept, str) and kept:
                    return kept
        return held

    @property
    def user_name(self) -> str:
        """What the app sends as ``user_name``: the e-mail's local part."""
        return self._email.split("@", 1)[0] if "@" in self._email else self._email

    @property
    def nick_name(self) -> str | None:
        """The account's nickname (``nick_name`` of a login answer or of the profile,
        kept with the cached session); None until one of them gave it."""
        for cloud in self._cache.cloud_sessions().values():
            nick = cloud.get(_NICK_NAME_KEY)
            if isinstance(nick, str) and nick.strip():
                return nick
        return None

    @property
    def display_name(self) -> str:
        """The account's name as the app sends it (an arming-group activation's
        ``user_name``, a lock command's sender): :attr:`nick_name`, else
        :attr:`user_name`. No request."""
        return self.nick_name or self.user_name

    @property
    def activation_user_name(self) -> str:
        """The name an arming-group activation is recorded under: :attr:`display_name`.
        No request: see :meth:`async_activation_user_name`."""
        return self.display_name

    async def async_get_nick_name(self, region: str, *, login: bool = True) -> str | None:
        """The account's nickname from its profile (``get_profile``, read-only) on
        ``region``'s session; None when the profile names none. A nickname is kept with
        that cached session, where :attr:`nick_name` reads it. ``login``: see
        :meth:`_with_session`."""
        data = await self._authenticated_call(
            self._host("passport", region),
            const.PROFILE_PATH,
            {},
            region=region,
            expect_data=False,
            login=login,
        )
        nick = data.get(_NICK_NAME_KEY) if isinstance(data, Mapping) else None
        if not (isinstance(nick, str) and nick.strip()):
            return None
        cloud = self._cache.cloud_session(region)
        if cloud.get(_NICK_NAME_KEY) != nick:
            cloud[_NICK_NAME_KEY] = nick
            await self._cache.async_save()
        return nick

    async def async_activation_user_name(self, region: str) -> str:
        """:attr:`activation_user_name`, reading the profile first
        (:meth:`async_get_nick_name` on ``region``'s session) while no nickname is
        cached and no profile request was answered in this process: at most one
        request per process, none once a login or the profile gave the nickname.

        A profile the cloud refuses or answers malformed is not asked again; one the
        network fails is asked on the next call. Either way :attr:`user_name` is
        used. Session errors (login, hold-off) propagate.
        """
        if self.nick_name is None and not self._profile_answered:
            try:
                await self.async_get_nick_name(region)
            except (CloudApiError, ProtocolError) as err:
                self._profile_answered = True
                _LOGGER.info("account profile refused (%s); no nickname", err)
            except CommunicationError as err:
                _LOGGER.info("account profile not read (%s); asked again next time", err)
            else:
                self._profile_answered = True
        return self.activation_user_name

    def _http(self) -> aiohttp.ClientSession:
        """The aiohttp session, resolving and memoising a factory on first use."""
        session = self._session
        if callable(session):
            session = self._session = session()
        return session

    # ── regions ──────────────────────────────────────────────────────────────

    @property
    def region(self) -> str:
        """The account's first region: the override, else the first region holding
        cached devices, else the login country's home region, else
        :data:`~.const.DEFAULT_REGION`. A forced login and a reauthentication go there."""
        if self._region_override:
            return self._region_override
        held = [r for r in self.regions_with_devices() if const.scope_country(r) is None]
        if held:
            return held[0]
        home = self._home_region()
        return home or const.DEFAULT_REGION

    def _home_region(self) -> str | None:
        """The home region of :attr:`login_country`."""
        country = self.login_country
        return country.home_region if country is not None else None

    def _login_order(self, regions: Sequence[str]) -> list[str]:
        """``regions`` with :attr:`region` first, as the app logs in to the home cluster."""
        first = self.region
        return sorted(regions, key=lambda r: r != first)

    def _listings(self) -> dict[str, dict[str, Any]]:
        """Each listed scope's last device-list record (``devices``, ``at``)."""
        scopes = self.login_scopes()
        return {r: v for r, v in self._cloud_entries(_LISTED_KEY).items() if r in scopes}

    def _cloud_entries(self, key: str) -> dict[str, dict[str, Any]]:
        """The well-formed entries by login scope of ``cloud.<key>``."""
        entries = self._cache.section("cloud").get(key)
        if not isinstance(entries, dict):
            return {}
        return {scope: e for scope, e in entries.items() if isinstance(e, dict)}

    def _extra_scopes(self) -> list[str]:
        """The login scope of each extra country in use (:meth:`_extras_in_use`) whose home
        region is known, in the order given; with a ``region`` override only those on that
        region."""
        scopes = (self._own_scope(code) for code in self._extras_in_use())
        return [scope for scope in scopes if scope is not None]

    def login_scopes(self) -> list[str]:
        """Every login scope: the login country's home region (the override instead;
        every region while no country is known), then the extra countries'."""
        if self._region_override:
            regions = [self._region_override]
        else:
            home = self._home_region()
            regions = [home] if home else list(const.REGIONS)
        return regions + self._extra_scopes()

    def regions_with_devices(self) -> list[str]:
        """The scopes whose last device list held devices, regions first."""
        listings = self._listings()
        return [r for r in self.login_scopes() if _count(listings.get(r, {}).get("devices"))]

    def suspended_regions(self) -> list[str]:
        """The scopes whose last device list was empty: asked again only on a rescan."""
        listings = self._listings()
        return [
            r
            for r in self.login_scopes()
            if r in listings and not _count(listings[r].get("devices"))
        ]

    def regions_to_list(self, *, rescan: bool = False) -> list[str]:
        """The scopes the next device-list fetch asks: every scope on a ``rescan``; else
        every scope whose login was not refused (:meth:`refused_regions`) and, without
        ``scan_regions``, not suspended. A ``region`` override leaves out the other
        region and the extra countries homed there. A waiting country in use as an extra one
        is asked only on a session eufy accepted: :meth:`_change_countries` logs in to it. One
        of :meth:`_removed_scopes` is asked only on a usable session."""
        waiting, removed = self._waiting_scopes(), self._removed_scopes()
        scopes = [
            r
            for r in self.login_scopes()
            if (r not in waiting or self._accepted_session_cached(r))
            and (r not in removed or self._usable_session_cached(r))
        ]
        if rescan:
            return scopes
        skipped = set(self.refused_regions())
        if not self._scan_regions:
            skipped.update(self.suspended_regions())
        return [r for r in scopes if r not in skipped]

    def refused_regions(self) -> list[str]:
        """The extra countries' scopes whose login the cloud refused with a plain body
        code: no login and no device list asks them again until a rescan or a change of
        the extra countries."""
        refused = self._cache.section("cloud").get(_REFUSED_KEY)
        if not isinstance(refused, dict):
            return []
        countries = sorted(self._extra_countries)
        return [
            r
            for r in self._extra_scopes()
            if isinstance(record := refused.get(r), dict)
            and record.get("countries") == countries
            and _REASON_KEY not in record
        ]

    def _sets_scope_aside(self, region: str, err: CloudApiError) -> bool:
        """Whether ``err``, a login's refusal, is recorded as extra scope ``region``'s: a
        plain body code, unless the scope still holds a session the cloud accepted."""
        return (
            type(err) is CloudApiError
            and const.scope_country(region) is not None
            and region not in self._waiting_scopes()
            and not (
                self._usable_session_cached(region)
                and _UNTRIED_KEY not in self._cache.cloud_session(region)
            )
        )

    async def _refuse_scope(self, region: str, err: CloudApiError) -> NoReturn:
        """Record the refusal of extra scope ``region``'s login, warn, and raise it."""
        self._cache.section("cloud").setdefault(_REFUSED_KEY, {})[region] = {
            "code": err.code,
            "at": time.time(),
            "countries": sorted(self._extra_countries),
        }
        await self._cache.async_save()
        _LOGGER.warning(
            "the cloud refused the %s login (%s); %s is skipped until a rescan",
            region,
            err,
            region,
        )
        raise _ScopeRefusedError(err.code, err.message, endpoint=err.endpoint) from err

    def device_region(self, device_sn: str) -> str:
        """The scope serving ``device_sn``: the one that listed it, else :attr:`region`."""
        scopes = self.login_scopes()
        for entry in self._cache.cached_devices() or ():
            if entry.get("device_sn") == device_sn and entry.get(REGION_KEY) in scopes:
                return str(entry[REGION_KEY])
        return self.region

    def _regions_in_service(self) -> list[str]:
        """The scopes whose devices this account serves: :attr:`region` before any
        listing, none once every scope is suspended; with a ``region`` override always
        that region."""
        if self._region_override:
            served = self.regions_with_devices()
            return [self._region_override, *(s for s in served if s != self._region_override)]
        if not self._listings():
            return [self.region]
        refused = self.refused_regions()
        return [r for r in self.regions_with_devices() if r not in refused]

    def regions_with_session(self) -> list[str]:
        """The scopes a call can reach without a login: a session held or cached and
        not expiring within the margin, regions first."""
        regions = []
        for region in self.login_scopes():
            held = self._identities.get(region)
            cached = self._cached_session(region)
            if (held is not None and held.auth_token) or (
                cached is not None and self._session_usable(cached[3])
            ):
                regions.append(region)
        return regions

    def _session_mega_domain(self, region: str) -> str | None:
        """The ``mega_domain`` of scope ``region``'s session when it names that scope's
        cluster, else None."""
        domain = self._cache.cloud_sessions().get(region, {}).get("mega_domain")
        cluster = const.scope_region(region)
        if isinstance(domain, str) and const.region_from_mega_domain(domain) == cluster:
            return domain
        return None

    def _host(self, service: str, region: str) -> str:
        """``service``'s host on the cluster of scope ``region``, from the session's
        ``mega_domain`` when that names the same cluster."""
        domain = self._session_mega_domain(region)
        return const.cluster_host(service, const.scope_region(region), domain)

    # ── login ──────────────────────────────────────────────────────────────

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
        """Establish a session in every region the next device list asks, reusing cached ones.

        ``force`` logs in to :attr:`region` even with a cached session; the other
        regions log in only without a usable cached session, home region first. A cached
        session made with another ``ab`` than the login country's logs in again once
        (:meth:`_remake_for_country`). Changed countries are tried beside those in use,
        which stay in use until eufy serves every new one; what stopped one is reported
        (:attr:`~.status.CloudStatus.countries_waiting`), not raised. ``force`` without
        ``scope`` goes to a changed login country that eufy has not refused, a question
        it asked apart, or, while the session-replaced latch is set, to :attr:`region`.

        ``scope`` (one of :meth:`login_scopes` or a waiting country's, as
        :attr:`SessionRejectedError.scope` names it) limits the call to that login scope: the
        login, an answer included, goes there and no other scope is logged in to; without ``force``
        or an answer only when it has no usable cached session. A ``scope`` that is none of the
        account's raises :class:`NoCachedSessionError` with no login sent, and one in
        :meth:`refused_regions` its recorded :class:`CloudApiError`. A challenge it raises is
        answered with the same ``scope``.

        Raises :class:`LoginChallengeError` when the account needs an e-mailed code
        or a captcha — re-call with the answer (``login_id`` is sent only when given);
        a code answer goes inside the scope's pending login while one is kept
        (:class:`LoginVerificationError` when the cloud refuses it), a captcha answer
        under the key identity its picture was fetched under (:meth:`async_new_captcha`
        fetches another picture without a login); the
        answer goes to the scope that asked (the challenge's ``region``, kept in the
        cache, so a new instance answers there too) and the other scopes follow, each
        of which may ask in turn —
        :class:`AuthenticationError` on bad credentials, :class:`LoginRefusedError` when
        the cloud answers the login as a session it does not accept,
        :class:`RateLimitedError` when throttled or locked,
        :class:`KeyExchangeRefusedError` when the gateway refuses a login's key identity
        again after one new key exchange (a captcha answer included), and
        :class:`SessionReplacedError` after another client took the session over
        (only ``force`` logs in again then, and the latch is released only once that
        login succeeds).
        """
        answering = bool(verify_code or (captcha_id and captcha_answer))
        async with self._login_turn(by_user=force or answering):
            self._take_over_or_raise_if_replaced(force)
            if self._login_possible() and (
                self._password_at_hand(prompt=False)
                or not self._all_sessions_cached()
                or None in self._countries_waiting().values()
            ):
                # The scopes follow the countries: look them up (no login) first.
                await self._resolve_login_country(retry=True)
                await self._resolve_extra_countries()
            target = self._target_scope(scope, login_id, answering=answering)
            first: str | None = None
            if answering or force:
                first = target
                if answering:
                    _LOGGER.debug(
                        "answering the %s login challenge (login_id %s, verify_code %s, "
                        "captcha %s=%s)",
                        first,
                        Credential(login_id),
                        Credential(verify_code),
                        Credential(captcha_id),
                        Credential(captcha_answer),
                    )
                self._reset_login_wait(first)
                try:
                    await self._do_login(
                        first,
                        verify_code=verify_code,
                        captcha_id=captcha_id,
                        captcha_answer=captcha_answer,
                        login_id=login_id,
                    )
                except EufySecurityError as err:
                    await self._note_country_refusal(first, err)
                    raise
                await self._release_after_take_over(force)
            waiting = self._waiting_scopes()
            changed = self._login_country_changed()
        if scope in waiting or first in waiting or (scope is None and changed):
            await self._change_countries(first=first, only=scope)
            if scope in waiting:
                return
        async with self._login_lock:
            pending: list[str] = []
            removed = self._removed_scopes() if scope is None else []
            for region in self.regions_to_list() if scope is None else [scope]:
                if region == first or region in removed:
                    continue
                if self._load_cached_session(region):
                    await self._remake_for_country(region)
                    continue
                pending.append(region)
            for region in self._login_order(pending):
                try:
                    await self._do_login(
                        region,
                        verify_code=None,
                        captcha_id=None,
                        captcha_answer=None,
                        asked=scope is not None,
                    )
                except _ScopeRefusedError:
                    if scope is not None:
                        raise
                    continue  # skipped until a rescan; the other scopes carry on
        if scope is None and not changed and first not in waiting:
            # An added country is tried once those in use had their share of the login budget.
            await self._change_countries()

    @contextlib.asynccontextmanager
    async def _login_turn(self, *, by_user: bool) -> AsyncIterator[None]:
        """Hold ``_login_lock``, with :attr:`by_user` set for a login a person asks for."""
        async with self._login_lock:
            before, self.by_user = self.by_user, self.by_user or by_user
            try:
                yield
            finally:
                self.by_user = before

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
        """One real login to :attr:`region` with ``password``, whatever the cache holds.

        The login country is looked up first when not known, so :attr:`region` is its
        home region. A challenge answer goes to the region that asked. With ``scope`` the
        login and its answers go to that login scope instead, as in :meth:`async_login`;
        the sessions of the other scopes stay as they are. Success replaces that
        region's session and the cached password, and releases every
        station's key-refresh latch. A rejection raises :class:`AuthenticationError`:
        the new password is not cached and the cached one is left as it was. What a waiting
        country refuses is recorded as by :meth:`async_login`, so the next call without
        ``scope`` goes to the login country in use; not a refused password while another one
        is cached. With none cached a removed login country in use that refuses too passes the
        turn back. Hold-offs and the login budget apply as in :meth:`async_login`, and so do
        login challenges (re-call with the answer). With the
        session-replaced latch set, :class:`SessionReplacedError` is raised unless
        ``take_over`` (which clears it once the login succeeds, as
        ``async_login(force=True)`` does; a failed take-over leaves it set).
        """
        if not password:
            raise AuthenticationError("no password given to reauthenticate with")
        answering = bool(verify_code or (captcha_id and captcha_answer))
        async with self._login_lock:
            self._take_over_or_raise_if_replaced(take_over)
            if self._login_allowed():
                # The region follows the country: look it up (no login) first.
                await self._resolve_login_country(retry=True)
                await self._resolve_extra_countries()
            region = self._target_scope(scope, login_id, answering=answering)
            self._reset_login_wait(region)
            try:
                await self._do_login(
                    region,
                    verify_code=verify_code,
                    captcha_id=captcha_id,
                    captcha_answer=captcha_answer,
                    login_id=login_id,
                    password=password,
                )
            except EufySecurityError as err:
                other = self._cache.password not in (None, password)
                if not (other and isinstance(err, _CredentialsRejectedError)):
                    await self._note_country_refusal(region, err)
                await self._pass_turn(region, err)
                raise
            if isinstance(self._password, str):
                self._password = password  # a given password must not outlive the change
            self._reset_key_refresh(None)
            self._release_replaced(take_over)
            await self._cache.async_save()
            waited = region in self._waiting_scopes()
        if waited:
            await self._change_countries(first=region, only=region)

    async def _pass_turn(self, region: str, err: EufySecurityError) -> None:
        """After ``region``, a removed login country, refused a login with ``err`` while no
        password is stored: the next one without a scope goes to the changed login country."""
        in_use = self._country_in_use()
        if in_use is None or isinstance(err, (LoginChallengeError, *_LOGIN_UNANSWERED)):
            return
        changed = self._countries_waiting().get(self._asked_code(in_use))
        if changed and region in self._removed_scopes() and self._refused_in_turn(changed):
            del self._cache.section("cloud")[_REFUSED_KEY][changed]
            await self._cache.async_save()

    # ── trying countries ─────────────────────────────────────────────────────

    async def async_try_countries(
        self,
        countries: str | Sequence[str] | None,
        *,
        verify_code: str | None = None,
        captcha_id: str | None = None,
        captcha_answer: str | None = None,
        login_id: str | None = None,
        login: bool = True,
    ) -> tuple[tuple[str, ...], dict[str, CloudDevice]]:
        """The codes of ``countries`` (none: the login country in use alone) and every device
        eufy lists for them, by serial; what is in use stays as it is. See
        :meth:`~.client.EufySecurity.async_try_countries`; one call at a time.

        Each country is asked for its whole device list on its stored session, else on that of
        one login in a scope of its own (:meth:`_try_country`; none without ``login``). While
        it runs no waiting country is put in use, so no scope changes its name."""
        self._raise_if_replaced()
        asked = _country_codes(countries or ())
        async with self._login_lock:
            in_use = self._country_in_use()
            await self._resolve_extra_countries(
                [c for c in asked if in_use is not None and c != in_use.code]
            )
        codes, scopes = self._trial_scopes(asked)
        answer = _ChallengeAnswer(verify_code, captcha_id, captcha_answer, login_id)
        self._trying, self._trial_asks = tuple(scopes), None
        try:
            missing = [s for s in scopes if not self._usable_session_cached(s)]
            if missing and not login:
                raise NoCachedSessionError(f"no usable {missing[0]} cloud session; not logging in")
            asking = next((s for s in missing if self._question_kept(s)), None)
            if answer.given:
                noted = self._cache.section("cloud").get(_CHALLENGES_KEY) or {}
                asking = asking or next((s for s in missing if s in noted), None)
            elif asking is not None:
                await self._raise_kept_question(asking)
            if asking is None:
                for scope in missing:
                    self._raise_if_too_few_logins(scope, missing)
            devices: dict[str, CloudDevice] = {}
            for (scope, name), code in zip(scopes.items(), codes, strict=True):
                self._raise_if_replaced()
                given = answer if scope == asking else _NO_ANSWER
                for entry in await self._trial_entries(scope, code, given, login=login):
                    device = CloudDevice.from_api({**entry, REGION_KEY: name})
                    if device.device_sn:
                        devices.setdefault(device.device_sn, device)
            return codes, devices
        finally:
            self._trying = ()

    def _trial_scopes(self, asked: tuple[str, ...]) -> tuple[tuple[str, ...], dict[str, str]]:
        """The codes to try (none ``asked``: the login country in use), and the scope each is
        tried in with the name it has once they are in use. A country without a home region on
        this account raises, before any login."""
        in_use = self._country_in_use()
        if in_use is None:
            raise NoCachedSessionError("no device list of a login country; no country tried")
        codes = asked or (in_use.code,)
        homes = {**_cached_extra_homes(self._cache), in_use.code: in_use.home_region}
        pinned = self._region_override
        scopes: dict[str, str] = {}
        for code in codes:
            home = homes.get(code)
            if home is None and code not in self._extras_answered:
                self._raise_if_held_off(login=False)
                raise CommunicationError(f"eufy did not say which cluster serves country {code}")
            if home is None or (scopes and pinned not in (None, home)):
                raise CountryRefusedError(
                    f"no cluster to log in to for country {code}",
                    country=code,
                    reason=CountryRefusal.NO_CLUSTER,
                )
            region = pinned or home
            scope = self.login_scopes()[0] if code == in_use.code else const.scope(region, code)
            scopes[scope] = const.scope(region, code) if scopes else region
        return codes, scopes

    def _question_kept(self, scope: str) -> bool:
        """Whether an answer to ``scope``'s last question still goes inside its login."""
        return self._pending_login(scope) is not None or self._kept_captcha(scope) is not None

    async def _raise_kept_question(self, scope: str) -> NoReturn:
        """Ask ``scope``'s open question again without a login: no other code is e-mailed, a
        captcha gets a new picture."""
        self._trial_asks = scope
        noted = self._cache.section("cloud").get(_CHALLENGES_KEY) or {}
        login_id = str(noted.get(scope) or "")
        captcha = await self.async_new_captcha(login_id=login_id, scope=scope)
        raise LoginChallengeError(
            "captcha",
            login_id=login_id,
            captcha_id=captcha.captcha_id,
            captcha_image=captcha.captcha_image,
            region=scope,
        )

    def _raise_if_too_few_logins(self, scope: str, tried: Sequence[str]) -> None:
        """Refuse a login of a try to ``scope`` while a hold-off runs, or unless the budget of
        its cluster has one for each of ``tried`` there, one for the answer to a question and
        one for each lapsed scope in use that is not tried, a removed country's left out (at
        most the whole budget)."""
        self._raise_if_held_off(login=True, region=scope)
        cluster, window = const.scope_region(scope), const.LOGIN_BUDGET_WINDOW_SECONDS
        lapsed = [
            s
            for s in self.regions_to_list()
            if s not in self._trying and not self._usable_session_cached(s)
        ]
        logins = sum(const.scope_region(s) == cluster for s in (*tried, *lapsed))
        needed = min(logins + 1, const.LOGIN_BUDGET)
        recent = self._cache.recent_logins(window, cluster)
        if len(recent) + needed <= const.LOGIN_BUDGET:
            return
        left = max(recent[needed - const.LOGIN_BUDGET - 1] + window - time.time(), 0.0)
        raise LoginLimitedError(
            f"trying the countries can take {needed} logins on the {cluster} cluster, which has "
            f"{max(const.LOGIN_BUDGET - len(recent), 0)} left; enough in {left:.0f}s",
            retry_after=left,
            scope=scope,
            origin="budget",
        )

    async def _trial_entries(
        self, scope: str, code: str, answer: _ChallengeAnswer, *, login: bool
    ) -> list[Mapping[str, Any]]:
        """Every raw device entry of country ``code``, tried in ``scope``. A refusal raises
        :class:`CountryRefusedError` and leaves the scope's stored session and refusal as they
        were; of a scope in use the session eufy ended or refused is not put back when a wait
        for the next login goes with it."""
        cloud = self._cache.section("cloud")
        before = {
            key: copy.deepcopy(self._cloud_entries(key).get(scope))
            for key in ("sessions", _REFUSED_KEY)
        }
        try:
            served = await self._try_country(scope, (EufySecurityError,), answer, login=login)
            if served is None:
                raise SessionRejectedError(f"eufy ended two sessions of {scope}", scope=scope)
            if self._cloud_entries(_REFUSED_KEY).get(scope) is not None:
                del cloud[_REFUSED_KEY][scope]  # served: a start with the country asks it
                await self._cache.async_save()
            return served[1]
        except EufySecurityError as err:
            reason = self._trial_refusal(scope, err)
            if reason is None:
                raise
            if reason is CountryRefusal.LOGIN or scope not in self._listings():
                if scope in self.login_scopes() and isinstance(err, SessionRejectedError):
                    del before["sessions"]
                for key, entry in before.items():
                    entries = {s: e for s, e in self._cloud_entries(key).items() if s != scope}
                    if entry is not None:
                        entries[scope] = entry
                    cloud[key] = entries
                    if not entries:
                        del cloud[key]
                await self._cache.async_save()
            raise CountryRefusedError(
                f"eufy refused country {code} ({reason}): {err}",
                country=code,
                reason=reason,
                code=getattr(err, "code", 0),
            ) from err

    def _trial_refusal(self, scope: str, err: EufySecurityError) -> CountryRefusal | None:
        """Why eufy refuses the country tried in ``scope``; None when ``err`` is a question, a
        refused answer or no answer of eufy about it."""
        if isinstance(err, SessionRejectedError):
            refused_login = isinstance(err, LoginRefusedError)
            return CountryRefusal.LOGIN if refused_login else CountryRefusal.SESSION
        if isinstance(err, _CredentialsRejectedError):
            return CountryRefusal.PASSWORD
        said_nothing = (
            StorageError,
            NoCachedSessionError,
            LoginChallengeError,
            LoginVerificationError,
            _PasswordUnsentError,
            *_LOGIN_UNANSWERED,
        )
        if isinstance(err, said_nothing) or type(err) is AuthenticationError:
            return None
        # With a usable session it was not the login that failed.
        return None if self._usable_session_cached(scope) else CountryRefusal.LOGIN

    async def async_new_captcha(
        self, *, login_id: str | None = None, scope: str | None = None
    ) -> LoginCaptcha:
        """A new picture for the pending captcha challenge, without a login.

        Fetched under the key identity the challenge's captcha came under (the same
        identity the answer is sent under), as tapping the picture in the app fetches
        one; for the scope an answer goes to (``login_id`` and ``scope`` as in
        :meth:`async_login`), or the one :meth:`async_try_countries` asked it for last.
        Without a kept identity (lapsed, forgotten, or no challenge raised) the fetch
        runs under a new key exchange, which is kept for the answer instead, and so
        after a re-key answer to the kept one; a second re-key answer raises
        :class:`KeyExchangeRefusedError`. Sends no login and no account check and counts
        nothing in the login budget. A cloud or network failure raises as on any call.
        While the scope keeps a verification code's pending login, nothing is fetched and
        that challenge is raised again (:class:`LoginChallengeError`, ``kind``
        ``verify_code``, ``code_requested`` False: no code asked for): the code answer
        still goes inside it.
        """
        async with self._login_lock:
            tried = self._trial_asks if scope in (None, self._trial_asks) else None
            region = tried or self._target_scope(scope, login_id)
            if self._pending_login(region) is not None:
                _LOGGER.info("%s waits for its e-mailed code; no captcha fetched", region)
                raise LoginChallengeError("verify_code", login_id=login_id or "", region=region)
            try:
                identity = self._kept_captcha(region)
                if identity is None:
                    _LOGGER.info(
                        "%s has no captcha challenge kept; fetching a captcha under a new "
                        "key identity",
                        region,
                    )
                    identity = await self._login_identity(region)
                await self._keep_captcha(identity)
                try:
                    cid, image = await self._fetch_captcha(identity)
                except _RekeyRequiredError as err:
                    _LOGGER.info("%s captcha fetch needs a new key identity (%s)", region, err)
                    identity = await self._login_identity(region)
                    await self._keep_captcha(identity)
                    try:
                        cid, image = await self._fetch_captcha(identity)
                    except _RekeyRequiredError as again:
                        raise again.refused() from again
            except _SessionExpiredError as err:
                raise self._login_refused(region, err) from err
        return LoginCaptcha(captcha_id=cid, captcha_image=image, region=region)

    def _take_over_or_raise_if_replaced(self, take_over: bool) -> None:
        """Refuse while the session-replaced latch is set, unless this is a take-over.

        The latch is released only by the take-over's successful login
        (:meth:`_release_replaced`): a take-over that fails (held off, refused, a
        challenge, no network) leaves it set, so the next plain login still refuses.
        """
        if not take_over:
            self._raise_if_replaced()

    def _release_replaced(self, take_over: bool) -> None:
        """After a successful take-over login: release the session-replaced latch."""
        if take_over and self._cache.clear_replaced():
            _LOGGER.debug("the session was taken back; the session-replaced latch is released")

    async def _release_after_take_over(self, take_over: bool) -> None:
        if take_over and self._cache.replaced_at is not None:
            self._release_replaced(take_over)
            await self._cache.async_save()

    async def async_reset_key_refresh(self, serial: str | None = None) -> None:
        """Release the key-refresh latch of ``serial``, or of every station when None."""
        self._reset_key_refresh(serial)
        await self._cache.async_save()

    def _reset_key_refresh(self, serial: str | None) -> None:
        for sn in self._cache.station_serials() if serial is None else [serial]:
            if self._cache.clear_key_refresh(sn):
                _LOGGER.debug("key-refresh latch released for %s", redact_serial(sn))

    def _cached_session(self, region: str) -> tuple[str, str, str, float | None] | None:
        """``region``'s cached ``(auth_token, key_ident, shared_key, expires_at)``, if complete."""
        cloud = self._cache.cloud_sessions().get(region, {})
        token, key_ident, shared_key = (
            cloud.get("auth_token"),
            cloud.get("key_ident"),
            cloud.get("shared_key"),
        )
        if not (
            isinstance(token, str)
            and token
            and isinstance(key_ident, str)
            and isinstance(shared_key, str)
        ):
            return None
        expires = cloud.get("expires_at")
        if not isinstance(expires, (int, float)) or isinstance(expires, bool):
            return token, key_ident, shared_key, None
        return token, key_ident, shared_key, float(expires)

    @staticmethod
    def _session_usable(expires: float | None) -> bool:
        """Whether a cached session is still used (not expired, or expiring within the margin)."""
        return expires is None or time.time() < expires - const.SESSION_EXPIRY_MARGIN

    def _load_cached_session(self, region: str) -> bool:
        """Make ``region``'s cached session live; whether it had a usable one."""
        cached = self._cached_session(region)
        if cached is None:
            _LOGGER.debug("no %s cloud session cached", region)
            return False
        token, key_ident, shared_key, expires = cached
        if not self._session_usable(expires):
            _LOGGER.debug("cached %s cloud session expired (or expires within the margin)", region)
            return False
        cloud = self._cache.cloud_session(region)
        user_id = cloud.get("user_id")
        untried = cloud.get(_UNTRIED_KEY)
        identity = self._identities[region] = _Identity(
            key_ident=key_ident,
            shared_key=shared_key,
            auth_token=token,
            user_id=user_id if isinstance(user_id, str) else None,
            region=region,
            untried_until=float(untried)
            if isinstance(untried, (int, float)) and not isinstance(untried, bool)
            else None,
        )
        _LOGGER.info(
            "%s cloud session restored from the cache (user %s, token expires %s)",
            region,
            redact(identity.user_id),
            _epoch(expires),
        )
        _LOGGER.debug(
            "cached %s identity: key_ident %s, shared_key %s, auth_token %s, mega_domain %s",
            region,
            Identifier(key_ident),
            Secret(shared_key),
            Secret(token),
            cloud.get("mega_domain"),
        )
        return True

    # ── login country ────────────────────────────────────────────────────────

    @property
    def login_country(self) -> LoginCountry | None:
        """The country logins use (see the class docstring), None while unknown: this
        process's lookup, else the cached one. A changed ``country`` option takes over once
        eufy serves it (:meth:`_change_countries`); until then this is the country before
        the change, or None before a first device list. No lookup happens here."""
        if self._country_resolved:
            return self._login_country
        in_use = self._country_in_use()
        if in_use is not None:
            return in_use
        cached = _cached_country(self._cache)
        if cached is not None and self._country_option not in (None, cached.code):
            return None  # cached for another option
        return cached

    # ── changed countries ────────────────────────────────────────────────────

    def _country_in_use(self) -> LoginCountry | None:
        """The login country whose device list the cache holds; None before a first list.

        The noted one, or the country its session was made with when that is another one
        (a country can be noted before its login)."""
        cached = _cached_country(self._cache)
        if cached is None or cached.home_region is None:
            return None
        main = self._region_override or cached.home_region
        if main not in self._cloud_entries(_LISTED_KEY):
            return None
        made = self._cache.cloud_sessions().get(main, {}).get(_AB_KEY)
        code = _country_code(made)  # a region as ab is lower case, so never its own code
        return cached if code is None or code != made else replace(cached, code=code)

    def _asked_code(self, in_use: LoginCountry) -> str:
        """The code of the login country asked for: the ``country`` option, else ``in_use``'s."""
        return self._country_option or in_use.code

    def _login_country_changed(self) -> bool:
        """Whether the login country asked for is another one than the one in use."""
        in_use = self._country_in_use()
        return in_use is not None and self._asked_code(in_use) != in_use.code

    def _changed_scope(self, code: str) -> str | None:
        """The scope a changed login country is tried in: :meth:`_own_scope`, except that a
        ``region`` override is its cluster wherever it is homed, as for any login country."""
        home = _cached_extra_homes(self._cache).get(code)
        return None if home is None else const.scope(self._region_override or home, code)

    def _own_scope(self, code: str) -> str | None:
        """The scope ``<region>:<code>``, a country's as an extra one; None while its home
        region is not known, or is not the ``region`` override."""
        home = _cached_extra_homes(self._cache).get(code)
        if home is None or self._region_override not in (None, home):
            return None
        return const.scope(home, code)

    def _countries_waiting(self) -> dict[str, str | None]:
        """Each country asked for that is not in use while others are, the login country
        first, with the scope it is tried in.

        A changed login country waits until :meth:`_take_countries` puts it in use, and the
        extra ones not held with it. With the login country unchanged an extra one waits until
        it is listed once, unless its login was refused before others were in use
        (:meth:`refused_regions`)."""
        in_use = self._country_in_use()
        if in_use is None:
            return {}
        main, homes = self._asked_code(in_use), _cached_extra_homes(self._cache)
        waiting = {} if main == in_use.code else {main: self._changed_scope(main)}
        for code in self._extra_countries:
            scope = self._own_scope(code)
            if code == in_use.code:
                continue
            if scope is None:
                if code not in homes and code not in self._extras_answered:
                    waiting[code] = None  # the lookup of its cluster did not answer yet
                continue
            if main != in_use.code:
                held = self._is_held(scope)
            else:
                refused = self._cloud_entries(_REFUSED_KEY).get(scope)
                held = (
                    scope in self._cloud_entries(_LISTED_KEY)
                    or scope in self._asked_again
                    or (refused is not None and _REASON_KEY not in refused)
                )
            if not held:
                waiting[code] = scope
        return waiting

    def _waiting_scopes(self) -> list[str]:
        """The scopes of :meth:`_countries_waiting`, and those :meth:`async_try_countries`
        tries that are not in use."""
        waiting = [scope for scope in self._countries_waiting().values() if scope is not None]
        return waiting + [s for s in self._trying if s not in self._listings()]

    def _is_held(self, scope: str) -> bool:
        """Whether the cache holds a session of ``scope`` that eufy accepted, and every device
        the scope listed."""
        return (
            scope in self._cloud_entries(_LISTED_KEY)
            and self._accepted_session_cached(scope)
            and not self._lacks_devices(scope)
        )

    def _accepted_session_cached(self, scope: str) -> bool:
        """Whether the cache holds a usable session of ``scope`` that eufy accepted."""
        return (
            self._usable_session_cached(scope)
            and _UNTRIED_KEY not in self._cache.cloud_sessions()[scope]
        )

    def _lacks_devices(self, scope: str) -> bool:
        """Whether the cache holds fewer devices under ``scope`` than its last list had: one
        that another scope lists too is cached once, under the scope asked first."""
        listing = self._cloud_entries(_LISTED_KEY).get(scope, {})
        cached = [d for d in self._cache.cached_devices() or () if d.get(REGION_KEY) == scope]
        return len(cached) < _count(listing.get("devices"))

    def _answer_missing(self) -> bool:
        """Whether a scope in use that gave no list in this process lacks devices
        (:meth:`_lacks_devices`): one cached under another scope can be among them."""
        return any(s not in self._answers and self._lacks_devices(s) for s in self.login_scopes())

    def _left_scopes(self) -> list[str]:
        """The scopes no longer in use whose cached devices stay, because a scope in use that
        gave no list in this process lacks devices (:meth:`_lacks_devices`), which can be among
        them. Empty when none does."""
        scopes = self.login_scopes()
        if not self._answer_missing():
            return []
        cached = self._cache.cached_devices() or ()
        return [s for s in dict.fromkeys(str(d.get(REGION_KEY)) for d in cached) if s not in scopes]

    def _extras_in_use(self) -> tuple[str, ...]:
        """The extra countries in use: those asked for, or, while a country waits, the ones
        among them that do not wait and those whose devices are cached."""
        waiting = self._countries_waiting()
        in_use = self._country_in_use()
        if not waiting or in_use is None:
            return self._extra_countries
        tagged = {str(d.get(REGION_KEY)) for d in self._cache.cached_devices() or ()}
        listing = tagged & self._cloud_entries(_LISTED_KEY).keys()
        kept = [c for c in _cached_extra_homes(self._cache) if self._own_scope(c) in listing]
        asked = [c for c in self._extra_countries if c not in waiting]
        return tuple(c for c in dict.fromkeys((*asked, *kept)) if c != in_use.code)

    def _removed_scopes(self) -> list[str]:
        """The scopes in use whose country is not asked for any more: they stay in use while
        another country waits. The library logs in to none of them by itself, and no error of
        theirs is one of the account: a usable session serves until it ends, the devices stay
        listed as they were listed last."""
        in_use = self._country_in_use()
        if in_use is None:
            return []
        asked = {self._asked_code(in_use), *self._extra_countries}
        main = [] if in_use.code in asked else self.login_scopes()[:1]
        extras = [self._own_scope(c) for c in self._extras_in_use() if c not in asked]
        return main + [scope for scope in extras if scope is not None]

    def _country_refusal(self, scope: str) -> tuple[CountryRefusal, float | None] | None:
        """Why eufy does not serve a waiting country's ``scope``, and the seconds until the
        library asks again by itself (None: it does not); None when it may ask now."""
        record = self._cloud_entries(_REFUSED_KEY).get(scope)
        if record is None:
            # A country the session in use records as refused, from before it was tried apart.
            in_use = self._country_in_use()
            main = const.scope_region(scope)
            held = self._cache.cloud_sessions().get(main, {})
            if (
                in_use is not None
                and held.get(_AB_WANTED_KEY) == const.scope_country(scope) != held.get(_AB_KEY)
                and _AB_OPEN_KEY not in held
                and not self._accepted_session_cached(scope)
            ):
                return CountryRefusal.LOGIN, None
            return None
        reason = record.get(_REASON_KEY)
        if reason not in set(CountryRefusal) or record.get("countries") != sorted(
            self._extra_countries
        ):
            return None
        if "until" not in record:
            return CountryRefusal(reason), None
        left = _login_wait_left(record["until"])
        return None if left is None else (CountryRefusal(reason), left)

    async def _note_country_refusal(self, scope: str, err: EufySecurityError) -> None:
        """Record ``err``, met by a login to a waiting country's ``scope`` or by its first
        device list, as why it is not in use; nothing for an error that says nothing about
        the country (no password to send included), for a scope that does not wait, or one
        :meth:`async_try_countries` tries."""
        unsent = type(err) is AuthenticationError and not self._password_at_hand()
        if (
            unsent
            or scope in self._trying
            or scope not in self._waiting_scopes()
            or isinstance(err, (StorageError, _PasswordUnsentError))
        ):
            return
        in_use = ", ".join(self.login_scopes())
        if isinstance(err, _LOGIN_UNANSWERED):
            _LOGGER.info("%s not tried (%s); %s stays in use", scope, err, in_use)
            return
        wait: float | None = None
        if isinstance(err, LoginChallengeError):
            reason = CountryRefusal(err.kind)
        elif isinstance(err, LoginVerificationError):
            reason = CountryRefusal.VERIFY_CODE
        elif isinstance(err, _CredentialsRejectedError):
            reason = CountryRefusal.PASSWORD
        else:
            reason = CountryRefusal.LOGIN
            if isinstance(err, SessionRejectedError):
                wait = err.next_login_in
                if not isinstance(err, LoginRefusedError):
                    reason = CountryRefusal.SESSION
        record = {
            "code": getattr(err, "code", 0),
            "at": time.time(),
            "countries": sorted(self._extra_countries),
            _REASON_KEY: str(reason),
        }
        if wait is not None:
            record["until"] = time.time() + wait
        self._cache.section("cloud").setdefault(_REFUSED_KEY, {})[scope] = record
        self._refused_here.add(scope)
        await self._cache.async_save()
        _LOGGER.warning("eufy does not serve %s (%s); %s stays in use", scope, err, in_use)

    async def _change_countries(
        self, *, first: str | None = None, only: str | None = None, ask: bool = True
    ) -> None:
        """Put changed login countries in use once eufy serves them (:meth:`_take_countries`).

        With ``ask`` every waiting country without a refusal on record is tried
        (:meth:`_try_country`), ``only`` that scope when given; those in use stay so with
        their sessions, device list and devices until all are served, and no error of a tried
        one is raised, except of a scope the caller logs in to (``first``, ``only``). While
        the login country in use has no usable session, a changed one that asks a question
        raises it, as a first login does. With the one in use not asked for any more
        (:meth:`_removed_scopes`) the question is only recorded: every start goes on from the
        cached list. Then a missing password is raised, as nothing else tells that no login is
        possible. A login nobody asked for is not sent when a scope in use needs it
        (:meth:`_login_to_spare`). Callers do not hold ``_login_lock``.
        """
        waiting = self._countries_waiting()
        in_use = self._country_in_use()
        if ask and in_use is not None:
            main = self.login_scopes()[0]
            lapsed, removed = not self._usable_session_cached(main), main in self._removed_scopes()
            if lapsed and removed and only is None and not self._password_at_hand():
                asked = waiting.get(self._asked_code(in_use))
                if asked is None or not self._usable_session_cached(asked):
                    await self._login_password()  # raises
            for code, scope in waiting.items():
                if scope is None or only not in (None, scope) or self._is_served(scope):
                    continue
                refusal = self._country_refusal(scope)
                raising: tuple[type[EufySecurityError], ...] = ()
                if scope in (first, only):
                    raising = (EufySecurityError,)
                elif lapsed and not removed and code == self._asked_code(in_use):
                    raising = (LoginChallengeError,)
                if scope not in (first, only) and not self._login_to_spare(scope):
                    continue
                if refusal is None or (raising and refusal[0] in _QUESTIONS) or scope == only:
                    served = await self._try_country(scope, raising)
                    if served is not None:
                        self._tried[scope] = served
        async with self._login_lock:
            await self._take_countries()

    def _login_to_spare(self, scope: str) -> bool:
        """Whether a login to a waiting country's ``scope`` leaves its cluster's budget one for
        each scope in use there without a usable session, a removed country's left out. A
        ``scope`` in use itself yields only to those the next list logs in to, so that two
        waiting ones do not block each other."""
        cluster = const.scope_region(scope)
        skipped = {*self.suspended_regions(), *self.refused_regions(), *self._removed_scopes()}
        in_use = self.login_scopes()
        lapsed = [
            s
            for s in (self.regions_to_list() if scope in in_use else in_use)
            if s not in skipped
            and const.scope_region(s) == cluster
            and not self._usable_session_cached(s)
            and self._country_refusal(s) is None
        ]
        spent = self._login_budget_wait(scope)[0]
        return self._usable_session_cached(scope) or spent + len(lapsed) < const.LOGIN_BUDGET

    def _is_served(self, scope: str) -> bool:
        """Whether eufy served a waiting country's ``scope``: in this process, or while it was
        in use before."""
        return scope in self._tried or self._is_held(scope)

    async def _try_country(
        self,
        scope: str,
        raising: tuple[type[EufySecurityError], ...],
        answer: _ChallengeAnswer = _NO_ANSWER,
        *,
        login: bool = True,
    ) -> _ScopeAnswer | None:
        """Fetch the whole device list of a waiting country's ``scope`` on its cached session,
        else on that of one login (with ``answer``); a cached session eufy ended is renewed
        once. Without ``login`` :class:`NoCachedSessionError` is raised instead of a login, and
        a session eufy ended is left for the next ordinary call. None when the list did not
        come.

        A refusal is recorded (:meth:`_note_country_refusal`) and raised when it is one of
        ``raising``; without them the login is unattended: no password prompt, no e-mailed
        code, no captcha."""
        for _ in range(2):
            async with self._login_lock:
                if not self._load_cached_session(scope):
                    if not login:
                        raise NoCachedSessionError(
                            f"no usable {scope} cloud session; not logging in"
                        )
                    if not raising and not self._password_at_hand(prompt=False):
                        return None
                    try:
                        if scope in self._trying and not answer.given:
                            self._raise_if_too_few_logins(scope, [scope])
                        await self._do_login(
                            scope,
                            verify_code=answer.verify_code,
                            captcha_id=answer.captcha_id,
                            captcha_answer=answer.captcha_answer,
                            login_id=answer.login_id,
                            interactive=bool(raising),
                            asked=EufySecurityError in raising,
                        )
                    except EufySecurityError as err:
                        await self._note_country_refusal(scope, err)
                        if isinstance(err, (StorageError, *raising)):
                            raise
                        return None
                used = self._identities[scope]
            self._lists_asked = asked = self._lists_asked + 1
            try:
                return asked, await self._account_entries(scope, login=False)
            except NoCachedSessionError as err:
                session = self._identities.get(scope)
                if session is None or session.auth_token != used.auth_token:
                    continue  # renewed by another call meanwhile
                if not self._is_untried(session):
                    if not login:
                        raise
                    await self._drop_session_if_current(session)
                    continue
                refused = SessionRejectedError(
                    f"the cloud refuses the session the last {scope} login gave ({err})",
                    next_login_in=self._next_login_in(scope),
                    scope=scope,
                )
                await self._note_country_refusal(scope, refused)
                if isinstance(refused, raising):
                    raise refused from err
            except SessionReplacedError as err:
                if (
                    self.session_replaced
                    and scope in self._trying
                    and scope not in self._listings()
                ):
                    raise  # a session in use was taken over, not this one
                refused = SessionRejectedError(str(err), code=err.code, scope=scope)
                await self._note_country_refusal(scope, refused)
                if isinstance(refused, raising):
                    raise refused from err
            except EufySecurityError as err:
                if isinstance(err, (StorageError, *raising)):
                    raise
                _LOGGER.info("%s device list not answered (%s); asked again later", scope, err)
            return None
        return None

    async def _raise_if_refused_there(self, scope: str, password: str) -> None:
        """Refuse a login to ``scope`` with a ``password`` eufy refused there while it waited."""
        held = self._refused_passwords(scope)
        if held != "" and await asyncio.to_thread(password_among, held, password):
            raise _CredentialsRejectedError("eufy refused this password there before", code=0)

    def _refused_passwords(self, scope: str) -> str:
        entries = self._cache.section("cloud").get(_REFUSED_PASSWORDS_KEY)
        return str(entries.get(scope) or "") if isinstance(entries, dict) else ""

    async def _take_countries(self) -> None:
        """Put the countries asked for in use when each waiting one was served, in one save:
        scope names, sessions, device list and login country change together. With the login
        country unchanged each served one is, whatever the others wait for. Not while
        :meth:`async_try_countries` runs: the next call does it. Callers hold ``_login_lock``."""
        cloud = self._cache.section("cloud")
        waiting, in_use = self._countries_waiting(), self._country_in_use()
        if in_use is None or self._trying:
            return
        refused = self._cloud_entries(_REFUSED_KEY)
        old = [s for s, r in refused.items() if _REASON_KEY in r and s not in waiting.values()]
        served = [s for s in waiting.values() if s is not None and self._is_served(s)]
        if served and (len(served) == len(waiting) or not self._login_country_changed()):
            self._put_in_use(in_use, waiting)
        elif not old:
            return
        for scope in old:
            cloud[_REFUSED_KEY].pop(scope, None)
        if not cloud.get(_REFUSED_KEY):
            cloud.pop(_REFUSED_KEY, None)
        await self._cache.async_save()

    def _put_in_use(self, in_use: LoginCountry, waiting: Mapping[str, str | None]) -> None:
        """The change of :meth:`_take_countries` in memory, from login country ``in_use``."""
        cloud = self._cache.section("cloud")
        code = self._asked_code(in_use)
        if code != in_use.code:
            scope, before = str(waiting[code]), self.login_scopes()[0]
            home = const.scope_region(scope)
            cloud[_EXTRA_HOMES_KEY] = {
                **_cached_extra_homes(self._cache),
                in_use.code: in_use.home_region,
            }
            country = LoginCountry(
                code=code,
                source=const.COUNTRY_SOURCE_OPTION,
                home_region=_cached_extra_homes(self._cache)[code],
            )
            cloud[_COUNTRY_KEY] = asdict(country)
            self._login_country = country
            self._country_asked = None
            self._rename_scopes({before: const.scope(before, in_use.code), scope: home})
        listed = cloud.setdefault(_LISTED_KEY, {})
        served, self._tried = self._tried, {}
        for name, answer in served.items():
            self._answers[name] = answer
            listed[name] = {"devices": len(answer[1]), "at": time.time()}
        self._forget_left_listings()
        self._cache.set_devices(self._listed_entries(list(served)))
        self._lists_stored += 1
        _LOGGER.info("login countries changed; in use now: %s", ", ".join(self.login_scopes()))

    def _rename_scopes(self, names: Mapping[str, str]) -> None:
        """Give login scopes other names in the cached document (not saved here) and in this
        process: everything kept by scope moves along, and each session keeps the install id
        it was made with."""
        sessions = self._cache.cloud_sessions()
        # Every id is read before one is written: they depend on each other (:meth:`_install_id`).
        kept = [scope for scope, section in sessions.items() if _INSTALL_ID_KEY in section]
        ids = {scope: self._install_id(scope) for scope in dict.fromkeys((*names, *kept))}
        for scope, install_id in ids.items():
            self._cache.cloud_session(scope)[_INSTALL_ID_KEY] = install_id
        cloud = self._cache.section("cloud")
        for key in _SCOPED_KEYS:
            if isinstance(entries := cloud.get(key), dict):
                cloud[key] = _renamed(entries, names)
        devices = self._cache.cached_devices() or ()
        self._cache.set_devices(
            [
                {**d, REGION_KEY: names.get(str(d.get(REGION_KEY)), d.get(REGION_KEY))}
                for d in devices
            ]
        )
        self._identities = _renamed(self._identities, names)
        for scope, identity in self._identities.items():
            identity.region = scope
        self._answers = _renamed(self._answers, names)
        self._tried = _renamed(self._tried, names)
        if self._challenge_region is not None:
            self._challenge_region = names.get(self._challenge_region, self._challenge_region)

    def _forget_refusals(self) -> None:
        """For a rescan: forget the refused logins, so they are sent again. A waiting country's
        stays when this client was refused it since the last rescan, when only a login with
        someone to answer can lift it, or while a wait runs."""
        again = {
            scope
            for scope, record in self._cloud_entries(_REFUSED_KEY).items()
            if _REASON_KEY not in record
            or (
                scope not in self._refused_here
                and record[_REASON_KEY] == CountryRefusal.LOGIN
                and "until" not in record
            )
        }
        self._asked_again.update(self.refused_regions())
        self._refused_here.clear()
        cloud = self._cache.section("cloud")
        kept = {s: r for s, r in self._cloud_entries(_REFUSED_KEY).items() if s not in again}
        if kept:
            cloud[_REFUSED_KEY] = kept
        else:
            cloud.pop(_REFUSED_KEY, None)

    def _forget_left_listings(self) -> None:
        """Drop the listing of each extra country's scope that is not in use: its devices
        leave the cached list, so it must be listed again when it comes back."""
        scopes = self.login_scopes()
        for scope in self._cloud_entries(_LISTED_KEY):
            if const.scope_country(scope) is not None and scope not in scopes:
                del self._cache.section("cloud")[_LISTED_KEY][scope]

    def login_ab(self, region: str) -> str:
        """The ``ab`` a login to scope ``region`` sends: an extra scope's country, else the
        login country's code, else the region."""
        extra = const.scope_country(region)
        if extra is not None:
            return extra
        country = self.login_country
        return country.code if country is not None else region

    def _country_header(self, region: str | None = None) -> str:
        """The ``country`` header: an extra scope's country, else the login country, else
        the option, else the default."""
        extra = None if region is None else const.scope_country(region)
        if extra is not None:
            return extra
        country = self.login_country
        if country is not None:
            return country.code
        return self._country_option or const.DEFAULT_COUNTRY

    async def async_last_login_code(self, region: str, *, login: bool = True) -> str | None:
        """The ``ab`` of the account's last login on ``region``'s cluster, by any client
        (``get_last_login_code``); None when it names none. ``login``: see
        :meth:`_with_session`."""
        data = await self._authenticated_call(
            self._host("passport", region),
            const.LAST_LOGIN_CODE_PATH,
            {"email": self._email},
            region=region,
            expect_data=False,
            login=login,
        )
        return _ab_code(data)

    async def async_client_country(self, region: str, *, login: bool = True) -> str | None:
        """The country eufy places this host's IP address in (``get_client_real_code``),
        asked on ``region``'s session; None when it names none."""
        data = await self._authenticated_call(
            self._host("passport", region),
            const.CLIENT_COUNTRY_PATH,
            {},
            region=region,
            expect_data=False,
            login=login,
        )
        return _ab_code(data)

    def session_ab(self, region: str) -> str | None:
        """The ``ab`` ``region``'s cached session was made with; None without one.

        A session cached before logins recorded it was made with the region.
        """
        cloud = self._cache.cloud_sessions().get(region)
        if not cloud or self._cached_session(region) is None:
            return None
        ab = cloud.get(_AB_KEY)
        return ab if isinstance(ab, str) and ab else region

    def _session_ab_wanted(self, region: str) -> str | None:
        """The ``ab`` ``region``'s cached session settles: the one asked for when it was
        made or last re-made (a refused country login leaves its ``ab``), else its own."""
        wanted = self._cache.cloud_sessions().get(region, {}).get(_AB_WANTED_KEY)
        return wanted if isinstance(wanted, str) and wanted else self.session_ab(region)

    async def _resolve_login_country(self, *, retry: bool = False) -> None:
        """Look the login country up until a lookup answers; callers hold ``_login_lock``.

        The ``country`` option, else the country in use (:meth:`_country_in_use`), else the
        cached country when it came from the IP, else
        ``get_client_real_code`` (before any login). Its home region comes from the
        cache when the code matches, else from ``estimate_domain``. A country the lookup
        names no ``mega-`` cluster for is not used, nor is it when ``estimate_domain``
        refuses the IP country; an option it refuses has no home region. A lookup that
        does not answer (the network, a throttle) is kept as :attr:`_country_error` and
        asked again only with ``retry``; no login is sent while it stands
        (:meth:`_raise_if_country_unknown`).
        """
        if self._country_resolved or (self._country_error is not None and not retry):
            return
        self._country_error = None
        try:
            await self._look_up_login_country()
        except _LOOKUP_TRANSIENT as err:
            self._country_error = err
            _LOGGER.info("login country lookup failed (%s); asked again before a login", err)
            return
        self._country_resolved = True

    def _raise_if_country_unknown(self, region: str) -> None:
        """Refuse a login to a region scope while the login country lookup did not answer,
        unless another country stays in use meanwhile."""
        if (
            self._country_error is not None
            and const.scope_country(region) is None
            and self._country_in_use() is None
        ):
            raise self._country_error

    async def _look_up_login_country(self) -> None:
        """The lookups of :meth:`_resolve_login_country`; a transient failure raises."""
        cached = _cached_country(self._cache)
        in_use = self._country_in_use()
        option = self._country_option
        if option is not None:
            code, source = option, const.COUNTRY_SOURCE_OPTION
        elif in_use is not None:
            code, source = in_use.code, in_use.source
        elif cached is not None and cached.source == const.COUNTRY_SOURCE_IP:
            code, source = cached.code, cached.source
        else:
            looked_up = _country_code(await self._lookup_client_country())
            if looked_up is None:
                _LOGGER.info("login country unknown: logging in with the region as ab")
                return
            code, source = looked_up, const.COUNTRY_SOURCE_IP
        homes = {} if in_use is None else _cached_extra_homes(self._cache)
        for known in (in_use, cached):
            if known is not None and known.home_region is not None:
                homes[known.code] = known.home_region
        if code in homes:
            self._login_country = LoginCountry(code=code, source=source, home_region=homes[code])
        else:
            try:
                home = await self._lookup_home_region(code)
            except (*_LOOKUP_TRANSIENT, StorageError):
                raise
            except EufySecurityError as err:
                _LOGGER.info("no home cluster for country %s: %s", code, err)
                home = None
                if source == const.COUNTRY_SOURCE_IP:
                    return
            else:
                if home is None and in_use is None:
                    _LOGGER.warning(
                        "eufy names no cluster for country %s; logging in with the region as ab",
                        code,
                    )
                    return
            self._login_country = LoginCountry(code=code, source=source, home_region=home)
        country = self._login_country
        _LOGGER.info(
            "login country %s (%s), home region %s",
            country.code,
            country.source,
            country.home_region,
        )
        if in_use is not None and in_use.code != code:
            await self._keep_country_in_use(in_use, country)
            return
        if in_use is not None and cached is not None and cached.code != code:
            # Back to the country the session in use was made with: it settles that one.
            self._cache.cloud_session(self.login_scopes()[0])[_AB_WANTED_KEY] = code
        if country.home_region is not None and cached != country:
            self._cache.section("cloud")[_COUNTRY_KEY] = asdict(country)
            await self._cache.async_save()

    async def _keep_country_in_use(self, in_use: LoginCountry, asked: LoginCountry) -> None:
        """Keep ``in_use`` the login country while a changed one, ``asked``, waits
        (:meth:`_change_countries`); its home region is cached."""
        self._login_country, self._country_asked = in_use, asked
        if asked.home_region is None:
            _LOGGER.warning(
                "eufy names no cluster for country %s; %s stays in use", asked.code, in_use.code
            )
            return
        homes = _cached_extra_homes(self._cache)
        if homes.get(asked.code) != asked.home_region:
            self._cache.section("cloud")[_EXTRA_HOMES_KEY] = {
                **homes,
                asked.code: asked.home_region,
            }
            await self._cache.async_save()

    async def _resolve_extra_countries(self, codes: Sequence[str] | None = None) -> None:
        """Look up the home region of each extra country (of ``codes`` instead when given)
        neither cached nor answered in this process (``estimate_domain``, no login); callers
        hold ``_login_lock``.

        A country eufy names no ``mega-`` cluster for, or whose lookup it refuses, gets
        no session; a lookup that does not answer (the network, a throttle) is asked
        again on the next call. Only a found region is cached. The login country in use is
        not looked up while a changed one waits: its home region is cached as such.
        """
        homes = _cached_extra_homes(self._cache)
        found: dict[str, str] = {}
        in_use = self._country_in_use()
        known = {in_use.code} if in_use is not None and self._login_country_changed() else set()
        for code in self._extra_countries if codes is None else codes:
            if code in homes or code in self._extras_answered or code in known:
                continue
            try:
                home = await self._lookup_home_region(code)
            except StorageError:
                raise
            except _LOOKUP_TRANSIENT as err:
                _LOGGER.info("no home cluster for extra country %s yet: %s", code, err)
                continue
            except EufySecurityError as err:
                _LOGGER.warning("eufy refused the lookup of country %s (%s); no session", code, err)
                home = None
            self._extras_answered.add(code)
            if home is None:
                _LOGGER.warning("eufy names no cluster for country %s; no session for it", code)
                continue
            _LOGGER.info("extra country %s, home region %s", code, home)
            found[code] = home
        if found:
            self._cache.section("cloud")[_EXTRA_HOMES_KEY] = {**homes, **found}
            await self._cache.async_save()

    async def _lookup_client_country(self) -> str | None:
        """The host's IP country from ``get_client_real_code`` on a fresh key-exchange
        identity (no login), None when eufy names none or refuses the request; a
        lookup that does not answer (the network, a throttle) raises."""
        region = self._region_override or const.DEFAULT_REGION
        try:
            identity = await self._key_exchange(
                self._host("openapi", region), const.KEY_EXCHANGE_PATH, const.MEGA_PRESET_KEY
            )
            identity.region = region
            _code, _resp, data = await self._call(
                self._host("passport", region), const.CLIENT_COUNTRY_PATH, {}, identity
            )
        except (*_LOOKUP_TRANSIENT, StorageError):
            raise
        except EufySecurityError as err:
            _LOGGER.info("IP country lookup refused: %s", err)
            return None
        return _ab_code(data)

    async def _lookup_home_region(self, country: str) -> str | None:
        """The region whose cluster ``estimate_domain`` names for ``country``; None when
        it names another kind of domain (not a eufy country). Raises
        :class:`CommunicationError` or :class:`ProtocolError` when it does not answer."""
        return const.region_from_mega_domain(await self._estimate_domain(country))

    async def _estimate_domain(self, country: str) -> str | None:
        """The domain ``estimate_domain`` names for ``country`` (None when it names
        none); raises as :meth:`_lookup_home_region`."""
        region = self._region_override or const.DEFAULT_REGION
        data = await self._post_plain(
            const.mega_host(region),
            const.ESTIMATE_DOMAIN_PATH,
            {"ab": country, "mode": const.ESTIMATE_DOMAIN_MODE},
            region=region,
        )
        domain = data.get("domain")
        return domain if isinstance(domain, str) else None

    async def _post_plain(
        self, host: str, path: str, payload: Mapping[str, Any], *, region: str
    ) -> Mapping[str, Any]:
        """POST a plaintext JSON body with no identity to ``region``'s cluster; the
        answer's ``data`` object.

        Nothing is sent while a request hold-off runs. HTTP 429 or a throttle body code
        starts a hold-off as on :meth:`_call`; an answer that is no JSON object raises
        :class:`CommunicationError`, another non-zero body code :class:`CloudApiError`.
        """
        self._raise_if_held_off(login=False)
        import aiohttp  # noqa: PLC0415 - deferred so a cache-only run never imports it

        url = f"https://{host}{path}"
        headers = {
            "app-name": const.APP_NAME,
            "app-version": const.APP_VERSION,
            "os-type": const.OS_TYPE,
            "content-type": "application/json",
            "user-agent": const.USER_AGENT,
        }
        _LOGGER.debug("→ POST %s body=%s", url, Payload(dict(payload)))
        try:
            async with self._http().post(
                url,
                headers=headers,
                data=json.dumps(dict(payload)),
                timeout=aiohttp.ClientTimeout(total=const.HTTP_TIMEOUT_SECONDS),
            ) as resp:
                status = resp.status
                retry_after = _retry_after(resp.headers.get("Retry-After"))
                text = await resp.text()
        except (aiohttp.ClientError, TimeoutError, UnicodeDecodeError) as exc:
            raise CommunicationError(f"cloud request to {path} failed: {exc}") from exc
        _LOGGER.debug("← %s HTTP %s: %s", path, status, Answer(text, limit=500))
        if status == const.HTTP_TOO_MANY_REQUESTS:
            await self._hold_off(
                _HTTP_429_THROTTLE, status, "HTTP 429", path, region=region, retry_after=retry_after
            )
        if status != 200:
            raise classify_refusal(status, _loose_code(text), _message(_loose_object(text)), path)
        try:
            parsed = parse_json(text)
        except ValueError as exc:
            raise CommunicationError(f"cloud response to {path} was not JSON") from exc
        if not isinstance(parsed, dict):
            raise CommunicationError(f"cloud response to {path} was not an object")
        code = _body_code(parsed.get("code", _SUCCESS), path)
        if code != _SUCCESS:
            if (throttle := const.THROTTLE_CODES.get(code)) is not None:
                await self._hold_off(throttle, code, _message(parsed), path, region=region)
            raise CloudApiError(code, _message(parsed), endpoint=path)
        return _mapping(parsed.get("data") or {}, path)

    async def _remake_for_country(self, region: str) -> None:
        """Log ``region`` in again once when its cached session was made with another
        ``ab`` than the login country; callers hold ``_login_lock``.

        Only with the country known and a password at hand (a cached one, or a string;
        never a prompt). The cached session stays in use whatever happens: a hold-off, a
        spent budget, no network or a lapsed key identity
        (:class:`KeyExchangeRefusedError`) leaves it for the next :meth:`async_login`;
        any other refusal (a challenge, a credential or body-code error) is recorded so
        it is not asked again for this country; only a plain body code settles the scope on
        the ``ab`` it has (:meth:`_settled_ab`). A :class:`StorageError` (the cache, not
        the cloud) propagates and records nothing. The re-login runs unattended: a
        challenge it meets asks eufy for no e-mailed code and no captcha.
        """
        made = self._session_ab_wanted(region)
        if made is None or not self._password_at_hand(prompt=False):
            return
        try:
            self._raise_if_held_off(login=True, region=region)
        except RateLimitedError:
            return
        await self._resolve_login_country()
        wanted = self.login_ab(region)
        if wanted in (made, self.session_ab(region)) or (
            self.login_country is None and const.scope_country(region) is None
        ):
            return
        _LOGGER.info(
            "%s cloud session was made with ab %s; logging in once with ab %s", region, made, wanted
        )
        try:
            await self._do_login(
                region,
                verify_code=None,
                captcha_id=None,
                captcha_answer=None,
                fallback=False,
                interactive=False,
            )
        except _LOGIN_UNANSWERED as err:
            _LOGGER.info(
                "%s re-login with ab %s not done (%s); kept the session", region, wanted, err
            )
        except StorageError:
            raise  # the cache, not the cloud: no refusal to record
        except EufySecurityError as err:
            _LOGGER.warning(
                "%s re-login with ab %s refused (%s); kept the session made with ab %s",
                region,
                wanted,
                err,
                made,
            )
            section = self._cache.cloud_session(region)
            section[_AB_WANTED_KEY] = wanted
            section.pop(_AB_OPEN_KEY, None)
            if type(err) is not CloudApiError:
                section[_AB_OPEN_KEY] = True
            await self._cache.async_save()

    async def _do_login(
        self,
        region: str,
        *,
        verify_code: str | None,
        captcha_id: str | None,
        captcha_answer: str | None,
        login_id: str | None = None,
        password: str | None = None,
        fallback: bool = True,
        interactive: bool = True,
        asked: bool = False,
    ) -> None:
        """:meth:`_log_in`, with a session-expired answer to any of its requests as
        :class:`LoginRefusedError`; without a cached session, the wait until the
        library's next own login starts."""
        try:
            await self._log_in(
                region,
                verify_code=verify_code,
                captcha_id=captcha_id,
                captcha_answer=captcha_answer,
                login_id=login_id,
                password=password,
                fallback=fallback,
                interactive=interactive,
                asked=asked,
            )
        except _SessionExpiredError as err:
            if not self._usable_session_cached(region):
                section = self._cache.cloud_session(region)
                section[_LOGIN_WAIT_KEY] = wait = self._next_login_wait(region)
                section[_UNTRIED_KEY] = time.time() + wait
                await self._cache.async_save()
            raise self._login_refused(region, err) from err

    async def _log_in(
        self,
        region: str,
        *,
        verify_code: str | None,
        captcha_id: str | None,
        captcha_answer: str | None,
        login_id: str | None,
        password: str | None,
        fallback: bool,
        interactive: bool,
        asked: bool,
    ) -> None:
        """One password login to ``region`` (``password`` overrides every source).

        The login sends :meth:`login_ab` as ``ab``, or, when the scope's session records
        that ``ab`` as refused (``ab_wanted`` is it, ``ab`` another), that other ``ab``.
        With ``fallback``, a country login
        the cloud refuses with a plain body code is sent once more with the region as
        ``ab`` (a second login of the budget), and the session records the country as
        the ``ab`` it settles, so no re-login follows for it. Without ``interactive`` a
        challenge is raised without asking eufy for a code or a captcha and is not
        recorded as the one to answer. A ``region`` that is no login scope once the
        country is known raises :class:`NoCachedSessionError` before anything is sent.
        An extra scope's login refused with a plain body code is recorded
        (:meth:`refused_regions`); a later login there raises it again without sending.
        A ``verify_code`` answer is sent inside the scope's kept pending login
        (:meth:`_pending_login`: no key exchange, no ``ab`` fallback), else as a new
        login; a credential, HTTP 401 or re-key refusal of it raises
        :class:`LoginVerificationError` and keeps the cached password. A captcha answer
        is sent under the key identity the scope's captcha was fetched under
        (:meth:`_kept_captcha`: no key exchange), else as a new login. A re-key answer
        to any other login (or its account check), a captcha answer included, drops a
        kept captcha identity and sends that login once more under a new key exchange
        (the region fallback's login when that was the one refused), not counted again in
        the budget; a second one (also to that exchange) raises
        :class:`KeyExchangeRefusedError`.
        Every login, the answer included, first sends the account check
        (:meth:`_check_account`), whose answer decides whether the password or its
        SHA-256 is wrapped and whose refusal stops the login.
        Without ``asked``, a given ``password`` or :attr:`by_user` nobody asked for the login:
        a password eufy refused there while the country waited is not sent.
        Callers hold ``_login_lock``.
        """
        self._raise_if_refused(None if password else self._password)
        self._raise_if_held_off(login=True, region=region)
        asked = asked or self.by_user or bool(password)
        password, source = (
            (password, "reauthenticating") if password else await self._login_password()
        )
        if not asked:
            await self._raise_if_refused_there(region, password)
        await self._resolve_login_country()
        self._raise_unless_login_scope(region)
        wanted = self.login_ab(region)
        self._log_login_start(region, password, source, wanted)
        pending = self._pending_login(region) if verify_code else None
        captcha = bool(captcha_id and captcha_answer)
        kept = self._kept_captcha(region) if captcha else None
        if pending is not None:
            identity, ab = pending.identity, pending.ab
        elif kept is not None:
            _LOGGER.info("%s answering the captcha under the challenge's key identity", region)
            identity, ab = kept, self._settled_ab(region, wanted)
        else:
            missing = "pending login" if verify_code else "captcha challenge" if captcha else ""
            identity = await self._login_identity(region, missing=missing)
            ab = self._settled_ab(region, wanted)
        rekeyed = False
        while True:
            hashed = None
            try:
                if rekeyed:
                    # Inside the try: a re-key answer to this exchange is the second one.
                    identity = await self._login_identity(region)
                hashed = await self._check_account(
                    region, identity, ab, interactive=interactive, count=not rekeyed
                )
                if pending is not None:
                    request = self._answer_in_pending_login(
                        region,
                        pending,
                        password,
                        hashed,
                        verify_code=verify_code,
                        login_id=login_id,
                    )
                    answer = await self._send_login_request(request)
                else:
                    request = _LoginRequest(
                        identity,
                        crypto.encrypt_login_password(password, sha256_first=hashed),
                        ab,
                        {
                            "answer": captcha_answer or "",
                            "captcha_id": captcha_id or "",
                            "verify_code": verify_code or "",
                            "login_id": login_id or "",
                        },
                    )
                    request, answer = await self._send_new_login(
                        region, request, fallback=fallback, interactive=interactive
                    )
                break
            except LoginChallengeError:
                raise  # the account check asked for a code or a captcha: nothing was refused
            except _RekeyRequiredError as err:
                if pending is None and not rekeyed:
                    # As the app re-keys and resends any request: the gateway refused the
                    # identity, so the passport service saw no login (not counted again).
                    rekeyed = True
                    # The request last sent: the country login was read and refused.
                    ab = err.fallback_ab or ab
                    await self._note_login_rekey(region, err, kept=kept is not None)
                    continue
                refusal = err.refused() if rekeyed else err
                await self._handle_login_refusal(
                    region, refusal, password, answering=bool(verify_code)
                )
                if refusal is err:
                    raise
                raise refusal from err
            except AuthenticationError as err:
                sent = hashed is not None  # else the account check failed: it has no password
                await self._handle_login_refusal(
                    region, err, password, answering=bool(verify_code), sent=sent
                )
                raise
        await self._raise_if_login_challenged(
            region, request, answer, answered=pending, interactive=interactive
        )
        await self._finish_login(region, request, answer, wanted=wanted, password=password)

    def _raise_unless_login_scope(self, region: str) -> None:
        """Refuse a login to ``region`` before anything is sent: a region scope while
        the login country lookup did not answer (:meth:`_raise_if_country_unknown`),
        :class:`NoCachedSessionError` for a ``region`` that is no login scope, and the
        recorded refusal (``_ScopeRefusedError``) of a scope in :meth:`refused_regions`.
        """
        self._raise_if_country_unknown(region)
        self._raise_unless_scope(region)
        if region in self.refused_regions() and region not in self._trying:
            self._raise_scope_refused(region)

    def _raise_scope_refused(self, region: str) -> NoReturn:
        """The recorded refusal of ``region``'s login, with nothing sent."""
        record = self._cloud_entries(_REFUSED_KEY).get(region, {})
        raise _ScopeRefusedError(
            int(record.get("code") or 0),
            f"the cloud refused the {region} login; not asked again until a rescan",
            endpoint=const.LOGIN_PATH,
        )

    def _raise_unless_scope(self, scope: str) -> None:
        """:class:`NoCachedSessionError` for a ``scope`` that is no login scope and no
        waiting country's (:meth:`_countries_waiting`)."""
        if scope not in (*self.login_scopes(), *self._waiting_scopes()):
            raise NoCachedSessionError(
                f"{scope} is no login scope of this account (now {self.login_scopes()}); "
                "not logging in"
            )

    def _target_scope(
        self, scope: str | None, login_id: str | None, *, answering: bool = True
    ) -> str:
        """The scope a login a caller asks for goes to: the ``scope`` it names, which must
        be a login scope (:meth:`_raise_unless_scope`), else for a challenge answer the one
        that asked, else a changed login country's that waits, unless eufy refused it or the
        login takes a replaced session back, else :attr:`region`."""
        if scope is not None:
            self._raise_unless_scope(scope)
            return scope
        if answering and (asking := self._challenge_scope(login_id)) is not None:
            return asking
        in_use = self._country_in_use()
        changed = in_use and self._countries_waiting().get(self._asked_code(in_use))
        if changed and not self.session_replaced:
            refusal = self._country_refusal(changed)
            if (refusal is None and not self._refused_in_turn(changed)) or (
                refusal is not None and refusal[0] in _QUESTIONS
            ):
                return changed
        return self.region

    def _refused_in_turn(self, scope: str) -> bool:
        """Whether, with no password stored, the login country in use is next to get the one a
        user gives: eufy refused the last login to a changed country's ``scope``, however long
        ago, so that a password either of them takes is stored."""
        record = self._cloud_entries(_REFUSED_KEY).get(scope, {})
        return self._cache.password is None and record.get(_REASON_KEY) in (
            CountryRefusal.LOGIN,
            CountryRefusal.PASSWORD,
        )

    def _log_login_start(self, region: str, password: str, source: str, wanted: str) -> None:
        """Log the login about to be sent (the password redacted, the e-mail a secret)."""
        _LOGGER.info(
            "logging in to the eufy cloud as %s (password %s, region %s, ab %s)",
            Secret(self._email),
            source,
            region,
            wanted,
        )
        _LOGGER.debug(
            "login: password %s, openudid %s, %d login(s) in the budget window",
            Credential(password),
            Identifier(self._install_id(region)),
            len(
                self._cache.recent_logins(
                    const.LOGIN_BUDGET_WINDOW_SECONDS, const.scope_region(region)
                )
            ),
        )

    @staticmethod
    def _answer_in_pending_login(
        region: str,
        pending: _PendingLogin,
        password: str,
        sha256_first: bool,
        *,
        verify_code: str | None,
        login_id: str | None,
    ) -> _LoginRequest:
        """The verification code answer sent inside ``pending``, as the app answers:
        its key identity and token, the password wrapped under the same key (its
        SHA-256 with ``sha256_first``) and ``ab``, no captcha fields."""
        request = _LoginRequest(
            identity=pending.identity,
            wrapped=crypto.rewrap_login_password(
                password, pending.client_public_key, pending.secret, sha256_first=sha256_first
            ),
            ab=pending.ab,
            answer={"verify_code": verify_code or "", "login_id": login_id or ""},
        )
        _LOGGER.info("%s answering the verification code inside the pending login", region)
        return request

    async def _login_identity(self, region: str, *, missing: str = "") -> _Identity:
        """The key-exchange identity a new login to ``region`` is sent under; ``missing``
        names the kept challenge context a challenge answer found none of."""
        if missing:
            _LOGGER.info("%s has no %s kept; answering with a new login", region, missing)
        return await self._key_exchange(
            self._host("openapi", region),
            const.KEY_EXCHANGE_PATH,
            const.MEGA_PRESET_KEY,
            region=region,
        )

    async def _check_account(
        self, region: str, identity: _Identity, ab: str, *, interactive: bool, count: bool = True
    ) -> bool:
        """The account check (``passport/validate_email``) a login sends first under its
        own identity, as the app does; whether the cloud asks for the password's
        SHA-256 (``enc_text`` ``sha2``, docs/protocol/cloud.md § Login).

        Counted in the region's login budget before it is sent (unless not ``count``: the
        resend of an attempt the gateway refused unread): the check and the login it
        precedes are one attempt. Every refusal stops the login, classified as a
        login's: a challenge code raises :class:`LoginChallengeError` (a captcha fetched
        only when ``interactive``), a throttle code or HTTP 429 starts the hold-off, a
        credential code raises :class:`AuthenticationError`, HTTP 401, a re-key answer
        and no answer raise as on any call. Code 26502 looks ``ab``'s cluster domain up
        again (:meth:`_follow_account_domain`) and checks once more there; any other
        body code raises :class:`CloudApiError`, recorded as the scope's refusal for an
        extra country when ``interactive``.
        """
        if count:
            await self._count_login(region)
        try:
            code, resp, data = await self._account_check_answer(region, identity, ab)
        except CloudApiError as err:
            if interactive and self._sets_scope_aside(region, err):
                await self._refuse_scope(region, err)
            raise
        if code in const.CAPTCHA_CODES or code in const.VERIFY_CODE_CODES:
            await self._note_challenge(region, resp, data, interactive=interactive)
            _LOGGER.info("%s account check needs a challenge answer (code %s)", region, code)
            if code in const.CAPTCHA_CODES:
                login_id = self._extract_login_id(resp, data)
                await self._raise_captcha_challenge(identity, code, login_id, request=interactive)
            await self._raise_verify_code_challenge(identity, code, resp, data, request=interactive)
        hashed = isinstance(data, Mapping) and data.get("enc_text") == const.ENC_TEXT_SHA256
        _LOGGER.debug(
            "%s account check: the login wraps %s",
            region,
            "the password's SHA-256 (enc_text sha2)" if hashed else "the password",
        )
        return hashed

    async def _account_check_answer(
        self, region: str, identity: _Identity, ab: str
    ) -> _LoginAnswer:
        """The account check's answer: success or a challenge code. A 26502 answer is
        followed once (:meth:`_follow_account_domain`), a second one raises
        :class:`CloudApiError`."""
        followed = False
        while True:
            answer = await self._call(
                self._host("passport", region),
                const.VALIDATE_EMAIL_PATH,
                {"email": self._email},
                identity,
                tolerate=_CHECK_TOLERATED,
            )
            code, resp, _data = answer
            if code != const.CloudCode.DOMAIN_MISMATCH:
                return answer
            if followed:
                raise CloudApiError(code, _message(resp), endpoint=const.VALIDATE_EMAIL_PATH)
            followed = True
            await self._follow_account_domain(region, ab)

    async def _follow_account_domain(self, region: str, ab: str) -> None:
        """After an account check answered 26502: make the cluster domain
        ``estimate_domain`` names for ``ab`` scope ``region``'s hosts, as the app reloads
        its domain before checking again. A domain of another cluster than the scope's
        (or none) raises :class:`CloudApiError` 26502: a scope never moves cluster."""
        domain = await self._estimate_domain(ab)
        named = const.region_from_mega_domain(domain)
        cluster = const.scope_region(region)
        if named != cluster:
            _LOGGER.warning(
                "%s account check: the account is on another cluster domain (%s, region %s) "
                "for ab %s; not followed",
                region,
                domain,
                named,
                ab,
            )
            raise CloudApiError(
                int(const.CloudCode.DOMAIN_MISMATCH),
                f"the {region} account check names another cluster ({named}); not followed",
                endpoint=const.VALIDATE_EMAIL_PATH,
            )
        _LOGGER.info("%s account check: domain %s for ab %s; checking again", region, domain, ab)
        self._cache.cloud_session(region)["mega_domain"] = domain
        await self._cache.async_save()

    async def _count_login(self, region: str) -> None:
        """Count a login attempt in ``region``'s budget before any of it is sent (one
        that times out may still have landed)."""
        self._cache.note_login(const.LOGIN_BUDGET_WINDOW_SECONDS, const.scope_region(region))
        await self._cache.async_save()

    def _reset_login_wait(self, region: str) -> None:
        """Before a login a caller asks for: ``region``'s next wait is the first again."""
        self._cache.cloud_sessions().get(region, {}).pop(_LOGIN_WAIT_KEY, None)

    def _next_login_wait(self, region: str) -> float:
        """How long the library sends no login of its own to ``region`` after this one,
        unless a call is accepted: twice the wait before it, if one is kept."""
        last = self._cache.cloud_sessions().get(region, {}).get(_LOGIN_WAIT_KEY)
        if not isinstance(last, (int, float)) or isinstance(last, bool):
            return const.UNTRIED_SESSION_SECONDS
        longest = const.UNTRIED_SESSION_MAX_SECONDS
        return min(max(2 * last, const.UNTRIED_SESSION_SECONDS), longest)

    def _untried_code_session(self, region: str) -> bool:
        """Whether ``region`` has a session of a login that needed an e-mailed code, and the
        cloud has answered no whole device list on it."""
        section = self._cache.cloud_sessions().get(region, {})
        return (
            section.get(_CODE_LOGIN_KEY) is True
            and _UNTRIED_KEY in section
            and self._usable_session_cached(region)
        )

    def _next_login_in(self, region: str) -> float | None:
        """Seconds left of ``region``'s wait for a login of the library's own; None when
        none runs, and for a session only a login a caller asks for replaces."""
        if self._untried_code_session(region):
            return None
        return _login_wait_left(self._cache.cloud_sessions().get(region, {}).get(_UNTRIED_KEY))

    def _login_refused(self, region: str, err: _SessionExpiredError) -> LoginRefusedError:
        """``err``, the answer to a request of a login to ``region``, as the public error."""
        held = self._usable_session_cached(region)
        return LoginRefusedError(
            f"the cloud refused the {region} login itself ({err})",
            code=err.code,
            next_login_in=None if held else self._next_login_in(region),
            scope=region,
        )

    def _raise_if_login_waits(self, region: str) -> None:
        """Refuse the library's own login to ``region``, which has no usable session, too
        soon after a refused one."""
        left = self._next_login_in(region)
        if left is not None:
            raise LoginRefusedError(
                f"the cloud refused the last {region} login; "
                f"not logging in by itself for {left:.0f}s",
                next_login_in=left,
                scope=region,
            )

    def _settled_ab(self, region: str, wanted: str) -> str:
        """The ``ab`` a new login to ``region`` sends: ``wanted``, or the ``ab`` the
        scope's cached session settled on after the cloud refused ``wanted`` there with a
        plain body code."""
        settled = self._cache.cloud_sessions().get(region, {})
        if (
            settled.get(_AB_WANTED_KEY) == wanted
            and settled.get(_AB_KEY) not in (None, wanted)
            and _AB_OPEN_KEY not in settled
        ):
            # The cloud refused this country for the scope before: send the ab it took.
            ab = str(settled[_AB_KEY])
            _LOGGER.info("%s login with ab %s, as the refused ab %s settled", region, ab, wanted)
            return ab
        return wanted

    async def _send_new_login(
        self, region: str, request: _LoginRequest, *, fallback: bool, interactive: bool
    ) -> tuple[_LoginRequest, _LoginAnswer]:
        """Send a new login; returns the request as last sent and its answer.

        A refusal with a plain body code (a :class:`CloudApiError` of no subclass) of
        an extra country's scope is recorded (:meth:`_sets_scope_aside`) and raised as
        ``_ScopeRefusedError`` when ``interactive``. Of a region scope, with ``fallback``,
        it is sent once more with the region as ``ab`` (after the hold-off check), unless
        that was the ``ab`` already. Every other refusal propagates; a re-key answer to the
        fallback carries its ``ab`` (``fallback_ab``).
        """
        try:
            return request, await self._send_login_request(request)
        except CloudApiError as err:
            if interactive and self._sets_scope_aside(region, err):
                await self._refuse_scope(region, err)
            fallback_ab = region if const.scope_country(region) is None else None
            if not (
                fallback
                and fallback_ab
                and request.ab != fallback_ab
                and type(err) is CloudApiError
            ):
                raise
            _LOGGER.warning(
                "%s login with ab %s refused (%s); logging in with ab %s",
                region,
                request.ab,
                err,
                fallback_ab,
            )
            self._raise_if_held_off(login=True, region=region)
            await self._count_login(region)  # a second login; the same check's answer holds
            request = replace(request, ab=fallback_ab)
            try:
                return request, await self._send_login_request(request)
            except _RekeyRequiredError as rekey:
                rekey.fallback_ab = fallback_ab
                raise

    async def _send_login_request(self, request: _LoginRequest) -> _LoginAnswer:
        """Send ``request`` as one ``passport/login`` (:meth:`_send_login`)."""
        return await self._send_login(request.identity, request.wrapped, request.ab, request.answer)

    async def _handle_login_refusal(
        self,
        region: str,
        err: AuthenticationError | CloudApiError,
        password: str,
        *,
        answering: bool,
        sent: bool = False,
    ) -> None:
        """Act on a login's (or its account check's) credential or re-key refusal
        ``err``; the caller re-raises it.

        A refused verification code answer (``answering``) drops the scope's pending
        login and raises :class:`LoginVerificationError`, the password kept. Else a
        credential rejection (not an expired session) forgets the cached password, and one
        that names the password ``sent`` is remembered, so that the library does not send it
        again by itself. When a waiting country's login met it, the password is kept, as the
        countries in use log in with it, and remembered for that country only.
        """
        if answering:
            # The challenge's login accepted this password: the answer failed, not it.
            await self._drop_pending_login(region)
            _LOGGER.warning(
                "%s cloud refused the verification code answer (%s); the password is kept",
                region,
                err,
            )
            raise LoginVerificationError(
                f"the cloud refused the {region} verification code answer: {err}",
                code=getattr(err, "code", 0),
                region=region,
            ) from err
        if not isinstance(err, AuthenticationError):
            return
        named = sent and getattr(err, "code", None) in const.PASSWORD_REFUSED_CODES
        if region in self._waiting_scopes():
            if named and region not in self._trying:  # a try changes no later start
                held = await asyncio.to_thread(
                    with_password, self._refused_passwords(region), password
                )
                cloud = self._cache.section("cloud")
                cloud.setdefault(_REFUSED_PASSWORDS_KEY, {})[region] = held
                await self._cache.async_save()
            return
        if not isinstance(err, _SessionExpiredError):
            # Never sent again unattended: each failure counts toward the account lock.
            if self._cache.password == password:
                _LOGGER.warning("the cloud rejected the cached password; forgetting it")
                self._cache.drop_password()
            if named:
                await self._cache.async_refuse_password(password)
            await self._cache.async_save()

    async def _raise_if_login_challenged(
        self,
        region: str,
        request: _LoginRequest,
        answer: _LoginAnswer,
        *,
        answered: _PendingLogin | None,
        interactive: bool,
    ) -> None:
        """Raise what a login ``answer`` asks instead of a session: a captcha or an
        e-mailed code (a challenge code, or code 0 with a pending two-step
        ``fa_info.step``) as :class:`LoginChallengeError`, no data as
        :class:`EmptyResponseError`. ``answered`` is the pending login an answer was
        sent inside."""
        code, resp, data = answer
        if code in const.CAPTCHA_CODES or code in const.VERIFY_CODE_CODES:
            await self._note_challenge(region, resp, data, interactive=interactive)
        if code in const.CAPTCHA_CODES:
            _LOGGER.info("%s login needs a captcha (code %s)", region, code)
            await self._raise_captcha_challenge(
                request.identity, code, self._extract_login_id(resp, data), request=interactive
            )
        if code in const.VERIFY_CODE_CODES:
            _LOGGER.info("%s login needs an e-mailed verification code (code %s)", region, code)
            await self._raise_verify_code_kept(
                region, request, code, answer, answered=answered, interactive=interactive
            )
        if not data:
            raise EmptyResponseError(code, "login returned no data", endpoint=const.LOGIN_PATH)
        step = _two_step(data)
        if step in const.VERIFY_CODE_CODES:
            # Code 0 with ``fa_info.step`` 26052: two-step verification is pending and
            # the token in this answer is not a session yet.
            await self._note_challenge(region, resp, data, interactive=interactive)
            _LOGGER.info(
                "%s login needs an e-mailed verification code (fa_info step %s)", region, step
            )
            await self._raise_verify_code_kept(
                region, request, step, answer, answered=answered, interactive=interactive
            )

    async def _raise_verify_code_kept(
        self,
        region: str,
        request: _LoginRequest,
        code: int,
        answer: _LoginAnswer,
        *,
        answered: _PendingLogin | None,
        interactive: bool,
    ) -> NoReturn:
        """Keep the pending login of a verify-code challenge (:meth:`_keep_pending_login`),
        then raise the challenge with ``code`` (:meth:`_raise_verify_code_challenge`)."""
        _code, resp, data = answer
        await self._keep_pending_login(
            region,
            request.identity,
            request.wrapped,
            request.ab,
            data,
            answered=answered,
            interactive=interactive,
        )
        await self._raise_verify_code_challenge(
            request.identity, code, resp, data, request=interactive
        )

    async def _finish_login(
        self,
        region: str,
        request: _LoginRequest,
        answer: _LoginAnswer,
        *,
        wanted: str,
        password: str,
    ) -> None:
        """Make a successful login ``answer`` ``region``'s session: clear its challenge,
        pending login and refusal, store the session with the ``ab`` sent and
        ``wanted``, cache ``password`` and save. A ``password`` other than the cached one ends
        each waiting country's refusal of a password."""
        _code, _resp, data = answer
        if self._challenge_region == region:
            self._challenge_region = None
        for key in (_CHALLENGES_KEY, _PENDING_KEY, _REFUSED_KEY, _REFUSED_PASSWORDS_KEY):
            if isinstance(entries := self._cache.section("cloud").get(key), dict):
                entries.pop(region, None)
        self._store_session(
            request.identity, _mapping(data, const.LOGIN_PATH), ab=request.ab, ab_wanted=wanted
        )
        if request.answer.get("verify_code"):
            self._cache.cloud_session(region)[_CODE_LOGIN_KEY] = True
        if password != self._cache.password:
            for scope, record in self._cloud_entries(_REFUSED_KEY).items():
                if record.get(_REASON_KEY) == CountryRefusal.PASSWORD:
                    del self._cache.section("cloud")[_REFUSED_KEY][scope]
        self._cache.set_password(password)
        await self._cache.async_save()

    async def _send_login(
        self,
        identity: _Identity,
        wrapped: crypto.LoginPassword,
        ab: str,
        answer: Mapping[str, str],
    ) -> tuple[int, dict[str, Any], Any]:
        """Send one ``passport/login`` with the ``wrapped`` password, ``ab`` and the
        challenge ``answer`` fields (the caller counted it in the login budget)."""
        region = identity.region
        _LOGGER.debug(
            "login: %s wrapped under an ECDH key (client public key %s, "
            "ECDH secret %s, ciphertext %s)",
            "SHA-256 of the password" if wrapped.sha256_first else "password",
            wrapped.client_public_key,
            Credential(wrapped.secret),
            Credential(wrapped.encrypted),
        )
        payload = {
            "email": self._email,
            "password": wrapped.encrypted,
            "ab": ab,
            "client_secret_info": {"public_key": wrapped.client_public_key},
            **answer,
        }
        return await self._call(
            self._host("passport", region),
            const.LOGIN_PATH,
            payload,
            identity,
            tolerate=const.VERIFY_CODE_CODES | const.CAPTCHA_CODES,
        )

    def _usable_session_cached(self, region: str) -> bool:
        cached = self._cached_session(region)
        return cached is not None and self._session_usable(cached[3])

    def _all_sessions_cached(self) -> bool:
        """Whether every scope the next device list asks has a usable cached session."""
        return all(self._usable_session_cached(r) for r in self.regions_to_list())

    def _login_possible(self) -> bool:
        """Whether a login to some login scope could be sent now: a password at hand (or
        a prompt) and :meth:`_login_allowed`."""
        return self._password_at_hand() and self._login_allowed()

    def _login_allowed(self) -> bool:
        """Whether some login scope's cluster has no login hold-off or spent budget; any
        cluster while a changed login country's is not known."""
        waiting = self._countries_waiting()
        unknown = self._login_country_changed() and None in waiting.values()
        for region in const.REGIONS if unknown else self.login_scopes():
            try:
                self._raise_if_held_off(login=True, region=region)
            except RateLimitedError:
                continue
            return True
        return False

    def _password_at_hand(self, *, prompt: bool = True) -> bool:
        """Whether a login has a password without asking anyone: a given string (none when
        eufy refused it), a cached one, or (with ``prompt``) a callable that produces one."""
        source = self._password
        if self._refused_before(source):
            return False
        return bool(
            (isinstance(source, str) and source)
            or self._cache.password
            or (prompt and callable(source))
        )

    def _refused_before(self, password: PasswordSource | None) -> bool:
        """Whether ``password`` is a string that only a login a person asks for sends again."""
        return not self.by_user and self._cache.password_refused(password)

    def _raise_if_refused(self, password: PasswordSource | None) -> None:
        if self._refused_before(password):
            raise _PasswordUnsentError(
                "eufy refused this password before, so it was not sent again; sign in with the "
                "right one (async_reauthenticate) or send it once more (async_login(force=True))"
            )

    async def _login_password(self) -> tuple[str, str]:
        """The password to log in with and where it came from ("given", "cached", "callable").

        The one given wins, else the cached one, else the callable's. Cached
        passwords let a lost session (an expiry, a cache version change) log in
        again unattended. One eufy refused before is not sent (:attr:`by_user`).
        """
        source = self._password
        self._raise_if_refused(source)
        if isinstance(source, str) and source:
            return source, "given"
        if cached := self._cache.password:
            return cached, "cached"
        if callable(source):
            password = await source()
            await asyncio.to_thread(self._cache.password_refused, password)
            self._raise_if_refused(password)
            return password, "callable"
        raise AuthenticationError("no password: none was given and none is cached")

    async def _note_challenge(
        self, region: str, resp: Mapping[str, Any], data: object, *, interactive: bool
    ) -> None:
        """Record ``region`` as the scope whose challenge an answer goes to, here and in
        the cache with its ``login_id``, so a new instance answers there too."""
        if not interactive:
            return
        if region in self._trying:
            self._trial_asks = region
        else:
            self._challenge_region, self._trial_asks = region, None
        pending = self._cache.section("cloud").setdefault(_CHALLENGES_KEY, {})
        pending[region] = self._extract_login_id(resp, data)
        await self._cache.async_save()

    def _pending_login(self, region: str) -> _PendingLogin | None:
        """``region``'s kept pending login while it has not lapsed, else None."""
        entries = self._cache.section("cloud").get(_PENDING_KEY)
        entry = entries.get(region) if isinstance(entries, dict) else None
        pending = _PendingLogin.from_cache(entry, region)
        if pending is None or pending.expires_at <= time.time():
            return None
        return pending

    async def _keep_pending_login(
        self,
        region: str,
        identity: _Identity,
        wrapped: crypto.LoginPassword,
        ab: str,
        data: object,
        *,
        answered: _PendingLogin | None,
        interactive: bool,
    ) -> None:
        """Keep the pending login a verify-code challenge opened, for its answer.

        Kept when the login answer carries a pending ``auth_token`` (the challenge's key
        identity, that token and user id, the password wrap, ``ab``), for
        :data:`~.const.PENDING_LOGIN_TTL_SECONDS`. A challenge without a token drops an
        earlier one, unless it answers an answer sent inside it (a wrong code), which
        leaves it. Only for an ``interactive`` login.
        """
        if not interactive:
            return
        token, user_id = _pending_token(data)
        entries = self._cache.section("cloud").setdefault(_PENDING_KEY, {})
        if token is None:
            if answered is None:
                entries.pop(region, None)
                await self._cache.async_save()
            return
        pending = _PendingLogin(
            identity=_Identity(
                key_ident=identity.key_ident,
                shared_key=identity.shared_key,
                auth_token=token,
                user_id=user_id,
                region=identity.region,
            ),
            client_public_key=wrapped.client_public_key,
            secret=wrapped.secret,
            ab=ab,
            expires_at=time.time() + const.PENDING_LOGIN_TTL_SECONDS,
        )
        entries[region] = pending.to_cache()
        await self._cache.async_save()
        _LOGGER.debug(
            "%s pending login kept: key_ident %s, auth_token %s, ECDH secret %s",
            region,
            Identifier(identity.key_ident),
            Secret(token),
            Credential(wrapped.secret),
        )

    async def _drop_pending_login(self, region: str) -> None:
        """Forget ``region``'s pending login and its challenge (here and in the cache)."""
        if self._challenge_region == region:
            self._challenge_region = None
        for key in (_CHALLENGES_KEY, _PENDING_KEY):
            if isinstance(entries := self._cache.section("cloud").get(key), dict):
                entries.pop(region, None)
        await self._cache.async_save()

    def _challenge_scope(self, login_id: str | None) -> str | None:
        """The scope a challenge answer goes to: this instance's last challenge, else
        the cached one whose ``login_id`` is ``login_id``, else the only one cached;
        None when none of them is a login scope or a waiting country's."""
        scopes = [*self.login_scopes(), *self._waiting_scopes()]
        if self._challenge_region in scopes:
            return self._challenge_region
        stored = self._cache.section("cloud").get(_CHALLENGES_KEY)
        pending: dict[str, object] = (
            {s: lid for s, lid in stored.items() if s in scopes} if isinstance(stored, dict) else {}
        )
        if login_id and (match := [s for s, lid in pending.items() if lid == login_id]):
            return match[-1]
        return next(iter(pending)) if len(pending) == 1 else None

    async def _raise_verify_code_challenge(
        self,
        identity: _Identity,
        code: int,
        resp: Mapping[str, Any],
        data: object,
        *,
        request: bool = True,
    ) -> NoReturn:
        """Ask for the login code with the answer's pending token (only with
        ``request``), then raise the challenge.

        The pending token is used for this one request and never stored as a session.
        A failed request still raises the challenge, with ``code_requested`` False.
        """
        requested = False
        token, user_id = _pending_token(data)
        if request and token is not None:
            pending = _Identity(
                key_ident=identity.key_ident,
                shared_key=identity.shared_key,
                auth_token=token,
                user_id=user_id,
                region=identity.region,
            )
            try:
                await self._call(
                    self._host("push", identity.region),
                    const.SEND_VERIFY_CODE_PATH,
                    {
                        "transaction": str(int(time.time() * 1000)),
                        "message_type": const.VERIFY_CODE_BY_EMAIL,
                        "biz_type": const.VERIFY_CODE_BIZ_LOGIN,
                        "captcha_id": "",
                        "answer": "",
                    },
                    pending,
                )
            except EufySecurityError as err:
                _LOGGER.warning(
                    "%s cloud refused to e-mail a login verification code: %s", identity.region, err
                )
            else:
                requested = True
                _LOGGER.info("%s cloud asked to e-mail a login verification code", identity.region)
        raise LoginChallengeError(
            "verify_code",
            login_id=self._extract_login_id(resp, data),
            code=code,
            region=identity.region,
            code_requested=requested,
        )

    async def _raise_captcha_challenge(
        self, identity: _Identity, code: int, login_id: str, *, request: bool = True
    ) -> None:
        """Keep ``identity`` for the answer and fetch a captcha under it (only with
        ``request``), then raise the challenge."""
        cid, image = "", ""
        if request:
            await self._keep_captcha(identity)
            cid, image = await self._fetch_captcha(identity)
        raise LoginChallengeError(
            "captcha",
            login_id=login_id,
            captcha_id=cid,
            captcha_image=image,
            code=code,
            region=identity.region,
        )

    async def _fetch_captcha(self, identity: _Identity) -> tuple[str, str]:
        """Fetch a fresh captcha; returns ``(captcha_id, data-URI image)``."""
        _code, _resp, data = await self._call(
            self._host("passport", identity.region),
            const.CAPTCHA_PATH,
            None,
            identity,
        )
        data = _mapping(data or {}, const.CAPTCHA_PATH)
        cid = str(data.get("captcha_id") or "")
        item = str(data.get("item") or "")
        image = item if item.startswith("data:") else f"data:image/png;base64,{item}"
        _LOGGER.debug("fetched captcha %s (%d-char image)", Credential(cid), len(image))
        return cid, image

    def _kept_captcha(self, region: str) -> _Identity | None:
        """The key identity ``region``'s captcha challenge was fetched under while it has
        not lapsed, else None."""
        entries = self._cache.section("cloud").get(_PENDING_KEY)
        entry = entries.get(region) if isinstance(entries, dict) else None
        if not isinstance(entry, Mapping) or entry.get("kind") != _CAPTCHA_KIND:
            return None
        key_ident, shared_key = entry.get("key_ident"), entry.get("shared_key")
        expires_at = entry.get("expires_at")
        texts_ok = all(isinstance(text, str) and text for text in (key_ident, shared_key))
        if not texts_ok or not isinstance(expires_at, (int, float)):
            return None
        if expires_at <= time.time():
            return None
        return _Identity(key_ident=str(key_ident), shared_key=str(shared_key), region=region)

    async def _keep_captcha(self, identity: _Identity) -> None:
        """Keep the key identity a captcha is fetched under as its scope's challenge
        context, for :data:`~.const.PENDING_LOGIN_TTL_SECONDS`: the answer is sent under
        it, as the app sends the fetch and the answer under one identity."""
        entries = self._cache.section("cloud").setdefault(_PENDING_KEY, {})
        entries[identity.region] = {
            "kind": _CAPTCHA_KIND,
            "key_ident": identity.key_ident,
            "shared_key": identity.shared_key,
            "expires_at": time.time() + const.PENDING_LOGIN_TTL_SECONDS,
        }
        await self._cache.async_save()
        _LOGGER.debug(
            "%s captcha challenge kept: key_ident %s",
            identity.region,
            Identifier(identity.key_ident),
        )

    async def _note_login_rekey(self, region: str, err: _RekeyRequiredError, *, kept: bool) -> None:
        """Before a login is sent again under a new key exchange: log the re-key answer
        ``err`` and, for a captcha answer under its ``kept`` identity, forget that identity
        (the gateway no longer knows it); the challenge's scope stays the one an answer
        goes to."""
        _LOGGER.info(
            "the %s cloud gateway no longer knows the %s key identity (%s); "
            "sending the login again under a new key exchange",
            region,
            "captcha challenge's" if kept else "login's",
            err,
        )
        if not kept:
            return
        if isinstance(entries := self._cache.section("cloud").get(_PENDING_KEY), dict):
            entries.pop(region, None)
        await self._cache.async_save()

    @staticmethod
    def _extract_login_id(resp: Mapping[str, Any], data: object) -> str:
        for source in (data if isinstance(data, Mapping) else {}, resp):
            value = source.get("login_id")
            if isinstance(value, str) and value:
                return value
        return ""

    def _store_session(
        self, identity: _Identity, data: Mapping[str, Any], *, ab: str, ab_wanted: str
    ) -> None:
        """Make ``data``'s token ``identity``'s session and cache it with the ``ab`` it
        was made with and the ``ab`` asked for."""
        token = data.get("auth_token") or data.get("token")
        if not isinstance(token, str) or not token:
            raise AuthenticationError("login succeeded but carried no auth token")
        identity.auth_token = token
        identity.user_id = _login_user_id(data)
        region = identity.region
        wait = self._next_login_wait(region)
        identity.untried_until = time.time() + wait
        self._identities[region] = identity

        expires_at = data.get("token_expires_at")
        ttl = time.time() + const.DEFAULT_SESSION_TTL
        if (
            isinstance(expires_at, (int, float))
            and not isinstance(expires_at, bool)
            and expires_at > time.time()
        ):
            ttl = float(expires_at)
        mega_domain = data.get("mega_domain") or data.get("domain")
        country_code = data.get("country_code")

        cloud = self._cache.cloud_session(region)
        install_id = cloud.get(_INSTALL_ID_KEY)
        cloud.clear()
        if install_id is not None:
            cloud[_INSTALL_ID_KEY] = install_id
        cloud.update(
            {
                "key_ident": identity.key_ident,
                "shared_key": identity.shared_key,
                "auth_token": token,
                "user_id": identity.user_id,
                "expires_at": ttl,
                _UNTRIED_KEY: identity.untried_until,
                _LOGIN_WAIT_KEY: wait,
                _AB_KEY: ab,
                _AB_WANTED_KEY: ab_wanted,
            }
        )
        if isinstance(mega_domain, str) and mega_domain:
            cloud["mega_domain"] = mega_domain
        if isinstance(country_code, str) and country_code:
            cloud["country_code"] = country_code
        nick_name = data.get(_NICK_NAME_KEY)
        if isinstance(nick_name, str) and nick_name.strip():
            cloud[_NICK_NAME_KEY] = nick_name
        _LOGGER.info(
            "%s cloud login ok (user %s, token expires %s, ab %s, mega_domain %r, country_code %r)",
            region,
            redact(identity.user_id),
            _epoch(ttl),
            ab,
            mega_domain,
            country_code,
        )
        _LOGGER.debug(
            "new session: key_ident %s, shared_key %s, auth_token %s",
            Identifier(identity.key_ident),
            Secret(identity.shared_key),
            Secret(token),
        )

    async def _drop_session_if_current(
        self, failed: _Identity, ended: SessionState = SessionState.ENDED
    ) -> None:
        """Forget ``failed`` — unless another task has already replaced it — and save;
        the scope's section records why (``ended``) until its next login.

        Concurrent calls can all fail on the same expired token; only the first may
        drop it, or a later one would wipe the session the first just logged in.
        """
        region = failed.region
        if not failed.same_session(self._identities.get(region)):
            return  # already dropped, or replaced by a newer login
        _LOGGER.debug(
            "dropping the %s cloud session (key_ident %s)", region, Identifier(failed.key_ident)
        )
        cloud = self._cache.cloud_session(region)
        del self._identities[region]
        for key in ("auth_token", "key_ident", "shared_key", "expires_at", _UNTRIED_KEY):
            cloud.pop(key, None)
        cloud[_ENDED_KEY] = str(ended)
        await self._cache.async_save()

    @property
    def session_untried(self) -> bool:
        """Whether :attr:`region`'s session is not accepted yet: the cloud has accepted no
        call on it since its login or, when that login needed an e-mailed code, answered no
        whole device list."""
        region = self.region
        return (
            self._cached_session(region) is not None
            and self._cache.cloud_sessions().get(region, {}).get(_UNTRIED_KEY) is not None
        )

    @property
    def session_replaced(self) -> bool:
        """Whether another client's login ended the session; cleared by ``async_login(force=True)``."""
        return self._cache.replaced_at is not None

    def _raise_if_replaced(self) -> None:
        if self.session_replaced:
            raise SessionReplacedError(
                "another client logged in with this account; not logging in again automatically",
                code=const.CloudCode.SESSION_REPLACED,
            )

    async def _mark_replaced(self, failed: _Identity) -> None:
        """Latch the kick-out (persisted) and forget ``failed``, unless a newer login replaced
        it or it is a waiting or a removed country's: the others keep their sessions."""
        if not failed.same_session(self._identities.get(failed.region)) or failed.region in (
            *self._waiting_scopes(),
            *self._removed_scopes(),
        ):
            return
        self._cache.set_replaced()
        _LOGGER.warning(
            "another client logged in with this eufy account and ended this session; "
            "not logging in again until asked to"
        )
        await self._drop_session_if_current(failed, SessionState.REPLACED)

    async def _ensure_session(self, region: str, *, login: bool = True) -> _Identity:
        """``region``'s live session: the one held, the cached one, or a new login.

        Without ``login``, or for a country not asked for any more (:meth:`_removed_scopes`),
        no usable session raises :class:`NoCachedSessionError`. A login too soon after a
        refused one raises :class:`LoginRefusedError`.
        """
        self._raise_if_replaced()
        identity = self._identities.get(region)
        if identity is not None and identity.auth_token:
            return identity
        async with self._login_lock:
            self._raise_if_replaced()
            # Re-check: another task may have logged in while this one waited.
            identity = self._identities.get(region)
            if not (identity and identity.auth_token) and not self._load_cached_session(region):
                if not login or region in self._removed_scopes():
                    raise NoCachedSessionError(
                        f"no usable {region} cloud session cached; not logging in"
                    )
                self._raise_if_refused(self._password)
                self._raise_if_login_waits(region)
                if region in self._waiting_scopes() and self._country_refusal(region) is not None:
                    self._raise_scope_refused(region)
                await self._resolve_login_country(retry=True)
                await self._do_login(region, verify_code=None, captcha_id=None, captcha_answer=None)
            identity = self._identities.get(region)
        if identity is None:  # pragma: no cover — login raises rather than return
            raise AuthenticationError("no cloud session after login")
        return identity

    async def _with_session[T](
        self, operation: Callable[[_Identity], Awaitable[T]], region: str, *, login: bool = True
    ) -> T:
        """Run ``operation`` on ``region``'s session, retrying once for each recoverable refusal.

        A session-expired code costs one re-login, unless the session is not accepted yet
        (:meth:`_is_untried`): then
        :class:`SessionRejectedError` is raised, the session is kept and nothing logs in,
        since another login would only spend another attempt (and an e-mailed code). A
        re-key answer (HTTP 463, body 463 / 4404: the gateway forgot the key identity)
        costs one new key exchange on the same auth token, never a login, and a second
        refusal (the exchange's own included)
        raises :class:`KeyExchangeRefusedError`; the exchange's other answers are mapped
        as the call's. A credential rejection, a throttle, a session
        another client took over, or any other failure propagates at once.

        Without ``login`` nothing logs in: no usable session, or one the cloud answers
        as expired, raises :class:`NoCachedSessionError` (not an
        :class:`AuthenticationError`), the session left for the next ordinary call; a
        credential rejection still propagates as above. So does every call for a country not
        asked for any more (:meth:`_removed_scopes`), also when another client took its
        session over.
        """
        identity = await self._ensure_session(region, login=login)
        # The re-key runs inside the try: its exchange's answers take the same mapping.
        rekey: _RekeyRequiredError | None = None
        rekeyed = relogged = False
        while True:
            try:
                if rekey is not None:
                    identity = await self._rekey(identity, rekey)
                    rekey = None
                result = await operation(identity)
                self._note_accepted(identity)
                return result
            except SessionReplacedError as err:
                if region in self._removed_scopes():
                    if not self._is_untried(identity):
                        await self._drop_session_if_current(identity, SessionState.REPLACED)
                    raise _no_session_error(region, err) from err
                await self._mark_replaced(identity)
                raise
            except _RekeyRequiredError as err:
                if rekeyed:
                    raise err.refused() from err
                rekeyed, rekey = True, err
            except _SessionExpiredError as err:
                removed = region in self._removed_scopes()
                if removed and not self._is_untried(identity):
                    await self._drop_session_if_current(identity)
                if removed or not login:
                    raise _no_session_error(region, err) from err
                if self._is_untried(identity):
                    raise self._session_rejected(region, err) from err
                if relogged:
                    raise SessionRejectedError(
                        str(err), code=err.code, next_login_in=0.0, scope=region
                    ) from err
                relogged = True
                rekey = None  # a login brings its own key identity
                _LOGGER.info("cloud session no longer accepted (%s); logging in once more", err)
                await self._drop_session_if_current(identity)
                identity = await self._ensure_session(region)

    def _session_rejected(self, region: str, err: _SessionExpiredError) -> SessionRejectedError:
        """The error of a session of ``region`` that stays although the cloud refuses it."""
        left = self._next_login_in(region)
        if left is None and not self._untried_code_session(region):
            left = 0.0
        return SessionRejectedError(
            f"the cloud refuses the session the last {region} login gave ({err}); "
            "not logging in again",
            code=err.code,
            next_login_in=left,
            scope=region,
        )

    async def async_refused_sessions(self) -> list[SessionRejectedError]:
        """The sessions the cloud still refuses, as the error an ordinary call raises for
        each (its ``scope``; ``next_login_in`` None: a new login needs an e-mailed code).

        Asks the whole device list on the session of :attr:`region` and of each scope of
        :meth:`regions_to_list` that is not accepted yet; one the cloud serves is accepted.
        A country not asked for any more is left out: no login to it is wanted.
        Never logs in, and neither stores the lists nor changes :attr:`device_list_source`
        and its companions. A list refused with another body code does not count and is
        logged; every other failure raises.
        """
        refused: list[SessionRejectedError] = []
        removed = self._removed_scopes()
        for scope in dict.fromkeys((self.region, *self.regions_to_list())):
            section = self._cache.cloud_sessions().get(scope, {})
            if (
                scope in removed
                or _UNTRIED_KEY not in section
                or not self._usable_session_cached(scope)
            ):
                continue
            try:
                await self._account_entries(scope, login=False)
            except NoCachedSessionError as err:
                if isinstance(err.__cause__, _SessionExpiredError):
                    refused.append(self._session_rejected(scope, err.__cause__))
            except KeyExchangeRefusedError:
                raise
            except CloudApiError as err:
                _LOGGER.warning("the %s device list could not be checked: %s", scope, err)
        return refused

    def _is_untried(self, identity: _Identity) -> bool:
        """Whether ``identity`` is still its region's session, is not accepted yet, and the
        library does not log in again yet: :attr:`_Identity.untried`, or always when its
        login needed an e-mailed code."""
        current = self._identities.get(identity.region)
        if current is None or not identity.same_session(current):
            return False
        return current.untried or self._untried_code_session(identity.region)

    def _note_accepted(self, identity: _Identity, *, listed: bool = False) -> None:
        """The cloud accepted a call on ``identity``'s session (``listed``: every request of
        a device list). The session is accepted then, and a later refusal means it ended; one
        whose login needed an e-mailed code only when ``listed``, since another call does not
        show that the cloud serves the list on it. The cached mark goes with the call's own
        save, else with one of its own shortly after, which the call does not wait for."""
        current = self._identities.get(identity.region)
        if current is None or current.untried_until is None or not identity.same_session(current):
            return
        section = self._cache.cloud_session(identity.region)
        if not listed and section.get(_CODE_LOGIN_KEY) is True:
            return
        current.untried_until = None
        for key in (_UNTRIED_KEY, _LOGIN_WAIT_KEY, _CODE_LOGIN_KEY):
            section.pop(key, None)
        self._cache.schedule_save(const.ACCEPTED_SESSION_SAVE_DELAY)

    async def _rekey(self, failed: _Identity, err: _RekeyRequiredError) -> _Identity:
        """A new key identity for the session of ``failed``, keeping its auth token.

        The app's answer to HTTP 463: a new key exchange on the login realm, then the
        same request again. Concurrent callers share one exchange; one that finds the
        session already replaced (re-keyed or logged in by another task) uses that.
        """
        region = failed.region
        async with self._login_lock:
            current = self._identities.get(region)
            if current is not None and current.auth_token and not failed.same_session(current):
                return current
            _LOGGER.info(
                "the cloud gateway no longer knows this key identity (%s); "
                "running a new key exchange on the same session, no login",
                err,
            )
            # A re-key answer to the exchange itself reaches the caller's refusal mapping.
            fresh = await self._key_exchange(
                self._host("openapi", region),
                const.KEY_EXCHANGE_PATH,
                const.MEGA_PRESET_KEY,
                region=region,
            )
            fresh.auth_token = failed.auth_token
            fresh.user_id = failed.user_id
            fresh.untried_until = failed.untried_until
            self._identities[region] = fresh
            self._cache.cloud_session(region).update(
                {"key_ident": fresh.key_ident, "shared_key": fresh.shared_key}
            )
            await self._cache.async_save()
            return fresh

    # ── devices, owner id ────────────────────────────────────────────────────

    async def async_get_devices(
        self, *, refresh: bool = False, rescan_regions: bool = False, login: bool = True
    ) -> list[CloudDevice]:
        """Every device on the account (``app/house/get_devs_list``), cached.

        Returns the cached list unless ``refresh`` or ``rescan_regions`` is set,
        nothing is cached, or the cache does not match the login scopes: a scope of
        :meth:`regions_to_list` was never listed, or a cached device names a scope that
        is no longer one (``rescan_regions``: see :meth:`async_fetch_devices`). A
        refresh that cannot reach the cloud (a network error or a throttle), or finds only
        ended sessions of countries not asked for any more, falls back to the cache when
        there is one, so a Home Assistant restart during a cloud
        outage still comes up. A refusal from the cloud itself (a kick-out, a key
        identity a new key exchange did not restore, a credential or body-code error)
        always raises. :meth:`async_fetch_devices` never falls back; ``login`` is passed
        to it.
        """
        if not (refresh or rescan_regions):
            cached = self._cache.cached_devices()
            if cached is not None and self._cache_covers_scopes(cached):
                _LOGGER.debug("device list from the cache (%d devices)", len(cached))
                self.device_list_source = "cache"
                self.device_list_order = self._lists_stored
                return [CloudDevice.from_api(d) for d in cached]
        try:
            return await self.async_fetch_devices(rescan_regions=rescan_regions, login=login)
        except (CommunicationError, RateLimitedError, NoCachedSessionError) as err:
            cached = self._cache.cached_devices()
            if cached is None or (not login and isinstance(err, NoCachedSessionError)):
                raise
            _LOGGER.warning("device list refresh failed (%s); using the cached list", err)
            self.device_list_source = "fallback"
            self.device_list_order = self._lists_stored
            return [CloudDevice.from_api(d) for d in self._in_scope(cached)]

    def cached_devices(self) -> list[CloudDevice]:
        """The cached device list of the scopes in use; sends nothing."""
        return [CloudDevice.from_api(d) for d in self._in_scope(self._cache.cached_devices() or ())]

    def _in_scope(self, cached: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
        """``cached`` without the devices of scopes that are no login scope any more
        (a removed extra country, a moved home region), except those of :meth:`_left_scopes`;
        each dropped scope logged once."""
        scopes = [*self.login_scopes(), *self._left_scopes()]
        kept = [d for d in cached if d.get(REGION_KEY) in scopes]
        dropped = {str(d.get(REGION_KEY)) for d in cached if d.get(REGION_KEY) not in scopes}
        for scope in sorted(dropped - self._scopes_dropped_logged):
            _LOGGER.info(
                "cached devices of the %s scope left out: it is no login scope any more", scope
            )
        self._scopes_dropped_logged |= dropped
        return kept

    def _cache_covers_scopes(self, cached: Sequence[Mapping[str, Any]]) -> bool:
        """Whether ``cached`` answers for the scopes in use: every scope of
        :meth:`regions_to_list` has a listing and every device a current scope."""
        listings = self._listings()
        missing = [r for r in self.regions_to_list() if r not in listings]
        scopes = self.login_scopes()
        stale = {str(d.get(REGION_KEY)) for d in cached if d.get(REGION_KEY) not in scopes}
        if missing or stale:
            _LOGGER.debug(
                "cached device list not used: scope(s) %s never listed, %s no longer in use",
                ", ".join(missing) or "none",
                ", ".join(sorted(stale)) or "none",
            )
            return False
        return True

    async def async_fetch_devices(
        self, *, rescan_regions: bool = False, login: bool = True
    ) -> list[CloudDevice]:
        """The device list fetched from the cloud now, cached; every failure raises.

        Asks each login scope of :meth:`regions_to_list` (``rescan_regions``: every
        scope), after looking up the login country when a login may follow and the
        extra countries' home regions neither cached nor answered in this process (a
        rescan asks every one not cached again). A scope's devices are its account-wide
        list merged with each of its houses' own lists (:meth:`_account_entries`). Each
        device is tagged with the scope that listed it (:attr:`CloudDevice.region`;
        a serial two scopes list keeps the first scope's entry). A scope whose lists
        name no device is suspended. With no scope to ask (each one suspended, or of a country
        not asked for any more and without a usable session) nothing is sent and the cached
        list is returned. Nothing is cached unless every scope asked answered, but for one of a
        country not asked for any more: its devices stay as it listed them last.
        Of two overlapping calls each scope's part is the answer asked for last, however
        late the other one comes.
        Sets :attr:`device_list_source` (``"fetched"``, or ``"unsent"`` when nothing
        was sent), :attr:`device_list_order` and, for a fetched list,
        :attr:`device_list_scopes`.

        Without ``login`` no country is looked up and nothing logs in: a scope without a
        usable session is not asked, one whose session the cloud no longer accepts is not
        renewed, and both keep the devices they listed last. :class:`NoCachedSessionError`
        when no scope answered for that reason, with ``login`` only when every scope asked is
        of a country not asked for any more.
        """
        if login:
            async with self._login_lock:
                if not self.session_replaced and self._login_possible():
                    # The scopes follow the countries: look them up (no login) first.
                    await self._resolve_login_country(retry=True)
                if rescan_regions:
                    self._extras_answered.clear()
                    self._forget_refusals()
                await self._resolve_extra_countries()
            if not self.session_replaced:
                # A changed login country names every station's scope anew: only before the
                # first list of this client, or by async_login.
                changed = self._login_country_changed()
                await self._change_countries(ask=not changed or self.device_list_source is None)
        else:
            self._raise_if_replaced()
        regions = self.regions_to_list(rescan=rescan_regions)
        if not regions:
            _LOGGER.info(
                "device list not fetched: every login scope (%s) listed no devices last time (a "
                "rescan asks it again) or is of a removed country without a session",
                ", ".join(self.login_scopes()),
            )
            self.device_list_source = "unsent"
            self.device_list_order = self._lists_stored
            return self.cached_devices()
        answers: dict[str, _ScopeAnswer] = {}
        failed: list[str] = []
        usable = regions if login else self.regions_with_session()
        not_asked = tuple(r for r in regions if r not in usable)
        removed = self._removed_scopes()
        lapsed = tuple(r for r in removed if r not in regions)
        for region in (r for r in regions if r in usable):
            self._lists_asked = asked = self._lists_asked + 1
            try:
                raw = await self._account_entries(region, login=login)
            except _ScopeRefusedError:
                continue  # skipped until a rescan; the other scopes carry on
            except CloudError as err:
                left_out = region in removed or (
                    not login and isinstance(err, NoCachedSessionError)
                )
                if not left_out or isinstance(err, RateLimitedError):
                    raise
                _LOGGER.debug("the %s region is left out of the device list: %s", region, err)
                failed.append(region)
                continue
            answers[region] = asked, raw
            _LOGGER.info("the %s region lists %d device(s)", region, len(raw))
        if not answers and (failed or not_asked):
            raise NoCachedSessionError(
                f"no usable cloud session for {', '.join((*failed, *not_asked))}; not logging in"
            )
        listed = self._cache.section("cloud").setdefault(_LISTED_KEY, {})
        for region, answer in answers.items():
            held = self._answers.get(region)
            if held is None or held[0] < answer[0]:
                self._answers[region] = answer
                listed[region] = {"devices": len(answer[1]), "at": time.time()}
        self._forget_left_listings()
        entries = self._listed_entries(list(answers))
        self._cache.set_devices(entries)
        self._lists_stored = order = self._lists_stored + 1
        await self._cache.async_save()
        empty = [region for region, (_, raw) in answers.items() if not raw]
        if not entries:
            _LOGGER.warning(
                "the account lists no devices in the %s region(s); not asked again until a rescan",
                ", ".join(regions),
            )
        elif empty:
            _LOGGER.info(
                "no devices in the %s region(s); not asked again until a rescan", ", ".join(empty)
            )
        devices = [CloudDevice.from_api(d) for d in entries]
        for device in devices:
            _LOGGER.debug("  %r", device)
        not_asked += lapsed
        told, refused = {*answers, *failed, *not_asked}, self.refused_regions()
        lacking = {s: w for s, w in self._countries_lacking().items() if s not in told}
        rest = [r for r in self.login_scopes() if r not in told and r not in lacking]
        refused += [scope for scope, was_refused in lacking.items() if was_refused]
        rest += [scope for scope, was_refused in lacking.items() if was_refused]
        self.device_list_source, self.device_list_order = "fetched", order
        self.device_list_scopes = DeviceListScopes(
            answered=tuple(answers),
            failed=tuple(failed),
            not_asked=(*not_asked, *(scope for scope in lacking if scope not in refused)),
            refused=tuple(r for r in rest if r in refused),
            suspended=tuple(r for r in rest if r not in refused),
        )
        return devices

    def _listed_entries(self, answered: Sequence[str]) -> list[dict[str, Any]]:
        """The device entries of every login scope, each tagged with its scope: the scope's
        answer asked for last (:attr:`_answers`), else, for a scope that gave none in this
        process, the cached ones, for its stations' LAN use. A serial two scopes list keeps the
        first one's entry, the ``answered`` scopes first. Last those of :meth:`_left_scopes`.
        A cached device no list names any more stays as it is while an answer is missing that
        can name it (:meth:`_answer_missing`)."""
        entries: list[dict[str, Any]] = []
        listed_by: dict[str, str] = {}
        cached = self._cache.cached_devices() or ()
        for region in dict.fromkeys((*answered, *self.login_scopes(), *self._left_scopes())):
            held = self._answers.get(region)
            raw = held[1] if held else [e for e in cached if e.get(REGION_KEY) == region]
            for entry in raw:
                serial = str(entry.get("device_sn") or "")
                if serial and serial in listed_by:
                    if region in answered:
                        _LOGGER.warning(
                            "%s is listed by the %s and the %s region; using the %s entry",
                            redact_serial(serial),
                            listed_by[serial],
                            region,
                            listed_by[serial],
                        )
                    continue
                listed_by[serial] = region
                entries.append({**entry, REGION_KEY: region})
        if self._answer_missing():
            entries += [e for e in cached if str(e.get("device_sn") or "") not in {"", *listed_by}]
        return entries

    async def _account_entries(self, region: str, *, login: bool) -> list[Mapping[str, Any]]:
        """Every raw device entry ``region`` lists for the account, the way the eufy app's
        house selector shows them **[declared: app]**: the account-wide list, then the
        house list and each house's own list, merged by :func:`_merge_house`. A shared
        home's devices can be in its house's list only (see docs/protocol/cloud.md
        § Device list). A session that served all of it is accepted."""
        session = await self._ensure_session(region, login=login)
        entries = await self._house_entries(region, _house_devices_body(_ALL_HOUSES), login=login)
        for house in await self.async_list_houses(region, login=login):
            answer = await self._house_entries(
                region, _house_devices_body(house.house_id), login=login
            )
            _LOGGER.debug("a house of the %s region lists %d device(s)", region, len(answer))
            entries = _merge_house(entries, house.house_id, answer)
        current = self._identities.get(region)
        # The same token before and after served all of it; a re-key keeps the token.
        if current is not None and current.auth_token == session.auth_token:
            self._note_accepted(current, listed=True)
        return entries

    async def _house_entries(
        self, region: str, body: Mapping[str, Any], *, login: bool
    ) -> list[Mapping[str, Any]]:
        """The raw ``get_devs_list`` entries ``region`` answers ``body`` with."""
        data = await self._authenticated_call(
            self._host("house", region), const.DEVICES_PATH, dict(body), region=region, login=login
        )
        return _device_list(data)

    async def async_list_house_devices(
        self, region: str, house_id: str | None = None, *, login: bool = True
    ) -> list[CloudDevice]:
        """The house device list of ``region`` as the cloud answers it now; not cached.

        ``house_id`` None asks the account-wide list, a house id that house's own list,
        both in the eufy app's body (see :meth:`async_fetch_devices`, which serves their
        merge). Each device is tagged with ``region``. Without ``login`` nothing logs in
        (see :meth:`_with_session`).
        """
        body = _house_devices_body(_ALL_HOUSES if house_id is None else house_id)
        raw = await self._house_entries(region, body, login=login)
        return [CloudDevice.from_api({**entry, REGION_KEY: region}) for entry in raw]

    async def async_list_houses(self, region: str, *, login: bool = True) -> list[CloudHouse]:
        """The houses (homes) ``region`` lists for the account (``get_house_list``).

        Not cached. Without ``login`` nothing logs in (see :meth:`_with_session`).
        """
        data = await self._authenticated_call(
            self._host("house", region),
            const.HOUSES_PATH,
            {},
            region=region,
            login=login,
            expect_data=False,
        )
        if data is None:
            return []
        houses = _mapping(data, const.HOUSES_PATH).get("house_infos") or []
        if not isinstance(houses, list):
            raise ProtocolError(f"cloud response to {const.HOUSES_PATH} has no house_infos list")
        return [CloudHouse.from_api(h) for h in houses if isinstance(h, Mapping)]

    async def async_list_invites(self, region: str, *, login: bool = True) -> list[CloudInvite]:
        """The invitations sent to the account in ``region`` that it has not accepted:
        homes (``get_house_invite_records``), then single devices (``get_invites``).

        Not cached. An account sees a shared home's devices only after it accepts the
        invitation (:meth:`async_accept_invite`), so a pending one explains an empty
        device list.
        Without ``login`` nothing logs in (see :meth:`_with_session`).
        """
        houses = await self._authenticated_call(
            self._host("house", region),
            const.HOUSE_INVITES_PATH,
            {"transaction": crypto.new_key_ident(), "is_inviter": const.INVITES_RECEIVED},
            region=region,
            login=login,
            expect_data=False,
        )
        devices = await self._authenticated_call(
            self._host("devicerelation", region),
            const.DEVICE_INVITES_PATH,
            {
                "transaction": crypto.new_key_ident(),
                "is_inviter": const.INVITES_RECEIVED,
                "categories": [],
                "add_pns": [],
            },
            region=region,
            login=login,
            expect_data=False,
        )
        invites = [
            CloudInvite.from_house_api(entry, region=region)
            for entry in _entries(houses, const.HOUSE_INVITES_PATH, "house_invite_records")
        ]
        invites += _with_owner_codes(
            [
                CloudInvite.from_device_api(entry, region=region)
                for entry in _entries(devices, const.DEVICE_INVITES_PATH, "invites")
            ]
        )
        for invite in invites:
            _LOGGER.debug("  %r", invite)
        return invites

    async def async_accept_invite(
        self, invite: CloudInvite, *, code: str | None = None, login: bool = True
    ) -> None:
        """Accept a pending invitation from :meth:`async_list_invites`, as the eufy app
        does: a home's with ``confirm_house_invited``, a device's with ``confirm_invite``,
        on the invitation's region.

        An invitation that :attr:`~CloudInvite.needs_code` takes the ``code`` its inviter
        shared (surrounding whitespace ignored); it is checked here, as the app checks it,
        and is not sent. Returns once the
        cloud answers success; the shared devices are listed from the next device-list
        refresh (``async_get_devices(refresh=True)``).

        Raises, before anything is sent: :class:`InviteCodeError` (no code, or a wrong
        one) and :class:`UnsupportedError` (an invitation of a category the app accepts
        elsewhere, or one without the ids its accept needs). Then the call's own errors,
        as every signed call: :class:`CloudApiError` when the cloud refuses the accept;
        :class:`SessionReplacedError` when another client's login ended the session
        (latched and persisted, so the client then reports a replaced session);
        :class:`RateLimitedError` when the cloud throttles or a hold-off runs
        (:class:`LoginLimitedError` is one); :class:`AuthenticationError` when the cloud
        answers with a credential-rejection code; :class:`ProtocolError` on an answer it
        cannot decode; :class:`CommunicationError` on a transport failure. Without
        ``login`` nothing logs in (see :meth:`_with_session`) and a region without a usable
        session raises :class:`NoCachedSessionError`.
        """
        if invite.kind == "device" and invite.category in const.INVITE_CATEGORIES_OTHER_SDK:
            raise UnsupportedError(f"a {invite.category} invitation is accepted in the eufy app")
        target = invite.house_id if invite.kind == "house" else invite.device_sn
        if invite.invite_id is None or not target:
            raise UnsupportedError(f"the {invite.kind} invitation carries no id to accept")
        code = (code or "").strip()
        if invite.needs_code:
            if not code:
                raise InviteCodeError(
                    "the invitation needs the code its inviter shared", missing=True
                )
            if not await asyncio.to_thread(crypto.invite_code_opens, code, invite.encrypted_data):
                raise InviteCodeError("the invitation's code is wrong", missing=False)
        if invite.kind == "house":
            host = self._host("house", invite.region)
            path = const.HOUSE_INVITE_ACCEPT_PATH
            payload: dict[str, Any] = {
                "transaction": crypto.new_key_ident(),
                "categories": [],
                "add_pns": [],
                "house_id": target,
                "invite_id": invite.invite_id,
                "is_inviter": const.INVITES_RECEIVED,
            }
        else:
            host = self._host("devicerelation", invite.region)
            path = const.DEVICE_INVITE_ACCEPT_PATH
            payload = {
                "transaction": crypto.new_key_ident(),
                "invites": [
                    {
                        "category": invite.category or const.INVITE_CATEGORY_DEFAULT,
                        "device_sn": target,
                        "invite_id": invite.invite_id,
                        "owner_user_id": invite.owner_user_id or "",
                        "sub_sns": invite.sub_sns,
                    }
                ],
            }
        await self._authenticated_call(
            host, path, payload, region=invite.region, login=login, expect_data=False
        )
        _LOGGER.info("accepted %r", invite)

    async def async_list_security_devices(
        self, region: str, *, stations: bool, login: bool = True
    ) -> list[CloudDevice]:
        """The security realm's station list (``stations``: ``get_hub_list``) or device
        list (``get_devs_list``) of ``region``; not cached.

        The lists the eufy Security app reads with the account's session on the
        security realm; entries come back through :func:`~.models.security_device_entry`
        (``source`` ``"security"``) tagged with ``region``. The request body is the
        app's. Without ``login`` nothing logs in (see :meth:`_with_session`).
        """
        path = const.SECURITY_STATIONS_PATH if stations else const.SECURITY_DEVICES_PATH
        body = {
            "device_sn": "",
            "station_sn": "",
            "num": const.SECURITY_LIST_PAGE,
            "page": 0,
            "orderby": "",
            "time_zone": round(time.localtime().tm_gmtoff * 1000),
            "event_num_type": 1,
            "transaction": crypto.new_key_ident(),
        }

        async def fetch(base: _Identity) -> Any:
            sec = await self._security_identity(base)
            _code, _resp, data = await self._call(
                const.security_host(const.scope_region(region)), path, body, sec, category=True
            )
            return data

        data = await self._with_session(fetch, region, login=login)
        if data is None:
            return []
        if not isinstance(data, list):
            raise ProtocolError(f"cloud response to {path} is not a list")
        return [
            CloudDevice.from_api(
                {**security_device_entry(entry, station=stations), REGION_KEY: region}
            )
            for entry in data
            if isinstance(entry, Mapping)
        ]

    async def async_get_station_owner_id(self, station_sn: str, *, refresh: bool = False) -> str:
        """The user id commands to ``station_sn`` must carry and its cipher fetch names:
        the owner's ``member.admin_user_id`` or this account's own id, by the eufy app's
        rule (:meth:`CloudDevice.user_id_choice`).

        Cached per station.
        ``refresh`` re-reads the device list from the cloud, at most once per
        cooldown; inside it, the cached owner id (or cached list) is used instead.
        """
        cached = self._cache.station_account_id(station_sn)
        fetch = False
        if refresh:
            since = self._cache.seconds_since_refresh("owner")
            fetch = since is None or since >= const.FORCED_REFRESH_COOLDOWN
            if not fetch:
                _LOGGER.debug("owner id refresh for %s is on cooldown", redact_serial(station_sn))
        if not fetch and cached:
            _LOGGER.debug(
                "owner id for %s from the cache: %s", redact_serial(station_sn), Secret(cached)
            )
            return cached
        if fetch:
            self._cache.note_refresh("owner")
            await self._cache.async_save()
        devices = await self.async_get_devices(refresh=fetch)
        for device in devices:
            if device.device_sn != station_sn:
                continue
            owner, origin = device.user_id_choice(self.user_id)
            if owner:
                _check_owner_id(owner, station_sn)
                _LOGGER.debug(
                    "owner id for %s: %s (%s)", redact_serial(station_sn), Secret(owner), origin
                )
                self._cache.set_station_account_id(station_sn, owner)
                await self._cache.async_save()
                return owner
            raise CloudApiError(
                _SUCCESS,
                f"{redact_serial(station_sn)} has no owner id",
                endpoint=const.DEVICES_PATH,
                device_sn=station_sn,
            )
        raise CloudApiError(
            _SUCCESS,
            f"{redact_serial(station_sn)} is not on this account",
            endpoint=const.DEVICES_PATH,
            device_sn=station_sn,
        )

    # ── device session key (DSK) ───────────────────────────────────────────

    async def async_get_dsk_key(
        self,
        station_sn: str,
        *,
        refresh: bool = False,
        margin: float = DSK_REFRESH_MARGIN,
        login: bool = True,
    ) -> str:
        """The station's device session key (DSK), cached per station until it expires.

        A DSK wakes a battery station through its rendezvous servers (see
        :class:`~..p2p.session.StationSession`): the app fetches one per client and it
        lasts about an hour. The cache is used while at least ``margin`` seconds remain;
        after that a fresh key is fetched with an empty ``invalid_dsk``. ``refresh``
        rejects the key cached when the call starts and fetches with it as
        ``invalid_dsk`` so the server rotates it, unless a fetch already in flight brings
        back another key.

        One fetch per station runs at a time, and a caller arriving during it shares its
        key (as soon as it is cached, before it is saved) or its error. A caller fetches
        again after one it waited for only when the caller running it was cancelled
        before the key was cached, or, with ``refresh``, when it brought back the
        rejected key. A caller cancelled while it waits leaves the fetch running.

        Without ``login`` nothing logs in (:meth:`_with_session`): no usable session
        raises :class:`NoCachedSessionError`. A caller that may log in and waited for
        such a fetch fetches again itself.
        """
        known = self._cache.dsk_key(station_sn)
        rejected = known[0] if refresh and known else None
        while True:
            if (pending := self._dsk_fetches.get(station_sn)) is not None:
                # asyncio.wait neither cancels the shared future nor hands its error to
                # the loop's exception handler when this caller is cancelled.
                await asyncio.wait((pending,))
                if pending.cancelled():
                    continue  # the caller running it was cancelled: fetch again
                if login and isinstance(pending.exception(), NoCachedSessionError):
                    continue  # a fetch that would not log in: this caller may
                key = pending.result()
                if key != rejected:
                    return key
                continue
            if not refresh and (fresh := self.cached_dsk_key(station_sn, margin=margin)):
                return fresh
            return await self._fetch_dsk_shared(station_sn, invalid_dsk=rejected or "", login=login)

    async def _fetch_dsk_shared(self, station_sn: str, *, invalid_dsk: str, login: bool) -> str:
        """Fetch and cache the station's DSK as its one fetch in flight, whose outcome
        callers arriving meanwhile share (see :meth:`async_get_dsk_key`)."""
        future: asyncio.Future[str] = asyncio.get_running_loop().create_future()
        self._dsk_fetches[station_sn] = future
        try:
            key, expiration = await self._fetch_dsk(
                station_sn, invalid_dsk=invalid_dsk, login=login
            )
            _LOGGER.debug(
                "DSK for %s fetched (expires in %.0fs): %s",
                redact_serial(station_sn),
                expiration - time.time(),
                Secret(key),
            )
            self._cache.set_dsk_key(station_sn, key, expiration)
        except Exception as err:
            future.set_exception(err)
            future.exception()  # marks it retrieved: a fetch nobody shared logs nothing
            raise
        else:
            future.set_result(key)  # shared once cached, before the save can be cancelled
        finally:
            if not future.done():
                future.cancel()  # cancelled: a caller waiting for it fetches again
            del self._dsk_fetches[station_sn]
        await self._cache.async_save()
        return key

    def cached_dsk_key(self, station_sn: str, *, margin: float = DSK_REFRESH_MARGIN) -> str | None:
        """The station's cached DSK while at least ``margin`` seconds of it remain,
        else None; no I/O (see :meth:`async_get_dsk_key`)."""
        cached = self._cache.dsk_key(station_sn)
        if cached is None or cached[1] - time.time() <= margin:
            return None
        _LOGGER.debug(
            "DSK for %s from the cache (expires in %.0fs): %s",
            redact_serial(station_sn),
            cached[1] - time.time(),
            Secret(cached[0]),
        )
        return cached[0]

    async def _fetch_dsk(
        self, station_sn: str, *, invalid_dsk: str, login: bool
    ) -> tuple[str, float]:
        """Fetch the DSK and its expiration (epoch s) from ``get_dsk_keys``."""
        payload = {
            "device_dsks": [
                {"invalid_dsk": invalid_dsk, "device_sn": station_sn, "category": const.CATEGORY}
            ],
            "invalid_dsks": {},
            "station_sns": [station_sn],
        }
        region = self.device_region(station_sn)
        host = self._host("devicerelation", region)

        async def fetch(identity: _Identity) -> Any:
            _code, _resp, data = await self._call(
                host, const.DSK_KEYS_PATH, payload, identity, category=True
            )
            return data

        data = await self._with_session(fetch, region, login=login)
        items = _mapping(data, const.DSK_KEYS_PATH).get("device_dsks")
        if not isinstance(items, list):
            raise ProtocolError(f"cloud response to {const.DSK_KEYS_PATH} has no device_dsks list")
        for item in items:
            if isinstance(item, Mapping) and item.get("dsk_key"):
                key = item["dsk_key"]
                expiration = item.get("expiration")
                if isinstance(key, str) and isinstance(expiration, (int, float)):
                    return key, float(expiration)
        raise EmptyResponseError(
            _SUCCESS,
            f"no DSK for {redact_serial(station_sn)} in the cloud response",
            endpoint=const.DSK_KEYS_PATH,
            device_sn=station_sn,
        )

    # ── firmware (OTA) ─────────────────────────────────────────────────────

    async def async_check_firmware(
        self,
        device_sn: str,
        *,
        ota_type: str,
        current_version_name: str,
        rom_version: int = 0,
    ) -> FirmwareUpdate | None:
        """Ask the cloud OTA whether a newer firmware exists for a device; None if up to date.

        ``ota_type`` is the device's firmware-kit type (:func:`~.const.firmware_ota_type`)
        and ``current_version_name`` its installed version. A device on the newest
        published firmware answers with an embedded ``code`` 20004, returned here as None;
        an embedded other code raises :class:`CloudApiError` and an answer that is no
        verdict :class:`EmptyResponseError` (see :class:`~.models.FirmwareUpdate`). This is
        a plain authenticated call, so it
        shares the account's throttle and one-re-login retry like every other; make it on
        a timer of the consumer's own choosing, never per start.
        """
        region = self.device_region(device_sn)
        host = self._host("ota", region)
        body = {
            "transaction": crypto.new_key_ident(),
            "current_version_name": current_version_name,
            "device_sn": device_sn,
            "device_type": ota_type,
            "rom_version": rom_version,
            "sn": device_sn,
        }
        data = await self._authenticated_call(
            host, const.OTA_ROM_PATH, body, region=region, expect_data=False
        )
        update = FirmwareUpdate.from_api(device_sn, data)
        _LOGGER.debug(
            "firmware for %s (%s at %s): %s",
            redact_serial(device_sn),
            ota_type,
            current_version_name,
            update or "up to date",
        )
        return update

    # ── cipher key ─────────────────────────────────────────────────────────

    async def async_get_cipher_key(
        self, station_sn: str, cipher_id: int = const.CIPHER_ID_P2P, *, refresh: bool = False
    ) -> str:
        """The station cipher's ``ecc_private_key`` (hex), cached per station.

        As :meth:`async_get_cipher_keys`; raises :class:`EmptyResponseError` when the
        cipher has no ECC key.
        """
        keys = await self.async_get_cipher_keys(station_sn, cipher_id, refresh=refresh)
        if not keys.ecc_private_key:
            raise EmptyResponseError(
                _SUCCESS,
                f"cipher {cipher_id} for {redact_serial(station_sn)} carried no ecc_private_key",
                endpoint=const.CIPHERS_PATH,
                device_sn=station_sn,
            )
        return keys.ecc_private_key

    async def async_get_cipher_keys(
        self, station_sn: str, cipher_id: int = const.CIPHER_ID_P2P, *, refresh: bool = False
    ) -> CipherKeys:
        """The station cipher's keys (``ecc_private_key`` and the RSA ``private_key``),
        cached per station.

        ``refresh`` honours the per-station refresh cooldown: called again inside it
        for the same station, it raises :class:`RefreshCooldownError` (``code`` 0) rather
        than risk a login-shaped fetch that could lock the account.

        An empty answer raises :class:`CipherUnavailableError`, records of the cipher
        without any key :class:`CipherKeyMissingError`; for
        :data:`~.const.CIPHER_UNAVAILABLE_BACKOFF` after either, the same station and
        cipher raise it again without a request (``refresh`` included) while the
        station's cached owner id is the one that was asked.
        """
        if not refresh:
            cached = CipherKeys(
                self._cache.cipher_key(station_sn, cipher_id),
                self._cache.rsa_cipher_key(station_sn, cipher_id),
            )
            if cached.ecc_private_key or cached.rsa_private_key:
                _LOGGER.debug(
                    "cipher %d for %s from the cache: ecc_private_key %s, RSA key %s",
                    cipher_id,
                    redact_serial(station_sn),
                    Secret(cached.ecc_private_key or ""),
                    "held" if cached.rsa_private_key else "none",
                )
                return cached
        self._raise_if_cipher_unavailable(station_sn, cipher_id)
        if refresh:
            left = self._cipher_cooldown_left(station_sn)
            if left:
                _LOGGER.debug("cipher refresh refused locally: cooldown, %.0fs left", left)
                raise RefreshCooldownError(
                    f"cipher refresh for {redact_serial(station_sn)} is on cooldown ({left:.0f}s left)",
                    retry_after=left,
                    device_sn=station_sn,
                )
            self._cache.note_refresh("cipher", station_sn)
            await self._cache.async_save()

        owner = await self.async_get_station_owner_id(station_sn)
        try:
            keys = await self._fetch_cipher(station_sn, cipher_id, owner)
        except (CipherUnavailableError, CipherKeyMissingError) as err:
            self._cipher_unavailable[(station_sn, cipher_id)] = (
                time.monotonic(),
                err.owner_source if isinstance(err, CipherUnavailableError) else None,
                owner,
            )
            raise
        _LOGGER.debug(
            "cipher %d for %s fetched: ecc_private_key %s, RSA key %s",
            cipher_id,
            redact_serial(station_sn),
            Secret(keys.ecc_private_key or ""),
            "held" if keys.rsa_private_key else "none",
        )
        self._cache.drop_cipher_key(station_sn, cipher_id)
        if keys.ecc_private_key:
            self._cache.set_cipher_key(station_sn, cipher_id, keys.ecc_private_key)
        if keys.rsa_private_key:
            self._cache.set_rsa_cipher_key(station_sn, cipher_id, keys.rsa_private_key)
        await self._cache.async_save()
        return keys

    async def _fetch_cipher(
        self, station_sn: str, cipher_id: int, owner_user_id: str
    ) -> CipherKeys:
        """Fetch one cipher's keys (see :meth:`_cipher_answer`)."""
        data = await self._cipher_answer(
            station_sn, [cipher_id], owner_user_id, self.device_region(station_sn), login=True
        )
        if not data:
            # code 0 with no data: no key for this cipher id under this user id (a
            # member's own id instead of the owner's, or an id the owner lacks).
            source = "own user id" if owner_user_id == self.user_id else "member.admin_user_id"
            backoff = const.CIPHER_UNAVAILABLE_BACKOFF
            raise CipherUnavailableError(
                f"the cloud has no key for cipher {cipher_id} of {redact_serial(station_sn)} "
                f"under owner id {redact(owner_user_id)} ({source}); "
                f"not asked again for {backoff:.0f}s",
                cipher_id=cipher_id,
                owner_source=source,
                retry_after=backoff,
                endpoint=const.CIPHERS_PATH,
                device_sn=station_sn,
            )
        for item in _cipher_items(data):
            record = CipherRecord.from_api(item)
            if (
                record is not None
                and record.cipher_id == cipher_id
                and (record.ecc_private_key or record.rsa_private_key)
            ):
                return CipherKeys(record.ecc_private_key, record.rsa_private_key)
        backoff = const.CIPHER_UNAVAILABLE_BACKOFF
        raise CipherKeyMissingError(
            f"cipher {cipher_id} for {redact_serial(station_sn)} carried no private key; "
            f"not asked again for {backoff:.0f}s",
            cipher_id=cipher_id,
            retry_after=backoff,
            endpoint=const.CIPHERS_PATH,
            device_sn=station_sn,
        )

    async def _cipher_answer(
        self,
        station_sn: str,
        cipher_ids: Sequence[int],
        owner_user_id: str,
        region: str,
        *,
        login: bool,
    ) -> Any:
        """``get_ciphers``' ``data`` for ``cipher_ids`` under ``owner_user_id``.

        The security-realm key exchange and the fetch share one session retry: a
        server-revoked token costs one re-login (``login``), not an
        :class:`AuthenticationError` for days.
        """
        payload = {
            "cipher_ids": list(cipher_ids),
            "user_id": owner_user_id,
            "station_sn": station_sn,
        }

        async def fetch(base: _Identity) -> Any:
            sec = await self._security_identity(base)
            _code, _resp, data = await self._call(
                const.security_host(const.scope_region(region)),
                const.CIPHERS_PATH,
                payload,
                sec,
                category=True,
            )
            return data

        return await self._with_session(fetch, region, login=login)

    async def async_list_ciphers(
        self,
        station_sn: str,
        owner_user_id: str,
        cipher_ids: Sequence[int] = const.CIPHER_ID_SWEEP,
        *,
        region: str | None = None,
        login: bool = True,
    ) -> list[CipherRecord]:
        """The cipher records ``owner_user_id`` holds among ``cipher_ids``; not cached.

        One ``get_ciphers`` request, named for ``station_sn`` (the key belongs to the
        cipher id under the owner, so any station of that owner reads the same table).
        The default asks :data:`~.const.CIPHER_ID_SWEEP`, the whole table. An empty
        answer is an empty list, not :class:`CipherUnavailableError`. ``region``
        defaults to the station's (:meth:`device_region`). Without ``login`` nothing
        logs in (see :meth:`_with_session`). The keys are secrets: never log or persist
        a record, report :meth:`CipherRecord.check_rsa` and ``ecc_state`` instead.
        """
        data = await self._cipher_answer(
            station_sn,
            cipher_ids,
            owner_user_id,
            region or self.device_region(station_sn),
            login=login,
        )
        if not data:
            return []
        records = (CipherRecord.from_api(item) for item in _cipher_items(data))
        return [record for record in records if record is not None]

    async def _security_identity(self, base: _Identity) -> _Identity:
        """Mint an eufy_security-realm identity on the session ``base``."""
        _LOGGER.debug(
            "security realm: key exchange on session key_ident %s", Identifier(base.key_ident)
        )
        sec = await self._key_exchange(
            const.security_host(const.scope_region(base.region)),
            const.SECURITY_KEY_EXCHANGE_PATH,
            const.SECURITY_PRESET_KEY,
            auth=base,
            region=base.region,
        )
        sec.auth_token = base.auth_token
        sec.user_id = base.user_id
        return sec

    # ── lock public keys ─────────────────────────────────────────────────────

    async def async_get_lock_public_key(
        self, device_sn: str, key_type: int, *, region: str | None = None, login: bool = True
    ) -> bytes:
        """The public key of lock ``device_sn`` of ``key_type`` (2: the key a lock command's
        AES key is wrapped to, 3: the lock's ECDH key), as bytes.

        One signed GET of ``app/public_key/query`` on the security realm, as the eufy app
        asks it; a key once fetched is kept for the life of this object (the app asks
        again only when it holds none). ``region`` defaults to the lock's
        (:meth:`device_region`). Raises :class:`EmptyResponseError` when the cloud holds no
        key, :class:`LockKeyUnusableError` for one that is no hex or no P-256 point (not kept:
        the next call asks again), and the call's typed errors.
        """
        held = self._lock_keys.get((device_sn, key_type))
        if held is not None:
            return held
        scope = region or self.device_region(device_sn)
        path = const.LOCK_PUBLIC_KEY_PATH

        async def fetch(base: _Identity) -> Any:
            sec = await self._security_identity(base)
            _code, _resp, data = await self._call(
                const.security_host(const.scope_region(scope)),
                path,
                None,
                sec,
                category=True,
                query={"device_sn": device_sn, "type": str(key_type)},
            )
            return data

        data = await self._with_session(fetch, scope, login=login)
        text = data.get("public_key") if isinstance(data, Mapping) else None
        if not isinstance(text, str) or not text:
            raise EmptyResponseError(
                0, "the cloud holds no public key for the lock", endpoint=path, device_sn=device_sn
            )
        try:
            key = crypto.lock_public_key(text, key_type)
        except ProtocolError as exc:
            raise LockKeyUnusableError(
                f"{redact_serial(device_sn)}: {exc}", device_sn=device_sn
            ) from exc
        self._lock_keys[(device_sn, key_type)] = key
        return key

    # ── push token ─────────────────────────────────────────────────────────

    async def async_register_push_token(self, token: str) -> None:
        """Register an FCM token so the cloud pushes events to this install.

        Registered in every region whose device list holds devices (:attr:`region`
        before any listing; nowhere once every region is suspended), in order; the first
        failure raises. A country not asked for any more is left out once its session ended.
        No platform field: FCM-vs-APNs is decided by the ``os-type: android`` header
        and the ordinary (openapi) identity this is signed under — never a
        security-realm one. There is no unregister endpoint; re-register on start.
        """
        for region in self._regions_in_service():
            try:
                await self._authenticated_call(
                    self._host("push", region),
                    const.PUSH_TOKEN_PATH,
                    {"token": token, "is_notification_enable": True, "voip_token": token},
                    region=region,
                    expect_data=False,  # success is a bare code 0
                )
            except NoCachedSessionError as err:  # a removed country's: any other logs in
                _LOGGER.info("push token not registered in the %s region: %s", region, err)
                continue
            _LOGGER.debug("registered push token %s in the %s region", Secret(token), region)

    # ── MQTT certificate ─────────────────────────────────────────────────────

    def _mega_host(self, region: str) -> str:
        """The ``mega-`` domain of scope ``region``'s cluster: the session's own when it
        names that cluster, else the cluster's default."""
        return self._session_mega_domain(region) or const.mega_host(const.scope_region(region))

    async def async_register_iot(
        self, region: str | None = None, *, login: bool = True
    ) -> MqttCertificate:
        """Ask the cloud for the account's MQTT client certificate (``app/mqtt/register/iot``).

        One signed POST with an empty body and ``app-tab: eufy_security`` on scope ``region``'s
        ``mega-`` domain (:attr:`region` when None), on its session, as the eufy app does.
        Each call can issue a new certificate: :meth:`async_mqtt_certificate` reuses the
        cached one. Raises :class:`ProtocolError` for an answer without a usable certificate
        and the cloud call's typed errors (``login``: see :meth:`_with_session`).
        """
        scope = self.region if region is None else region

        async def call(identity: _Identity) -> Any:
            _code, _resp, data = await self._call(
                self._mega_host(scope), const.MQTT_REGISTER_PATH, {}, identity, category=True
            )
            return data

        data = await self._with_session(call, scope, login=login)
        certificate = MqttCertificate.from_api(data)
        _LOGGER.debug("MQTT certificate issued for %s: %r", scope, certificate)
        return certificate

    def mqtt_client_id(self, certificate: MqttCertificate, region: str | None = None) -> str:
        """The MQTT client id of ``certificate`` with this install's own ``openudid`` of
        scope ``region`` (:attr:`region` when None)."""
        return certificate.client_id(self._install_id(self.region if region is None else region))

    def _cached_mqtt_certificate(self, region: str) -> MqttCertificate | None:
        entry = self._cache.mqtt_certificate(region)
        if entry is None:
            return None
        try:
            return MqttCertificate.from_api(entry)
        except ProtocolError as err:
            _LOGGER.debug("cached MQTT certificate of %s unusable (%s): fetching one", region, err)
            return None

    async def async_mqtt_certificate(
        self,
        device_keys: Iterable[str],
        *,
        region: str | None = None,
        refresh: bool = False,
        login: bool = True,
    ) -> MqttCertificate:
        """The MQTT certificate of scope ``region`` (:attr:`region` when None) for the MQTT
        devices ``device_keys`` (``<serial>-<bind time>``, :func:`~..mqtt.device_key`), by
        the eufy app's rules:

        - the cached certificate while the device set is the one it was asked for (kept in
          the session cache, across restarts); with none cached, one request;
        - a changed set (stored first) or ``refresh`` asks for a new certificate; when that
          fails, the cached one is used and the failure logged, and without one the
          failure is raised.

        Raises :class:`ProtocolError` for an answer without a usable certificate and the
        cloud call's typed errors.
        """
        scope = self.region if region is None else region
        keys = frozenset(device_keys)
        cached = self._cached_mqtt_certificate(scope)
        changed = self._cache.mqtt_devices(scope) != keys
        if changed:
            self._cache.set_mqtt_devices(scope, keys)
            await self._cache.async_save()
        if cached is not None and not (changed or refresh):
            return cached
        try:
            certificate = await self.async_register_iot(scope, login=login)
        except EufySecurityError as err:
            if cached is None:
                raise
            _LOGGER.warning("new MQTT certificate refused (%s); keeping the cached one", err)
            return cached
        self._cache.set_mqtt_certificate(scope, certificate.as_cache())
        await self._cache.async_save()
        return certificate

    async def async_drop_mqtt_certificate(self, region: str | None = None) -> None:
        """Forget the cached MQTT certificate of scope ``region`` (:attr:`region` when None),
        as the eufy app does after three lost connections; the next
        :meth:`async_mqtt_certificate` asks for a new one."""
        scope = self.region if region is None else region
        if self._cache.drop_mqtt_certificate(scope):
            await self._cache.async_save()
            _LOGGER.info(
                "MQTT certificate of %s dropped; the next connect asks for a new one", scope
            )

    # ── thing descriptions ─────────────────────────────────────────────────

    async def async_get_thing_descriptions(
        self, product_codes: Sequence[str]
    ) -> list[Mapping[str, Any]]:
        """The vendor thing descriptions of ``product_codes`` (``app/things/get_things_list``).

        One signed POST on the session of :attr:`region` this client holds or has cached.
        Returns the reply's ``things_list``; the cloud may omit codes it does not
        know, so the caller matches entries by ``profile.product_code``.

        It never spends a login: it never logs in, never logs in again,
        and never drops the session. With no usable session (none
        cached, the cache not loaded, or one expiring within the margin) it raises
        :class:`NoCachedSessionError` without a request; an expired-token answer
        raises it too, leaving the session for the next ordinary call. A re-key answer
        costs one key exchange on the same auth token and one retry, as every call
        (see :meth:`_with_session`); a second one, the exchange's own included, raises
        :class:`KeyExchangeRefusedError`, and the exchange's other answers are mapped as
        the request's.
        A hold-off refuses locally, and a 429 or throttle code
        starts the account's shared hold-off exactly as every other call does. Only
        a session another client took over is latched and forgotten, as everywhere.
        """
        codes = list(product_codes)
        if not codes:
            return []
        if not self._cache.loaded:
            raise NoCachedSessionError("session cache not loaded; not logging in")
        # The lock a login takes, so this read never races one; no I/O under it.
        region = self.region
        async with self._login_lock:
            self._raise_if_replaced()
            identity = self._identities.get(region)
            if not (identity and identity.auth_token) and self._load_cached_session(region):
                identity = self._identities.get(region)
        if identity is None or not identity.auth_token:
            _LOGGER.debug("thing descriptions skipped: no usable cached cloud session")
            raise NoCachedSessionError("no usable cached cloud session; not logging in")
        body = {"product_codes": codes, "code_time_map": {}, "use_network_version": True}
        # The re-key runs inside the try: its exchange's answers take the same mapping.
        pending: _RekeyRequiredError | None = None
        while True:
            try:
                if pending is not None:
                    identity = await self._rekey(identity, pending)
                _code, _resp, data = await self._call(
                    self._host("things", region),
                    const.THINGS_PATH,
                    body,
                    identity,
                )
                self._note_accepted(identity)
                break
            except SessionReplacedError:
                await self._mark_replaced(identity)
                raise
            except _SessionExpiredError as err:
                raise _no_session_error(region, err) from err
            except _RekeyRequiredError as err:
                if pending is not None:
                    raise err.refused() from err
                pending = err
        if not isinstance(data, Mapping) or not isinstance(data.get("things_list"), list):
            raise ProtocolError(f"cloud response to {const.THINGS_PATH} has no things_list")
        things = [t for t in data["things_list"] if isinstance(t, Mapping)]
        _LOGGER.debug(
            "thing descriptions from the cloud: %d requested, %d returned", len(codes), len(things)
        )
        return things

    # ── throttle ─────────────────────────────────────────────────────────────

    def _held_off(self, kind: str, region: str | None = None) -> float | None:
        """Seconds left on this account's ``kind`` hold-off (a login hold-off is per
        ``region``'s cluster); requests also see the install's."""
        cluster = None if region is None else const.scope_region(region)
        own = self._cache.held_off_for(kind, longest=const.LOCKOUT_HOLD_OFF_SECONDS, region=cluster)
        shared = (
            self._install.request_held_off_for()
            if kind == "requests" and self._install is not None
            else None
        )
        return max((left for left in (own, shared) if left is not None), default=None)

    def _record_hold_off(
        self, *, login_only: bool, seconds: float, region: str | None = None
    ) -> None:
        """Start a hold-off in this account's cache (not saved) and, for requests, the install's.

        A login hold-off holds off ``region``'s logins (every region's when None).
        """
        if login_only:
            for held in [const.scope_region(region)] if region is not None else const.REGIONS:
                self._cache.hold_off("login", seconds, region=held)
        else:
            self._cache.hold_off("requests", seconds)
        if not login_only and self._install is not None:
            # A request limit may be the host's: every account of the install waits.
            self._install.hold_off_requests(seconds)

    def _login_budget_wait(self, region: str) -> tuple[int, float | None]:
        """``region``'s logins in the budget window, and seconds until its next is allowed
        if its budget is spent."""
        window = const.LOGIN_BUDGET_WINDOW_SECONDS
        recent = self._cache.recent_logins(window, const.scope_region(region))
        if len(recent) < const.LOGIN_BUDGET:
            return len(recent), None
        # The next login is allowed once enough of the recent ones leave the window.
        return len(recent), max(recent[-const.LOGIN_BUDGET] + window - time.time(), 0.0)

    def _raise_if_held_off(self, *, login: bool, region: str = const.DEFAULT_REGION) -> None:
        """Refuse locally while a hold-off runs, or a login to ``region`` once its login
        hold-off runs or its budget is spent."""
        left = self._held_off("requests")
        if left is not None:
            _LOGGER.debug("cloud call refused locally: request hold-off, %.0fs left", left)
            raise RateLimitedError(
                f"holding off the eufy cloud after it throttled ({left:.0f}s left)",
                retry_after=left,
                origin="hold_off",
            )
        if not login:
            return
        left = self._held_off("login", region)
        if left is not None:
            _LOGGER.debug("%s login refused locally: login hold-off, %.0fs left", region, left)
            raise LoginLimitedError(
                f"holding off {region} logins after the cloud refused one ({left:.0f}s left)",
                retry_after=left,
                scope=region,
                origin="hold_off",
            )
        count, left = self._login_budget_wait(region)
        if left is not None:
            cluster = const.scope_region(region)
            _LOGGER.debug(
                "%s login refused locally: the %s budget of %d is spent",
                region,
                cluster,
                const.LOGIN_BUDGET,
            )
            raise LoginLimitedError(
                f"{count} logins on the {cluster} cluster in the last "
                f"{const.LOGIN_BUDGET_WINDOW_SECONDS / 3600:.0f} h already; "
                f"next allowed in {left:.0f}s",
                retry_after=left,
                scope=region,
                origin="budget",
            )

    def _raise_if_cipher_unavailable(self, station_sn: str, cipher_id: int) -> None:
        """Re-raise the answer without a key for this station and cipher while its back-off runs;
        a different cached owner id since then ends the back-off."""
        key = (station_sn, cipher_id)
        last = self._cipher_unavailable.get(key)
        if last is None:
            return
        since, source, owner = last
        left = const.CIPHER_UNAVAILABLE_BACKOFF - (time.monotonic() - since)
        cached_owner = self._cache.station_account_id(station_sn)
        if left <= 0 or (cached_owner and cached_owner != owner):
            del self._cipher_unavailable[key]
            return
        _LOGGER.debug("cipher %d refused locally: no key last time, %.0fs left", cipher_id, left)
        if source is None:
            raise CipherKeyMissingError(
                f"cipher {cipher_id} of {redact_serial(station_sn)} carried no private key; "
                f"not asked again for {left:.0f}s",
                cipher_id=cipher_id,
                retry_after=left,
                endpoint=const.CIPHERS_PATH,
                device_sn=station_sn,
            )
        raise CipherUnavailableError(
            f"the cloud had no key for cipher {cipher_id} of {redact_serial(station_sn)} "
            f"under the owner id ({source}); not asked again for {left:.0f}s",
            cipher_id=cipher_id,
            owner_source=source,
            retry_after=left,
            endpoint=const.CIPHERS_PATH,
            device_sn=station_sn,
        )

    def _cipher_cooldown_left(self, station_sn: str) -> float:
        """Seconds left on ``station_sn``'s forced cipher-refresh cooldown; 0.0 when none."""
        since = self._cache.seconds_since_refresh("cipher", station_sn)
        return 0.0 if since is None else max(const.FORCED_REFRESH_COOLDOWN - since, 0.0)

    # ── status ───────────────────────────────────────────────────────────────

    def cloud_status(self) -> CloudStatus:
        """The login, throttle and refresh state as the cache holds it; never contacts the cloud.

        The login need and the session expiry cover the regions the next device list
        asks (:meth:`regions_to_list`); the login hold-off and the budget wait cover
        those and :attr:`region`, where a forced login goes. A password counts as available when one is
        cached or a string was given; a password callable is a prompt, so without
        either the need is ``PASSWORD_REQUIRED``. The cache must be loaded.
        """
        now = time.time()
        in_use = self.regions_to_list()
        scopes = self.login_scopes()
        sessions = {region: self._cached_session(region) for region in scopes}
        expiries = [
            cached[3]
            for region in in_use
            if (cached := sessions[region]) is not None and cached[3] is not None
        ]
        expires = min(expiries) if expiries else None
        if self.session_replaced:
            need = LoginNeed.REPLACED
        elif all(
            (cached := sessions[region]) is not None and self._session_usable(cached[3])
            for region in in_use
        ):
            need = LoginNeed.NONE
        elif self._password_at_hand(prompt=False):
            need = LoginNeed.CACHED_PASSWORD
        else:
            need = LoginNeed.PASSWORD_REQUIRED
        request_hold_off = self._held_off("requests")
        # A forced login or a reauthentication goes to :attr:`region` even when no
        # scope is in use.
        logging_in = [*in_use, self.region]
        login_hold_off = max(
            (left for r in logging_in if (left := self._held_off("login", r)) is not None),
            default=None,
        )
        budget_wait = max(
            (left for r in logging_in if (left := self._login_budget_wait(r)[1]) is not None),
            default=None,
        )
        count = max(self._login_budget_wait(r)[0] for r in const.REGIONS)
        attempts = self._cache.recent_logins(math.inf)
        return CloudStatus(
            login_need=need,
            password_cached=self._cache.password is not None,
            session_expires_in=None if expires is None else max(expires - now, 0.0),
            request_hold_off=request_hold_off,
            login_hold_off=login_hold_off,
            logins_in_window=count,
            login_budget=const.LOGIN_BUDGET,
            login_window=const.LOGIN_BUDGET_WINDOW_SECONDS,
            next_login_allowed_in=max(
                (w for w in (request_hold_off, login_hold_off, budget_wait) if w is not None),
                default=0.0,
            ),
            last_login_attempt_age=now - attempts[-1] if attempts else None,
            device_list_refresh_age=self._cache.seconds_since_refresh("owner"),
            stations={sn: self._station_refresh_status(sn) for sn in self._cache.station_serials()},
            regions={
                region: self._region_status(region, sessions[region], in_use, now)
                for region in scopes
            },
            countries_waiting=self._waiting_status(),
        )

    def _waiting_status(self) -> dict[str, CountryStatus]:
        """Each login country asked for that is not in use (:attr:`CloudStatus.countries_waiting`):
        the waiting ones eufy has not served, and the extra ones it refused or names no
        cluster for. One only :meth:`async_try_countries` asks for is none of them."""
        status: dict[str, CountryStatus] = {}
        if (in_use := self._country_in_use()) is None:
            return status
        homes, asked = _cached_extra_homes(self._cache), self._country_asked
        unserved = set(self._extras_answered)
        if asked is not None and asked.home_region is None:
            unserved.add(asked.code)
        waiting = self._countries_waiting()
        for code in dict.fromkeys((*waiting, *self._extra_countries)):
            if code not in homes and code != in_use.code:
                none = code in unserved
                status[code] = CountryStatus(
                    scope=None,
                    refusal=CountryRefusal.NO_CLUSTER if none else None,
                    next_login_in=None if none else self._next_login_allowed_in(self.region),
                )
        for scope in waiting.values():
            if scope is not None and not self._is_served(scope):
                found = self._country_refusal(scope)
                kept = self._usable_session_cached(scope)
                wait = 0.0 if kept else self._next_login_allowed_in(scope)
                status[str(const.scope_country(scope))] = CountryStatus(
                    scope=scope,
                    refusal=None if found is None else found[0],
                    next_login_in=wait if found is None else found[1],
                )
        for scope in self.refused_regions():
            status[str(const.scope_country(scope))] = CountryStatus(
                scope=scope, refusal=CountryRefusal.LOGIN, next_login_in=None
            )
        if self._refused_before(self._password):  # no login by itself, so no time for one
            for code, held in status.items():
                if held.scope is None or not self._usable_session_cached(held.scope):
                    status[code] = replace(held, next_login_in=None)
        return status

    def _countries_lacking(self) -> dict[str, bool]:
        """Whether eufy refused it, by login scope, for each country asked for whose devices
        the lists of the scopes in use cannot name; one whose cluster is not known stands by
        its code, except an extra country eufy names none for."""
        waiting, status = self._countries_waiting(), self._waiting_status()
        in_use = self.login_scopes()
        lacking: dict[str, bool] = {}
        for code in dict.fromkeys((*waiting, *status)):
            refusal = status[code].refusal if code in status else None
            scope = waiting.get(code) or code
            if code not in waiting and (scope in in_use or refusal is not None):
                continue
            lacking[scope] = refusal is not None
        return lacking

    def _next_login_allowed_in(self, region: str) -> float:
        """Seconds until a login to ``region`` is not refused locally; 0.0 when allowed now."""
        budget = self._login_budget_wait(region)[1]
        waits = (self._held_off("requests"), self._held_off("login", region), budget)
        return max((wait for wait in waits if wait is not None), default=0.0)

    def _region_status(
        self,
        region: str,
        cached: tuple[str, str, str, float | None] | None,
        in_use: list[str],
        now: float,
    ) -> RegionStatus:
        listing = self._listings().get(region, {})
        at = listing.get("at")
        country = self._cache.cloud_sessions().get(region, {}).get("country_code")
        expires = cached[3] if cached else None
        return RegionStatus(
            session_state=self._session_state(region, cached),
            session_expires_in=None if expires is None else max(expires - now, 0.0),
            devices=_count(listing.get("devices")) if listing else None,
            listed_age=now - at if isinstance(at, (int, float)) and at else None,
            country_code=country if isinstance(country, str) else None,
            in_use=region in in_use,
            suspended=region in self.suspended_regions(),
            login_refused=region in self.refused_regions(),
            logins_in_window=self._login_budget_wait(region)[0],
            next_login_allowed_in=self._next_login_allowed_in(region),
        )

    def _session_state(
        self, region: str, cached: tuple[str, str, str, float | None] | None
    ) -> SessionState:
        held = self._identities.get(region)
        if (held is not None and held.auth_token) or (
            cached is not None and self._session_usable(cached[3])
        ):
            return SessionState.USABLE
        if cached is not None:
            return SessionState.EXPIRED
        ended = self._cache.cloud_sessions().get(region, {}).get(_ENDED_KEY)
        return (
            SessionState(ended)
            if ended in (SessionState.ENDED, SessionState.REPLACED)
            else (SessionState.NONE)
        )

    def _station_refresh_status(self, station_sn: str) -> StationRefreshStatus:
        return StationRefreshStatus(
            cipher_refresh_age=self._cache.seconds_since_refresh("cipher", station_sn),
            key_refresh_outstanding=self._cache.key_refresh_outstanding(station_sn) is not None,
            next_automatic_refresh_in=max(
                self._cipher_cooldown_left(station_sn),
                self._cache.key_refresh_slow_retry_left(station_sn),
            ),
        )

    async def _hold_off(
        self,
        throttle: const.Throttle,
        code: int,
        message: str,
        path: str,
        *,
        region: str,
        retry_after: float | None = None,
    ) -> NoReturn:
        """Record and persist the hold-off a throttling answer starts, then raise it.

        A per-region login throttle holds off logins to ``region``, the region that
        answered it; another login throttle (a credential lock) every region's logins; a
        request throttle every call.
        """
        kind = "login" if throttle.login_only else "requests"
        seconds = min(max(throttle.seconds, retry_after or 0.0), const.LOCKOUT_HOLD_OFF_SECONDS)
        self._record_hold_off(
            login_only=throttle.login_only,
            seconds=seconds,
            region=region if throttle.per_region else None,
        )
        await self._cache.async_save()
        left = self._held_off(kind, region) or seconds
        _LOGGER.warning(
            "eufy cloud throttled %s (code %s: %s); no %s for %.0f min",
            path,
            code,
            message,
            f"{region} logins" if throttle.login_only else "cloud calls",
            left / 60,
        )
        error = LoginLimitedError if throttle.login_only else RateLimitedError
        raise error(
            f"cloud throttled {path} (code {code}): {message}".rstrip(": "),
            retry_after=left,
            code=code,
            scope=region if throttle.login_only and throttle.per_region else None,
            origin="cloud",
        )

    # ── envelope ─────────────────────────────────────────────────────────────

    async def _authenticated_call(
        self,
        host: str,
        path: str,
        payload: Mapping[str, Any] | None,
        *,
        region: str,
        expect_data: bool = True,
        login: bool = True,
    ) -> Any:
        """A signed call on ``region``'s session, with one automatic re-login on an
        expired-token or re-key code (``login``: see :meth:`_with_session`).

        ``expect_data=False`` for endpoints whose success is a bare ``code: 0``.
        """

        async def call(identity: _Identity) -> Any:
            _code, _resp, data = await self._call(host, path, payload, identity)
            return data

        data = await self._with_session(call, region, login=login)
        if data is None and expect_data:
            raise EmptyResponseError(_SUCCESS, "response carried no data", endpoint=path)
        return data

    async def _key_exchange(
        self,
        host: str,
        path: str,
        preset_key: str,
        *,
        auth: _Identity | None = None,
        region: str = const.DEFAULT_REGION,
    ) -> _Identity:
        """Run one ECDH key exchange; returns a transport identity (no token yet) for the
        login scope ``region``, whose install id (:meth:`_install_id`) it carries.

        ``auth`` signs the exchange with a session (the security realm needs one).
        """
        exchange = crypto.start_key_exchange(preset_key)
        _LOGGER.debug(
            "key exchange %s: key_ident %s, client public key %s, client private key %s",
            path,
            Identifier(exchange.key_ident),
            crypto.public_key_hex(exchange.private_key),
            Secret(crypto.private_key_hex(exchange.private_key)),
        )
        _code, _resp, data = await self._call(
            host,
            path,
            None,
            _Identity(key_ident=exchange.key_ident, shared_key="", region=region),
            bootstrap=exchange,
            preset_key=preset_key,
            auth=auth,
        )
        server_pub = _mapping(data or {}, path).get("server_public_key")
        if not isinstance(server_pub, str) or not server_pub:
            raise CloudApiError(_SUCCESS, "key exchange returned no server key", endpoint=path)
        shared_key = crypto.finish_key_exchange(exchange, server_pub, preset_key)
        _LOGGER.debug(
            "key exchange %s: server public key %s, shared_key %s",
            path,
            crypto.preset_decrypt(server_pub, preset_key),
            Secret(shared_key),
        )
        return _Identity(key_ident=exchange.key_ident, shared_key=shared_key, region=region)

    def _install_id(self, region: str) -> str:
        """The ``openudid`` of scope ``region``: the install's own for a region; for an
        extra country a separate id minted once and kept (``cloud.install_ids``). eufy
        holds one session per install id and cluster, so a second country's login under
        the same id would end the first's session. A renamed scope keeps the one its session
        was made with (:meth:`_rename_scopes`), unless the region's own scope uses it."""
        sessions = self._cache.cloud_sessions()
        kept = sessions.get(region, {}).get(_INSTALL_ID_KEY)
        main = sessions.get(const.scope_region(region), {})
        # An older version's login to a renamed region scope took ``openudid`` and keeps no id.
        taken = kept == self._cache.openudid and _AB_KEY in main and _INSTALL_ID_KEY not in main
        if isinstance(kept, str) and kept and not taken:
            return kept
        if const.scope_country(region) is None:
            return self._cache.openudid
        ids = self._cache.section("cloud").setdefault(INSTALL_IDS_KEY, {})
        value = ids.get(region)
        if not isinstance(value, str) or not value:
            value = ids[region] = secrets.token_hex(8)
        return value

    def _headers(
        self,
        identity: _Identity,
        *,
        ts: str,
        nonce: str,
        signature: str,
        authenticated: bool,
        category: bool,
        auth_token: str | None,
        auth_user_id: str | None,
    ) -> dict[str, str]:
        headers = {
            "app-name": const.APP_NAME,
            "app-version": const.APP_VERSION,
            "app_version": const.APP_VERSION,
            "os-type": const.OS_TYPE,
            "os_type": const.OS_TYPE,
            "os-version": const.OS_VERSION,
            "os_version": const.OS_VERSION,
            "model-type": const.MODEL_TYPE,
            "phone-model": const.PHONE_MODEL,
            "phone_model": const.PHONE_MODEL,
            "openudid": self._install_id(identity.region),
            "x-encryption-info": const.ENCRYPTION_INFO,
            "x-key-ident": identity.key_ident,
            "x-request-ts": ts,
            "x-request-once": nonce,
            "x-signature": signature,
            "content-type": "application/json",
            "accept": "application/json",
            "accept-charset": "UTF-8",
            "user-agent": const.USER_AGENT,
            "country": self._country_header(identity.region),
            "language": const.DEFAULT_LANGUAGE,
            "timezone": self._timezone,
        }
        if authenticated and auth_token:
            headers["x-auth-token"] = auth_token
            headers["authorization"] = auth_token
            if auth_user_id:
                headers["gtoken"] = crypto.gtoken(auth_user_id)
        if category:
            headers["category"] = const.CATEGORY
            headers["app-tab"] = const.CATEGORY
        return headers

    async def _call(
        self,
        host: str,
        path: str,
        payload: Mapping[str, Any] | None,
        identity: _Identity,
        *,
        tolerate: frozenset[int] = frozenset(),
        category: bool = False,
        bootstrap: crypto.KeyExchange | None = None,
        preset_key: str | None = None,
        auth: _Identity | None = None,
        query: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any], Any]:
        """POST one MegaCrypto call; sign, encrypt, and check the body code.

        With ``query`` the call is a GET of ``path`` with that query instead: no body
        (``payload`` is not sent), the signature over the timestamp and nonce alone.
        Returns ``(code, full response, decrypted data)``. Raises the typed error
        for a failing ``code`` unless it is in ``tolerate``; ``data`` is the
        decrypted payload (dict or list), or None on a success with no data.
        Nothing is sent while a hold-off runs.
        """
        self._raise_if_held_off(login=False)
        body, headers = self._signed_request(
            identity,
            payload,
            category=category,
            bootstrap=bootstrap,
            preset_key=preset_key,
            auth=auth,
            get=query is not None,
        )
        if query is not None:
            status, retry_after, text, started = await self._get(
                f"https://{host}{path}?{urlencode(query)}", path, headers
            )
        else:
            status, retry_after, text, started = await self._post(
                f"https://{host}{path}",
                path,
                headers,
                body,
                shown=(
                    {"client_public_key": bootstrap.client_public_key}
                    if bootstrap is not None
                    else dict(payload or {})
                ),
            )
        await self._raise_for_status(
            status, text, path, retry_after=retry_after, started=started, region=identity.region
        )
        parsed = _envelope_object(text, path)
        code = _body_code(parsed.get("code", _SUCCESS), path)
        if code == _SUCCESS or code in tolerate:
            return code, parsed, self._accepted_data(parsed, code, path, identity, started)
        await self._raise_for_answer_code(
            code, parsed, path, started=started, region=identity.region
        )
        raise AssertionError("unreachable")  # pragma: no cover

    def _signed_request(
        self,
        identity: _Identity,
        payload: Mapping[str, Any] | None,
        *,
        category: bool,
        bootstrap: crypto.KeyExchange | None,
        preset_key: str | None,
        auth: _Identity | None,
        get: bool = False,
    ) -> tuple[str, dict[str, str]]:
        """The body and headers of one call, stamped and signed now.

        A key exchange (``bootstrap`` with ``preset_key``) sends the client public key
        in plain, signed with the preset and authenticated by ``auth``; any other call
        sends ``payload`` encrypted under ``identity``'s shared key and signed with its
        signing key, authenticated by ``identity``'s token. A ``get`` has no body
        (``""``): its signature covers the timestamp and nonce alone, as the eufy app
        signs a request without a body.
        """
        ts = str(int(time.time()))
        nonce = crypto.new_key_ident()

        if bootstrap is not None and preset_key is not None:
            # Key exchange: plaintext body, signed with the preset. The security
            # realm exchange is authenticated (token + gtoken) but sends no category.
            body = json.dumps({"client_public_key": bootstrap.client_public_key})
            signature = crypto.x_signature(preset_key, ts, nonce, bootstrap.client_public_key)
            authenticated = auth is not None
            auth_token = auth.auth_token if auth else None
            auth_user_id = auth.user_id if auth else None
        elif get:
            body = ""
            signature = crypto.x_signature(crypto.signing_key(identity.shared_key), ts, nonce)
            authenticated = identity.auth_token is not None
            auth_token = identity.auth_token
            auth_user_id = identity.user_id
        else:
            # Established identity: encrypt the body (an empty body still must be
            # encrypted — the gateway decrypts every authenticated body).
            body = crypto.body_encrypt(json.dumps(dict(payload or {})), identity.shared_key)
            signature = crypto.x_signature(crypto.signing_key(identity.shared_key), ts, nonce, body)
            authenticated = identity.auth_token is not None
            auth_token = identity.auth_token
            auth_user_id = identity.user_id

        headers = self._headers(
            identity,
            ts=ts,
            nonce=nonce,
            signature=signature,
            authenticated=authenticated,
            category=category,
            auth_token=auth_token,
            auth_user_id=auth_user_id,
        )
        return body, headers

    async def _get(
        self, url: str, path: str, headers: dict[str, str]
    ) -> tuple[int, float | None, str, float]:
        """GET ``url``; returns and raises as :meth:`_post`."""
        import aiohttp  # noqa: PLC0415 - deferred so a cache-only run never imports it

        _LOGGER.debug("→ GET %s headers=%s", path, Payload(headers))
        started = time.monotonic()
        try:
            async with async_request(self._http(), url, headers) as resp:
                status = resp.status
                retry_after = _retry_after(resp.headers.get("Retry-After"))
                text = await resp.text()
        except (aiohttp.ClientError, TimeoutError) as exc:
            _LOGGER.debug("← %s failed after %.0f ms: %s", path, _ms(started), _failure(exc))
            raise CommunicationError(f"cloud request to {path} failed: {exc}") from exc
        except UnicodeDecodeError as exc:
            raise ProtocolError(f"cloud response to {path} was not text: {exc}") from exc
        _WIRE.debug("← %s HTTP %s body %s", path, status, Answer(text))
        return status, retry_after, text, started

    async def _post(
        self, url: str, path: str, headers: dict[str, str], body: str, *, shown: Mapping[str, Any]
    ) -> tuple[int, float | None, str, float]:
        """POST ``body`` to ``url`` (``shown`` is what the debug log prints of it).

        Returns ``(HTTP status, Retry-After seconds, response text, monotonic start)``.
        Raises :class:`CommunicationError` when no answer arrives (a client error, the
        timeout, a redirect off eufy's https hosts: :func:`~._redirects.async_request`) and
        :class:`ProtocolError` for an answer that is not text.
        """
        import aiohttp  # noqa: PLC0415 - deferred so a cache-only run never imports it

        _LOGGER.debug("→ POST %s headers=%s body=%s", url, Payload(headers), Payload(shown))
        _WIRE.debug("POST %s body %s", url, body)
        started = time.monotonic()
        try:
            async with async_request(self._http(), url, headers, data=body) as resp:
                status = resp.status
                retry_after = _retry_after(resp.headers.get("Retry-After"))
                text = await resp.text()
        except (aiohttp.ClientError, TimeoutError) as exc:
            _LOGGER.debug("← %s failed after %.0f ms: %s", path, _ms(started), _failure(exc))
            raise CommunicationError(f"cloud request to {path} failed: {exc}") from exc
        except UnicodeDecodeError as exc:
            raise ProtocolError(f"cloud response to {path} was not text: {exc}") from exc
        _WIRE.debug("← %s HTTP %s body %s", path, status, Answer(text))
        return status, retry_after, text, started

    async def _raise_for_status(
        self,
        status: int,
        text: str,
        path: str,
        *,
        retry_after: float | None,
        started: float,
        region: str,
    ) -> None:
        """Raise the typed error of an HTTP status other than 200: HTTP 429 starts a
        hold-off (:meth:`_hold_off`), HTTP 401 is :class:`SessionReplacedError` for a
        replaced-session body code and ``_SessionExpiredError`` otherwise, any other
        status :func:`classify_refusal`'s error."""
        if status != 200:
            _LOGGER.debug(
                "← %s HTTP %s in %.0f ms (Retry-After %s): %s",
                path,
                status,
                _ms(started),
                retry_after,
                Answer(text, limit=500),
            )

        if status == const.HTTP_TOO_MANY_REQUESTS:
            await self._hold_off(
                _HTTP_429_THROTTLE,
                status,
                "HTTP 429",
                path,
                region=region,
                retry_after=retry_after,
            )
        if status == const.HTTP_UNAUTHORIZED:
            body_code = _loose_code(text)
            if body_code in const.SESSION_REPLACED_CODES:
                raise SessionReplacedError(
                    f"cloud request to {path} returned HTTP 401 (code {body_code})",
                    code=body_code,
                )
            # Any other 401 body: the session is not usable, not taken over.
            raise _SessionExpiredError(
                f"cloud request to {path} returned HTTP 401 (code {body_code})",
                code=body_code or status,
            )
        if status != 200:
            raise classify_refusal(status, _loose_code(text), _message(_loose_object(text)), path)

    def _accepted_data(
        self, parsed: Mapping[str, Any], code: int, path: str, identity: _Identity, started: float
    ) -> Any:
        """The decrypted ``data`` of an accepted answer (:meth:`_decode_data`), logged
        (the summarised lists as counts, in full on the wire logger; a picture as its
        length only)."""
        data = self._decode_data(parsed, identity)
        listed = _SUMMARISED_LISTS.get(path)
        _LOGGER.debug(
            "← %s HTTP 200 code %s in %.0f ms: %s",
            path,
            code,
            _ms(started),
            # Lists of devices, homes and invitations as counts (full in the wire dump).
            Payload({**parsed, "data": _without_picture(data, path)})
            if listed is None
            else _list_summary(data, listed),
        )
        if listed is not None:
            _WIRE.debug("← %s data %s", path, Payload(data, limit=1_000_000))
        return data

    async def _raise_for_answer_code(
        self, code: int, parsed: Mapping[str, Any], path: str, *, started: float, region: str
    ) -> NoReturn:
        """Raise the typed error of a failing body ``code``: a throttle code starts a
        hold-off (:meth:`_hold_off`), any other is mapped by :meth:`_raise_for_code`."""
        _LOGGER.debug(
            "← %s HTTP 200 code %s in %.0f ms: %s",
            path,
            code,
            _ms(started),
            Answer(parsed, limit=4000),
        )
        if (throttle := const.THROTTLE_CODES.get(code)) is not None:
            await self._hold_off(throttle, code, _message(parsed), path, region=region)
        self._raise_for_code(code, parsed, path)

    def _decode_data(self, parsed: Mapping[str, Any], identity: _Identity) -> Any:
        """Decrypt the ``data`` field if it is an encrypted string; pass a dict/list through."""
        data = parsed.get("data")
        if data is None or data == "":
            return None
        if isinstance(data, (dict, list)):
            return data
        if isinstance(data, str):
            plain = crypto.body_decrypt(data, identity.shared_key)
            try:
                return parse_json(plain)
            except ValueError as exc:
                raise ProtocolError("decrypted cloud data was not JSON") from exc
        raise ProtocolError(f"cloud data field was {type(data).__name__}, not an object")

    def _raise_for_code(self, code: int, parsed: Mapping[str, Any], path: str) -> NoReturn:
        msg = _message(parsed)
        if code in const.REKEY_CODES:
            raise _RekeyRequiredError(code, msg, endpoint=path)
        if code in const.SESSION_REPLACED_CODES:
            raise SessionReplacedError(f"cloud session ended (code {code}): {msg}", code=code)
        if code in const.SESSION_EXPIRED_CODES:
            raise _SessionExpiredError(f"cloud session expired (code {code}): {msg}", code=code)
        if code in const.AUTH_FAILURE_CODES:
            raise _CredentialsRejectedError(
                f"cloud rejected the credentials (code {code}): {msg}", code=code
            )
        raise CloudApiError(code, msg, endpoint=path)

    # ── arming groups (security realm) ───────────────────────────────────────

    async def _security_call(
        self, path: str, body: Mapping[str, Any], *, region: str, login: bool = True
    ) -> Any:
        """POST ``body`` to ``path`` on ``region``'s security host under a security-realm
        identity minted on the session (``category: eufy_security``); returns ``data``,
        None for a bare success. The key exchange and the call share one session retry
        (see :meth:`_with_session`)."""

        async def call(base: _Identity) -> Any:
            sec = await self._security_identity(base)
            _code, _resp, data = await self._call(
                const.security_host(const.scope_region(region)), path, body, sec, category=True
            )
            return data

        return await self._with_session(call, region, login=login)

    async def async_list_arming_groups(
        self, house_id: str, *, region: str, login: bool = True
    ) -> ArmingGroupList:
        """The arming groups of ``house_id`` (``guard_list``), in the cloud's order;
        not cached. ``region`` is the login scope that lists the house."""
        path = const.ARMING_GROUPS_PATH
        data = await self._security_call(
            path, arming.list_body(house_id), region=region, login=login
        )
        return arming.parse_group_list(data, house_id, path)

    async def async_add_arming_group(
        self,
        house_id: str,
        name: str,
        members: Sequence[ArmingGroupMember],
        *,
        region: str,
    ) -> None:
        """Create a user group (``add_guard``) as given; the cloud answers no group id,
        so list the groups to find it. Nothing is validated here (see
        :meth:`~..client.EufySecurity.async_create_arming_group`)."""
        await self._security_call(
            const.ARMING_GROUP_ADD_PATH, arming.add_body(house_id, name, members), region=region
        )

    async def async_update_arming_group(
        self,
        house_id: str,
        group_id: str,
        *,
        region: str,
        name: str,
        members: Sequence[ArmingGroupMember],
    ) -> None:
        """Set a group's name and its whole member list (``update_guard``), as given.

        Both are required: the cloud refuses an update that lacks either, so pass the
        current value of the one that does not change
        (:meth:`~..client.EufySecurity.async_update_arming_group` takes it from the
        group list). Nothing is validated here.
        """
        body = arming.update_body(house_id, group_id, name=name, members=members)
        await self._security_call(const.ARMING_GROUP_UPDATE_PATH, body, region=region)

    async def async_delete_arming_group(self, house_id: str, group_id: str, *, region: str) -> None:
        """Delete a group (``delete_guard``)."""
        await self._security_call(
            const.ARMING_GROUP_DELETE_PATH, arming.delete_body(house_id, group_id), region=region
        )

    async def async_activate_arming_group(
        self, house_id: str, group_id: str, *, region: str, user_name: str | None = None
    ) -> None:
        """Record an activation of a group by ``user_name`` (``setup_guard``); by default
        the account's nickname, as the app records it (:meth:`async_activation_user_name`).
        The cloud changes no station's mode: the members' guard-mode writes are the
        caller's (see :meth:`~..client.EufySecurity.async_activate_arming_group`)."""
        name = user_name or await self.async_activation_user_name(region)
        body = arming.activate_body(house_id, group_id, name)
        await self._security_call(const.ARMING_GROUP_ACTIVATE_PATH, body, region=region)

    async def async_arming_group_logs(
        self, house_id: str, group_id: str, *, region: str, login: bool = True
    ) -> tuple[ArmingGroupLog, ...]:
        """The activation records of a group (``get_guard_logs``), in the cloud's order;
        not cached."""
        path = const.ARMING_GROUP_LOGS_PATH
        data = await self._security_call(
            path, arming.logs_body(house_id, group_id), region=region, login=login
        )
        return arming.parse_logs(data, path)

    # ── push pictures ────────────────────────────────────────────────────────

    async def async_get_faces(
        self,
        face_ids: Sequence[int],
        station_sn: str,
        *,
        region: str | None = None,
        login: bool = True,
    ) -> list[CloudFace]:
        """The cloud's face records of ``face_ids`` (``aiassis/get_faces_by_ids`` on the
        security realm), in the cloud's order; not cached.

        ``face_ids`` are AI face ids (a push's ``SecurityEvent.face_id``); ``station_sn``
        is the serial the push names (the eufy app sends the push's ``s``, the camera's
        serial on a HomeBase 2 push). ``region`` defaults to that serial's
        (:meth:`device_region`). An id the cloud has no record of is left out, so the
        list may be shorter or empty. Raises the cloud call's typed errors, and
        :class:`~.exceptions.ProtocolError` when the answer is not a list.
        """
        path = const.FACES_BY_IDS_PATH
        body = {"ai_face_ids": list(face_ids), "station_sn": station_sn}
        data = await self._security_call(
            path, body, region=region or self.device_region(station_sn), login=login
        )
        return parse_faces(data, path)

    async def async_fetch_picture(self, url: str, *, region: str | None = None) -> bytes:
        """The bytes of a picture URL the cloud named: a face record's ``face_url``, a
        push's https ``pic_url``. One GET, at most :data:`~.const.PICTURE_MAX_BYTES`.

        To eufy's own hosts (:func:`~.const.is_eufy_host`) the request carries
        ``region``'s session token and ``gtoken``, as the eufy app's image loader does,
        when a session is held or cached (never a login); any other host, one the
        request is redirected to included, gets no credential. ``region`` defaults to
        :attr:`region`. The URL is never logged.

        Raises :class:`~.exceptions.UnsupportedError` for a URL that is not https,
        :class:`~.exceptions.CloudApiError` (code = the HTTP status) for a refusal,
        :class:`~.exceptions.CommunicationError` for a transport failure and
        :class:`~.exceptions.ProtocolError` for a body over the limit.
        """
        import aiohttp  # noqa: PLC0415 - deferred so a cache-only run never imports it

        parsed = urlsplit(url)
        host = parsed.hostname or ""
        if parsed.scheme != "https" or not host:
            raise UnsupportedError("a picture URL must be https")
        plain = {"app-name": const.APP_NAME, "model-type": const.MODEL_TYPE}
        headers = dict(plain)
        if const.is_eufy_host(host):
            try:
                identity = await self._ensure_session(region or self.region, login=False)
            except NoCachedSessionError:
                identity = None
            if identity is not None and identity.auth_token:
                headers["x-auth-token"] = identity.auth_token
                if identity.user_id:
                    headers["gtoken"] = crypto.gtoken(identity.user_id)
        limit = const.PICTURE_MAX_BYTES
        try:
            async with async_request(self._http(), url, headers, foreign_headers=plain) as resp:
                status = resp.status
                body = bytearray()
                if status == 200:
                    async for chunk in resp.content.iter_chunked(64 * 1024):
                        body += chunk
                        if len(body) > limit:
                            break
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise CommunicationError(f"picture download from {host} failed: {exc}") from exc
        _LOGGER.debug("picture GET on %s: HTTP %s, %d bytes", host, status, len(body))
        if status != 200:
            raise CloudApiError(status, f"picture download refused (HTTP {status})", endpoint=host)
        if len(body) > limit:
            raise ProtocolError(f"picture from {host} is larger than {limit} bytes")
        return bytes(body)


def _check_owner_id(owner: str, station_sn: str) -> None:
    """Raise ``ProtocolError`` unless ``owner`` fits the P2P command's account field.

    Every command carries the owner id in a NUL-terminated ``char[128]``, so it must
    be printable ASCII and at most 127 bytes. No narrower shape (40 hex, say) is
    assumed: that width was measured on one account only.
    """
    from ..p2p.messages import _ECB_ACCOUNT_LEN  # noqa: PLC0415 - the field's one definition

    if not (owner and owner.isascii() and owner.isprintable() and len(owner) < _ECB_ACCOUNT_LEN):
        raise ProtocolError(
            f"owner id for {redact_serial(station_sn)} is not printable ASCII of at most "
            f"{_ECB_ACCOUNT_LEN - 1} characters ({len(owner)} characters)",
            device_sn=station_sn,
        )


def _cipher_items(data: object) -> list[object]:
    """The entries of a non-empty ``get_ciphers`` ``data``: a list, ``{"ciphers": [...]}``
    or one entry."""
    items = (
        data
        if isinstance(data, list)
        else _mapping(data, const.CIPHERS_PATH).get("ciphers", [data])
    )
    if not isinstance(items, list):
        raise ProtocolError(f"cloud response to {const.CIPHERS_PATH} has no cipher list")
    return items


def _house_devices_body(house_id: str) -> dict[str, Any]:
    """The eufy app's ``get_devs_list`` body **[declared: app]**: ``house_id``
    :data:`_ALL_HOUSES` asks every device of the account, a house id that house's own."""
    return {"house_id": house_id, "device_sns": {}}


def _merge_house(
    entries: Sequence[Mapping[str, Any]], house_id: str, answer: Sequence[Mapping[str, Any]]
) -> list[Mapping[str, Any]]:
    """``entries`` with house ``house_id``'s own list ``answer`` merged in as the eufy app
    merges it **[declared: app]**: the answer replaces every entry of that house and
    every entry of a serial it names."""
    named = {str(entry.get("device_sn") or "") for entry in answer}
    kept = [
        entry
        for entry in entries
        if str(entry.get("device_sn") or "") not in named
        and str(entry.get("house_id") or "") != house_id
    ]
    return [*kept, *answer]


def _device_list(data: object) -> list[Mapping[str, Any]]:
    """The entries of a ``get_devs_list`` answer; ``ProtocolError`` for a malformed one.

    A malformed success raises, so it never overwrites a good cached list.
    """
    if isinstance(data, Mapping):
        if "devices" not in data:
            raise ProtocolError(f"cloud response to {const.DEVICES_PATH} has no devices")
        data = data["devices"]
    if data is None:
        return []
    if not isinstance(data, list):
        raise ProtocolError(f"cloud response to {const.DEVICES_PATH} has no device list")
    return [entry for entry in data if isinstance(entry, Mapping)]


def _list_summary(data: object, key: str) -> str:
    """``data[key]``'s entry count for a log line: 0 for none, ``?`` for no list."""
    listed = data.get(key) if isinstance(data, Mapping) else data
    count = 0 if listed is None else len(listed) if isinstance(listed, list) else "?"
    return f"<{count} {key}>"


def _without_picture(data: object, path: str) -> object:
    """``data`` for a log line: ``path``'s picture field (:data:`_PICTURE_FIELDS`) as
    ``<image N chars>``, whatever the secrets switch."""
    field = _PICTURE_FIELDS.get(path)
    if field is None or not isinstance(data, Mapping) or field not in data:
        return data
    return {**data, field: f"<image {len(str(data[field]))} chars>"}


def _count(value: object) -> int:
    """A stored device count; 0 for anything else."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _message(parsed: Mapping[str, Any]) -> str:
    """The message of a refusal, for an error text: the cloud can quote the request's token
    in it, which is masked."""
    return mask_tokens(str(parsed.get("msg") or parsed.get("message") or ""))


def _failure(exc: BaseException) -> str:
    """A failed request's error for a log line. Not its ``repr``, which can hold the
    request's headers and with them the session token."""
    return f"{type(exc).__name__}: {exc}"


def _ms(started: float) -> float:
    return (time.monotonic() - started) * 1000


def _epoch(value: object) -> str:
    """An epoch-seconds value as local ISO time for a log line, else ``repr``."""
    if isinstance(value, int | float) and not isinstance(value, bool):
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(value))
    return repr(value)


def classify_refusal(
    status: int, body_code: int | None, message: str = "", path: str = ""
) -> EufySecurityError:
    """The error for a non-200, non-401 answer (HTTP 401 is a kick-out, handled first).

    HTTP 463, or a re-key body code under any status, is the gateway refusing a lapsed
    key identity (live: HTTP 463 with body 4404): the session retries it once with a new
    key exchange. Anything else is a :class:`CommunicationError` naming the body code.
    """
    if status == const.HTTP_NEED_EXCHANGED_KEY or body_code in const.REKEY_CODES:
        return _RekeyRequiredError(
            body_code or status,
            f"HTTP {status}: {message}".rstrip(": "),
            endpoint=path,
            status=status,
        )
    where = f" (code {body_code})" if body_code is not None else ""
    return CommunicationError(
        f"cloud request to {path or 'the cloud'} returned HTTP {status}{where}"
    )


def _loose_object(text: str) -> Mapping[str, Any]:
    """An error page's JSON object, or an empty one."""
    try:
        parsed = parse_json(text)
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _loose_code(text: str) -> int | None:
    """The body ``code`` of an error page if it carries one (a 401 body may not)."""
    code = _loose_object(text).get("code")
    return code if isinstance(code, int) and not isinstance(code, bool) else None


def _retry_after(value: str | None) -> float | None:
    """A ``Retry-After`` in seconds; None when absent or an HTTP date."""
    try:
        seconds = float(value) if value else None
    except ValueError:
        return None
    return seconds if seconds is not None and seconds >= 0 else None


def _envelope_object(text: str, path: str) -> dict[str, Any]:
    """``text`` of a 200 answer as its JSON object; :class:`CommunicationError` when it
    is no JSON object."""
    try:
        parsed = parse_json(text)
    except ValueError as exc:
        raise CommunicationError(f"cloud response to {path} was not JSON") from exc
    if not isinstance(parsed, dict):
        raise CommunicationError(f"cloud response to {path} was not an object")
    return parsed


def _body_code(value: object, path: str) -> int:
    """The body ``code`` as an int; :class:`ProtocolError` if it is not a number."""
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ProtocolError(f"cloud response to {path} carried a non-numeric code")
    try:
        return int(value)
    except ValueError as exc:
        raise ProtocolError(f"cloud response to {path} carried a non-numeric code") from exc
