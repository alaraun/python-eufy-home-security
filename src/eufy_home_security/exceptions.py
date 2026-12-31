"""Exception hierarchy.

Every error the library raises derives from :class:`EufySecurityError`, and each
branch maps onto one decision a caller (Home Assistant, in practice) has to make:

* :class:`AuthenticationError` — the credentials are wrong or need a human
  (reauthenticate).
* :class:`SessionReplacedError` — another client logged in with this account (a
  human decides; not a reauth).
* :class:`NoCachedSessionError` — there is no usable cached cloud session and the
  caller chose not to log in; nothing was sent (skip, not a reauth).
* :class:`CommunicationError` — the network or the station did not answer
  (retry later / mark unavailable).
* :class:`ProtocolError` — bytes arrived that do not decode (a bug, or a firmware
  change worth reporting).
* :class:`CommandError` — a command was not applied: the station received it and did not
  act on it or refused it; :class:`CurrentValueUnknownError` when it was not sent, because
  the current value it builds on is not known;
  :class:`AccountRejectedError` when it refused the account the command carried
  (check in the eufy app that the station is shared with this account).
* :class:`RecordNotFoundError` — no such record or media; its subclass
  :class:`StillNotWrittenError` means not yet (ask again later).
"""

from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING, ClassVar, Literal

if TYPE_CHECKING:
    from collections.abc import Iterable

    from .cloud.status import CountryRefusal
    from .devices.garage import GarageDoorState
    from .devices.locks import LockState
    from .station_config import StationConfig


class EufySecurityError(Exception):
    """Base class for every error raised by this library.

    ``device_sn`` is the serial of the device the error is about when its message names
    one (redacted there, as the first serial it names); None otherwise. ``device_sns``
    lists every device the error is about, in the order the message names them
    (``device_sn`` first): one entry for an error about one device, several for one that
    names several (a mode table that did not take), empty otherwise. Map them to the
    devices' names instead of parsing the message.
    """

    device_sn: str | None = None
    device_sns: tuple[str, ...] = ()

    def __init__(
        self, *args: object, device_sn: str | None = None, device_sns: Iterable[str] = ()
    ) -> None:
        super().__init__(*args)
        serials = tuple(dict.fromkeys(device_sns))
        if device_sn is not None:
            serials = (device_sn, *(s for s in serials if s != device_sn))
        self.device_sns = serials
        self.device_sn = serials[0] if serials else None


# ── cloud ────────────────────────────────────────────────────────────────────


class CloudError(EufySecurityError):
    """The eufy cloud could not complete a request."""


class CloudApiError(CloudError):
    """The cloud answered with a non-success body code.

    The eufy cloud reports most failures as HTTP 200 with a non-zero ``code`` in
    the body, so this carries that code rather than an HTTP status.
    """

    def __init__(
        self, code: int, message: str = "", *, endpoint: str = "", device_sn: str | None = None
    ) -> None:
        self.code = code
        self.message = message
        self.endpoint = endpoint
        where = f" ({endpoint})" if endpoint else ""
        super().__init__(f"cloud error {code}{where}: {message}".rstrip(": "), device_sn=device_sn)


class EmptyResponseError(CloudApiError):
    """The cloud reported success but returned no data.

    Seen when a request names an identity the account cannot see — e.g. asking for
    a station's cipher under a shared member's own user id instead of the owner's.
    """


class CipherUnavailableError(EmptyResponseError):
    """The cloud holds no key for the cipher a station named, under the owner id asked.

    ``get_ciphers`` answered success with no data for ``cipher_id`` under the owner id
    asked: ``owner_source`` is ``"own user id"`` when that is this account's own id,
    else ``"member.admin_user_id"`` (another account owns the station). Retrying
    does not change that answer, so the same station and cipher are not asked again
    for ``retry_after`` seconds: until then this is raised without a request. Not a
    reauth; the share or the station binding needs a human.
    """

    def __init__(
        self,
        message: str,
        *,
        cipher_id: int,
        owner_source: str,
        retry_after: float,
        endpoint: str = "",
        device_sn: str | None = None,
    ) -> None:
        self.cipher_id = cipher_id
        self.owner_source = owner_source
        self.retry_after = retry_after
        super().__init__(0, message, endpoint=endpoint, device_sn=device_sn)


class CipherKeyMissingError(EmptyResponseError):
    """The cloud's answer for a station's cipher carries no key.

    ``get_ciphers`` answered data, but no record of ``cipher_id`` holds an
    ``ecc_private_key`` or an RSA ``private_key``. Retrying does not change that answer,
    so the same station and cipher are not asked again for ``retry_after`` seconds: until
    then this is raised without a request.
    """

    def __init__(
        self,
        message: str,
        *,
        cipher_id: int,
        retry_after: float,
        endpoint: str = "",
        device_sn: str | None = None,
    ) -> None:
        self.cipher_id = cipher_id
        self.retry_after = retry_after
        super().__init__(0, message, endpoint=endpoint, device_sn=device_sn)


class KeyExchangeRefusedError(CloudApiError):
    """The cloud gateway refused this client's key identity, and a new one did not help.

    The gateway answers HTTP 463 (body code 4404 ``get identity error`` or 463) once the
    identity from the last key exchange has lapsed (after 72 hours, in one sample).
    The library then runs a new key exchange, keeps the auth token, and retries once, as
    the eufy app does (a login, a captcha answer included, is sent once more the same
    way); this error means that retry was refused as well. The token and credentials
    were not the problem, so it is not a reauth, and no login reached the cloud.
    ``code`` is the body code, ``status`` the HTTP status (200 when the code came in a
    success envelope).
    """

    def __init__(
        self, code: int, message: str = "", *, endpoint: str = "", status: int = 200
    ) -> None:
        self.status = status
        super().__init__(code, message, endpoint=endpoint)


type RateLimitOrigin = Literal["cloud", "hold_off", "budget", "cooldown"]
"""Who refused a call: ``"cloud"`` eufy answered with a throttle code now; ``"hold_off"``
the library refused it locally because eufy throttled earlier; ``"budget"`` the library's
own login budget refused it, eufy was not asked; ``"cooldown"`` the library's per-station
refresh cooldown refused it."""


class RateLimitedError(CloudError):
    """The cloud is throttling this account, or the library is holding off after it did.

    Once the cloud throttles, every later call is refused locally until the back-off
    expires: requests sent during a block reportedly restart it. ``retry_after`` is
    the seconds left (None when unknown); ``code`` is the body code (or HTTP status)
    that started it, 0 for a limit the library applies on its own. ``origin`` says
    who refused (:data:`RateLimitOrigin`); ``scope`` is the login scope a refused
    login was for (``"eu"``, ``"eu:CH"``), None when the refusal covers every call
    or every scope's logins.
    """

    _ORIGIN: ClassVar[RateLimitOrigin] = "cloud"

    def __init__(
        self,
        message: str = "",
        *,
        retry_after: float | None = None,
        code: int = 0,
        scope: str | None = None,
        origin: RateLimitOrigin | None = None,
        device_sn: str | None = None,
    ) -> None:
        self.retry_after = retry_after
        self.code = code
        self.scope = scope
        self.origin: RateLimitOrigin = origin or self._ORIGIN
        super().__init__(
            message or "the eufy cloud is rate-limiting this account", device_sn=device_sn
        )


class RefreshCooldownError(RateLimitedError):
    """A forced cipher-key refresh was refused by the library's own per-station cooldown.

    Not a eufy throttle: nothing was sent and the cloud limits are untouched (``code``
    is 0, ``origin`` ``"cooldown"``). It never becomes a ``CloudProblem``; wait
    ``retry_after``.
    """

    _ORIGIN: ClassVar[RateLimitOrigin] = "cooldown"


class LoginLimitedError(RateLimitedError):
    """Logins are blocked: too many of them, or too many failed ones.

    Not a credential problem, so not a reauth: wait ``retry_after``. Other cloud
    calls on a still-valid session keep working.
    """


class SessionReplacedError(CloudError):
    """Another client logged in with this account and the cloud ended this session.

    The eufy cloud keeps one session per account: a login from the app or another
    integration kicks the previous one out. The credentials are fine, so this is not
    a reauth, and nothing logs in again by itself — two clients on one account would
    kick each other out in a loop into the login lock. Every cloud call raises this
    until an explicit ``async_login(force=True)``; give each client its own account
    (shared from the owner) instead. ``code`` is the body code (or HTTP status).
    """

    def __init__(self, message: str = "", *, code: int = 0) -> None:
        self.code = code
        super().__init__(message or "another client logged in with this account")


class NoCachedSessionError(CloudError):
    """There is no usable cached cloud session and the caller chose not to log in.

    Raised by calls that must never spend a login, such as the thing
    description fetch: with no cached session, an unloaded session cache or one
    expiring within the safety margin, they refuse before sending anything; when the
    cloud answers the cached session as expired, they raise it instead of logging in
    again. Also raised, with no login sent, for a login asked for a region or ``scope``
    that is no login scope of the account (a removed sign-in country). It is not an
    :class:`AuthenticationError` — the credentials are not in question, so it must not
    start a reauth; the next ordinary call that may log in restores the session.
    """


class CountryRefusedError(CloudError):
    """eufy does not serve a login country tried with ``async_try_countries``.

    ``country`` is its code, ``reason`` why: ``login`` (eufy refused the login), ``password``
    (it refused the account's e-mail or password there; the stored password is kept),
    ``session`` (it refused the session, or another client took it over) or ``no_cluster`` (it
    names no cluster for the country). ``code`` is the body code of its answer (or HTTP
    status), 0 without one; the answer's own error is the ``__cause__``. The countries in use
    are not affected: choose another country. Only ``password`` can be the account's: a
    reauthentication with a changed password first, then another try.
    """

    def __init__(
        self, message: str, *, country: str, reason: CountryRefusal, code: int = 0
    ) -> None:
        self.country = country
        self.reason = reason
        self.code = code
        super().__init__(message)


class AuthenticationError(CloudError):
    """The account credentials were rejected, now or before (nothing is sent then), or missing."""


class _PasswordUnsentError(AuthenticationError):
    """The password is one eufy refused before for these login countries: it was not sent."""


class SessionRejectedError(AuthenticationError):
    """The cloud refuses the session a login gave, so another login would not help.

    HTTP 401 without the session-replaced code (26084), or a session-expired code, on a
    session the cloud has accepted no call on since its login or, when that login needed
    an e-mailed code, has answered no whole device list on. The e-mail and password (and
    the code) were accepted. The session is kept and tried by every later call.
    ``next_login_in`` is how many seconds from now the library waits before a call
    replaces it by a login of its own: 6 h after the login, then 12 h and 24 h while the
    cloud keeps refusing. None: it does not replace this session, because its login needed
    an e-mailed code; the user signs in again (``async_login(force=True)`` or
    ``async_reauthenticate``, which go out at any time). ``scope`` is the login scope whose
    session is refused (``"eu"``, an extra country's ``"eu:CH"``): pass it to those calls
    to sign in to that one alone. ``code`` is the answer's body code (the HTTP status when
    it has none). Not a takeover by another client: :class:`SessionReplacedError` is that.
    The subclass :class:`LoginRefusedError` is the other case: no session came of the login.
    """

    def __init__(
        self,
        message: str,
        *,
        code: int = 0,
        next_login_in: float | None = None,
        scope: str | None = None,
    ) -> None:
        self.code = code
        self.next_login_in = next_login_in
        self.scope = scope
        super().__init__(message)


class LoginRefusedError(SessionRejectedError):
    """The cloud refused the login itself like a session it does not accept (HTTP 401 or
    a session-expired code): the login gave no session.

    Neither the password nor a code was named wrong, so the cached password is kept. With
    no earlier session cached, nothing works until a login gets through: ask the user.
    The library's own renewals raise this without contacting the cloud for
    ``next_login_in`` seconds (6 h, then 12 h and 24 h while it keeps refusing); None when
    an earlier session is still cached (``login_need`` is then ``NONE``) or no wait runs.
    ``async_login`` and ``async_reauthenticate`` send a login at any time. ``scope`` is the
    login scope the login was for.
    """


class LoginChallengeError(AuthenticationError):
    """Login needs a human answer: an e-mailed verification code or a captcha.

    Re-run the login with the answer. ``login_id`` is the account's quick-login
    credential, not part of the challenge: the library fills it only from a login
    answer that carries one (none is declared) and sends it only when the caller
    passes it back. ``captcha_image`` is a data URI when the challenge is a
    captcha (``async_new_captcha`` fetches another one without a login). For a
    verification code the library has asked the cloud to e-mail one
    (``code_requested``); False when the login answer gave it no session to ask with.
    ``region`` is the login scope whose login asked (a region, or an extra country's
    ``<region>:<country>``); the answer goes there, also from a new client on the
    same cache.
    """

    def __init__(
        self,
        kind: str,
        *,
        login_id: str = "",
        captcha_id: str = "",
        captcha_image: str = "",
        code: int = 0,
        region: str = "",
        code_requested: bool = False,
    ) -> None:
        self.kind = kind
        self.code_requested = code_requested
        self.region = region
        self.login_id = login_id
        self.captcha_id = captcha_id
        self.captcha_image = captcha_image
        self.code = code
        super().__init__(f"login requires {kind}")


class LoginVerificationError(AuthenticationError):
    """The cloud refused the answer to an e-mailed verification code.

    The password was accepted by the login that raised the challenge, so it stays
    cached; the pending verification is dropped. Nothing logs in again by itself
    (each failed login counts toward the account lock): start over with a plain login,
    which raises a new challenge and e-mails a new code. ``code`` is the answer's body
    code (or HTTP status); ``region`` the login scope that was answered.
    """

    def __init__(self, message: str, *, code: int = 0, region: str = "") -> None:
        self.code = code
        self.region = region
        super().__init__(message)


class InviteCodeError(EufySecurityError):
    """An invitation needs the code its inviter shared, and none or a wrong one was given.

    ``missing`` is True when no code was given. The code is checked on this host, as
    the eufy app checks it; raised before anything is sent.
    """

    def __init__(self, message: str, *, missing: bool) -> None:
        self.missing = missing
        super().__init__(message)


# ── transport ────────────────────────────────────────────────────────────────


class CommunicationError(EufySecurityError):
    """The network or the device did not answer."""


class StationUnreachableError(CommunicationError):
    """The station did not answer LAN discovery or dropped the session."""


class DeviceTimeoutError(CommunicationError, TimeoutError):
    """A request was sent but no application-level answer arrived in time."""


class DoorStateReadError(DeviceTimeoutError):
    """The read of a garage door's state before an open or close failed; no door command
    was sent.

    The station did not answer the read, could not be reached, or the link went down during
    it (``__cause__`` is that error). A plain :class:`DeviceTimeoutError` or
    :class:`StationUnreachableError` from the same call does not say that: the command may
    have gone out.
    """


class DeviceBusyError(CommunicationError):
    """The device is busy with another request of this client; nothing was sent.

    Raised at once instead of queueing, so a second request never moves a pan/tilt
    camera away from the view the first one is capturing: another capture, or a
    command that turns or zooms the camera (a pan/tilt step, a go-to, a preset store
    or default-preset write, a live open at a preset, a zoom). A garage-door camera
    raises it for a door command while another one still waits for its door.
    """


class LiveCallBusyError(DeviceBusyError):
    """A station reached only over WebRTC takes no further live call now.

    Raised for a live view when the station answers that it is busy (486), and with nothing
    sent when every login the library has for live views there is in use, or while another
    view is open or opening on a device that is its own station. Raised at once for a live
    image or snapshot of another camera than the open views'. Close a view, then ask again. A
    view being closed, or whose open was cancelled or failed, is waited for instead.
    """


class LiveStreamLimitError(CommunicationError):
    """The station already carries this library's maximum of extra sessions; nothing was sent.

    ``limit`` is the number of extra sessions (live streams and recording downloads) this
    library opens to one station at most (:attr:`~.p2p.session.StationSession.max_sessions`
    - 1). A cap of the library, not a refusal by the station: retry when one of them
    closes, or raise the budget.
    """

    def __init__(self, message: str = "", *, limit: int) -> None:
        self.limit = limit
        super().__init__(message)


class SignalingError(CommunicationError):
    """The WebRTC signaling server refused a request or ended a call.

    ``code`` is the signaling response code (401 for a refused login; 480 or 486 for a
    refused call), None when the call ended without one (a hang-up).
    """

    def __init__(
        self, message: str, *, code: int | None = None, device_sn: str | None = None
    ) -> None:
        super().__init__(message, device_sn=device_sn)
        self.code = code


class CallRefusedError(SignalingError):
    """A WebRTC CALL was answered with an error code (480, 486) or hung up before the
    device's answer."""


class ProtocolError(EufySecurityError):
    """A frame could not be decoded or decrypted."""


class LockReplyMismatchError(ProtocolError):
    """A well-formed lock answer that does not answer this request.

    It names another lock, another command, or, answering a 1940 time-key request, a
    positive time value other than the request's, encrypted or not (a late answer to an
    earlier command). A caller waiting for its own answer keeps waiting; the eufy app
    drops such an answer the same way.
    """


class HandshakeError(ProtocolError):
    """The P2P session key could not be established.

    The usual cause is a cipher key that no longer matches the station (it was
    re-paired, or the cloud re-keyed it); the cure is to fetch the cipher again.
    """


class KeyRejectedCause(StrEnum):
    """Why a station rejected its cipher key (:attr:`KeyRejectedError.cause`)."""

    KEY_MISMATCH = "key_mismatch"
    """The reply's ECIES tag check fails under the key fetched for the cipher the station
    names, the re-fetched key fails too, and no other ECC key the client holds (any
    station's cache) opens it: the cloud serves a key for that cipher that the station does
    not use. ``other_keys_tried`` says how many other keys were held."""
    KEY_UNDER_OTHER_ID = "key_under_other_id"
    """The reply's ECIES tag check fails under the named cipher's key, and an ECC key the
    client holds (any station's cache) under another cipher id
    (:attr:`KeyRejectedError.matching_cipher_id`) passes it. The session does not switch
    to that key by itself (:meth:`~.client.EufySecurity.async_enable_key_override`)."""
    EARLIER_KEY_COPY = "earlier_key_copy"
    """The reply's ECIES tag check fails under the re-fetched key of the named cipher, and
    an earlier copy of the same cipher's key the client holds (another station's cache)
    passes it: eufy serves a new key for that cipher and the station still wraps to the
    earlier one. ``matching_cipher_id`` equals ``cipher_id``. The session does not switch
    to that key by itself, as above."""
    UNWRAP_FAILED = "unwrap_failed"
    """Any other failure to unwrap the session key: an RSA reply, an ECIES reply whose
    blob does not decode, or one that passes the tag check but carries no 32-byte key."""


class KeyRejectedError(HandshakeError):
    """The station rejected a cipher key that was already re-fetched.

    No further automatic fetch happens until a handshake succeeds, the slow retry
    window (``KEY_REFRESH_SLOW_RETRY``) passes, or the latch is released with
    ``async_reset_key_refresh``. The password is usually fine: this is not a reauth.

    ``cause`` says how the key failed (:class:`KeyRejectedCause`). After an ECIES tag
    failure, ``cipher_id`` is the cipher the station named, ``other_keys_tried`` the number
    of other ECC keys the client holds (any station's cache) that were tried against the
    same reply (no cloud call), and ``matching_cipher_id`` the cipher id of the one that
    opens it (None: none). All three are None for :attr:`KeyRejectedCause.UNWRAP_FAILED`.
    The error holds no key.
    """

    def __init__(
        self,
        message: str,
        *,
        cause: KeyRejectedCause = KeyRejectedCause.UNWRAP_FAILED,
        cipher_id: int | None = None,
        matching_cipher_id: int | None = None,
        other_keys_tried: int | None = None,
    ) -> None:
        super().__init__(message)
        self.cause = cause
        self.cipher_id = cipher_id
        self.matching_cipher_id = matching_cipher_id
        self.other_keys_tried = other_keys_tried


class KeyOverrideRefusal(StrEnum):
    """Why no key override was stored (:attr:`KeyOverrideError.reason`)."""

    NO_REJECTED_REPLY = "no_rejected_reply"
    """The client holds no reply of this station that its named key failed: the station did
    not answer since the client started, is not one this client serves over P2P, or
    failed for another reason."""
    NOT_ECIES = "not_ecies"
    """The station answers with the legacy RSA handshake, whose reply has no tag a key can
    be checked against."""
    NAMED_KEY_WORKS = "named_key_works"
    """The key of the cipher the station names works: the station connected with it since,
    or it opens the rejected reply, as held or, when no held key of the owner does, as eufy
    serves it. Nothing to override;
    :meth:`~.client.EufySecurity.async_reset_key_refresh` lets the station fetch it."""
    NO_MATCHING_KEY = "no_matching_key"
    """No key of the station's owner opens the reply, the whole cipher table included."""


class KeyOverrideError(EufySecurityError):
    """:meth:`~.client.EufySecurity.async_enable_key_override` stored no override;
    ``reason`` says why. ``cipher_id`` is the cipher the station named, None without a
    rejected reply."""

    def __init__(
        self,
        message: str,
        *,
        reason: KeyOverrideRefusal,
        cipher_id: int | None = None,
        device_sn: str | None = None,
    ) -> None:
        super().__init__(message, device_sn=device_sn)
        self.reason = reason
        self.cipher_id = cipher_id


class CipherUnusableError(HandshakeError):
    """The cipher's key material cannot establish a session — and re-fetching won't help.

    Unlike a stale key (a well-formed key the station no longer accepts, which a
    re-fetch may cure), the key itself is unusable: it does not parse as a key, or the
    cloud serves no ``ecc_private_key`` for a station on the ECIES handshake. A session
    raises it only for that missing ECIES key: a station on the RSA handshake whose key is
    missing or does not parse runs under the static key, as in the eufy app. The cloud serves the same bytes on every fetch, so the library
    does **not** re-fetch a key that does not parse and sets **no** re-fetch latch; the cipher is tried again only after the library
    changes or the cached key is dropped. ``cipher_id`` is the cipher the station
    named (``None`` until the session attaches it); ``reason`` is a short machine tag.
    """

    def __init__(
        self, message: str, *, cipher_id: int | None = None, reason: str | None = None
    ) -> None:
        super().__init__(message)
        self.cipher_id = cipher_id
        self.reason = reason


# ── commands ─────────────────────────────────────────────────────────────────


class CommandError(EufySecurityError):
    """A command was not applied."""


class CommandRejectedError(CommandError):
    """The station answered a command with an error code.

    ``from_result``: the code is the command's own result on the request channel (a
    receipt), not a code inside a reply's body; after a busy result there (1 to 20)
    over P2P the command has been sent once more before this is raised, as the eufy app
    does. Over WebRTC a positive result is success, except to an arm sent as a scalar,
    which is then confirmed or raises :class:`CommandNotAppliedError`.
    """

    def __init__(
        self,
        command: int,
        code: int,
        message: str = "",
        *,
        device_sn: str | None = None,
        from_result: bool = False,
    ) -> None:
        self.command = command
        self.code = code
        self.from_result = from_result
        super().__init__(
            f"command {command} rejected with code {code}" + (f": {message}" if message else ""),
            device_sn=device_sn,
        )


class TalkbackBusyError(CommandRejectedError):
    """The camera refused a talkback start with code -114 (``DEV_BUSY``): another client
    is talking to it. Try again once that client has stopped."""


class AccountRejectedError(CommandRejectedError):
    """The station refused a command for the account it carried: code -104
    (``INVALID_ACCOUNT``) in its result or receipt, on any command path.

    The station does not accept the account id the command was sent under. Retrying
    changes nothing; a human checks in the eufy app that the station is shared with this
    account, or removes it and adds it again. The eufy app tells this code apart from
    other refusals too. A
    :class:`CommandRejectedError` with ``code`` -104, so handlers of that class still
    catch it.
    """


class CommandNotAppliedError(CommandError):
    """The station acknowledged the datagram but never acted on it.

    The subclass :class:`CurrentValueUnknownError` is the other case: nothing was sent.
    A transport ACK is not an application result. The station silently drops a
    command carrying an ``account_id`` it does not recognise — almost always
    because a shared member's own id was used instead of the station owner's.
    """

    def __init__(
        self,
        command: int,
        message: str = "",
        *,
        device_sn: str | None = None,
        device_sns: Iterable[str] = (),
    ) -> None:
        self.command = command
        super().__init__(
            message or f"command {command} was acknowledged but not applied",
            device_sn=device_sn,
            device_sns=device_sns,
        )


class CurrentValueUnknownError(CommandNotAppliedError):
    """Nothing was sent: the write changes one part of a value and has to keep the rest, and
    the current value is not known.

    The device or the station did not report it to the read just before the write, or
    reported one that is none of the setting's. ``command`` is the parameter's id (for a mode
    table the command's). The station did not refuse or ignore anything, and no value
    changed: try again once the device reports.
    """


class DoorNotMovedError(CommandNotAppliedError):
    """A garage door answered a door command with another state than the one asked for:
    the camera took the command, and the door's next report says ``state`` (closed after
    an open, open after a close, or unknown), e.g. a blocked or reversed door.

    ``door`` is the door (1 or 2) and ``state`` its reported
    :class:`~.devices.garage.GarageDoorState`, which the door reads from then on.
    """

    def __init__(
        self,
        command: int,
        message: str,
        *,
        door: int,
        state: GarageDoorState,
        device_sn: str | None = None,
    ) -> None:
        self.door = door
        self.state = state
        super().__init__(command, message, device_sn=device_sn)


class LockNotMovedError(CommandNotAppliedError):
    """A lock took a lock or unlock command and then reported a fault state instead of the
    one asked for (``state``: jammed, or stopped between its positions).

    ``state`` is the reported :class:`~.devices.locks.LockState`, which the lock reads
    from then on.
    """

    def __init__(
        self, command: int, message: str, *, state: LockState, device_sn: str | None = None
    ) -> None:
        self.state = state
        super().__init__(command, message, device_sn=device_sn)


class PresetSlotsFullError(CommandNotAppliedError):
    """The camera stores at most ``slots`` presets and all are in use.

    Distinguishes a full camera from a genuine not-applied store: both otherwise
    raise :class:`CommandNotAppliedError` with the same command id. Delete a slot
    before storing, or store into one already in use (that re-store succeeds).
    """

    def __init__(self, command: int, message: str, *, slots: int, in_use: tuple[int, ...]) -> None:
        self.slots = slots
        self.in_use = in_use
        super().__init__(command, message)


class UnsupportedError(EufySecurityError):
    """The device or firmware does not support the requested operation."""


class UnsupportedConnInitError(HandshakeError, UnsupportedError):
    """The station's CONN_INIT reply has a form that cannot carry a session key the
    library reads: fewer than 4 bytes (no cipher id), or an ECIES (version 8) reply shorter
    than its key blob.

    Raised at once, without a cipher re-fetch or the stale-key latch: no key can make the
    reply unwrap. ``length`` is the reply's payload length, ``version`` its subheader byte 0,
    ``encryption`` its byte 3. See docs/protocol/session-crypto.md.
    """

    def __init__(self, message: str, *, length: int, version: int, encryption: int) -> None:
        super().__init__(message)
        self.length = length
        self.version = version
        self.encryption = encryption


class ManagedAlarmActiveError(EufySecurityError):
    """A managed alarm already runs on this station; nothing was sent.

    ``device_sn`` is the device of the running one (see
    :meth:`~.station.Station.async_start_managed_alarm`).
    """


class ManagedAlarmEndedError(EufySecurityError):
    """A managed alarm ended before its first start was taken, without an error of its
    own; no managed alarm runs.

    ``reason`` is the :class:`~.events.ManagedAlarmEnd` value: ``stopped`` (a stop of the
    device, its stop sent), ``duration`` (the duration ran out during that start, its
    stop sent) or ``closed`` (the station closed, no stop sent). ``device_sn`` is its
    device (see :meth:`~.station.Station.async_start_managed_alarm`).
    """

    def __init__(self, message: str, *, reason: str, device_sn: str | None = None) -> None:
        self.reason = reason
        super().__init__(message, device_sn=device_sn)


class EndToEndEncryptedError(UnsupportedError):
    """A recording is end-to-end encrypted under a key the library does not hold.

    ``key_type`` is the :class:`~.models.E2EKeyType` value (4: the user's PIN-protected
    key, 5: the owner's cloud cipher), ``key_id`` the key id the recording names. Raised
    for a cloud cipher the cloud served no usable RSA key for; the cause is chained.
    """

    def __init__(self, message: str, *, key_type: int, key_id: int) -> None:
        super().__init__(message)
        self.key_type = key_type
        self.key_id = key_id


class PinProtectedKeyError(EndToEndEncryptedError):
    """A recording is end-to-end encrypted with the account's PIN-protected key.

    The eufy app's video encryption keeps that private key on the phone and in the cloud
    only encrypted under the user's PIN; the library neither asks for nor stores a PIN,
    so it cannot play such a recording. Raised before any frame is delivered.
    """


class DoorStateUnknownError(UnsupportedError):
    """A garage door's state is unknown, so an open or close cannot be told apart from
    the other; raised before anything is sent.

    The eufy app sends its operate command then, which runs the door's motor whichever
    way it moves the door from where it stands; pass ``operate=True`` to send that.
    """


class GuestAccessError(UnsupportedError):
    """The account is a guest of the device (its member record's ``member_type`` 0) and the
    eufy app offers guests no such control (a lock's lock and unlock); raised before
    anything is sent."""


class MqttAccountRequiredError(UnsupportedError):
    """The device takes its commands over the eufy MQTT broker and no MQTT account serves
    this client: start an :class:`~.mqtt.account.EufyMqttAccount` and pass it to
    :meth:`~.client.EufySecurity.use_mqtt`. Raised before anything is sent."""


class LockKeyUnusableError(ProtocolError, UnsupportedError):
    """The cloud's public key of a lock is no key: not hex, or no point of the curve. The
    lock takes no command wrapped to it, so none is sent. The key is not kept: the next
    command asks the cloud again."""


class DeviceChannelError(UnsupportedError, ValueError):
    """The cloud lists the device on a channel that the frame of this command cannot carry;
    nothing was sent. A ``ValueError`` too."""


class ServedByOtherAccountError(UnsupportedError):
    """Another account of the process serves the device (see
    :class:`~.identity.StationClaims`), so this client sends it nothing; raised before
    anything is sent.

    ``account`` names the account that serves it (as the claims name it:
    :class:`~.client.EufySecurity` uses its normalised e-mail); None while no account holds
    it, until this client's next discovery claims it. The message never names the account.
    """

    def __init__(self, message: str, *, account: str | None, device_sn: str | None = None) -> None:
        super().__init__(message, device_sn=device_sn)
        self.account = account


class ModeInUseError(UnsupportedError):
    """A guard mode cannot be changed or removed while it is in use.

    ``reason`` says what uses it (the current mode, a schedule slot), in words a UI can
    show. Raised before anything is sent.
    """

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


class PtzActionUnsupportedError(UnsupportedError):
    """The camera's model has no such pan/tilt or preset action through this station.

    ``action`` is the thing-model action refused: the device's thing description does not
    declare it, or the eufy app sends it there in a form the library does not implement.
    Raised before anything is sent. For a slot store, delete, default change or picture it
    is a :class:`~.devices.recipes.PtzAction`, which ``Station.ptz_action_support``
    answers up front; for a pan/tilt step or a preset query it is a plain ``str``, which
    ``Station.ptz_support`` answers. A slot the camera does not have stays a plain
    :class:`UnsupportedError`; a zoom refused raises :class:`ZoomRefusedError`.
    """

    def __init__(self, message: str, *, action: str, device_sn: str | None = None) -> None:
        self.action = action
        super().__init__(message, device_sn=device_sn)


class ZoomRefusal(StrEnum):
    """Why a picture zoom is refused (:attr:`ZoomRefusedError.reason`), as
    ``Station.zoom_refusal`` answers up front."""

    NO_ZOOM = "no_zoom"
    """The library sends this device no picture zoom: its model has none, its handler
    sends it in no form the library has, the device is not paired here, or the eufy app
    reaches it over WebRTC (``Station.ptz_support`` ``UNKNOWN``)."""
    DUAL_VIEW = "dual_view"
    """The camera is in dual view and its product's data offers zoom in single view only."""
    UNREADABLE_VIEW_MODE = "unreadable_view_mode"
    """The camera reports a view mode its product's read rule cannot place; the zoom is
    refused as in dual view."""
    FIXED_LENS_VIEW = "fixed_lens_view"
    """The camera lists lenses and its open live view shows the fixed lens alone."""


class ZoomRefusedError(UnsupportedError):
    """The camera gets no picture zoom now; ``reason`` says why (:class:`ZoomRefusal`).

    Raised by ``Station.async_set_zoom`` before anything is sent, with the reason
    ``Station.zoom_refusal`` gives for the same state.
    """

    def __init__(self, message: str, *, reason: ZoomRefusal, device_sn: str | None = None) -> None:
        self.reason = reason
        super().__init__(message, device_sn=device_sn)


class QuickResponseUnsupportedError(UnsupportedError):
    """The library sends no quick response (list or play) to this device.

    ``reason`` says why: the device is not paired to the station, its thing description
    does not declare the action or the eufy app offers it only under conditions the device
    does not meet (a station kind and firmware), its handler sends no such request, or the
    eufy app reaches the device over WebRTC. Raised before
    anything is sent; ``Station.quick_response_support`` answers the same up front.
    """

    def __init__(self, message: str, *, reason: str, device_sn: str | None = None) -> None:
        self.reason = reason
        super().__init__(message, device_sn=device_sn)


class ChimeLimitError(UnsupportedError):
    """The doorbell takes at most ``limit`` MiniBase Chimes switched on, and that many are.

    Raised before anything is written (the doorbell's list is read first), as the eufy app
    blocks the switch; ``device_sn`` is the chime's. Switch another chime off first.
    """

    def __init__(self, message: str, *, limit: int, device_sn: str | None = None) -> None:
        self.limit = limit
        super().__init__(message, device_sn=device_sn)


class VideoEncryptedPictureError(UnsupportedError):
    """A picture is protected by the account's Video Encryption (a ``v8_eufysecurity`` still).

    Its key is wrapped to the Video Encryption key the eufy app keeps on the phone, which
    the library does not have: the picture cannot be decoded here (declared, eufy app).
    Raised for a push picture and for a station's thumbnail (an event's, a camera's
    newest); ``Station.async_fetch_still`` returns such a still labelled ``StillFormat.V8``.
    """


class ConfigChangedError(EufySecurityError):
    """The station's configuration changed since the revision a write was based on.

    Raised before anything is sent when a write's ``expect_revision`` differs from the
    revision of a fresh read. A read that changed only where values come from
    (``sources``) does not count. ``config`` is that fresh
    :class:`~.station_config.StationConfig`: show it and let the user redo the edit.
    """

    def __init__(self, config: StationConfig, expected: int) -> None:
        self.config = config
        self.expected = expected
        super().__init__(
            f"the station configuration changed (revision {config.revision}, "
            f"the write expected {expected})"
        )


class ModelDataError(EufySecurityError):
    """A bundled model settings file is malformed; the message names the file."""


class StorageError(EufySecurityError):
    """The session cache file could not be read, moved aside or written (its permissions,
    a read-only, full or failing disk); the message names the file, the :class:`OSError`
    is the cause. A damaged file is no error: it is moved aside and the cache starts
    empty. Also raised by a call that was running when its client was closed, where it would
    save: nothing was saved, a session it logged in to included."""


class MissingDependencyError(EufySecurityError):
    """A feature needs an optional dependency that is not installed.

    ``extra`` names the package extra that installs it (``pip install
    eufy-home-security[<extra>]``); the message says the same.
    """

    def __init__(self, feature: str, *, extra: str) -> None:
        self.extra = extra
        super().__init__(f"{feature} needs eufy-home-security[{extra}]; install that extra")


class RecordNotFoundError(EufySecurityError):
    """The station's event database has no such record, or the record lacks the media asked for.

    Final for the request as made (a later event's still replaced the event's, another
    camera's row, nothing in the window) unless it is a :class:`StillNotWrittenError`.
    """


class RecordingCursorError(EufySecurityError, ValueError):
    """A recordings page cursor that does not check out for that station and camera, or
    one that no longer parses (garbled, another version). Raised before anything is sent;
    a ``ValueError`` too, so an invalid argument either way."""


class RecordingRefError(EufySecurityError, ValueError):
    """A recording reference (:attr:`~.events.HistoryRecord.ref`) that does not check out
    for that station and camera, or one that does not parse (garbled, another version).
    Raised before anything is sent; a ``ValueError`` too."""


class CaptureStoppedError(EufySecurityError):
    """A live capture was stopped on request before its first keyframe: nothing was written."""


class StillNotWrittenError(RecordNotFoundError):
    """The device has not written the event's row or still yet: ask again later.

    Raised right after a detection: a HomeBase event's history row is missing or has
    no thumbnail yet, or a standalone device's newest still is older than the event.
    ``offset`` is that still's time minus the event's, in seconds (None for a
    HomeBase row).
    """

    def __init__(self, message: str, *, offset: float | None = None) -> None:
        self.offset = offset
        super().__init__(message)


class CommandUnsupportedError(CommandRejectedError, UnsupportedError):
    """The station does not handle this command: its receipt or result carried code
    -108 (no handler) or -103 (``INVALID_COMMAND``: no command of this form).

    A rejection (``code`` is -108 or -103) and an :class:`UnsupportedError` at once: the
    firmware does not take the command as sent, so sending it again changes nothing.
    """


class CameraWakeError(CommandRejectedError, CommunicationError):
    """The station could not wake the camera: its receipt carried a wake-failure code.

    A rejection (``code`` is -204 ``XM_WIFI_WAKEUP_FAIL``, -203 ``XM_WIFI_DISCONNECT`` or
    -205 ``XM_WIFI_TIMEOUT``) and a :class:`CommunicationError` at once: the station is
    up and answering, the camera behind it is not reachable. Not a
    :class:`StationUnreachableError`, which means the station itself.

    ``retry_after`` is set when the open was refused without asking the station: the
    seconds left in the camera's wake backoff (see
    :meth:`~.p2p.session.StationSession.async_open_live`).
    """

    def __init__(
        self,
        command: int,
        code: int,
        message: str = "",
        *,
        retry_after: float | None = None,
        from_result: bool = False,
    ) -> None:
        self.retry_after = retry_after
        super().__init__(command, code, message, from_result=from_result)
