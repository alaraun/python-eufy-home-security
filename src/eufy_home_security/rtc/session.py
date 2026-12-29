"""One station's WebRTC session, from signaling to the data channel's ICE.

:class:`RtcSession` holds the link the eufy app opens to a WebRTC station: DISCOVER and a
LOGIN with the key exchange, then a kind-5 (``priv1``) CALL whose answer
carries the device's ``sdp_info`` (its ICE credentials), ``transport_caps`` and possibly a
``crypto_key`` / ``crypto_iv`` that replace the content key and IV of the client's own CALL
(:class:`CallAnswer`). The client's ICE candidates go out as ``file_candidate`` INFOs,
sent again until the device acknowledges each, the relay candidate only when no direct
path answers (:mod:`.ice`); the device's candidates are acknowledged and handed to ICE.
Once ICE connects (the client is the controlled side) a KCP data channel runs over it
(:class:`~.data_channel.KcpDataChannel`). Commands on that channel are not part of this
module.

The client's ``sdp_info`` byte 2 carries bit 0 when the station's kcp_type is 2
(:func:`~.config.data_channel_kcp_type`) and never bit 1: the client runs KCP only, where
the eufy app also offers QUIC. The device's answer picks the transport from both
(:func:`select_transport`); the KCP framing follows the device's answer byte 2.

:meth:`RtcSession.start` connects once and raises the first attempt's error with nothing
left running. After that the session restarts the data call by itself, as the eufy app
does (:func:`restart_plan`): a call that fails or is lost (no answer, ICE not up, the
data channel or ICE gone, the station's hang-up) ends locally and the next CALL goes out
on the same login after :data:`RESTART_DELAY`; a call refused with another code than 480
ends at once and the next CALL goes out :data:`~.servers.CALL_WINDOW` after the refused
one; a CALL refused with 480 first logs the client in again
(:meth:`~.failover.CallFailover.relogin`, at most once per 9 s); a server that takes no
login then is left for another one (the library's rule). When the signaling
socket fails while the data channel is up, the session waits 1 s, closes everything,
waits 0.5 s and signs in again, as the eufy app does. A failed sign-in, a signaling
socket error during a connect, a station that picks QUIC and an unreadable answer wait
1.5 s for their first three failures, then twice the previous wait, at most 64 s (the
library's back-off). A station that stays silent on three connects in a row, behind the
server's 100 or on a link that came up, is called again after a pause that grows to 64 s
(:func:`silence_delay`). :meth:`RtcSession.close` stops it. A station's
:class:`~.link.RtcLink` runs one. When the data CALL's server sends no 100 in time, the
session fails over to another signaling server it learnt or sends DISCOVER again
(:mod:`.servers`); a CALL the station leaves unanswered is sent again and then placed
anew (:meth:`~.failover.CallFailover.call`). See ``docs/protocol/rtc-signaling.md`` §
Session.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
import random
import time
from collections import Counter, deque
from collections.abc import Callable, Coroutine, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from enum import StrEnum
from functools import partial
from typing import Any, Final, Protocol

from .._logging import LogThrottle, error_fields, redact_serial
from ..exceptions import (
    CallRefusedError,
    CommunicationError,
    DeviceTimeoutError,
    EufySecurityError,
    ProtocolError,
    SignalingError,
    StationUnreachableError,
    UnsupportedError,
)
from ._tasks import cancel_and_reap, cancel_reaped, log_failure
from .client import Call, CallEvent, SignalingClient
from .codec import CallKind, Header, ResponseCode
from .config import KCP_TYPE_MULTI, RtcConfig, ServerInfo, data_channel_kcp_type
from .crypto import RtcSignalingCrypto
from .data_channel import HEARTBEAT_INTERVAL, ChannelCounts, KcpDataChannel
from .failover import CallFailover, FailoverSignaling, notable_answers
from .failover import ConnectStep as ConnectStep  # noqa: PLC0414 - this module's API
from .ice import (
    IceAgent,
    IceTransport,
    candidate_type,
    hold_relay,
    link_counts_of,
    require_aioice,
    selected_pair_of,
)
from .media import TurnServer
from .sdp import CONTENT_IV_LEN, CONTENT_KEY_LEN, SdpInfo, read_pbsdp
from .servers import CALL_WINDOW
from .signaling import CallEventKind

_LOGGER = logging.getLogger(__name__)
_INFO_THROTTLE: Final = LogThrottle()
"""One DEBUG line per station and call kind per 5 minutes for a device INFO carrying
answer fields (:func:`note_info_fields`)."""

#: The channel the data-channel CALL names (the station itself).
DATA_CALL_CHANNEL: Final = 0
#: The CALL kind of a data call.
DATA_CALL_KIND: Final = CallKind.PRIV1
#: How long the data channel's ICE may take once the answer is in (the eufy app's wait).
ICE_TIMEOUT: Final = 20.0
#: How long the first :meth:`RtcSession.start` waits for a connection, all steps and
#: retries together; it covers a slow but working connect with a margin (a library
#: bound). The cleanup after it runs outside it.
START_TIMEOUT: Final = 180.0
#: How long a connect waits for the device's answer, every CALL it places together.
ANSWER_TIMEOUT: Final = 60.0
#: After the signaling socket failed: wait, close everything, wait, sign in again (the eufy
#: app's schedule).
LOSS_DELAY: Final = 1.0
REINIT_DELAY: Final = 0.5
#: The eufy app checks its calls at least this often; a failed call ends on one check and
#: the next CALL goes out on the check after (:data:`RESTART_DELAY`).
CHECK_TICK: Final = 0.2
RESTART_DELAY: Final = 2 * CHECK_TICK
#: Failed connects on the library's back-off that wait :data:`LOSS_DELAY` +
#: :data:`REINIT_DELAY`; later ones double the wait up to :data:`RECONNECT_MAX`.
RECONNECT_STEADY_FAILURES: Final = 3
RECONNECT_MAX: Final = 64.0
#: Connects in a row a station stays silent on (:func:`silent_connects`) before the
#: session pauses ahead of the next one (:func:`silence_delay`; the library's choice).
SILENT_CONNECTS: Final = 3
#: Re-sends of each own candidate at most (the library's bound; the eufy app has none).
CANDIDATE_RESENDS: Final = 50
#: Device candidate numbers taken per connection; more are acknowledged and dropped.
MAX_DEVICE_CANDIDATES: Final = 16
#: ``sdp_info`` byte 2 / ``transport_caps`` bits: bit 0 the kcp_type-2 framing, bit 1 QUIC.
FLAG_KCP_MULTI: Final = 0x01
FLAG_QUIC: Final = 0x02
#: Distinct answer codes :class:`RtcSessionStats` counts; later ones count as ``other``.
MAX_ANSWER_CODES: Final = 16
#: The newest connects :attr:`RtcSessionStats.last_attempts` keeps, and the answers of each.
MAX_ATTEMPTS: Final = 10
MAX_ATTEMPT_ANSWERS: Final = 8
#: The failed logins in a row after which a session leaves its server. One is not enough:
#: within 9 s a login sends each of its packets once, so a single lost one fails it.
LEAVE_AFTER: Final = 2


#: The errors a live call on the session's login ends with.
RELOGIN_ENDS_CALLS: Final = (
    "RTC live call hung up: a call on the station's login was refused with 480"
)
LOGIN_ENDS_CALLS: Final = "RTC live call hung up: the station's WebRTC login ended"


class Restart(StrEnum):
    """How the session goes on after its data call failed or was lost."""

    CALL = "call"
    """A new CALL on the same login after :data:`RESTART_DELAY`."""
    RELOGIN = "relogin"
    """The CALL was refused with 480: log in again, then call."""
    BACKOFF = "backoff"
    """Sign in or call again after :func:`reconnect_delay` (the library's back-off)."""


def restart_plan(exc: BaseException, *, login_kept: bool) -> Restart:
    """How the session goes on after ``exc`` ended its data call; ``login_kept`` says
    whether the signaling login survived it. A lost login (a failed sign-in, a signaling
    socket error), a station that picks QUIC and an unreadable answer take the back-off; a
    480 a re-login; any other call failure a new CALL, as the eufy app restarts a private
    call."""
    if not login_kept or isinstance(exc, (UnsupportedError, ProtocolError)):
        return Restart.BACKOFF
    return Restart.RELOGIN if _is_480(exc) else Restart.CALL


def _is_480(exc: BaseException) -> bool:
    return isinstance(exc, CallRefusedError) and exc.code == ResponseCode.UNAVAILABLE


def restart_delay(exc: BaseException, *, sent: float | None, now: float) -> float:
    """The wait before the next CALL after ``exc`` ended a call sent at ``sent`` (the
    loop's clock): :data:`RESTART_DELAY`, and for a call refused with a code other than
    480 at least until :data:`~.servers.CALL_WINDOW` after its CALL (the eufy app leaves
    such a call connecting until its connect window ends)."""
    if (
        isinstance(exc, CallRefusedError)
        and exc.code is not None
        and exc.code != ResponseCode.UNAVAILABLE
        and sent is not None
    ):
        return max(RESTART_DELAY, sent + CALL_WINDOW - now)
    return RESTART_DELAY


class DataTransport(StrEnum):
    """What runs the data channel inside ICE."""

    KCP = "kcp"
    QUIC = "quic"


def select_transport(client_flag: int, transport_caps: int | None) -> DataTransport:
    """QUIC when both the client's ``sdp_info`` byte 2 and the device's
    ``transport_caps`` carry bit 1, else KCP (an answer without the field: KCP)."""
    return (
        DataTransport.QUIC if client_flag & (transport_caps or 0) & FLAG_QUIC else DataTransport.KCP
    )


def client_flag(kcp_type: int) -> int:
    """The client's ``sdp_info`` byte 2 for a station of ``kcp_type``: bit 0 for
    kcp_type 2, never bit 1 (no QUIC)."""
    return FLAG_KCP_MULTI if kcp_type == KCP_TYPE_MULTI else 0


class AttemptEnd(StrEnum):
    """How one connect ended, or where it is (:class:`RtcAttempt`)."""

    CONNECTING = "connecting"
    UP = "up"
    LOST = "lost"
    """The data channel was up, then the connection was lost."""
    CLOSED = "closed"
    """The client ended it: a close or a cancel."""
    TIMED_OUT = "timed_out"
    """The start's own time bound (:data:`START_TIMEOUT`) ended it."""
    SIGNALING_FAILED = "signaling_failed"
    """DISCOVER, a login or the signaling socket failed."""
    REFUSED_BY_SERVER = "refused_by_server"
    """The CALL got an error code and no 100 before it (inferred: the signaling server's
    answer)."""
    REFUSED_BY_STATION = "refused_by_station"
    """The CALL got a 100, then an error code (inferred: the station's answer)."""
    HUNG_UP = "hung_up"
    """The station hung up before its answer."""
    NO_ANSWER = "no_answer"
    """The CALL got nothing at all."""
    STATION_SILENT = "station_silent"
    """The CALL got a 100 and nothing after it."""
    NOT_CONNECTED = "not_connected"
    """The station answered, but the data channel did not come up, or no message of the
    station came on it (its :attr:`RtcAttempt.link` then reads ``silent``)."""


def connect_end(exc: BaseException, answers: Sequence[int] | None) -> AttemptEnd:
    """How a connect that ``exc`` ended before its data channel was up counts, by the codes
    its newest CALL was answered with (None: no CALL was placed)."""
    if isinstance(exc, asyncio.CancelledError):
        return AttemptEnd.CLOSED
    if answers is None:
        return AttemptEnd.SIGNALING_FAILED
    if ResponseCode.OK in answers:
        return AttemptEnd.NOT_CONNECTED
    trying = ResponseCode.TRYING in answers
    if isinstance(exc, CallRefusedError):
        if exc.code is None:
            return AttemptEnd.HUNG_UP
        return AttemptEnd.REFUSED_BY_STATION if trying else AttemptEnd.REFUSED_BY_SERVER
    if isinstance(exc, DeviceTimeoutError):
        return AttemptEnd.STATION_SILENT if trying else AttemptEnd.NO_ANSWER
    return AttemptEnd.SIGNALING_FAILED


class LinkEnd(StrEnum):
    """What ended a link that was lost (:attr:`RtcLinkRecord.ended_by`)."""

    CONSENT = "consent"
    """The station left the client's ICE consent checks unanswered."""
    HUNG_UP = "hung_up"
    """The call was ended over the signaling: a hang-up, or a 480."""
    KCP = "kcp"
    """The station acknowledged a KCP segment in none of its transmissions."""
    SIGNALING = "signaling"
    """The signaling socket failed, which ends the call."""
    SILENT = "silent"
    """Nothing came from the station any more
    (:attr:`~.data_channel.KcpDataChannel.station_silent`)."""
    ICE = "ice"
    """The ICE connection or the data channel failed in another way (a lost socket)."""


@dataclass(frozen=True, slots=True, kw_only=True)
class RtcLinkRecord:
    """One link of a :class:`RtcSession`, from its data channel coming up to its end, for
    diagnostics: fixed words and numbers, no address. Its times are whole seconds; the
    ``since_*`` ones run to the link's end, or to the snapshot while it is up. A number the
    ICE connection does not keep is None."""

    up_s: int
    """How long the data channel was up."""
    ended_by: LinkEnd | None = None
    """What ended a lost link; None while it is up and when the client closed it."""
    checks_sent: int | None = None
    """The client's ICE consent checks, one every 4 to 6 s."""
    checks_answered: int | None = None
    """Those the station answered; six in a row without an answer end the link."""
    since_answer_s: int | None = None
    """How long ago the last answer came; None without one."""
    packets: int | None = None
    """Datagrams received, ICE's own packets left out (KCP's acknowledgements count)."""
    since_packet_s: int | None = None
    """How long ago the last of them came; None without one."""
    pair: tuple[str, str] | None = None
    """The candidate types of the ICE pair, local first."""
    own_address: bool | None = None
    """Whether the pair's remote address is the client's own: it is linked to itself."""
    messages: Mapping[str, int] = field(default_factory=dict)
    """The station's data-channel messages by type (:class:`~.data_channel.ChannelCounts`): its
    receipts are ``command``, its state and results ``notify``."""
    refused: int = 0
    """Datagrams the data channel could not read: on a stream it does not run, or malformed."""


@dataclass(frozen=True, slots=True, kw_only=True)
class RtcAttempt:
    """One connect of a :class:`RtcSession`, for diagnostics."""

    answers: tuple[tuple[int, int], ...] = ()
    """The answers to its newest CALL in order, as ``(code, milliseconds after the CALL)``; at
    most :data:`MAX_ATTEMPT_ANSWERS`, without the repeated 100s
    (:func:`~.failover.notable_answers`)."""
    trying_first: bool = False
    """Whether the first answer was the signaling server's 100."""
    end: AttemptEnd = AttemptEnd.CONNECTING
    calls: int = 0
    """How many CALLs it placed: a new one replaces a CALL left unanswered."""
    copies: int = 0
    """How often those CALLs were sent again unchanged."""
    age_s: int = 0
    """Whole seconds from its begin to the snapshot, as in ``SessionStats.last_connects``."""
    link: RtcLinkRecord | None = None
    """The link it brought up; None when its data channel did not come up."""


@dataclass(frozen=True, slots=True, kw_only=True)
class RtcSessionStats:
    """What :class:`RtcSession`'s connects reached, for diagnostics.

    JSON-safe (``dataclasses.asdict``) and free of addresses, identifiers and keys:
    candidates by type, errors by class name and code. The counters run from the
    session's creation; the ``last_*`` fields, the candidate types and the selected pair
    describe the newest connect (the one up, or the last that failed), and
    ``answer_crypto_key``, ``answer_crypto_iv``, ``answer_sdp_key``, ``answer_sdp_iv`` and
    ``device_info_fields`` the newest call the device answered: a later connect without an
    answer leaves them.
    """

    connect_attempts: int = 0
    """Connects begun (a reconnect included)."""
    connects: int = 0
    """Connects that brought the data channel up."""
    last_steps: tuple[str, ...] = ()
    """The :class:`ConnectStep` values the newest connect reached, in order."""
    answer_codes: Mapping[str, int] = field(default_factory=dict)
    """Answers to the data CALLs by code (``"100"`` trying, ``"200"`` the device's answer,
    ``"480"``, ``"486"`` refusals), over every connect."""
    last_attempts: tuple[RtcAttempt, ...] = ()
    """The newest :data:`MAX_ATTEMPTS` connects, oldest first, the current one included."""
    local_candidates: Mapping[str, int] = field(default_factory=dict)
    """The client's ICE candidates of the newest connect that went out, by type."""
    remote_candidates: Mapping[str, int] = field(default_factory=dict)
    """The device's ICE candidates of the newest connect, by type."""
    relay_offered: bool | None = None
    """Whether the newest CALL's answers named a TURN relay; None before an answer that
    accepts it (a 100 or 200; a refusal alone says nothing about a relay)."""
    selected_pair: tuple[str, str] | None = None
    """The candidate types of the newest connect's selected ICE pair, local first."""
    seconds_to_connect: float | None = None
    """From the begin of the newest successful connect to its data channel."""
    last_error: str | None = None
    """The class name of what ended the last connection or failed the last connect."""
    last_error_code: int | None = None
    """That error's code (a refused CALL's answer code), when it carries one."""
    servers_known: int = 0
    """Signaling servers the session can log in to (DISCOVER answers and their backups)."""
    servers_tried: int = 0
    """Distinct signaling servers a login succeeded on."""
    servers_failed: int = 0
    """Distinct signaling servers marked failed (a data CALL they sent no 100 to)."""
    answer_crypto_key: str | None = None
    """How the newest answer carried ``crypto_key`` (:func:`secret_state`: ``absent``,
    ``empty``, ``same`` as the content key of the answer's own ``sdp_info``, ``differs``
    from it); None before an answer."""
    answer_crypto_iv: str | None = None
    """The same for ``crypto_iv`` against the IV of the answer's own ``sdp_info``."""
    answer_sdp_key: str | None = None
    """Whether the content key in the newest answer's ``sdp_info`` is the client's own from
    the CALL (:func:`echo_state`: ``repeated``, ``differs``); None before an answer. The call
    never uses the answer's."""
    answer_sdp_iv: str | None = None
    """The same for the content IV."""
    device_info_fields: tuple[str, ...] = ()
    """Which of ``sdp``, ``crypto_key`` and ``crypto_iv`` a device INFO on the newest
    answered call carried as a text (sorted; no values). Such an INFO changes no key, as
    in the eufy app."""


def reconnect_delay(failures: int) -> float:
    """The wait before the next connect after ``failures`` failed ones in a row."""
    doublings = max(0, failures - RECONNECT_STEADY_FAILURES)
    return min((LOSS_DELAY + REINIT_DELAY) * 2.0**doublings, RECONNECT_MAX)


def silent_connects(silent: int, end: AttemptEnd, link_end: LinkEnd | None = None) -> int:
    """The connects in a row the station stayed silent on, ``silent`` before one that ended
    as ``end``, its link as ``link_end``: behind the server's 100, or on a link that came up
    without a message of the station. A connect without a 100 or that failed at the signaling
    says nothing about the station and leaves the count; any other answer about it (an error
    code, the server's 480 too, a hang-up, a 200 without a link) ends it."""
    if end is AttemptEnd.STATION_SILENT or link_end is LinkEnd.SILENT:
        return silent + 1
    return silent if end in (AttemptEnd.NO_ANSWER, AttemptEnd.SIGNALING_FAILED) else 0


def silence_delay(silent: int) -> float:
    """The wait after the ``silent``-th connect in a row the station stayed silent on:
    :data:`RESTART_DELAY`, from :data:`SILENT_CONNECTS` on a pause that doubles from 3 s to
    :data:`RECONNECT_MAX`."""
    return RESTART_DELAY if silent < SILENT_CONNECTS else reconnect_delay(silent + 1)


def candidate_resend_delay(line: str, count: int) -> float:
    """The wait before the ``count``-th re-send of the unacknowledged candidate ``line``, in
    seconds: shortest for a host address, longest for a relay (the eufy app's)."""
    if "typ host" in line:
        wait = 0.3 if count < 8 else 1.0
    elif "typ srflx" in line:
        wait = 0.5 if count < 6 else 1.5
    else:
        wait = 0.8 if count < 4 else 2.0
    return wait if count < 5 else 2 * wait


async def _finish(task: asyncio.Task[Any]) -> None:
    """Wait for ``task`` to end. A cancel meanwhile does not stop the wait; it is raised
    once the task has ended."""
    cancelled = False
    while not task.done():
        try:
            await asyncio.wait({task})
        except asyncio.CancelledError:
            cancelled = True
    if cancelled:
        if not task.cancelled():
            task.exception()  # read: the cancel wins over the task's own error
        raise asyncio.CancelledError


def c_text(value: str | None) -> str:
    """A ``crypto_key`` / ``crypto_iv`` as the eufy app reads it: a C string, up to its
    first NUL; ``""`` for None."""
    return (value or "").split("\0", 1)[0]


def secret_state(value: str | None, sdp_value: str) -> str:
    """How an answer carried ``crypto_key`` or ``crypto_iv`` (``value``, None when absent)
    next to ``sdp_value`` of the same answer's ``sdp_info``: ``absent``, ``empty`` (up to
    its first NUL), ``same`` or ``differs``. Names no secret."""
    if value is None:
        return "absent"
    if not c_text(value):
        return "empty"
    return "same" if c_text(value) == sdp_value else "differs"


def echo_state(answered: str, own: str) -> str:
    """``repeated`` when the key or IV ``answered`` in the ``sdp_info`` of an answer is the
    client's ``own`` from its CALL, else (an empty one too) ``differs``. Names no secret."""
    return "repeated" if answered == own else "differs"


def _secret(payload: Mapping[str, Any], name: str) -> str | None:
    """The answer's ``name`` field when a text, else None. Raises
    :class:`~.exceptions.ProtocolError` for a text that does not encode as UTF-8 (a lone
    surrogate): the eufy app's JSON parser fails such an answer whole."""
    value = payload.get(name)
    if not isinstance(value, str):
        return None
    try:
        value.encode()
    except UnicodeEncodeError:
        raise ProtocolError(f"the device's answer's {name} is no UTF-8 text") from None
    return value


INFO_ANSWER_FIELDS: Final = ("crypto_iv", "crypto_key", "sdp")
"""The answer fields a device INFO can carry (sorted), named in the diagnostics."""


def info_answer_fields(payload: Mapping[str, Any]) -> tuple[str, ...]:
    """Which of :data:`INFO_ANSWER_FIELDS` a device INFO ``payload`` carries as a text."""
    return tuple(name for name in INFO_ANSWER_FIELDS if isinstance(payload.get(name), str))


def note_info_fields(
    seen: set[str], payload: Mapping[str, Any], *, log_name: str, call: str
) -> None:
    """Add the :data:`INFO_ANSWER_FIELDS` a device INFO ``payload`` on ``call`` (``"data
    call"``, ``"live call"``) carries to ``seen``; an INFO carrying one new to ``seen`` is
    logged at DEBUG (its field names), once per 5 minutes per station and call. Such an INFO
    changes no key: the call keeps the one it took with the answer, as in the eufy app."""
    carried = set(info_answer_fields(payload))
    if carried <= seen:
        return
    seen |= carried
    if _INFO_THROTTLE.should_log((log_name, call)):
        _LOGGER.debug(
            "%s: RTC device INFO on the %s carried %s (the call keeps its key)",
            log_name,
            call,
            ", ".join(sorted(carried)),
        )


def log_answer(answer: CallAnswer, *, log_name: str, call: str) -> None:
    """Log at DEBUG how the answer on ``call`` (``"data call"``, ``"live call"``) carried the
    call's key and IV (labels, never the values)."""
    _LOGGER.debug(
        "%s: RTC answer: crypto_key %s, crypto_iv %s, sdp_info key %s, sdp_info iv %s (%s)",
        log_name,
        *answer.secret_states,
        *answer.echo_states,
        call,
    )


@dataclass(frozen=True, slots=True)
class CallAnswer:
    """What the device's answer to a private CALL says."""

    sdp_info: SdpInfo
    """The device's ICE credentials and framing flag; its content key and IV are not the
    call's (:attr:`call_key`)."""
    transport_caps: int | None
    """The device's ``transport_caps``; None when the answer carries none."""
    pbsdp: bool
    """Whether the answer carries a ``pbsdp`` text, the source of ``transport_caps``."""
    offer: SdpInfo
    """The client's own ``sdp_info`` of the CALL answered: its content key and IV are the
    call's unless the answer replaces them."""
    crypto_key: str | None = field(default=None, repr=False)
    """The answer's ``crypto_key``; None when it carries none or no text."""
    crypto_iv: str | None = field(default=None, repr=False)
    """The answer's ``crypto_iv``; None when it carries none or no text."""

    @property
    def call_key(self) -> str:
        """The key the call's commands, notifications and media use: :attr:`crypto_key` up
        to its first NUL when that is not empty, else the content key of the client's own
        CALL (:attr:`offer`), as the eufy app takes it. The key in the answer's
        ``sdp_info`` is not used."""
        return c_text(self.crypto_key) or self.offer.content_key

    @property
    def call_iv(self) -> str:
        """The IV of the call's in-frame media cipher: :attr:`crypto_iv` by the same rule,
        else the IV of the client's own CALL, decided apart from the key."""
        return c_text(self.crypto_iv) or self.offer.content_iv

    @property
    def secret_states(self) -> tuple[str, str]:
        """:func:`secret_state` of :attr:`crypto_key` and of :attr:`crypto_iv`."""
        info = self.sdp_info
        return (
            secret_state(self.crypto_key, info.content_key),
            secret_state(self.crypto_iv, info.content_iv),
        )

    @property
    def echo_states(self) -> tuple[str, str]:
        """:func:`echo_state` of the content key and of the IV in :attr:`sdp_info`."""
        info, own = self.sdp_info, self.offer
        return (
            echo_state(info.content_key, own.content_key),
            echo_state(info.content_iv, own.content_iv),
        )

    @classmethod
    def parse(cls, payload: Mapping[str, Any], *, offer: SdpInfo) -> CallAnswer:
        """The answer in a CALL 200 attachment to the CALL that carried ``offer``, the
        client's own ``sdp_info``. ``transport_caps`` comes from ``pbsdp``
        when that is a non-empty text (0 when it does not decode or lacks the field) and
        from the JSON ``transport_caps`` only otherwise, as the eufy app reads it;
        ``crypto_key`` and ``crypto_iv`` count only as texts. Raises
        :class:`~.exceptions.ProtocolError` without a readable ``sdp_info`` and for a
        ``crypto_key`` / ``crypto_iv`` text that is no UTF-8 (the app's parse fails)."""
        raw = payload.get("sdp_info")
        if not isinstance(raw, str) or not raw:
            raise ProtocolError("the device's answer carries no sdp_info")
        try:
            info = SdpInfo.decode(base64.b64decode(raw, validate=True))
        except ValueError as exc:  # binascii.Error, and a non-ASCII text
            raise ProtocolError(f"the device's sdp_info is not base64: {exc}") from exc
        secrets = {
            "crypto_key": _secret(payload, "crypto_key"),
            "crypto_iv": _secret(payload, "crypto_iv"),
        }
        reading = read_pbsdp(payload.get("pbsdp"))
        if reading is not None:
            return cls(info, reading.transport_caps, True, offer, **secrets)
        caps = payload.get("transport_caps")
        return cls(
            info,
            caps if isinstance(caps, int) and not isinstance(caps, bool) else None,
            False,
            offer,
            **secrets,
        )


class InfoSignaling(Protocol):
    """What a private call needs of the signaling client beside the CALL."""

    def send_info(self, call: Call, payload: Mapping[str, Any]) -> int: ...

    def report_connected(self, call: Call) -> None: ...


@dataclass(eq=False)
class FileCandidates:
    """The candidate exchange of a data call (kind 5): the client's own candidates
    (:meth:`offer`) go out as ``file_candidate`` INFOs, each sent again until the device
    acknowledges it (with a 200 that repeats it, or an INFO ``file_candidate_ack``); the
    device's are acknowledged and handed to ICE (at most :data:`MAX_DEVICE_CANDIDATES`
    distinct numbers)."""

    lines: list[str] = field(default_factory=list)
    """The client's own candidates, numbered by position."""
    acked: set[int] = field(default_factory=set)
    seen: set[int] = field(default_factory=set)
    remote_types: Counter[str] = field(default_factory=Counter)
    info_fields: set[str] = field(default_factory=set)
    """Which :data:`INFO_ANSWER_FIELDS` the device's INFOs carried (diagnostics only)."""
    _sends: list[int] = field(default_factory=list, init=False)
    """How often each own candidate went out."""
    _due: list[float] = field(default_factory=list, init=False)
    """When each own candidate goes out next (the loop's clock)."""
    _wait: asyncio.Timeout | None = field(default=None, init=False)
    """The running :meth:`relay`'s wait for the next event or re-send."""

    def offer(self, signaling: InfoSignaling, call: Call, lines: list[str]) -> None:
        """Take the client's own candidates ``lines``. Those not taken before get the next
        numbers and go out at once; without a new one, or once the call ended, nothing is
        sent."""
        new = [line for line in lines if line not in self.lines]
        if not new:
            return
        self.lines += new
        self._sends += [0] * len(new)
        self._due += [asyncio.get_running_loop().time()] * len(new)
        if call.ended:
            return
        try:
            self.send_due(signaling, call)
        finally:  # a send that failed is made again
            if self._wait is not None and not self._wait.expired():
                self._wait.reschedule(self._next_due())

    @property
    def max_resends(self) -> int:
        """Re-sends of each own candidate at most."""
        return CANDIDATE_RESENDS

    def resend_delay(self, line: str, count: int) -> float:
        """The wait before the ``count``-th re-send of the own candidate ``line``."""
        return candidate_resend_delay(line, count)

    async def other(self, event: CallEvent, ice: IceAgent) -> None:
        """Take an event of the call that is no INFO (nothing here)."""

    def _pending(self) -> list[int]:
        """The own candidates that still go out: not acknowledged, re-sends left."""
        return [
            index
            for index, sends in enumerate(self._sends)
            if index not in self.acked and sends <= self.max_resends
        ]

    def _next_due(self) -> float | None:
        """When the next own candidate goes out; None: none does."""
        return min((self._due[index] for index in self._pending()), default=None)

    def send_due(self, signaling: InfoSignaling, call: Call) -> None:
        """Send every own candidate that is due."""
        now = asyncio.get_running_loop().time()
        for index in self._pending():
            if self._due[index] <= now:
                self._sends[index] += 1
                self._due[index] = now + self.resend_delay(self.lines[index], self._sends[index])
                self.send(signaling, call, index)

    def send(self, signaling: InfoSignaling, call: Call, index: int) -> None:
        """Send own candidate ``index``."""
        signaling.send_info(
            call, {"file_candidate": f"a={self.lines[index]}", "file_candidate_num": index}
        )

    async def relay(
        self, signaling: InfoSignaling, call: Call, ice: IceAgent, log_name: str
    ) -> None:
        """Feed the device's candidates to ICE (acknowledging each) and re-send the
        client's own until acknowledged; returns once the call ended (a hang-up, an error
        code or its local end)."""
        while not call.ended:
            try:
                async with asyncio.timeout_at(self._next_due()) as self._wait:
                    event = await call.next_event()
            except TimeoutError:
                with contextlib.suppress(SignalingError, OSError):
                    self.send_due(signaling, call)
                continue
            finally:
                self._wait = None
            if event is None:
                continue
            if event.kind is not CallEventKind.INFO:
                await self.other(event, ice)
            elif event.header.is_response:
                self.take_response(event.header, event.payload)
            else:
                self.take(signaling, call, ice, event.payload, log_name)

    def take_response(self, header: Header, payload: Mapping[str, Any]) -> None:
        """The device's response to an INFO of the client. It repeats that INFO: a 200 with
        an own candidate's number acknowledges it, and nothing in it is the device's (its
        ``file_candidate`` as a remote one would let ICE connect the client to itself)."""
        if header.code == ResponseCode.OK:
            self._acknowledge(payload.get("file_candidate_num"))

    def _acknowledge(self, number: object) -> None:
        """Note the device's acknowledgement of own candidate ``number``; any other value
        is ignored."""
        if (
            isinstance(number, int)
            and not isinstance(number, bool)
            and 0 <= number < len(self.lines)
        ):
            self.acked.add(number)

    def take(
        self,
        signaling: InfoSignaling,
        call: Call,
        ice: IceAgent,
        payload: Mapping[str, Any],
        log_name: str,
    ) -> None:
        """One INFO request of the device: an acknowledgement of an own candidate, or a
        candidate of its own. The answer fields it carries are only noted
        (:attr:`info_fields`, :func:`note_info_fields`): the call keeps its answer's key."""
        note_info_fields(self.info_fields, payload, log_name=log_name, call="data call")
        ack = payload.get("file_candidate_ack")
        if isinstance(ack, int) and not isinstance(ack, bool):
            self._acknowledge(ack)
            return
        line = payload.get("file_candidate")
        number = payload.get("file_candidate_num")
        if not isinstance(line, str) or not line:
            return
        if isinstance(number, int) and not isinstance(number, bool):
            with contextlib.suppress(SignalingError, OSError):
                signaling.send_info(call, {"file_candidate_ack": number})
            if number in self.seen or len(self.seen) >= MAX_DEVICE_CANDIDATES:
                return
            self.seen.add(number)
        self.remote_types[candidate_type(line)] += 1
        try:
            ice.add_remote_candidate(line)
        except ProtocolError as exc:
            _LOGGER.debug("%s: RTC candidate ignored: %s", log_name, exc)


class DataCallSignaling(FailoverSignaling, InfoSignaling, Protocol):
    """What a data call needs of the signaling client (:class:`~.client.SignalingClient`)."""


@dataclass(eq=False, kw_only=True)
class DataCallParts:
    """What the steps of a data call set up, each part kept as its step runs, so a
    failure closes what exists."""

    calls: list[Call] = field(default_factory=list)
    """Every CALL placed, oldest first."""
    sent: float | None = None
    """When the newest CALL went out (the loop's clock)."""
    answer: CallAnswer | None = None
    ice: IceAgent | None = None
    channel: KcpDataChannel | None = None
    exchange: FileCandidates = field(default_factory=FileCandidates)
    pair: tuple[str, str] | None = None

    @property
    def call(self) -> Call | None:
        """The newest CALL placed."""
        return self.calls[-1] if self.calls else None


def _no_step(_step: ConnectStep, _call: Call | None) -> None:
    return None


async def connect_data_call(
    parts: DataCallParts,
    signaling: DataCallSignaling,
    failover: CallFailover,
    *,
    kcp_type: int,
    content_key: str,
    content_iv: str,
    ice_factory: Callable[[], IceAgent],
    relay: Callable[[Coroutine[Any, Any, None]], None],
    rng: random.Random | None = None,
    answer_timeout: float | None = None,
    ice_timeout: float | None = None,
    log_name: str = "",
    on_step: Callable[[ConnectStep, Call | None], None] = _no_step,
) -> tuple[Call, CallAnswer, KcpDataChannel]:
    """The steps of a data call (kind 5, channel 0) on the logged-in ``signaling``: the CALL through
    ``failover``, the device's answer, the ``file_candidate`` exchange (the coroutine handed to
    ``relay``, which runs it until the call ends), ICE as the controlled side and the KCP data
    channel, framed as the answer says and with the client's heartbeat. ``kcp_type`` is the
    station's data-channel kind (:func:`~.config.data_channel_kcp_type`),
    ``content_key``/``content_iv`` the client's own call secrets, the call's key and IV unless the
    answer replaces them (:attr:`CallAnswer.call_key`); ``answer_timeout`` (default
    :data:`ANSWER_TIMEOUT`) bounds the CALL step from the first CALL to the answer, ``ice_timeout``
    (default :data:`ICE_TIMEOUT`) the ICE connect. ``on_step`` receives each :class:`ConnectStep`
    as it begins (the call from :attr:`ConnectStep.ANSWER` on). Fills ``parts`` as the steps run
    and closes nothing: the caller closes what ``parts`` holds when this raises. Raises the
    answer's errors (:class:`~..exceptions.CallRefusedError`,
    :class:`~..exceptions.DeviceTimeoutError`), :class:`~..exceptions.ProtocolError` for an answer
    that does not decode, :class:`~..exceptions.UnsupportedError` for a device that picks QUIC and
    :class:`~..exceptions.DeviceTimeoutError` when ICE does not connect in time. Returns the
    answered call, its answer and the data channel.
    """
    flag = client_flag(kcp_type)
    info = SdpInfo.generate(
        content_key=content_key,
        content_iv=content_iv,
        data_channel=bool(flag & FLAG_KCP_MULTI),
        rng=rng,
    )
    on_step(ConnectStep.CALL, None)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + (ANSWER_TIMEOUT if answer_timeout is None else answer_timeout)

    def placed(call: Call) -> None:
        parts.calls.append(call)
        parts.sent = loop.time()

    call = await failover.call(
        signaling,
        DATA_CALL_KIND,
        channel=DATA_CALL_CHANNEL,
        sdp_info=info,
        deadline=deadline,
        on_call=placed,
        on_step=lambda step: on_step(step, None),
    )
    payload = await failover.answer(call, deadline)
    on_step(ConnectStep.ANSWER, call)
    answer = CallAnswer.parse(payload, offer=info)
    parts.answer = answer
    log_answer(answer, log_name=log_name, call="data call")
    if select_transport(flag, answer.transport_caps) is DataTransport.QUIC:
        raise UnsupportedError("the station chose QUIC for the RTC data channel")
    on_step(ConnectStep.ICE, call)
    ice = ice_factory()
    parts.ice = ice
    relay(parts.exchange.relay(signaling, call, ice, log_name))
    offer = partial(parts.exchange.offer, signaling, call)
    hold_relay(ice, offer)
    offer(
        await ice.gather(
            local_ufrag=info.ice_ufrag, local_pwd=info.ice_pwd, turn=TurnServer.from_json(call.turn)
        )
    )
    try:
        async with asyncio.timeout(ICE_TIMEOUT if ice_timeout is None else ice_timeout):
            await ice.connect(
                remote_ufrag=answer.sdp_info.ice_ufrag, remote_pwd=answer.sdp_info.ice_pwd
            )
    except TimeoutError as exc:
        raise DeviceTimeoutError("the RTC data channel's ICE did not connect in time") from exc
    parts.pair = selected_pair_of(ice)
    signaling.report_connected(call)
    on_step(ConnectStep.DATA_CHANNEL, call)
    parts.channel = KcpDataChannel(
        ice, prefixed=answer.sdp_info.data_channel, heartbeat=HEARTBEAT_INTERVAL
    )
    await parts.channel.wait_first_message()
    return call, answer, parts.channel


@dataclass(eq=False)
class _Attempt(DataCallParts):
    """The state of one connection; closed as a whole."""

    signaling: SignalingClient
    lost: asyncio.Future[Exception]
    login: _Login
    sign_in: bool = True
    """Whether the attempt signs ``signaling`` in first (False: the kept login calls)."""
    steps: list[str] = field(default_factory=list)
    tasks: set[asyncio.Task[None]] = field(default_factory=set)
    began: float = 0.0
    began_at: float = 0.0
    """:attr:`began` on the clock of the session's record (monotonic)."""
    counted: bool = False
    """Whether the call's answer codes and the attempt are in the session's totals."""
    end: AttemptEnd = AttemptEnd.CONNECTING
    up_at: float | None = None
    """When the data channel came up, on the clock of :attr:`began_at`."""
    lost_at: float | None = None
    """When its link was lost; None while it is up and when the client closes it."""
    ended_by: LinkEnd | None = None

    def lost_by(self, cause: Exception) -> LinkEnd:
        """What ``cause``, the end of :attr:`lost`, says about the end of the link."""
        if self.login.lost is not None and self.login.lost in (cause, cause.__cause__):
            return LinkEnd.SIGNALING
        if isinstance(cause, SignalingError):
            return LinkEnd.HUNG_UP
        if self.channel is not None and self.channel.peer_dead:
            return LinkEnd.KCP
        if self.channel is not None and self.channel.station_silent:
            return LinkEnd.SILENT
        counts = link_counts_of(self.ice)
        return LinkEnd.CONSENT if counts is not None and counts.consent_lost else LinkEnd.ICE

    def link_record(self) -> RtcLinkRecord | None:
        """The attempt's link up to its end, or to now; None when none came up."""
        if self.up_at is None:
            return None
        end = time.monotonic() if self.lost_at is None else self.lost_at

        def since(at: float | None) -> int | None:
            return None if at is None else max(0, int(end - at))

        received = self.channel.counts() if self.channel is not None else ChannelCounts()
        record = RtcLinkRecord(
            up_s=max(0, int(end - self.up_at)),
            ended_by=self.ended_by,
            pair=self.pair,
            messages=received.messages,
            refused=received.refused,
        )
        counts = link_counts_of(self.ice)
        if counts is None:
            return record
        return replace(
            record,
            checks_sent=counts.checks_sent,
            checks_answered=counts.checks_answered,
            since_answer_s=since(counts.answered_at),
            packets=counts.packets,
            since_packet_s=since(counts.packet_at),
            pair=counts.pair or self.pair,
            own_address=counts.own_address,
        )

    def record(self) -> RtcAttempt:
        """The attempt as the stats keep it."""
        call = self.call
        answers = notable_answers(call.answers, MAX_ATTEMPT_ANSWERS) if call is not None else ()
        return RtcAttempt(
            answers=answers,
            trying_first=bool(answers) and answers[0][0] == ResponseCode.TRYING,
            end=self.end,
            calls=len(self.calls),
            copies=sum(placed.copies for placed in self.calls),
            link=self.link_record(),
        )

    def lose(self, exc: Exception) -> None:
        if not self.lost.done():
            self.lost.set_result(exc)


@dataclass(frozen=True, slots=True)
class _AnswerRecord:
    """How a device's answer carried its keys and IVs (:attr:`CallAnswer.secret_states`,
    :attr:`CallAnswer.echo_states`) and the answer fields its INFOs carried; holds no
    secret."""

    crypto_key: str | None = None
    crypto_iv: str | None = None
    sdp_key: str | None = None
    sdp_iv: str | None = None
    info_fields: tuple[str, ...] = ()


type CallsEnd = Callable[[Exception], None]
"""Ends the calls another user placed on a session's login, with the cause (no wait)."""


@dataclass(eq=False)
class _Login:
    """The signaling login one run of the session keeps across its data calls."""

    end_calls: CallsEnd = field(default=lambda _cause: None)
    """Runs before the login's client closes or logs in again after a 480."""
    client: SignalingClient | None = None
    """None before a sign-in and after the client was dropped."""
    lost: Exception | None = None
    """Why :attr:`client` is not used again: its socket's error, a live CALL's 480 that came
    between two data calls, or the failed login of a live CALL's server move."""
    current: _Attempt | None = None
    """The attempt a signaling loss ends: the one connecting or up."""


class RtcSession:
    """The WebRTC session to one station (by its serial in ``config``).

    ``ice_factory`` builds the ICE connection of each attempt (default
    :class:`~.ice.IceTransport`, which needs the ``rtc`` extra). ``on_server_info``
    receives the record of every login server (:func:`~.config.merge_server_info` keeps a
    list of them), ``on_step`` each :class:`ConnectStep` of a connect as it begins, with the
    data call once it was sent (its ``answer`` and ``turn`` filled in from
    :attr:`ConnectStep.ANSWER` on), ``on_connection`` None when a connection comes up and
    the cause when it is lost (before the reconnect's wait; not on :meth:`close`); a
    callback that raises is logged and does not stop the session. ``crypto``, ``clock`` and
    ``rng`` exist for tests.
    """

    def __init__(
        self,
        config: RtcConfig,
        *,
        ice_factory: Callable[[], IceAgent] | None = None,
        crypto: RtcSignalingCrypto | None = None,
        clock: Callable[[], float] = time.time,
        rng: random.Random | None = None,
        signaling_port: int | None = None,
        on_server_info: Callable[[ServerInfo], None] | None = None,
        on_step: Callable[[ConnectStep, Call | None], None] | None = None,
        on_connection: Callable[[Exception | None], None] | None = None,
    ) -> None:
        self._config = config
        self._ice_factory = ice_factory
        self._rng = rng or random.SystemRandom()
        self._crypto = crypto or RtcSignalingCrypto(self._rng)
        self._clock = clock
        self._port = signaling_port
        self._on_server_info = on_server_info
        self._on_step = on_step
        self._on_connection = on_connection
        self._lock = asyncio.Lock()
        self._generation = 0
        self._run: asyncio.Task[None] | None = None
        self._attempt: _Attempt | None = None
        self._link_generation = 0
        self._last_error: Exception | None = None
        self._attempts = 0
        self._codes: Counter[str] = Counter()
        self._ended: deque[tuple[float, RtcAttempt]] = deque(maxlen=MAX_ATTEMPTS)
        """The newest connects that ended with when they began, oldest first."""
        self._newest: _Attempt | None = None
        self._answered = _AnswerRecord()
        self._seconds_to_connect: float | None = None
        self._log_name = redact_serial(config.station_sn)
        self._failover = CallFailover(config.signaling_host, log_name=self._log_name)
        self._servers = self._failover.servers
        self._warned = LogThrottle()
        self.on_calls_end: CallsEnd | None = None
        """Ends the live call that shares the login (:meth:`shared_login`): called with the
        cause when a 480 or the end of the login ends every call on it."""
        self._starter: asyncio.Task[Any] | None = None
        """The task the newest :meth:`start` that connects runs in."""
        self.on_start_failed: Callable[[asyncio.Task[Any] | None], None] | None = None
        """Told the task of a :meth:`start` whose connect failed, before that connect is
        closed; the start raises after it."""

    # ── state ────────────────────────────────────────────────────────────────

    @property
    def connected(self) -> bool:
        """Whether the data channel is up and the station spoke on it."""
        return self._attempt is not None

    @property
    def link_generation(self) -> int:
        """How many times the session connected; a new value means a new link."""
        return self._link_generation

    @property
    def last_error(self) -> Exception | None:
        """What ended the last connection or failed the last connect; None before."""
        return self._last_error

    @property
    def data_channel(self) -> KcpDataChannel | None:
        """The current connection's data channel; None while not connected."""
        return self._attempt.channel if self._attempt else None

    @property
    def answer(self) -> CallAnswer | None:
        """The device's answer of the current connection; None while not connected."""
        return self._attempt.answer if self._attempt else None

    @property
    def contact_id(self) -> str | None:
        """The contact id of the newest connect's login; None without one."""
        return self._newest.signaling.contact_id if self._newest is not None else None

    # ── the login's other calls ──────────────────────────────────────────────

    def shared_login(self) -> tuple[SignalingClient, CallFailover]:
        """The logged-in client of the connection that is up and the session's failover, for
        a live call beside the data call. Raises
        :class:`~.exceptions.StationUnreachableError` while not connected."""
        attempt = self._attempt
        if attempt is None or not _usable(attempt):
            raise StationUnreachableError("the station's WebRTC session is not connected")
        return attempt.signaling, self._failover

    def call_refused(self, client: SignalingClient, exc: CallRefusedError) -> None:
        """A live CALL on ``client`` was refused with 480: as the eufy app does, the data call
        ends too, the client logs in again and the data call is placed anew. Nothing on a
        client that is not the session's any more."""
        attempt = self._newest
        if attempt is None or attempt.login.client is not client:
            return
        if attempt.login.current is None:  # between two data calls: sign in for the next
            attempt.login.lost = exc
            self._servers.search(client.server, stay=True)
        else:
            attempt.login.current.lose(exc)

    def login_lost(self, client: SignalingClient, exc: Exception) -> None:
        """A server move of a live CALL left ``client`` without a login: its calls end and the
        session signs in on a new socket, at another server than that one. Nothing on another
        client."""
        attempt = self._newest
        if attempt is None or attempt.login.client is not client:
            return
        attempt.login.lost = exc
        self._servers.leave(client.server, asyncio.get_running_loop().time())
        if attempt.login.current is not None:
            attempt.login.current.lose(exc)

    def _end_calls(self, cause: Exception) -> None:
        if self.on_calls_end is not None:
            self.on_calls_end(cause)

    def stats(self) -> RtcSessionStats:
        """What the connects so far reached (:class:`RtcSessionStats`)."""
        newest = self._newest
        codes = self._codes.copy()
        attempts = self._ended.copy()
        if newest is not None and not newest.counted:
            _count_codes(codes, newest.calls)
            attempts.append((newest.began_at, newest.record()))
        now = time.monotonic()
        error, code = error_fields(self._last_error) if self._last_error else (None, None)
        call = newest.call if newest is not None else None
        answered = self._answer_record()
        return RtcSessionStats(
            connect_attempts=self._attempts,
            connects=self._link_generation,
            last_steps=tuple(newest.steps) if newest is not None else (),
            answer_codes=dict(codes),
            last_attempts=tuple(
                replace(attempt, age_s=max(0, int(now - began))) for began, attempt in attempts
            ),
            local_candidates=(
                dict(Counter(candidate_type(c) for c in newest.exchange.lines)) if newest else {}
            ),
            remote_candidates=dict(newest.exchange.remote_types) if newest is not None else {},
            relay_offered=bool(call.turn) if call is not None and _accepted(call) else None,
            selected_pair=newest.pair if newest is not None else None,
            seconds_to_connect=self._seconds_to_connect,
            last_error=error,
            last_error_code=code,
            answer_crypto_key=answered.crypto_key,
            answer_crypto_iv=answered.crypto_iv,
            answer_sdp_key=answered.sdp_key,
            answer_sdp_iv=answered.sdp_iv,
            device_info_fields=answered.info_fields,
            servers_known=len(self._servers),
            servers_tried=self._servers.tried,
            servers_failed=self._servers.failed,
        )

    def _answer_record(self) -> _AnswerRecord:
        """The newest connect's answer, or the one kept from an earlier connect while the
        newest has none."""
        newest = self._newest
        if newest is None or newest.answer is None:
            return self._answered
        return _AnswerRecord(
            *newest.answer.secret_states,
            *newest.answer.echo_states,
            tuple(sorted(newest.exchange.info_fields)),
        )

    # ── lifecycle ────────────────────────────────────────────────────────────

    async def start(self) -> None:
        """Connect, then keep the session up until :meth:`close`.

        Returns once the first connection is up; raises its error otherwise, with nothing
        left running: :class:`~.exceptions.MissingDependencyError` without the ``rtc``
        extra (before any socket), :class:`~.exceptions.SignalingError` for a refused
        login, :class:`~.exceptions.CallRefusedError` for a refused or hung-up CALL,
        :class:`~.exceptions.DeviceTimeoutError` for an unanswered step or ICE not up in
        :data:`ICE_TIMEOUT`, :class:`~.exceptions.UnsupportedError` for a device that picks
        QUIC, :class:`~.exceptions.CommunicationError` when ICE fails, the signaling
        socket fails or :meth:`close` ran meanwhile; a socket error or a hang-up ends the
        steps at once, and :class:`~.exceptions.DeviceTimeoutError` when no connection is up
        within :data:`START_TIMEOUT` (without it, a login against a dead server alone
        waits 7 to 9 minutes). After the first connection, reconnects keep the eufy app's
        schedule without an end. A second start while running returns at once. A
        cancelled start (cancelled again or not) returns only after the connect it
        cancelled has closed, and raises the cancel, also one that lands while it cleans up
        after :data:`START_TIMEOUT`.
        """
        if self._ice_factory is None:
            require_aioice()
        generation = self._generation
        async with self._lock:
            if generation != self._generation:
                raise CommunicationError("RTC session closed before it started")
            if self._run is not None:
                return
            loop = asyncio.get_running_loop()
            self._starter = asyncio.current_task()
            first: asyncio.Future[None] = loop.create_future()
            run = loop.create_task(self._run_loop(first))
            self._run = run
            try:
                async with asyncio.timeout(START_TIMEOUT):
                    await asyncio.wait({first, run}, return_when=asyncio.FIRST_COMPLETED)
            except (asyncio.CancelledError, TimeoutError) as exc:
                if isinstance(exc, TimeoutError) and self._newest is not None:
                    self._newest.end = AttemptEnd.TIMED_OUT
                cancel_reaped(run, _LOGGER, self._run_what)
                try:
                    await _finish(run)  # a cancel during the cleanup wins over the timeout
                finally:
                    if first.done() and not first.cancelled():
                        first.exception()  # read: nobody else will
                    if self._run is run:
                        self._run = None
                if isinstance(exc, TimeoutError):
                    self._last_error = DeviceTimeoutError(
                        f"the RTC session did not connect within {START_TIMEOUT:.0f} s"
                    )
                    raise self._last_error from exc
                raise
            if first.done():
                if first.exception() is not None and self._run is run:
                    self._run = None
                first.result()
                return
            if self._run is run:
                self._run = None
            raise CommunicationError("RTC session closed while it connected") from (
                None if run.cancelled() else run.exception()
            )

    async def close(self) -> None:
        """Stop the session: end the call, close every socket and task. A cancelled close
        still finishes in the background."""
        self._generation += 1
        run, self._run = self._run, None
        if run is not None:
            await cancel_and_reap([run], _LOGGER, self._run_what)

    @property
    def _run_what(self) -> str:
        return f"{self._log_name}: running the RTC session"

    async def _run_loop(self, first: asyncio.Future[None]) -> None:
        login = _Login(self._end_calls)
        try:
            await self._connections(first, login)
        finally:
            await _drop_client(login)

    async def _connections(self, first: asyncio.Future[None], login: _Login) -> None:
        failures = silent = 0
        while True:
            try:
                attempt = await self._connect_once(login, keep=first.done())
            except Exception as exc:  # every connect failure: typed library or OS error
                self._last_error = exc
                if not first.done():
                    first.set_exception(exc)
                    return
                self._failed("reconnect", exc)
                newest = self._newest
                end = newest.end if newest is not None else AttemptEnd.CONNECTING
                before = silent
                silent = silent_connects(silent, end, newest.ended_by if newest else None)
                plan = restart_plan(exc, login_kept=login.client is not None)
                if plan is Restart.BACKOFF:
                    failures += 1
                    await asyncio.sleep(reconnect_delay(failures))
                elif silent > before and silent >= SILENT_CONNECTS:
                    await self._pause(silent)
                else:
                    await self._restart(login, plan, exc, self._newest)
                continue
            failures = silent = 0
            self._attempt = attempt
            self._link_generation += 1
            if not first.done():
                first.set_result(None)
            self._notify(self._on_connection, None)
            try:
                cause = await attempt.lost
                attempt.end, attempt.lost_at = AttemptEnd.LOST, time.monotonic()
                attempt.ended_by = attempt.lost_by(cause)
                self._attempt = None
                self._last_error = cause
                _LOGGER.debug("%s: RTC session lost: %s", self._log_name, cause)
                self._notify(self._on_connection, cause)
                if login.lost is not None:
                    await asyncio.sleep(LOSS_DELAY)
            finally:
                self._attempt = None
                await self._close_attempt(attempt, keep_login=login.lost is None)
            if login.client is None:
                await asyncio.sleep(REINIT_DELAY)
            else:
                plan = Restart.RELOGIN if _is_480(cause) else Restart.CALL
                await self._restart(login, plan, cause, attempt)

    async def _pause(self, silent: int) -> None:
        """Wait before the next CALL to a station silent on ``silent`` connects in a row. The
        login stays; one that is lost meanwhile is replaced by the next connect."""
        delay = silence_delay(silent)
        _LOGGER.debug(
            "%s: RTC station silent on %d connects in a row, calling again in %g s",
            self._log_name,
            silent,
            delay,
        )
        await asyncio.sleep(delay)

    async def _restart(
        self, login: _Login, plan: Restart, exc: BaseException, attempt: _Attempt | None
    ) -> None:
        """Wait for the next CALL on the kept login; after a 480 log in again first. When
        :data:`LEAVE_AFTER` tries in a row fail, by the login or because the socket does not
        open, the client is dropped and the server left
        (:meth:`~.servers.ServerPool.leave`): the next connect signs in elsewhere."""
        loop = asyncio.get_running_loop()
        if plan is Restart.RELOGIN and login.client is not None:
            login.end_calls(CommunicationError(RELOGIN_ENDS_CALLS))
            if login.lost is not None and _is_480(login.lost):
                login.lost = None  # a live call's, while the data call closed: one login for both
            server = login.client.server

            async def renew() -> SignalingClient:
                await _drop_client(login)
                client = self._new_client(login)
                await client.open()
                return client

            try:
                await self._failover.relogin(
                    login.client,
                    renew,
                    failures=LEAVE_AFTER,
                    on_failed=lambda e: self._failed("re-login after a 480", e),
                )
            except Exception as failure:  # the socket or the last login: typed library or OS error
                self._failed("signaling reset", failure)
                self._servers.leave(server, loop.time())
                await _drop_client(login)
                await asyncio.sleep(reconnect_delay(1))
                return
        sent = attempt.sent if attempt is not None else None
        await asyncio.sleep(restart_delay(exc, sent=sent, now=loop.time()))

    def _failed(self, what: str, exc: Exception) -> None:
        """Keep ``exc`` as the last error and log that ``what`` failed (a reconnect, a
        re-login, a reset): WARNING at most once per 5 minutes across them, DEBUG in
        between."""
        self._last_error = exc
        level = logging.WARNING if self._warned.should_log("reconnect") else logging.DEBUG
        _LOGGER.log(level, "%s: RTC %s failed: %s", self._log_name, what, exc)

    def _new_client(self, login: _Login) -> SignalingClient:
        """A new signaling client, kept as ``login``'s client."""

        def lost(exc: Exception) -> None:  # a closed client reports nothing
            login.lost = exc
            if login.current is not None:
                login.current.lose(exc)

        client = self._signaling(lost)
        login.client, login.lost = client, None
        return client

    # ── one connection ───────────────────────────────────────────────────────

    def _signaling(self, lost: Callable[[Exception], None]) -> SignalingClient:
        extra: dict[str, Any] = {}
        if self._port is not None:
            extra["port"] = self._port
        return SignalingClient(
            self._config,
            crypto=self._crypto,
            clock=self._clock,
            rng=self._rng,
            on_server_info=self._server_used,
            on_lost=lost,
            **extra,
        )

    def _server_used(self, record: ServerInfo) -> None:
        self._failover.server_used(record)
        self._notify(self._on_server_info, record)

    def _notify(self, callback: Callable[..., None] | None, *args: object) -> None:
        """Hand ``args`` to a consumer's callback; its failure is logged, not raised."""
        if callback is None:
            return
        try:
            callback(*args)
        except Exception:  # the consumer's code: any failure
            level = logging.WARNING if self._warned.should_log("callback") else logging.DEBUG
            _LOGGER.log(level, "%s: RTC callback failed", self._log_name, exc_info=True)

    def _step(self, attempt: _Attempt, step: ConnectStep, call: Call | None = None) -> None:
        attempt.steps.append(step.value)
        if step is ConnectStep.DATA_CHANNEL:
            attempt.up_at = time.monotonic()
        self._notify(self._on_step, step, call)

    async def _connect_once(self, login: _Login, *, keep: bool) -> _Attempt:
        """One connect: a sign-in unless ``login`` keeps a client, then the data call. A
        failure keeps the login when ``keep`` and it still works, except in a search for a
        server (:attr:`~.servers.ServerPool.searching`), which goes on elsewhere when the CALL
        was not taken; without ``keep`` (the first connect) everything is closed before the
        error is raised."""
        if login.lost is not None:
            await _drop_client(login)
        loop = asyncio.get_running_loop()
        lost: asyncio.Future[Exception] = loop.create_future()
        sign_in = login.client is None
        client = self._new_client(login) if login.client is None else login.client
        attempt = _Attempt(client, lost, login, sign_in=sign_in, began=loop.time())
        attempt.began_at = time.monotonic()
        self._attempts += 1
        self._answered = self._answer_record()
        self._newest = attempt
        login.current = attempt
        try:
            await self._until_lost(attempt)
        except BaseException as exc:
            if attempt.end is AttemptEnd.CONNECTING:
                attempt.end = connect_end(exc, attempt.call.codes if attempt.call else None)
            if attempt.up_at is not None and isinstance(exc, Exception):
                attempt.lost_at, attempt.ended_by = time.monotonic(), attempt.lost_by(exc)
            if not keep:
                self._notify(self.on_start_failed, self._starter)
            if not keep and attempt.end is AttemptEnd.REFUSED_BY_SERVER:
                self._failover.servers.forget_last_login()
            kept = keep and _usable(attempt) and not self._servers.searching
            await self._close_attempt(attempt, keep_login=kept)
            raise
        attempt.end = AttemptEnd.UP
        return attempt

    async def _until_lost(self, attempt: _Attempt) -> None:
        """Run the connect steps; a loss meanwhile (a socket error, a hang-up) ends them
        and raises it, as a :class:`~.exceptions.CommunicationError` when it is an OS error."""
        steps = asyncio.get_running_loop().create_task(self._connect(attempt))
        either: set[asyncio.Future[Any]] = {steps, attempt.lost}
        try:
            await asyncio.wait(either, return_when=asyncio.FIRST_COMPLETED)
        finally:
            if not steps.done():
                steps.cancel()
                await _finish(steps)  # a cancel meanwhile is the run's own: raised after
            if not steps.cancelled():
                steps.exception()  # read: a cancel of the run skips the result() below
            answered = attempt.call is not None and ResponseCode.OK in attempt.call.codes
            if answered and attempt.login.lost is None:  # a lost login may have begun a search
                self._servers.found()
        if not steps.cancelled():
            steps.result()
            return
        cause = attempt.lost.result()
        if isinstance(cause, EufySecurityError):
            raise cause
        raise CommunicationError(f"RTC signaling failed while connecting: {cause}") from cause

    async def _connect(self, attempt: _Attempt) -> None:
        signaling = attempt.signaling
        if attempt.sign_in:
            await signaling.open()
            await self._failover.sign_in(signaling, lambda step: self._step(attempt, step))

        async def relay(exchange: Coroutine[Any, Any, None]) -> None:
            await exchange
            # The station's hang-up or 480; a local end comes after this task's cancel.
            ended = "the station ended the RTC data call"
            if attempt.call is not None and ResponseCode.UNAVAILABLE in attempt.call.codes:
                attempt.lose(CallRefusedError(ended, code=ResponseCode.UNAVAILABLE))
            attempt.lose(SignalingError(ended))

        _call, _answer, channel = await connect_data_call(
            attempt,
            signaling,
            self._failover,
            kcp_type=data_channel_kcp_type(self._config.station_sn[:5], self._config.sdk_version),
            content_key=self._crypto.new_media_secret(CONTENT_KEY_LEN),
            content_iv=self._crypto.new_media_secret(CONTENT_IV_LEN),
            ice_factory=self._ice_factory or IceTransport,
            relay=lambda exchange: self._spawn(attempt, relay(exchange)),
            rng=self._rng,
            log_name=self._log_name,
            on_step=lambda step, call: self._step(attempt, step, call),
        )
        self._spawn(attempt, self._watch(attempt, channel))
        self._seconds_to_connect = round(asyncio.get_running_loop().time() - attempt.began, 3)
        _LOGGER.debug("%s: RTC data channel up", self._log_name)

    @staticmethod
    def _spawn(attempt: _Attempt, coro: Any) -> None:
        task = asyncio.get_running_loop().create_task(coro)
        attempt.tasks.add(task)
        task.add_done_callback(attempt.tasks.discard)

    @staticmethod
    async def _watch(attempt: _Attempt, channel: KcpDataChannel) -> None:
        failure = await channel.wait_closed()
        attempt.lose(
            failure
            if isinstance(failure, Exception)
            else CommunicationError("RTC data channel closed")
        )

    async def _close_attempt(self, attempt: _Attempt, *, keep_login: bool) -> None:
        """Close one connection: its call, ICE and data channel, and its signaling client
        unless ``keep_login``; a cancel waits for it to finish, then re-raises. A failing
        close is logged at DEBUG, not raised."""
        task = asyncio.get_running_loop().create_task(self._close_parts(attempt, keep_login))
        task.add_done_callback(log_failure(_LOGGER, f"{self._log_name}: closing the RTC call"))
        await _finish(task)

    def _log_link(self, attempt: RtcAttempt) -> None:
        """Log an ended ``attempt``'s :class:`RtcLinkRecord` at DEBUG, when it has one."""
        if (link := attempt.link) is None:
            return
        words = asdict(link) | {"pair": "/".join(link.pair) if link.pair else None}
        _LOGGER.debug(
            "%s: RTC link ended (%s): %s",
            self._log_name,
            attempt.end,
            ", ".join(f"{name}={value}" for name, value in words.items()),
        )

    async def _close_parts(self, attempt: _Attempt, keep_login: bool) -> None:
        login = attempt.login
        if login.current is attempt:
            login.current = None
        if not attempt.counted:
            attempt.counted = True
            _count_codes(self._codes, attempt.calls)
            if attempt.end is AttemptEnd.UP:  # nothing was lost: the session closes
                attempt.end = AttemptEnd.CLOSED
            record = attempt.record()
            self._ended.append((attempt.began_at, record))
            self._log_link(record)
        await cancel_and_reap(
            list(attempt.tasks), _LOGGER, f"{self._log_name}: an RTC connection task"
        )
        try:
            if attempt.channel is not None:
                await attempt.channel.close()  # closes the ICE connection too
            elif attempt.ice is not None:
                await attempt.ice.close()
        except Exception as exc:  # a failing close must not keep the sockets open
            _LOGGER.debug("%s: RTC ICE close failed: %s", self._log_name, exc)
        if keep_login:
            if attempt.call is not None:
                with contextlib.suppress(SignalingError, OSError):
                    attempt.signaling.hangup(attempt.call)  # a private call: no HANGUP
            return
        if attempt.signaling is login.client:
            login.end_calls(CommunicationError(LOGIN_ENDS_CALLS))
            login.client, login.lost = None, None
        await attempt.signaling.close()  # ends the call (no HANGUP: a private call)


def _usable(attempt: _Attempt) -> bool:
    """Whether ``attempt``'s login can place the next CALL: logged in, its sockets did not
    fail."""
    return attempt.login.lost is None and attempt.signaling.logged_in


async def _drop_client(login: _Login) -> None:
    """Close ``login``'s client; a cancel waits for it to finish, then re-raises. A failing
    close is logged at DEBUG, not raised."""
    client, login.client, login.lost = login.client, None, None
    if client is not None:
        login.end_calls(CommunicationError(LOGIN_ENDS_CALLS))
        task = asyncio.get_running_loop().create_task(client.close())
        task.add_done_callback(log_failure(_LOGGER, "closing the RTC signaling client"))
        await _finish(task)


def _accepted(call: Call) -> bool:
    """Whether an answer to ``call`` accepted it: the server's 100 or the device's 200."""
    return any(code in (ResponseCode.TRYING, ResponseCode.OK) for code in call.codes)


def _count_codes(codes: Counter[str], calls: Sequence[Call]) -> None:
    """Add the answer codes of ``calls`` to ``codes``; past :data:`MAX_ANSWER_CODES`
    distinct codes, a new one counts as ``other``."""
    for call in calls:
        for code in call.codes:
            key = str(code)
            codes[key if key in codes or len(codes) < MAX_ANSWER_CODES else "other"] += 1
