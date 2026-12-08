"""One station's WebRTC session, from signaling to the data channel's ICE.

:class:`RtcSession` holds the link the eufy app opens to a WebRTC station: DISCOVER and
LOGIN (or a quick login), the 2 s ping, then a kind-5 (``priv1``) CALL whose answer
carries the device's ``sdp_info`` (its ICE credentials and content key) and
``transport_caps``. The client's ICE candidates go out as ``file_candidate`` INFOs,
sent again until the device acknowledges each; the device's candidates are acknowledged
and handed to ICE. Once ICE connects (the client is the controlled side) a KCP data
channel runs over it (:class:`~.data_channel.KcpDataChannel`). Commands on that channel
are not part of this module.

The client's ``sdp_info`` byte 2 carries bit 0 when the station's kcp_type is 2
(:func:`~.config.data_channel_kcp_type`) and never bit 1: the client runs KCP only, where
the eufy app also offers QUIC. The device's answer picks the transport from both
(:func:`select_transport`); the KCP framing follows the device's answer byte 2.

:meth:`RtcSession.start` connects once and raises the first attempt's error with nothing
left running. After that the session reconnects by itself: when the signaling socket
fails, the call is hung up or the data channel stops, it waits 1 s, closes everything,
waits 0.5 s and connects again, as the eufy app does; a failed reconnect waits 1.5 s for
its first three failures, then twice the previous wait, at most 64 s (the library's
back-off). :meth:`RtcSession.close` stops it. A station's :class:`~.link.RtcLink` runs
one. When the data CALL's server sends no 100 in time, the session fails over to another
signaling server it learnt or sends DISCOVER again (:mod:`.servers`). See
``docs/protocol/rtc-signaling.md`` § Session.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
import random
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Final, cast

from .._logging import LogThrottle, redact_serial
from ..exceptions import (
    CommunicationError,
    DeviceTimeoutError,
    EufySecurityError,
    ProtocolError,
    SignalingError,
    UnsupportedError,
)
from .client import Call, SignalingClient
from .codec import CallKind, ResponseCode
from .config import KCP_TYPE_MULTI, QuickLogin, RtcConfig, ServerInfo, data_channel_kcp_type
from .crypto import RtcSignalingCrypto
from .data_channel import KcpDataChannel
from .ice import IceAgent, IceTransport, candidate_type, require_aioice, selected_pair_of
from .media import TurnServer
from .sdp import CONTENT_IV_LEN, CONTENT_KEY_LEN, SdpInfo, read_pbsdp
from .servers import Decision, ServerPool
from .signaling import CallEventKind

_LOGGER = logging.getLogger(__name__)

#: The channel the data-channel CALL names (the station itself).
DATA_CALL_CHANNEL: Final = 0
#: How long the data channel's ICE may take once the answer is in (the eufy app's wait).
ICE_TIMEOUT: Final = 20.0
#: How long the first :meth:`RtcSession.start` waits for a connection, all steps and
#: retries together; it covers a slow but working connect with a margin (a library
#: bound). The cleanup after it runs outside it.
START_TIMEOUT: Final = 180.0
#: How long the CALL waits for the device's answer.
ANSWER_TIMEOUT: Final = 60.0
#: After a loss: wait, close everything, wait, connect again (the eufy app's schedule).
LOSS_DELAY: Final = 1.0
REINIT_DELAY: Final = 0.5
#: Failed reconnects that wait :data:`LOSS_DELAY` + :data:`REINIT_DELAY`; later ones
#: double the wait up to :data:`RECONNECT_MAX`.
RECONNECT_STEADY_FAILURES: Final = 3
RECONNECT_MAX: Final = 64.0
#: Candidate re-sends per call; the device acknowledges within the first few.
CANDIDATE_RESENDS: Final = 50
#: Device candidate numbers taken per connection; more are acknowledged and dropped.
MAX_DEVICE_CANDIDATES: Final = 16
#: ``sdp_info`` byte 2 / ``transport_caps`` bits: bit 0 the kcp_type-2 framing, bit 1 QUIC.
FLAG_KCP_MULTI: Final = 0x01
FLAG_QUIC: Final = 0x02
#: Distinct answer codes :class:`RtcSessionStats` counts; later ones count as ``other``.
MAX_ANSWER_CODES: Final = 16


class ConnectStep(StrEnum):
    """A step of one connect, as :class:`RtcSession` reports it to ``on_step``."""

    DISCOVER = "discover"
    LOGIN = "login"
    CALL = "call"
    ANSWER = "answer"
    """The device's CALL 200 arrived (reported before it is read)."""
    ICE = "ice"
    DATA_CHANNEL = "data_channel"
    """ICE is up; the KCP data channel starts."""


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


def error_fields(exc: BaseException) -> tuple[str, int | None]:
    """The class name of ``exc`` and, for a library error, its code; never its text."""
    code = getattr(exc, "code", None) if isinstance(exc, EufySecurityError) else None
    return type(exc).__name__, code if isinstance(code, int) else None


@dataclass(frozen=True, slots=True, kw_only=True)
class RtcSessionStats:
    """What :class:`RtcSession`'s connects reached, for diagnostics.

    JSON-safe (``dataclasses.asdict``) and free of addresses, identifiers and keys:
    candidates by type, errors by class name and code. The counters run from the
    session's creation; the ``last_*`` fields, the candidate types and the selected pair
    describe the newest connect (the one up, or the last that failed).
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
    local_candidates: Mapping[str, int] = field(default_factory=dict)
    """The client's ICE candidates of the newest connect, by type."""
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


def reconnect_delay(failures: int) -> float:
    """The wait before the next connect after ``failures`` failed ones in a row."""
    doublings = max(0, failures - RECONNECT_STEADY_FAILURES)
    return min((LOSS_DELAY + REINIT_DELAY) * 2.0**doublings, RECONNECT_MAX)


def candidate_resend_delay(count: int) -> float:
    """The wait before the ``count``-th re-send of unacknowledged candidates, in seconds
    (the eufy app's schedule: 100 ms steps for the first five, then 200 ms, plus 200 ms)."""
    return ((100 if count < 6 else 200) * count + 200) / 1000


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


@dataclass(frozen=True, slots=True)
class CallAnswer:
    """What the device's answer to the data-channel CALL says."""

    sdp_info: SdpInfo
    """The device's ICE credentials, content key and framing flag."""
    transport_caps: int | None
    """The device's ``transport_caps``; None when the answer carries none."""
    pbsdp: bool
    """Whether the answer carries a ``pbsdp`` text, the source of ``transport_caps``."""

    @classmethod
    def parse(cls, payload: Mapping[str, Any]) -> CallAnswer:
        """The answer in a CALL 200 attachment. ``transport_caps`` comes from ``pbsdp``
        when that is a non-empty text (0 when it does not decode or lacks the field) and
        from the JSON ``transport_caps`` only otherwise, as the eufy app reads it. Raises
        :class:`~.exceptions.ProtocolError` without a readable ``sdp_info``."""
        raw = payload.get("sdp_info")
        if not isinstance(raw, str) or not raw:
            raise ProtocolError("the device's answer carries no sdp_info")
        try:
            info = SdpInfo.decode(base64.b64decode(raw, validate=True))
        except ValueError as exc:  # binascii.Error, and a non-ASCII text
            raise ProtocolError(f"the device's sdp_info is not base64: {exc}") from exc
        reading = read_pbsdp(payload.get("pbsdp"))
        if reading is not None:
            return cls(info, reading.transport_caps, True)
        caps = payload.get("transport_caps")
        return cls(
            info, caps if isinstance(caps, int) and not isinstance(caps, bool) else None, False
        )


@dataclass(eq=False)
class _Attempt:
    """The state of one connection; closed as a whole."""

    signaling: SignalingClient
    lost: asyncio.Future[Exception]
    call: Call | None = None
    answer: CallAnswer | None = None
    ice: IceAgent | None = None
    channel: KcpDataChannel | None = None
    candidates: list[str] = field(default_factory=list)
    remote_types: Counter[str] = field(default_factory=Counter)
    steps: list[str] = field(default_factory=list)
    pair: tuple[str, str] | None = None
    acked: set[int] = field(default_factory=set)
    seen: set[int] = field(default_factory=set)
    tasks: set[asyncio.Task[None]] = field(default_factory=set)
    began: float = 0.0
    counted: bool = False
    """Whether the call's answer codes are in the session's totals."""

    def lose(self, exc: Exception) -> None:
        if not self.lost.done():
            self.lost.set_result(exc)


class RtcSession:
    """The WebRTC session to one station (by its serial in ``config``).

    ``ice_factory`` builds the ICE connection of each attempt (default
    :class:`~.ice.IceTransport`, which needs the ``rtc`` extra). ``on_login`` receives
    every login record for the consumer's quick-login cache, ``on_server_info`` the record
    of every login server (:func:`~.config.merge_server_info` keeps a list of them),
    ``on_step`` each :class:`ConnectStep` of a connect as it begins, with the data call once
    it was sent (its ``answer`` and ``turn`` filled in from :attr:`ConnectStep.ANSWER` on),
    ``on_connection`` None when a connection comes up and the cause when it is lost
    (before the reconnect's wait; not on :meth:`close`); a callback that raises is logged
    and does not stop the session. ``crypto``, ``clock`` and ``rng`` exist for tests.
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
        tcp_ports: tuple[int, ...] | None = None,
        on_login: Callable[[QuickLogin], None] | None = None,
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
        self._tcp_ports = tcp_ports
        self._on_login = on_login
        self._on_server_info = on_server_info
        self._on_step = on_step
        self._on_connection = on_connection
        self._quick_login = config.quick_login
        self._lock = asyncio.Lock()
        self._generation = 0
        self._run: asyncio.Task[None] | None = None
        self._attempt: _Attempt | None = None
        self._link_generation = 0
        self._last_error: Exception | None = None
        self._attempts = 0
        self._codes: Counter[str] = Counter()
        self._newest: _Attempt | None = None
        self._seconds_to_connect: float | None = None
        self._servers = ServerPool()
        self._warned = LogThrottle()
        self._log_name = redact_serial(config.station_sn)

    # ── state ────────────────────────────────────────────────────────────────

    @property
    def connected(self) -> bool:
        """Whether the data channel's ICE is up."""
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
    def quick_login(self) -> QuickLogin | None:
        """The newest login record (the config's until the first login)."""
        return self._quick_login

    def stats(self) -> RtcSessionStats:
        """What the connects so far reached (:class:`RtcSessionStats`)."""
        newest = self._newest
        codes = self._codes.copy()
        if newest is not None and not newest.counted:
            _count_codes(codes, newest.call)
        error, code = error_fields(self._last_error) if self._last_error else (None, None)
        call = newest.call if newest is not None else None
        return RtcSessionStats(
            connect_attempts=self._attempts,
            connects=self._link_generation,
            last_steps=tuple(newest.steps) if newest is not None else (),
            answer_codes=dict(codes),
            local_candidates=(
                dict(Counter(candidate_type(c) for c in newest.candidates)) if newest else {}
            ),
            remote_candidates=dict(newest.remote_types) if newest is not None else {},
            relay_offered=bool(call.turn) if call is not None and _accepted(call) else None,
            selected_pair=newest.pair if newest is not None else None,
            seconds_to_connect=self._seconds_to_connect,
            last_error=error,
            last_error_code=code,
            servers_known=len(self._servers),
            servers_tried=self._servers.tried,
            servers_failed=self._servers.failed,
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
        within :data:`START_TIMEOUT` (without it, a quick login against a dead server alone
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
            first: asyncio.Future[None] = loop.create_future()
            run = loop.create_task(self._run_loop(first))
            self._run = run
            try:
                async with asyncio.timeout(START_TIMEOUT):
                    await asyncio.wait({first, run}, return_when=asyncio.FIRST_COMPLETED)
            except (asyncio.CancelledError, TimeoutError) as exc:
                run.cancel()
                try:
                    await _finish(run)  # a cancel during the cleanup wins over the timeout
                finally:
                    if first.done() and not first.cancelled():
                        first.exception()  # read: nobody else will
                    if self._run is run:
                        self._run = None
                if isinstance(exc, TimeoutError):
                    raise DeviceTimeoutError(
                        f"the RTC session did not connect within {START_TIMEOUT:.0f} s"
                    ) from exc
                raise
            if first.done():
                if first.exception() is not None and self._run is run:
                    self._run = None
                first.result()
                return
            if self._run is run:
                self._run = None
            raise CommunicationError("RTC session closed while it connected")

    async def close(self) -> None:
        """Stop the session: hang up, close every socket and task. A cancelled close
        still finishes in the background."""
        self._generation += 1
        run, self._run = self._run, None
        if run is not None:
            run.cancel()
            await asyncio.wait({run})

    async def _run_loop(self, first: asyncio.Future[None]) -> None:
        failures = 0
        while True:
            try:
                attempt = await self._connect_once()
            except Exception as exc:  # every connect failure: typed library or OS error
                self._last_error = exc
                if not first.done():
                    first.set_exception(exc)
                    return
                failures += 1
                level = logging.WARNING if self._warned.should_log("reconnect") else logging.DEBUG
                _LOGGER.log(level, "%s: RTC reconnect failed: %s", self._log_name, exc)
                await asyncio.sleep(reconnect_delay(failures))
                continue
            failures = 0
            self._attempt = attempt
            self._link_generation += 1
            if not first.done():
                first.set_result(None)
            self._notify(self._on_connection, None)
            try:
                cause = await attempt.lost
                self._attempt = None
                self._last_error = cause
                _LOGGER.debug("%s: RTC session lost: %s", self._log_name, cause)
                self._notify(self._on_connection, cause)
                await asyncio.sleep(LOSS_DELAY)
            finally:
                self._attempt = None
                await self._close_attempt(attempt)
            await asyncio.sleep(REINIT_DELAY)

    # ── one connection ───────────────────────────────────────────────────────

    def _signaling(self, lost: Callable[[Exception], None]) -> SignalingClient:
        extra: dict[str, Any] = {}
        if self._port is not None:
            extra["port"] = self._port
        if self._tcp_ports is not None:
            extra["tcp_ports"] = self._tcp_ports
        return SignalingClient(
            self._config,
            crypto=self._crypto,
            clock=self._clock,
            rng=self._rng,
            on_login=self._logged_in,
            on_server_info=self._server_used,
            on_lost=lost,
            **extra,
        )

    def _logged_in(self, record: QuickLogin) -> None:
        self._quick_login = record
        self._notify(self._on_login, record)

    def _server_used(self, record: ServerInfo) -> None:
        if not record.last_fail_timestamp:
            now = asyncio.get_running_loop().time()
            self._servers.logged_in(record.ip, now, record.avg_rtt)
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
        self._notify(self._on_step, step, call)

    async def _connect_once(self) -> _Attempt:
        lost: asyncio.Future[Exception] = asyncio.get_running_loop().create_future()

        def on_lost(exc: Exception) -> None:
            if not lost.done():
                lost.set_result(exc)

        attempt = _Attempt(self._signaling(on_lost), lost, began=asyncio.get_running_loop().time())
        self._attempts += 1
        self._newest = attempt
        try:
            await self._until_lost(attempt)
        except BaseException:
            await self._close_attempt(attempt)
            raise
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
            steps.result()
            return
        cause = attempt.lost.result()
        if isinstance(cause, EufySecurityError):
            raise cause
        raise CommunicationError(f"RTC signaling failed while connecting: {cause}") from cause

    async def _connect(self, attempt: _Attempt) -> None:
        signaling = attempt.signaling
        await signaling.open()
        record = self._quick_login
        if record is None or not record.usable(self._clock()):
            self._step(attempt, ConnectStep.DISCOVER)
            await signaling.discover()
            self._add_servers(signaling.discovered)
        self._step(attempt, ConnectStep.LOGIN)
        await signaling.login(record)
        signaling.start_ping()
        flag = client_flag(
            data_channel_kcp_type(self._config.station_sn[:5], self._config.sdk_version)
        )
        info = SdpInfo.generate(
            content_key=self._crypto.new_media_secret(CONTENT_KEY_LEN),
            content_iv=self._crypto.new_media_secret(CONTENT_IV_LEN),
            data_channel=bool(flag & FLAG_KCP_MULTI),
            rng=self._rng,
        )
        self._step(attempt, ConnectStep.CALL)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + ANSWER_TIMEOUT
        call = await self._call(attempt, info, deadline)
        try:
            payload = await call.wait_answer(max(0.0, deadline - loop.time()))
        finally:
            _note_answer(self._servers, call, loop.time())
        self._step(attempt, ConnectStep.ANSWER, call)
        answer = CallAnswer.parse(payload)
        attempt.answer = answer
        if select_transport(flag, answer.transport_caps) is DataTransport.QUIC:
            raise UnsupportedError("the station chose QUIC for the RTC data channel")
        self._step(attempt, ConnectStep.ICE, call)
        ice = self._ice_factory() if self._ice_factory else IceTransport()
        attempt.ice = ice
        self._spawn(attempt, self._relay(attempt, call, ice))
        attempt.candidates = await ice.gather(
            local_ufrag=info.ice_ufrag, local_pwd=info.ice_pwd, turn=TurnServer.from_json(call.turn)
        )
        self._send_candidates(attempt, call)
        try:
            async with asyncio.timeout(ICE_TIMEOUT):
                await ice.connect(
                    remote_ufrag=answer.sdp_info.ice_ufrag, remote_pwd=answer.sdp_info.ice_pwd
                )
        except TimeoutError as exc:
            raise DeviceTimeoutError("the RTC data channel's ICE did not connect in time") from exc
        attempt.pair = selected_pair_of(ice)
        self._step(attempt, ConnectStep.DATA_CHANNEL, call)
        attempt.channel = KcpDataChannel(ice, prefixed=answer.sdp_info.data_channel)
        self._spawn(attempt, self._watch(attempt, attempt.channel))
        self._seconds_to_connect = round(asyncio.get_running_loop().time() - attempt.began, 3)
        _LOGGER.debug("%s: RTC data channel up", self._log_name)

    def _add_servers(self, addresses: tuple[str, ...]) -> None:
        for address in addresses:
            self._servers.add(address)

    async def _call(self, attempt: _Attempt, info: SdpInfo, deadline: float) -> Call:
        """Place the data CALL. While its server sends no 100, act as the session's
        :class:`~.servers.ServerPool` decides: keep waiting (no other server), or hang the
        CALL up and place it anew on another server or after DISCOVER again. Return the
        call once one is answered or the next decision would fall after ``deadline``;
        raises :class:`~.exceptions.DeviceTimeoutError` when moving on outlasts it."""
        signaling = attempt.signaling
        loop = asyncio.get_running_loop()
        call = attempt.call = await self._place(signaling, info)
        sent = loop.time()
        while True:
            at = self._servers.decide_at(sent)
            if at >= deadline:
                return call
            try:
                async with asyncio.timeout_at(at):
                    await call.answered.wait()
                return call
            except TimeoutError:
                pass
            failed = signaling.server
            decision = self._servers.no_trying(failed, self._config.signaling_host, loop.time())
            _LOGGER.debug(
                "%s: RTC CALL got no 100 (%d in a row): %s, %d of %d servers failed",
                self._log_name,
                self._servers.rounds,
                decision.value,
                self._servers.failed,
                len(self._servers),
            )
            if decision is not Decision.NONE:
                with contextlib.suppress(SignalingError, OSError):
                    signaling.hangup(call)
                try:
                    async with asyncio.timeout_at(deadline):
                        await self._move(attempt, decision)
                        call = attempt.call = await self._place(signaling, info)
                except TimeoutError as exc:
                    raise DeviceTimeoutError("the RTC data CALL got no answer in time") from exc
            sent = loop.time()

    @staticmethod
    async def _place(signaling: SignalingClient, info: SdpInfo) -> Call:
        return await signaling.call(CallKind.PRIV1, channel=DATA_CALL_CHANNEL, sdp_info=info)

    async def _move(self, attempt: _Attempt, decision: Decision) -> None:
        """Log in where ``decision`` leads: DISCOVER's answer or the pool's next server."""
        signaling = attempt.signaling
        if decision is Decision.REDISCOVER:
            self._step(attempt, ConnectStep.DISCOVER)
            await signaling.discover()
            self._add_servers(signaling.discovered)
            address = signaling.server
        else:
            address = cast("str", self._servers.next_server)
        self._step(attempt, ConnectStep.LOGIN)
        await signaling.switch_server(address)
        self._step(attempt, ConnectStep.CALL)

    @staticmethod
    def _spawn(attempt: _Attempt, coro: Any) -> None:
        task = asyncio.get_running_loop().create_task(coro)
        attempt.tasks.add(task)
        task.add_done_callback(attempt.tasks.discard)

    @staticmethod
    def _send_candidates(attempt: _Attempt, call: Call) -> None:
        for index, line in enumerate(attempt.candidates):
            if index not in attempt.acked:
                attempt.signaling.send_info(
                    call, {"file_candidate": f"a={line}", "file_candidate_num": index}
                )

    async def _relay(self, attempt: _Attempt, call: Call, ice: IceAgent) -> None:
        """Feed the device's candidates to ICE (acknowledging each), re-send the client's
        own until acknowledged, and report a hang-up as a loss."""
        resends = 0
        while not call.ended:
            pending = len(attempt.acked) < len(attempt.candidates)  # acked: own numbers only
            wait = (
                candidate_resend_delay(resends + 1)
                if pending and resends < CANDIDATE_RESENDS
                else None
            )
            try:
                async with asyncio.timeout(wait):
                    event = await call.events.get()
            except TimeoutError:
                resends += 1
                with contextlib.suppress(SignalingError, OSError):
                    self._send_candidates(attempt, call)
                continue
            if event.kind is CallEventKind.INFO:
                self._device_info(attempt, call, ice, event.payload)
        # A hang-up or an error code ends the call (``call.ended``).
        attempt.lose(SignalingError("the station ended the RTC data call"))

    def _device_info(
        self, attempt: _Attempt, call: Call, ice: IceAgent, payload: Mapping[str, Any]
    ) -> None:
        ack = payload.get("file_candidate_ack")
        if isinstance(ack, int) and not isinstance(ack, bool):
            if 0 <= ack < len(attempt.candidates):
                attempt.acked.add(ack)
            return
        line = payload.get("file_candidate")
        number = payload.get("file_candidate_num")
        if not isinstance(line, str) or not line:
            return
        if isinstance(number, int) and not isinstance(number, bool):
            with contextlib.suppress(SignalingError, OSError):
                attempt.signaling.send_info(call, {"file_candidate_ack": number})
            if number in attempt.seen or len(attempt.seen) >= MAX_DEVICE_CANDIDATES:
                return
            attempt.seen.add(number)
        attempt.remote_types[candidate_type(line)] += 1
        try:
            ice.add_remote_candidate(line)
        except ProtocolError as exc:
            _LOGGER.debug("%s: RTC candidate ignored: %s", self._log_name, exc)

    @staticmethod
    async def _watch(attempt: _Attempt, channel: KcpDataChannel) -> None:
        failure = await channel.wait_closed()
        attempt.lose(
            failure
            if isinstance(failure, Exception)
            else CommunicationError("RTC data channel closed")
        )

    async def _close_attempt(self, attempt: _Attempt) -> None:
        """Close one connection whole; a cancel waits for it to finish, then re-raises."""
        await _finish(asyncio.get_running_loop().create_task(self._close_parts(attempt)))

    async def _close_parts(self, attempt: _Attempt) -> None:
        if not attempt.counted:
            attempt.counted = True
            _count_codes(self._codes, attempt.call)
        tasks = list(attempt.tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.wait(tasks)
        try:
            if attempt.channel is not None:
                await attempt.channel.close()  # closes the ICE connection too
            elif attempt.ice is not None:
                await attempt.ice.close()
        except Exception as exc:  # a failing close must not keep the sockets open
            _LOGGER.debug("%s: RTC ICE close failed: %s", self._log_name, exc)
        await attempt.signaling.close()  # hangs up the call


def _note_answer(servers: ServerPool, call: Call, now: float) -> None:
    """Tell ``servers`` how ``call`` was answered: its server's 100 shows the server alive
    and restarts the no-reply wait; the device's 200 alone only restarts the wait."""
    if ResponseCode.TRYING in call.codes:
        servers.trying(now)
    elif ResponseCode.OK in call.codes:
        servers.answered()


def _accepted(call: Call) -> bool:
    """Whether an answer to ``call`` accepted it: the server's 100 or the device's 200."""
    return any(code in (ResponseCode.TRYING, ResponseCode.OK) for code in call.codes)


def _count_codes(codes: Counter[str], call: Call | None) -> None:
    """Add ``call``'s answer codes to ``codes``; past :data:`MAX_ANSWER_CODES` distinct
    codes, a new one counts as ``other``."""
    for code in call.codes if call is not None else ():
        key = str(code)
        codes[key if key in codes or len(codes) < MAX_ANSWER_CODES else "other"] += 1
