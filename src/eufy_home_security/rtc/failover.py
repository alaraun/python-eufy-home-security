"""The CALL step every private call takes over one station's signaling servers.

:class:`CallFailover` holds a station's :class:`~.servers.ServerPool` and places a CALL of
any kind (the data call of :class:`~.session.RtcSession`, the live call of
:class:`~.live_call.RtcLiveOpener`), after signing a new client in
(:meth:`CallFailover.sign_in`): while the call's server sends no 100 it acts as the
pool decides (keep waiting, or end the CALL and place it anew on another server or
after DISCOVER again); a CALL the device has not answered within
:attr:`~.servers.ServerPool.call_window` it ends and places anew on the same login; and it
notes how the call was answered. After a CALL refused with
480 it logs the client in again at the eufy app's pace (:meth:`CallFailover.relogin`). The
eufy app takes these steps for the data and the media call kinds alike (declared, eufy
app). See ``docs/protocol/rtc-signaling.md`` § Server failover and § Session.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable, Mapping, Sequence
from enum import StrEnum
from typing import Any, Final, Protocol, cast

from ..exceptions import DeviceTimeoutError, ProtocolError, SignalingError
from .client import Call
from .codec import CallKind, ResponseCode
from .config import ServerInfo
from .sdp import SdpInfo
from .servers import Decision, ServerPool

_LOGGER = logging.getLogger(__name__)

#: The least time between two re-logins of a station's signaling after a 480 (the eufy
#: app skips a re-login that begins within 8 whole seconds of the last).
RELOGIN_INTERVAL: Final = 9.0
#: How long a re-login may take before the client is reset (a new socket, a login again).
RELOGIN_WAIT: Final = 9.0


class ConnectStep(StrEnum):
    """A step of one connect, as :class:`~.session.RtcSession` reports it to ``on_step``."""

    DISCOVER = "discover"
    LOGIN = "login"
    CALL = "call"
    ANSWER = "answer"
    """The device's CALL 200 arrived (reported before it is read)."""
    ICE = "ice"
    DATA_CHANNEL = "data_channel"
    """ICE is up; the KCP data channel starts."""


class FailoverSignaling(Protocol):
    """What the CALL step needs of a signaling client (:class:`~.client.SignalingClient`)."""

    discovered: tuple[str, ...]

    @property
    def server(self) -> str: ...

    async def call(
        self, kind: CallKind, *, channel: int = 0, sdp_info: SdpInfo | None = None
    ) -> Call: ...

    def hangup(self, call: Call) -> None: ...

    async def discover(self) -> str: ...

    async def switch_server(self, address: str) -> None: ...


def _no_step(_step: ConnectStep) -> None:
    return None


class CallFailover:
    """One station's signaling servers and the CALL step over them (see module).

    ``host`` is the station's signaling host, which DISCOVER goes to; ``user_waits`` says
    whether a user action waits for every CALL placed here (a shorter window).
    """

    def __init__(self, host: str, *, log_name: str, user_waits: bool = False) -> None:
        self.servers = ServerPool(user_waits=user_waits)
        self._host = host
        self._log_name = log_name
        self._relogin_at: float | None = None
        """When the last re-login after a 480 began (the loop's clock)."""

    @property
    def log_name(self) -> str:
        """The station's name in log lines."""
        return self._log_name

    def add_discovered(self, signaling: FailoverSignaling) -> None:
        """Keep the servers the client's last DISCOVER answer named."""
        for address in signaling.discovered:
            self.servers.add(address)

    def server_used(self, record: ServerInfo) -> None:
        """A login's server record (``on_server_info``): a successful login shows its
        server alive."""
        if not record.last_fail_timestamp:
            now = asyncio.get_running_loop().time()
            self.servers.logged_in(record.ip, now, record.avg_rtt)

    async def sign_in(
        self,
        signaling: FailoverSignaling,
        on_step: Callable[[ConnectStep], None] = _no_step,
    ) -> None:
        """Log a new client in: at the server of the station's last login, as the eufy app
        starts at its saved one, else (none, too old, or the last sign-in there failed) at
        the server DISCOVER names. After a server was left
        (:attr:`~.servers.ServerPool.searching`): at a known server or after DISCOVER, as a
        server switch does, in turn (:meth:`~.servers.ServerPool.next_try`), each login
        bounded by :data:`RELOGIN_WAIT`, until a CALL is taken
        (:meth:`~.servers.ServerPool.found`). ``on_step`` receives each step. Raises what
        :meth:`~.client.SignalingClient.discover` and
        :meth:`~.client.SignalingClient.login` raise."""
        if self.servers.searching:
            to = self.servers.next_try(asyncio.get_running_loop().time())
            if to is None:
                to = await self._rediscover(signaling, on_step)
            on_step(ConnectStep.LOGIN)
            if (failure := await self._login_again(signaling, to)) is not None:
                self.servers.mark_failed(to, asyncio.get_running_loop().time())
                raise failure
            return
        address = self.servers.take_last_login(asyncio.get_running_loop().time())
        if address is None:
            address = await self._discover(signaling, on_step)
        on_step(ConnectStep.LOGIN)
        await signaling.switch_server(address)

    async def _discover(
        self, signaling: FailoverSignaling, on_step: Callable[[ConnectStep], None]
    ) -> str:
        """The server DISCOVER names; every server it names is kept."""
        on_step(ConnectStep.DISCOVER)
        await signaling.discover()
        self.add_discovered(signaling)
        return signaling.server

    async def _rediscover(
        self, signaling: FailoverSignaling, on_step: Callable[[ConnectStep], None]
    ) -> str:
        """The server to go on at after DISCOVER: the one it names; when the answer holds a
        server not known yet, the best of the pool, as the eufy app does."""
        known = len(self.servers)
        address = await self._discover(signaling, on_step)
        if len(self.servers) > known:
            address = self.servers.choose(asyncio.get_running_loop().time()) or address
        return address

    async def call(
        self,
        signaling: FailoverSignaling,
        kind: CallKind,
        *,
        channel: int,
        sdp_info: SdpInfo,
        deadline: float,
        on_call: Callable[[Call], None] | None = None,
        on_step: Callable[[ConnectStep], None] = _no_step,
    ) -> Call:
        """Place the CALL until one is settled (the device's answer, a refusal, a hang-up).
        While its server sends no 100, act as :attr:`servers` decides; a CALL not settled
        within :attr:`~.servers.ServerPool.call_window` ends and a new one is placed on the
        same login and server. Returns the settled call, or the one still open at
        ``deadline`` (the loop's clock); raises :class:`~..exceptions.DeviceTimeoutError`
        when a move or a new CALL outlasts it, and what the switch's login raises.
        ``on_call`` receives every CALL placed, ``on_step`` the steps after the first
        CALL."""
        loop = asyncio.get_running_loop()

        async def place() -> Call:
            placed = await signaling.call(kind, channel=channel, sdp_info=sdp_info)
            if on_call is not None:
                on_call(placed)
            return placed

        call = await place()
        sent = asked = loop.time()
        while True:
            given_up = sent + self.servers.call_window
            decided = self.servers.decide_at(asked)
            at = min(decided, given_up)
            if await _set_by(call.answered, min(at, deadline)):
                note_answer(self.servers, call, loop.time())
                at = given_up
                await _set_by(call.settled, min(at, deadline))
            if call.settled.is_set() or at >= deadline:
                return call
            decision = None
            if at == decided and not call.answered.is_set():
                decision = self._no_trying(signaling, loop.time())
                asked = loop.time()
                if decision is Decision.NONE:
                    continue
            else:
                _LOGGER.debug(
                    "%s: RTC CALL (kind %d) got no answer from the device within %g s (%s), "
                    "placing a new one",
                    self._log_name,
                    kind,
                    self.servers.call_window,
                    _answers_text(call),
                )
            with contextlib.suppress(SignalingError, OSError):
                signaling.hangup(call)
            try:
                async with asyncio.timeout_at(deadline):
                    if decision is not None:
                        await self._move(signaling, decision, on_step)
                    on_step(ConnectStep.CALL)
                    call = await place()
            except TimeoutError as exc:
                raise DeviceTimeoutError(
                    f"the RTC CALL (kind {int(kind)}) got no answer in time"
                ) from exc
            sent = asked = loop.time()

    def _no_trying(self, signaling: FailoverSignaling, now: float) -> Decision:
        """The decision for a CALL whose server sent no 100 in time."""
        self.add_discovered(signaling)  # a DISCOVER the server asked for since
        decision = self.servers.no_trying(signaling.server, self._host, now)
        _LOGGER.debug(
            "%s: RTC CALL got no 100 (%d in a row): %s, %d of %d servers failed",
            self._log_name,
            self.servers.rounds,
            decision.value,
            self.servers.failed,
            len(self.servers),
        )
        return decision

    async def _move(
        self,
        signaling: FailoverSignaling,
        decision: Decision,
        on_step: Callable[[ConnectStep], None],
    ) -> None:
        """Log in where ``decision`` leads: the pool's next server, or DISCOVER's answer."""
        if decision is Decision.REDISCOVER:
            address = await self._rediscover(signaling, on_step)
        else:
            address = cast("str", self.servers.next_server)
        on_step(ConnectStep.LOGIN)
        await signaling.switch_server(address)

    async def answer(self, call: Call, deadline: float) -> Mapping[str, Any]:
        """The device's answer to ``call`` (:meth:`~.client.Call.wait_answer`, waited
        until ``deadline`` on the loop's clock); how it was answered is logged at DEBUG
        either way."""
        loop = asyncio.get_running_loop()
        try:
            return await call.wait_answer(max(0.0, deadline - loop.time()))
        finally:
            _LOGGER.debug(
                "%s: RTC CALL (kind %d) answered: %s",
                self._log_name,
                call.kind,
                _answers_text(call),
            )

    async def relogin[S: FailoverSignaling](
        self,
        signaling: S,
        renew: Callable[[], Awaitable[S]],
        *,
        failures: int = 1,
        on_failed: Callable[[Exception], None] | None = None,
    ) -> S:
        """Log in again after a CALL refused with 480, before the next CALL: on the same
        server and socket at once, unless the station's last re-login began less than
        :data:`RELOGIN_INTERVAL` ago. A skipped or failed re-login is followed, at
        :data:`RELOGIN_WAIT` after it, by a reset: ``renew`` closes the client and returns a
        new one on a new socket, which logs in to the same server. A reset is repeated at
        the same pace until ``failures`` tries in a row have failed, the re-login's among
        them; a socket that does not open is one. That is the library's bound: the eufy app
        repeats the reset for as long as it is in use, and starts anew when it is opened
        again; a session of the library never does. The last failure is raised, what
        ``renew`` raised or :class:`~..exceptions.DeviceTimeoutError`,
        :class:`~..exceptions.SignalingError`, :class:`~..exceptions.ProtocolError` or
        :class:`OSError`; those before it are handed to ``on_failed`` (without it, logged at
        DEBUG). Returns the client that logged in."""
        loop = asyncio.get_running_loop()
        began = loop.time()
        address = signaling.server
        failed = 0
        if relogin_due(self._relogin_at, began):
            self._relogin_at = began
            if (failure := await self._login_again(signaling, address)) is None:
                return signaling
            self._failed(failure, on_failed)
            failed = 1
        while True:
            await asyncio.sleep(max(0.0, began + RELOGIN_WAIT - loop.time()))
            began = loop.time()
            try:
                signaling = await renew()
            except Exception as exc:  # the new socket: a typed library or an OS error
                failure = exc
            else:
                began = self._relogin_at = loop.time()
                if (failure := await self._login_again(signaling, address)) is None:
                    return signaling
            failed += 1
            if failed >= failures:
                raise failure
            self._failed(failure, on_failed)

    async def _login_again(self, signaling: FailoverSignaling, address: str) -> Exception | None:
        """One login at ``address``, bounded by :data:`RELOGIN_WAIT`; its failure, or
        None when it succeeded."""
        try:
            async with asyncio.timeout(RELOGIN_WAIT):
                await signaling.switch_server(address)
        except (DeviceTimeoutError, SignalingError, ProtocolError) as exc:
            return exc
        except TimeoutError:  # the wait above, before the OSError it is a subclass of
            return DeviceTimeoutError(f"RTC login got no answer within {RELOGIN_WAIT:g} s")
        except OSError as exc:
            return exc
        return None

    def _failed(self, exc: Exception, on_failed: Callable[[Exception], None] | None) -> None:
        if on_failed is not None:
            on_failed(exc)
        else:
            _LOGGER.debug("%s: RTC re-login after a 480 failed: %r", self._log_name, exc)


async def _set_by(event: asyncio.Event, at: float) -> bool:
    """Whether ``event`` is set, waiting for it until ``at`` (the loop's clock)."""
    with contextlib.suppress(TimeoutError):
        async with asyncio.timeout_at(at):
            await event.wait()
    return event.is_set()


def notable_answers(answers: Sequence[tuple[int, int]], bound: int) -> tuple[tuple[int, int], ...]:
    """At most ``bound`` of a CALL's ``answers`` (:attr:`~.client.Call.answers`), in order:
    the first of each code before any other, and no 100 but the first (each copy of the CALL
    draws one)."""
    first: dict[int, int] = {}
    for index, (code, _) in enumerate(answers):
        first.setdefault(code, index)
    repeats = (
        index
        for index, (code, _) in enumerate(answers)
        if code != ResponseCode.TRYING and first[code] != index
    )
    return tuple(answers[index] for index in sorted([*first.values(), *repeats][:bound]))


def _answers_text(call: Call) -> str:
    """How ``call`` was answered, and the copies of it when some went out."""
    answers = notable_answers(call.answers, len(call.answers))
    text = ", ".join(f"{code} after {ms} ms" for code, ms in answers) or "nothing"
    return f"{text}, copies of the CALL sent: {call.copies}" if call.copies else text


def relogin_due(last: float | None, now: float) -> bool:
    """Whether a re-login may begin at ``now`` when the last began at ``last`` (None:
    never): :data:`RELOGIN_INTERVAL` or more later."""
    return last is None or now - last >= RELOGIN_INTERVAL


def note_answer(servers: ServerPool, call: Call, now: float) -> None:
    """Tell ``servers`` how ``call`` was answered: its server's 100 shows the server alive
    and restarts the no-reply wait; the device's 200 alone only restarts the wait."""
    if ResponseCode.TRYING in call.codes:
        servers.trying(now)
    elif ResponseCode.OK in call.codes:
        servers.answered()


__all__ = [
    "RELOGIN_INTERVAL",
    "RELOGIN_WAIT",
    "CallFailover",
    "ConnectStep",
    "FailoverSignaling",
    "notable_answers",
    "note_answer",
    "relogin_due",
]
