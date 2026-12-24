"""The CALL step every private call takes over one station's signaling servers.

:class:`CallFailover` holds a station's :class:`~.servers.ServerPool` and places a CALL of
any kind (the data call of :class:`~.session.RtcSession`, the live call of
:class:`~.live_call.RtcLiveOpener`), after signing a new client in
(:meth:`CallFailover.sign_in`): while the call's server sends no 100 it acts as the
pool decides (keep waiting, or end the CALL and place it anew on another server or
after DISCOVER again), and it notes how the call was answered. After a CALL refused with
480 it logs the client in again at the eufy app's pace (:meth:`CallFailover.relogin`). The
eufy app takes these steps for the data and the media call kinds alike (declared, eufy
app). See ``docs/protocol/rtc-signaling.md`` § Server failover and § Session.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable, Mapping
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

    ``host`` is the station's signaling host, which DISCOVER goes to.
    """

    def __init__(self, host: str, *, log_name: str) -> None:
        self.servers = ServerPool()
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
        the server DISCOVER names. ``on_step`` receives each step. Raises what
        :meth:`~.client.SignalingClient.discover` and
        :meth:`~.client.SignalingClient.login` raise."""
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
        """Place the CALL. While its server sends no 100, act as :attr:`servers` decides.
        Return the call once one is answered or the next decision would fall after
        ``deadline`` (the loop's clock); raises :class:`~..exceptions.DeviceTimeoutError`
        when moving on outlasts it, and what the switch's login raises. ``on_call``
        receives every CALL placed, ``on_step`` the steps of a move."""
        loop = asyncio.get_running_loop()

        async def place() -> Call:
            placed = await signaling.call(kind, channel=channel, sdp_info=sdp_info)
            if on_call is not None:
                on_call(placed)
            return placed

        call = await place()
        sent = loop.time()
        while True:
            at = self.servers.decide_at(sent)
            if at >= deadline:
                return call
            try:
                async with asyncio.timeout_at(at):
                    await call.answered.wait()
                return call
            except TimeoutError:
                pass
            self.add_discovered(signaling)  # a DISCOVER the server asked for since
            failed = signaling.server
            decision = self.servers.no_trying(failed, self._host, loop.time())
            _LOGGER.debug(
                "%s: RTC CALL got no 100 (%d in a row): %s, %d of %d servers failed",
                self._log_name,
                self.servers.rounds,
                decision.value,
                self.servers.failed,
                len(self.servers),
            )
            if decision is not Decision.NONE:
                with contextlib.suppress(SignalingError, OSError):
                    signaling.hangup(call)
                try:
                    async with asyncio.timeout_at(deadline):
                        await self._move(signaling, decision, on_step)
                        call = await place()
                except TimeoutError as exc:
                    raise DeviceTimeoutError(
                        f"the RTC CALL (kind {int(kind)}) got no answer in time"
                    ) from exc
            sent = loop.time()

    async def _move(
        self,
        signaling: FailoverSignaling,
        decision: Decision,
        on_step: Callable[[ConnectStep], None],
    ) -> None:
        """Log in where ``decision`` leads: DISCOVER's answer or the pool's next server."""
        if decision is Decision.REDISCOVER:
            address = await self._discover(signaling, on_step)
        else:
            address = cast("str", self.servers.next_server)
        on_step(ConnectStep.LOGIN)
        await signaling.switch_server(address)
        on_step(ConnectStep.CALL)

    async def answer(self, call: Call, deadline: float) -> Mapping[str, Any]:
        """The device's answer to ``call`` (:meth:`~.client.Call.wait_answer`, waited
        until ``deadline`` on the loop's clock); how it was answered is noted and logged at
        DEBUG either way."""
        loop = asyncio.get_running_loop()
        try:
            return await call.wait_answer(max(0.0, deadline - loop.time()))
        finally:
            note_answer(self.servers, call, loop.time())
            _LOGGER.debug(
                "%s: RTC CALL (kind %d) answered: %s",
                self._log_name,
                call.kind,
                ", ".join(f"{code} after {ms} ms" for code, ms in call.answers) or "nothing",
            )

    async def relogin[S: FailoverSignaling](
        self,
        signaling: S,
        renew: Callable[[], Awaitable[S]],
        *,
        resets: int | None = None,
        on_failed: Callable[[Exception], None] | None = None,
    ) -> S:
        """Log in again after a CALL refused with 480, before the next CALL: on the same
        server and socket at once, unless the station's last re-login began less than
        :data:`RELOGIN_INTERVAL` ago. A skipped or failed re-login is followed, at
        :data:`RELOGIN_WAIT` after it, by a reset: ``renew`` closes the client and returns a
        new one on a new socket, which logs in to the same server; a failed reset is
        repeated at the same pace, at most ``resets`` times (1 or more; None: until one
        logs in). Each failed login is handed to ``on_failed`` (without it, logged at
        DEBUG), except the last allowed reset's, which is raised
        (:class:`~..exceptions.DeviceTimeoutError`, :class:`~..exceptions.SignalingError`,
        :class:`~..exceptions.ProtocolError` or :class:`OSError`). Returns the client that
        logged in; raises what ``renew`` raises."""
        loop = asyncio.get_running_loop()
        began = loop.time()
        address = signaling.server
        if relogin_due(self._relogin_at, began):
            self._relogin_at = began
            if (failure := await self._login_again(signaling, address)) is None:
                return signaling
            self._failed(failure, on_failed)
        done = 0
        while True:
            await asyncio.sleep(max(0.0, began + RELOGIN_WAIT - loop.time()))
            signaling = await renew()
            began = self._relogin_at = loop.time()
            if (failure := await self._login_again(signaling, address)) is None:
                return signaling
            done += 1
            if resets is not None and done >= resets:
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
            return DeviceTimeoutError(
                f"RTC re-login after a 480 got no answer within {RELOGIN_WAIT:g} s"
            )
        except OSError as exc:
            return exc
        return None

    def _failed(self, exc: Exception, on_failed: Callable[[Exception], None] | None) -> None:
        if on_failed is not None:
            on_failed(exc)
        else:
            _LOGGER.debug("%s: RTC re-login after a 480 failed: %r", self._log_name, exc)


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
    "note_answer",
    "relogin_due",
]
