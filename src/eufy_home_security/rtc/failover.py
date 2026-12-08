"""The CALL step every private call takes over one station's signaling servers.

:class:`CallFailover` holds a station's :class:`~.servers.ServerPool` and places a CALL of
any kind (the data call of :class:`~.session.RtcSession`, the live call of
:class:`~.live_call.RtcLiveOpener`): while the call's server sends no 100 it acts as the
pool decides (keep waiting, or hang the CALL up and place it anew on another server or
after DISCOVER again), and it notes how the call was answered. The eufy app takes this
step for the data and the media call kinds alike (declared, eufy app). See
``docs/protocol/rtc-signaling.md`` § Server failover.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable, Mapping
from enum import StrEnum
from typing import Any, Protocol, cast

from ..exceptions import DeviceTimeoutError, SignalingError
from .client import Call
from .codec import CallKind, ResponseCode
from .config import QuickLogin, ServerInfo
from .sdp import SdpInfo
from .servers import Decision, ServerPool

_LOGGER = logging.getLogger(__name__)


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

    async def switch_server(self, address: str) -> QuickLogin: ...


class CallFailover:
    """One station's signaling servers and the CALL step over them (see module).

    ``host`` is the station's signaling host, which DISCOVER goes to.
    """

    def __init__(self, host: str, *, log_name: str) -> None:
        self.servers = ServerPool()
        self._host = host
        self._log_name = log_name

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

    async def call(
        self,
        signaling: FailoverSignaling,
        kind: CallKind,
        *,
        channel: int,
        sdp_info: SdpInfo,
        deadline: float,
        on_call: Callable[[Call], None] | None = None,
        on_step: Callable[[ConnectStep], None] | None = None,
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
        on_step: Callable[[ConnectStep], None] | None,
    ) -> None:
        """Log in where ``decision`` leads: DISCOVER's answer or the pool's next server."""

        def step(value: ConnectStep) -> None:
            if on_step is not None:
                on_step(value)

        if decision is Decision.REDISCOVER:
            step(ConnectStep.DISCOVER)
            await signaling.discover()
            self.add_discovered(signaling)
            address = signaling.server
        else:
            address = cast("str", self.servers.next_server)
        step(ConnectStep.LOGIN)
        await signaling.switch_server(address)
        step(ConnectStep.CALL)

    async def answer(self, call: Call, deadline: float) -> Mapping[str, Any]:
        """The device's answer to ``call`` (:meth:`~.client.Call.wait_answer`, waited
        until ``deadline`` on the loop's clock); how it was answered is noted either way."""
        loop = asyncio.get_running_loop()
        try:
            return await call.wait_answer(max(0.0, deadline - loop.time()))
        finally:
            note_answer(self.servers, call, loop.time())


def note_answer(servers: ServerPool, call: Call, now: float) -> None:
    """Tell ``servers`` how ``call`` was answered: its server's 100 shows the server alive
    and restarts the no-reply wait; the device's 200 alone only restarts the wait."""
    if ResponseCode.TRYING in call.codes:
        servers.trying(now)
    elif ResponseCode.OK in call.codes:
        servers.answered()


__all__ = ["CallFailover", "ConnectStep", "FailoverSignaling", "note_answer"]
