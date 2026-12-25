"""ICE for the WebRTC data channel, over :mod:`aioice` (the ``rtc`` extra).

:class:`IceTransport` runs one ICE connection with the local credentials the client put
in its CALL's ``sdp_info`` and the remote credentials of the device's answer. The device
is the controlling side, so the client is the controlled one; one component, UDP only,
IPv4 only (the signaling path is IPv4), the TURN relay of the CALL when there is one.
Remote candidates may arrive before :meth:`IceTransport.gather`; they are kept and handed
over then. A device sends a handful of candidates; at most :data:`MAX_REMOTE_CANDIDATES`
are taken per connection.

A caller that takes the relay candidate by itself (:meth:`IceTransport.on_relay_candidate`)
gets it only when no direct path answers (:data:`RELAY_HOLD`, :data:`RELAY_LAST`): the
library's own choice, where the eufy app always offers its relay. The transport then runs two
aioice connections with the same credentials, one for the host candidates and one for the
relay's, whose checks start with the hand-over; the first one the device nominates a pair of
is the link, the other is closed.

:meth:`IceTransport.close` closes the aioice connections, which stops their connectivity
checks; a cancelled or timed-out connect leaves them to that close (the session always
closes an attempt). aioice fails ICE only after the end of the remote candidates, which
the device does not signal, so a failed ICE ends at the session's ``ICE_TIMEOUT`` as a
:class:`~.exceptions.DeviceTimeoutError`. aioice cannot break off a TURN allocation: after a
cancel or a close while candidates are gathered it runs on in the background, at most
:data:`AIOICE_GATHER_TIMEOUT`, and an allocation made by then is deleted once the transport
is closed.

:mod:`aioice` is imported on first use; without the extra the constructor raises
:class:`~.exceptions.MissingDependencyError`. See ``docs/protocol/rtc-signaling.md``
§ Session.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, Final, Protocol, runtime_checkable

from .._logging import LogThrottle
from ..exceptions import (
    CommunicationError,
    EufySecurityError,
    MissingDependencyError,
    ProtocolError,
)
from ._tasks import cancel_and_reap, log_failure
from .media import CANDIDATE_PREFIX, TurnServer, candidate_body

if TYPE_CHECKING:
    from aioice import Candidate, Connection

_LOGGER = logging.getLogger(__name__)

#: Remote candidates taken per connection; more are dropped.
MAX_REMOTE_CANDIDATES: Final = 16

#: aioice's own bound on gathering STUN and TURN candidates, in seconds.
AIOICE_GATHER_TIMEOUT: Final = 5.0

#: How long a held relay candidate waits for a direct path, in seconds from the begin of the
#: client's checks. A direct pair that has answered one of them by then keeps it back further,
#: until :data:`RELAY_LAST`.
RELAY_HOLD: Final = 1.0
RELAY_LAST: Final = 8.0

#: How often a connected :class:`IceTransport` reads aioice's counts, in seconds: aioice
#: does not say when an answer came.
COUNT_INTERVAL: Final = 1.0

_CHECKS: Final = "RTC ICE checks"

_CANDIDATE_TYPE: Final = re.compile(r"\btyp\s+([A-Za-z]+)")
#: The candidate types :func:`candidate_type` names; any other reads ``other``.
CANDIDATE_TYPES: Final = frozenset({"host", "srflx", "prflx", "relay"})


def candidate_type(line: str) -> str:
    """The ICE type an ICE candidate line names (one of :data:`CANDIDATE_TYPES`, lower
    case); ``other`` for any other text or none, so the peer's own words never pass."""
    found = _CANDIDATE_TYPE.search(line)
    return _type_word(found.group(1)) if found else "other"


def _type_word(kind: str) -> str:
    """``kind`` as one of :data:`CANDIDATE_TYPES`, else ``other``."""
    word = kind.lower()
    return word if word in CANDIDATE_TYPES else "other"


def _type_words(pair: object) -> tuple[str, str] | None:
    """An agent's ``pair`` (local, remote) as :func:`_type_word` says them; None for anything
    that is no pair."""
    if isinstance(pair, tuple) and len(pair) == len(("local", "remote")):
        return _type_word(str(pair[0])), _type_word(str(pair[1]))
    return None


@dataclass(frozen=True, slots=True, kw_only=True)
class IceLinkCounts:
    """What an ICE connection counted since it connected; holds no address."""

    checks_sent: int = 0
    """The client's consent checks: one every 4 to 6 s, sent once."""
    checks_answered: int = 0
    """Those the peer answered in time (aioice waits 0.5 s; a refusal is no answer)."""
    answered_at: float | None = None
    """When the last answer was seen (``time.monotonic``), at most :data:`COUNT_INTERVAL`
    late; None before one."""
    packets: int = 0
    """Datagrams received, ICE's own packets left out."""
    packet_at: float | None = None
    """When the last of them was received; None before one."""
    pair: tuple[str, str] | None = None
    """The candidate types of the selected pair, local first."""
    own_address: bool | None = None
    """Whether the pair's remote address and port are one of the client's own candidates."""
    consent_lost: bool = False
    """Whether the connection ended because the consent checks went unanswered."""


def link_counts_of(agent: object) -> IceLinkCounts | None:
    """``agent``'s :class:`IceLinkCounts` when it keeps them
    (:meth:`IceTransport.link_counts`); None otherwise, also when it fails to."""
    read = getattr(agent, "link_counts", None)
    if not callable(read):
        return None
    try:
        counts = read()
    except Exception as exc:  # an injected agent's: diagnostics end no link
        _LOGGER.debug("RTC ICE counts not read: %s", type(exc).__name__)
        return None
    if not isinstance(counts, IceLinkCounts):
        return None
    return counts if counts.pair is None else replace(counts, pair=_type_words(counts.pair))


def selected_pair_of(agent: object) -> tuple[str, str] | None:
    """The candidate types of ``agent``'s selected pair, local first, when the agent
    reports one (:meth:`IceTransport.selected_pair`); None otherwise."""
    selected = getattr(agent, "selected_pair", None)
    if not callable(selected):
        return None
    return _type_words(selected())


def hold_relay(agent: object, take: Callable[[list[str]], None]) -> None:
    """Have ``agent`` hold its relay candidate back and hand it to ``take`` when no direct path
    answers, when it can (:meth:`IceTransport.on_relay_candidate`); any other agent's gather
    returns every candidate."""
    register = getattr(agent, "on_relay_candidate", None)
    if callable(register):
        register(take)


def require_aioice() -> Any:
    """The ``aioice`` module; :class:`~.exceptions.MissingDependencyError` without the
    ``rtc`` extra."""
    try:
        import aioice  # noqa: PLC0415 - optional dependency
    except ImportError as err:
        raise MissingDependencyError("the WebRTC transport", extra="rtc") from err
    return aioice


@runtime_checkable
class IceAgent(Protocol):
    """What the session needs of an ICE connection (:class:`IceTransport`, or a fake)."""

    async def gather(
        self, *, local_ufrag: str, local_pwd: str, turn: TurnServer | None
    ) -> list[str]:
        """Gather local candidates; returns their ``candidate:`` lines. An agent may leave
        its relay's out and offer it later (the optional ``on_relay_candidate``,
        :func:`hold_relay`)."""
        ...

    def add_remote_candidate(self, candidate: str) -> None: ...

    async def connect(self, *, remote_ufrag: str, remote_pwd: str) -> None: ...

    async def recv(self) -> bytes: ...

    async def send(self, data: bytes) -> None: ...

    async def close(self) -> None: ...


class _LinkCounter:
    """Keeps the :class:`IceLinkCounts` of a connected aioice ``connection`` from its public
    statistics, read every :data:`COUNT_INTERVAL` until :meth:`stop` or until aioice closed
    the connection itself."""

    def __init__(self, connection: Connection, also_own: frozenset[tuple[str, int]]) -> None:
        self._connection = connection
        self._also_own = also_own
        """The client's candidate addresses that are not the connection's."""
        self.counts: IceLinkCounts | None = IceLinkCounts()
        self._answers_before: dict[tuple[Candidate, Candidate], int] = {}
        """Per pair the answers to its checks before its first consent check: aioice counts
        both kinds as one."""
        self._packets = 0
        """Counted in :meth:`received`: aioice leaves out those that arrive on another pair
        than the selected one, which it hands over all the same."""
        self._packet_at: float | None = None
        self._done = False
        self._timer: asyncio.TimerHandle | None = None
        self._tick()

    def _tick(self) -> None:
        self.read()
        if not self._done:
            self._timer = asyncio.get_running_loop().call_later(COUNT_INTERVAL, self._tick)

    def read(self) -> None:
        """Bring :attr:`counts` up to date; None for good once the statistics fail."""
        if self._done:
            return
        try:
            self.counts = self._count(self.counts or IceLinkCounts())
            self._done = self.counts.consent_lost
        except Exception as exc:  # diagnostics end no link
            _LOGGER.debug("RTC ICE statistics not read: %s", type(exc).__name__)
            self.counts, self._done = None, True

    def received(self) -> None:
        """Count one datagram."""
        self._packets += 1
        self._packet_at = time.monotonic()

    def stop(self) -> None:
        """Read once more, then never again."""
        self.read()
        self._done = True
        if self._timer is not None:
            self._timer.cancel()

    def _count(self, last: IceLinkCounts) -> IceLinkCounts:
        sent = answered = 0
        pair, own_address, selected = last.pair, last.own_address, False
        for stats in self._connection.get_statistics():
            local, remote = stats.local_candidate, stats.remote_candidate
            if not stats.consent_requests_sent:
                self._answers_before[local, remote] = stats.responses_received
            sent += stats.consent_requests_sent
            answers = stats.responses_received - self._answers_before.get((local, remote), 0)
            # A pair first read after its first consent check has no count from before it.
            answered += min(answers, stats.consent_requests_sent)
            if stats.selected:
                selected = True
                pair = _type_word(local.type), _type_word(remote.type)
                own = {(c.host, c.port) for c in self._connection.local_candidates}
                own_address = (remote.host, remote.port) in own | self._also_own
        return IceLinkCounts(
            checks_sent=sent,
            checks_answered=answered,
            answered_at=(time.monotonic() if answered > last.checks_answered else last.answered_at),
            packets=self._packets,
            packet_at=self._packet_at,
            pair=pair,
            own_address=own_address,
            # No pair is selected once aioice closed: before stop() only its consent loop does.
            consent_lost=not selected,
        )


def _lines(connection: Connection) -> list[str]:
    return [f"{CANDIDATE_PREFIX}{c.to_sdp()}" for c in connection.local_candidates]


def _answered(connection: Connection) -> bool:
    """Whether the peer has answered a check of the client on a pair of ``connection``."""
    return any(pair.state == "succeeded" for pair in connection.get_statistics())


def _read(task: asyncio.Task[None]) -> None:
    """Read the error of a gather whose caller is gone."""
    if not task.cancelled():
        task.exception()


async def _first_up(tasks: list[asyncio.Task[None]]) -> int:
    """The index of the first of ``tasks`` to end without an error, the lowest when several
    end at once; raises the first task's error when all fail."""
    pending = set(tasks)
    while True:
        done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
        for index, task in enumerate(tasks):
            if task in done and not task.cancelled() and task.exception() is None:
                return index
        if not pending:
            tasks[0].result()


class IceTransport:
    """An :class:`IceAgent` over :mod:`aioice`."""

    def __init__(self) -> None:
        self._aioice = require_aioice()
        self._connection: Connection | None = None
        """The link's connection; until ICE connects, the one with the host candidates."""
        self._relay: Connection | None = None
        """The connection of a held relay candidate, until ICE connects."""
        self._take_relay: Callable[[list[str]], None] | None = None
        self._also_own: frozenset[tuple[str, int]] = frozenset()
        self._pending: list[Candidate] = []
        self._remote = 0
        self._tasks: set[asyncio.Task[None]] = set()
        self._checks: asyncio.Task[None] | None = None
        self._counter: _LinkCounter | None = None
        self._closed = False
        self._ends: list[asyncio.Task[None]] = []
        """The closes of aioice connections; none is ever cancelled."""
        self._closing: asyncio.Task[None] | None = None
        self._throttle = LogThrottle()

    def on_relay_candidate(self, take: Callable[[list[str]], None]) -> None:
        """Hold the relay candidate back: :meth:`gather` leaves it out, and :meth:`connect`
        calls ``take`` with its line, once, when no direct path answers in time
        (:data:`RELAY_HOLD`, :data:`RELAY_LAST`); the client's checks through the relay start
        then. ``take`` is not called when a direct path is up before that, nor without a relay
        candidate. When it cannot send the line (a library error or an :class:`OSError`), the
        checks go on: the station learns the relay's address from them."""
        self._take_relay = take

    async def gather(
        self, *, local_ufrag: str, local_pwd: str, turn: TurnServer | None
    ) -> list[str]:
        """Gather local candidates; returns their ``candidate:`` lines once the TURN server
        answered or was given up (:data:`AIOICE_GATHER_TIMEOUT`), which leaves the relay's out."""

        def connection(relay: TurnServer | None, **policy: Any) -> Connection:
            built: Connection = self._aioice.Connection(
                ice_controlling=False,
                components=1,
                turn_server=(relay.host, relay.port) if relay else None,
                turn_username=relay.username if relay else None,
                turn_password=relay.password if relay else None,
                use_ipv6=False,
                local_username=local_ufrag,
                local_password=local_pwd,
                **policy,
            )
            return built

        if turn is None or self._take_relay is None:
            self._connection = connection(turn)
        else:
            self._connection = connection(None)
            only_relay = self._aioice.TransportPolicy.RELAY
            self._relay = connection(turn, transport_policy=only_relay)
        pending, self._pending = self._pending, []
        for candidate in pending:
            for each in self._connections():
                await each.add_remote_candidate(candidate)
        loop = asyncio.get_running_loop()
        gathering = [loop.create_task(self._gather(each)) for each in self._connections()]
        for task in gathering:
            task.add_done_callback(_read)
        # The hosts' lines wait for the relay's allocation too: a HomeBase 3 that gets them
        # earlier more often takes 4 to 6 s to choose a pair.
        done, _ = await asyncio.wait(gathering, return_when=asyncio.FIRST_EXCEPTION)
        for task in done:
            task.result()
        if self._closed:
            raise CommunicationError("RTC ICE closed while it gathered candidates")
        if self._relay is not None and not self._relay.local_candidates:
            self._end(self._relay)
            self._relay = None
        return _lines(self._connection)

    async def _gather(self, connection: Connection) -> None:
        """Runs to its end whatever becomes of its caller: a cancel would leave aioice's
        TURN allocation behind. Frees what it opened after :meth:`close`."""
        try:
            await connection.gather_candidates()
        finally:
            if self._closed:
                await connection.close()

    def _connections(self) -> list[Connection]:
        return [each for each in (self._connection, self._relay) if each is not None]

    def add_remote_candidate(self, candidate: str) -> None:
        """Take one remote candidate line (``a=candidate:...`` or ``candidate:...``);
        a TCP one is ignored. Raises :class:`~.exceptions.ProtocolError` for a line that
        does not parse."""
        try:
            parsed = self._aioice.Candidate.from_sdp(candidate_body(candidate))
        except (ValueError, IndexError) as exc:
            raise ProtocolError(f"unreadable ICE candidate: {exc}") from exc
        if parsed.transport.lower() != "udp":
            return
        if self._remote >= MAX_REMOTE_CANDIDATES:
            if self._throttle.should_log("candidates"):
                _LOGGER.debug("RTC remote candidate dropped: %d taken", self._remote)
            return
        self._remote += 1
        if self._connection is None:
            self._pending.append(parsed)
            return
        for connection in self._connections():
            task = asyncio.get_running_loop().create_task(connection.add_remote_candidate(parsed))
            self._tasks.add(task)
            task.add_done_callback(self._added)

    def _added(self, task: asyncio.Task[None]) -> None:
        self._tasks.discard(task)
        if not task.cancelled() and (exc := task.exception()) is not None:
            _LOGGER.debug("RTC remote candidate not added: %s", exc)

    async def connect(self, *, remote_ufrag: str, remote_pwd: str) -> None:
        """Run the ICE checks, the relay's as :meth:`on_relay_candidate` says; raises
        :class:`~.exceptions.CommunicationError` when they fail."""
        connection = self._require()
        for each in self._connections():
            each.remote_username = remote_ufrag
            each.remote_password = remote_pwd
        checks = asyncio.get_running_loop().create_task(
            connection.connect() if self._relay is None else self._race(connection, self._relay)
        )
        self._checks = checks
        try:
            await asyncio.wait({checks})
        except asyncio.CancelledError:
            await cancel_and_reap([checks], _LOGGER, _CHECKS)
            raise
        finally:
            if self._checks is checks:
                self._checks = None
        if checks.cancelled() or self._closed:
            raise CommunicationError("RTC ICE closed while it connected")
        exc = checks.exception()
        if exc is not None:  # aioice cancelled its checks itself
            if isinstance(exc, ConnectionError):
                raise CommunicationError(f"RTC ICE did not connect: {exc}") from exc
            raise exc
        self._counter = _LinkCounter(self._require(), self._also_own)

    async def _race(self, hosts: Connection, relay: Connection) -> None:
        """Connect ``hosts``, and ``relay`` once it is released; the first up becomes the
        link's connection, the other is closed in the background."""
        loop = asyncio.get_running_loop()
        checks = [loop.create_task(hosts.connect())]
        try:
            await asyncio.wait(checks, timeout=RELAY_HOLD)
            if not checks[0].done() and _answered(hosts):
                await asyncio.wait(checks, timeout=RELAY_LAST - RELAY_HOLD)
            if not checks[0].done() or checks[0].exception() is not None:
                if self._take_relay is not None:
                    try:
                        self._take_relay(_lines(relay))
                    except (EufySecurityError, OSError) as exc:
                        _LOGGER.debug("RTC relay candidate not sent: %s", exc)
                checks.append(loop.create_task(relay.connect()))
            up = await _first_up(checks)
        except BaseException:
            await cancel_and_reap(checks, _LOGGER, _CHECKS)
            raise
        self._connection, lost = (relay, hosts) if up else (hosts, relay)
        self._relay = None
        self._also_own = frozenset((c.host, c.port) for c in lost.local_candidates)
        self._end(lost, [check for check in checks if check is not checks[up]])

    def _end(self, connection: Connection, checks: list[asyncio.Task[None]] | None = None) -> None:
        """Close ``connection`` in a task of its own, its ``checks`` first: a cancelled close
        would leave aioice's sockets or its TURN allocation behind."""

        async def end() -> None:
            await cancel_and_reap(checks or [], _LOGGER, _CHECKS)
            await connection.close()

        task = asyncio.get_running_loop().create_task(end())
        task.add_done_callback(log_failure(_LOGGER, "RTC ICE close"))
        self._ends.append(task)

    def selected_pair(self) -> tuple[str, str] | None:
        """The candidate types (``host``, ``srflx``, ``relay``, ...) of the selected pair,
        local first; None before ICE connects or when aioice does not say."""
        if self._connection is None:
            return None
        for stats in self._connection.get_statistics():
            if stats.selected:
                return stats.local_candidate.type, stats.remote_candidate.type
        return None

    def link_counts(self) -> IceLinkCounts | None:
        """What the connection counted since ICE connected, kept once it ended; None before
        that and when aioice's statistics cannot be read."""
        if self._counter is None:
            return None
        self._counter.read()
        return self._counter.counts

    async def recv(self) -> bytes:
        try:
            data = await self._require().recv()
        except ConnectionError as exc:
            raise CommunicationError("RTC ICE connection closed") from exc
        if self._counter is not None:
            self._counter.received()
        return data

    async def send(self, data: bytes) -> None:
        try:
            await self._require().send(data)
        except ConnectionError as exc:
            raise CommunicationError("RTC ICE connection closed") from exc

    async def close(self) -> None:
        """Close the connections, which stops their checks, and every socket; a running
        :meth:`connect` raises :class:`~.exceptions.CommunicationError`. A cancel of the
        caller does not reach the close, which then ends in the background."""
        self._closed = True
        if self._closing is None:
            if self._counter is not None:
                self._counter.stop()
            self._closing = asyncio.get_running_loop().create_task(self._close())
            self._closing.add_done_callback(_read)
        await asyncio.wait({self._closing})
        self._closing.result()

    async def _close(self) -> None:
        adds = list(self._tasks)  # read by _added
        for task in adds:
            task.cancel()
        if self._checks is not None:  # connect() does not read them once closed
            await cancel_and_reap([self._checks], _LOGGER, _CHECKS)
        if adds:
            await asyncio.wait(adds)
        for connection in self._connections():
            self._end(connection)
        if self._ends:
            await asyncio.wait(self._ends)
        for end in self._ends:
            end.result()

    def _require(self) -> Connection:
        if self._connection is None:
            raise CommunicationError("RTC ICE has not gathered candidates yet")
        return self._connection
