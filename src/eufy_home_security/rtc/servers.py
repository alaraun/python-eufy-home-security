"""The signaling servers one station's client can log in to, and the choice among them.

A station's DISCOVER answer names the server to log in to and up to :data:`MAX_BACKUPS`
backups (``saddrs``). :class:`ServerPool` keeps them for the life of the station's session
(a later DISCOVER adds its own), names the one a new client signs in to without a DISCOVER
(:meth:`ServerPool.take_last_login`) and decides, as the eufy app does, what to do when a
data CALL gets no answer from its server (no 100):

- The server is marked failed, also when it is the only one. The next one is chosen from
  the others: a server that has not failed within :data:`FAIL_WINDOW` comes before one
  that has; among the first, the higher score wins (the earlier-added one on a tie); among
  recent failures, the one that failed longest ago. The score is the time since the last
  failure (one point per :data:`FAIL_AGE_STEP`, at most :data:`FAIL_AGE_MAX`) plus a
  quarter of the login round-trip score (:func:`rtt_score`).
- The wait for the 100 grows with the CALLs that went unanswered in a row
  (:data:`NOREPLY_WAITS`), at most :attr:`ServerPool.call_window`; a 100 or the device's
  answer resets it.
- Nothing switches while the server proved alive (a login or a 100 within
  :data:`ALIVE_WINDOW`) or within :data:`SWITCH_GAP` of the last switch; the decision
  waits for those to lapse.
- After :data:`REDISCOVER_STREAK` of failures without a login or a 100 in between, at
  most once per :data:`REDISCOVER_STREAK`, the client sends DISCOVER to the station's
  signaling host again instead of switching; with one server known this is the only way
  on.

A server whose logins fail is left (:meth:`ServerPool.leave`, the library's rule): the next
new clients try another known server that has not failed lately, then DISCOVER and the known
servers in turn, until a CALL is taken (:meth:`ServerPool.found`).

Pure: every method takes the time (any monotonic clock, in seconds) it acts at. See
``docs/protocol/rtc-signaling.md`` § Server failover. Declared (eufy app); not verified on
hardware.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from .codec import MAX_BACKUPS

#: A server that failed within this many seconds ranks behind every other one.
FAIL_WINDOW: Final = 60.0
#: Seconds per point of the time-since-failure score, and its cap.
FAIL_AGE_STEP: Final = 10.0
FAIL_AGE_MAX: Final = 100.0
#: The weight of :func:`rtt_score` in a server's score.
RTT_WEIGHT: Final = 0.25
#: The wait for a CALL's 100 after 0, 1 and 2 or more unanswered CALLs in a row.
NOREPLY_WAITS: Final = (5.0, 10.0, 20.0)
#: A login or a 100 this recent shows the server alive: no switch.
ALIVE_WINDOW: Final = 8.0
#: How long a CALL may stay without the device's 200 before a new one replaces it, and the
#: longest wait for its 100.
CALL_WINDOW: Final = 20.0
#: The same for the CALLs of a live open. The eufy app shortens the window of a CALL during
#: which the user acted; taking that for every CALL of a live open is the library's choice.
USER_CALL_WINDOW: Final = 10.0
#: No second switch within this many seconds.
SWITCH_GAP: Final = 3.0
#: A failure streak this long sends DISCOVER again (at most once per this long).
REDISCOVER_STREAK: Final = 30.0
#: How long after its login a server is signed in to again without a DISCOVER, in seconds
#: (the eufy app's lifetime of a saved login).
LOGIN_LIFETIME: Final = 82800
#: The most servers a pool keeps, a memory bound of the client's (four DISCOVER answers
#: of distinct servers); the app keeps every server it learns.
MAX_SERVERS: Final = 4 * (1 + MAX_BACKUPS)


def rtt_score(rtt_ms: int) -> float:
    """The score of a login round trip of ``rtt_ms`` milliseconds (0: not measured):
    20 points up to 10 ms, one less per 10 ms up to 50 ms, 15 up to 100 ms, then falling
    to 12 at 150 ms, 10 at 200 ms and 5 at 500 ms; 0 beyond."""
    for bound, points in ((11, 20.0), (21, 19.0), (31, 18.0), (41, 17.0), (51, 16.0)):
        if rtt_ms < bound:
            return points
    if rtt_ms <= 100:
        return 15.0
    if rtt_ms <= 150:
        return 15.0 - 3.0 * (rtt_ms - 100) / 50.0
    if rtt_ms <= 200:
        return 12.0 - 2.0 * (rtt_ms - 150) / 50.0
    if rtt_ms <= 500:
        return 10.0 - 5.0 * (rtt_ms - 200) / 300.0
    return 0.0


class Decision(StrEnum):
    """What a CALL without a 100 makes the client do (:meth:`ServerPool.no_trying`)."""

    NONE = "none"
    """Keep the server: nothing else to try."""
    SWITCH = "switch"
    """Log in to :attr:`ServerPool.next_server` and place the CALL again."""
    REDISCOVER = "rediscover"
    """DISCOVER at the station's signaling host, log in to its answer, CALL again."""


@dataclass(slots=True)
class _Server:
    address: str
    failed_at: float | None = None
    asked_at: float | None = None
    """When it last took a login, or its turn came in a search
    (:meth:`ServerPool.next_try`)."""
    rtt_ms: int = 0

    def failed_recently(self, now: float) -> bool:
        return self.failed_at is not None and 0 <= now - self.failed_at < FAIL_WINDOW

    def last_tried(self) -> float:
        """When it last failed, took a login or had its turn; never: before all."""
        return max(-math.inf if at is None else at for at in (self.failed_at, self.asked_at))

    def score(self, now: float) -> float:
        age = FAIL_AGE_MAX
        if self.failed_at is not None and self.failed_at <= now:
            age = min((now - self.failed_at) / FAIL_AGE_STEP, FAIL_AGE_MAX)
        return age + RTT_WEIGHT * rtt_score(self.rtt_ms)


def _better(candidate: _Server, best: _Server, now: float) -> bool:
    """Whether ``candidate`` ranks before ``best``."""
    recent, best_recent = candidate.failed_recently(now), best.failed_recently(now)
    if recent != best_recent:
        return not recent
    if recent and candidate.failed_at != best.failed_at:
        return (candidate.failed_at or 0.0) < (best.failed_at or 0.0)
    return candidate.score(now) > best.score(now)


class ServerPool:
    """The login servers of one station's session and the failover state (see module).
    ``user_waits``: whether a user action waits for every CALL (:attr:`call_window`)."""

    def __init__(self, *, user_waits: bool = False) -> None:
        self.user_waits = user_waits
        self._servers: dict[str, _Server] = {}
        self._tried: set[str] = set()
        self._failed: set[str] = set()
        self._last_login: tuple[str, float] | None = None
        """The server of the last login and when, until :meth:`take_last_login`."""
        self.searching = False
        """Whether the last server was left and no CALL was taken since (:meth:`leave`): each
        sign-in is then bounded, and the next one goes elsewhere (:meth:`next_try`)."""
        self._stay: str | None = None
        """The server a login at which ends the search too (:meth:`search`)."""
        self._first: str | None = None
        """The server the search begins at, until it was tried."""
        self._ask_next = True
        """Whether it is DISCOVER's turn, not a known server's."""
        self.next_server: str | None = None
        """The server :meth:`no_trying` chose last."""
        self.rounds = 0
        """CALLs whose server sent no 100, in a row."""
        self.switches = 0
        self._alive_at: float | None = None
        self._switched_at: float | None = None
        self._streak_since: float | None = None
        self._rediscovered_at: float | None = None

    # ── contents ─────────────────────────────────────────────────────────────

    def add(self, address: str) -> bool:
        """Keep ``address`` (an IPv4 literal); False when it is known or the pool full."""
        if address in self._servers or len(self._servers) >= MAX_SERVERS:
            return False
        self._servers[address] = _Server(address)
        return True

    def __len__(self) -> int:
        return len(self._servers)

    def __contains__(self, address: object) -> bool:
        return address in self._servers

    @property
    def tried(self) -> int:
        """Distinct servers a login succeeded on."""
        return len(self._tried)

    @property
    def failed(self) -> int:
        """Distinct servers marked failed."""
        return len(self._failed)

    # ── choice ───────────────────────────────────────────────────────────────

    def choose(self, now: float, exclude: str | None = None) -> str | None:
        """The server to use next, ``exclude`` left out; None when there is none."""
        best: _Server | None = None
        for server in self._servers.values():
            if server.address == exclude:
                continue
            if best is None or _better(server, best, now):
                best = server
        return best.address if best is not None else None

    def mark_failed(self, address: str, now: float) -> bool:
        """Mark ``address`` failed at ``now``; True when it had failed within
        :data:`FAIL_WINDOW` already."""
        server = self._servers.get(address)
        if server is None:
            server = self._servers[address] = _Server(address)
        again = server.failed_recently(now)
        server.failed_at = now
        self._failed.add(address)
        return again

    def all_failed(self, now: float) -> bool:
        """Whether every server failed within :data:`FAIL_WINDOW`."""
        return bool(self._servers) and all(s.failed_recently(now) for s in self._servers.values())

    # ── events ───────────────────────────────────────────────────────────────

    def logged_in(self, address: str, now: float, rtt_ms: int = 0) -> None:
        """A login on ``address`` succeeded: the server is alive, the streak ends."""
        self.add(address)
        if (server := self._servers.get(address)) is not None:
            server.asked_at = now
            server.rtt_ms = rtt_ms or server.rtt_ms
        self._tried.add(address)
        self._last_login = (address, now)
        if address == self._stay:
            self.found()
        self._alive(now)

    def take_last_login(self, now: float) -> str | None:
        """The server of the last login, when that is at most :data:`LOGIN_LIFETIME` ago:
        a new client signs in to it without a DISCOVER. Forgotten at once, so a sign-in
        that does not succeed (a cancelled one included) is followed by a DISCOVER."""
        last, self._last_login = self._last_login, None
        return last[0] if last is not None and now - last[1] <= LOGIN_LIFETIME else None

    def forget_last_login(self) -> None:
        """The next new client asks DISCOVER: the server took a login, but refused its CALL."""
        self._last_login = None

    def leave(self, address: str, now: float) -> None:
        """The logins on ``address`` failed: mark it failed and search on from the best other
        server that has not failed within :data:`FAIL_WINDOW`, or from DISCOVER when there is
        none (:meth:`search`)."""
        self.mark_failed(address, now)
        other = self.choose(now, exclude=address)
        known = other is not None and not self._servers[other].failed_recently(now)
        self.search(other if known else None)

    def found(self) -> None:
        """The device answered a CALL: the search ends at its server. A login alone does not
        end it, so a server that refuses every CALL is not kept."""
        self.searching, self._first, self._stay = False, None, None

    def search(self, address: str | None, *, stay: bool = False) -> None:
        """The next new clients look for a server that takes a CALL, ``address`` first (None:
        where DISCOVER leads), until one does (:meth:`next_try`). ``stay``: no login failed at
        ``address``, so its first login, when it succeeds, ends the search already."""
        self._last_login = None
        self._stay = address if stay else None
        self.searching = True
        self._first = address
        self._ask_next = True

    def next_try(self, now: float) -> str | None:
        """Where the next sign-in goes while :attr:`searching`: a server, or None to ask
        DISCOVER. After the first server DISCOVER and the known servers take turns; among
        those the one that was asked or failed longest ago is next, a new one first, so each
        is asked however many are down. The turn passes here, so a try that ends in any way (a
        cancel, a lost socket) is followed by the other kind."""
        first, self._first = self._first, None
        if first is not None:
            if first in self._servers:
                self._servers[first].asked_at = now
            return first
        self._stay = None
        ask, self._ask_next = self._ask_next, not self._ask_next
        if ask or not self._servers:
            return None
        server = min(self._servers.values(), key=_Server.last_tried)
        server.asked_at = now
        return server.address

    def trying(self, now: float) -> None:
        """A CALL got its 100: alive, and the no-reply wait starts over."""
        self._alive(now)
        self.rounds = 0

    def answered(self) -> None:
        """A CALL got the device's answer without a 100: the no-reply wait starts over
        (the server is not shown alive, the streak goes on)."""
        self.rounds = 0

    def _alive(self, now: float) -> None:
        self._alive_at = now
        self._streak_since = self._rediscovered_at = None

    # ── a CALL without a 100 ─────────────────────────────────────────────────

    @property
    def call_window(self) -> float:
        """How long a CALL waits for the device's 200: :data:`USER_CALL_WINDOW` when a user
        action waits for it, else :data:`CALL_WINDOW`."""
        return USER_CALL_WINDOW if self.user_waits else CALL_WINDOW

    def noreply_wait(self) -> float:
        """How long a CALL waits for its 100 before :meth:`no_trying` applies."""
        return NOREPLY_WAITS[min(self.rounds, len(NOREPLY_WAITS) - 1)]

    def decide_at(self, sent: float) -> float:
        """When :meth:`no_trying` may first act on a CALL sent at ``sent``: after
        :meth:`noreply_wait` (at most :attr:`call_window`), once the alive and switch
        guards have lapsed. The CALL waited on always counts as recent: the client
        repeats it."""
        at = sent + min(self.noreply_wait(), self.call_window)
        if self._alive_at is not None:
            at = max(at, self._alive_at + ALIVE_WINDOW)
        if self._switched_at is not None:
            at = max(at, self._switched_at + SWITCH_GAP)
        return at

    def no_trying(self, current: str, host: str, now: float) -> Decision:
        """The CALL through ``current`` got no 100: mark it failed and decide what the
        client does (:class:`Decision`). ``host`` is the station's signaling host, which
        DISCOVER goes to."""
        self._switched_at = now
        self.rounds += 1
        self.mark_failed(current, now)
        self.next_server = self.choose(now, exclude=current)
        if self._streak_since is None:
            self._streak_since = now
        if now - self._streak_since >= REDISCOVER_STREAK and (
            self._rediscovered_at is None or now - self._rediscovered_at >= REDISCOVER_STREAK
        ):
            self._rediscovered_at = now
            if host != current:
                return Decision.REDISCOVER
        if self.next_server is None:
            return Decision.NONE
        self.switches += 1
        return Decision.SWITCH


__all__ = ["Decision", "ServerPool", "rtt_score"]
