"""How a session goes on after a 480 when the server that sent it is gone: at the client's real
waits, on a virtual clock, with every signaling server in the process."""

from __future__ import annotations

import asyncio
import itertools
from collections.abc import Awaitable, Callable, Coroutine
from typing import Any, cast

import pytest

from eufy_home_security.exceptions import CallRefusedError, DeviceTimeoutError
from eufy_home_security.rtc import failover as failover_mod
from eufy_home_security.rtc import servers as servers_mod
from eufy_home_security.rtc import session as session_mod
from eufy_home_security.rtc.client import ANSWER_TIMEOUT, DISCOVER_WAITS, Call
from eufy_home_security.rtc.config import RtcConfig, ServerInfo
from eufy_home_security.rtc.data_channel import ChannelCounts
from eufy_home_security.rtc.session import ConnectStep, DataCallParts, RtcSession
from eufy_home_security.testing.rtc import rtc_config
from tests.virtual_time import run_virtual

FIRST, SECOND, THIRD, HOST = "192.0.2.1", "192.0.2.2", "192.0.2.3", "198.51.100.1"


class World:
    """The signaling servers, which of them live, and what the client did when (seconds after
    the 480)."""

    def __init__(self, host: str = HOST) -> None:
        self.host = host
        self.alive = {FIRST, SECOND, HOST}
        self.names = [FIRST]
        """The servers DISCOVER names, the login server first."""
        self.done: list[tuple[float, str, str]] = []
        self.epoch = 0.0
        self.placing: Callable[[Call], Awaitable[None]] | None = None
        """What happens to the next data CALL between its placement and its link."""
        self.ends: list[tuple[Call, asyncio.Event]] = []
        self.closed_sockets = 0
        """How many sockets from now on do not open."""
        self.host_unreachable = False
        """Whether a packet to the signaling host fails the socket it is sent on."""
        self.lost_logins: list[bool] = []
        """Whether each of the next logins gets no answer although its server lives."""
        self.refusing: set[str] = set()
        """The servers that take a login and refuse every CALL with 480."""
        self.unanswering: set[str] = set()
        """The servers that take a login and send nothing to a CALL."""
        self.unreachable: str | None = None
        """The server a packet to which fails the socket it is sent on."""

    def note(self, what: str, address: str) -> None:
        self.done.append((asyncio.get_running_loop().time() - self.epoch, what, address))

    def refuse(self) -> None:
        """A 480 to the newest data CALL, answered before; its server goes away with it."""
        call, ended = self.ends[-1]
        call.answers.append((480, 0))
        self.gone()
        ended.set()

    def gone(self) -> None:
        self.alive.discard(FIRST)
        self.epoch = asyncio.get_running_loop().time()
        self.done.clear()


class Client:
    """A signaling client whose logins and DISCOVERs only a server that lives answers."""

    def __init__(
        self,
        world: World,
        on_server_info: Callable[[ServerInfo], None],
        on_lost: Callable[[Exception], None],
        **_unused: Any,
    ) -> None:
        self._world = world
        self._lost = on_lost
        self._report = on_server_info
        self.server = world.host
        self.discovered: tuple[str, ...] = ()
        self.contact_id: str | None = None

    @property
    def logged_in(self) -> bool:
        return self.contact_id is not None

    async def open(self) -> None:
        if self._world.closed_sockets:
            self._world.closed_sockets -= 1
            raise OSError("too many open files")

    async def close(self) -> None: ...

    def hangup(self, call: Call) -> None:
        call.end()

    async def discover(self) -> str:
        self._world.note("discover", self._world.host)
        if self._world.host_unreachable:
            self._lost(OSError("network is unreachable"))
            await asyncio.sleep(sum(DISCOVER_WAITS))
            raise DeviceTimeoutError("no answer")
        if self._world.host not in self._world.alive:
            await asyncio.sleep(sum(DISCOVER_WAITS))
            raise DeviceTimeoutError("no answer")
        self.server = self._world.names[0]
        self.discovered = tuple(self._world.names)
        return self.server

    async def switch_server(self, address: str) -> None:
        self._world.note("login", address)
        self.server, self.contact_id = address, None
        if address == self._world.unreachable:
            self._lost(OSError("network is unreachable"))
        lost = self._world.lost_logins.pop(0) if self._world.lost_logins else False
        if lost or address not in self._world.alive:
            await asyncio.sleep(400)
            raise DeviceTimeoutError("no answer")
        self.contact_id = "contact"
        self._report(
            ServerInfo(
                domain="", server_type=0, ip=address, port=0, protocol=0, last_used_timestamp=1
            )
        )


class Channel:
    """A data channel that stays up until it is closed."""

    peer_dead = station_silent = False

    def __init__(self) -> None:
        self._closed = asyncio.Event()

    def counts(self) -> ChannelCounts:
        return ChannelCounts()

    async def wait_closed(self) -> None:
        await self._closed.wait()

    async def close(self) -> None:
        self._closed.set()


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> World:
    world = World()

    async def connect(
        parts: DataCallParts,
        signaling: Client,
        _failover: object,
        *,
        relay: Callable[[Coroutine[Any, Any, None]], None],
        on_step: Callable[[ConnectStep, Call | None], None],
        **_unused: Any,
    ) -> tuple[Call, None, Channel]:
        call = Call(
            session_mod.DATA_CALL_KIND, channel=0, uuid="uuid", sub_id=1, request_id=1, private=True
        )
        parts.calls.append(call)
        world.note("call", signaling.server)
        if (placing := world.placing) is not None:
            world.placing = None
            await placing(call)
        if signaling.server in world.refusing:
            call.answers.append((480, 1))
            raise CallRefusedError("refused", code=480)
        if signaling.server in world.unanswering:
            await asyncio.sleep(ANSWER_TIMEOUT)
            raise DeviceTimeoutError("no answer")
        call.answers += [(100, 1), (200, 2)]
        ended = asyncio.Event()
        world.ends.append((call, ended))

        async def exchange() -> None:
            await ended.wait()

        relay(exchange())
        on_step(ConnectStep.DATA_CHANNEL, call)
        parts.channel = channel = Channel()  # type: ignore[assignment]
        return call, None, channel

    monkeypatch.setattr(session_mod, "SignalingClient", lambda _config, **kw: Client(world, **kw))
    monkeypatch.setattr(session_mod, "connect_data_call", connect)
    return world


async def back(session: RtcSession, generation: int, within: float) -> None:
    """The session is connected again after its link number ``generation``."""
    async with asyncio.timeout(within):
        while not (session.connected and session.link_generation == generation):
            await asyncio.sleep(0.1)


def rounded(world: World) -> list[tuple[float, str, str]]:
    return [(round(at, 1), what, address) for at, what, address in world.done]


def config(world: World) -> RtcConfig:
    return rtc_config(world.host)


#: One re-login, one reset, the pause before a sign-in.
LEFT = 2 * failover_mod.RELOGIN_WAIT + session_mod.reconnect_delay(1)
#: The longest time between two logins of a session whose server stays away.
LONGEST = session_mod.RECONNECT_MAX + failover_mod.RELOGIN_WAIT + 0.5
RETRIES = [(0.0, "login", FIRST), (failover_mod.RELOGIN_WAIT, "login", FIRST)]


def test_the_way_out_is_a_known_server_that_did_not_fail(world: World) -> None:
    """Two servers known, and the signaling host dead as well: only the pool leads on."""

    async def main() -> None:
        session = RtcSession(config(world))
        await session.start()
        session._servers.add(SECOND)
        world.alive.discard(HOST)
        world.refuse()
        await back(session, 2, 60)
        await session.close()

    run_virtual(main())
    assert rounded(world) == [
        *RETRIES,
        (LEFT, "login", SECOND),
        (LEFT, "call", SECOND),
    ]


def test_the_way_out_of_a_lone_server_is_discover(world: World) -> None:
    async def main() -> None:
        session = RtcSession(config(world))
        await session.start()
        world.names = [SECOND]
        world.refuse()
        await back(session, 2, 60)
        await session.close()

    run_virtual(main())
    assert rounded(world) == [
        *RETRIES,
        (LEFT, "discover", HOST),
        (LEFT, "login", SECOND),
        (LEFT, "call", SECOND),
    ]


def test_a_known_server_that_is_gone_too_is_left_for_discover(world: World) -> None:
    async def main() -> None:
        session = RtcSession(config(world))
        await session.start()
        session._servers.add(SECOND)
        world.alive.discard(SECOND)
        world.alive.add(THIRD)
        world.names = [THIRD]
        world.refuse()
        await back(session, 2, 60)
        await session.close()

    run_virtual(main())
    on = LEFT + failover_mod.RELOGIN_WAIT + session_mod.reconnect_delay(2)
    assert rounded(world) == [
        *RETRIES,
        (LEFT, "login", SECOND),
        (on, "discover", HOST),
        (on, "login", THIRD),
        (on, "call", THIRD),
    ]


def test_a_discover_that_still_names_the_gone_server_leads_to_its_new_backup(world: World) -> None:
    async def main() -> None:
        session = RtcSession(config(world))
        await session.start()
        world.names = [FIRST, SECOND]
        world.refuse()
        await back(session, 2, 60)
        await session.close()

    run_virtual(main())
    assert rounded(world) == [
        *RETRIES,
        (LEFT, "discover", HOST),
        (LEFT, "login", SECOND),
        (LEFT, "call", SECOND),
    ]


def test_a_gone_server_nobody_replaces_is_asked_at_the_back_off_until_it_is_back(
    world: World,
) -> None:
    async def main() -> None:
        session = RtcSession(config(world))
        await session.start()
        world.refuse()
        await asyncio.sleep(600)
        world.alive.add(FIRST)
        await back(session, 2, LONGEST)
        await session.close()

    run_virtual(main())
    asked = [at for at, what, _ in world.done if what == "login"]
    assert max(b - a for a, b in itertools.pairwise(asked)) <= LONGEST


def test_a_lone_server_that_is_the_host_is_found_again_once_it_is_back(world: World) -> None:
    async def main() -> None:
        world.host = FIRST
        session = RtcSession(config(world))
        await session.start()
        world.refuse()
        await asyncio.sleep(300)
        world.alive.add(FIRST)
        await back(session, 2, LONGEST + sum(DISCOVER_WAITS))
        await session.close()

    run_virtual(main())


#: A back-off, a DISCOVER nobody answers, a back-off, a login nobody answers: the longest
#: round of one DISCOVER and one known server.
ROUND = 2 * session_mod.RECONNECT_MAX + sum(DISCOVER_WAITS) + failover_mod.RELOGIN_WAIT


async def search(
    world: World,
    *known: str,
    gone: float,
    then: set[str],
    within: float,
    silent: bool = False,
    names: str | None = None,
) -> tuple[float, list[tuple[float, str, str]]]:
    """A session that knows ``known`` beside its server, all of them gone with its 480, the
    signaling host too when ``silent``; after ``gone`` seconds ``then`` live. How long after that it is connected again, and what it did."""
    session = RtcSession(config(world))
    await session.start()
    for address in known:
        session._servers.add(address)
        world.alive.discard(address)
    if silent:
        world.alive.discard(HOST)
    world.refuse()
    await asyncio.sleep(gone)
    world.alive |= then
    if names is not None:
        world.names = [names]
    since = asyncio.get_running_loop().time()
    await back(session, 2, within)
    took = asyncio.get_running_loop().time() - since
    await session.close()
    return took, rounded(world)


def test_a_lone_server_that_comes_back_is_found_beside_a_silent_discover(world: World) -> None:
    _, done = run_virtual(search(world, silent=True, gone=25, then={FIRST}, within=60))
    after = LEFT + sum(DISCOVER_WAITS) + session_mod.reconnect_delay(1)
    assert done == [
        *RETRIES,
        (LEFT, "discover", HOST),
        (after, "login", FIRST),
        (after, "call", FIRST),
    ]


def test_two_servers_that_come_back_are_found_beside_a_silent_discover(world: World) -> None:
    _, done = run_virtual(
        search(world, SECOND, silent=True, gone=30, then={FIRST, SECOND}, within=60)
    )
    asked = LEFT + failover_mod.RELOGIN_WAIT + session_mod.reconnect_delay(1)
    after = asked + sum(DISCOVER_WAITS) + session_mod.reconnect_delay(2)
    assert done == [
        *RETRIES,
        (LEFT, "login", SECOND),
        (asked, "discover", HOST),
        (after, "login", FIRST),
        (after, "call", FIRST),
    ]


def test_a_discover_that_keeps_naming_the_dead_server_takes_turns_with_the_others(
    world: World,
) -> None:
    _, done = run_virtual(search(world, SECOND, gone=30, then={SECOND}, within=30))
    asked = LEFT + failover_mod.RELOGIN_WAIT + session_mod.reconnect_delay(1)
    after = asked + failover_mod.RELOGIN_WAIT + session_mod.reconnect_delay(2)
    assert done == [
        *RETRIES,
        (LEFT, "login", SECOND),
        (asked, "discover", HOST),
        (asked, "login", FIRST),
        (after, "login", SECOND),
        (after, "call", SECOND),
    ]


@pytest.mark.parametrize("known", [(), (SECOND,), (SECOND, THIRD)], ids=["one", "two", "three"])
@pytest.mark.parametrize("returns", ["known", "discover"])
def test_after_a_silent_hour_whatever_comes_back_is_found(
    world: World, known: tuple[str, ...], returns: str
) -> None:
    """A known server, or the signaling host with a server not known yet: found within a round
    for each known server; no more than one try a minute once the back-off is reached."""
    new = "192.0.2.4"
    then = {FIRST} if returns == "known" else {HOST, new}
    rounds = (1 + len(known)) if returns == "known" else 1
    took, done = run_virtual(
        search(world, *known, silent=True, gone=3600, then=then, names=new, within=4000)
    )
    assert took <= rounds * ROUND
    tries = [at for at, what, _ in done if what != "call" and at < 3600]
    assert len(tries) <= 60
    assert min(b - a for a, b in itertools.pairwise(tries) if a > 600) >= session_mod.RECONNECT_MAX


@pytest.mark.parametrize("known", [(SECOND,), ()], ids=["two", "lone"])
def test_a_reset_whose_socket_does_not_open_leaves_the_server(
    world: World, known: tuple[str, ...]
) -> None:
    async def main() -> None:
        session = RtcSession(config(world))
        await session.start()
        for address in known:
            session._servers.add(address)
        world.names = [SECOND]
        world.refuse()
        world.closed_sockets = 1
        await back(session, 2, 60)
        await session.close()

    run_virtual(main())
    after = failover_mod.RELOGIN_WAIT + session_mod.reconnect_delay(1)
    assert rounded(world) == [
        RETRIES[0],
        *([] if known else [(after, "discover", HOST)]),
        (after, "login", SECOND),
        (after, "call", SECOND),
    ]


def test_a_sign_in_whose_socket_does_not_open_keeps_its_turn(world: World) -> None:
    async def main() -> None:
        asyncio.get_running_loop().call_later(10, setattr, world, "closed_sockets", 3)
        await search(world, SECOND, gone=1, then={SECOND}, within=60)

    run_virtual(main())
    assert [what for _, what, _ in world.done] == ["login", "login", "login", "call"]
    assert world.done[2][2] == SECOND


@pytest.mark.parametrize("count", [8, 12])
def test_every_known_server_has_its_turn(world: World, count: int) -> None:
    """Also when so many are down that a round outlasts the age a server's score counts."""
    others = [f"203.0.113.{n}" for n in range(1, count)]
    took, done = run_virtual(
        search(world, *others, silent=True, gone=6 * 3600, then={others[-1]}, within=2 * 3600)
    )
    assert took <= count * ROUND
    asked = [address for _, what, address in done if what == "login"][len(RETRIES) :]
    for start in range(0, len(asked) - count, count):
        assert set(asked[start : start + count]) == {FIRST, *others}


def test_a_known_server_that_fails_the_socket_does_not_keep_the_turn(world: World) -> None:
    async def main() -> tuple[float, list[tuple[float, str, str]]]:
        asyncio.get_running_loop().call_later(LEFT, setattr, world, "unreachable", FIRST)
        return await search(world, SECOND, silent=True, gone=600, then={SECOND}, within=3600)

    took, _ = run_virtual(main())
    assert took <= 2 * ROUND


def test_a_signaling_host_that_fails_every_socket_takes_turns_too(world: World) -> None:
    async def main() -> tuple[float, list[tuple[float, str, str]]]:
        asyncio.get_running_loop().call_later(1, setattr, world, "host_unreachable", True)
        return await search(world, gone=300, then={FIRST}, within=3600)

    took, done = run_virtual(main())
    assert took <= ROUND
    assert {what for _, what, _ in done} == {"login", "discover", "call"}


def test_a_480_between_the_answer_and_the_link_leaves_the_server_too(world: World) -> None:
    async def answered(call: Call) -> None:
        call.answers += [(200, 2), (480, 3)]
        world.gone()
        raise CallRefusedError("the station ended the RTC data call", code=480)

    async def main() -> None:
        session = RtcSession(config(world))
        await session.start()
        world.names = [SECOND]
        world.placing = answered
        world.ends[-1][1].set()  # a hang-up: the next CALL goes out on the same login
        await back(session, 2, 60)
        await session.close()

    run_virtual(main())
    assert rounded(world)[:3] == [*RETRIES, (LEFT, "discover", HOST)]


def test_a_live_480_while_the_data_call_is_placed_leaves_the_server_too(world: World) -> None:
    """The refused CALL is the live one; the data CALL still waits for its answer."""

    async def waits(_call: Call) -> None:
        world.gone()
        client = session.shared
        session.made.call_refused(client, CallRefusedError("refused", code=480))
        await asyncio.sleep(1)

    class Made:
        shared: Any
        made: RtcSession

    session = Made()

    async def main() -> None:
        session.made = made = RtcSession(config(world))
        await made.start()
        session.shared = made.shared_login()[0]
        world.names = [SECOND]
        world.placing = waits
        world.ends[-1][1].set()
        await back(made, 2, 60)
        await made.close()

    run_virtual(main())
    assert rounded(world)[:3] == [*RETRIES, (LEFT, "discover", HOST)]


def test_a_live_480_between_two_data_calls_leaves_a_gone_server_too(world: World) -> None:
    async def main() -> None:
        session = RtcSession(config(world))
        await session.start()
        client = session.shared_login()[0]
        world.names = [SECOND]
        world.ends[-1][1].set()
        while session._newest is None or session._newest.login.current is not None:
            await asyncio.sleep(0.01)
        world.gone()
        session.call_refused(client, CallRefusedError("refused", code=480))
        await back(session, 2, 60)
        await session.close()

    run_virtual(main())
    assert [(what, address) for _, what, address in world.done] == [
        ("login", FIRST),
        ("discover", HOST),
        ("login", SECOND),
        ("call", SECOND),
    ]
    assert world.done[1][0] <= failover_mod.RELOGIN_WAIT + 2


def test_a_live_480_while_the_data_calls_own_is_handled_adds_no_login(world: World) -> None:
    async def main() -> None:
        session = RtcSession(config(world))
        await session.start()
        client = session.shared_login()[0]
        call, ended = world.ends[-1]
        world.done.clear()
        call.answers.append((480, 0))
        ended.set()
        while session._newest is None or session._newest.login.current is not None:
            await asyncio.sleep(0)
        session.call_refused(client, CallRefusedError("refused", code=480))
        await back(session, 2, 5)
        await session.close()

    run_virtual(main())
    assert [what for _, what, _ in world.done] == ["login", "call"]


def test_a_live_calls_failed_move_leaves_both_servers(world: World) -> None:
    async def main() -> None:
        session = RtcSession(config(world))
        await session.start()
        client = session.shared_login()[0]
        world.names = [THIRD]
        world.alive = {THIRD, HOST}
        session._servers.mark_failed(FIRST, asyncio.get_running_loop().time())
        cast(Any, client).server = SECOND
        world.gone()
        session.login_lost(client, DeviceTimeoutError("no answer"))
        await back(session, 2, 60)
        await session.close()

    run_virtual(main())
    kinds = [(what, address) for _, what, address in world.done]
    assert kinds == [("discover", HOST), ("login", THIRD), ("call", THIRD)]


async def refused_while_placed(
    world: World, *known: str, within: float, gone: float = 0.0, sockets: int = 0
) -> list[tuple[float, str, str]]:
    """The next data CALL is refused with 480 before any 200 and its server is gone with it,
    for good or for ``gone`` seconds; ``sockets`` do not open. What a session that knows
    ``known`` beside that server did until it was connected again."""

    async def refused(call: Call) -> None:
        call.answers.append((480, 1))
        world.gone()
        world.closed_sockets = sockets
        if gone:
            asyncio.get_running_loop().call_later(gone, world.alive.add, FIRST)
        raise CallRefusedError("refused", code=480)

    session = RtcSession(config(world))
    await session.start()
    for address in known:
        session._servers.add(address)
    world.placing = refused
    world.ends[-1][1].set()
    await back(session, 2, within)
    await session.close()
    return rounded(world)


@pytest.mark.parametrize("known", [(SECOND,), ()], ids=["two", "lone"])
def test_a_480_to_a_call_being_placed_leaves_a_gone_server_too(
    world: World, known: tuple[str, ...]
) -> None:
    async def main() -> list[tuple[float, str, str]]:
        asyncio.get_running_loop().call_later(1, setattr, world, "names", [SECOND])
        return await refused_while_placed(world, *known, within=60)

    assert run_virtual(main()) == [
        *RETRIES,
        *([] if known else [(LEFT, "discover", HOST)]),
        (LEFT, "login", SECOND),
        (LEFT, "call", SECOND),
    ]


def test_a_server_gone_after_it_refused_a_call_is_found_beside_a_silent_discover(
    world: World,
) -> None:
    async def main() -> list[tuple[float, str, str]]:
        asyncio.get_running_loop().call_later(1, world.alive.discard, HOST)
        return await refused_while_placed(world, gone=25, within=60)

    after = LEFT + sum(DISCOVER_WAITS) + session_mod.reconnect_delay(1)
    assert run_virtual(main()) == [
        *RETRIES,
        (LEFT, "discover", HOST),
        (after, "login", FIRST),
        (after, "call", FIRST),
    ]


def test_a_reset_without_a_socket_after_a_refused_call_leaves_the_server(world: World) -> None:
    after = failover_mod.RELOGIN_WAIT + session_mod.reconnect_delay(1)
    assert run_virtual(refused_while_placed(world, SECOND, within=60, sockets=1)) == [
        RETRIES[0],
        (after, "login", SECOND),
        (after, "call", SECOND),
    ]


def test_a_server_that_takes_the_login_but_refuses_every_call_is_not_left(world: World) -> None:
    """Only a failed login counts: one login and one CALL per 9 s, for as long as it lasts."""

    async def refused(call: Call) -> None:
        world.placing = refused
        call.answers.append((480, 1))
        raise CallRefusedError("refused", code=480)

    async def main() -> None:
        session = RtcSession(config(world))
        await session.start()
        session._servers.add(SECOND)
        world.epoch = asyncio.get_running_loop().time()
        world.done.clear()
        world.placing = refused
        world.ends[-1][1].set()
        await asyncio.sleep(3600)
        assert not session.connected
        world.placing = None
        await back(session, 2, 2 * failover_mod.RELOGIN_WAIT)
        await session.close()

    run_virtual(main())
    assert {address for _, _, address in world.done} == {FIRST}
    for kind in ("login", "call"):
        times = [at for at, what, _ in world.done if what == kind]
        gaps = [later - at for at, later in itertools.pairwise(times[1:])]
        assert min(gaps) >= failover_mod.RELOGIN_WAIT - 0.01
        assert max(gaps) <= failover_mod.RELOGIN_WAIT + 1


async def refused_from_now(world: World, *known: str) -> RtcSession:
    """A session that knows ``known`` and whose server refuses every CALL from now on."""
    session = RtcSession(config(world))
    await session.start()
    for address in known:
        session._servers.add(address)
    world.epoch = asyncio.get_running_loop().time()
    world.done.clear()
    world.refusing = {FIRST}
    world.ends[-1][1].set()
    return session


@pytest.mark.parametrize("lost", [[False] * 4 + [True], [False, True] * 200], ids=["one", "half"])
def test_a_lost_login_between_good_ones_never_leaves_the_server(
    world: World, lost: list[bool]
) -> None:
    """The re-login before it was skipped: its reset is one failed login, not two."""

    async def main() -> None:
        session = await refused_from_now(world, SECOND)
        world.lost_logins = lost
        await asyncio.sleep(1800)
        world.lost_logins = []
        world.refusing = set()
        await back(session, 2, 3 * failover_mod.RELOGIN_WAIT)
        await session.close()

    run_virtual(main())
    assert {address for _, _, address in world.done} == {FIRST}


def test_a_reset_without_a_socket_after_a_skipped_relogin_does_not_leave_the_server(
    world: World,
) -> None:
    async def main() -> None:
        session = await refused_from_now(world, SECOND)
        await asyncio.sleep(1)  # the first re-login took place, the next one is skipped
        world.closed_sockets = 1
        world.refusing = set()
        await back(session, 2, 3 * failover_mod.RELOGIN_WAIT)
        await session.close()

    run_virtual(main())
    assert {address for _, _, address in world.done} == {FIRST}
    logins = [at for at, what, _ in world.done if what == "login"]
    assert logins[-1] - logins[-2] >= 2 * failover_mod.RELOGIN_WAIT  # the socket's try, then it


def test_a_dead_server_is_left_after_two_resets_when_the_relogin_was_skipped(world: World) -> None:
    """The longest time to leave a server: the skipped wait, two unanswered logins, a pause."""

    async def main() -> None:
        session = await refused_from_now(world, SECOND)
        await asyncio.sleep(1)
        refused = [at for at, what, _ in world.done if what == "call"][-1]
        epoch = world.epoch + refused
        world.gone()
        world.epoch = epoch
        await back(session, 2, 60)
        await session.close()

    run_virtual(main())
    wait = failover_mod.RELOGIN_WAIT
    longest = 3 * wait + session_mod.reconnect_delay(1)
    assert rounded(world) == [
        (wait, "login", FIRST),
        (2 * wait, "login", FIRST),
        (longest, "login", SECOND),
        (longest, "call", SECOND),
    ]


@pytest.mark.parametrize("silent", [False, True], ids=["discover", "no-discover"])
@pytest.mark.parametrize("call", ["refused", "unanswered"])
def test_a_server_that_takes_the_login_but_not_the_call_does_not_end_the_search(
    world: World, call: str, silent: bool
) -> None:
    """The first server is gone for 30 s, the second one takes no CALL."""
    (world.refusing if call == "refused" else world.unanswering).add(SECOND)

    async def main() -> float:
        session = RtcSession(config(world))
        await session.start()
        session._servers.add(SECOND)
        if silent:
            world.alive.discard(HOST)
        world.refuse()
        await asyncio.sleep(30)
        world.alive.add(FIRST)
        await back(session, 2, 3600)
        took = asyncio.get_running_loop().time() - world.epoch - 30
        await session.close()
        return took

    took = run_virtual(main())
    # at most a CALL or login under way, DISCOVER, one more turn of the second server, pauses
    pauses = sum(session_mod.reconnect_delay(n) for n in (3, 4, 5))
    turns = 2 * (ANSWER_TIMEOUT if call == "unanswered" else failover_mod.RELOGIN_WAIT)
    assert took <= sum(DISCOVER_WAITS) + turns + pauses
    assert next(address for _, what, address in world.done if what == "call") == SECOND
    assert world.done[-1][1:] == ("call", FIRST)


@pytest.mark.parametrize("silent", [False, True], ids=["discover", "no-discover"])
@pytest.mark.parametrize("taker", [FIRST, SECOND])
def test_a_station_offline_for_an_hour_during_the_search_is_called_at_the_back_off(
    world: World, taker: str, silent: bool
) -> None:
    """Every server takes logins and refuses every CALL; then one of them takes it."""

    async def main() -> float:
        session = RtcSession(config(world))
        await session.start()
        session._servers.add(SECOND)
        world.refusing = {FIRST, SECOND}
        if silent:
            world.alive.discard(HOST)
        world.refuse()
        await asyncio.sleep(30)
        world.alive.add(FIRST)
        await asyncio.sleep(3570)
        world.refusing.discard(taker)
        await back(session, 2, 3600)
        took = asyncio.get_running_loop().time() - world.epoch - 3600
        await session.close()
        return took

    took = run_virtual(main())
    assert took <= 2 * ROUND
    for kind in ("login", "call"):
        times = [at for at, what, _ in world.done if what == kind and at < 3600]
        assert len(times) <= 65
        gaps = [b - a for a, b in itertools.pairwise(times) if a > 600]
        assert min(gaps) >= session_mod.RECONNECT_MAX


def test_an_answered_call_ends_the_search_also_when_its_link_fails(world: World) -> None:
    """The server did its part: the next CALL goes out on the same login."""

    async def no_link(call: Call) -> None:
        call.answers += [(100, 1), (200, 2)]
        raise DeviceTimeoutError("the RTC data channel's ICE did not connect in time")

    async def main() -> None:
        world.placing = None
        session = RtcSession(config(world))
        await session.start()
        session._servers.add(SECOND)
        world.placing = no_link
        world.refuse()
        await back(session, 2, 60)
        await session.close()

    run_virtual(main())
    assert [(what, address) for _, what, address in world.done[2:]] == [
        ("login", SECOND),
        ("call", SECOND),
        ("call", SECOND),
    ]


def test_an_answered_call_does_not_end_the_search_its_lost_login_began(world: World) -> None:
    """A live call's failed server move ends a data call that has its answer but no link yet:
    the server left by that move is not the one to go on at."""

    async def main() -> None:
        session = RtcSession(config(world))
        await session.start()
        session._servers.add(SECOND)
        answered = asyncio.Event()

        async def link_pending(call: Call) -> None:
            call.answers += [(100, 1), (200, 2)]
            answered.set()
            await asyncio.sleep(ANSWER_TIMEOUT)

        world.placing = link_pending
        world.ends[-1][1].set()
        await answered.wait()
        assert session._newest is not None
        client = cast("Client", session._newest.login.client)
        world.gone()
        session.login_lost(cast("Any", client), DeviceTimeoutError("no answer"))
        await back(session, 2, LONGEST)
        await session.close()

    run_virtual(main())
    assert [step[1:] for step in rounded(world)] == [("login", SECOND), ("call", SECOND)]


def test_a_live_480_between_two_data_calls_does_not_leave_a_server_that_takes_the_login(
    world: World,
) -> None:
    """No login failed there, so the server keeps its login and CALL every 9 s."""

    async def main() -> None:
        session = RtcSession(config(world))
        await session.start()
        session._servers.add(SECOND)
        client = session.shared_login()[0]
        world.ends[-1][1].set()
        while session._newest is None or session._newest.login.current is not None:
            await asyncio.sleep(0.01)
        world.refusing = {FIRST}
        world.done.clear()
        session.call_refused(client, CallRefusedError("refused", code=480))
        await asyncio.sleep(600)
        world.refusing = set()
        await back(session, 2, 2 * failover_mod.RELOGIN_WAIT)
        await session.close()

    run_virtual(main())
    assert {address for _, _, address in world.done} == {FIRST}


def test_the_server_discover_led_to_has_had_its_turn() -> None:
    servers = servers_mod.ServerPool()
    servers.leave(FIRST, 100.0)
    assert servers.next_try(101.0) is None
    servers.logged_in(SECOND, 102.0)  # it refuses the CALL
    assert servers.next_try(103.0) == FIRST


def test_only_the_first_login_at_a_server_that_was_not_left_ends_the_search() -> None:
    servers = servers_mod.ServerPool()
    for tries, searching in ((1, False), (3, True)):
        servers.logged_in(FIRST, 50.0)
        servers.search(FIRST, stay=True)
        assert [servers.next_try(100.0 + n) for n in range(tries)] == [FIRST, None, FIRST][:tries]
        servers.logged_in(FIRST, 110.0)
        assert servers.searching is searching


@pytest.mark.parametrize(
    ("other_failed", "expected"), [(None, SECOND), (59.0, None), (60.0, SECOND)]
)
def test_a_server_that_is_left_names_the_next_sign_in(
    other_failed: float | None, expected: str | None
) -> None:
    """``other_failed``: seconds since the other server's failure; a recent one is no way out,
    but has its turn after DISCOVER. A taken CALL ends the search, a login does not."""
    servers = servers_mod.ServerPool()
    servers.add(SECOND)
    if other_failed is not None:
        servers.mark_failed(SECOND, 100.0 - other_failed)
    servers.logged_in(FIRST, 50.0)
    servers.leave(FIRST, 100.0)
    turns = [servers.next_try(101.0 + n) for n in range(5)]
    if expected:
        assert turns == [SECOND, None, FIRST, None, SECOND]
    else:
        assert turns == [None, SECOND, None, FIRST, None]
    assert (servers.searching, servers.failed) == (True, 1 if other_failed is None else 2)
    servers.leave(SECOND, 200.0)
    servers.logged_in(SECOND, 201.0)
    assert (servers.searching, servers.failed) == (True, 2)
    servers.found()
    assert not servers.searching
    assert servers.take_last_login(202.0) == SECOND
