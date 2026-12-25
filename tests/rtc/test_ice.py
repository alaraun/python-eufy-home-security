"""``rtc/ice.py``: the aioice adapter, over real loopback ICE."""

from __future__ import annotations

import asyncio
import gc
import importlib.util
import inspect
import logging
import os
import socket
import stat
import sys
from collections.abc import AsyncIterator, Callable
from dataclasses import asdict, replace
from types import SimpleNamespace
from typing import Any

import pytest

from eufy_home_security.exceptions import (
    CommunicationError,
    MissingDependencyError,
    ProtocolError,
    SignalingError,
)
from eufy_home_security.rtc import ice as ice_mod
from eufy_home_security.rtc.ice import (
    MAX_REMOTE_CANDIDATES,
    IceAgent,
    IceLinkCounts,
    IceTransport,
    candidate_type,
    hold_relay,
    link_counts_of,
    require_aioice,
    selected_pair_of,
)
from eufy_home_security.rtc.session import ICE_TIMEOUT

from .test__tasks import converts_its_cancel
from .turn_stand_in import TurnStandIn, make_station

needs_aioice = pytest.mark.skipif(
    importlib.util.find_spec("aioice") is None, reason="needs the rtc extra"
)


@pytest.fixture
def aioice() -> Any:
    return require_aioice()


@pytest.fixture
def loopback_only(monkeypatch: pytest.MonkeyPatch, aioice: Any) -> None:
    """Host candidates on 127.0.0.1 only (aioice leaves loopback out by default)."""
    monkeypatch.setattr(aioice.ice, "get_host_addresses", lambda **_kw: ["127.0.0.1"])


@pytest.fixture
def fast_stun(monkeypatch: pytest.MonkeyPatch, aioice: Any) -> None:
    """STUN retries every 20 ms, so a check left running shows within the test."""
    monkeypatch.setattr(aioice.stun, "RETRY_RTO", 0.02)


@pytest.fixture
async def loop_errors() -> AsyncIterator[list[dict[str, Any]]]:
    seen: list[dict[str, Any]] = []
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(lambda _loop, ctx: seen.append(ctx))
    yield seen
    loop.set_exception_handler(None)


@pytest.fixture
async def silent_port() -> AsyncIterator[int]:
    """A UDP port that receives the checks and never answers."""
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0)
    )
    yield transport.get_extra_info("sockname")[1]
    transport.close()


def check_tasks() -> list[asyncio.Task[Any]]:
    return [
        t
        for t in asyncio.all_tasks()
        if getattr(t.get_coro(), "__qualname__", "") == "Connection.check_start"
    ]


async def checking(port: int) -> IceTransport:
    """A client whose checks run against ``port`` (which never answers)."""
    client = IceTransport()
    client.add_remote_candidate(f"candidate:1 1 udp 2130706431 127.0.0.1 {port} typ host")
    await client.gather(local_ufrag="abcd", local_pwd="p" * 22, turn=None)
    return client


async def settled(errors: list[dict[str, Any]]) -> None:
    """Let timers of anything left running fire, then collect garbage."""
    await asyncio.sleep(0.3)
    gc.collect()
    await asyncio.sleep(0)
    assert errors == []


@needs_aioice
def test_aioices_gathering_bound_is_the_one_counted(aioice: Any) -> None:
    gather = inspect.signature(aioice.Connection.get_component_candidates)
    assert gather.parameters["timeout"].default == ice_mod.AIOICE_GATHER_TIMEOUT


@needs_aioice
async def test_a_timed_out_connect_then_close_leaves_no_check_running(
    loopback_only: None, fast_stun: None, silent_port: int, loop_errors: list[dict[str, Any]]
) -> None:
    """The session closes every attempt; the close stops the checks a timeout left."""
    client = await checking(silent_port)
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.3):
            await client.connect(remote_ufrag="wxyz", remote_pwd="q" * 22)
    await client.close()
    assert check_tasks() == []
    await settled(loop_errors)


@needs_aioice
async def test_close_during_the_checks_stops_them_and_fails_connect(
    loopback_only: None, fast_stun: None, silent_port: int, loop_errors: list[dict[str, Any]]
) -> None:
    client = await checking(silent_port)
    connect = asyncio.create_task(client.connect(remote_ufrag="wxyz", remote_pwd="q" * 22))
    await asyncio.sleep(0.2)
    assert check_tasks()  # the checks run
    await client.close()
    assert check_tasks() == []
    with pytest.raises(CommunicationError):
        async with asyncio.timeout(2):
            await connect
    await settled(loop_errors)


@needs_aioice
def test_the_transport_is_an_ice_agent() -> None:
    assert isinstance(IceTransport(), IceAgent)


def test_without_aioice_the_transport_names_the_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "aioice", None)
    with pytest.raises(MissingDependencyError) as caught:
        require_aioice()
    assert caught.value.extra == "rtc"
    with pytest.raises(MissingDependencyError):
        IceTransport()


async def connect_both(aioice: Any, client: IceTransport, device: Any, lines: list[str]) -> None:
    """Connect ``client`` (credentials ``abcd``, candidate ``lines``) and its ``device``."""
    for line in lines:
        await device.add_remote_candidate(aioice.Candidate.from_sdp(line[len("candidate:") :]))
    device.remote_username, device.remote_password = "abcd", "p" * 22
    async with asyncio.timeout(10):
        await asyncio.gather(
            client.connect(remote_ufrag=device.local_username, remote_pwd=device.local_password),
            device.connect(),
        )


@needs_aioice
async def test_the_controlled_client_connects_to_a_controlling_peer(
    loopback_only: None, aioice: Any
) -> None:
    client = IceTransport()
    device = aioice.Connection(ice_controlling=True, components=1, use_ipv6=False)
    try:
        await device.gather_candidates()
        for candidate in device.local_candidates:
            client.add_remote_candidate(f"a=candidate:{candidate.to_sdp()}")  # before gather
        lines = await client.gather(local_ufrag="abcd", local_pwd="p" * 22, turn=None)
        assert lines
        connection = client._connection
        assert connection is not None
        assert connection.ice_controlling is False  # the device controls
        assert connection._use_ipv6 is False
        assert (connection.local_username, connection.local_password) == ("abcd", "p" * 22)
        assert all(line.startswith("candidate:") for line in lines)
        await connect_both(aioice, client, device, lines)
        assert client.selected_pair() == ("host", "host")
        await client.send(b"to device")
        async with asyncio.timeout(5):
            assert await device.recv() == b"to device"
            await device.send(b"to client")
            assert await client.recv() == b"to client"
    finally:
        await client.close()
        await device.close()
    with pytest.raises(CommunicationError):
        await client.recv()


@needs_aioice
async def test_a_datagram_from_an_address_of_no_candidate_pair_is_not_taken(
    loopback_only: None, aioice: Any
) -> None:
    """Nothing authenticates a media packet, so its source address is the only check."""
    client = IceTransport()
    device = aioice.Connection(ice_controlling=True, components=1, use_ipv6=False)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stranger:
        stranger.bind(("127.0.0.1", 0))
        try:
            await device.gather_candidates()
            for candidate in device.local_candidates:
                client.add_remote_candidate(f"candidate:{candidate.to_sdp()}")
            lines = await client.gather(local_ufrag="abcd", local_pwd="p" * 22, turn=None)
            await connect_both(aioice, client, device, lines)
            assert client._connection is not None
            local = client._connection.local_candidates[0]
            stranger.sendto(b"\x80\x61 from a stranger", (local.host, local.port))
            await asyncio.sleep(0.05)  # the stranger's datagram is read first
            await device.send(b"\x80\x61 from the device")
            async with asyncio.timeout(5):
                assert await client.recv() == b"\x80\x61 from the device"
        finally:
            await client.close()
            await device.close()


@needs_aioice
async def test_failed_ice_checks_raise_a_communication_error(loopback_only: None) -> None:
    client = IceTransport()
    await client.gather(local_ufrag="abcd", local_pwd="p" * 22, turn=None)
    connection = client._connection
    assert connection is not None
    await connection.add_remote_candidate(None)  # end of candidates, none to check
    try:
        with pytest.raises(CommunicationError):
            async with asyncio.timeout(5):
                await client.connect(remote_ufrag="wxyz", remote_pwd="q" * 22)
    finally:
        await client.close()


@needs_aioice
async def test_before_gather_the_connection_is_not_there() -> None:
    client = IceTransport()
    with pytest.raises(CommunicationError):
        await client.send(b"x")
    with pytest.raises(CommunicationError):
        await client.connect(remote_ufrag="wxyz", remote_pwd="q" * 22)
    await client.close()


@needs_aioice
async def test_no_pair_is_selected_before_ice_connects(loopback_only: None) -> None:
    client = IceTransport()
    assert client.selected_pair() is None
    await client.gather(local_ufrag="abcd", local_pwd="p" * 22, turn=None)
    try:
        assert client.selected_pair() is None
    finally:
        await client.close()


@pytest.mark.parametrize(
    ("line", "kind"),
    [
        ("candidate:1 1 UDP 2130706431 192.0.2.1 9 typ host", "host"),
        ("candidate:2 1 UDP 1694498815 198.51.100.7 9 typ SRFLX raddr 0.0.0.0", "srflx"),
        ("candidate:3 1 UDP 1862270975 192.0.2.1 9 typ prflx", "prflx"),
        ("candidate:4 1 UDP 16777215 203.0.113.9 3478 typ relay", "relay"),
        ("candidate:5 1 UDP 1 192.0.2.1 9 typ someoneslabel", "other"),
        ("candidate:6 1 UDP 1 192.0.2.1 9", "other"),
    ],
)
def test_a_candidate_type_is_one_of_the_ice_types_or_other(line: str, kind: str) -> None:
    assert candidate_type(line) == kind


@needs_aioice
def test_an_unreadable_candidate_is_a_protocol_error() -> None:
    with pytest.raises(ProtocolError):
        IceTransport().add_remote_candidate("a=candidate:junk")


@needs_aioice
def test_a_tcp_candidate_is_ignored() -> None:
    client = IceTransport()
    client.add_remote_candidate("candidate:1 1 tcp 1 127.0.0.1 9 typ host tcptype passive")
    assert client._pending == []


@needs_aioice
def test_remote_candidates_are_capped() -> None:
    client = IceTransport()
    for port in range(MAX_REMOTE_CANDIDATES + 3):
        client.add_remote_candidate(f"candidate:1 1 udp 1 127.0.0.1 {port + 1} typ host")
    assert len(client._pending) == MAX_REMOTE_CANDIDATES


# ── the relay candidate only when no direct path answers ─────────────────────

HOLD, LAST = 0.2, 0.7


@pytest.fixture
def short_hold(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ice_mod, "RELAY_HOLD", HOLD)
    monkeypatch.setattr(ice_mod, "RELAY_LAST", LAST)


def sockets() -> int:
    """The process's open sockets."""
    count = 0
    for fd in os.listdir("/dev/fd"):  # Linux and macOS both list the descriptors there
        try:
            count += stat.S_ISSOCK(os.fstat(int(fd)).st_mode)
        except OSError:
            continue  # the listing's own descriptor
    return count


class Call:
    """A client whose relay candidate is held back, its TURN server and its station."""

    def __init__(self, turn: TurnStandIn) -> None:
        self.turn = turn
        self.client = IceTransport()
        self.station = make_station()
        self.loop = asyncio.get_running_loop()
        self.offered: list[tuple[str, float]] = []
        """The relay candidate's type and time, as it is handed over."""
        self.began = 0.0
        self.sockets = sockets()

    def take(self, lines: list[str]) -> None:
        assert lines
        assert self.turn.passed_on == 0  # silent until now
        self.offered += [(candidate_type(line), self.loop.time()) for line in lines]
        self.tell_station(lines)

    def tell_station(self, lines: list[str]) -> None:
        for line in lines:
            candidate = require_aioice().Candidate.from_sdp(line[len("candidate:") :])
            self._told = self.loop.create_task(self.station.add_remote_candidate(candidate))

    async def gather(self, *, hold: bool = True) -> list[str]:
        if hold:
            hold_relay(self.client, self.take)
        await self.station.gather_candidates()
        for candidate in self.station.local_candidates:
            self.client.add_remote_candidate(f"candidate:{candidate.to_sdp()}")
        lines = await self.client.gather(**OWN, turn=self.turn.server)
        self.station.relayed = self.turn.made
        return lines

    async def connect(self, lines: list[str]) -> None:
        """Both sides; the station knows ``lines``."""
        self.tell_station(lines)
        self.began = self.loop.time()
        station = self.loop.create_task(self.station.connect())
        try:
            async with asyncio.timeout(5):
                await self.start()
                await station
        finally:
            station.cancel()

    def start(self) -> Any:
        return self.client.connect(
            remote_ufrag=self.station.local_username, remote_pwd=self.station.local_password
        )

    @property
    def held_for(self) -> float:
        """Seconds from the begin of the checks to the relay candidate."""
        assert [kind for kind, _at in self.offered] == ["relay"]
        return self.offered[0][1] - self.began

    async def end(self) -> None:
        await self.client.close()
        await self.station.close()

    async def gone(self) -> None:
        """No task, socket or allocation is left."""
        await until(lambda: not self.turn.open and not running())
        self.turn.close()
        await until(lambda: sockets() < self.sockets)  # counted with the TURN server's


OWN = {"local_ufrag": "abcd", "local_pwd": "p" * 22}


@pytest.fixture
async def make_call(
    loopback_only: None, short_hold: None, loop_errors: list[dict[str, Any]]
) -> AsyncIterator[Callable[..., Any]]:
    """Every call made ends with no task, socket or allocation left."""
    made: list[Call] = []

    async def make(*args: Any, **kwargs: Any) -> Call:
        made.append(Call(await TurnStandIn(*args, **kwargs).start()))
        return made[-1]

    yield make
    for call in made:
        await call.end()
        await call.gone()
    await settled(loop_errors)


def running() -> list[str]:
    """The tasks of aioice and of the transport."""
    names = [getattr(t.get_coro(), "__qualname__", "") for t in asyncio.all_tasks()]
    owners = ("Connection.", "IceTransport.", "Turn", "relayed_candidate", "StunProtocol.")
    return [n for n in names if n.startswith(owners) and not n.startswith("TurnStandIn.")]


@needs_aioice
def test_the_hold_leaves_the_relay_time_within_the_sessions_bound() -> None:
    assert (ice_mod.RELAY_HOLD, ice_mod.RELAY_LAST) == (1.0, 8.0)
    assert ice_mod.RELAY_HOLD < ice_mod.RELAY_LAST < ICE_TIMEOUT / 2


@needs_aioice
async def test_a_working_direct_path_leaves_the_relay_unsent_and_silent(make_call: Any) -> None:
    """The allocation goes with the connect; the direct link stays."""
    call = await make_call()
    lines = await call.gather()
    assert [candidate_type(line) for line in lines] == ["host"]
    assert call.turn.open == 1
    await call.connect(lines)
    assert call.client.selected_pair() == ("host", "host")
    await until(lambda: not call.turn.open)
    await asyncio.sleep(HOLD + 0.05)
    assert (call.offered, call.turn.passed_on, set(call.station.heard)) == ([], 0, {"direct"})
    await call.station.send(b"direct")
    assert await call.client.recv() == b"direct"


@needs_aioice
async def test_the_hosts_are_known_only_once_the_turn_server_answered(make_call: Any) -> None:
    call = await make_call(delay=0.2)
    gather = asyncio.create_task(call.gather())
    await until(lambda: call.turn.asked_at)
    await asyncio.sleep(0.1)
    assert not gather.done()
    assert len(await gather) == 1
    assert len(call.turn.made) == 1


@needs_aioice
async def test_a_blocked_direct_path_gets_the_relay_after_the_hold(make_call: Any) -> None:
    call = await make_call()
    call.station.deaf_to = {"direct"}
    await call.gather()
    await call.connect([])
    assert HOLD <= call.held_for < LAST
    assert call.client.selected_pair()[0] == "relay"
    await call.station.send(b"to client")
    assert await call.client.recv() == b"to client"
    await call.client.send(b"to station")
    assert await call.station.recv() == b"to station"
    counts = counts_of(call.client)
    assert (counts.packets, counts.pair, counts.own_address) == (1, ("relay", "host"), False)
    heard = call.station.heard.count("direct")
    await asyncio.sleep(0.6)  # past aioice's first retry of a check
    assert call.station.heard.count("direct") == heard  # the direct side is closed


@needs_aioice
async def test_a_direct_path_that_answers_holds_the_relay_longer(make_call: Any) -> None:
    """The station answers the direct checks and never nominates that pair."""
    call = await make_call()
    call.station.passive_to = {"direct"}
    await call.gather()
    await call.connect([])
    assert LAST <= call.held_for < LAST + HOLD
    assert call.client.selected_pair()[0] == "relay"


@needs_aioice
async def test_a_direct_path_nominated_late_leaves_the_relay_unsent(make_call: Any) -> None:
    call = await make_call()
    call.station.passive_to = {"direct"}
    lines = await call.gather()
    call.loop.call_later(HOLD + 0.1, call.station.passive_to.clear)
    call.loop.call_later(HOLD + 0.1, call.tell_station, lines)
    await call.connect([])
    assert call.loop.time() - call.began > HOLD + 0.05
    assert call.client.selected_pair()[0] == "host"
    assert (call.offered, call.turn.passed_on) == ([], 0)


@needs_aioice
async def test_a_direct_path_nominated_after_the_release_wins(make_call: Any) -> None:
    call = await make_call()
    call.station.deaf_to = {"direct"}
    call.station.passive_to = {"relay"}
    lines = await call.gather()

    def take(relay: list[str]) -> None:
        call.offered += [(candidate_type(line), call.loop.time()) for line in relay]
        call.station.deaf_to.clear()
        call.tell_station(lines)

    hold_relay(call.client, take)
    await call.connect([])
    assert call.held_for >= HOLD
    assert call.client.selected_pair()[0] == "host"
    await until(lambda: not call.turn.open)
    await call.station.send(b"direct")
    assert await call.client.recv() == b"direct"


@needs_aioice
@pytest.mark.parametrize("script", ["silent", "refuses"])
async def test_a_turn_server_that_gives_no_relay_leaves_the_hosts(
    make_call: Any, aioice: Any, monkeypatch: pytest.MonkeyPatch, script: str
) -> None:
    """No error, nothing handed over, however long the direct path takes."""
    call = await make_call(script)
    call.station.deaf_to = {"direct"}
    with monkeypatch.context() as patched:
        patched.setattr(aioice.stun, "RETRY_RTO", 0.003)  # a silent server: given up in 0.4 s
        lines = await call.gather()
    assert [candidate_type(line) for line in lines] == ["host"]
    call.loop.call_later(HOLD + 0.1, call.station.deaf_to.clear)
    await call.connect(lines)
    assert call.client.selected_pair() == ("host", "host")
    assert call.offered == []


@needs_aioice
async def test_without_the_hook_the_relay_goes_out_with_the_hosts(
    make_call: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nothing is held back: the relay's checks start with the others."""
    monkeypatch.setattr(ice_mod, "RELAY_HOLD", 60.0)
    call = await make_call()
    call.station.deaf_to = {"direct"}
    lines = await call.gather(hold=False)
    assert [candidate_type(line) for line in lines] == ["host", "relay"]
    await call.connect(lines)
    assert call.client.selected_pair()[0] == "relay"
    assert call.offered == []


@needs_aioice
@pytest.mark.parametrize("path", ["direct", "relay"])
async def test_data_that_arrives_before_connect_returns_is_kept(make_call: Any, path: str) -> None:
    call = await make_call()
    if path == "relay":
        call.station.deaf_to = {"direct"}
    lines = await call.gather()
    call.tell_station(lines if path == "direct" else [])

    async def station() -> None:
        await call.station.connect()
        await call.station.send(b"early")

    sending = asyncio.create_task(station())
    async with asyncio.timeout(5):
        await call.start()
        assert await call.client.recv() == b"early"
        await sending


@needs_aioice
@pytest.mark.parametrize("known", ["before the gather", "after the release"])
async def test_a_station_candidate_reaches_the_relay_whenever_it_comes(
    make_call: Any, known: str
) -> None:
    """The station checks nothing by itself, so only our own pairs can connect."""
    call = await make_call()
    call.station.deaf_to = {"direct"}
    await call.station.gather_candidates()
    theirs = f"candidate:{call.station.local_candidates[0].to_sdp()}"

    def take(_lines: list[str]) -> None:
        if known == "after the release":
            call.loop.call_later(0.05, call.client.add_remote_candidate, theirs)

    hold_relay(call.client, take)
    if known == "before the gather":
        call.client.add_remote_candidate(theirs)
    await call.client.gather(**OWN, turn=call.turn.server)
    call.station.relayed = call.turn.made
    await call.connect([])
    assert call.client.selected_pair() == ("relay", "host")


STAGES = ["allocating", "held", "released", "up", "up over the relay"]


@needs_aioice
@pytest.mark.parametrize("ended_by", ["close", "cancel", "a cancelled close"])
@pytest.mark.parametrize("stage", STAGES)
async def test_an_end_at_any_stage_leaves_nothing(
    make_call: Any, loop_errors: list[dict[str, Any]], stage: str, ended_by: str
) -> None:
    """The close waits for no allocation under way; one made after it is deleted."""
    call = await make_call(delay=0.3 if stage == "allocating" else 0.0)
    if stage != "up":
        call.station.deaf_to = {"direct"}
    if stage == "released":
        call.station.deaf_to.add("relay")

    async def run() -> None:
        lines = await call.gather()
        await call.connect(lines if stage == "up" else [])

    task = asyncio.create_task(run())
    if stage == "allocating":
        await until(lambda: call.turn.asked_at)
    elif stage == "held":
        await until(lambda: call.station.heard)
    elif stage == "released":
        await until(lambda: call.turn.passed_on)
    else:
        await task
    if ended_by == "cancel":
        task.cancel()
        await asyncio.wait({task})
    elif ended_by == "a cancelled close":
        for turns in range(4):
            closing = asyncio.create_task(call.client.close())
            for _ in range(turns):
                await asyncio.sleep(0)
            closing.cancel()
            await asyncio.wait({closing})
    await call.client.close()
    assert (call.turn.open, check_tasks()) == (0, [])
    if stage == "allocating":
        assert call.turn.made == []
    await asyncio.wait({task})
    if not stage.startswith("up") and ended_by != "cancel":
        assert isinstance(task.exception(), CommunicationError)
    del task  # with what its error holds
    await call.end()
    await call.gone()
    await settled(loop_errors)


@needs_aioice
async def test_a_relayed_link_that_loses_consent_ends_as_a_direct_one(
    make_call: Any, quick_consent: None
) -> None:
    call = await make_call()
    call.station.deaf_to = {"direct"}
    await call.gather()
    await call.connect([])
    await call.station.close()
    with pytest.raises(CommunicationError):
        async with asyncio.timeout(5):
            await call.client.recv()
    counts = counts_of(call.client)
    assert (counts.consent_lost, counts.pair) == (True, ("relay", "host"))


@needs_aioice
@pytest.mark.parametrize("error", [SignalingError("not logged in"), OSError("no route")])
@pytest.mark.parametrize("path", ["relay", "direct"])
async def test_a_relay_candidate_that_could_not_be_sent_leaves_both_paths_open(
    make_call: Any, error: Exception, path: str
) -> None:
    """The station learns the relay's address from the client's checks."""
    call = await make_call()
    call.station.deaf_to = {"direct"}
    lines = await call.gather()

    def failing(_lines: list[str]) -> None:
        if path == "direct":
            call.station.deaf_to = {"relay"}
            call.tell_station(lines)
        raise error

    hold_relay(call.client, failing)
    await call.connect([])
    assert call.client.selected_pair()[0] == {"relay": "relay", "direct": "host"}[path]


@needs_aioice
async def test_any_other_error_of_the_taker_ends_the_connect(make_call: Any) -> None:
    call = await make_call()
    call.station.deaf_to = {"direct"}
    await call.gather()

    def failing(_lines: list[str]) -> None:
        raise RuntimeError("a fault")

    hold_relay(call.client, failing)
    with pytest.raises(RuntimeError, match="a fault"):
        await call.connect([])
    assert call.turn.passed_on == 0


@needs_aioice
async def test_a_gather_that_failed_as_its_caller_was_cancelled_is_read(
    aioice: Any, loop_errors: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing(**_kw: Any) -> list[str]:
        raise OSError("no interfaces")

    monkeypatch.setattr(aioice.ice, "get_host_addresses", failing)
    client = IceTransport()
    gather = asyncio.create_task(client.gather(**OWN, turn=None))
    await asyncio.sleep(0)  # the caller waits
    await asyncio.sleep(0)  # the gather failed; its caller has not run since
    assert not gather.done()
    gather.cancel()
    with pytest.raises(asyncio.CancelledError):
        await gather
    del gather
    await client.close()
    await settled(loop_errors)


@needs_aioice
async def test_a_failed_gather_of_the_hosts_is_raised_before_the_turn_server_answers(
    make_call: Any, aioice: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing(**_kw: Any) -> list[str]:
        raise OSError("no interfaces")

    call = await make_call(delay=0.3)
    await call.station.gather_candidates()
    monkeypatch.setattr(aioice.ice, "get_host_addresses", failing)
    hold_relay(call.client, call.take)
    with pytest.raises(OSError, match="no interfaces"):
        await call.client.gather(**OWN, turn=call.turn.server)
    assert call.turn.made == []


def test_an_agent_that_cannot_hold_its_relay_is_left_alone() -> None:
    taken: list[Any] = []
    hold_relay(object(), print)
    hold_relay(SimpleNamespace(on_relay_candidate=taken.append), print)
    assert taken == [print]


class _InstantConnection:
    """An aioice connection stand-in whose checks succeed at once."""

    def __init__(self) -> None:
        self._check_list: list[Any] = []
        self.remote_username: str | None = None
        self.remote_password: str | None = None
        self.closed = False

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        self.closed = True


@needs_aioice
async def test_a_close_after_the_checks_ended_but_before_connect_returns_fails_it() -> None:
    client = IceTransport()
    client._connection = _InstantConnection()  # type: ignore[assignment]
    connect = asyncio.create_task(client.connect(remote_ufrag="wxyz", remote_pwd="q" * 22))
    await asyncio.sleep(0)  # connect waits for its checks
    checks = client._checks
    assert checks is not None
    await asyncio.sleep(0)  # the checks ended; connect has not run since
    assert checks.done()
    assert not connect.done()
    await client.close()
    with pytest.raises(CommunicationError):
        await connect


class _FailingConnection(_InstantConnection):
    """An aioice connection stand-in whose checks fail at once."""

    async def connect(self) -> None:
        raise ConnectionError("ICE negotiation failed")


@needs_aioice
async def test_a_cancel_after_the_checks_failed_but_before_connect_returns_reads_them(
    loop_errors: list[dict[str, Any]],
) -> None:
    """The checks end with an error after connect was cancelled, before it resumed: the
    cancel is raised and the checks' error is read, nothing reaches the loop's handler."""
    client = IceTransport()
    client._connection = _FailingConnection()  # type: ignore[assignment]
    connect = asyncio.create_task(client.connect(remote_ufrag="wxyz", remote_pwd="q" * 22))
    await asyncio.sleep(0)  # connect waits for its checks
    checks = client._checks
    assert checks is not None
    await asyncio.sleep(0)  # the checks failed; connect has not run since
    assert checks.done()
    assert not connect.done()
    connect.cancel()
    with pytest.raises(asyncio.CancelledError):
        await connect
    del checks, connect
    gc.collect()
    await asyncio.sleep(0)
    assert loop_errors == []
    await client.close()


class _ConvertingConnection(_InstantConnection):
    """An aioice connection stand-in whose checks run until cancelled, then fail."""

    async def connect(self) -> None:
        await converts_its_cancel()


@needs_aioice
@pytest.mark.parametrize("by", ["close", "cancel"])
async def test_checks_that_fail_on_their_cancel_are_read(
    loop_errors: list[dict[str, Any]], caplog: pytest.LogCaptureFixture, by: str
) -> None:
    """The checks turn the cancel of a close() or of connect()'s caller into an error: the
    error is read and logged at DEBUG, nothing reaches the loop's exception handler."""
    caplog.set_level(logging.DEBUG, logger=ice_mod.__name__)
    client = IceTransport()
    client._connection = _ConvertingConnection()  # type: ignore[assignment]
    connect = asyncio.create_task(client.connect(remote_ufrag="wxyz", remote_pwd="q" * 22))
    await asyncio.sleep(0)  # connect waits for its checks
    await asyncio.sleep(0)  # the checks run
    assert client._checks is not None
    if by == "close":
        await client.close()
        with pytest.raises(CommunicationError):
            await connect
    else:
        connect.cancel()
        with pytest.raises(asyncio.CancelledError):
            await connect
        await client.close()
    del connect
    gc.collect()
    await asyncio.sleep(0)
    assert loop_errors == []
    assert [(r.levelno, r.getMessage()) for r in caplog.records if r.name == ice_mod.__name__] == [
        (logging.DEBUG, "RTC ICE checks failed: ValueError('cancel turned into an error')")
    ]


class _ConvertingAdds(_InstantConnection):
    """An aioice connection stand-in whose candidate adds run until cancelled, then fail."""

    async def add_remote_candidate(self, _candidate: Any) -> None:
        await converts_its_cancel()


@needs_aioice
async def test_a_candidate_add_that_fails_on_the_close_is_logged_once(
    loop_errors: list[dict[str, Any]], caplog: pytest.LogCaptureFixture
) -> None:
    """A candidate add has its own reader: close() leaves its error to it, one DEBUG line."""
    caplog.set_level(logging.DEBUG, logger=ice_mod.__name__)
    client = IceTransport()
    client._connection = _ConvertingAdds()  # type: ignore[assignment]
    client.add_remote_candidate("candidate:1 1 udp 2130706431 127.0.0.1 9 typ host")
    await asyncio.sleep(0)  # the add runs
    await client.close()
    gc.collect()
    await asyncio.sleep(0)
    assert loop_errors == []
    assert [(r.levelno, r.getMessage()) for r in caplog.records if r.name == ice_mod.__name__] == [
        (logging.DEBUG, "RTC remote candidate not added: cancel turned into an error")
    ]


# ── what a link's ICE counted ────────────────────────────────────────────────


async def until(check: Callable[[], object], timeout: float = 5.0) -> None:
    async with asyncio.timeout(timeout):
        while not check():
            await asyncio.sleep(0.01)


def counts_of(client: IceTransport) -> IceLinkCounts:
    counts = client.link_counts()
    assert counts is not None
    return counts


@pytest.fixture
def quick_consent(monkeypatch: pytest.MonkeyPatch, aioice: Any) -> None:
    """A consent check every 0.08 to 0.12 s, an answer awaited 0.05 s."""
    monkeypatch.setattr(aioice.ice, "CONSENT_INTERVAL", 0.1)
    monkeypatch.setattr(aioice.stun, "RETRY_RTO", 0.05)


async def linked(aioice: Any) -> tuple[IceTransport, Any]:
    """A connected client and its device's aioice connection."""
    client = IceTransport()
    device = aioice.Connection(ice_controlling=True, components=1, use_ipv6=False)
    await device.gather_candidates()
    for candidate in device.local_candidates:
        client.add_remote_candidate(f"candidate:{candidate.to_sdp()}")
    lines = await client.gather(local_ufrag="abcd", local_pwd="p" * 22, turn=None)
    assert client.link_counts() is None  # nothing to count before ICE connects
    await connect_both(aioice, client, device, lines)
    return client, device


@needs_aioice
async def test_a_links_counts_are_its_consent_checks_and_its_data_packets(
    loopback_only: None, quick_consent: None, aioice: Any
) -> None:
    """The checks before the connect count as neither, nor does any STUN packet; the counts
    stay readable after the close."""
    client, device = await linked(aioice)
    try:
        assert client.link_counts() == IceLinkCounts(pair=("host", "host"), own_address=False)
        for _ in range(3):
            await device.send(b"data")
            await client.recv()
        await until(lambda: counts_of(client).checks_answered >= 2)
        counts = counts_of(client)
        assert counts.checks_answered <= counts.checks_sent
        assert counts.packets == 3
        assert counts.answered_at is not None
        assert counts.packet_at is not None
        assert counts.packet_at < counts.answered_at
    finally:
        await client.close()
        await device.close()
    kept = counts_of(client)
    assert (kept.packets, kept.pair, kept.consent_lost) == (3, ("host", "host"), False)
    assert kept.checks_answered >= counts.checks_answered


@needs_aioice
async def test_the_time_of_an_answer_is_taken_without_anyone_reading_the_counts(
    loopback_only: None, quick_consent: None, aioice: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ice_mod, "COUNT_INTERVAL", 0.02)
    client, device = await linked(aioice)
    loop = asyncio.get_running_loop()
    try:
        await device.send(b"data")
        await client.recv()
        await asyncio.sleep(0.3)
        await device.close()
        gone = loop.time()
        await asyncio.sleep(0.3)
        counts = counts_of(client)
        assert counts.answered_at is not None
        assert counts.packet_at is not None
        assert counts.packet_at < counts.answered_at < gone + 0.1
        assert counts.packet_at < gone - 0.1
    finally:
        await client.close()


@needs_aioice
@pytest.mark.parametrize("cause", ["consent", "socket"])
async def test_only_a_link_the_consent_checks_ended_counts_as_consent_lost(
    loopback_only: None, quick_consent: None, aioice: Any, cause: str
) -> None:
    client, device = await linked(aioice)
    try:
        if cause == "consent":
            await device.close()
        else:
            assert client._connection is not None
            client._connection._protocols[0].transport.abort()
        with pytest.raises(CommunicationError):
            async with asyncio.timeout(5):
                await client.recv()
        counts = counts_of(client)
        assert counts.consent_lost is (cause == "consent")
        assert (counts.pair, counts.own_address) == (("host", "host"), False)
    finally:
        await client.close()
        await device.close()
    assert client.link_counts() == counts  # the close changes nothing


class _ScriptedConnection(_InstantConnection):
    """An aioice connection stand-in with the pair statistics a test sets."""

    def __init__(self, *own: Any) -> None:
        super().__init__()
        self.local_candidates = list(own)
        self.pairs: list[Any] = []
        self.reads = 0

    def get_statistics(self) -> list[Any]:
        self.reads += 1
        return [replace(pair) for pair in self.pairs]

    async def recv(self) -> bytes:
        return b"data"


def candidate(aioice: Any, host: str, port: int, kind: str = "host") -> Any:
    return aioice.Candidate("1", 1, "udp", 1, host, port, kind)


async def scripted(aioice: Any, remote: Any) -> tuple[IceTransport, _ScriptedConnection, Any]:
    """A connected client over a scripted connection with one selected pair to ``remote``."""
    own = candidate(aioice, "192.0.2.1", 7000)
    connection = _ScriptedConnection(own)
    pair = aioice.ice.CandidatePairStats(
        local_candidate=own, remote_candidate=remote, selected=True, responses_received=2
    )
    connection.pairs.append(pair)
    client = IceTransport()
    client._connection = connection  # type: ignore[assignment]
    await client.connect(remote_ufrag="wxyz", remote_pwd="q" * 22)
    return client, connection, pair


@needs_aioice
async def test_the_counts_go_on_when_ice_moves_to_another_pair(
    aioice: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Checks and answers of both pairs add up; the types are the newer pair's. A datagram
    counts whichever pair it came on."""
    now = 100.0
    monkeypatch.setattr(ice_mod, "time", SimpleNamespace(monotonic=lambda: now))
    remote = candidate(aioice, "192.0.2.9", 7000, "prflx")
    client, connection, first = await scripted(aioice, remote)
    first.consent_requests_sent, first.responses_received = 2, 4
    now = 105.0
    await client.recv()
    now = 110.0
    assert client.link_counts() == IceLinkCounts(
        checks_sent=2,
        checks_answered=2,
        answered_at=110.0,
        packets=1,
        packet_at=105.0,
        pair=("host", "prflx"),
        own_address=False,
    )
    first.selected = False
    second = aioice.ice.CandidatePairStats(
        local_candidate=first.local_candidate,
        remote_candidate=candidate(aioice, "203.0.113.9", 3478, "relay"),
        selected=True,
        responses_received=3,  # to the checks that chose it
    )
    connection.pairs.append(second)
    now = 120.0
    assert counts_of(client).answered_at == 110.0
    await client.recv()
    second.consent_requests_sent, second.responses_received = 1, 4
    now = 130.0
    assert client.link_counts() == IceLinkCounts(
        checks_sent=3,
        checks_answered=3,
        answered_at=130.0,
        packets=2,
        packet_at=120.0,
        pair=("host", "relay"),
        own_address=False,
    )
    await client.close()


@needs_aioice
@pytest.mark.parametrize(
    ("host", "port", "own"),
    [("192.0.2.1", 7000, True), ("192.0.2.1", 7001, False), ("192.0.2.9", 7000, False)],
)
async def test_a_remote_address_is_our_own_when_a_local_candidate_has_its_host_and_port(
    aioice: Any, host: str, port: int, own: bool
) -> None:
    client, _connection, _pair = await scripted(aioice, candidate(aioice, host, port))
    counts = counts_of(client)
    assert counts.own_address is own
    assert host not in repr(counts) + repr(asdict(counts))
    await client.close()


@needs_aioice
async def test_statistics_that_cannot_be_read_give_no_counts_and_raise_nothing(
    aioice: Any, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    caplog.set_level(logging.DEBUG, logger=ice_mod.__name__)
    monkeypatch.setattr(ice_mod, "COUNT_INTERVAL", 0.01)

    def unreadable(_self: Any) -> Any:
        raise AttributeError("no statistics for 192.0.2.1")

    monkeypatch.setattr(_ScriptedConnection, "get_statistics", unreadable)
    client, connection, _pair = await scripted(aioice, candidate(aioice, "192.0.2.9", 1))
    await asyncio.sleep(0.05)
    assert client.link_counts() is None
    await client.close()
    assert connection.closed
    assert client.link_counts() is None
    assert [r.getMessage() for r in caplog.records if r.name == ice_mod.__name__] == [
        "RTC ICE statistics not read: AttributeError"
    ]


@needs_aioice
@pytest.mark.parametrize("ended_by", ["close", "consent"])
async def test_nothing_reads_the_statistics_after_the_link_ended(
    aioice: Any, monkeypatch: pytest.MonkeyPatch, ended_by: str
) -> None:
    monkeypatch.setattr(ice_mod, "COUNT_INTERVAL", 0.01)
    client, connection, pair = await scripted(aioice, candidate(aioice, "192.0.2.9", 1))
    await until(lambda: connection.reads >= 3)
    if ended_by == "close":
        await client.close()
    else:
        pair.selected = False
        await asyncio.sleep(0.05)
    before = connection.reads
    await asyncio.sleep(0.05)
    assert connection.reads == before
    await client.close()


class _RacingConnection(_ScriptedConnection):
    """One side of a held relay whose checks end when ``ends`` does, with its error if any."""

    def __init__(self, ends: asyncio.Future[None], *own: Any) -> None:
        super().__init__(*own)
        self.ends = ends

    async def connect(self) -> None:
        await asyncio.shield(self.ends)


@pytest.fixture
async def racing(
    aioice: Any, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[tuple[IceTransport, _RacingConnection, _RacingConnection]]:
    """A gathered client over a scripted host side and a scripted relay side."""
    monkeypatch.setattr(ice_mod, "RELAY_HOLD", 0.0)
    loop = asyncio.get_running_loop()
    hosts = _RacingConnection(loop.create_future(), candidate(aioice, "192.0.2.1", 7000))
    relay = _RacingConnection(loop.create_future(), candidate(aioice, "203.0.113.9", 1, "relay"))
    client = IceTransport()
    client._connection, client._relay = hosts, relay  # type: ignore[assignment]
    yield client, hosts, relay
    await client.close()
    assert (hosts.closed, relay.closed) == (True, True)


async def released(client: IceTransport) -> asyncio.Task[None]:
    """The client's connect, once it handed its relay candidate over."""
    taken: list[str] = []
    hold_relay(client, taken.extend)
    connect = asyncio.create_task(client.connect(remote_ufrag="wxyz", remote_pwd="q" * 22))
    await until(lambda: taken)
    await asyncio.sleep(0.01)  # the relay's checks run
    return connect


@needs_aioice
async def test_the_direct_side_wins_when_both_are_nominated_at_once(racing: Any) -> None:
    client, hosts, relay = racing
    connect = await released(client)
    relay.ends.set_result(None)
    hosts.ends.set_result(None)
    await connect
    assert client._connection is hosts


@needs_aioice
async def test_checks_fail_only_when_both_sides_do(racing: Any) -> None:
    client, hosts, relay = racing
    connect = await released(client)
    hosts.ends.set_exception(ConnectionError("ICE negotiation failed"))
    await asyncio.sleep(0.01)
    assert not connect.done()
    relay.ends.set_exception(ConnectionError("ICE negotiation failed"))
    with pytest.raises(CommunicationError, match="did not connect"):
        await connect


@needs_aioice
async def test_failed_direct_checks_release_the_relay_at_once(
    racing: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, hosts, relay = racing
    monkeypatch.setattr(ice_mod, "RELAY_HOLD", 60.0)
    hosts.ends.set_exception(ConnectionError("ICE negotiation failed"))
    connect = await released(client)
    relay.ends.set_result(None)
    await connect
    assert client._connection is relay


@needs_aioice
async def test_a_relayed_link_to_one_of_our_host_addresses_is_to_our_own(
    racing: Any, aioice: Any
) -> None:
    client, _hosts, relay = racing
    connect = await released(client)
    relay.pairs.append(
        aioice.ice.CandidatePairStats(
            local_candidate=relay.local_candidates[0],
            remote_candidate=candidate(aioice, "192.0.2.1", 7000),
            selected=True,
        )
    )
    relay.ends.set_result(None)
    await connect
    assert counts_of(client).own_address is True


def test_an_agent_without_counts_or_with_failing_ones_has_none() -> None:
    def failing() -> Any:
        raise RuntimeError("192.0.2.1")

    assert link_counts_of(object()) is None
    assert link_counts_of(SimpleNamespace(link_counts=failing)) is None
    assert link_counts_of(SimpleNamespace(link_counts=lambda: {"checks_sent": 1})) is None
    counts = IceLinkCounts(checks_sent=1)
    assert link_counts_of(SimpleNamespace(link_counts=lambda: counts)) is counts


def test_a_selected_pair_names_ice_types_only() -> None:
    agent = SimpleNamespace(selected_pair=lambda: ("host", "192.0.2.1"))
    assert selected_pair_of(agent) == ("host", "other")


@needs_aioice
async def test_the_close_takes_the_counts_once_more(aioice: Any) -> None:
    client, _connection, pair = await scripted(aioice, candidate(aioice, "192.0.2.9", 1))
    pair.consent_requests_sent, pair.responses_received = 1, 3
    await client.close()
    kept = counts_of(client)
    assert (kept.checks_sent, kept.checks_answered, kept.consent_lost) == (1, 1, False)


@needs_aioice
async def test_a_pair_first_seen_after_its_first_check_counts_no_more_answers_than_checks(
    aioice: Any,
) -> None:
    """The answers to the checks that chose the pair cannot be told from the others then."""
    client, connection, first = await scripted(aioice, candidate(aioice, "192.0.2.9", 1))
    connection.pairs.append(
        aioice.ice.CandidatePairStats(
            local_candidate=first.local_candidate,
            remote_candidate=candidate(aioice, "203.0.113.9", 3478, "relay"),
            consent_requests_sent=1,
            responses_received=4,
        )
    )
    counts = counts_of(client)
    assert (counts.checks_sent, counts.checks_answered) == (1, 1)
    await client.close()


def test_the_pair_of_an_agents_counts_names_ice_types_only() -> None:
    counts = IceLinkCounts(checks_sent=1, pair=("host", "192.0.2.1 5000"))
    read = link_counts_of(SimpleNamespace(link_counts=lambda: counts))
    assert read == IceLinkCounts(checks_sent=1, pair=("host", "other"))
    odd = IceLinkCounts(checks_sent=1, pair=("host",))  # type: ignore[arg-type]
    read = link_counts_of(SimpleNamespace(link_counts=lambda: odd))
    assert read == IceLinkCounts(checks_sent=1)


@needs_aioice
async def test_the_answers_to_the_connects_own_checks_are_no_consent_answers(aioice: Any) -> None:
    """Two of the three answers came before the first consent check: one of two is answered."""
    client, _connection, pair = await scripted(aioice, candidate(aioice, "192.0.2.9", 1))
    pair.consent_requests_sent, pair.responses_received = 2, 3
    counts = counts_of(client)
    assert (counts.checks_sent, counts.checks_answered) == (2, 1)
    await client.close()


@needs_aioice
async def test_the_losing_sides_checks_end_before_it_closes(
    racing: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """aioice leaves its consent task behind when it closes beside a running connect."""
    client, hosts, relay = racing
    checking: list[bool] = []
    at_close: list[bool] = []

    async def connect() -> None:
        checking.append(True)
        try:
            await asyncio.Event().wait()
        finally:
            checking.clear()

    close = relay.close

    async def closing() -> None:
        at_close.append(bool(checking))
        await close()

    monkeypatch.setattr(relay, "connect", connect)
    monkeypatch.setattr(relay, "close", closing)
    connecting = await released(client)
    assert checking
    hosts.ends.set_result(None)
    await connecting
    await until(lambda: at_close)
    assert at_close == [False]


@needs_aioice
@pytest.mark.parametrize("cancelled", [False, True])
async def test_failing_closes_of_both_sides_are_raised_once_and_all_read(
    aioice: Any, loop_errors: list[dict[str, Any]], cancelled: bool
) -> None:
    class Failing(_ScriptedConnection):
        async def close(self) -> None:
            await asyncio.sleep(0.01)
            raise OSError("not closed")

    client = IceTransport()
    hosts: Any = Failing(candidate(aioice, "192.0.2.1", 7000))
    relay: Any = Failing(candidate(aioice, "203.0.113.9", 1, "relay"))
    client._connection, client._relay = hosts, relay
    closing = asyncio.create_task(client.close())
    await asyncio.sleep(0)
    if cancelled:
        closing.cancel()
    await asyncio.wait({closing})
    assert closing.cancelled() is cancelled
    if not cancelled:
        assert isinstance(closing.exception(), OSError)
    await asyncio.sleep(0.03)
    del client, closing
    await settled(loop_errors)
