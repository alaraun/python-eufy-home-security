"""``rtc/ice.py``: the aioice adapter, over real loopback ICE."""

from __future__ import annotations

import asyncio
import gc
import importlib.util
import inspect
import logging
import socket
import sys
from collections.abc import AsyncIterator, Callable
from dataclasses import asdict, replace
from types import SimpleNamespace
from typing import Any

import pytest

from eufy_home_security.exceptions import CommunicationError, MissingDependencyError, ProtocolError
from eufy_home_security.rtc import ice as ice_mod
from eufy_home_security.rtc.ice import (
    MAX_REMOTE_CANDIDATES,
    IceAgent,
    IceLinkCounts,
    IceTransport,
    candidate_type,
    link_counts_of,
    require_aioice,
    selected_pair_of,
)

from .test__tasks import converts_its_cancel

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
