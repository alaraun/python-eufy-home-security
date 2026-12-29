"""The WebRTC signaling client against the loopback fake server."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import gc
import logging
import socket
import time
from collections.abc import AsyncIterator, Callable
from typing import Any, cast

import pytest

from eufy_home_security._logging import redact_serial
from eufy_home_security.exceptions import (
    CallRefusedError,
    DeviceTimeoutError,
    ProtocolError,
    SignalingError,
)
from eufy_home_security.rtc import client as client_mod
from eufy_home_security.rtc import codec
from eufy_home_security.rtc import signaling as signaling_mod
from eufy_home_security.rtc.client import MAX_CALL_EVENTS, Call, CallEvent, SignalingClient
from eufy_home_security.rtc.codec import CallBody, CallKind, Header, MessageBody, MessageType
from eufy_home_security.rtc.config import ServerInfo
from eufy_home_security.rtc.sdp import SdpInfo
from eufy_home_security.rtc.session import FileCandidates
from eufy_home_security.rtc.signaling import CallEventKind
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.rtc import (
    CONTACT,
    DEVICE_CANDIDATE,
    TURN,
    FakeRtcServer,
    Received,
    rtc_config,
)
from tests.loopback import needs_second_loopback

from .test__tasks import converts_its_cancel

INFO = SdpInfo.generate("m" * 16, "n" * 12, data_channel=True)


@pytest.fixture
async def fake() -> AsyncIterator[FakeRtcServer]:
    server = await FakeRtcServer().start()
    yield server
    await server.close()
    assert server.refused == []


@pytest.fixture
async def make_client(
    fake: FakeRtcServer,
) -> AsyncIterator[Callable[..., SignalingClient]]:
    made: list[SignalingClient] = []

    def make(**kwargs: Any) -> SignalingClient:
        config = kwargs.pop("config", rtc_config())
        client = SignalingClient(config, port=fake.port, **kwargs)
        made.append(client)
        return client

    yield make
    for client in made:
        await client.close()


async def until(check: Callable[[], object], timeout: float = 3.0) -> None:
    async with asyncio.timeout(timeout):
        while not check():
            await asyncio.sleep(0.01)


async def logged_in(make_client: Callable[..., SignalingClient], **kwargs: Any) -> SignalingClient:
    client = make_client(**kwargs)
    await client.open()
    await client.discover()
    await client.login()
    return client


# ── DISCOVER and LOGIN ───────────────────────────────────────────────────────


async def test_a_login_runs_the_key_exchange_and_reports_its_server(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    servers: list[ServerInfo] = []
    client = make_client(
        config=rtc_config(signaling_domain="signal.example.com"),
        on_server_info=servers.append,
    )
    await client.open()
    assert await client.discover() == "127.0.0.1"
    await client.login()
    assert client.logged_in
    assert client.contact_id == CONTACT
    assert client._session_key == fake.sessions[CONTACT]
    logins = fake.of_type(MessageType.LOGIN)
    assert [r.header.body_type for r in logins] == [
        codec.BodyType.NONE,
        codec.BodyType.KEY_EXCHANGE,
    ]
    [server] = servers
    assert (server.ip, server.port, server.domain) == ("127.0.0.1", fake.port, "signal.example.com")
    assert server.last_used_timestamp > 0
    assert server.last_fail_timestamp == 0


async def test_a_refused_login_raises_with_its_code_and_reports_the_failure(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    fake.refuse_login = True
    servers: list[ServerInfo] = []
    client = make_client(on_server_info=servers.append)
    await client.open()
    with pytest.raises(SignalingError) as caught:
        await client.login()
    assert caught.value.code == 401
    assert not client.logged_in
    [server] = servers
    assert server.last_fail_timestamp > 0
    assert server.last_used_timestamp == 0


async def test_an_unanswered_login_is_sent_again(
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_mod, "login_retry_delays", lambda _rng: [0.2] * 4)
    fake.drop_logins = 1
    client = make_client()
    await client.open()
    await client.login()
    assert len(fake.of_type(MessageType.LOGIN)) == 3


@pytest.mark.parametrize("offset", [-60, -1, 0, 1, 60])
async def test_a_login_works_whatever_the_servers_clock_says(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], offset: int
) -> None:
    fake.clock_offset = offset
    async with asyncio.timeout(3):
        client = await logged_in(make_client)
        call = await client.call(CallKind.PRIV1, sdp_info=INFO)
        await call.wait_answer(3)
    assert len(fake.of_type(MessageType.LOGIN)) == 2


async def test_a_login_works_when_the_second_turns_before_the_401(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    sent = 1_789_000_000.95
    fake.clock_offset = sent + 0.1 - time.time()
    async with asyncio.timeout(3):
        await logged_in(make_client, clock=lambda: sent)
    asked, exchanged = (r.header.packet_id for r in fake.of_type(MessageType.LOGIN))
    assert (asked, exchanged) == (1_789_000_000, 1_789_000_001)


@pytest.mark.parametrize("behind", [1, 2])
async def test_a_late_401_to_an_earlier_send_answers_no_later_request(
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    monkeypatch: pytest.MonkeyPatch,
    behind: int,
) -> None:
    """The first LOGIN's 401 arrives right before the answer to the re-send (``behind`` 1) or
    to the key exchange (2)."""
    monkeypatch.setattr(client_mod, "login_retry_delays", lambda _rng: [0.3] * 4)
    login = fake._login
    seen: list[tuple[Any, ...]] = []

    def held(*args: Any) -> None:
        seen.append(args)
        if len(seen) == behind + 1:
            login(*seen[0])
        if len(seen) > 1:
            login(*args)

    monkeypatch.setattr(fake, "_login", held)
    client = make_client()
    await client.open()
    async with asyncio.timeout(3):
        await client.login()
    assert client._session_key == fake.sessions[CONTACT]
    assert [len(body) > 0 for _, body, _ in seen] == [False, False, True]


@pytest.mark.parametrize("field", ["message_type", "counter", "route"])
async def test_an_answer_to_another_request_is_not_the_logins(
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    monkeypatch: pytest.MonkeyPatch,
    field: str,
) -> None:
    challenge = fake._challenge

    def after_a_stray(header: Header, reply: Any) -> None:
        stray = {field: getattr(header, field) ^ 1}  # stays within the field's width
        reply(dataclasses.replace(header, **stray).response(500), b"")
        challenge(header, reply)

    monkeypatch.setattr(fake, "_challenge", after_a_stray)
    async with asyncio.timeout(3):
        await logged_in(make_client)


async def test_a_login_never_answered_times_out(
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_mod, "login_retry_delays", lambda _rng: [0.05] * 4)
    fake.drop_logins = 99
    servers: list[ServerInfo] = []
    client = make_client(on_server_info=servers.append)
    await client.open()
    with pytest.raises(DeviceTimeoutError):
        await client.login()
    assert len(fake.of_type(MessageType.LOGIN)) == 4
    assert servers[0].last_fail_timestamp > 0


async def test_discover_refuses_a_server_named_by_host_name(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    fake.server_addr = "signal.example.com"
    client = make_client()
    await client.open()
    with pytest.raises(ProtocolError):
        await client.discover()


async def test_discover_moves_to_the_named_server(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    fake.server_addr = "127.0.0.2"
    client = make_client()
    await client.open()
    assert await client.discover() == "127.0.0.2"
    assert client.server == "127.0.0.2"


async def test_an_unanswered_discover_times_out_after_its_attempts(
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert client_mod.DISCOVER_WAITS == (4.0, 16.0)
    monkeypatch.setattr(client_mod, "DISCOVER_WAITS", (0.05, 0.2))
    fake.drop_discovers = 99
    client = make_client()
    await client.open()
    began = time.monotonic()
    with pytest.raises(DeviceTimeoutError):
        await client.discover()
    assert 0.24 <= time.monotonic() - began < 1
    assert len(fake.of_type(MessageType.DISCOVER)) == 2


async def test_a_discover_answered_on_its_last_attempt_succeeds(
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_mod, "DISCOVER_WAITS", (0.05, 0.2))
    fake.drop_discovers = 1
    client = make_client()
    await client.open()
    assert await client.discover() == "127.0.0.1"


def test_a_host_name_as_signaling_host_is_refused() -> None:
    with pytest.raises(ProtocolError):
        SignalingClient(rtc_config(host="signal.example.com"))


# ── messages ─────────────────────────────────────────────────────────────────


async def test_the_client_sends_no_message_of_its_own(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await call.wait_answer(3)
    await asyncio.sleep(0.3)
    assert fake.of_type(MessageType.MESSAGE) == []
    assert not [t for t in asyncio.all_tasks() if "ping" in repr(t.get_coro())]


async def test_a_device_message_is_answered_with_the_clients_own_dynamic_id(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    addr = fake.of_type(MessageType.LOGIN)[-1].addr
    fake.device_message(addr)
    fake.device_message(addr)
    await until(lambda: len(_responses(fake, MessageType.MESSAGE)) == 2)
    ids = [r.payload["eufy_client_dynamic_id"] for r in _responses(fake, MessageType.MESSAGE)]
    assert ids == [client.dynamic_id, client.dynamic_id]


async def test_a_device_message_on_a_call_socket_is_answered_there(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    await call.wait_answer(3)
    addr = fake.of_type(MessageType.CALL)[-1].addr
    assert addr != fake.of_type(MessageType.LOGIN)[-1].addr
    fake.device_message(addr)
    await until(lambda: _responses(fake, MessageType.MESSAGE) or fake.refused)
    assert fake.refused == []
    assert _responses(fake, MessageType.MESSAGE)[0].addr == addr


@needs_second_loopback
async def test_a_datagram_from_another_address_is_dropped(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    addr = fake.of_type(MessageType.LOGIN)[-1].addr
    header = Header(
        message_type=MessageType.MESSAGE,
        packet_id=5,
        serial="T8030P2000012345",
        encrypted=False,
        body_type=codec.BodyType.MESSAGE,
    )
    packet = codec.obfuscate(codec.encode_packet(header, MessageBody(0, 2, 0x66, CONTACT).encode()))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind(("127.0.0.2", 0))
        other.sendto(packet, addr)
        await asyncio.sleep(0.1)
    assert _responses(fake, MessageType.MESSAGE) == []
    fake.send(header, MessageBody(0, 2, 0x66, CONTACT).encode(), addr)  # the server's own
    await until(lambda: len(_responses(fake, MessageType.MESSAGE)) == 1)
    assert client.logged_in


async def test_the_rediscover_flag_runs_discover_and_a_login_that_can_call(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    addr = fake.of_type(MessageType.LOGIN)[-1].addr
    fake.received.clear()
    fake.device_message(addr, flags=codec.FLAG_REDISCOVER)
    await until(lambda: fake.of_type(MessageType.LOGIN) and client._rediscover_task is None)
    assert MessageType.DISCOVER in fake.kinds()
    assert [r.header.body_type for r in fake.of_type(MessageType.LOGIN)] == [
        codec.BodyType.NONE,
        codec.BodyType.KEY_EXCHANGE,
    ]
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    assert (await call.wait_answer(3))["call_type"] == "scall"


@pytest.mark.parametrize("kept", [True, False])
async def test_a_new_login_leaves_the_call_under_way_readable(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], kept: bool
) -> None:
    """The station's packets open under the key of the login the CALL was placed on
    (``kept``) and under the client's current one."""
    client = await logged_in(make_client)
    fake.call_reply = "trying"
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await until(call.answered.is_set)
    key = fake.sessions[CONTACT]
    await client.login()
    assert fake.sessions[CONTACT] != key
    if kept:
        fake.sessions[CONTACT] = key
    fake.send_info({"file_candidate": "a=candidate:1", "file_candidate_num": 0})
    await until(lambda: any(e.kind is CallEventKind.INFO for e in drain(call)))


@pytest.mark.parametrize("ended", [False, True])
async def test_a_private_calls_info_is_answered_twice(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], ended: bool
) -> None:
    """The second 200 repeats the first; a call that ended meanwhile sends none."""
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await call.wait_answer(3)
    drain(call)
    fake.send_info({"file_candidate": "a=candidate:1", "file_candidate_num": 7})
    await until(lambda: any(e.payload.get("file_candidate_num") == 7 for e in drain(call)))
    if ended:
        client.hangup(call)
    await asyncio.sleep(0.1)
    answers = [
        r
        for r in fake.of_type(MessageType.INFO)
        if r.header.is_response and (r.payload or {}).get("file_candidate_num") == 7
    ]
    assert len(answers) == (1 if ended else 2)
    assert len({(r.header.packet_id, r.header.code, r.body) for r in answers}) == 1


async def test_the_info_of_another_kind_of_call_is_answered_once(
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(fake, "_trickle", lambda *_args: asyncio.sleep(0))
    client = await logged_in(make_client)
    call = await client.call(CallKind.COMMAND)
    await call.wait_answer(3)
    fake.send_info({"file_candidate": "a=candidate:1", "file_candidate_num": 7})
    await until(lambda: any(e.payload.get("file_candidate_num") == 7 for e in drain(call)))
    await asyncio.sleep(0.1)
    answers = [r for r in fake.of_type(MessageType.INFO) if r.header.is_response]
    assert len(answers) == 1


def drain(call: Call) -> list[CallEvent]:
    return [call.events.get_nowait() for _ in range(call.events.qsize())]


async def test_a_calls_infos_keep_the_login_it_was_placed_on(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    fake.call_reply = "trying"
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    key = fake.sessions[CONTACT]
    await client.login()
    fake.sessions[CONTACT] = key
    client._contact_id = "f" * 32
    client.send_info(call, {"file_candidate_ack": 7})
    await until(lambda: 7 in fake.device_acks)


@pytest.fixture
async def other(fake: FakeRtcServer) -> AsyncIterator[FakeRtcServer]:
    """A second signaling server, the one DISCOVER names from now on."""
    server = await FakeRtcServer().start("127.0.0.2", fake.port)
    yield server
    await server.close()


async def rediscover(fake: FakeRtcServer, client: SignalingClient) -> None:
    """The server asks for a new DISCOVER, which names ``other``."""
    fake.server_addr = "127.0.0.2"
    asked = len(fake.of_type(MessageType.DISCOVER))
    fake.device_message(fake.of_type(MessageType.LOGIN)[-1].addr, flags=codec.FLAG_REDISCOVER)
    await until(lambda: len(fake.of_type(MessageType.DISCOVER)) > asked)


@needs_second_loopback
async def test_a_rediscover_moves_an_idle_client_once_it_is_logged_in_there(
    fake: FakeRtcServer, other: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    client.hangup(await client.call(CallKind.PRIV1, sdp_info=INFO))  # an ended call is none
    await until(lambda: fake.of_type(MessageType.CALL))
    await rediscover(fake, client)
    await until(lambda: client._rediscover_task is None)
    assert client.server == "127.0.0.2"
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    assert (await call.wait_answer(3))["call_type"] == "scall"
    assert len(fake.of_type(MessageType.CALL)) == 1


@needs_second_loopback
async def test_a_rediscover_whose_login_fails_leaves_the_client_where_it_is(
    fake: FakeRtcServer, other: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    other.refuse_login = True
    records: list[ServerInfo] = []
    client = await logged_in(make_client, on_server_info=records.append)
    await rediscover(fake, client)
    await until(lambda: client._rediscover_task is None)
    assert (records[-1].ip, records[-1].last_fail_timestamp > 0) == ("127.0.0.2", True)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    assert (await call.wait_answer(3))["call_type"] == "scall"
    assert other.of_type(MessageType.CALL) == []


@needs_second_loopback
async def test_a_rediscover_during_a_call_logs_in_again_on_its_server(
    fake: FakeRtcServer, other: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    fake.call_reply = "trying"
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await until(call.answered.is_set)
    key = client._session_key
    await rediscover(fake, client)
    await until(lambda: client._rediscover_task is None)
    assert client.server == "127.0.0.1"
    assert client.discovered == ("127.0.0.2",)
    assert client._session_key != key
    assert other.received == []
    drain(call)
    fake.send_info({"file_candidate": "a=candidate:1", "file_candidate_num": 0})
    await until(lambda: any(e.kind is CallEventKind.INFO for e in drain(call)))


@pytest.fixture
def slow_other(other: FakeRtcServer, monkeypatch: pytest.MonkeyPatch) -> FakeRtcServer:
    """``other`` answering each LOGIN 0.2 s late."""
    login = other._login

    def later(*args: Any) -> None:
        asyncio.get_running_loop().call_later(0.2, login, *args)

    monkeypatch.setattr(other, "_login", later)
    return other


def flag_every_answer(fake: FakeRtcServer, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every packet of the server asks for a new DISCOVER from now on."""
    send = fake.send

    def flagged(header: Header, body: bytes, addr: tuple[str, int]) -> None:
        send(dataclasses.replace(header, flags=codec.FLAG_REDISCOVER), body, addr)

    monkeypatch.setattr(fake, "send", flagged)


@needs_second_loopback
@pytest.mark.parametrize("refused", [False, True])
async def test_a_server_that_keeps_asking_during_a_call_is_answered_once(
    fake: FakeRtcServer,
    other: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    monkeypatch: pytest.MonkeyPatch,
    refused: bool,
) -> None:
    """Also when the new login fails. Once the call ended the client moves."""
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await call.wait_answer(3)
    addr = fake.of_type(MessageType.LOGIN)[-1].addr
    fake.received.clear()
    fake.server_addr = "127.0.0.2"
    fake.refuse_login = refused
    flag_every_answer(fake, monkeypatch)
    for _ in range(25):
        await answered_message(fake, addr)
    assert len(fake.of_type(MessageType.DISCOVER)) == 1
    assert len(fake.of_type(MessageType.LOGIN)) == 2
    assert client.server == "127.0.0.1"
    client.hangup(call)
    await answered_message(fake, addr)
    await until(lambda: client.server == "127.0.0.2")


async def answered_message(fake: FakeRtcServer, addr: tuple[str, int]) -> None:
    """A MESSAGE of the station to the client at ``addr``, and the client's answer."""
    answered = len(_responses(fake, MessageType.MESSAGE))
    fake.device_message(addr)
    await until(lambda: len(_responses(fake, MessageType.MESSAGE)) > answered)


async def ask(fake: FakeRtcServer, client: SignalingClient) -> int:
    """The server asks for a new DISCOVER and the client is done with it; the number of
    DISCOVERs so far."""
    answered = len(_responses(fake, MessageType.MESSAGE))
    addr = fake.of_type(MessageType.LOGIN)[-1].addr
    fake.device_message(addr, flags=codec.FLAG_REDISCOVER)
    await until(lambda: len(_responses(fake, MessageType.MESSAGE)) > answered)
    await until(lambda: client._rediscover_task is None)
    return len(fake.of_type(MessageType.DISCOVER))


async def test_a_server_that_asks_again_is_answered_once_the_first_call_ended(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    """Not for a call placed next to the one it was answered for."""
    client = await logged_in(make_client)
    fake.call_reply = "trying"
    first = await client.call(CallKind.PRIV1, sdp_info=INFO)
    assert [await ask(fake, client) for _ in range(2)] == [2, 2]
    await client.call(CallKind.PRIV1, sdp_info=INFO)
    assert await ask(fake, client) == 2
    client.hangup(first)
    assert [await ask(fake, client) for _ in range(2)] == [3, 3]


async def test_a_flag_answered_for_two_calls_is_not_answered_again_for_the_second(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    fake.call_reply = "trying"
    first, _second = [await client.call(CallKind.PRIV1, sdp_info=INFO) for _ in range(2)]
    assert await ask(fake, client) == 2
    client.hangup(first)
    assert await ask(fake, client) == 2


@needs_second_loopback
async def test_a_server_that_asks_again_during_a_rediscover_starts_no_second_one(
    fake: FakeRtcServer, slow_other: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    addr = fake.of_type(MessageType.LOGIN)[-1].addr
    await rediscover(fake, client)
    await until(lambda: slow_other.of_type(MessageType.LOGIN))
    fake.device_message(addr, flags=codec.FLAG_REDISCOVER)
    await until(lambda: client._rediscover_task is None)
    assert client.server == "127.0.0.2"
    assert len(fake.of_type(MessageType.DISCOVER)) == 2  # the first login's and one more


@needs_second_loopback
async def test_a_call_placed_during_a_rediscovers_login_stays_on_its_server(
    fake: FakeRtcServer, slow_other: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    await rediscover(fake, client)
    await until(lambda: slow_other.of_type(MessageType.LOGIN))
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    assert (await call.wait_answer(3))["call_type"] == "scall"
    await until(lambda: client._rediscover_task is None)
    assert client.server == "127.0.0.1"
    drain(call)
    fake.send_info({"file_candidate": "a=candidate:2", "file_candidate_num": 1})
    await until(lambda: any(e.kind is CallEventKind.INFO for e in drain(call)))


@needs_second_loopback
async def test_a_login_made_meanwhile_wins_over_a_rediscovers(
    fake: FakeRtcServer, slow_other: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    await rediscover(fake, client)
    await until(lambda: slow_other.of_type(MessageType.LOGIN))
    await client.switch_server("127.0.0.1")
    await until(lambda: client._rediscover_task is None)
    assert client.server == "127.0.0.1"
    assert client._session_key == fake.sessions[CONTACT]


@needs_second_loopback
@pytest.mark.parametrize("address", ["127.0.0.1", "127.0.0.2"])
async def test_a_call_whose_login_is_gone_once_its_socket_is_open_is_not_sent(
    fake: FakeRtcServer,
    other: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    monkeypatch: pytest.MonkeyPatch,
    address: str,
) -> None:
    """The client moved to another server, or a new login on its own one was refused."""
    client = await logged_in(make_client)
    opened = client._open_endpoint

    async def slow(name: str) -> Any:
        with contextlib.suppress(SignalingError):
            await client.switch_server(address)
        return await opened(name)

    fake.refuse_login = True
    monkeypatch.setattr(client, "_open_endpoint", slow)
    with pytest.raises(SignalingError):
        await client.call(CallKind.PRIV1, sdp_info=INFO)
    assert (client.calls, client._private) == ((), {})
    assert fake.of_type(MessageType.CALL) == other.of_type(MessageType.CALL) == []


async def test_discover_keeps_the_login_server_and_its_ipv4_backups(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    fake.saddrs = ["192.0.2.7", "sig.example.com", "192.0.2.7", "127.0.0.1", "192.0.2.8"]
    client = make_client()
    await client.open()
    await client.discover()
    assert client.discovered == ("127.0.0.1", "192.0.2.7", "192.0.2.8")


@needs_second_loopback
async def test_switch_server_logs_in_on_the_other_server(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    other = await FakeRtcServer().start("127.0.0.2", fake.port)
    try:
        client = await logged_in(make_client)
        first = client._session_key
        await client.switch_server("127.0.0.2")
        assert client.server == "127.0.0.2"
        bodies = [r.header.body_type for r in other.of_type(MessageType.LOGIN)]
        assert codec.BodyType.KEY_EXCHANGE in bodies
        assert other.sessions[CONTACT] == client._session_key != first
    finally:
        await other.close()


def _responses(fake: FakeRtcServer, mtype: int) -> list[Any]:
    return [r for r in fake.of_type(mtype) if r.header.is_response]


# ── calls ────────────────────────────────────────────────────────────────────


async def test_a_private_call_gets_trying_then_the_answer_and_acks_every_200(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    fake.answer_repeats = 3
    fake.request_id = "r1"
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    answer = await call.wait_answer(3)
    assert answer["eufy_p2p_type"] == "priv1"
    assert call.turn == TURN
    assert call.device_request_id == "r1"
    await until(lambda: len(fake.of_type(MessageType.ACK)) == 3)
    sent = fake.of_type(MessageType.CALL)[0]
    assert sent.payload["eufy_p2p_type"] == "priv1"  # type: ignore[index]
    assert fake.call_info == INFO
    assert len(call.uuid) == codec.UUID_LEN
    # the private call travels on its own socket
    assert sent.addr != fake.of_type(MessageType.LOGIN)[-1].addr
    client.send_info(call, {"file_candidate_ack": 0})
    await until(lambda: 0 in fake.device_acks)
    info = [r for r in fake.of_type(MessageType.INFO) if not r.header.is_response][-1]
    assert info.payload == {"request_id": "r1", "file_candidate_ack": 0}
    assert info.addr == sent.addr


async def test_a_calls_answer_codes_stop_at_the_event_bound(
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_mod, "MAX_CALL_EVENTS", 3)
    fake.answer_repeats = 4
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    await call.wait_answer(3)
    await until(lambda: len(fake.of_type(MessageType.ACK)) == 4)
    assert call.codes == [100, 200, 200]


async def test_a_private_info_is_answered_by_echoing_its_attachment(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    await call.wait_answer(3)
    await until(lambda: _responses(fake, MessageType.INFO))
    echo = _responses(fake, MessageType.INFO)[0]
    assert echo.payload == {"file_candidate": DEVICE_CANDIDATE, "file_candidate_num": 0}


@pytest.mark.parametrize(("script", "code"), [("busy", 486), ("hangup", None)])
async def test_a_refused_or_hung_up_call_raises(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], script: str, code: int | None
) -> None:
    fake.call_reply = script
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    with pytest.raises(CallRefusedError) as caught:
        await call.wait_answer(3)
    assert caught.value.code == code
    assert call.ended


async def test_an_unanswered_call_times_out(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    fake.call_reply = "silent"
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    with pytest.raises(DeviceTimeoutError):
        await call.wait_answer(0.1)


async def test_a_call_before_login_is_refused(make_client: Callable[..., SignalingClient]) -> None:
    client = make_client()
    await client.open()
    with pytest.raises(SignalingError):
        await client.call(CallKind.PRIV1, sdp_info=INFO)


async def test_a_second_calls_info_carries_sub_id_1(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    first = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    second = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    await second.wait_answer(3)
    assert (first.sub_id, second.sub_id) == (1, 2)
    client.send_info(second, {"file_candidate_ack": 7})
    await until(lambda: 7 in fake.device_acks or fake.refused)
    assert fake.refused == []


async def test_a_second_calls_hangup_carries_its_sub_id(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    """A call of a kind that is not private ends with a HANGUP carrying its CALL's sub_id."""
    client = await logged_in(make_client)
    await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    second = await client.call(CallKind.COMMAND, repeat=False)
    client.hangup(second)
    await until(lambda: fake.of_type(MessageType.HANGUP) or fake.refused)
    assert fake.refused == []
    assert fake.of_type(MessageType.HANGUP)[0].header.sub_id == 2


async def test_a_hangup_names_the_login_its_call_was_placed_on(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    call = await client.call(CallKind.PLAIN)
    client._contact_id = "f" * 32  # a login made meanwhile
    client.hangup(call)
    await until(lambda: fake.of_type(MessageType.HANGUP))
    [hangup] = fake.of_type(MessageType.HANGUP)
    assert CallBody.decode(hangup.body).contact_id == CONTACT


async def test_hangup_is_sent_once(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    call = await client.call(CallKind.COMMAND, repeat=False)
    client.hangup(call)
    client.hangup(call)
    await client.close()
    await until(lambda: len(fake.of_type(MessageType.HANGUP)) == 1)
    await asyncio.sleep(0.05)
    assert len(fake.of_type(MessageType.HANGUP)) == 1


async def test_close_ends_every_open_call(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    """A call of a kind that is not private gets its HANGUP at the close; a private one ends
    locally."""
    client = await logged_in(make_client)
    private = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    other = await client.call(CallKind.COMMAND, repeat=False)
    await client.close()
    assert (private.ended, other.ended) == (True, True)
    await until(lambda: fake.of_type(MessageType.HANGUP))
    await asyncio.sleep(0.05)
    assert [r.header.sub_id for r in fake.of_type(MessageType.HANGUP)] == [other.sub_id]


@pytest.mark.parametrize("kind", [CallKind.PRIV1, CallKind.PRIV_MEDIA])
async def test_a_private_call_ends_locally_and_the_next_one_is_answered(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], kind: CallKind
) -> None:
    """A private call ends as the eufy app ends one: its socket closes and no HANGUP is
    sent; the next call on the same client still gets its answer."""
    client = await logged_in(make_client)
    call = await client.call(kind, sdp_info=INFO, repeat=False)
    await call.wait_answer(3)
    assert len(fake.open_call_ports()) == 1  # the call's own socket, open while it runs
    client.hangup(call)
    assert call.ended
    assert client._private == {}
    await until(lambda: fake.open_call_ports() == [])
    after = await client.call(kind, sdp_info=INFO, repeat=False)
    await after.wait_answer(3)
    assert len(fake.open_call_ports()) == 1
    await client.close()
    await until(lambda: fake.open_call_ports() == [])
    await asyncio.sleep(0.05)
    assert fake.of_type(MessageType.HANGUP) == []
    assert fake.refused == []


@pytest.mark.parametrize("script", ["unavailable", "busy", "hangup"])
async def test_a_refused_private_calls_socket_closes_at_its_hang_up(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], script: str
) -> None:
    """A refusal or the station's hang-up ends a private call; the client's hang-up still
    closes its socket, so a restart on the same client leaves no socket behind."""
    fake.call_reply = script
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    with pytest.raises(CallRefusedError):
        await call.wait_answer(3)
    assert call.ended
    assert call.ended_by is (CallEventKind.HANGUP if script == "hangup" else CallEventKind.REFUSED)
    assert len(fake.open_call_ports()) == 1
    client.hangup(call)
    assert client._private == {}
    await until(lambda: fake.open_call_ports() == [])
    assert fake.of_type(MessageType.HANGUP) == []


async def test_a_client_keeps_a_bounded_number_of_ended_calls(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    """Calls placed one after another on one client: the oldest ended ones are dropped,
    the call that runs is kept."""
    client = await logged_in(make_client)
    calls: list[Call] = []
    for _ in range(client_mod.MAX_ENDED_CALLS + 3):
        call = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
        await call.wait_answer(3)
        client.hangup(call)
        calls.append(call)
    running = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    assert client.calls == (*calls[-client_mod.MAX_ENDED_CALLS :], running)


async def test_ended_calls_are_trimmed_while_an_open_one_is_kept(
    make_client: Callable[..., SignalingClient], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(client_mod, "MAX_ENDED_CALLS", 2)
    client = await logged_in(make_client)
    kept = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    for _ in range(4):
        client.hangup(await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False))
    last = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    assert client.calls[0] is kept
    assert client.calls[-1] is last
    assert len(client.calls) == 4  # the open call, two ended ones, the new one


def test_a_full_event_queue_drops_its_oldest_event() -> None:
    call = Call(CallKind.PRIV1, 0, "", 1, 1, True)
    header = Header(message_type=MessageType.INFO, packet_id=1, serial="")
    for n in range(MAX_CALL_EVENTS + 1):
        call.push(CallEvent(CallEventKind.INFO, header, {"n": n}))
    assert call.dropped == 1
    assert call.events.get_nowait().payload == {"n": 1}


# ── lifecycle ────────────────────────────────────────────────────────────────


async def test_a_socket_error_is_reported_once(make_client: Callable[..., SignalingClient]) -> None:
    lost: list[Exception] = []
    client = make_client(on_lost=lost.append)
    await client.open()
    endpoint = client._main
    assert endpoint is not None
    endpoint.error_received(ConnectionRefusedError())
    endpoint.error_received(ConnectionRefusedError())
    assert len(lost) == 1


@pytest.mark.parametrize("ticks", range(8))
@pytest.mark.parametrize("socket", ["main", "private"])
async def test_a_socket_cancelled_while_it_opens_is_not_a_lost_one(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], socket: str, ticks: int
) -> None:
    opening: asyncio.Future[Any]
    lost: list[Exception] = []
    client = make_client(on_lost=lost.append)
    if socket == "private":
        await client.open()
        await client.login()
        opening = asyncio.ensure_future(client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False))
    else:
        opening = asyncio.ensure_future(client.open())
    for _ in range(ticks):
        await asyncio.sleep(0)
    opening.cancel()
    await asyncio.wait({opening})
    await asyncio.sleep(0.02)  # the loop closes the half-made socket
    assert lost == []
    if socket == "main":
        await client.open()
    await client.login()
    assert client.logged_in


async def test_close_fails_a_pending_request_and_is_final(
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake.drop_logins = 99
    lost: list[Exception] = []
    client = make_client(on_lost=lost.append)
    await client.open()
    login = asyncio.ensure_future(client.login())
    await until(lambda: fake.of_type(MessageType.LOGIN))
    await client.close()
    with pytest.raises(SignalingError):
        await login
    await client.close()
    assert lost == []
    with pytest.raises(SignalingError):
        await client.open()


@pytest.mark.parametrize("slot", ["spawned", "rediscover"])
async def test_a_task_that_fails_on_its_cancel_at_close_is_read(
    caplog: pytest.LogCaptureFixture, slot: str
) -> None:
    """A client task turns close()'s cancel into an error: the error is read and logged at
    DEBUG, nothing reaches the loop's exception handler."""
    caplog.set_level(logging.DEBUG, logger=client_mod.__name__)
    loop = asyncio.get_running_loop()
    seen: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _loop, ctx: seen.append(ctx))
    client = SignalingClient(rtc_config())
    try:
        if slot == "spawned":
            client._spawn(converts_its_cancel())
        else:
            client._rediscover_task = loop.create_task(converts_its_cancel())
        await asyncio.sleep(0)
        await client.close()
        gc.collect()
        await asyncio.sleep(0)
    finally:
        loop.set_exception_handler(None)
    assert seen == []
    what = f"{redact_serial(rtc_config().station_sn)}: an RTC signaling task failed"
    lines = [(r.levelno, r.getMessage()) for r in caplog.records if what in r.getMessage()]
    assert lines == [(logging.DEBUG, f"{what}: ValueError('cancel turned into an error')")]


# ── a private CALL sent again until the station's 200 ─────────────────────────


def call_packets(fake: FakeRtcServer) -> list[Received]:
    """Every CALL packet ``fake`` received, copies included."""
    return [r for r in fake.of_type(MessageType.CALL) if not r.header.is_response]


def then(fake: FakeRtcServer, monkeypatch: pytest.MonkeyPatch, *scripts: str) -> None:
    """``fake`` answers the first CALL packets by ``scripts``, one each, the rest by the last."""
    left = list(scripts)
    real = fake._call

    def answer(*args: Any) -> None:
        fake.call_reply = left.pop(0) if len(left) > 1 else left[0]
        real(*args)

    monkeypatch.setattr(fake, "_call", answer)


@pytest.mark.parametrize("kind", [CallKind.PRIV1, CallKind.PRIV_MEDIA])
async def test_a_call_lost_after_the_servers_100_is_sent_again(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], kind: CallKind
) -> None:
    """At the schedule's own times: the same packet from the same socket after half a second."""
    fake.lose_calls = 1
    client = await logged_in(make_client)
    call = await client.call(kind, sdp_info=INFO)
    await call.wait_answer(3)
    first, copy = call_packets(fake)
    assert (copy.header, copy.body, copy.addr) == (first.header, first.body, first.addr)
    assert 0.45 <= copy.at - first.at < 1.0
    assert (call.copies, call.codes[:3]) == (1, [100, 100, 200])


async def test_the_copies_end_at_the_stations_200(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], quick_copies: None
) -> None:
    fake.lose_calls = 4
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await call.wait_answer(3)
    sent = len(call_packets(fake))
    await asyncio.sleep(0.15)  # three more copies would have gone out
    assert len(call_packets(fake)) == sent >= 5
    assert call.copies == sent - 1
    assert call.codes[:6] == [100] * 5 + [200]


async def test_the_copies_of_an_ignored_call_end_with_the_schedule(
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    quick_copies: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(signaling_mod, "CALL_RESEND_UNTIL", 0.24)
    fake.ignore_calls = 1
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await asyncio.sleep(0.5)
    assert 2 <= len(call_packets(fake)) <= 7  # 25, 50, 75, 125, 175 and 225 ms after it
    assert call.copies == len(call_packets(fake)) - 1
    assert not call.settled.is_set()
    assert client._tasks == set()


@needs_second_loopback
async def test_the_copies_keep_the_server_and_the_login_of_their_call(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], quick_copies: None
) -> None:
    other = await FakeRtcServer().start("127.0.0.2", fake.port)
    try:
        fake.ignore_calls = 1
        client = await logged_in(make_client)
        call = await client.call(CallKind.PRIV1, sdp_info=INFO)
        await client.login()
        assert client._session_key != call.session_key
        await client.switch_server("127.0.0.2")
        before = len(call_packets(fake))
        await until(lambda: len(call_packets(fake)) >= before + 2)
        assert {r.body for r in call_packets(fake)} == {call_packets(fake)[0].body}
        assert call_packets(other) == []
    finally:
        await other.close()


async def test_every_200_to_a_copy_is_acknowledged_and_the_first_one_counts(
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    quick_copies: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Answers slower than the first copies: each copy draws its own 100 and 200."""
    real, count = fake._call, 0

    def later(*args: Any) -> None:
        nonlocal count
        count += 1
        fake.request_id = f"r{count}"
        asyncio.get_running_loop().call_later(0.1, answer, fake.request_id, *args)

    def answer(request_id: str, *args: Any) -> None:
        fake.request_id = request_id
        real(*args)

    monkeypatch.setattr(fake, "_call", later)
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    assert (await call.wait_answer(3))["request_id"] == "r1"
    await asyncio.sleep(0.2)
    sent = len(call_packets(fake))
    assert sent >= 3
    assert call.codes == [100, 200] * sent
    assert len(fake.of_type(MessageType.ACK)) == sent
    assert call.device_request_id == "r1"
    assert call.answer is not None
    assert call.answer["request_id"] == "r1"


async def test_a_flag_on_the_100_of_every_copy_logs_in_once_and_the_copies_go_on(
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    quick_copies: None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake.lose_calls = 6
    client = await logged_in(make_client)
    fake.received.clear()
    flag_every_answer(fake, monkeypatch)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await call.wait_answer(3)
    assert client._session_key != call.session_key  # logged in again meanwhile
    assert len(fake.of_type(MessageType.DISCOVER)) == 1
    assert len(fake.of_type(MessageType.LOGIN)) == 2
    assert (len({r.body for r in call_packets(fake)}), call.copies) == (1, 6)


@pytest.mark.parametrize(("script", "code"), [("busy", 486), ("unavailable", 480)])
async def test_an_error_after_a_100_refuses_the_call_and_ends_its_copies(  # noqa: PLR0917
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    quick_copies: None,
    monkeypatch: pytest.MonkeyPatch,
    script: str,
    code: int,
) -> None:
    then(fake, monkeypatch, "trying", "trying", script)
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    with pytest.raises(CallRefusedError) as caught:
        await call.wait_answer(3)
    assert caught.value.code == code
    sent = len(call_packets(fake))
    await asyncio.sleep(0.15)
    assert len(call_packets(fake)) == sent >= 3
    assert call.codes[:3] == [100, 100, code]


@pytest.mark.parametrize(("code", "ended"), [(486, False), (480, True)])
async def test_after_the_200_only_a_480_to_a_copy_ends_the_call(
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    monkeypatch: pytest.MonkeyPatch,
    code: int,
    ended: bool,
) -> None:
    """A copy that arrives after the answered CALL can meet a station busy with that call."""
    taken: list[tuple[Any, ...]] = []
    real = fake._call

    def answer(*args: Any) -> None:
        taken.append(args)
        real(*args)

    monkeypatch.setattr(fake, "_call", answer)
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await call.wait_answer(3)
    header, body, _item, reply = taken[0]
    reply(header.response(code), body.without_attachment().encode())
    await until(lambda: call.codes[-1:] == [code])
    assert call.ended is ended


async def test_ending_a_call_between_two_copies_ends_them(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], quick_copies: None
) -> None:
    fake.ignore_calls = 1
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await until(lambda: len(call_packets(fake)) >= 2)
    client.hangup(call)
    sent = call.copies
    await asyncio.sleep(0.15)
    assert len(call_packets(fake)) == sent + 1
    assert call.copies == sent
    assert client._tasks == set()


@pytest.mark.parametrize(("named", "ends"), [(True, False), (False, True)])
async def test_a_hang_up_of_an_unknown_call_does_not_end_the_open_one(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], named: bool, ends: bool
) -> None:
    """Every call names channel 0: only a packet without a uuid goes by its channel."""
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV_MEDIA, sdp_info=INFO)
    await call.wait_answer(3)
    header = dataclasses.replace(
        fake.placed_calls()[-1].header, message_type=MessageType.HANGUP, encrypted=False
    )
    body = CallBody(0, "f" * codec.UUID_LEN if named else "", CONTACT)
    client._call_packet(client._private[call.uuid], header, body)
    assert call.ended is ends
    assert call.ended_by is (CallEventKind.HANGUP if ends else None)


async def test_a_hang_up_after_the_local_end_did_not_end_the_call(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV_MEDIA, sdp_info=INFO)
    await call.wait_answer(3)
    header = dataclasses.replace(
        fake.placed_calls()[-1].header, message_type=MessageType.HANGUP, encrypted=False
    )
    endpoint = client._private[call.uuid]
    client.hangup(call)
    client._call_packet(endpoint, header, CallBody(0, call.uuid, CONTACT))
    assert (call.ended, call.ended_by) == (True, None)


async def test_a_late_answer_to_an_abandoned_call_does_not_answer_the_next(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    fake.ignore_calls = 2
    client = await logged_in(make_client)
    old = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    client.hangup(old)
    new = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    await until(lambda: new.codes == [100])
    abandoned = fake.placed_calls()[0]
    late = CallBody(0, old.uuid, CONTACT).encode()
    packet = codec.obfuscate(codec.encode_packet(abandoned.header.response(200), late))
    client._received(client._private[new.uuid], packet, ("127.0.0.1", fake.port))
    assert new.answer is None
    assert not new.settled.is_set()
    assert new.codes == [100]


@pytest.mark.parametrize("model", ["T8223", "T8224", "T8215", "T8172"])
async def test_a_wifi_station_gets_fewer_copies_once_the_server_answered(
    fake: FakeRtcServer,
    make_client: Callable[..., SignalingClient],
    quick_copies: None,
    model: str,
) -> None:
    fake.ignore_calls = 1
    config = dataclasses.replace(rtc_config(), station_sn=model + SYNTHETIC.station_sn[5:])
    client = await logged_in(make_client, config=config)
    await client.call(CallKind.PRIV1, sdp_info=INFO)
    await until(lambda: len(call_packets(fake)) >= 3)  # at 0.2 s and 0.3 s
    times = [r.at for r in call_packets(fake)]
    assert times[1] - times[0] >= 0.19
    assert times[2] - times[1] >= 0.09


async def test_a_wifi_station_gets_every_copy_while_the_server_is_silent(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], quick_copies: None
) -> None:
    fake.call_reply = "silent"
    config = dataclasses.replace(rtc_config(), station_sn="T8224" + SYNTHETIC.station_sn[5:])
    client = await logged_in(make_client, config=config)
    await client.call(CallKind.PRIV1, sdp_info=INFO)
    await until(lambda: len(call_packets(fake)) >= 4)
    times = [r.at for r in call_packets(fake)]
    assert times[3] - times[0] < 0.19


async def test_only_a_private_call_without_an_answer_is_sent_again(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], quick_copies: None
) -> None:
    fake.call_reply = "silent"
    client = await logged_in(make_client)
    private = await client.call(CallKind.PRIV1, sdp_info=INFO)
    other = await client.call(CallKind.COMMAND)
    await until(lambda: private.copies >= 3)
    assert other.copies == 0
    assert fake.call_kinds().count(CallKind.COMMAND) == 1


async def test_a_call_without_repeat_goes_out_once(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], quick_copies: None
) -> None:
    fake.call_reply = "silent"
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    await asyncio.sleep(0.15)
    assert call.copies == 0
    assert len(call_packets(fake)) == 1


async def test_a_held_event_loop_makes_up_for_no_copy(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], quick_copies: None
) -> None:
    fake.ignore_calls = 1
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await asyncio.sleep(0)
    time.sleep(0.4)  # noqa: ASYNC251 - holds the loop on purpose
    await asyncio.sleep(0.02)
    assert call.copies <= 3  # nine were due


async def test_a_copy_that_finds_its_socket_gone_ends_the_copies_quietly(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], quick_copies: None
) -> None:
    """A private socket lost between two copies: no further copy and no unread task error."""
    fake.ignore_calls = 1
    unhandled: list[dict[str, Any]] = []
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(lambda _loop, context: unhandled.append(context))
    try:
        client = await logged_in(make_client)
        call = await client.call(CallKind.PRIV1, sdp_info=INFO)
        await until(lambda: call.copies >= 2)
        transport = client._private[call.uuid].transport
        assert transport is not None
        transport.abort()
        await asyncio.sleep(0.1)
        copies = call.copies
        await asyncio.sleep(0.1)
        gc.collect()
        await asyncio.sleep(0)
    finally:
        loop.set_exception_handler(None)
    assert call.copies == copies
    assert not call.settled.is_set()
    assert unhandled == []


# ── a call that ends locally ─────────────────────────────────────────────────


def bare_call() -> Call:
    return Call(CallKind.PRIV1, 0, "", 1, 1, True)


def call_packet(kind: CallEventKind, code: int = 200) -> CallEvent:
    header = Header(message_type=MessageType.CALL, packet_id=1, serial="", code=code)
    return CallEvent(kind, header, {"n": 1})


@pytest.mark.parametrize("ended", ["before", "meanwhile"])
async def test_a_call_ended_locally_ends_the_wait_for_its_answer_at_once(ended: str) -> None:
    call = bare_call()
    if ended == "before":
        call.end()
    answer = asyncio.create_task(call.wait_answer(5))
    await asyncio.sleep(0)
    call.end()
    async with asyncio.timeout(1):
        with pytest.raises(SignalingError, match="ended before") as caught:
            await answer
    assert not isinstance(caught.value, CallRefusedError)


async def test_what_arrived_before_the_local_end_is_read_first() -> None:
    answered, refused = bare_call(), bare_call()
    answered.push(call_packet(CallEventKind.OFFER))
    refused.push(call_packet(CallEventKind.REFUSED, 486))
    for call in (answered, refused):
        call.end()
        call.push(call_packet(CallEventKind.HANGUP))  # too late: not kept
    assert await answered.wait_answer(1) == {"n": 1}
    with pytest.raises(CallRefusedError) as caught:
        await refused.wait_answer(1)
    assert caught.value.code == 486
    assert await answered.next_event() is None


async def test_the_candidate_exchange_of_a_data_call_ends_with_its_local_end() -> None:
    call, unused = bare_call(), cast("Any", None)
    exchange = asyncio.create_task(FileCandidates().relay(unused, call, unused, "station"))
    await asyncio.sleep(0)
    call.end()
    async with asyncio.timeout(1):
        await exchange


async def test_the_second_answer_to_an_info_follows_after_the_pause(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    assert client_mod.INFO_REPEAT == 0.015
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await call.wait_answer(3)
    fake.send_info({"file_candidate": "a=candidate:1", "file_candidate_num": 7})

    def answers() -> list[Any]:
        return [
            r
            for r in fake.of_type(MessageType.INFO)
            if r.header.is_response and (r.payload or {}).get("file_candidate_num") == 7
        ]

    await until(lambda: len(answers()) == 2)
    first, second = answers()
    assert second.at - first.at >= client_mod.INFO_REPEAT - 0.002
    assert not client._repeats


async def test_a_second_answer_that_cannot_be_sent_is_no_loop_error(
    make_client: Callable[..., SignalingClient],
) -> None:
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await call.wait_answer(3)
    tries: list[int] = []
    errors: list[dict[str, Any]] = []

    def failing() -> None:
        tries.append(1)
        raise OSError("network is unreachable")

    loop = asyncio.get_running_loop()
    loop.set_exception_handler(lambda _loop, context: errors.append(context))
    try:
        client._repeats.append(loop.call_later(0, client._again, call, failing))
        await until(lambda: bool(tries))
        await asyncio.sleep(0)
    finally:
        loop.set_exception_handler(None)
    assert errors == []


async def test_a_close_leaves_no_second_answer_behind(
    make_client: Callable[..., SignalingClient],
) -> None:
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    timer = asyncio.get_running_loop().call_later(9, client._again, call, lambda: None)
    client._repeats.append(timer)
    await client.close()
    assert timer.cancelled()
    assert not client._repeats


def reports(fake: FakeRtcServer) -> list[dict[str, Any]]:
    return [r.payload or {} for r in fake.of_type(MessageType.REPORT)]


async def test_a_private_call_reports_its_connect_and_its_end_twice_each(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await call.wait_answer(3)
    client.report_connected(call)
    client.hangup(call)
    client.hangup(call)
    await until(lambda: len(reports(fake)) >= 4)
    await asyncio.sleep(0.05)
    assert [(r["c_s"], r.get("repeat")) for r in reports(fake)] == [
        (2, None),
        (2, 1),
        (3, None),
        (3, 1),
    ]
    sent = fake.of_type(MessageType.REPORT)
    [placed] = fake.of_type(MessageType.CALL)
    assert {r.addr for r in sent} == {placed.addr}  # the call's own socket
    assert {codec.CallBody.decode(r.body).uuid for r in sent} == {call.uuid}
    assert {(r.header.mode, r.header.sub_id, r.header.encrypted) for r in sent} == {(0, 0, True)}


@pytest.mark.parametrize("script", ["silent", "busy"])
async def test_only_a_call_with_an_answer_reports_its_end(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient], script: str
) -> None:
    fake.call_reply = script
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    if script == "busy":
        await until(lambda: bool(call.codes))
    client.hangup(call)
    await asyncio.sleep(0.1)
    assert [r["channel_status"] for r in reports(fake)] == (
        ["0x80", "0x80"] if script == "busy" else []
    )


async def test_a_close_reports_the_end_and_a_lost_socket_does_not(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    for lost in (False, True):
        client = await logged_in(make_client)
        call = await client.call(CallKind.PRIV1, sdp_info=INFO)
        await call.wait_answer(3)
        client._lost = lost
        await client.close()
    await asyncio.sleep(0.05)
    assert [r["c_s"] for r in reports(fake)] == [3, 3]


async def test_a_report_that_cannot_be_sent_still_ends_the_call(
    make_client: Callable[..., SignalingClient], monkeypatch: pytest.MonkeyPatch
) -> None:
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await call.wait_answer(3)

    def failing(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("network is unreachable")

    monkeypatch.setattr(client, "_send", failing)
    client.report_connected(call)
    client.hangup(call)
    assert call.ended
    assert client._private == {}


async def test_a_report_names_its_calls_kind_and_age(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV_MEDIA, sdp_info=INFO)
    await call.wait_answer(3)
    call.placed_at -= 7
    client.report_connected(call)
    await until(lambda: len(reports(fake)) == 2)
    assert {(r["channel_type"], r["ice"]) for r in reports(fake)} == {("priv_media", 2)}
    assert {r["call_duration"] for r in reports(fake)} <= {7, 8}
    sent = fake.of_type(MessageType.REPORT)
    assert {r.header.body_type for r in sent} == {codec.BodyType.CALL}


async def test_a_report_the_socket_refuses_is_no_loss_of_the_signaling(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    """asyncio hands a failed send to the protocol instead of raising it."""
    lost: list[Exception] = []
    client = await logged_in(make_client, on_lost=lost.append)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    await call.wait_answer(3)
    endpoint = client._private[call.uuid]
    refused: list[bytes] = []

    class Refusing:
        def sendto(self, data: bytes, _addr: object) -> None:
            refused.append(data)
            endpoint.error_received(OSError("network is unreachable"))

        def close(self) -> None:
            real.close()

    real: Any = endpoint.transport
    endpoint.transport = cast("Any", Refusing())
    client.report_connected(call)
    client.hangup(call)
    assert (len(refused), lost) == (4, [])
    other = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    await other.wait_answer(3)
    client.report_connected(other)
    client._private[other.uuid].error_received(OSError("network is unreachable"))
    assert len(lost) == 1  # any other failure is one, also on a socket that reported


async def test_a_call_that_ended_reports_no_connect(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO)
    await call.wait_answer(3)
    call.end()
    client.report_connected(call)
    client.hangup(call)
    await until(lambda: len(reports(fake)) >= 2)
    await asyncio.sleep(0.05)
    assert [r["c_s"] for r in reports(fake)] == [3, 3]


async def test_a_close_reports_the_end_of_a_refused_call(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    fake.call_reply = "busy"
    client = await logged_in(make_client)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    await until(lambda: call.ended)
    await client.close()
    await until(lambda: len(reports(fake)) == 2)
    assert [r["c_s"] for r in reports(fake)] == [3, 3]


async def test_an_end_report_that_fails_from_the_write_buffer_is_no_loss(
    fake: FakeRtcServer, make_client: Callable[..., SignalingClient]
) -> None:
    lost: list[Exception] = []
    client = await logged_in(make_client, on_lost=lost.append)
    call = await client.call(CallKind.PRIV1, sdp_info=INFO, repeat=False)
    await call.wait_answer(3)
    endpoint = client._private[call.uuid]
    transport: Any = endpoint.transport
    real = transport._sock
    errors: list[OSError] = [BlockingIOError(), OSError("network is unreachable")]

    class Busy:
        def sendto(self, *args: Any) -> int:
            if errors:
                raise errors.pop(0)
            return int(real.sendto(*args))

        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

    transport._sock = Busy()
    client.hangup(call)
    await until(lambda: endpoint.transport is None)
    assert (errors, lost) == ([], [])
