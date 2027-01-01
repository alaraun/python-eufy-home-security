"""The seam between StationSession's protocol half and its link (StationLink).

A fake link that speaks clear JSON stands in for the P2P one: the session's requests,
reply matching, notify dispatch and link-loss handling must work through the
StationLink members alone. The P2P link's own duties toward the session (a reconnect
tears the session down, a teardown closes the transport, a lost transport keeps its
counters) are checked against a fake station.
"""

from __future__ import annotations

import asyncio
import json
import logging
import struct
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Sequence
from typing import Any

import pytest

import eufy_home_security.p2p.session as session_module
from eufy_home_security._logging import redact_serial
from eufy_home_security.events import ConnectionChanged, DisconnectCause, Event, GuardModeChanged
from eufy_home_security.exceptions import (
    CloudError,
    ProtocolError,
    StationUnreachableError,
    StorageError,
    UnsupportedError,
)
from eufy_home_security.models import GuardMode
from eufy_home_security.p2p.pppp import DrwChunk, MsgType, encode_packet
from eufy_home_security.p2p.session import (
    CommandIdentity,
    CommandOutcome,
    MemoryKeyRefreshLatch,
    P2PCredentials,
    StationSession,
)
from eufy_home_security.p2p.session.core import Inbound
from eufy_home_security.p2p.session.keys import SessionKeys
from eufy_home_security.p2p.session.link import (
    CommandRoute,
    LinkHost,
    LinkStats,
    LinkTuning,
    StationLink,
)
from eufy_home_security.p2p.transport import SilentLinkError, Wake
from eufy_home_security.p2p.xzyh import Frame, FrameCipher, FrameType, encode_frame
from eufy_home_security.testing import SYNTHETIC, FakeStation
from tests.awaited_close import WAYS, Close
from tests.p2p.test_session import Provider
from tests.p2p.test_session_device_ping import HELD_SESSIONS, _connect_held, _HeldProvider

IDENTITY = CommandIdentity(SYNTHETIC.account_id, "user")


class FakeLink:
    """A StationLink over clear JSON: records what the session sends, answers on demand."""

    def __init__(self, session: LinkHost, *, answer: bool = True) -> None:
        self._session = session
        self.answer = answer
        self.up = False
        self.generation = 0
        self.sent: list[tuple[int, dict[str, Any]]] = []
        self.drops: list[str] = []
        self.losses = 0
        self.closes = 0
        self._keys = SessionKeys(SYNTHETIC.station_sn)

    @property
    def connected(self) -> bool:
        return self.up

    @property
    def link_generation(self) -> int:
        return self.generation

    @property
    def keys(self) -> SessionKeys:
        return self._keys

    @property
    def plain_frames(self) -> bool:
        return True

    @property
    def live_call(self) -> bool:
        return False

    async def connect(self) -> CommandIdentity:
        self.up = True
        self.generation += 1
        self._session._link_up(IDENTITY)
        return IDENTITY

    async def close(self) -> None:
        self.closes += 1

    def stats(self) -> LinkStats:
        return LinkStats()

    def drop(self, reason: str) -> None:
        self.up = False
        self.drops.append(reason)

    def lost(self) -> None:
        self.up = False
        self.losses += 1

    def send_command(
        self,
        plaintext: bytes,
        *,
        frame_type: int = FrameType.CMD_TRANSFER,
        dev_type: int = 0,
        flag: int = 0,
        route: CommandRoute = CommandRoute.DATA,
    ) -> int:
        if not self.up:
            raise StationUnreachableError("no link")
        obj = json.loads(plaintext)
        self.sent.append((frame_type, obj))
        if self.answer:
            reply = {"cmd": obj["cmd"], "code": 0}
            asyncio.get_running_loop().call_soon(self.deliver, reply)
        return len(self.sent)

    def acked(self, indices: Sequence[int], channel: int = 0) -> bool:
        return bool(indices)

    def decode_receipt(self, channel: int, frame: Frame) -> tuple[int, int | None] | None:
        return None

    def unproven_code(self, frame: Frame) -> int | None:
        return None

    def decode_json(self, frame: Frame) -> dict[str, Any] | None:
        obj = json.loads(frame.payload)
        return obj if isinstance(obj, dict) else None

    def deliver(self, obj: dict[str, Any], channel: int = 0) -> None:
        """Hand the session a notify frame (0x0547) carrying ``obj``."""
        subheader = bytes([FrameCipher.GCM, 0, 0, 0, 0, 0])
        frame = Frame(FrameType.NOTIFY_PAYLOAD, subheader, json.dumps(obj).encode())
        self._session._dispatch(Inbound(channel, frame, self._session))


def _session(*, answer: bool = True) -> tuple[StationSession, FakeLink]:
    async def provider(**_: object) -> P2PCredentials:
        raise AssertionError("the fake link loads no credentials")

    session = StationSession(SYNTHETIC.station_sn, provider)
    link = FakeLink(session, answer=answer)
    session._link = link
    return session, link


def _bare_session() -> StationSession:
    async def provider(**_: object) -> P2PCredentials:
        raise AssertionError("no connect")

    return StationSession(SYNTHETIC.station_sn, provider)


def test_the_fake_link_is_a_station_link() -> None:
    session, link = _session()
    as_link: StationLink = link
    assert session._link is as_link


async def test_a_command_goes_out_through_the_link_and_its_reply_applies_it() -> None:
    session, link = _session()

    outcome = await session.async_send_command(1234, channel=0, value3=5)

    assert outcome is CommandOutcome.APPLIED
    assert link.generation == 1
    assert len(link.sent) == 1
    frame_type, sent = link.sent[0]
    assert (frame_type, sent["cmd"], sent["account_id"]) == (
        FrameType.CMD_TRANSFER,
        1234,
        SYNTHETIC.account_id,
    )
    assert session.connected
    assert session._p2p._transport is None  # the P2P link was never used


async def test_a_notification_reaches_the_listeners_through_the_link() -> None:
    session, link = _session()
    await session.async_connect()
    seen: list[tuple[dict[str, Any], FrameCipher]] = []
    session.add_notify_listener(lambda obj, cipher: seen.append((dict(obj), cipher)))

    link.deliver({"cmd": 9999, "payload": {"x": 1}})

    assert seen == [({"cmd": 9999, "payload": {"x": 1}}, FrameCipher.GCM)]


async def test_a_channel_listener_gets_the_channel_the_frame_names(station: FakeStation) -> None:
    """Both kinds of listener see a notify once, until each unsubscribes."""
    session = _p2p_session(station)
    channels: list[int] = []
    plain: list[object] = []
    await session.async_connect()
    stop = session.add_channel_notify_listener(lambda _obj, _cipher, ch: channels.append(ch))
    stop_plain = session.add_notify_listener(lambda obj, _cipher: plain.append(obj["cmd"]))
    try:
        station.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 9999}, device_channel=7)
        async with asyncio.timeout(3):
            while len(plain) < 1:
                await asyncio.sleep(0.01)
        stop()
        station.send_json(FrameType.NOTIFY_PAYLOAD, {"cmd": 9998}, device_channel=8)
        async with asyncio.timeout(3):
            while len(plain) < 2:
                await asyncio.sleep(0.01)
        stop_plain()
    finally:
        await session.async_close()
    assert channels == [7]
    assert plain == [9999, 9998]
    assert session._notify_listeners == []


async def test_a_lost_link_fails_the_waiting_request_and_reports_the_outage() -> None:
    session, link = _session(answer=False)
    events: list[Event] = []
    session.subscribe(events.append)
    await session.async_connect()
    session._announce_connected()

    task = asyncio.create_task(session.async_send_command(1234, channel=0, timeout=5.0))
    async with asyncio.timeout(3):
        while not link.sent:
            await asyncio.sleep(0)
    session._on_lost(SilentLinkError("no datagram from the station for 15s"))

    with pytest.raises(StationUnreachableError):
        async with asyncio.timeout(3):
            await task
    assert link.losses == 1
    assert not session.connected
    down = [e for e in events if isinstance(e, ConnectionChanged) and not e.connected]
    assert [(e.cause, e.reason) for e in down] == [
        (DisconnectCause.LINK_SILENT, "no datagram from the station for 15s")
    ]


async def test_closing_the_session_drops_the_link() -> None:
    session, link = _session()
    await session.async_connect()

    await session.async_close()

    assert link.drops == ["reconnecting", "closed by the client"]
    assert link.closes == 1
    assert not session.connected


def _linked_session(*, answer: bool = True) -> tuple[StationSession, FakeLink]:
    """A session built on the fake link alone: no P2P link exists."""
    links: list[FakeLink] = []

    async def provider(**_: object) -> P2PCredentials:
        raise AssertionError("a session on another link loads no P2P credentials")

    def factory(host: LinkHost) -> StationLink:
        links.append(FakeLink(host, answer=answer))
        return links[-1]

    session = StationSession(
        SYNTHETIC.station_sn, provider, did=SYNTHETIC.did, link_factory=factory
    )
    return session, links[0]


async def test_a_session_without_a_p2p_link_runs_commands_through_its_link() -> None:
    session, link = _linked_session()

    outcome = await session.async_send_command(1234, channel=0, value3=5)

    assert outcome is CommandOutcome.APPLIED
    assert session._p2p_link is None
    assert session._keys is link.keys
    assert [(t, o["cmd"], o["account_id"]) for t, o in link.sent] == [
        (FrameType.CMD_TRANSFER, 1234, SYNTHETIC.account_id)
    ]
    assert session.user_name == "user"


async def test_a_session_without_a_p2p_link_answers_not_applicable() -> None:
    session, _ = _linked_session()
    await session.async_connect()

    assert (session.host, session.search_host, session.connect_path, session.did) == (
        None,
        None,
        None,
        None,
    )
    assert (session.extra_hosts, session.lan_reply_blocked, session.local_port) == ((), False, 0)
    stats = session.stats()
    assert (stats.connect_path, stats.lan_reply_blocked, stats.wrong_port_drops) == (None, False, 0)
    assert (stats.conn_init_version, stats.cipher_id) == (None, None)
    assert not session._probably_asleep()


@pytest.mark.parametrize(
    ("call", "what"),
    [
        pytest.param(lambda s: s.async_open_live(0), "live video", id="live"),
        pytest.param(
            lambda s: s.async_open_recording("/x.zxvideo", 0), "a recording", id="recording"
        ),
        pytest.param(
            lambda s: s.async_download_recording("/x.zxvideo", 0, lambda _f: None),
            "a recording download",
            id="download",
        ),
        pytest.param(
            lambda s: s.async_play_recording("/x.zxvideo", 0, lambda _f: None),
            "a recording's playback",
            id="play",
        ),
        pytest.param(
            lambda s: s.async_trigger_frame("/x.zxvideo", 0),
            "a recording's frame",
            id="trigger-frame",
        ),
    ],
)
async def test_a_p2p_only_request_is_refused_before_anything_is_sent(
    call: Callable[[StationSession], Awaitable[object]], what: str
) -> None:
    """The link carries no media: each media request is refused by that rule, naming
    itself, before anything is sent."""
    session, link = _linked_session()

    with pytest.raises(UnsupportedError) as raised:
        await call(session)

    assert not session.carries_media
    assert str(raised.value) == f"{what} is not sent over this station's WebRTC link"
    assert link.sent == []
    assert link.generation == 0  # refused before the link was even brought up


async def test_a_session_without_a_p2p_link_refuses_raw_p2p_sends() -> None:
    session, _ = _linked_session()
    await session.async_connect()

    for call in (
        session._require_transport,
        session._short_lived_session,
        session._require_p2p_creds,
    ):
        with pytest.raises(UnsupportedError):
            call()
    with pytest.raises(UnsupportedError):
        session._p2p  # noqa: B018 - the property raises


async def test_a_plain_frame_links_state_reaches_the_session_clear() -> None:
    session, _ = _linked_session()
    await session.async_connect()
    events: list[Event] = []
    session.subscribe(events.append)

    report = Frame(
        FrameType.ALARM_MODE_NOTIFY,
        bytes([FrameCipher.GCM, 0, 0xFF, 1, 0, 0]),
        (1).to_bytes(8, "little"),
    )
    session._dispatch(Inbound(2, report, session))

    assert session.active_mode is GuardMode.HOME
    assert session.state_authenticated is True
    assert any(isinstance(e, GuardModeChanged) for e in events)


@pytest.mark.parametrize("held", ["supervisor", "link"])
async def test_a_timeout_around_a_session_close_is_raised_once_it_is_closed(held: str) -> None:
    session, link = _session()
    await session.async_connect()
    release = asyncio.Event()

    async def supervising() -> None:
        try:
            await asyncio.Event().wait()
        finally:
            if held == "supervisor":
                await release.wait()

    async def close_link() -> None:
        if held == "link":
            await release.wait()
        link.closes += 1

    link.close = close_link  # type: ignore[method-assign]
    session._supervisor = asyncio.create_task(supervising())
    await asyncio.sleep(0)

    async def bounded() -> None:
        async with asyncio.timeout(0.01):
            await session.async_close()

    closing = asyncio.create_task(bounded())
    await asyncio.sleep(0.05)
    assert not closing.done()
    release.set()
    async with asyncio.timeout(2):
        with pytest.raises(TimeoutError):
            await closing
    assert (link.drops[-1], link.closes) == ("closed by the client", 1)
    assert session._supervisor is None


@pytest.mark.parametrize("through", WAYS)
async def test_a_session_close_awaited_in_its_supervisor_closes_the_link(
    through: Callable[[Close], Coroutine[Any, Any, None]],
) -> None:
    session, link = _session()
    await session.async_connect()

    async def supervising() -> None:
        await through(session.async_close)
        raise AssertionError("the supervisor ran on")

    task = session._supervisor = asyncio.create_task(supervising())
    done, _ = await asyncio.wait({task}, timeout=2)
    assert done
    assert task.cancelled()
    assert (link.drops[-1], link.closes) == ("closed by the client", 1)


async def test_a_session_closes_its_link_when_every_task_is_cancelled() -> None:
    """As when the loop ends: the wait for the supervisor is cut short, not the rest."""
    session, link = _session()
    await session.async_connect()
    release = asyncio.Event()

    async def supervising() -> None:
        try:
            await asyncio.Event().wait()
        finally:
            await release.wait()

    session._supervisor = asyncio.create_task(supervising())
    await asyncio.sleep(0)
    closing = asyncio.create_task(session.async_close())
    await asyncio.sleep(0)
    for task in asyncio.all_tasks() - {asyncio.current_task()}:
        task.cancel()
    async with asyncio.timeout(2):
        await asyncio.wait({closing})
    assert closing.cancelled()
    assert (link.drops[-1], link.closes) == ("closed by the client", 1)


async def test_a_session_close_logs_the_error_that_ended_its_supervisor(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger=session_module.__name__)
    session, link = _session()

    async def broken() -> None:
        raise RuntimeError("a bug in the idle check")

    session._supervisor = asyncio.create_task(broken())
    await asyncio.sleep(0)
    await session.async_close()
    assert link.closes == 1
    assert "supervising failed: RuntimeError('a bug in the idle check')" in caplog.text


async def test_closing_a_session_without_a_p2p_link_closes_its_link() -> None:
    session, link = _linked_session()
    await session.async_connect()

    await session.async_close()

    assert link.closes == 1
    assert link.drops == ["reconnecting", "closed by the client"]


def test_only_a_p2p_session_needs_a_p2p_id_local_p2p_accepts() -> None:
    """Another link takes the listed id as given (no still key from it); a P2P session
    (its P2P link) refuses an id local P2P cannot use."""

    async def provider(**_: object) -> P2PCredentials:
        raise AssertionError("no credentials are loaded")

    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        did="TESTPRA-000123456-ABCDE12345",
        link_factory=FakeLink,
    )
    assert session._listed_did is None
    linked, _ = _linked_session()
    assert str(linked._listed_did) == SYNTHETIC.did  # a usable id stays the still key
    with pytest.raises(ProtocolError, match="invalid DID"):
        StationSession(SYNTHETIC.station_sn, provider, did="TESTPRA-000123456-ABCDE12345")


def test_the_link_reads_the_session_constants_at_their_current_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session, _ = _session()
    values = {
        "DISCOVERY_ATTEMPTS": 7,
        "DISCOVERY_TIMEOUT": 1.25,
        "DISCOVERY_RETRY_DELAY": 0.125,
        "HANDSHAKE_TIMEOUT": 2.5,
        "CONN_INIT_MAX_LEN": 99,
        "RSA_RESULT_WINDOW": 3.5,
    }
    for name, value in values.items():
        monkeypatch.setattr(session_module, name, value)

    assert session._link_tuning() == LinkTuning(
        discovery_attempts=7,
        discovery_timeout=1.25,
        discovery_retry_delay=0.125,
        handshake_timeout=2.5,
        conn_init_max_len=99,
        rsa_result_window=3.5,
    )


async def test_the_p2p_link_logs_under_the_sessions_redacted_name(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def provider(**_: object) -> P2PCredentials:
        raise AssertionError("not called")

    async def wake(*, cached_only: bool = False) -> Wake | None:
        raise CloudError("cloud down")

    session = StationSession(SYNTHETIC.station_sn, provider, wake_provider=wake)
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.p2p.session")

    assert await session._p2p._wake(cached_only=False) is None

    lines = [
        r.getMessage() for r in caplog.records if r.name == "eufy_home_security.p2p.session.link"
    ]
    assert lines == [
        f"{redact_serial(SYNTHETIC.station_sn)}: no wake material (cloud down); "
        "trying LAN discovery only"
    ]


# ── the P2P link against a fake station ───────────────────────────────────────


@pytest.fixture
async def station() -> AsyncIterator[FakeStation]:
    fake = FakeStation()
    await fake.start()
    yield fake
    fake.stop()


def _p2p_session(station: FakeStation) -> StationSession:
    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    return StationSession(
        SYNTHETIC.station_sn, provider, host="127.0.0.1", port=station.discovery_port
    )


class _FailingLatch:
    """A stale-key latch whose save fails (a storage error) on every accepted handshake."""

    def retry_blocked_for(self) -> float:
        return 0.0

    async def async_refreshed(self) -> None:
        return None

    async def async_accepted(self) -> None:
        raise StorageError("disk full")


async def test_a_failed_latch_save_leaves_the_commands_their_identity(
    station: FakeStation,
) -> None:
    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        key_refresh=_FailingLatch(),
    )
    try:
        with pytest.raises(StorageError):
            await session.async_connect()
        assert session.connected
        assert session._require_creds().account_id == SYNTHETIC.account_id
        dump = await session.async_get_params()
    finally:
        await session.async_close()
    assert 255 in dump.devices


async def _wait_until(predicate: Any) -> None:
    async with asyncio.timeout(3):
        while not predicate():
            await asyncio.sleep(0.01)


async def test_a_p2p_reconnect_ends_the_old_connections_requests_and_announcement(
    station: FakeStation,
) -> None:
    station.unanswered_commands = {1234}
    session = _p2p_session(station)
    try:
        await session.async_get_params()  # announced: a parameter read answered
        assert session.stats().connected
        session._still_owed.append(("/a/late/still.jpg", time.monotonic() + 60))
        task = asyncio.create_task(session.async_send_command(1234, channel=0, timeout=5.0))
        await _wait_until(lambda: session._waiters)

        transport = session._p2p._transport
        assert transport is not None
        transport.close()  # the link died unnoticed: the next connect is a reconnect
        await session.async_connect()

        with pytest.raises(StationUnreachableError, match="reconnecting"):
            async with asyncio.timeout(3):
                await task
        assert not session._still_owed
        assert session.connected
        assert not session.announced  # until an application reply on the new link
        assert station.conn_inits == 2
    finally:
        await session.async_close()


UNREAD_FRAME_ERRORS = [
    ProtocolError("bad"),
    ValueError("bad"),
    KeyError("bad"),
    IndexError("bad"),
    TypeError("bad"),
    AttributeError("bad"),
    OverflowError("bad"),
    struct.error("bad"),
]


def _failing_dispatch(
    session: StationSession, monkeypatch: pytest.MonkeyPatch, error: Exception, *failing: int
) -> list[int]:
    """``session`` raises ``error`` on the frame types ``failing``; the types it got."""
    seen: list[int] = []

    def dispatch(inbound: Inbound) -> None:
        seen.append(inbound.type)
        if inbound.type in failing:
            raise error

    monkeypatch.setattr(session, "_dispatch", dispatch)
    return seen


def _chunk(index: int, *types: int) -> DrwChunk:
    return DrwChunk(0, index, b"".join(encode_frame(t, b"x", bytes(6)) for t in types))


@pytest.mark.parametrize("error", UNREAD_FRAME_ERRORS, ids=lambda e: type(e).__name__)
def test_a_frame_that_cannot_be_read_leaves_the_rest_of_its_chunk(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, error: Exception
) -> None:
    session = _bare_session()
    seen = _failing_dispatch(session, monkeypatch, error, 0x0400, 0x0402)
    session._p2p._on_chunk(_chunk(0, 0x0400, 0x0401, 0x0400, 0x0402, 0x0403))
    assert seen == [0x0400, 0x0401, 0x0400, 0x0402, 0x0403]
    assert session.stats().dropped_undecodable == 3
    lines = [r.getMessage().partition(": ")[2] for r in caplog.records]
    assert lines == ["frame 0x0400 dropped", "frame 0x0402 dropped"]  # once per type
    assert all(r.exc_info for r in caplog.records)


def test_an_error_that_is_not_the_frames_is_raised(monkeypatch: pytest.MonkeyPatch) -> None:
    session = _bare_session()
    seen = _failing_dispatch(session, monkeypatch, RuntimeError("no loop"), 0x0400)
    with pytest.raises(RuntimeError, match="no loop"):
        session._p2p._on_chunk(_chunk(0, 0x0400, 0x0401))
    assert seen == [0x0400]


async def test_a_session_teardown_closes_the_p2p_transport(station: FakeStation) -> None:
    session = _p2p_session(station)
    try:
        await session.async_connect()
        transport = session._p2p._transport
        assert transport is not None
        assert session.connected

        session._teardown("parameter probe unanswered", cause=DisconnectCause.PROBE_UNANSWERED)

        assert not transport.is_open
        assert session._p2p._transport is None
    finally:
        await session.async_close()


async def test_a_lost_transports_wrong_port_drops_stay_counted(station: FakeStation) -> None:
    session = _p2p_session(station)
    loop = asyncio.get_running_loop()
    other, _ = await loop.create_datagram_endpoint(
        asyncio.DatagramProtocol, local_addr=("127.0.0.1", 0)
    )
    try:
        await session.async_connect()
        transport = session._p2p._transport
        assert transport is not None
        assert transport.local_port is not None
        # The station's host, another port: not this session's traffic.
        other.sendto(encode_packet(MsgType.CLOSE), ("127.0.0.1", transport.local_port))
        await _wait_until(lambda: transport.wrong_port_drops == 1)
        assert session.stats().wrong_port_drops == 1

        station.send_close()
        await _wait_until(lambda: session._p2p._transport is None)

        assert session.stats().wrong_port_drops == 1
    finally:
        other.close()
        await session.async_close()


@pytest.mark.parametrize("end", ["close", "lost"])
@pytest.mark.parametrize("make", HELD_SESSIONS)
async def test_a_link_gone_during_the_credential_load_fails_the_connect_typed(
    station: FakeStation,
    make: Callable[[FakeStation], tuple[StationSession, _HeldProvider]],
    end: str,
) -> None:
    """A link closed or lost while the handshake loads the credentials fails that connect
    with StationUnreachableError and brings no session up; after a loss the next connect
    succeeds."""
    session, held = make(station)
    seen: list[dict[str, Any]] = []
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(lambda _loop, ctx: seen.append(ctx))
    try:
        connecting = await _connect_held(session, held)
        if end == "close":
            await session.async_close()
        else:  # the transport closes itself, then reports the loss
            transport = session._p2p._transport
            assert transport is not None
            transport._report_lost(SilentLinkError("no datagram from the station for 15s"))
        held.hold.set()
        async with asyncio.timeout(3):
            with pytest.raises(StationUnreachableError, match="during the session handshake"):
                await connecting
        assert not session.connected
        if end == "lost":  # a closed session stays closed
            async with asyncio.timeout(5):
                await session.async_connect()
            assert session.connected
    finally:
        held.hold.set()
        loop.set_exception_handler(None)
        await session.async_close()
    assert seen == []


class _HeldLatch(MemoryKeyRefreshLatch):
    """A key-refresh latch whose accept waits while :attr:`hold` is clear (a disk save)."""

    def __init__(self) -> None:
        super().__init__()
        self.hold = asyncio.Event()
        self.entered = asyncio.Event()

    async def async_accepted(self) -> None:
        self.entered.set()
        await self.hold.wait()
        await super().async_accepted()


async def test_a_link_lost_while_the_key_is_recorded_fails_the_connect_typed(
    station: FakeStation,
) -> None:
    """A link lost after the handshake, while the accepted key is still being recorded,
    fails that connect with StationUnreachableError; the next connect succeeds."""

    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    latch = _HeldLatch()
    session = StationSession(
        SYNTHETIC.station_sn,
        provider,
        host="127.0.0.1",
        port=station.discovery_port,
        key_refresh=latch,
    )
    try:
        connecting = asyncio.create_task(session.async_connect())
        async with asyncio.timeout(3):
            await latch.entered.wait()
        transport = session._p2p._transport
        assert transport is not None
        transport._report_lost(SilentLinkError("no datagram from the station for 15s"))
        latch.hold.set()
        async with asyncio.timeout(3):
            with pytest.raises(StationUnreachableError, match="went down during the connect"):
                await connecting
        assert not session.connected
        async with asyncio.timeout(5):
            await session.async_connect()
        assert session.connected
    finally:
        latch.hold.set()
        await session.async_close()


async def _no_credentials(**_: object) -> P2PCredentials:
    raise AssertionError("the fake link loads no credentials")


async def test_every_link_that_stands_is_told_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """The first connect, the supervisor's reconnect and a short-lived session's link; a
    request on a link that is up tells nothing."""
    monkeypatch.setattr(session_module, "RECONNECT_BACKOFF", (0.05,))
    station = FakeStation()
    await station.start()
    up: list[int] = []
    session = StationSession(
        SYNTHETIC.station_sn,
        Provider(station),
        host="127.0.0.1",
        port=station.discovery_port,
        expect_channels=(0,),
        on_link_up=lambda: up.append(station.conn_inits),
    )
    try:
        await session.async_start()
        await session.async_get_params()
        assert up == [1]
        station.send_close()
        async with asyncio.timeout(5):
            while len(up) < 2:
                await asyncio.sleep(0.01)
        await session.async_trigger_frame("/zx/clip.zxvideo", 1)
        assert up == [1, 2, 3]
    finally:
        await session.async_close()
        station.stop()


@pytest.mark.parametrize("ended", ["unanswered", "lost", "closed"])
async def test_a_link_that_does_not_stand_is_not_told(
    monkeypatch: pytest.MonkeyPatch, ended: str
) -> None:
    """No handshake reply, a link lost before the connect ended, a close meanwhile."""
    up: list[bool] = []

    class Ending(FakeLink):
        async def connect(self) -> CommandIdentity:
            identity = await super().connect()
            if ended == "unanswered":
                self.up = False
                raise StationUnreachableError("no handshake reply")
            if ended == "lost":
                self.up = False
            else:
                session._closed = True
            return identity

    session = StationSession(
        SYNTHETIC.station_sn,
        _no_credentials,
        link_factory=Ending,
        on_link_up=lambda: up.append(True),
    )
    with pytest.raises(StationUnreachableError):
        await session.async_connect()
    assert up == []


async def test_a_failing_link_listener_does_not_fail_the_connect(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def failing() -> None:
        raise ValueError("listener bug")

    session = StationSession(
        SYNTHETIC.station_sn, _no_credentials, link_factory=FakeLink, on_link_up=failing
    )
    await session.async_connect()
    assert session.connected
    assert "link listener failed" in caplog.text
    await session.async_close()
