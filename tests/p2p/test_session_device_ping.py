"""The station's device ping (1152) and the client's answer, as the eufy app gives it."""

from __future__ import annotations

import asyncio
import gc
import logging
import struct
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest

import eufy_home_security.p2p.session as session_module
from eufy_home_security.events import ConnectionChanged, DisconnectCause, Event
from eufy_home_security.exceptions import (
    CloudError,
    CommandNotAppliedError,
    StationUnreachableError,
)
from eufy_home_security.p2p import transport as transport_module
from eufy_home_security.p2p.crypto import FRAME_PLAIN
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.p2p.xzyh import FrameCipher, FrameType
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import FakeStation
from tests.p2p.test_session import Provider, RsaProvider, make_rsa_session, make_session, wait_until

PING_EVERY = 0.15
"""The fake's ping interval: a T8420's ~25 s, compressed."""

ANSWER_BODY = struct.pack("<II", 0, 0) + SYNTHETIC.account_id.encode().ljust(136, b"\0")
"""The client's 1152: ``[u32 channel 0][u32 value 0][char[128] account]``, padded to
whole AES blocks."""


@pytest.fixture
async def station() -> AsyncIterator[FakeStation]:
    fake = FakeStation()
    await fake.start()
    yield fake
    fake.stop()


def _gcm(station: FakeStation) -> StationSession:
    return make_session(station, Provider(station))


def _static_key(station: FakeStation) -> StationSession:
    """A static-key RSA session, the reporter's T8420 shape (the cloud serves no key)."""
    station.static_key_session = True
    station.cipher_id = 1
    return make_rsa_session(station, RsaProvider(station, rsa_key=False))


SESSIONS = [pytest.param(_gcm, id="gcm"), pytest.param(_static_key, id="static-key")]


def _ping(station: FakeStation, *, channel: int = 2, ftype: int = FrameType.DEVICE_PING) -> None:
    """One station ping (or another frame) as the T8420 sends it: 8 bytes, clear."""
    station.send_frame(
        ftype,
        bytes(8),
        cipher=FrameCipher.ECB,
        channel=channel,
        subheader=bytes([FrameCipher.ECB, 0, 0, FRAME_PLAIN, 0, 0]),
    )


def _replies(station: FakeStation) -> list[tuple[int, int, int]]:
    return [r for r in station.ecb_received if r[0] == FrameType.DEVICE_PING]


class _HeldProvider:
    """A credential provider whose load waits while :attr:`hold` is clear (a cloud call during
    the handshake), then raises :attr:`fail` or returns the wrapped provider's credentials."""

    def __init__(self, inner: Callable[..., Awaitable[P2PCredentials]]) -> None:
        self.inner = inner
        self.hold = asyncio.Event()
        self.hold.set()
        self.loading = asyncio.Event()
        self.fail: Exception | None = None

    async def __call__(self, **kwargs: Any) -> P2PCredentials:
        self.loading.set()
        await self.hold.wait()
        if self.fail is not None:
            raise self.fail
        return await self.inner(**kwargs)


def _held_gcm(station: FakeStation) -> tuple[StationSession, _HeldProvider]:
    held = _HeldProvider(Provider(station))
    session = StationSession(
        SYNTHETIC.station_sn, held, host="127.0.0.1", port=station.discovery_port
    )
    return session, held


def _held_static_key(station: FakeStation) -> tuple[StationSession, _HeldProvider]:
    station.static_key_session = True
    station.cipher_id = 1
    held = _HeldProvider(RsaProvider(station, rsa_key=False))
    return make_rsa_session(station, held), held


def _held_rsa(station: FakeStation) -> tuple[StationSession, _HeldProvider]:
    held = _HeldProvider(RsaProvider(station))
    return make_rsa_session(station, held), held


HELD_SESSIONS = [
    pytest.param(_held_gcm, id="gcm"),
    pytest.param(_held_static_key, id="static-key"),
    pytest.param(_held_rsa, id="rsa"),
]


async def _connect_held(session: StationSession, held: _HeldProvider) -> asyncio.Task[None]:
    """Start a connect and return it once its credential load waits on :attr:`hold`."""
    held.hold.clear()
    held.loading.clear()
    connecting = asyncio.create_task(session.async_connect())
    async with asyncio.timeout(3):
        await held.loading.wait()
    return connecting


@pytest.mark.parametrize("make", HELD_SESSIONS)
async def test_a_ping_during_the_handshake_is_answered_once_the_session_is_up(
    station: FakeStation, make: Callable[[FakeStation], tuple[StationSession, _HeldProvider]]
) -> None:
    """The ping that comes with the CONN_INIT answer, while the credentials still load, is
    owed until the session is up and answered then, on the first connect and on a
    reconnect (where the previous connection's credentials are still at hand)."""
    station.device_ping_every = 30.0  # one ping per connect, with its CONN_INIT answer
    session, held = make(station)
    try:
        for n in (1, 2):
            connecting = await _connect_held(session, held)
            await wait_until(lambda n=n: session.stats().device_pings_received == n)
            await asyncio.sleep(0.1)
            assert station.device_ping_replies == n - 1, "answered during the handshake"
            held.hold.set()
            await connecting
            await wait_until(lambda n=n: session.stats().device_pings_answered == n)
            assert station.device_ping_replies == n
            if n == 1:
                station.send_close()
                await wait_until(lambda: not session.connected)
        stats = session.stats()
    finally:
        held.hold.set()
        await session.async_close()
    assert stats.device_ping_answers_failed == 0
    assert station.conn_inits >= 2


async def test_a_ping_during_a_failed_handshake_is_dropped(station: FakeStation) -> None:
    """A connect that fails after the ping came drops the owed answer: nothing is sent,
    nothing counted as failed, no task left."""
    station.device_ping_every = 30.0
    session, held = _held_gcm(station)
    seen, restore = _loop_errors()
    try:
        connecting = await _connect_held(session, held)
        await wait_until(lambda: session.stats().device_pings_received == 1)
        held.fail = CloudError("the cloud is down")
        held.hold.set()
        with pytest.raises(CloudError):
            await connecting
        await asyncio.sleep(0.2)
        gc.collect()
        stats = session.stats()
        assert not [t for t in asyncio.all_tasks() if "device-ping" in t.get_name()]
    finally:
        restore()
        await session.async_close()
    assert seen == []
    assert station.device_ping_replies == 0
    assert (stats.device_pings_answered, stats.device_ping_answers_failed) == (0, 0)


@pytest.mark.parametrize("make", SESSIONS)
async def test_a_station_that_closes_unanswered_sessions_keeps_an_answering_client(
    station: FakeStation, make: Callable[[FakeStation], StationSession]
) -> None:
    """A station that pings every interval and CLOSEs after three unanswered pings keeps
    the session over six intervals: every ping is answered."""
    station.device_ping_every = PING_EVERY
    session = make(station)
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        await session.async_get_params(expect_channels={0})
        await wait_until(lambda: station.device_pings_sent >= 6, timeout=5.0)
        await wait_until(lambda: session.stats().device_pings_answered >= 6)
        stats = session.stats()
        assert session.connected
    finally:
        await session.async_close()
    assert (station.device_ping_closes, station.conn_inits) == (0, 1)
    downs = [e.cause for e in events if isinstance(e, ConnectionChanged) and not e.connected]
    assert downs == [DisconnectCause.CLOSED]  # the client's own close alone
    assert stats.device_pings_answered >= 6
    assert stats.device_pings_received - stats.device_pings_answered in {0, 1}  # one in flight
    assert stats.device_ping_answers_failed == 0


async def test_an_unanswering_client_is_closed_after_three_pings(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: with the answer switched off the same station closes the session one
    interval after its third ping."""

    async def silent(self: StationSession) -> None:
        return None

    monkeypatch.setattr(StationSession, "_answer_device_pings", silent)
    station.device_ping_every = PING_EVERY
    session = _gcm(station)
    events: list[Event] = []
    session.subscribe(events.append)
    try:
        await session.async_get_params(expect_channels={0})
        await wait_until(lambda: station.device_ping_closes == 1, timeout=5.0)
        await wait_until(lambda: not session.connected)
        stats = session.stats()
    finally:
        await session.async_close()
    assert station.device_ping_replies == 0
    assert stats.device_pings_received == 3
    assert stats.device_pings_answered == 0
    causes = [e.cause for e in events if isinstance(e, ConnectionChanged) and not e.connected]
    assert causes[0] is DisconnectCause.STATION_CLOSED


@pytest.mark.parametrize("make", SESSIONS)
async def test_the_answer_is_the_apps_1152_scalar(
    station: FakeStation, make: Callable[[FakeStation], StationSession]
) -> None:
    """Header channel 0, body ``[0][0][account]``, one answer per ping, its result read."""
    session = make(station)
    try:
        await session.async_get_params(expect_channels={0})
        _ping(station)
        await wait_until(lambda: session.stats().device_pings_answered == 1)
        stats = session.stats()
    finally:
        await session.async_close()
    assert _replies(station) == [(FrameType.DEVICE_PING, 0, 0)]
    assert station.ecb_bodies[-1] == ANSWER_BODY
    assert (stats.device_pings_received, stats.device_ping_answers_failed) == (1, 0)
    assert FrameType.DEVICE_PING not in station.params.get(0, {})


async def test_only_a_1152_on_the_notify_channel_is_a_ping(station: FakeStation) -> None:
    """On the request channel 1152 is a result; another type on the notify channel is not a
    ping. Neither is answered."""
    session = _gcm(station)
    try:
        await session.async_get_params(expect_channels={0})
        station.send_frame(
            FrameType.DEVICE_PING, struct.pack("<i", 0) + bytes(12), cipher=FrameCipher.ECB
        )
        _ping(station, ftype=FrameType.ALARM_DELAY_NOTIFY)
        _ping(station)  # the positive control, sent last
        await wait_until(lambda: station.device_ping_replies == 1)
        await asyncio.sleep(0.1)
        stats = session.stats()
    finally:
        await session.async_close()
    assert len(_replies(station)) == 1
    assert stats.device_pings_received == 1


async def test_a_ping_while_a_command_holds_the_lock_is_answered_after_it(
    station: FakeStation,
) -> None:
    """The answer waits for the command lock: pings during another command are answered
    once that command ends, by one answer, and the command's own result stays its own."""
    station.ecb_apply_late = True  # the 1250 below is taken, never answered
    session = _gcm(station)
    try:
        await session.async_get_params(expect_channels={0})
        command = asyncio.create_task(
            session.async_send_ecb_scalar(1250, 30, channel=0, timeout=1.5)
        )
        await wait_until(lambda: bool(station.ecb_received))
        for _ in range(3):
            _ping(station)
        await asyncio.sleep(0.2)
        assert station.device_ping_replies == 0, "sent while the command held the lock"
        with pytest.raises(CommandNotAppliedError):
            await command
        await wait_until(lambda: session.stats().device_pings_answered == 1)
        await asyncio.sleep(0.2)
        stats = session.stats()
    finally:
        await session.async_close()
    assert station.ecb_received == [(1250, 0, 30), (FrameType.DEVICE_PING, 0, 0)]
    assert (stats.device_pings_received, stats.device_pings_answered) == (3, 1)


async def test_a_ping_after_the_answer_went_out_gets_one_more(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A ping that arrives while the answer waits for its result is answered once more
    after it; any number of them share that one answer. An answer without a result is
    counted as failed and logged once per throttle window, never raised, without the
    generic no-result text's hint at the account."""
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.4)
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.p2p.session")
    station.device_ping_reply_code = None
    session = _gcm(station)
    try:
        await session.async_get_params(expect_channels={0})
        _ping(station)
        await wait_until(lambda: station.device_ping_replies == 1)
        for _ in range(3):
            _ping(station)
        await wait_until(lambda: station.device_ping_replies == 2, timeout=3.0)
        await wait_until(lambda: session.stats().device_ping_answers_failed == 2, timeout=3.0)
        await asyncio.sleep(0.6)
        stats = session.stats()
        assert session.connected
    finally:
        await session.async_close()
    assert station.device_ping_replies == 2
    assert (stats.device_pings_received, stats.device_pings_answered) == (4, 0)
    failed = [r for r in caplog.records if "device ping answer" in r.getMessage()]
    assert [r.getMessage() for r in failed] == [
        f"{session._log_name}: device ping answer taken without a result"
    ]


async def test_a_ping_owed_after_a_throttled_failure_is_answered_at_once(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failure whose log line the throttle holds back does not end the answering: a ping
    that came while that answer waited is answered at once, not with the next ping."""
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.3)
    station.device_ping_reply_code = None
    session = _gcm(station)
    try:
        await session.async_get_params(expect_channels={0})
        _ping(station)
        await wait_until(lambda: station.device_ping_replies == 1)
        _ping(station)  # owed while the first answer fails, which is logged
        await wait_until(lambda: station.device_ping_replies == 2, timeout=3.0)
        _ping(station)  # owed while the second fails, whose log line is held back
        await wait_until(lambda: station.device_ping_replies == 3, timeout=3.0)
        await wait_until(lambda: session.stats().device_ping_answers_failed == 3, timeout=3.0)
        stats = session.stats()
    finally:
        await session.async_close()
    assert (stats.device_pings_received, stats.device_pings_answered) == (3, 0)


async def test_a_refused_answer_is_logged_with_its_error(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """An answer the station refuses is counted as failed, not raised, and logged with its
    error class and text."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.p2p.session")
    station.device_ping_reply_code = -110
    session = _gcm(station)
    try:
        await session.async_get_params(expect_channels={0})
        _ping(station)
        await wait_until(lambda: session.stats().device_ping_answers_failed == 1)
        await asyncio.sleep(0.1)
        stats = session.stats()
        assert session.connected
    finally:
        await session.async_close()
    assert (stats.device_pings_received, stats.device_pings_answered) == (1, 0)
    failed = [r for r in caplog.records if "device ping answer" in r.getMessage()]
    assert [r.getMessage() for r in failed] == [
        f"{session._log_name}: device ping answer failed: CommandRejectedError: "
        "command 1152 rejected with code -110: INVALID_PARAM"
    ]


def _loop_errors() -> tuple[list[dict[str, Any]], Callable[[], None]]:
    loop = asyncio.get_running_loop()
    seen: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _loop, ctx: seen.append(ctx))
    return seen, lambda: loop.set_exception_handler(None)


async def test_closing_during_an_answer_leaves_no_task(station: FakeStation) -> None:
    """A close while the answer waits for its result ends the answer: no task, no error for
    the loop, nothing counted as failed."""
    station.device_ping_reply_code = None
    session = _gcm(station)
    seen, restore = _loop_errors()
    try:
        await session.async_get_params(expect_channels={0})
        _ping(station)
        await wait_until(lambda: station.device_ping_replies == 1)
        task = session._device_ping_task
        assert task is not None
        assert not task.done()
        async with asyncio.timeout(2):
            await session.async_close()
        assert task.done()
        assert session._device_ping_task is None
        _ping(station)  # never reaches a closed session
        await asyncio.sleep(0.2)
        gc.collect()
        stats = session.stats()
    finally:
        restore()
        await session.async_close()
    assert seen == []
    assert station.device_ping_replies == 1
    assert (stats.device_pings_received, stats.device_pings_answered) == (1, 0)
    assert stats.device_ping_answers_failed == 0  # ended by the close, not failed
    assert not [t for t in asyncio.all_tasks() if "device-ping" in t.get_name()]


async def test_a_lost_link_drops_an_owed_answer(station: FakeStation) -> None:
    """A ping owed when the link goes is not answered later, on this link or the next."""
    station.ecb_apply_late = True
    session = _gcm(station)
    try:
        await session.async_get_params(expect_channels={0})
        command = asyncio.create_task(
            session.async_send_ecb_scalar(1250, 30, channel=0, timeout=2.0)
        )
        await wait_until(lambda: bool(station.ecb_received))
        _ping(station)
        await wait_until(lambda: session.stats().device_pings_received == 1)
        station.send_close()
        with pytest.raises(StationUnreachableError):
            await command
        await wait_until(lambda: not session.connected)
        await session.async_get_params(expect_channels={0})  # the next link
        await asyncio.sleep(0.2)
        stats = session.stats()
    finally:
        await session.async_close()
    assert station.device_ping_replies == 0
    assert (stats.device_pings_answered, stats.device_ping_answers_failed) == (0, 0)


async def test_answering_pings_does_not_keep_an_on_demand_session_open(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The answers are keepalive traffic: an on-demand session the station pings still
    closes once idle."""
    monkeypatch.setattr(transport_module, "KEEPALIVE_INTERVAL", 0.05)
    monkeypatch.setattr(session_module, "_IDLE_CHECK_EVERY", 0.05)
    station.device_ping_every = 0.05
    station.device_ping_close_after = 100
    session = StationSession(
        SYNTHETIC.station_sn,
        Provider(station),
        host="127.0.0.1",
        port=station.discovery_port,
        on_demand=True,
        idle_close=0.4,
    )
    try:
        await session.async_start()
        await session.async_get_params(expect_channels={0})
        await wait_until(lambda: station.device_ping_replies >= 2)
        await wait_until(lambda: not session.connected, timeout=3.0)
    finally:
        await session.async_close()
    assert station.device_ping_closes == 0
