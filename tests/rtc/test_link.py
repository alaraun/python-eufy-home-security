"""A station session over the WebRTC link, against the loopback fake station."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Callable
from typing import Any

import pytest

from eufy_home_security.events import ConnectionChanged, Event, ParamChanged, SecurityEvent
from eufy_home_security.exceptions import (
    CommandUnsupportedError,
    CommunicationError,
    StationUnreachableError,
    UnsupportedError,
)
from eufy_home_security.models import FrameCipher
from eufy_home_security.p2p.session import CommandIdentity, CommandOutcome, StationSession
from eufy_home_security.p2p.session.link import CommandRoute, LinkHost, StationLink
from eufy_home_security.p2p.xzyh import FrameType, encode_frame
from eufy_home_security.rtc import link as link_mod
from eufy_home_security.rtc import session as rtc_session_mod
from eufy_home_security.rtc.command import encrypt_command, is_sealed
from eufy_home_security.rtc.data_channel import DataMsgType
from eufy_home_security.rtc.link import RtcLink
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.rtc import FakeRtcStation, rtc_config

IDENTITY = CommandIdentity(SYNTHETIC.account_id, "user")


@pytest.fixture
async def fake() -> AsyncIterator[FakeRtcStation]:
    server = FakeRtcStation()
    await server.start()
    yield server
    await server.close()
    assert server.refused == []


@pytest.fixture
def fast_reconnect(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rtc_session_mod, "LOSS_DELAY", 0.05)
    monkeypatch.setattr(rtc_session_mod, "REINIT_DELAY", 0.05)


@pytest.fixture
async def make(fake: FakeRtcStation) -> AsyncIterator[Callable[..., StationSession]]:
    made: list[StationSession] = []

    def build(**kwargs: Any) -> StationSession:
        identities: list[CommandIdentity] = []

        async def identity() -> CommandIdentity:
            identities.append(IDENTITY)
            return IDENTITY

        async def no_credentials(**_: object) -> Any:
            raise AssertionError("a WebRTC session loads no P2P credentials")

        def factory(host: LinkHost) -> StationLink:
            return RtcLink(
                host,
                rtc_config(),
                identity,
                ice_factory=fake.ice_factory,
                signaling_port=fake.port,
                tcp_ports=(fake.tcp_port,),
            )

        kwargs.setdefault("expect_channels", (0,))
        session = StationSession(
            SYNTHETIC.station_sn, no_credentials, link_factory=factory, **kwargs
        )
        made.append(session)
        return session

    yield build
    for session in made:
        await session.async_close()


def _link(session: StationSession) -> RtcLink:
    link = session._link
    assert isinstance(link, RtcLink)
    return link


async def _wait_until(check: Callable[[], object], timeout: float = 5.0) -> None:
    async with asyncio.timeout(timeout):
        while not check():
            await asyncio.sleep(0.01)


async def test_a_parameter_dump_comes_back_over_the_data_channel(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.params[255][1224] = "1"
    session = make()

    dump = await session.async_get_params()

    assert dump.devices[255][1224] == "1"
    assert session.guard_mode == 1
    assert fake.station.param_queries == 1
    assert session.state_authenticated is True  # sealed: the media key's tag
    # Every command the station took was sealed (the fixture asserts nothing refused).
    assert [t for t, _, _ in fake.commands] == [FrameType.PARAM_NOTIFY]
    assert session.stats().connects_by_path == {link_mod.CONNECT_PATH: 1}


async def test_a_setting_write_is_applied_and_reads_back(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.reply_to_settings = True
    session = make()

    outcome = await session.async_send_command(
        1011, channel=0, value3=1, payload={"channel": 0, "enable": 1}
    )
    dump = await session.async_get_params()

    assert outcome is CommandOutcome.APPLIED
    sent = [json.loads(p.rstrip(b"\0")) for t, _, p in fake.commands if t == FrameType.CMD_TRANSFER]
    assert [(o["cmd"], o["account_id"], o["mChannel"]) for o in sent] == [
        (1011, SYNTHETIC.account_id, 0)
    ]
    assert dump.devices[0][1011] == "1"


async def test_history_rows_come_back_over_the_data_channel(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.rows = [
        {
            "record_id": 2026091400034,
            "device_sn": SYNTHETIC.camera_sn,
            "station_sn": SYNTHETIC.station_sn,
            "start_time": "2026-09-14 15:14:43",  # hygiene: ok
            "storage_type": 5,
            "thumb_path": "/zx/rec.jpg",
        }
    ]
    session = make()

    history = await session.async_list_history("20260914", "20260915")

    assert [r.record_id for r in history] == [2026091400034]
    assert history[0].device_sn == SYNTHETIC.camera_sn


async def test_a_station_notify_reaches_the_session_authenticated(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    session = make()
    await session.async_get_params()
    events: list[Event] = []
    session.subscribe(events.append)
    ciphers: list[FrameCipher] = []
    session.add_notify_listener(lambda _obj, cipher: ciphers.append(cipher))

    fake.station.push_camera_event(3102)
    await _wait_until(lambda: any(isinstance(e, SecurityEvent) for e in events))

    pushed = next(e for e in events if isinstance(e, SecurityEvent))
    assert pushed.authenticated
    assert pushed.device_sn == SYNTHETIC.camera_sn
    assert ciphers == [FrameCipher.GCM]


async def test_an_unasked_dump_updates_the_parameters(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    session = make()
    await session.async_get_params()
    events: list[Event] = []
    session.subscribe(events.append)

    fake.station.params[0][1101] = "42"
    fake.station.send_param_dump()
    await _wait_until(lambda: any(isinstance(e, ParamChanged) for e in events))

    assert session.params[(0, 1101)] == "42"


@pytest.mark.usefixtures("fast_reconnect")
async def test_a_lost_data_channel_reconnects_on_the_rtc_schedule(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    session = make()
    events: list[Event] = []
    session.subscribe(events.append)
    await session.async_start(probe_every=60.0)
    assert session.announced
    link = _link(session)
    generation = link.link_generation

    await fake.break_link()
    await _wait_until(lambda: not session.connected)
    await _wait_until(lambda: session.announced, timeout=10.0)

    states = [e.connected for e in events if isinstance(e, ConnectionChanged)]
    assert states == [True, False, True]
    assert link.link_generation == generation + 1
    assert fake.station.param_queries == 2  # the session re-read the parameters
    assert len(fake.device_channels) == 2
    assert session.stats().reconnects == 1


@pytest.mark.usefixtures("fast_reconnect")
async def test_a_connect_while_the_rtc_session_reconnects_waits_for_it(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    session = make()
    await session.async_connect()
    await fake.break_link()
    await _wait_until(lambda: not session.connected)
    assert _link(session)._rtc.data_channel is None  # reconnecting, nothing to adopt

    await session.async_connect()

    assert session.connected
    assert _link(session).link_generation == 2


@pytest.mark.usefixtures("fast_reconnect")
async def test_a_command_waiting_when_the_link_is_lost_fails(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.unanswered_commands = {1234}
    session = make()
    await session.async_get_params()
    task = asyncio.create_task(session.async_send_command(1234, channel=0, timeout=10.0))
    await _wait_until(lambda: any(t == FrameType.CMD_TRANSFER for t, _, _ in fake.commands))

    await fake.break_link()

    with pytest.raises(StationUnreachableError):
        async with asyncio.timeout(5):
            await task


async def test_a_command_receipt_settles_the_command(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.unhandled_commands = {1234}
    session = make()

    with pytest.raises(CommandUnsupportedError):
        await session.async_send_command(1234, channel=0, timeout=3.0)


async def test_a_hang_up_fails_a_waiting_command_before_the_reconnect_wait(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.unanswered_commands = {1234}
    session = make()
    await session.async_get_params()
    task = asyncio.create_task(session.async_send_command(1234, channel=0, timeout=10.0))
    await _wait_until(lambda: any(t == FrameType.CMD_TRANSFER for t, _, _ in fake.commands))

    fake.hang_up()

    with pytest.raises(StationUnreachableError):
        async with asyncio.timeout(rtc_session_mod.LOSS_DELAY / 2):
            await task


async def test_a_clear_station_gets_clear_commands(make: Callable[..., StationSession]) -> None:
    clear = FakeRtcStation(sealed=False, dump_on_connect=True)
    await clear.start()
    try:
        session = StationSession(
            SYNTHETIC.station_sn,
            _no_credentials,
            link_factory=lambda host: RtcLink(
                host,
                rtc_config(),
                _identity,
                ice_factory=clear.ice_factory,
                signaling_port=clear.port,
                tcp_ports=(clear.tcp_port,),
            ),
        )
        try:
            await session.async_connect()
            await _wait_until(lambda: (255, 1216) in session.params)
            dump = await session.async_get_params()
        finally:
            await session.async_close()
    finally:
        await clear.close()
    assert clear.refused == []  # the query went in clear, as the station's dump came
    assert dump.devices[255][1216] == "Home Base"
    assert session.state_authenticated is False  # nothing authenticates a clear frame


async def test_the_rtcp_route_is_refused(make: Callable[..., StationSession]) -> None:
    session = make()
    await session.async_connect()

    with pytest.raises(UnsupportedError, match="media call"):
        session._link.send_command(b"{}", route=CommandRoute.RTCP)


async def test_a_command_without_a_connection_is_refused(
    make: Callable[..., StationSession],
) -> None:
    session = make()

    with pytest.raises(StationUnreachableError):
        session._link.send_command(b"{}")


async def test_an_undecodable_station_frame_is_counted_and_dropped(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    session = make()
    await session.async_get_params()
    before = session.stats().dropped_undecodable
    frame = encrypt_command(b"x" * 16, encode_frame(FrameType.NOTIFY_PAYLOAD, b"{}", bytes(6)), 0)
    assert is_sealed(frame)

    fake.device_channels[-1].send_nowait(frame, msg_type=DataMsgType.COMMAND)  # another key
    await _wait_until(lambda: session.stats().dropped_undecodable > before)

    assert session.connected


async def test_a_delivered_command_is_acknowledged_by_its_token(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.unanswered_commands = {1234}
    session = make()
    await session.async_connect()
    link = _link(session)

    token = link.send_command(b'{"cmd": 1234}')
    await _wait_until(lambda: link.acked([token]))

    assert not link.acked([token + 1])  # a send that never happened
    assert not link.acked([])


async def test_the_link_refuses_connect_after_close(make: Callable[..., StationSession]) -> None:
    session = make()
    await session.async_connect()
    link = _link(session)

    await session.async_close()

    assert not link.connected
    with pytest.raises(StationUnreachableError):
        await link.connect()


async def test_a_failed_first_connect_leaves_nothing_running(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.call_reply = "busy"
    session = make()

    with pytest.raises(CommunicationError):
        await session.async_connect()

    fake.call_reply = "answer"
    await session.async_connect()
    assert session.connected


async def _identity() -> CommandIdentity:
    return IDENTITY


async def _no_credentials(**_: object) -> Any:
    raise AssertionError("a WebRTC session loads no P2P credentials")
