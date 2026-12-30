"""A station session over the WebRTC link, against the loopback fake station."""

from __future__ import annotations

import asyncio
import dataclasses
import gc
import json
import logging
import struct
import zlib
from collections.abc import AsyncIterator, Awaitable, Callable
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import eufy_home_security.p2p.session as session_mod
from eufy_home_security.devices.device_alarm import USER_NAME_SLOT
from eufy_home_security.devices.recipes import query_preset_positions
from eufy_home_security.events import (
    ConnectionChanged,
    DisconnectCause,
    Event,
    ParamChanged,
    SecurityEvent,
)
from eufy_home_security.exceptions import (
    AccountRejectedError,
    CommandNotAppliedError,
    CommandRejectedError,
    CommandUnsupportedError,
    CommunicationError,
    DeviceTimeoutError,
    EufySecurityError,
    NoCachedSessionError,
    ProtocolError,
    StationUnreachableError,
    UnsupportedError,
)
from eufy_home_security.models import FrameCipher, GuardMode
from eufy_home_security.p2p.messages import CMD_SET_DEVS_TONE_FILE, string_command_body
from eufy_home_security.p2p.session import CommandIdentity, CommandOutcome, StationSession
from eufy_home_security.p2p.session.core import Inbound
from eufy_home_security.p2p.session.link import CommandRoute, LinkHost, StationLink
from eufy_home_security.p2p.session.recorder import (
    CommandResult,
    ConnectResult,
    LinkKind,
    Purpose,
)
from eufy_home_security.p2p.session.stats import STAT_KEY_LIMIT
from eufy_home_security.p2p.storage_info import CMD_SD_INFO
from eufy_home_security.p2p.xzyh import Frame, FrameType, encode_frame
from eufy_home_security.rtc import frame_stream as frame_stream_mod
from eufy_home_security.rtc import link as link_mod
from eufy_home_security.rtc import session as rtc_session_mod
from eufy_home_security.rtc.command import encrypt_command, is_sealed
from eufy_home_security.rtc.crypto import RtcSignalingCrypto
from eufy_home_security.rtc.data_channel import DataMsgType, LinkMessage
from eufy_home_security.rtc.link import RtcLink
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.rtc import (
    DEVICE_INFO,
    FakeRtcStation,
    rtc_config,
    wrong_link_header,
)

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
    monkeypatch.setattr(rtc_session_mod, "RESTART_DELAY", 0.05)


CLEAR_FIRMWARE, SEALING_FIRMWARE = 3742, 3743


@pytest.fixture
async def make(fake: FakeRtcStation) -> AsyncIterator[Callable[..., StationSession]]:
    made: list[StationSession] = []

    def build(*, firmware: int | None = SEALING_FIRMWARE, **kwargs: Any) -> StationSession:
        identities: list[CommandIdentity] = []

        async def identity() -> CommandIdentity:
            identities.append(IDENTITY)
            return IDENTITY

        async def no_credentials(**_: object) -> Any:
            raise AssertionError("a WebRTC session loads no P2P credentials")

        def factory(host: LinkHost) -> StationLink:
            return RtcLink(
                host,
                rtc_config(firmware=firmware),
                identity,
                ice_factory=fake.ice_factory,
                signaling_port=fake.port,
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


def empty_own_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every CALL names a key empty up to its first NUL."""
    monkeypatch.setattr(RtcSignalingCrypto, "new_media_secret", lambda _self, n: "\x00" * n)


def _link(session: StationSession) -> RtcLink:
    link = session._link
    assert isinstance(link, RtcLink)
    return link


async def _wait_until(check: Callable[[], object], timeout: float = 5.0) -> None:
    async with asyncio.timeout(timeout):
        while not check():
            await asyncio.sleep(0.01)


async def test_an_own_stations_blocks_without_255_complete_a_read(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.params = {0: {1101: "64"}, 1000: {1101: "65", 1013: "1"}}
    fake.station.own_labels = (0, 1000)
    session = make(block_aliases={82: (255, 0)})
    dump = await session.async_get_params(timeout=5)
    assert dump.devices == {ch: {1101: "65", 1013: "1"} for ch in (255, 0)}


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
    # Its form is this link's own: 255 and 933 (903 over P2P), header channel 0.
    assert fake.commands == [(FrameType.PARAM_NOTIFY, 0, struct.pack("<II", 255, 933))]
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


async def test_a_receipt_result_takes_the_acknowledgement_whatever_channel_it_names(
    fake: FakeRtcStation, make: Callable[..., StationSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Over WebRTC a ``receipt_result`` request (an accessory's alarm test) takes the
    station's acknowledgement on the request channel even when its byte 2 names another
    channel: only a P2P GCM session binds it to the request's channel."""
    monkeypatch.setattr(session_mod, "COMMAND_RESULT_TIMEOUT", 0.5)
    fake.station.receipt_channel = 0xFF
    session = make()
    async with asyncio.timeout(5):
        outcome = await session.async_send_command(
            1826, channel=3, timeout=0.5, receipt_result=True
        )
    assert outcome is CommandOutcome.DELIVERED
    assert [h for t, h, _ in fake.commands if t == FrameType.CMD_TRANSFER] == [3]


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


CRYPTO_KEY = "q" * 16


async def test_a_station_answering_with_a_crypto_key_is_served_under_that_key(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """The station seals its notifications and opens commands under the answer's
    ``crypto_key`` only; the link takes that key over the client's own."""
    fake.crypto_key = CRYPTO_KEY
    session = make()
    fake.station.params[255][1224] = "1"
    dump = await session.async_get_params(timeout=3.0)
    assert dump.devices[255][1224] == "1"
    assert session.state_authenticated is True
    events: list[Event] = []
    session.subscribe(events.append)

    fake.station.push_camera_event(3102)
    await _wait_until(lambda: any(isinstance(e, SecurityEvent) for e in events))

    assert next(e for e in events if isinstance(e, SecurityEvent)).authenticated
    assert [t for t, _, _ in fake.commands] == [FrameType.PARAM_NOTIFY]


@pytest.mark.parametrize(
    "extra",
    [{}, {"crypto_key": "", "crypto_iv": ""}, {"crypto_key": 10**16, "crypto_iv": 7}],
    ids=["absent", "empty", "no-text"],
)
@pytest.mark.parametrize("echo", [True, False], ids=["repeated", "differs"])
async def test_without_a_crypto_key_text_the_clients_own_key_seals(
    fake: FakeRtcStation, make: Callable[..., StationSession], extra: dict[str, Any], echo: bool
) -> None:
    """No ``crypto_key`` (a HomeBase 3's answer), an empty one and a non-text one: commands
    and notifications go under the key of the client's CALL, whether the answer's
    ``sdp_info`` repeats it (as a HomeBase 3's does) or names another."""
    fake.answer_extra = extra
    fake.echo_key = fake.echo_iv = echo
    session = make()
    await session.async_get_params(timeout=3.0)
    assert session.state_authenticated is True  # the dump opened under that key
    # Taken sealed under that key (the fixture asserts nothing refused).
    assert [t for t, _, _ in fake.commands] == [FrameType.PARAM_NOTIFY]


async def test_a_crypto_key_shorter_than_16_bytes_seals_padded_with_zero_bytes(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """A short ``crypto_key`` is the command key zero-padded to 16 bytes, never the
    client's own key: the station opens the query and its dump authenticates."""
    fake.crypto_key = "short"
    session = make()
    await session.async_get_params(timeout=3.0)
    assert session.state_authenticated is True
    assert [t for t, _, _ in fake.commands] == [FrameType.PARAM_NOTIFY]


async def test_a_sealing_station_with_an_empty_call_key_refuses_the_command(
    fake: FakeRtcStation, make: Callable[..., StationSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """With a call key empty up to its first NUL the link still connects; a command it
    would seal is refused with ``ProtocolError`` at the seal (as the eufy app sends none
    under an empty key), and nothing reaches the station."""
    empty_own_key(monkeypatch)
    session = make()
    await session.async_connect()
    with pytest.raises(ProtocolError, match="call key is empty"):
        await session.async_get_params(timeout=1.0)
    assert fake.commands == []
    assert session.connected


@pytest.mark.parametrize("field", ["crypto_key", "crypto_iv"])
async def test_an_answer_whose_crypto_key_is_no_utf_8_text_fails_the_connect(
    fake: FakeRtcStation, make: Callable[..., StationSession], field: str
) -> None:
    """An answer whose ``crypto_key`` / ``crypto_iv`` does not encode as UTF-8 fails the
    link's connect with ``ProtocolError``; nothing stays up, and a readable answer connects."""
    fake.answer_extra = {field: "\ud800" + CRYPTO_KEY}
    session = make()
    with pytest.raises(ProtocolError, match=f"{field} is no UTF-8 text"):
        await session.async_connect()
    assert not session.connected
    assert fake.commands == []

    fake.answer_extra = {}
    await session.async_connect()
    assert session.connected


async def test_a_crypto_key_empty_up_to_its_first_nul_keys_the_fake_by_the_clients_key(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """The fake station keys its frames as the client does: a ``crypto_key`` empty up to
    its first NUL leaves the client's own key."""
    fake.crypto_key = "\x00" + CRYPTO_KEY
    session = make()
    await session.async_get_params(timeout=3.0)
    assert session.state_authenticated is True
    assert [t for t, _, _ in fake.commands] == [FrameType.PARAM_NOTIFY]


async def test_a_command_returned_unopened_is_counted_and_logged_once(
    fake: FakeRtcStation, make: Callable[..., StationSession], caplog: pytest.LogCaptureFixture
) -> None:
    """Each sealed command comes back as it was sent, in place of an acknowledgement; its
    code is still read as the first int32 as it came."""
    fake.return_unopened = True
    session = make()
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.rtc.link")
    for _ in range(2):
        with pytest.raises(EufySecurityError):
            await session.async_get_params(timeout=0.5)
    assert fake.returned == [FrameType.PARAM_NOTIFY] * 2
    rtc = session.stats().rtc
    assert rtc is not None
    assert rtc["commands_returned_unopened"] == 2
    lines = [r for r in caplog.records if "command came back unopened" in r.getMessage()]
    assert len(lines) == 1


async def test_a_positive_acknowledgement_is_success_and_sent_once(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """Over P2P 5 is busy: sent once more, then an error."""
    fake.station.unanswered_commands = {1132}
    session = make()
    await session.async_get_params()
    ack = b"XZYH" + struct.pack("<HI", 1132, 132) + bytes([1, 0, 0xFF, 0, 0, 0])
    ack += struct.pack("<i", 5) + bytes(128)
    async with asyncio.timeout(5):
        task = asyncio.create_task(session.async_send_string_command(1132, "x", timeout=3.0))
        await _wait_until(lambda: any(t == 1132 for t, _, _ in fake.commands))
        _send_bare(fake, DataMsgType.COMMAND, ack)
        await task
    assert [t for t, _, _ in fake.commands].count(1132) == 1


async def test_a_returned_command_keeps_its_code_whatever_its_sign(
    make: Callable[..., StationSession],
) -> None:
    """A code read off the command's own tag is no success; the same code of a station is."""
    link = _link(make())
    body = struct.pack("<i", 77) + bytes(60)
    link._keep_sent(1132, body, sealed=True)
    returned = Frame(1132, bytes(6), body)
    assert link.decode_receipt(link_mod.COMMAND_CHANNEL, returned) == (77, None)
    for other in (body + b"\0", body[:15] + b"\1" + body[16:]):
        frame = Frame(1132, bytes(6), other)
        assert link.decode_receipt(link_mod.COMMAND_CHANNEL, frame) == (0, None)
    assert link.decode_receipt(link_mod.COMMAND_CHANNEL, Frame(1133, bytes(6), body)) == (0, None)


async def test_only_the_sealed_commands_own_tag_and_length_count_as_returned(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """An acknowledgement counts only with the length of the last sealed command of its
    type and that command's tag first; a real code-0 acknowledgement counts nothing."""
    session = make()
    await session.async_get_params(timeout=3.0)  # acknowledged with code 0
    link = _link(session)
    (kept,) = link._sent_tags.values()
    tag, length = kept[:16], int.from_bytes(kept[16:], "little")
    for ftype, payload in [
        (FrameType.PARAM_NOTIFY, tag + bytes(length - 15)),  # one byte longer
        (FrameType.PARAM_NOTIFY, bytes(16) + bytes(length - 16)),  # another tag
        (FrameType.PARAM_NOTIFY, tag[:15] + bytes([tag[15] ^ 1]) + bytes(length - 16)),
        (FrameType.CMD_TRANSFER, tag + bytes(length - 16)),  # another type
    ]:
        link._check_returned(Frame(ftype, bytes(6), payload))
    rtc = session.stats().rtc
    assert rtc is not None
    assert rtc["commands_returned_unopened"] == 0
    link._check_returned(Frame(FrameType.PARAM_NOTIFY, bytes(6), tag + bytes(length - 16)))
    assert _link(session).stats().rtc == {**rtc, "commands_returned_unopened": 1}


async def test_the_tags_kept_for_returned_commands_are_bounded_by_frame_type(
    make: Callable[..., StationSession],
) -> None:
    """The link keeps the last sealed command of at most ``MAX_SENT_TAGS`` frame types:
    the type kept longest ago goes first, a type sent again counts as the newest."""
    link = _link(make())
    bound = link_mod.MAX_SENT_TAGS
    for frame_type in range(bound - 1):
        link._keep_sent(frame_type, bytes([frame_type]) * 40, sealed=True)
    link._keep_sent(0, b"\xff" * 40, sealed=True)  # type 0 again: now the newest
    link._keep_sent(bound - 1, b"\xee" * 40, sealed=True)  # full
    link._keep_sent(bound, b"\xee" * 40, sealed=True)
    assert len(link._sent_tags) == bound
    assert 1 not in link._sent_tags
    assert link._sent_tags[0][:16] == b"\xff" * 16
    assert bound in link._sent_tags


async def test_the_stations_messages_are_counted_in_the_stats(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """A receipt, a dump of two frames and the station's heartbeats; nothing goes unread."""
    fake.heartbeat_every = 0.05
    session = make()
    await session.async_get_params()

    def link() -> dict[str, Any]:
        record = _link(session).stats().rtc
        assert record is not None
        link: dict[str, Any] = record["last_attempts"][-1]["link"]
        return link

    await _wait_until(lambda: link()["messages"].get("heartbeat", 0) >= 3)
    messages = link()["messages"]
    assert (messages["command"], messages["notify"], link()["refused"]) == (1, 2, 0)


async def test_the_stations_heartbeats_do_not_hold_an_on_demand_link(
    monkeypatch: pytest.MonkeyPatch, fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """The station's own heartbeats are no use of it: the idle window runs on under them."""
    monkeypatch.setattr(session_mod, "_IDLE_CHECK_EVERY", 0.05)
    fake.heartbeat_every = 0.02
    session = make(on_demand=True, idle_close=0.3)
    await session.async_start()
    await session.async_get_params()
    used = session._last_used
    channel = _link(session)._rtc.data_channel
    assert channel is not None
    before = channel.counts().messages["heartbeat"]
    await _wait_until(lambda: channel.counts().messages["heartbeat"] >= before + 3)
    assert session._last_used == used
    await _wait_until(lambda: not session.connected)
    assert len(fake.device_channels) == 1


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
async def test_a_held_link_lost_reconnects_by_itself(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """A held station's RTC session brings a lost data channel back on its own, without
    an operation or a supervisor asking for it."""
    session = make()
    await session.async_connect()
    await fake.break_link()

    await _wait_until(lambda: len(fake.device_channels) == 2)

    assert _link(session)._running


@pytest.mark.usefixtures("fast_reconnect")
async def test_an_on_demand_link_lost_stays_down_until_the_next_use(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """A station reached on demand is not held: a lost connection stops the RTC session
    rather than reconnecting by itself; the next operation starts it again."""
    session = make(on_demand=True)
    await session.async_start()
    await session.async_get_params()
    await fake.break_link()
    await _wait_until(lambda: not session.connected)

    await asyncio.sleep(0.5)  # ten reconnect delays

    assert len(fake.device_channels) == 1
    assert not _link(session)._running
    await session.async_get_params()
    assert len(fake.device_channels) == 2


@pytest.mark.parametrize("idle_close", [0.0, 0.3])
async def test_an_on_demand_link_closes_after_its_window_idle(
    monkeypatch: pytest.MonkeyPatch,
    fake: FakeRtcStation,
    make: Callable[..., StationSession],
    idle_close: float,
) -> None:
    """An on-demand station's RTC session stops once its link has been idle for the
    session's window (none: at the first idle check), and the next operation starts it
    again."""
    monkeypatch.setattr(session_mod, "_IDLE_CHECK_EVERY", 0.05)
    session = make(on_demand=True, idle_close=idle_close)
    events: list[Event] = []
    session.subscribe(events.append)
    await session.async_start()
    await session.async_get_params()
    used = asyncio.get_running_loop().time()
    assert session.connected
    assert _link(session)._running

    await _wait_until(lambda: not session.connected)

    assert asyncio.get_running_loop().time() - used >= idle_close
    assert not _link(session)._running
    assert [e.cause for e in events if isinstance(e, ConnectionChanged) and not e.connected] == [
        DisconnectCause.IDLE
    ]
    await session.async_get_params()
    assert len(fake.device_channels) == 2


@pytest.mark.parametrize("idle_close", [0.0, 0.3])
async def test_heartbeats_do_not_hold_an_on_demand_link_past_its_window(
    monkeypatch: pytest.MonkeyPatch,
    fake: FakeRtcStation,
    make: Callable[..., StationSession],
    idle_close: float,
) -> None:
    """Heartbeats are no use of the station: the link closes at the first idle check past its
    window although several went out in it, and none follows."""
    monkeypatch.setattr(session_mod, "_IDLE_CHECK_EVERY", 0.05)
    monkeypatch.setattr(rtc_session_mod, "HEARTBEAT_INTERVAL", 0.02, raising=False)
    session = make(on_demand=True, idle_close=idle_close)
    await session.async_start()
    await session.async_get_params()
    used = session._last_used
    sent = len(fake.heartbeats)
    await asyncio.sleep(idle_close * 0.7)
    assert session._last_used == used
    assert len(fake.heartbeats) - sent >= idle_close * 10

    await _wait_until(lambda: not session.connected)
    await _wait_until(lambda: not _link(session)._running)

    await asyncio.sleep(0.05)
    sent = len(fake.heartbeats)
    await asyncio.sleep(0.1)
    assert len(fake.heartbeats) == sent > 0
    assert len(fake.device_channels) == 1


@pytest.mark.parametrize("body", [b"", bytes(8)], ids=["returned", "answered"])
async def test_an_answer_to_a_heartbeat_reaches_no_request(
    fake: FakeRtcStation,
    make: Callable[..., StationSession],
    monkeypatch: pytest.MonkeyPatch,
    body: bytes,
) -> None:
    """A station's frame of the heartbeat's type on the command channel is no
    acknowledgement: the session never sees it and it counts nowhere."""
    session = make()
    await session.async_get_params()
    seen: list[int] = []
    dispatch = session._dispatch

    def record(inbound: Inbound) -> None:
        seen.append(inbound.type)
        dispatch(inbound)

    monkeypatch.setattr(session, "_dispatch", record)
    answer = encode_frame(FrameType.DEV_STATUS, body, bytes(6))
    fake.device_channels[-1].send_nowait(answer, msg_type=DataMsgType.COMMAND)
    fake.station.push_camera_event(3102)
    await _wait_until(lambda: seen)
    assert FrameType.DEV_STATUS not in seen
    assert session.stats().dropped_undecodable == 0


_LATE_ANSWER = 0.4
"""How late the fake answers in the late-answer cases: eight idle checks."""


async def _query_presets(fake: FakeRtcStation, session: StationSession) -> object:
    reply = await session.async_run_recipe(query_preset_positions())
    assert reply.payload is not None
    return reply.outcome, len(reply.payload["points"])


async def _fetch_still(fake: FakeRtcStation, session: StationSession) -> object:
    fake.station.images["/zx/still.jpg"] = b"\xff\xd8still"
    return (await session.async_fetch_still("/zx/still.jpg")).data


async def _sound_tone(fake: FakeRtcStation, session: StationSession) -> object:
    fake.station.tone_frames = True
    return await session.async_set_tone_file(30)


async def _sound_siren(fake: FakeRtcStation, session: StationSession) -> object:
    fake.station.siren_frames = True
    payload = {"channel": 1, "type": 10, "time_out": 5, "user_name": USER_NAME_SLOT}
    return await session.async_send_alarm(CMD_SET_DEVS_TONE_FILE, payload, channel=1, on=True)


@pytest.mark.parametrize("idle_close", [0.0, 0.25])
@pytest.mark.parametrize(
    ("operation", "answer", "expected"),
    [
        (_query_presets, FrameType.NOTIFY_PAYLOAD, (CommandOutcome.APPLIED, 10)),
        (_fetch_still, FrameType.MEDIA_DOWNLOAD, b"\xff\xd8still"),
        (_sound_tone, FrameType.ALARM_TONE_NOTIFY, CommandOutcome.APPLIED),
        (_sound_siren, FrameType.SIREN_NOTIFY, CommandOutcome.APPLIED),
    ],
    ids=["recipe-notify", "still", "tone-confirm", "siren-confirm"],
)
async def test_an_on_demand_link_stays_up_for_an_answer_still_owed(  # noqa: PLR0917
    monkeypatch: pytest.MonkeyPatch,
    fake: FakeRtcStation,
    make: Callable[..., StationSession],
    operation: Callable[[FakeRtcStation, StationSession], Awaitable[object]],
    answer: int,
    expected: object,
    idle_close: float,
) -> None:
    """A request still waiting for its answer outside the command lock (a recipe's notify,
    a still, an alarm frame after the command's own wait) is use: an on-demand link stays
    up until the answer comes, however short its window, and closes once idle for its
    window counted from that answer."""
    monkeypatch.setattr(session_mod, "_IDLE_CHECK_EVERY", 0.05)
    monkeypatch.setattr(session_mod, "COMMAND_TIMEOUT", 0.1)  # an alarm frame comes after it
    monkeypatch.setattr(session_mod, "TONE_CONFIRM_TIMEOUT", 2.0)
    send_frame = fake.station.send_frame
    loop = asyncio.get_running_loop()
    late: list[float] = []

    def send_late(ftype: int, payload: bytes, kwargs: dict[str, Any]) -> None:
        late.append(loop.time())
        send_frame(ftype, payload, **kwargs)

    def answer_late(ftype: int, payload: bytes, **kwargs: Any) -> None:
        if ftype != answer:
            send_frame(ftype, payload, **kwargs)
            return
        loop.call_later(_LATE_ANSWER, send_late, ftype, payload, kwargs)

    monkeypatch.setattr(fake.station, "send_frame", answer_late)
    session = make(on_demand=True, idle_close=idle_close)
    await session.async_start()

    async with asyncio.timeout(5):
        assert await operation(fake, session) == expected
    assert len(late) == 1  # the answer came late
    assert session.connected

    await _wait_until(lambda: not session.connected)

    assert idle_close - 0.02 <= loop.time() - late[0] <= idle_close + 0.5
    assert not _link(session)._running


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
        async with asyncio.timeout(rtc_session_mod.RESTART_DELAY / 2):
            await task


@pytest.mark.parametrize("empty_key", [False, True], ids=["own-key", "empty-key"])
async def test_a_clear_station_gets_clear_commands(
    monkeypatch: pytest.MonkeyPatch, empty_key: bool
) -> None:
    """A station that takes commands clear needs no call key: one empty up to its first
    NUL serves it, as in the eufy app."""
    clear = FakeRtcStation(sealed=False, dump_on_connect=True)
    if empty_key:
        empty_own_key(monkeypatch)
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
                firmware=lambda: CLEAR_FIRMWARE,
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
    assert clear.refused == []  # the query went in clear, as its firmware says
    assert dump.devices[255][1216] == "Home Base"
    assert session.state_authenticated is False  # nothing authenticates a clear frame


@pytest.mark.parametrize("firmware", [CLEAR_FIRMWARE, None])
@pytest.mark.parametrize("empty_key", [False, True], ids=["own-key", "empty-key"])
async def test_a_station_on_old_firmware_is_asked_in_the_clear_before_it_sent_anything(
    fake: FakeRtcStation,
    make: Callable[..., StationSession],
    monkeypatch: pytest.MonkeyPatch,
    empty_key: bool,
    firmware: int | None,
) -> None:
    """It refuses a sealed query and sends nothing unasked: only the firmware tells. An
    unknown one counts as old."""
    fake.sealed = False
    if empty_key:
        empty_own_key(monkeypatch)
    session = make(firmware=firmware)

    assert (await session.async_get_params(timeout=3.0)).devices
    assert session.state_authenticated is False


@pytest.mark.usefixtures("fake")
async def test_a_station_on_current_firmware_is_asked_sealed(
    make: Callable[..., StationSession],
) -> None:
    session = make(firmware=SEALING_FIRMWARE)
    assert (await session.async_get_params(timeout=3.0)).devices  # the fake takes sealed only
    assert session.state_authenticated is True


@pytest.mark.parametrize("firmware", [CLEAR_FIRMWARE, None])
@pytest.mark.usefixtures("fast_reconnect")
async def test_the_stations_sealed_frames_overrule_its_firmware_for_good(
    fake: FakeRtcStation, make: Callable[..., StationSession], firmware: int | None
) -> None:
    fake.dump_on_connect = True
    session = make(firmware=firmware)
    await session.async_connect()
    await _wait_until(lambda: (255, 1216) in session.params)
    assert (await session.async_get_params(timeout=3.0)).devices

    fake.dump_on_connect = False
    await fake.break_link()
    await _wait_until(lambda: not session.connected)
    await session.async_connect()
    assert (await session.async_get_params(timeout=3.0)).devices  # sealed at once


async def test_a_clear_command_keeps_no_tag_and_a_clear_echo_counts_nothing(
    make: Callable[..., StationSession],
) -> None:
    """Only sealed commands count: an acknowledgement on a clear station that starts with
    the clear command's own bytes is no command returned unopened."""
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
                firmware=lambda: CLEAR_FIRMWARE,
            ),
        )
        try:
            await session.async_connect()
            await _wait_until(lambda: (255, 1216) in session.params)  # the clear dump came
            await session.async_send_command(
                1011, channel=0, value3=1, payload={"channel": 0, "enable": 1}, timeout=0.5
            )
            link = _link(session)
            assert link._sent_tags == {}
            (body,) = [p for t, _, p in clear.commands if t == FrameType.CMD_TRANSFER]
            assert len(body) > 16
            link._check_returned(Frame(FrameType.CMD_TRANSFER, bytes(6), body))
            rtc = session.stats().rtc
            assert rtc is not None
            assert rtc["commands_returned_unopened"] == 0
        finally:
            await session.async_close()
    finally:
        await clear.close()


async def test_a_clear_command_that_comes_back_as_it_was_sent_is_no_success(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """Its first bytes read as a positive code; no station acted on it."""
    fake.sealed = False
    fake.station.unanswered_commands = {1234}
    session = make(firmware=CLEAR_FIRMWARE)
    await session.async_get_params(timeout=3.0)
    task = asyncio.create_task(session.async_send_command(1234, channel=0, timeout=1.0))
    await _wait_until(lambda: any(t == FrameType.CMD_TRANSFER for t, _, _ in fake.commands))
    body = next(p for t, _, p in fake.commands if t == FrameType.CMD_TRANSFER)
    head = b"XZYH" + struct.pack("<HI", FrameType.CMD_TRANSFER, len(body))
    _send_bare(fake, DataMsgType.COMMAND, head + bytes([1, 0, 0, 0, 0, 0]) + body)
    with pytest.raises(CommandRejectedError):
        async with asyncio.timeout(5):
            await task


async def test_the_newest_command_of_a_type_is_the_one_that_can_come_back(
    make: Callable[..., StationSession],
) -> None:
    session = make()
    await session.async_connect()
    link = _link(session)
    first, second = b"\x07\0\0\0" + b"a" * 20, b"\x07\0\0\0" + b"b" * 20

    def code(body: bytes) -> tuple[int, int | None] | None:
        return link.decode_receipt(link_mod.COMMAND_CHANNEL, Frame(9, bytes(6), body))

    link._keep_sent(9, first, sealed=True)
    link._keep_sent(9, second, sealed=False)
    assert (code(first), code(second)) == ((0, None), (7, None))
    link._keep_sent(9, first, sealed=True)
    assert (code(first), code(second)) == ((7, None), (0, None))
    bound = link_mod.MAX_SENT_TAGS
    for n in range(100, 101 + bound):
        link._keep_sent(n, first, sealed=False)
    assert len(link._sent_clear) == bound
    assert 100 not in link._sent_clear


async def test_a_positive_acknowledgement_is_logged_and_counted_with_its_code(
    fake: FakeRtcStation,
    make: Callable[..., StationSession],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The result reads as 0 from there on: these lines and this count name the station's
    code. INFO once per command type, DEBUG for the next ones; the SD-card query's answer is
    its data and a code 0 names nothing."""
    caplog.set_level(logging.DEBUG, link_mod.__name__)
    session = make()
    await session.async_get_params()
    caplog.clear()
    for command, code in ((1132, 0), (CMD_SD_INFO, 5), (1132, 5), (1132, 6), (1132, 5), (1235, 7)):
        ack = b"XZYH" + struct.pack("<HI", command, 4) + bytes([1, 0, 0xFF, 0, 0, 0])
        _send_bare(fake, DataMsgType.COMMAND, ack + struct.pack("<i", code))
    await _wait_until(lambda: "command 1235" in caplog.text)

    lines = [r for r in caplog.records if "acknowledged with" in r.getMessage()]
    assert [(r.levelname, r.getMessage().split(": ", 1)[1]) for r in lines] == [
        ("INFO", "command 1132 acknowledged with 5"),
        ("DEBUG", "command 1132 acknowledged with 6"),
        ("DEBUG", "command 1132 acknowledged with 5"),
        ("INFO", "command 1235 acknowledged with 7"),
    ]
    assert SYNTHETIC.station_sn not in caplog.text
    stats = json.loads(json.dumps(dataclasses.asdict(session.stats())))
    assert stats["rtc"]["commands_answered_positive"] == {"1132:5": 2, "1132:6": 1, "1235:7": 1}


async def test_the_positive_codes_counted_are_bounded(
    make: Callable[..., StationSession],
) -> None:
    link = _link(make())
    for code in range(1, STAT_KEY_LIMIT + 3):
        link._note_positive(1132, code)
    counted = (link.stats().rtc or {})["commands_answered_positive"]
    assert len(counted) == STAT_KEY_LIMIT + 1
    assert counted["other"] == 2


async def test_only_a_command_message_answers_the_heartbeat(
    make: Callable[..., StationSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A frame of the heartbeat's type reaches the session from a NOTIFY message only."""
    session = make()
    await session.async_get_params()
    link = _link(session)
    assert link._conn is not None
    seen: list[tuple[int, int]] = []
    monkeypatch.setattr(session, "_dispatch", lambda i: seen.append((i.channel, i.type)))
    beat = Frame(0x0473, bytes([1, 0, 0, 0, 0, 0]), b"")
    sealed, link._conn.sealed = link._conn.sealed, False
    link._on_frame(link._conn, link_mod.COMMAND_CHANNEL, beat)
    link._on_frame(link._conn, link_mod.NOTIFY_CHANNEL, beat)
    link._conn.sealed = sealed
    assert seen == [(link_mod.NOTIFY_CHANNEL, 0x0473)]


@pytest.mark.parametrize("reads", [True, False])
async def test_only_an_error_of_reading_a_frame_leaves_the_connection_up(
    fake: FakeRtcStation,
    make: Callable[..., StationSession],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    reads: bool,
) -> None:
    """Three frames in one message, the first of which raises, then another message."""
    caplog.set_level(logging.ERROR, logger=link_mod.__name__)
    session = make()
    await session.async_get_params()
    before = session.stats().dropped_undecodable
    seen: list[int] = []
    lost: list[Exception] = []

    def dispatch(inbound: Inbound) -> None:
        seen.append(inbound.type)
        if inbound.type == 0x0400:
            raise KeyError("value") if reads else RuntimeError("no loop")

    monkeypatch.setattr(session, "_dispatch", dispatch)
    monkeypatch.setattr(session, "_on_lost", lost.append)
    for types in ((0x0400, 0x0401, 0x0400), (0x0402,)):
        data = b"".join(encode_frame(t, bytes(4), bytes(6)) for t in types)
        fake.device_channels[-1].send_nowait(data, msg_type=DataMsgType.COMMAND)
    await _wait_until(lambda: 0x0402 in seen or bool(lost))
    dropped = session.stats().dropped_undecodable - before
    lines = [r.getMessage().partition(": ")[2] for r in caplog.records]
    if reads:
        assert (seen, lost, dropped) == ([0x0400, 0x0401, 0x0400, 0x0402], [], 2)
        assert lines == ["WebRTC frame 0x0400 dropped"]
    else:
        assert (seen, len(lost), dropped) == ([0x0400], 1, 0)
        assert lines == ["the WebRTC reader failed"]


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

    fake.device_channels[-1].send_nowait(frame, msg_type=DataMsgType.NOTIFY)  # another key
    await _wait_until(lambda: session.stats().dropped_undecodable > before)

    assert session.connected


async def test_a_station_of_kcp_type_1_is_served_behind_the_older_link_header(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """Its answer leaves the data-channel flag clear: it reads the older header only, on
    commands and heartbeats alike (the fixture asserts nothing refused)."""
    fake.device_info = dataclasses.replace(DEVICE_INFO, data_channel=False)
    fake.station.reply_to_settings = True
    session = make()
    await session.async_get_params(timeout=3.0)
    outcome = await session.async_send_command(
        1011, channel=0, value3=1, payload={"channel": 0, "enable": 1}
    )
    assert outcome is CommandOutcome.APPLIED
    assert fake.heartbeats


@pytest.mark.parametrize("kcp_type_2", [True, False])
async def test_the_fake_refuses_the_link_header_of_the_other_kcp_type(kcp_type_2: bool) -> None:
    message = LinkMessage(DataMsgType.COMMAND, 0, b"", 20 if kcp_type_2 else 24)
    assert wrong_link_header(message, prefixed=kcp_type_2)
    assert not wrong_link_header(message, prefixed=not kcp_type_2)


# ── frames across link messages ──────────────────────────────────────────────


def _bare_message(msg_type: int, payload: bytes, seq: int = 0) -> bytes:
    """A station's message written out: outer head, 24-byte link header, ``payload``."""
    link = struct.pack("<HHIIIII", 9, 24, len(payload), 1, 0, msg_type, seq) + payload
    return struct.pack("<IIIII", 0x585A5948, 0x01000001, len(link), zlib.crc32(link), 0) + link


def _send_bare(fake: FakeRtcStation, msg_type: int, *payloads: bytes) -> None:
    """Send each payload as one message, on the stream a station sends its type on."""
    channel = fake.device_channels[-1]
    kcp = channel._kcp if msg_type == DataMsgType.COMMAND else channel._data_kcp
    assert kcp is not None
    for payload in payloads:
        kcp.enqueue(_bare_message(msg_type, payload))
    kcp.flush()


def _bare_notify(key: bytes | None, obj: object) -> bytes:
    """A NOTIFY frame of ``obj``: ``tag | iv | ciphertext`` under ``key``, clear without."""
    body = json.dumps(obj).encode()
    if key is not None:
        sealed = AESGCM(key).encrypt(bytes(12), body, b"eufy security")
        body = sealed[-16:] + bytes(12) + sealed[:-16]
    sub = bytes([1 if key is None else 10, 0, 0xFF, key is not None, 0, 0])
    return b"XZYH" + struct.pack("<HI", 0x0547, len(body)) + sub + body


async def test_a_dump_sent_in_parts_comes_back_whole(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.message_len = 200
    fake.station.params[255][1224] = "1"
    session = make()

    dump = await session.async_get_params(timeout=3.0)

    assert dump.devices[255][1224] == "1"
    assert session.stats().dropped_undecodable == 0
    channel = _link(session)._rtc.data_channel
    assert channel is not None
    assert channel.counts().messages["notify"] > 1


async def test_a_dump_longer_than_a_message_can_be_comes_back(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.params[0] |= {20_000 + n: "x" * 100 for n in range(2_000)}
    session = make()

    dump = await session.async_get_params(timeout=5.0)

    assert dump.devices[0][21_999] == "x" * 100  # over 240,000 bytes in one frame


@pytest.mark.parametrize("cut", [0, 3, 9, 15, 16, 17, 60])
async def test_notifications_are_read_across_messages(
    fake: FakeRtcStation, make: Callable[..., StationSession], cut: int
) -> None:
    """Bare messages: the first frame ends in the message that starts the second, cut in
    its header or its body; the third message ends it and holds a whole one."""
    session = make()
    await session.async_get_params()
    seen: list[object] = []
    session.add_notify_listener(lambda obj, _cipher: seen.append(obj))
    first, second, third = (_bare_notify(fake.key, {"cmd": 9000, "n": n}) for n in range(3))

    _send_bare(
        fake, DataMsgType.NOTIFY, first[:30], first[30:] + second[:cut], second[cut:] + third
    )
    await _wait_until(lambda: len(seen) >= 3)

    assert seen == [{"cmd": 9000, "n": n} for n in range(3)]
    assert session.stats().dropped_undecodable == 0


async def test_each_frame_of_a_message_is_opened_or_refused_by_itself(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """A frame under another key, a clear one and bytes that are no frame, in one message:
    each is dropped and counted, the good ones around them arrive."""
    session = make()
    await session.async_get_params()
    seen: list[object] = []
    session.add_notify_listener(lambda obj, _cipher: seen.append(obj))
    good = [_bare_notify(fake.key, {"cmd": 9000, "n": n}) for n in range(2)]
    other, clear = _bare_notify(b"o" * 16, {"cmd": 1}), _bare_notify(None, {"cmd": 2})

    _send_bare(fake, DataMsgType.NOTIFY, other + good[0] + clear + b"junk" + good[1])
    await _wait_until(lambda: len(seen) >= 2)

    assert seen == [{"cmd": 9000, "n": 0}, {"cmd": 9000, "n": 1}]
    assert session.stats().dropped_undecodable == 3


async def test_an_acknowledgement_is_read_across_messages(
    fake: FakeRtcStation, make: Callable[..., StationSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The command channel is a stream of its own: a heartbeat's answer and the start of an
    acknowledgement in one message, a notification's part in between, the rest in the next."""
    monkeypatch.setattr(session_mod, "COMMAND_RESULT_TIMEOUT", 0.2)
    fake.station.unanswered_commands = {1234}
    session = make()
    await session.async_get_params()
    task = asyncio.create_task(session.async_send_command(1234, channel=0, timeout=3.0))
    await _wait_until(lambda: any(t == FrameType.CMD_TRANSFER for t, _, _ in fake.commands))
    beat = b"XZYH" + struct.pack("<HI", 0x0473, 0) + bytes(6)
    ack = b"XZYH" + struct.pack("<HI", 0x0546, 132) + bytes([1, 0, 0, 0, 0, 0])
    ack += struct.pack("<i", -108) + bytes(128)
    notify = _bare_notify(fake.key, {"cmd": 9000})

    _send_bare(fake, DataMsgType.COMMAND, beat + ack[:11])
    _send_bare(fake, DataMsgType.NOTIFY, notify[:40])
    _send_bare(fake, DataMsgType.COMMAND, ack[11:])

    with pytest.raises(CommandUnsupportedError):
        async with asyncio.timeout(5):
            await task
    assert session.stats().dropped_undecodable == 0


async def test_an_unfinished_frame_does_not_hold_the_link_for_good(
    fake: FakeRtcStation, make: Callable[..., StationSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    session = make()
    await session.async_get_params()
    monkeypatch.setattr(frame_stream_mod, "FRAME_TIMEOUT", 0.05)
    half = b"XZYH" + struct.pack("<HI", 0x0547, 1_000_000) + bytes(6) + b"half"
    _send_bare(fake, DataMsgType.NOTIFY, half)
    await asyncio.sleep(0.2)

    dump = await session.async_get_params(timeout=3.0)

    assert dump.devices
    assert session.stats().dropped_undecodable == 1


@pytest.mark.usefixtures("fast_reconnect")
async def test_a_new_connection_starts_with_no_bytes_of_the_last_one(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    session = make()
    await session.async_get_params()
    half = b"XZYH" + struct.pack("<HI", 0x0547, 1_000_000) + bytes(6) + b"half"
    before = fake.device_channels[-1]
    _send_bare(fake, DataMsgType.NOTIFY, half)
    _send_bare(fake, DataMsgType.COMMAND, half)
    await asyncio.sleep(0.1)

    await fake.break_link()
    await _wait_until(lambda: not session.connected)
    await session.async_connect()
    assert fake.device_channels[-1] is not before

    assert (await session.async_get_params(timeout=3.0)).devices
    assert session.stats().dropped_undecodable == 0


@pytest.mark.usefixtures("fast_reconnect")
async def test_a_notification_under_the_last_calls_key_is_opened(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """The key of the call before is tried after the call's own, an older one is not."""
    session = make()
    await session.async_get_params()
    keys = [fake.key]
    for _ in range(2):
        await fake.break_link()
        await _wait_until(lambda: not session.connected)
        await session.async_connect()
        await session.async_get_params(timeout=3.0)
        keys.append(fake.key)
    assert len(set(keys)) == 3
    seen: list[object] = []
    session.add_notify_listener(lambda obj, _cipher: seen.append(obj))

    _send_bare(
        fake,
        DataMsgType.NOTIFY,
        *(_bare_notify(k, {"cmd": 9000, "n": n}) for n, k in enumerate(keys)),
    )
    await _wait_until(lambda: len(seen) >= 2)

    assert seen == [{"cmd": 9000, "n": 1}, {"cmd": 9000, "n": 2}]
    assert session.stats().dropped_undecodable == 1


async def test_a_delivered_command_is_acknowledged_by_its_token(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.unanswered_commands = {1234}
    session = make()
    await session.async_connect()
    link = _link(session)

    token = link.send_command(b'{"cmd": 1234, "mChannel": 0}')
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


async def test_the_session_stats_carry_the_rtc_connect_record(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.call_reply = "unavailable"
    session = make()
    with pytest.raises(CommunicationError):
        await session.async_connect()
    rtc = session.stats().rtc
    assert rtc is not None
    assert rtc["answer_codes"] == {"480": 1}
    assert (rtc["last_error"], rtc["last_error_code"]) == ("CallRefusedError", 480)
    json.dumps(rtc)  # JSON-safe as the diagnostics dump takes it

    fake.call_reply = "answer"
    await session.async_connect()
    rtc = session.stats().rtc
    assert rtc is not None
    assert (rtc["connect_attempts"], rtc["connects"]) == (2, 1)


@pytest.mark.usefixtures("fast_reconnect")
async def test_the_session_record_names_the_webrtc_step_and_the_loss(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.call_reply = "unavailable"
    session = make()
    with pytest.raises(CommunicationError):
        await session.async_connect()
    fake.call_reply = "answer"
    await session.async_start(probe_every=60.0)
    await fake.break_link()
    await _wait_until(lambda: session.stats().reconnects == 1, timeout=10.0)
    records = session.stats().last_connects
    assert {(c.link, c.path) for c in records} == {(LinkKind.WEBRTC, None)}
    refused, lost, up = records
    assert (refused.trigger, refused.result, refused.step) == (
        Purpose.UNKNOWN,
        ConnectResult.FAILED,
        "call",
    )
    assert (refused.error, refused.error_code) == ("CallRefusedError", 480)
    assert (lost.trigger, lost.ended) == (Purpose.START, DisconnectCause.UNREACHABLE)
    assert lost.ended_error == "CommunicationError"
    assert (up.trigger, up.step, up.ended) == (Purpose.RECONNECT, None, None)


async def test_a_webrtc_connect_without_an_identity_names_that_step(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """The steps of the connect before it are not taken for its own."""
    session = make(on_demand=True)
    await session.async_connect()
    session._teardown("idle", cause=DisconnectCause.IDLE)
    link = _link(session)

    async def refused() -> CommandIdentity:
        raise NoCachedSessionError("no login")

    link._identity = refused
    with pytest.raises(NoCachedSessionError):
        await session.async_connect()
    first, failed = session.stats().last_connects
    assert (first.result, first.ended) == (ConnectResult.CONNECTED, DisconnectCause.IDLE)
    assert (failed.step, failed.error) == ("identity", "NoCachedSessionError")


@pytest.mark.parametrize("version", [1, 10])
async def test_an_acknowledgement_is_read_in_clear_whatever_its_version(
    fake: FakeRtcStation, make: Callable[..., StationSession], version: int
) -> None:
    fake.ack_version = version
    fake.station.unhandled_commands = {1234}
    session = make()

    with pytest.raises(CommandUnsupportedError):
        async with asyncio.timeout(5):
            await session.async_send_command(1234, channel=0, timeout=3.0)


async def test_a_command_the_station_cannot_open_raises_its_refusal_code(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    session = make()
    await session.async_get_params()
    fake._call_key = "w" * 16
    async with asyncio.timeout(3):
        with pytest.raises(CommandRejectedError) as caught:
            await session.async_send_command(1234, channel=0, timeout=30)
    assert caught.value.code == -5
    assert len(fake.refused) == 1
    fake.refused.clear()


async def test_an_empty_acknowledgement_is_code_0(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.empty_acks = True
    session = make()

    async with asyncio.timeout(5):
        taken = await session.async_send_json_frame(1404, lambda _: b'{"a": 1}', timeout=3.0)

    assert taken is True


async def test_a_receipt_shaped_notify_does_not_settle_a_command(
    fake: FakeRtcStation, make: Callable[..., StationSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "COMMAND_RESULT_TIMEOUT", 1.5)
    fake.station.unanswered_commands = {1234}
    session = make()
    await session.async_get_params()
    task = asyncio.create_task(session.async_send_command(1234, channel=0, timeout=1.0))
    await _wait_until(lambda: any(t == FrameType.CMD_TRANSFER for t, _, _ in fake.commands))

    body = struct.pack("<i", -108) + bytes(128)
    fake.send_station_frame(FrameType.CMD_TRANSFER, body, bytes([8, 0, 0, 0, 1, 0]), 2)

    async with asyncio.timeout(5):
        assert await task is CommandOutcome.DELIVERED


async def test_every_command_header_byte_0x0b_is_zero(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    session = make()

    await session.async_get_params()
    await session.async_get_params()

    assert [h[0x0B] for h in fake.command_headers] == [0, 0]


async def test_an_empty_body_goes_clear_to_a_sealed_station(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.sd_info = (0, 1000, 400)
    session = make()

    async with asyncio.timeout(5):
        info = await session.async_get_sd_info(timeout=3.0)

    assert info.emmc is not None
    assert [len(m.payload) for m in fake.device_received] == [16]  # the header alone
    assert not is_sealed(fake.device_received[0].payload)
    assert fake.command_headers[0][0x0C] == 255  # the station's header channel


async def test_a_string_command_carries_the_zeroed_key_field(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    session = make()

    async with asyncio.timeout(5):
        await session.async_send_string_command(1215, "abc", channel=0, timeout=3.0)

    sent = [p for t, _, p in fake.commands if t == 1215]
    # The fake took the 389-byte body and checked the zero key field it strips.
    assert sent == [string_command_body("abc", SYNTHETIC.account_id, channel=0)]
    assert len(fake.device_received[-1].payload) > 16 + 389  # sealed: wrapper + body


async def test_a_playback_string_command_is_refused_before_anything_is_sent(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    session = make()

    with pytest.raises(UnsupportedError):
        await session.async_send_string_command(1025, "/a/rec.mp4")

    assert fake.call_kinds() == []


def _forged_clear_notify() -> bytes:
    return encode_frame(FrameType.NOTIFY_PAYLOAD, b'{"cmd": 1}', bytes([1, 0, 0xFF, 0, 0, 0]))


@pytest.mark.parametrize("sealed_dump_follows", [False, True])
async def test_a_clear_first_frame_does_not_turn_sealing_off(
    fake: FakeRtcStation, make: Callable[..., StationSession], sealed_dump_follows: bool
) -> None:
    """The station's firmware decides, as in the eufy app; not what a frame looks like."""
    fake.station.params[255][1224] = "1"
    fake.unasked = [(DataMsgType.NOTIFY, _forged_clear_notify())]
    fake.dump_on_connect = sealed_dump_follows
    session = make()
    await session.async_connect()
    conn = _link(session)._conn
    assert conn is not None
    await _wait_until(lambda: conn.sealed is sealed_dump_follows)

    dump = await session.async_get_params(timeout=3.0)  # sealed: the fixture checks

    assert dump.devices[255][1224] == "1"


@pytest.mark.parametrize("firmware", [SEALING_FIRMWARE, CLEAR_FIRMWARE])
async def test_the_log_names_how_the_station_sends_and_how_commands_go(
    fake: FakeRtcStation,
    make: Callable[..., StationSession],
    caplog: pytest.LogCaptureFixture,
    firmware: int,
) -> None:
    """A station that sends clear where its firmware says commands are sealed is seen there."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.rtc.link")
    fake.unasked = [(DataMsgType.NOTIFY, _forged_clear_notify())]
    session = make(firmware=firmware)
    await session.async_connect()
    commands = "sealed" if firmware == SEALING_FIRMWARE else "clear"
    line = f"the station's frames are clear, commands go {commands}"
    await _wait_until(lambda: line in caplog.text)


@pytest.mark.usefixtures("fast_reconnect")
async def test_sealing_stays_on_across_a_reconnect(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    session = make()
    await session.async_get_params()
    fake.unasked = [(DataMsgType.NOTIFY, _forged_clear_notify())]
    before = session.stats().dropped_undecodable

    await fake.break_link()
    await _wait_until(lambda: not session.connected)
    await session.async_connect()
    await _wait_until(lambda: session.stats().dropped_undecodable > before)

    await session.async_get_params(timeout=3.0)  # sealed: the fixture checks
    assert _link(session).link_generation == 2


async def test_a_clear_frame_on_a_sealed_connection_is_dropped(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.params[255][1224] = "1"
    session = make()
    await session.async_get_params()
    before = session.stats().dropped_undecodable
    body = json.dumps({"cmd": 1263, "payload": {"param_type": 1224, "param_value": "0"}})
    clear = encode_frame(FrameType.NOTIFY_PAYLOAD, body.encode(), bytes([1, 0, 0xFF, 0, 0, 0]))

    fake.device_channels[-1].send_nowait(clear, msg_type=DataMsgType.NOTIFY)
    await _wait_until(lambda: session.stats().dropped_undecodable > before)

    assert session.params[(255, 1224)] == "1"


async def test_a_cancelled_close_ends_cancelled(make: Callable[..., StationSession]) -> None:
    session = make()
    await session.async_connect()

    task = asyncio.create_task(_link(session).close())
    await asyncio.sleep(0)  # close() waits for the cancelled reader
    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task
    assert task.cancelled()


@pytest.mark.parametrize("on_demand", [False, True])
async def test_a_close_ends_a_request_waiting_for_the_reconnect(
    fake: FakeRtcStation,
    make: Callable[..., StationSession],
    monkeypatch: pytest.MonkeyPatch,
    on_demand: bool,
) -> None:
    """The close itself ends the RTC session, once; on demand, a live call held the login."""
    monkeypatch.setattr(rtc_session_mod, "LOSS_DELAY", 60)
    session = make(on_demand=on_demand)
    link = _link(session)
    await session.async_connect()
    session._teardown("idle", cause=DisconnectCause.IDLE)  # an earlier login, closed
    await session.async_connect()
    live = True
    link.share_login(lambda: live)
    fake.hang_up()
    await _wait_until(lambda: not link.up)
    request = asyncio.create_task(session.async_get_params())
    await asyncio.sleep(0.05)
    assert not request.done()
    closes: list[bool] = []
    close = link._rtc.close

    async def counted() -> None:
        closes.append(True)
        await close()

    monkeypatch.setattr(link._rtc, "close", counted)
    live = False
    async with asyncio.timeout(5):
        await session.async_close()
        with pytest.raises(StationUnreachableError, match="closed"):
            await request
    assert closes == [True]
    assert not link.up


async def test_a_close_while_the_identity_loads_starts_no_call(fake: FakeRtcStation) -> None:
    gate = asyncio.Event()

    async def slow_identity() -> CommandIdentity:
        await gate.wait()
        return IDENTITY

    session = StationSession(
        SYNTHETIC.station_sn,
        _no_credentials,
        link_factory=lambda host: RtcLink(
            host,
            rtc_config(),
            slow_identity,
            ice_factory=fake.ice_factory,
            signaling_port=fake.port,
        ),
    )
    task = asyncio.create_task(session.async_connect())
    try:
        await asyncio.sleep(0.05)
        await session.async_close()
        gate.set()
        with pytest.raises(StationUnreachableError):
            async with asyncio.timeout(5):
                await task
    finally:
        await session._link.close()
    assert fake.call_kinds() == []


async def test_a_reader_failure_reports_the_link_lost(
    fake: FakeRtcStation, make: Callable[..., StationSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    session = make()
    await session.async_get_params()
    link = _link(session)

    def broken(*_: object) -> None:
        raise RuntimeError("a dispatch bug")

    monkeypatch.setattr(link, "_on_message", broken)
    fake.station.send_param_dump()

    await _wait_until(lambda: not session.connected)


async def test_an_unacknowledged_command_is_sent_once(
    fake: FakeRtcStation, make: Callable[..., StationSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "COMMAND_RESEND_AFTER", 0.1)
    monkeypatch.setattr(session_mod, "COMMAND_RESULT_TIMEOUT", 0.5)
    fake.station.unanswered_commands = {1234}
    session = make()
    await session.async_connect()
    monkeypatch.setattr(_link(session), "acked", lambda *_: False)  # KCP slow to ACK

    with pytest.raises(DeviceTimeoutError):
        await session.async_send_command(1234, channel=0, timeout=0.5)

    assert [m.msg_type for m in fake.device_received] == [DataMsgType.COMMAND]


async def test_a_close_while_the_rtc_session_starts_leaves_nothing_up(
    fake: FakeRtcStation, make: Callable[..., StationSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    session = make()
    link = _link(session)
    gate = asyncio.Event()
    start = link._rtc.start

    async def held_start() -> None:
        await gate.wait()
        await start()

    monkeypatch.setattr(link._rtc, "start", held_start)
    task = asyncio.create_task(session.async_connect())
    await asyncio.sleep(0.05)
    await session.async_close()
    gate.set()

    with pytest.raises(StationUnreachableError):
        async with asyncio.timeout(5):
            await task
    assert not link._rtc.connected


async def test_an_unanswered_arm_is_sent_once(
    fake: FakeRtcStation, make: Callable[..., StationSession], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "COMMAND_RESEND_AFTER", 0.2)
    monkeypatch.setattr(session_mod, "COMMAND_RESULT_TIMEOUT", 1.0)  # no result comes
    fake.station.unanswered_commands = {1224}
    session = make()
    await session.async_get_params()

    with pytest.raises(EufySecurityError):
        async with asyncio.timeout(10):
            await session.async_set_guard_mode(GuardMode.AWAY, timeout=1.0)

    arms = [p for t, _, p in fake.commands if t == FrameType.CMD_TRANSFER]
    assert [json.loads(p.rstrip(b"\0"))["cmd"] for p in arms] == [1224]


@pytest.mark.usefixtures("fast_reconnect")
async def test_a_lost_link_is_reported_once_as_webrtc(
    fake: FakeRtcStation, make: Callable[..., StationSession], caplog: pytest.LogCaptureFixture
) -> None:
    session = make()
    await session.async_get_params()
    caplog.set_level(logging.INFO, logger="eufy_home_security")

    await fake.break_link()
    await _wait_until(lambda: not session.connected)
    await asyncio.sleep(0.3)

    lost = [r.getMessage() for r in caplog.records if "session lost" in r.getMessage()]
    assert len(lost) == 1
    assert "WebRTC session lost" in lost[0]


async def test_every_station_1350_body_names_the_station_channel(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.reply_to_settings = True
    fake.station.event_summaries = {SYNTHETIC.camera_sn: {"event_count": 0}}
    fake.station.guard_mode = int(GuardMode.HOME)  # as its dump reports
    fake.station.images["/zx/still.jpg"] = b"\xff\xd8still"
    session = make()
    await session.async_get_params()

    async with asyncio.timeout(20):
        await session.async_set_guard_mode(GuardMode.AWAY)
        await session.async_get_storage(timeout=3.0)
        await session.async_query_events([SYNTHETIC.camera_sn], "20260914", "20260915")
        await session.async_event_summary(SYNTHETIC.camera_sn, timeout=3.0)
        await session.async_fetch_still("/zx/still.jpg")
        await session.async_list_history("20260914", "20260915")

    sent = [(h, json.loads(p.rstrip(b"\0"))) for t, h, p in fake.commands if t == 1350]
    # The body's channel equals the header's, as the eufy app writes them (the fixture
    # asserts the fake refused nothing).
    assert {o["cmd"] for _, o in sent} == {1224, 1306, 1307, 1308}
    assert {(h, o["mChannel"]) for h, o in sent} == {(255, 255)}
    by_cmd = {o["cmd"]: o for _, o in sent}
    assert "transaction" not in by_cmd[1308]  # a list payload carries none
    assert "transaction" not in by_cmd[1307]
    assert by_cmd[1307]["payload"]["transaction"].isdigit()  # the send time in ms


async def test_a_station_setting_write_names_the_station_channel_in_its_header(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.reply_to_settings = True
    session = make()
    await session.async_get_params()

    async with asyncio.timeout(5):
        outcome = await session.async_send_command(
            1176, channel=255, value3=1, payload={"value": 1}, timeout=3.0
        )

    assert outcome is CommandOutcome.APPLIED
    assert fake.command_headers[-1][0x0C] == 255
    assert json.loads(fake.commands[-1][2].rstrip(b"\0"))["mChannel"] == 255


@pytest.mark.parametrize(("second", "header"), [(903, 0), (933, 255)])
async def test_the_fake_refuses_the_parameter_query_of_the_p2p_link(
    fake: FakeRtcStation, make: Callable[..., StationSession], second: int, header: int
) -> None:
    session = make()
    await session.async_get_params()
    _link(session).send_command(
        struct.pack("<II", 255, second), frame_type=FrameType.PARAM_NOTIFY, dev_type=header
    )
    await _wait_until(lambda: fake.refused)
    fake.refused.clear()
    assert fake.station.param_queries == 1


async def test_the_fake_refuses_a_1350_whose_body_names_another_channel(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    session = make()
    await session.async_connect()

    _link(session).send_command(b'{"cmd": 1234, "mChannel": 0}', dev_type=255)
    await _wait_until(lambda: fake.refused)

    assert fake.refused == ["1350 body channel 0, header channel 255"]
    fake.refused.clear()


@pytest.mark.parametrize("header", [0, 255])
async def test_the_fake_refuses_a_1350_body_without_a_channel(
    fake: FakeRtcStation, make: Callable[..., StationSession], header: int
) -> None:
    session = make()
    await session.async_connect()

    _link(session).send_command(b'{"cmd": 1234}', dev_type=header)
    await _wait_until(lambda: fake.refused)

    assert fake.refused == [f"1350 body channel missing, header channel {header}"]
    fake.refused.clear()


@pytest.mark.parametrize("read", ["async_get_storage", "async_get_hub_storage"])
async def test_the_fake_refuses_a_storage_query_off_the_station_header(
    fake: FakeRtcStation, make: Callable[..., StationSession], read: str
) -> None:
    session = make()
    await session.async_get_params()
    session.command_channel = 0  # body and header 0: not the station's channel

    with pytest.raises(EufySecurityError):
        async with asyncio.timeout(5):
            await getattr(session, read)(timeout=0.5)

    assert fake.refused == ["station command 1350 with header channel 0"]
    fake.refused.clear()


@pytest.mark.parametrize(
    "forged",
    [
        encode_frame(
            FrameType.ALARM_MODE_NOTIFY,
            struct.pack("<II", int(GuardMode.AWAY), 0),
            bytes([1, 0, 0xFF, 0, 0, 0]),
        ),
        encode_frame(
            FrameType.NOTIFY_PAYLOAD, b'{"cmd": 1224, "code": 0}', bytes([1, 0, 0xFF, 0, 0, 0])
        ),
    ],
    ids=["mode-report", "json-result"],
)
async def test_a_forged_command_frame_settles_no_arm(
    fake: FakeRtcStation,
    make: Callable[..., StationSession],
    monkeypatch: pytest.MonkeyPatch,
    forged: bytes,
) -> None:
    monkeypatch.setattr(session_mod, "COMMAND_RESULT_TIMEOUT", 1.0)
    fake.station.unanswered_commands = {1224}
    session = make()
    await session.async_get_params()
    task = asyncio.create_task(session.async_set_guard_mode(GuardMode.AWAY, timeout=1.0))
    await _wait_until(lambda: any(t == FrameType.CMD_TRANSFER for t, _, _ in fake.commands))

    fake.device_channels[-1].send_nowait(forged, msg_type=DataMsgType.COMMAND)

    with pytest.raises(EufySecurityError):
        async with asyncio.timeout(10):
            await task


async def test_a_command_frame_that_is_no_acknowledgement_is_dropped(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    session = make()
    await session.async_get_params()
    seen: list[object] = []
    session.add_notify_listener(lambda obj, _cipher: seen.append(obj))
    before = session.stats().dropped_undecodable
    frame = encode_frame(FrameType.NOTIFY_PAYLOAD, b"{}", bytes([1, 0, 0xFF, 0, 0, 0]))

    fake.device_channels[-1].send_nowait(frame, msg_type=DataMsgType.COMMAND)
    await _wait_until(lambda: session.stats().dropped_undecodable > before)

    assert seen == []


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (b"", 0),
        (b"\x01\x00\x00", None),
        (struct.pack("<i", -108), -108),
        (struct.pack("<i", -108) + bytes(128), -108),
        (struct.pack("<i", 7) + b"tail", 7),
    ],
)
def test_an_acknowledgement_code_is_its_first_int32(body: bytes, code: int | None) -> None:
    assert link_mod.decode_ack(body) == code


async def test_a_station_command_names_the_sessions_command_channel(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """A station whose command channel is not 255 is named by that channel, header and body."""
    fake.command_channel = 3
    fake.station.reply_to_settings = True
    session = make(command_channel=3)
    await session.async_get_params()

    async with asyncio.timeout(5):
        outcome = await session.async_send_command(
            1176, channel=255, value3=1, payload={"value": 1}, timeout=3.0
        )

    assert outcome is CommandOutcome.APPLIED
    assert fake.command_headers[-1][0x0C] == 3
    assert json.loads(fake.commands[-1][2].rstrip(b"\0"))["mChannel"] == 3


@pytest.mark.parametrize(
    ("ftype", "body", "header"),
    [
        pytest.param(1144, b"", 0, id="empty-body"),
        pytest.param(1215, bytes(16), 0, id="string"),
        pytest.param(1255, b'{"a": 1}', 3, id="json-text"),
        pytest.param(1350, b'{"cmd": 1176, "mChannel": 3}', 5, id="station-1350"),
    ],
)
async def test_the_fake_refuses_a_station_command_off_its_channel(
    fake: FakeRtcStation,
    make: Callable[..., StationSession],
    ftype: int,
    body: bytes,
    header: int,
) -> None:
    """255 on an empty-body query, a string command and a JSON-text frame; the session's
    command channel (here 3) on a 1350 to the station."""
    fake.command_channel = 3
    session = make(command_channel=3)
    await session.async_connect()

    _link(session).send_command(body, frame_type=ftype, dev_type=header)
    await _wait_until(lambda: fake.refused)

    assert fake.refused == [f"station command {ftype} with header channel {header}"]
    fake.refused.clear()


# Scalar settings: each family's plaintext body inside the seal, as the eufy app sends it.
ACCOUNT_FIELD = SYNTHETIC.account_id.encode("ascii").ljust(128, b"\x00")


@pytest.mark.parametrize(
    ("command", "channel", "header", "body"),
    [
        pytest.param(1235, 3, 255, struct.pack("<I", 7) + ACCOUNT_FIELD, id="station"),
        pytest.param(1011, 3, 3, struct.pack("<II", 3, 7) + ACCOUNT_FIELD, id="channel-value"),
        pytest.param(1249, 3, 3, struct.pack("<I", 7) + ACCOUNT_FIELD, id="value"),
        pytest.param(1013, 3, 3, struct.pack("<II", 3, 7), id="channel-value-no-account"),
    ],
)
async def test_a_scalar_command_goes_as_its_plaintext_body_sealed(  # noqa: PLR0917
    fake: FakeRtcStation,
    make: Callable[..., StationSession],
    command: int,
    channel: int,
    header: int,
    body: bytes,
) -> None:
    """The family's header channel and body, no ECB inside the media key's seal."""
    session = make()
    await session.async_get_params()

    async with asyncio.timeout(5):
        await session.async_send_ecb_scalar(command, 7, channel=channel, timeout=3.0)

    assert [c for c in fake.commands if c[0] == command] == [(command, header, body)]
    sent = fake.device_received[-1].payload
    assert is_sealed(sent)
    assert body not in sent  # opened only under the media key
    assert fake.station.ecb_received == [(command, header, 7)]
    assert fake.station.params[header][command] == "7"


async def test_an_empty_scalar_acknowledgement_is_success(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.empty_acks = True
    session = make()
    await session.async_get_params()

    async with asyncio.timeout(5):
        await session.async_send_ecb_scalar(1235, 4, timeout=3.0)

    assert fake.station.ecb_received == [(1235, 255, 4)]


async def test_a_device_ping_is_answered_on_the_data_channel(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """A 1152 NOTIFY from the station gets the client's 1152 scalar back, as over P2P:
    header channel 0, body ``[0][0][account]``, its acknowledgement read as the result."""
    session = make()
    await session.async_get_params()

    fake.station.send_frame(FrameType.DEVICE_PING, bytes(8), cipher=FrameCipher.ECB, channel=2)
    await _wait_until(lambda: session.stats().device_pings_answered == 1)

    assert [c for c in fake.commands if c[0] == FrameType.DEVICE_PING] == [
        (FrameType.DEVICE_PING, 0, struct.pack("<II", 0, 0) + ACCOUNT_FIELD)
    ]
    assert session.stats().device_pings_received == 1


async def test_a_scalar_acknowledgement_code_is_its_result(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.station.refused_scalars = {1011: -104}
    session = make()
    await session.async_get_params()

    with pytest.raises(AccountRejectedError):
        async with asyncio.timeout(5):
            await session.async_send_ecb_scalar(1011, 1, channel=0, timeout=3.0)


@pytest.mark.parametrize(
    ("delivered", "error"),
    [
        pytest.param(True, CommandNotAppliedError, id="delivered"),
        pytest.param(False, DeviceTimeoutError, id="not-delivered"),
    ],
)
async def test_an_unanswered_scalar_fails_by_its_delivery(
    fake: FakeRtcStation,
    make: Callable[..., StationSession],
    monkeypatch: pytest.MonkeyPatch,
    delivered: bool,
    error: type[EufySecurityError],
) -> None:
    """A scalar KCP delivered but never acknowledged was not applied; one never
    delivered timed out."""
    fake.station.ecb_apply_late = True  # taken, never acknowledged
    session = make()
    await session.async_get_params()
    if not delivered:
        monkeypatch.setattr(_link(session), "acked", lambda *_: False)

    with pytest.raises(error):
        async with asyncio.timeout(5):
            await session.async_send_ecb_scalar(1235, 4, timeout=1.0)

    assert fake.station.ecb_received == [(1235, 255, 4)]  # sent once


async def test_another_commands_acknowledgement_is_no_scalar_result(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """An acknowledgement of another frame type ahead of the scalar's own settles nothing."""

    def other_ack(_command: int, _channel: int) -> None:
        fake.send_station_frame(1236, struct.pack("<i", -104), bytes([1, 0, 0xFF, 0, 0, 0]), 0)

    fake.station.scalar_prelude = other_ack
    session = make()
    await session.async_get_params()

    async with asyncio.timeout(5):
        await session.async_send_ecb_scalar(1011, 1, channel=0, timeout=3.0)

    assert fake.station.ecb_received == [(1011, 0, 1)]


async def test_the_scalar_arm_goes_as_its_plaintext_body_and_its_acknowledgement_settles_it(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    fake.empty_acks = True
    fake.station.mode_reports = False
    fake.station.guard_mode = int(GuardMode.AWAY)
    session = make()
    await session.async_get_params()
    queries = fake.station.param_queries

    async with asyncio.timeout(5):
        mode = await session.async_set_guard_mode(GuardMode.HOME, scalar=True, timeout=3.0)

    assert mode == GuardMode.HOME
    assert [c for c in fake.commands if c[0] == 1224] == [
        (1224, 255, struct.pack("<I", int(GuardMode.HOME)) + ACCOUNT_FIELD)
    ]
    assert fake.station.guard_mode == int(GuardMode.HOME)
    assert fake.station.param_queries == queries  # the acknowledgement, not a read-back


def _arm_with_code(
    fake: FakeRtcStation, code: int, *, takes: GuardMode | None, after: float = 0.0
) -> None:
    """The station, in Home, answers the scalar arm with ``code`` and takes ``takes`` (None:
    nothing) ``after`` seconds later (0: before its answer)."""
    station = fake.station
    station.guard_mode = int(GuardMode.HOME)
    station.params[255] = {1224: "1", 1151: "1"}
    station.refused_scalars = {1224: code}

    def take(_command: int, _channel: int) -> None:
        if takes is None:
            return
        if after:
            asyncio.get_running_loop().call_later(after, station._arm, int(takes))
        else:
            station._arm(int(takes))

    station.scalar_prelude = take


@pytest.mark.parametrize("code", [1, 5, 2**31 - 1])
@pytest.mark.parametrize("mode", [GuardMode.AWAY, GuardMode.SCHEDULE])
async def test_a_positive_code_alone_does_not_arm(
    fake: FakeRtcStation, make: Callable[..., StationSession], code: int, mode: GuardMode
) -> None:
    """The scalar arm answered with a positive code and not applied: the mode is read back
    ``timeout`` after the send, and the arm fails. It is sent once (1 is busy over P2P)."""
    _arm_with_code(fake, code, takes=None)
    session = make()
    await session.async_get_params()
    queries = fake.station.param_queries

    async with asyncio.timeout(5):
        with pytest.raises(CommandNotAppliedError, match=rf"\(code {code}\).*GuardMode\.HOME"):
            await session.async_set_guard_mode(mode, scalar=True, timeout=0.3)

    assert [t for t, _, _ in fake.commands].count(1224) == 1
    assert fake.station.param_queries == queries + 1
    assert session.guard_mode == GuardMode.HOME
    record = session.stats().last_commands[-1]
    assert (record.result, record.code) == (CommandResult.NOT_APPLIED, None)


async def test_a_negative_code_refuses_the_scalar_arm(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """At once, without a read-back."""
    _arm_with_code(fake, -104, takes=None)
    session = make()
    await session.async_get_params()
    queries = fake.station.param_queries

    async with asyncio.timeout(5):
        with pytest.raises(AccountRejectedError):
            await session.async_set_guard_mode(GuardMode.AWAY, scalar=True)

    assert [t for t, _, _ in fake.commands].count(1224) == 1
    assert fake.station.param_queries == queries


async def test_a_positive_code_without_a_mode_to_read_back_does_not_arm(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """Applied, but neither reported nor in the parameters: nothing confirms the arm."""
    _arm_with_code(fake, 5, takes=GuardMode.AWAY)
    fake.station.params[255] = {1133: "1"}
    fake.station.mode_in_dump = fake.station.mode_reports = False
    session = make()

    async with asyncio.timeout(5):
        with pytest.raises(CommandNotAppliedError, match=r"\(code 5\) but reports guard mode None"):
            await session.async_set_guard_mode(GuardMode.AWAY, scalar=True, timeout=0.3)


async def test_a_report_after_a_positive_code_confirms_the_arm(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    _arm_with_code(fake, 5, takes=GuardMode.AWAY, after=0.3)
    session = make()
    await session.async_get_params()
    queries = fake.station.param_queries

    async with asyncio.timeout(5):
        mode = await session.async_set_guard_mode(GuardMode.AWAY, scalar=True, timeout=4.0)

    assert mode == session.guard_mode == GuardMode.AWAY
    assert fake.station.guard_mode == int(GuardMode.AWAY)
    assert fake.station.param_queries == queries  # the report, not a read-back


@pytest.mark.parametrize(
    ("mode", "reports"),
    [
        pytest.param(GuardMode.AWAY, False, id="silent"),
        pytest.param(GuardMode.SCHEDULE, True, id="schedule-reports-its-slot"),
        pytest.param(GuardMode.SCHEDULE, False, id="schedule-silent"),
    ],
)
async def test_a_read_back_after_a_positive_code_confirms_the_arm(
    fake: FakeRtcStation, make: Callable[..., StationSession], mode: GuardMode, reports: bool
) -> None:
    """Applied without a report, or under Schedule, whose report names the slot's mode: the
    parameters confirm it."""
    fake.station.schedule_mode = int(GuardMode.AWAY)
    fake.station.mode_reports = reports
    _arm_with_code(fake, 5, takes=mode)
    session = make()
    await session.async_get_params()
    queries = fake.station.param_queries

    async with asyncio.timeout(5):
        assert await session.async_set_guard_mode(mode, scalar=True, timeout=0.3) == mode

    assert fake.station.param_queries == queries + 1
    assert session.guard_mode == mode
    assert session.stats().last_commands[-1].result is CommandResult.APPLIED


async def _arm_that_comes_back(
    fake: FakeRtcStation, session: StationSession, mode: GuardMode
) -> asyncio.Task[int]:
    """The clear scalar arm for ``mode``, which the station gets and which then comes back as
    it was sent."""
    task = asyncio.create_task(session.async_set_guard_mode(mode, scalar=True, timeout=0.3))
    await _wait_until(lambda: any(t == 1224 for t, _, _ in fake.commands))
    body = next(p for t, _, p in fake.commands if t == 1224)
    head = b"XZYH" + struct.pack("<HI", 1224, len(body)) + bytes([1, 0, 0xFF, 0, 0, 0])
    _send_bare(fake, DataMsgType.COMMAND, head + body)
    return task


async def test_a_scalar_arm_that_comes_back_as_it_was_sent_is_refused(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """Its first word, the mode, reads as a positive code: a failure at once, not a receipt,
    and not counted as the station's code."""
    fake.sealed = False
    fake.station.ecb_apply_late = True  # taken, never answered
    session = make(firmware=CLEAR_FIRMWARE)
    await session.async_get_params(timeout=3.0)
    task = await _arm_that_comes_back(fake, session, GuardMode.DISARMED)

    async with asyncio.timeout(5):
        with pytest.raises(CommandRejectedError):
            await task

    assert (session.stats().rtc or {})["commands_answered_positive"] == {}


@pytest.mark.parametrize("applied", [False, True])
async def test_an_away_arm_that_comes_back_as_it_was_sent_is_read_back(
    fake: FakeRtcStation, make: Callable[..., StationSession], applied: bool
) -> None:
    """Its first word, Away, reads as the code 0: the station's parameters decide."""
    fake.sealed = False
    station = fake.station
    station.ecb_apply_late = True  # taken, never answered, applied at the next dump
    station.guard_mode = int(GuardMode.HOME)
    station.params[255] = {1224: "1", 1151: "1"}
    station.mode_reports = False
    session = make(firmware=CLEAR_FIRMWARE)
    await session.async_get_params(timeout=3.0)
    queries = station.param_queries
    task = await _arm_that_comes_back(fake, session, GuardMode.AWAY)
    if not applied:
        station._late_writes.clear()

    async with asyncio.timeout(5):
        if applied:
            assert await task == GuardMode.AWAY
        else:
            with pytest.raises(CommandNotAppliedError, match=r"\(receipt 0\).*GuardMode\.HOME"):
                await task

    assert station.param_queries == queries + 1
    assert session.guard_mode == (GuardMode.AWAY if applied else GuardMode.HOME)
    assert (session.stats().rtc or {})["commands_answered_positive"] == {}


@pytest.mark.parametrize(
    ("ftype", "header", "body", "refusal"),
    [
        pytest.param(
            1235,
            255,
            bytes(144),
            "scalar 1235: a 144-byte body, not 132",
            id="ecb-padded",
        ),
        pytest.param(
            1235,
            0,
            struct.pack("<I", 1) + ACCOUNT_FIELD,
            "station command 1235 with header channel 0",
            id="station-off-255",
        ),
        pytest.param(
            1011,
            3,
            struct.pack("<II", 2, 1) + ACCOUNT_FIELD,
            "scalar 1011 body channel 2, header channel 3",
            id="channel-mismatch",
        ),
        pytest.param(
            1013,
            3,
            struct.pack("<II", 3, 1) + ACCOUNT_FIELD,
            "scalar 1013: a 136-byte body, not 8",
            id="no-account-family-with-account",
        ),
        pytest.param(
            1249,
            3,
            struct.pack("<I", 1) + b"\xff" * 128,
            "scalar 1249: the account field is not a clear text",
            id="account-not-clear",
        ),
        pytest.param(
            1249,
            3,
            struct.pack("<I", 1) + bytes(128),
            "scalar 1249: the account field is not a clear text",
            id="account-empty",
        ),
        pytest.param(
            1249,
            3,
            struct.pack("<I", 1) + b"ab\x00\x01" + bytes(124),
            "scalar 1249: the account field is not a clear text",
            id="account-tail",
        ),
    ],
)
async def test_the_fake_refuses_a_scalar_off_the_apps_form(  # noqa: PLR0917
    fake: FakeRtcStation,
    make: Callable[..., StationSession],
    ftype: int,
    header: int,
    body: bytes,
    refusal: str,
) -> None:
    session = make()
    await session.async_connect()

    _link(session).send_command(body, frame_type=ftype, dev_type=header)
    await _wait_until(lambda: fake.refused)

    assert fake.refused == [refusal]
    assert fake.station.ecb_received == []
    fake.refused.clear()


async def test_the_fake_takes_a_1350_body_naming_minus_one_with_header_255(
    fake: FakeRtcStation, make: Callable[..., StationSession]
) -> None:
    """The eufy app's form for a station whose command channel is -1: body -1, header 255."""
    fake.command_channel = -1
    session = make()
    await session.async_connect()

    _link(session).send_command(b'{"cmd": 1176, "mChannel": -1}', dev_type=255)
    await _wait_until(lambda: fake.commands)

    assert fake.commands[0][:2] == (FrameType.CMD_TRANSFER, 255)


async def _identity() -> CommandIdentity:
    return IDENTITY


async def _no_credentials(**_: object) -> Any:
    raise AssertionError("a WebRTC session loads no P2P credentials")


async def test_a_dropped_session_whose_close_fails_is_logged_at_debug(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """drop() closes the RTC session in a task; a failing close is read and logged at
    DEBUG, nothing reaches the loop's exception handler."""
    caplog.set_level(logging.DEBUG, logger=link_mod.__name__)
    loop = asyncio.get_running_loop()
    seen: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _loop, ctx: seen.append(ctx))

    async def failing_close() -> None:
        await asyncio.sleep(0)
        raise CommunicationError("close failed")

    link = RtcLink.__new__(RtcLink)  # only what drop() reads
    link._conn = SimpleNamespace(reader=None)  # type: ignore[assignment]
    link._running, link._log_name = True, "station"
    link._rtc = SimpleNamespace(close=failing_close)  # type: ignore[assignment]
    try:
        link.drop("test")
        closing = link._closing
        assert closing is not None
        await asyncio.wait({closing})
        del closing
        link._closing = None
        gc.collect()
        await asyncio.sleep(0)
    finally:
        loop.set_exception_handler(None)
    assert seen == []
    lines = [r for r in caplog.records if "close failed" in r.getMessage()]
    assert [(r.levelno, r.getMessage()) for r in lines] == [
        (
            logging.DEBUG,
            "station: closing the WebRTC session failed: CommunicationError('close failed')",
        )
    ]
