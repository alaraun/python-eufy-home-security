"""``rtc/media_command.py`` and ``rtc/live_call.py``: the live open and stop on a live call's
command route, against the fake device end."""

from __future__ import annotations

import asyncio
import dataclasses
import gc
import hashlib
import json
import logging
import struct
from types import SimpleNamespace
from typing import Any, cast

import pytest

from eufy_home_security._logging import redact_serial
from eufy_home_security.devices.live_open import (
    RTC_PLAYER_OPENS,
    LiveOpen,
    LiveStop,
    rtc_player_open,
)
from eufy_home_security.devices.live_view import LensView, live_view, rtc_player_input
from eufy_home_security.devices.recipes import ConnectType, Recipe
from eufy_home_security.devices.rtc_routes import RtcCommandRoute
from eufy_home_security.devices.talkback import (
    RTC_FORMAT,
    StartForm,
    StopForm,
    Talkback,
    TalkbackCodec,
    TalkbackDuplex,
    TalkbackRoute,
    start_recipe,
    stop_recipe,
)
from eufy_home_security.exceptions import (
    CallRefusedError,
    CommandRejectedError,
    CommunicationError,
    DeviceTimeoutError,
    ProtocolError,
    SignalingError,
    UnsupportedError,
)
from eufy_home_security.p2p.media import VideoCodec
from eufy_home_security.p2p.session import CommandIdentity
from eufy_home_security.p2p.xzyh import decode_frame, encode_frame
from eufy_home_security.rtc import failover as failover_mod
from eufy_home_security.rtc import live_call as live_call_mod
from eufy_home_security.rtc import media_command as media_command_mod
from eufy_home_security.rtc import servers as servers_mod
from eufy_home_security.rtc import session as session_mod
from eufy_home_security.rtc.client import DISCOVER_WAITS, CallEvent, SignalingClient
from eufy_home_security.rtc.codec import BodyType, Header, MessageType
from eufy_home_security.rtc.command import CommandCipher, is_sealed
from eufy_home_security.rtc.ice import IceAgent
from eufy_home_security.rtc.live_call import (
    RELOGIN_HANGUP,
    STREAM_NUMBER_FIRST,
    STREAM_NUMBER_LAST,
    LiveCommand,
    RtcLiveOpener,
    next_stream_number,
    rtc_open_command,
    rtc_stop_command,
    start_live,
)
from eufy_home_security.rtc.media import RtcpApp
from eufy_home_security.rtc.media_command import MediaCommands, command_frame
from eufy_home_security.rtc.rtcp_channel import STATION_APP_NAME, FrameType
from eufy_home_security.rtc.rtcp_channel import decode_frame as decode_cc
from eufy_home_security.rtc.rtcp_channel import encode_frame as encode_cc
from eufy_home_security.rtc.sdp import SdpInfo
from eufy_home_security.rtc.signaling import CallEventKind, login_retry_delays
from eufy_home_security.testing import SYNTHETIC, short_timeouts
from eufy_home_security.testing.rtc import FakeRtcServer, PipeIce, rtc_config
from eufy_home_security.testing.rtc_media import (
    MEDIA_IV,
    MEDIA_KEY,
    FakeLiveDevice,
    annex_b,
    delta_frame,
    keyframe,
)

from .test__tasks import converts_its_cancel
from .test_media_call import DEVICE, IV, KEY, OTHER_SDP, StubSignaling, offer, open_call, pair
from .test_session import _Largest

OPEN_BODY = json.dumps({"cmd": 1003, "mChannel": 3, "payload": {"streamtype": 2}}).encode()
OPEN = LiveCommand(1350, OPEN_BODY)
SINGLE_BODY = json.dumps({"commandType": 1000, "data": {"mChannel": 3}}).encode()
STOP = LiveCommand(1004, struct.pack("<I", 3))


async def live(
    device: FakeLiveDevice,
    *,
    signaling: StubSignaling | None = None,
    own: tuple[str, str] = (KEY, IV),
    **kwargs: Any,
) -> tuple[Any, StubSignaling, PipeIce]:
    signaling = signaling or StubSignaling(offer())
    client, end = pair()
    call = await open_call(signaling, client, content_key=own[0], content_iv=own[1])
    device.attach(end, call.offer)
    kwargs = {"open_command": OPEN, "stop_command": STOP, **kwargs}
    stream = await start_live(call, channel=3, heartbeat_interval=0, **kwargs)
    return stream, signaling, client


async def test_the_open_succeeds_on_the_answer_and_the_stop_goes_before_the_hang_up() -> None:
    device = FakeLiveDevice(VideoCodec.H264)
    closed: list[str] = []
    try:
        async with asyncio.timeout(5):
            stream, signaling, client = await live(device, on_closed=lambda: closed.append("x"))
            first = await anext(stream)
            second = await anext(stream)
            assert signaling.hangups == 0
            await stream.aclose()
    finally:
        await device.close()
    assert (first.codec, first.is_keyframe, second.is_keyframe) == (VideoCodec.H264, True, False)
    assert [(t, ch) for t, ch, _ in device.commands] == [(1350, 3), (1004, 3)]
    assert json.loads(device.commands[0][2]) == json.loads(OPEN_BODY)
    assert device.commands[1][2] == struct.pack("<I", 3)
    assert device.refused == []
    assert signaling.hangups == 1
    assert client.closed
    assert closed == ["x"]


@pytest.mark.parametrize(
    ("own", "extra"),
    [((KEY, IV), {}), (("C" * 16, "V" * 12), {"crypto_key": KEY, "crypto_iv": IV})],
    ids=["own", "crypto-key"],
)
async def test_the_commands_and_frames_take_the_clients_own_key_or_the_crypto_key(
    own: tuple[str, str], extra: dict[str, str]
) -> None:
    """The device seals the video and opens the open and stop under one key and IV, the
    client's own or the answer's ``crypto_key`` / ``crypto_iv``; the answer's ``sdp_info``
    names others, which are not used."""
    device = FakeLiveDevice(VideoCodec.H264, key=MEDIA_KEY, iv=MEDIA_IV)
    signaling = StubSignaling(offer(OTHER_SDP, **extra))
    try:
        async with asyncio.timeout(5):
            stream, signaling, _client = await live(device, signaling=signaling, own=own)
            first = await anext(stream)
            await stream.aclose()
    finally:
        await device.close()
    assert first.is_keyframe
    assert [(t, ch) for t, ch, _ in device.commands] == [(1350, 3), (1004, 3)]
    assert device.refused == []


@pytest.mark.parametrize("timed", [True, False], ids=["timed", "channel-only"])
@pytest.mark.parametrize(
    ("command", "solo"),
    [
        (OPEN, False),
        (dataclasses.replace(OPEN, trailer_channel=0), True),
        (LiveCommand(1700, SINGLE_BODY, numbered=True, flag=10), True),
    ],
    ids=["the-opens-channel", "its-own-camera", "its-own-camera-1700"],
)
async def test_the_frames_trailer_names_the_channel_of_the_open_sent(
    command: LiveCommand, solo: bool, timed: bool
) -> None:
    """The open's header channel; 0 for a 1350 open to a station that is its own camera,
    whose header and body still name the camera's channel."""
    device = FakeLiveDevice(solo=solo, trailer_timed=timed)
    try:
        async with asyncio.timeout(5):
            stream, _signaling, _client = await live(device, open_command=command)
            frames = [await anext(stream) for _ in range(3)]
            await stream.aclose()
    finally:
        await device.close()
    assert device.refused == []
    assert device.commands[0][:2] == (command.frame_type, 3)
    assert [f.data for f in frames] == [
        annex_b(keyframe(VideoCodec.H264, seed=0)),
        *(annex_b(delta_frame(VideoCodec.H264, seed=n)) for n in (1, 2)),
    ]


@pytest.mark.parametrize(
    "options",
    [{"trailer_channel": 4}, {"solo": True}, {"trailer": False}],
    ids=["another-channel", "channel-0", "none"],
)
async def test_frames_that_do_not_end_with_the_opens_channel_are_never_shown(
    options: dict[str, Any],
) -> None:
    device = FakeLiveDevice(**options)
    try:
        async with asyncio.timeout(5):
            stream, _signaling, _client = await live(device, first_frame_timeout=0.3)
            with pytest.raises(ProtocolError, match="no keyframe decoded"):
                await anext(stream)
    finally:
        await device.close()
    assert stream.receive_stats.trailers_mismatched > 0


async def test_an_acknowledgement_alone_is_no_open() -> None:
    device = FakeLiveDevice(unanswered_opens=1)
    closed: list[str] = []
    try:
        async with asyncio.timeout(3):  # the bound ends the open before a second send is due
            with pytest.raises(DeviceTimeoutError, match="command 1350 and no picture"):
                await live(device, open_timeout=0.4, on_closed=lambda: closed.append("x"))
    finally:
        await device.close()
    assert device.opened.is_set()
    assert [t for t, _, _ in device.commands] == [1350]  # no stop after a failed open
    assert closed == ["x"]


@pytest.fixture
def quick_resend(monkeypatch: pytest.MonkeyPatch) -> None:
    """An unanswered open is sent again 0.3 s after it."""
    monkeypatch.setattr(media_command_mod, "ANSWER_WINDOW", 0.2)
    monkeypatch.setattr(media_command_mod, "RESEND_PAUSE", 0.1)


def test_the_open_is_sent_again_once_within_its_bound() -> None:
    window, pause = media_command_mod.ANSWER_WINDOW, media_command_mod.RESEND_PAUSE
    assert (window, pause, media_command_mod.OPEN_TIMEOUT) == (10, 1, 20)
    assert window + pause < media_command_mod.OPEN_TIMEOUT <= 2 * (window + pause)


@pytest.mark.parametrize("codec", list(VideoCodec))
async def test_a_picture_without_an_answer_is_a_successful_open(codec: VideoCodec) -> None:
    """The frames that came before the open returned reach the reader, the first keyframe
    first, and the stop goes out at the close."""
    device = FakeLiveDevice(codec, answer_open=False)
    try:
        async with asyncio.timeout(5):
            stream, _signaling, _client = await live(device)
            frames = [await anext(stream) for _ in range(3)]
            await stream.aclose()
    finally:
        await device.close()
    assert [f.data for f in frames] == [
        annex_b(keyframe(codec, seed=0)),
        *(annex_b(delta_frame(codec, seed=n)) for n in (1, 2)),
    ]
    assert [t for t, _, _ in device.commands] == [1350, 1004]


async def test_packets_without_a_picture_are_no_open() -> None:
    """Media whose frames never open (another call's trailer) does not settle the open."""
    device = FakeLiveDevice(answer_open=False, trailer_channel=9)
    try:
        with pytest.raises(DeviceTimeoutError, match="no picture"):
            await live(device, open_timeout=0.4)
    finally:
        await device.close()


@pytest.mark.usefixtures("quick_resend")
async def test_an_open_answered_late_leaves_the_whole_wait_for_the_first_frame() -> None:
    device = FakeLiveDevice(unanswered_opens=1, video=False)
    loop = asyncio.get_running_loop()
    try:
        async with asyncio.timeout(5):
            stream, _signaling, _client = await live(device, first_frame_timeout=0.5)
            opened = loop.time()
            with pytest.raises(DeviceTimeoutError):
                await anext(stream)
            assert loop.time() - opened >= 0.48
    finally:
        await device.close()


@pytest.mark.usefixtures("quick_resend")
@pytest.mark.parametrize("answered", [True, False], ids=["answered", "picture"])
async def test_an_open_with_neither_is_sent_again(answered: bool) -> None:
    device = FakeLiveDevice(unanswered_opens=1, answer_open=answered)
    loop = asyncio.get_running_loop()
    began = loop.time()
    try:
        async with asyncio.timeout(5):
            stream, _signaling, _client = await live(device)
            took = loop.time() - began
            assert (await anext(stream)).is_keyframe
            await stream.aclose()
    finally:
        await device.close()
    assert 0.3 <= took < 1
    assert [t for t, _, _ in device.commands] == [1350, 1350, 1004]
    assert device.commands[0] == device.commands[1]  # the same open, its message id too


@pytest.mark.usefixtures("quick_resend")
async def test_an_open_is_not_sent_again_past_its_bound() -> None:
    device = FakeLiveDevice(unanswered_opens=9)
    try:
        with pytest.raises(DeviceTimeoutError, match=r"within 0\.7s"):
            await live(device, open_timeout=0.7)
    finally:
        await device.close()
    assert [t for t, _, _ in device.commands] == [1350] * 3


@pytest.mark.usefixtures("quick_resend")
async def test_each_send_of_a_numbered_open_takes_the_next_stream_number() -> None:
    device = FakeLiveDevice(unanswered_opens=1)
    numbers = iter((10, 11))
    try:
        async with asyncio.timeout(5):
            stream, _signaling, _client = await live(
                device,
                open_command=LiveCommand(1700, SINGLE_BODY, numbered=True),
                number=lambda command: dataclasses.replace(command, flag=next(numbers)),
            )
            await stream.aclose()
    finally:
        await device.close()
    assert device.refused == []
    assert device.flags[:2] == [10, 11]


@pytest.mark.usefixtures("quick_resend")
async def test_a_refusal_of_the_second_send_ends_the_open() -> None:
    device = FakeLiveDevice(unanswered_opens=1, open_code=-106)
    try:
        with pytest.raises(CommandRejectedError):
            await live(device)
    finally:
        await device.close()
    assert len(device.commands) == 2


@pytest.mark.usefixtures("quick_resend")
async def test_a_cancel_between_two_sends_hangs_up_and_sends_nothing_more() -> None:
    device = FakeLiveDevice(unanswered_opens=9)
    signaling = StubSignaling(offer())
    closed: list[str] = []
    opening = asyncio.ensure_future(
        live(device, signaling=signaling, on_closed=lambda: closed.append("x"))
    )
    try:
        async with asyncio.timeout(5):
            await device.opened.wait()
            await asyncio.sleep(0.25)  # the answer window is over, the pause runs
            opening.cancel()
            with pytest.raises(asyncio.CancelledError):
                await opening
            await asyncio.sleep(0.2)
    finally:
        await device.close()
    assert [t for t, _, _ in device.commands] == [1350]
    assert signaling.hangups == 1
    assert closed == ["x"]


async def test_a_connection_lost_during_the_open_ends_it_at_once() -> None:
    device = FakeLiveDevice(unanswered_opens=9)
    signaling = StubSignaling(offer())
    client, end = pair()
    call = await open_call(signaling, client, content_key=KEY, content_iv=IV)
    device.attach(end, call.offer)
    opening = asyncio.ensure_future(
        start_live(call, channel=3, heartbeat_interval=0, open_command=OPEN, stop_command=STOP)
    )
    try:
        async with asyncio.timeout(2):
            await device.opened.wait()
            await client.close()
            with pytest.raises(CommunicationError, match="before its first picture"):
                await opening
    finally:
        await device.close()
    assert signaling.hangups == 1


async def never() -> None:
    await asyncio.Event().wait()


async def shown_now() -> None:
    return None


async def test_a_late_answer_to_the_open_is_not_the_stops() -> None:
    """A picture settled the open; its answer comes after the stop went out, whose own
    answer is the next one (both are 1350 commands)."""
    wire = Wire()
    commands = await commands_on(wire)
    stop_body = json.dumps({"cmd": 1004, "mChannel": 3}).encode()
    try:
        await commands.open(1350, OPEN_BODY, channel=3, shown=shown_now)
        stop = asyncio.ensure_future(commands.request(1350, stop_body, channel=3, timeout=2))
        await asyncio.sleep(0.05)
        commands.feed(device_data(answer(1350, -106), seq=0))
        await asyncio.sleep(0.05)
        assert not stop.done()
        commands.feed(device_data(answer(1350, 0), seq=1))
        await asyncio.wait_for(stop, 1)
    finally:
        await commands.close()


async def test_an_open_that_never_got_its_answer_costs_a_later_stop_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Past the answer window the first answer is the stop's."""
    monkeypatch.setattr(media_command_mod, "ANSWER_WINDOW", 0.1)
    wire = Wire()
    commands = await commands_on(wire)
    try:
        await commands.open(1350, OPEN_BODY, channel=3, shown=shown_now)
        await asyncio.sleep(0.15)
        stop = asyncio.ensure_future(commands.request(1350, b"{}", channel=3, timeout=2))
        await asyncio.sleep(0.05)
        commands.feed(device_data(answer(1350, 0)))
        await asyncio.wait_for(stop, 1)
    finally:
        await commands.close()


@pytest.mark.usefixtures("quick_resend")
async def test_an_answer_in_the_pause_before_the_second_send_settles_the_open() -> None:
    wire = Wire()
    commands = await commands_on(wire)
    opening = asyncio.ensure_future(commands.open(1350, OPEN_BODY, channel=3, shown=never))
    try:
        await asyncio.sleep(0.25)
        commands.feed(device_data(answer(1350, 0)))
        await asyncio.wait_for(opening, 0.04)
    finally:
        await commands.close()


async def test_a_picture_wins_over_a_refusal_that_came_with_it() -> None:
    wire = Wire()
    commands = await commands_on(wire)
    shown = asyncio.Event()

    async def picture() -> None:
        await shown.wait()

    opening = asyncio.ensure_future(commands.open(1350, OPEN_BODY, channel=3, shown=picture))
    try:
        await asyncio.sleep(0.02)
        shown.set()
        next(iter(commands._waiting[1350])).answer.set_result(-106)
        await asyncio.wait_for(opening, 1)
    finally:
        await commands.close()


async def test_closing_the_route_ends_a_waiting_open() -> None:
    wire = Wire()
    commands = await commands_on(wire)
    opening = asyncio.ensure_future(commands.open(1350, OPEN_BODY, channel=3, shown=never))
    await asyncio.sleep(0.02)
    await commands.close()
    with pytest.raises(CommunicationError, match="commands closed"):
        await opening


@pytest.mark.parametrize("code", [-106, 5])
async def test_a_refused_open_raises_its_code_and_hangs_up(code: int) -> None:
    """Any result but 0 refuses, a positive one too."""
    device = FakeLiveDevice(open_code=code)
    try:
        with pytest.raises(CommandRejectedError) as caught:
            await live(device)
    finally:
        await device.close()
    assert (caught.value.command, caught.value.code) == (1350, code)
    assert [t for t, _, _ in device.commands] == [1350]


async def test_an_unanswered_stop_still_hangs_up() -> None:
    device = FakeLiveDevice(answer_stop=False)
    try:
        async with asyncio.timeout(5):
            stream, signaling, client = await live(device, stop_timeout=0.3)
            await anext(stream)
            await stream.aclose()
    finally:
        await device.close()
    assert [t for t, _, _ in device.commands] == [1350, 1004]
    assert signaling.hangups == 1
    assert client.closed


async def test_an_on_stream_that_raises_hangs_the_call_up_without_the_open() -> None:
    device = FakeLiveDevice()
    signaling = StubSignaling(offer())
    closed: list[str] = []

    def fail(_stream: Any) -> None:
        raise RuntimeError("on_stream")

    try:
        async with asyncio.timeout(5):
            with pytest.raises(RuntimeError, match="on_stream"):
                await live(
                    device,
                    signaling=signaling,
                    on_stream=fail,
                    on_closed=lambda: closed.append("x"),
                )
    finally:
        await device.close()
    assert device.commands == []
    assert signaling.hangups == 1
    assert closed == ["x"]


class Wire:
    """An ICE stand-in that records what the client sends."""

    def __init__(self) -> None:
        self.sent: list[bytes] = []

    async def send(self, data: bytes) -> None:
        self.sent.append(data)


def answer(frame_type: int, code: int, *, version: int = 1) -> bytes:
    """The device's answer; header byte 0x0a is ``version`` (10 marks a sealed frame)."""
    return encode_frame(
        frame_type, struct.pack("<i", code) + bytes(128), bytes([version, 0, 3, 0, 0, 0])
    )


def device_data(body: bytes, seq: int = 0, *, subtype: int = 0) -> bytes:
    return RtcpApp(subtype, 9, STATION_APP_NAME, encode_cc(FrameType.DATA, seq, body)).encode()


async def commands_on(wire: Wire, content_key: str = MEDIA_KEY.decode()) -> MediaCommands:
    return MediaCommands(
        cast("IceAgent", wire),
        content_key=content_key,
        ssrc=0x11223344,
        heartbeat_interval=0,
    )


async def test_an_empty_call_key_refuses_a_sealed_command_before_sending_it() -> None:
    """The live call's command route under a call key empty up to its first NUL: a
    sealed command is refused with ``ProtocolError``, nothing is sent or awaited."""
    wire = Wire()
    commands = await commands_on(wire, "\x00" * 16)
    try:
        with pytest.raises(ProtocolError, match="call key is empty"):
            await commands.request(1350, OPEN_BODY, channel=3, timeout=2)
        assert wire.sent == []
        assert all(not waiting for waiting in commands._waiting.values())
    finally:
        await commands.close()


async def test_a_command_is_sealed_in_anke_with_the_clients_audio_ssrc() -> None:
    wire = Wire()
    commands = await commands_on(wire)
    try:
        task = asyncio.get_running_loop().create_task(
            commands.request(1350, OPEN_BODY, channel=3, timeout=2)
        )
        await asyncio.sleep(0.05)
        app = RtcpApp.parse(wire.sent[0])
        assert (app.name, app.subtype, app.ssrc) == (b"ANKE", 30, 0x11223344)
        sent = decode_cc(app.data)
        assert sent.type == FrameType.DATA
        frame = decode_frame(sent.body)
        assert (frame.type, frame.subheader[0], frame.subheader[1], frame.subheader[2]) == (
            1350,
            10,
            0,
            3,
        )
        assert CommandCipher(MEDIA_KEY.decode()).decrypt_reply(frame.payload) == OPEN_BODY
        commands.feed(device_data(answer(1350, 0)))
        await asyncio.wait_for(task, 2)
    finally:
        await commands.close()


async def test_an_answer_marked_sealed_is_read_clear() -> None:
    """The result is read in clear whatever the answer's header says, as the eufy app
    reads it."""
    wire = Wire()
    commands = await commands_on(wire)
    try:
        task = asyncio.get_running_loop().create_task(
            commands.request(1350, OPEN_BODY, channel=3, timeout=2)
        )
        await asyncio.sleep(0.05)
        marked = answer(1350, -7, version=10)
        assert is_sealed(marked)
        commands.feed(device_data(marked))
        with pytest.raises(CommandRejectedError) as caught:
            await asyncio.wait_for(task, 2)
        assert caught.value.code == -7
    finally:
        await commands.close()


async def test_a_command_channel_frame_of_another_subtype_is_no_answer() -> None:
    wire = Wire()
    commands = await commands_on(wire)
    try:
        task = asyncio.get_running_loop().create_task(
            commands.request(1350, OPEN_BODY, channel=3, timeout=0.3)
        )
        await asyncio.sleep(0.05)
        commands.feed(device_data(answer(1350, 0), subtype=1))
        with pytest.raises(DeviceTimeoutError):
            await task
    finally:
        await commands.close()


async def test_only_an_answer_of_the_commands_type_completes_it() -> None:
    wire = Wire()
    commands = await commands_on(wire)
    try:
        task = asyncio.get_running_loop().create_task(
            commands.request(1004, struct.pack("<I", 3), channel=3, timeout=2)
        )
        await asyncio.sleep(0.05)
        commands.feed(
            RtcpApp(0, 9, b"ANKE", encode_cc(FrameType.DATA, 0, answer(1004, 0))).encode()
        )
        commands.feed(device_data(answer(1350, 0), seq=1))
        commands.feed(device_data(encode_frame(1004, b"\x01", bytes(6)), seq=2))
        commands.feed(device_data(b"not a frame", seq=3))
        await asyncio.sleep(0.05)
        assert not task.done()
        commands.feed(device_data(answer(1004, -5), seq=4))
        with pytest.raises(CommandRejectedError):
            await asyncio.wait_for(task, 2)
    finally:
        await commands.close()


async def test_a_body_less_command_goes_clear() -> None:
    wire = Wire()
    commands = await commands_on(wire)
    try:
        with pytest.raises(DeviceTimeoutError):
            await commands.request(1004, b"", channel=7, timeout=0.05)
        sent = decode_cc(RtcpApp.parse(wire.sent[0]).data).body
        assert sent == command_frame(1004, b"", 7)
    finally:
        await commands.close()


async def test_an_unsealing_station_gets_the_command_clear_with_its_header_flag() -> None:
    wire = Wire()
    commands = MediaCommands(
        cast("IceAgent", wire),
        content_key=MEDIA_KEY.decode(),
        ssrc=0x11223344,
        heartbeat_interval=0,
        sealed=False,
    )
    try:
        with pytest.raises(DeviceTimeoutError):
            await commands.request(1700, OPEN_BODY, channel=3, timeout=0.05, flag=12)
        sent = decode_cc(RtcpApp.parse(wire.sent[0]).data).body
        assert sent == command_frame(1700, OPEN_BODY, 3, 12)
        assert decode_frame(sent).subheader == bytes([1, 0, 3, 0, 12, 0])
    finally:
        await commands.close()


async def test_a_sealed_command_keeps_its_header_flag() -> None:
    wire = Wire()
    commands = await commands_on(wire)
    try:
        with pytest.raises(DeviceTimeoutError):
            await commands.request(1700, OPEN_BODY, channel=3, timeout=0.05, flag=200)
        frame = decode_frame(decode_cc(RtcpApp.parse(wire.sent[0]).data).body)
        assert frame.subheader == bytes([10, 0, 3, 1, 200, 0])
        assert CommandCipher(MEDIA_KEY.decode()).decrypt_reply(frame.payload) == OPEN_BODY
    finally:
        await commands.close()


@pytest.mark.parametrize(
    ("previous", "number"),
    [(0, 10), (9, 10), (10, 11), (250, 251), (251, 10), (252, 10), (255, 10)],
)
def test_stream_numbers_run_from_10_to_251_then_10(previous: int, number: int) -> None:
    assert next_stream_number(previous) == number
    assert (STREAM_NUMBER_FIRST, STREAM_NUMBER_LAST) == (10, 251)


def test_each_signaling_client_numbers_its_streams_from_10() -> None:
    opener = RtcLiveOpener(rtc_config(), identity)
    first, second = cast("Any", object()), cast("Any", object())
    numbered = LiveCommand(1700, b"x", numbered=True)
    plain = LiveCommand(1004, b"x")
    assert opener._number(plain, first) is plain  # an unnumbered command draws nothing
    assert [opener._number(numbered, first).flag for _ in range(3)] == [10, 11, 12]
    assert opener._number(numbered, second).flag == 10
    assert opener._number(numbered, second).flag == 11
    assert opener._number(numbered, first).flag == 10


async def test_a_closed_route_fails_a_waiting_command() -> None:
    wire = Wire()
    commands = await commands_on(wire)
    task = asyncio.get_running_loop().create_task(
        commands.request(1350, OPEN_BODY, channel=3, timeout=5)
    )
    await asyncio.sleep(0.05)
    await commands.close()
    with pytest.raises(CommunicationError):
        await task


async def test_closing_the_commands_fails_a_request_waiting_for_its_answer_at_once() -> None:
    """The command went out over a connection; its answer never comes before the close."""
    client, _device = pair()
    commands = MediaCommands(client, content_key="K" * 16, ssrc=1, heartbeat_interval=0)
    request = asyncio.get_running_loop().create_task(
        commands.request(1350, b"{}", channel=3, timeout=10)
    )
    await asyncio.sleep(0.01)
    async with asyncio.timeout(1):
        await commands.close()
        with pytest.raises(CommunicationError):
            await request


async def test_a_cancel_of_the_closer_during_close_reaches_it() -> None:
    wire = Wire()
    commands = await commands_on(wire)
    waiting = asyncio.get_running_loop().create_task(
        commands.request(1350, OPEN_BODY, channel=3, timeout=5)
    )
    await asyncio.sleep(0.05)
    closer = asyncio.get_running_loop().create_task(commands.close())
    await asyncio.sleep(0)  # the closer waits for the reader, whose cancel is pending
    closer.cancel()
    async with asyncio.timeout(1):  # failed by the close, not by its own 5 s timeout
        await asyncio.wait({closer, waiting})
    assert closer.cancelled()
    with pytest.raises(CommunicationError, match="commands closed"):
        waiting.result()  # the close still failed the waiting request


async def test_a_short_crypto_key_is_the_command_routes_key_padded_with_zero_bytes() -> None:
    """A short ``crypto_key`` keys the command route zero-padded to 16 bytes; the
    client's own key is not used instead."""
    signaling = StubSignaling(offer(DEVICE, crypto_key="short"))
    client, _end = pair()
    call = await open_call(signaling, client, encrypted=False)
    commands = MediaCommands(
        call.ice, content_key=call.answer.call_key, ssrc=1, heartbeat_interval=0
    )
    try:
        assert commands._cipher._key == b"short" + bytes(11)
    finally:
        await commands.close()
        await call.close()


async def test_a_media_key_the_command_route_cannot_take_hangs_the_call_up() -> None:
    signaling = StubSignaling(offer())
    client, _end = pair()
    call = await open_call(signaling, client, encrypted=False, content_key="\x00" * 16)
    closed: list[str] = []
    with pytest.raises(ProtocolError, match="empty"):
        await start_live(
            call,
            channel=3,
            open_command=OPEN,
            stop_command=STOP,
            heartbeat_interval=0,
            on_closed=lambda: closed.append("x"),
        )
    assert (signaling.hangups, client.closed, call.relay.done()) == (1, True, True)
    assert closed == ["x"]


def test_message_ids_run_from_1_to_255_then_1() -> None:
    async def identity() -> CommandIdentity:
        return CommandIdentity("0" * 40, "user")

    opener = RtcLiveOpener(rtc_config(), identity)
    ids = [opener.next_msg_id() for _ in range(257)]
    assert ids[:2] == [1, 2]
    assert ids[254:] == [255, 1, 2]


def test_the_stops_on_a_live_call() -> None:
    bare = rtc_stop_command(LiveStop.BARE, 3, "a" * 40)
    assert (bare.frame_type, bare.body) == (1004, struct.pack("<I", 3))
    station = rtc_stop_command(LiveStop.STATION, 3, "a" * 40)
    sent = json.loads(station.body)
    assert station.frame_type == 1350
    assert sent == {
        "account_id": "a" * 40,
        "cmd": 1004,
        "mChannel": 3,
        "mValue3": 0,
        "payload": {"channel": 3},
    }


def test_only_the_webrtc_players_opens_go_over_webrtc() -> None:
    view = live_view(3, (), LensView.MAIN)
    nvr = rtc_open_command(LiveOpen.NVR, 3, "a" * 40, view, 7)
    opened = json.loads(nvr.body)
    assert (opened["cmd"], opened["mChannel"], opened["payload"]["msg_id"]) == (1003, 3, 7)
    assert nvr.route is RtcCommandRoute.LIVE_CALL  # without a rule: the live call
    with pytest.raises(UnsupportedError, match="not sent over WebRTC"):
        rtc_open_command(LiveOpen.STATION, 3, "a" * 40, view, 7)


@pytest.mark.parametrize(
    ("mode", "solo", "expected"),
    [
        (LiveOpen.NVR, True, 0),
        (LiveOpen.NVR, False, None),
        (LiveOpen.STATION_RTC, True, 0),
        (LiveOpen.STATION_RTC, False, None),
        (LiveOpen.SINGLE_RTC, True, None),
    ],
)
def test_only_a_1350_open_to_its_own_camera_names_another_trailer_channel(
    mode: LiveOpen, solo: bool, expected: int | None
) -> None:
    view = live_view(3, (), LensView.MAIN)
    command = rtc_open_command(mode, 3, "a" * 40, view, 7, solo=solo)
    assert command.trailer_channel == expected
    assert command == dataclasses.replace(
        rtc_open_command(mode, 3, "a" * 40, view, 7), trailer_channel=expected
    )


@pytest.mark.parametrize(
    ("mode", "camera_type", "view_mode"),
    [(LiveOpen.NVR, 0, None), (LiveOpen.NVR_LENS, 1, None), (LiveOpen.NVR_VIEW_MODE, 0, -1)],
)
def test_each_multi_camera_open_keeps_its_form_on_the_live_call(
    mode: LiveOpen, camera_type: int, view_mode: int | None
) -> None:
    view = live_view(3, (), LensView.SUB)
    payload = json.loads(rtc_open_command(mode, 3, "a" * 40, view, 7).body)["payload"]
    assert payload["camera_type"] == camera_type
    assert payload.get("view_mode") == view_mode


def test_the_station_open_carries_the_players_fields_on_the_live_call() -> None:
    routed: list[tuple[int, int | None]] = []

    def route_of(recipe: Recipe) -> RtcCommandRoute:
        routed.append((int(recipe.cmd), recipe.sub_cmd))
        return RtcCommandRoute.LIVE_CALL

    view = live_view(3, (), LensView.SUB)
    command = rtc_open_command(LiveOpen.STATION_RTC, 3, "a" * 40, view, 7, route_of=route_of)
    assert (command.frame_type, command.numbered, command.flag) == (1350, False, 0)
    assert routed == [(1350, 1003)]
    assert json.loads(command.body) == {
        "cmd": 1003,
        "mChannel": 3,
        "account_id": "a" * 40,
        "mValue3": 1003,
        "mValueStrSub": "a" * 40,
        "mValue5": 0,
        "payload": {
            "streamtype": 2,
            "camera_type": 0,
            "entrytype": 0,
            "accountId": "a" * 40,
            "chn_list": [{"cameraType": 0, "chn": 3, "index": 0, "sensor": 1}],
            "ClientOS": "ANDROID",
            "extValue": 1000,
            "audio_chn": 3,
            "stitch_mode": 1,
            "station_video_type": 1,
            "pip_cord": "",
            "msg_id": 7,
        },
        "msg_id": 7,
    }


@pytest.mark.parametrize("mode", sorted(RTC_PLAYER_OPENS))
def test_a_1350_open_repeats_its_payloads_message_id_as_the_last_field(mode: LiveOpen) -> None:
    view = live_view(3, (), LensView.MAIN)
    player = rtc_player_input(account_id="a" * 40, view=view, msg_id=7)
    params = rtc_player_open(mode, channel=3, player=player).params
    assert params is not None
    text = rtc_open_command(mode, 3, "a" * 40, view, 7).body.decode()
    assert text == json.dumps(dict(params), separators=(",", ":"))[:-1] + ',"msg_id":7}'
    assert json.loads(text)["payload"]["msg_id"] == 7


def test_a_message_id_of_0_stays_in_the_payload_only() -> None:
    view = live_view(3, (), LensView.MAIN)
    sent = json.loads(rtc_open_command(LiveOpen.NVR, 3, "a" * 40, view, 0).body)
    assert "msg_id" not in sent
    assert sent["payload"]["msg_id"] == 0


def test_the_1700_open_of_the_webrtc_player_and_the_route_its_rule_picks() -> None:
    seen: list[tuple[int, int | None]] = []

    def route_of(recipe: Recipe) -> RtcCommandRoute:
        seen.append((int(recipe.cmd), recipe.sub_cmd))
        return RtcCommandRoute.DATA_CALL

    view = live_view(3, (), LensView.MAIN)
    single = rtc_open_command(LiveOpen.SINGLE_RTC, 3, "a" * 40, view, 7, route_of=route_of)
    stop = rtc_stop_command(LiveStop.BARE, 3, "a" * 40, route_of=route_of)
    assert (single.frame_type, single.route, stop.route) == (1700, *[RtcCommandRoute.DATA_CALL] * 2)
    assert (single.numbered, single.flag, stop.numbered) == (True, 0, False)
    assert not rtc_open_command(LiveOpen.NVR, 3, "a" * 40, view, 7).numbered
    assert seen == [(1700, 1000), (1004, None)]
    sent = json.loads(single.body)
    assert sent["commandType"] == 1000
    assert sent["data"] == {
        "cmd": 1000,
        "mChannel": 3,
        "account_id": "a" * 40,
        "mValueStrSub": "a" * 40,
        "mValue3": 0,
        "mValue5": 0,
        "restore": 0,
        "video_type": 12,
        "entrytype": 0,
        "accountId": "a" * 40,
        "camera_type": 0,
        "ivalue": 1,
        "extValue": 1000,
        "streamtype": 2,
    }


@pytest.mark.parametrize("which", ["open", "stop"])
async def test_a_data_call_command_without_a_data_call_hangs_up(which: str) -> None:
    device = FakeLiveDevice()
    data = LiveCommand(1004, b"x", RtcCommandRoute.DATA_CALL)
    closed: list[str] = []
    options: dict[str, Any] = {f"{which}_command": data}
    try:
        with pytest.raises(UnsupportedError, match="no data call"):
            await live(device, on_closed=lambda: closed.append("x"), **options)
    finally:
        await device.close()
    assert device.commands == []
    assert closed == ["x"]


async def identity() -> CommandIdentity:
    return CommandIdentity(SYNTHETIC.account_id, "user")


class StubClient:
    """A logged-in signaling client as the opener holds it."""

    def __init__(self) -> None:
        self.closed = False

    async def close(self) -> None:
        self.closed = True


def stub_opener(monkeypatch: pytest.MonkeyPatch) -> tuple[RtcLiveOpener, list[StubClient]]:
    opener = RtcLiveOpener(rtc_config(), identity, ice_factory=lambda: cast("IceAgent", None))
    made: list[StubClient] = []

    async def login() -> StubClient:
        await asyncio.sleep(0.01)
        made.append(StubClient())
        return made[-1]

    monkeypatch.setattr(opener, "_login", login)
    return opener, made


async def acquire(opener: RtcLiveOpener) -> StubClient:
    return cast("StubClient", await opener._acquire())


async def test_two_live_calls_of_one_station_share_one_login_until_the_last_closes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opener, made = stub_opener(monkeypatch)
    first, second = await asyncio.gather(acquire(opener), acquire(opener))
    assert first is second
    assert len(made) == 1
    opener._release(cast("Any", first))
    await asyncio.sleep(0)
    assert not first.closed  # the other live call still uses it
    opener._release(cast("Any", second))
    await opener.close()
    assert first.closed


async def test_a_lost_signaling_client_is_replaced_on_the_next_open(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opener, made = stub_opener(monkeypatch)
    first = await acquire(opener)
    opener._signaling_lost(ConnectionError("dropped"))
    second = await acquire(opener)
    assert second is not first
    assert first.closed
    assert len(made) == 2
    await opener.close()


@pytest.mark.parametrize("released", [True, False], ids=["streams-closed", "opener-closed"])
async def test_a_client_replaced_after_a_loss_closes_with_its_last_stream(
    monkeypatch: pytest.MonkeyPatch, released: bool
) -> None:
    """Stream A is open when the signaling client is lost; stream B's open logs in a new
    client. It closes once A and B are closed, and at the latest with the opener."""
    opener, _ = stub_opener(monkeypatch)
    first = await acquire(opener)  # stream A
    opener._signaling_lost(ConnectionError("dropped"))
    second = await acquire(opener)  # stream B, on a fresh login
    if released:
        opener._release(cast("Any", first))
        opener._release(cast("Any", second))
        await asyncio.sleep(0.01)
        assert second.closed
    await opener.close()
    assert second.closed


class ClosingSignaling(StubSignaling):
    def __init__(self, *args: Any) -> None:
        super().__init__(*args)
        self.closed = False

    async def close(self) -> None:
        self.closed = True


async def test_an_open_command_that_cannot_be_built_places_no_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    signaling = ClosingSignaling(offer())
    opener = RtcLiveOpener(rtc_config(), identity, ice_factory=lambda: pair()[0])

    async def login() -> ClosingSignaling:
        return signaling

    def refuse(_msg_id: int) -> LiveCommand:
        raise UnsupportedError("not sent on a live call")

    monkeypatch.setattr(opener, "_login", login)
    with pytest.raises(UnsupportedError):
        await opener.open(channel=3, open_command=refuse, stop_command=STOP, encrypted=True)
    await opener.close()
    assert signaling.placed == []
    assert signaling.closed


# ── a CALL refused with 480 ──────────────────────────────────────────────────

LIVE_INFO = SdpInfo(
    audio_ssrc=0x01020304,
    video_ssrc=0x05060708,
    ice_ufrag="dev01",
    ice_pwd="devpassword0123456789ab",
    content_key="s" * 16,
    content_iv="t" * 12,
)


@pytest.fixture
async def device() -> Any:
    live = FakeLiveDevice(VideoCodec.H264)
    yield live
    await live.close()
    assert live.refused == []


@pytest.fixture
async def station(device: FakeLiveDevice) -> Any:
    fake = await FakeRtcServer(device_info=LIVE_INFO, live_device=device).start()
    yield fake
    await fake.close()
    assert fake.refused == []
    assert fake.of_type(MessageType.HANGUP) == []  # a private call ends locally


def fake_opener(fake: FakeRtcServer) -> RtcLiveOpener:
    return RtcLiveOpener(
        rtc_config(),
        identity,
        ice_factory=fake.ice_factory,
        signaling_port=fake.port,
        heartbeat_interval=0,
    )


async def open_live(opener: RtcLiveOpener) -> Any:
    return await opener.open(
        channel=3, open_command=lambda _msg_id: OPEN, stop_command=STOP, encrypted=True
    )


def sent(fake: FakeRtcServer, message_type: MessageType) -> list[int]:
    """Where in the client's requests to ``fake`` each one of ``message_type`` sits."""
    return [
        i
        for i, r in enumerate(fake.received)
        if r.header.message_type == message_type and not r.header.is_response
    ]


async def refuse(opener: RtcLiveOpener, fake: FakeRtcServer, script: str, code: int) -> None:
    """One open whose CALL ``fake`` refuses with ``code``."""
    fake.kind_replies = {6: script}
    with pytest.raises(CallRefusedError) as caught:
        await open_live(opener)
    assert caught.value.code == code
    fake.kind_replies = {}


def current(opener: RtcLiveOpener) -> SignalingClient | None:
    """The opener's client, read afresh (not narrowed by an earlier assert)."""
    return opener._client


def closed(client: SignalingClient) -> bool:
    """Whether ``client`` is closed, read afresh."""
    return client._closed


async def drain(stream: Any) -> BaseException | None:
    """Read ``stream`` to its end; the typed error it ends with, None for a clean end."""
    try:
        async with asyncio.timeout(5):
            async for _ in stream:
                pass
    except CommunicationError as exc:
        return exc
    return None


async def test_a_live_call_after_the_last_one_closed_logs_in_with_the_key_exchange(
    station: FakeRtcServer,
) -> None:
    """The client closed with its last stream: the next open signs a new one in at the same
    server, without a DISCOVER, and its CALL is answered."""
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            await (await open_live(opener)).aclose()
            assert current(opener) is None
            station.received.clear()
            await (await open_live(opener)).aclose()
    finally:
        await opener.close()
    assert [r.header.body_type for r in station.of_type(MessageType.LOGIN)] == [
        BodyType.NONE,
        BodyType.KEY_EXCHANGE,
    ]
    assert sent(station, MessageType.DISCOVER) == []


async def test_a_480_ends_the_other_streams_and_the_next_open_logs_in_again_first(
    station: FakeRtcServer, device: FakeLiveDevice
) -> None:
    """The refused open raises 480; the open stream on its client ends with the typed
    error and no live stop; the client stays; the next open logs it in again on the same
    socket between the refused CALL and its own."""
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            first = await open_live(opener)
            await anext(first)
            client = opener._client
            assert client is not None
            before = len(sent(station, MessageType.LOGIN))
            await refuse(opener, station, "unavailable", 480)
            assert first.closed  # ended at the 480, before any later open
            assert first.aborted
            error = await drain(first)
            assert isinstance(error, CommunicationError)
            assert str(error) == RELOGIN_HANGUP
            assert opener._client is client  # kept for the re-login
            assert not client._closed
            assert len(sent(station, MessageType.LOGIN)) == before
            second = await open_live(opener)
            assert opener._client is client  # the same socket
            assert sent(station, MessageType.DISCOVER) == sent(station, MessageType.DISCOVER)[:1]
            logins, calls = sent(station, MessageType.LOGIN), sent(station, MessageType.CALL)
            assert len(logins) == before + 2  # one key-exchange login: two requests
            assert calls[-2] < logins[-2] < calls[-1]  # after the refused CALL, before this
            assert not opener._relogin  # the open after it calls at once
            await second.aclose()
    finally:
        await opener.close()
    assert [t for t, _, _ in device.commands].count(1004) == 1  # none for the first stream


@pytest.mark.parametrize(("script", "code"), [("busy", 486), ("unavailable", 480)])
async def test_only_a_480_marks_the_client_for_a_relogin(
    station: FakeRtcServer, script: str, code: int
) -> None:
    """A 486 leaves the other stream and the client as they are, and the client closes
    with its last stream; a 480 ends the stream and keeps the client for a re-login."""
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            first = await open_live(opener)
            client = opener._client
            assert client is not None
            await refuse(opener, station, script, code)
            assert first.closed is (code == 480)
            assert opener._relogin is (code == 480)
            await first.aclose()
            await asyncio.sleep(0.05)  # a release closes the client in a task
            assert client._closed is (code != 480)
            assert (opener._client is client) is (code == 480)
    finally:
        await opener.close()


async def test_a_480_within_the_relogin_interval_resets_the_client(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second 480 within the interval: the next open waits the re-login wait, then logs
    in on a new client (the old one closed)."""
    monkeypatch.setattr(failover_mod, "RELOGIN_INTERVAL", 5.0)
    monkeypatch.setattr(failover_mod, "RELOGIN_WAIT", 0.3)
    opener = fake_opener(station)
    loop = asyncio.get_running_loop()
    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)  # signs in, then 480
            first = opener._client
            await refuse(opener, station, "unavailable", 480)  # re-login at once, then 480
            assert opener._client is first
            began = loop.time()
            stream = await open_live(opener)
            assert loop.time() - began >= 0.3 - 0.01
            assert opener._client is not first
            assert first is not None
            assert first._closed
            assert opener._client is not None
            assert opener._client.logged_in
            await stream.aclose()
    finally:
        await opener.close()


async def test_a_480_ends_a_stream_opened_on_the_client_before_the_relogin(
    station: FakeRtcServer,
) -> None:
    """A stream still on the client when the next open re-logs it in (an open that was
    under way at the 480) ends first, as the app hangs up every call of the login."""
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)
            client = opener._client
            assert client is not None
            late = Aborted()
            opener._streams[cast("Any", late)] = client
            other = Aborted()
            opener._streams[cast("Any", other)] = cast("Any", StubClient())
            stream = await open_live(opener)
            assert late.errors == [RELOGIN_HANGUP]
            assert other.errors == []  # another client's stream is not touched
            await stream.aclose()
    finally:
        await opener.close()


class Aborted:
    """A stream stand-in that records how it was ended."""

    def __init__(self) -> None:
        self.errors: list[str] = []

    async def abort(self, error: BaseException) -> None:
        self.errors.append(str(error))

    async def aclose(self) -> None:
        pass


async def test_a_cancel_while_a_relogin_ends_the_streams_drops_the_client(
    station: FakeRtcServer,
) -> None:
    """An open cancelled while its re-login still ends the client's streams closes the
    client and clears the mark."""
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)
            client = opener._client
            assert client is not None
            entered, held = asyncio.Event(), asyncio.Event()

            class Held(Aborted):
                async def abort(self, error: BaseException) -> None:
                    entered.set()
                    await held.wait()

            opener._streams[cast("Any", Held())] = client
            task = asyncio.get_running_loop().create_task(open_live(opener))
            await entered.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert opener._client is None
            assert client._closed
            assert not opener._relogin
    finally:
        await opener.close()


async def test_the_sign_in_bound_stands_still_while_a_relogin_ends_the_streams(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The streams take longer to end than the bound: the open goes on, and what is left of
    the bound still ends a re-login that gets no answer."""
    monkeypatch.setattr(live_call_mod, "SIGN_IN_TIMEOUT", 0.4)
    opener = fake_opener(station)
    loop = asyncio.get_running_loop()

    class Slow(Aborted):
        async def abort(self, error: BaseException) -> None:
            await asyncio.sleep(0.6)
            opener._streams.clear()

    def hold_a_stream() -> None:
        client = opener._client
        assert client is not None
        opener._streams[cast("Any", Slow())] = client

    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)
            hold_a_stream()
            await (await open_live(opener)).aclose()
            opener._failover._relogin_at = None  # the next re-login goes out at once
            await refuse(opener, station, "unavailable", 480)
            opener._failover._relogin_at = None
            hold_a_stream()
            station.drop_logins = 99
            began = loop.time()
            with pytest.raises(DeviceTimeoutError, match="did not log in in time"):
                await open_live(opener)
            assert 0.95 < loop.time() - began < 1.5
            assert current(opener) is None
    finally:
        await opener.close()


async def test_a_restarted_open_counts_the_end_of_the_streams(station: FakeRtcServer) -> None:
    """Its time is what is left of the answer timeout of the call it lost."""
    opener = fake_opener(station)

    class Held(Aborted):
        async def abort(self, error: BaseException) -> None:
            await asyncio.Event().wait()

    try:
        async with asyncio.timeout(5):
            await refuse(opener, station, "unavailable", 480)
            client = opener._client
            assert client is not None
            opener._streams[cast("Any", Held())] = client
            with pytest.raises(DeviceTimeoutError, match="did not log in in time"):
                await opener._open(
                    3,
                    open_command=lambda _msg_id: OPEN,
                    stop_command=STOP,
                    encrypted=True,
                    sealed=True,
                    first_frame_timeout=1,
                    answer_by=asyncio.get_running_loop().time() + 0.2,
                )
            opener._streams.clear()
    finally:
        await opener.close()


async def test_an_open_during_the_480s_hang_up_logs_in_again_first(
    station: FakeRtcServer,
) -> None:
    """The client is marked before the 480's hang-up: an open that starts while the hang-up
    still ends the streams logs the client in again before its CALL."""
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            first = await open_live(opener)
            client = opener._client
            assert client is not None
            entered, held = asyncio.Event(), asyncio.Event()

            class Held(Aborted):
                async def abort(self, error: BaseException) -> None:
                    entered.set()
                    await held.wait()

            opener._streams[cast("Any", Held())] = client
            station.kind_replies = {6: "unavailable"}
            loop = asyncio.get_running_loop()
            refused = loop.create_task(open_live(opener))
            await entered.wait()
            station.kind_replies = {}
            logins = len(sent(station, MessageType.LOGIN))
            later = loop.create_task(open_live(opener))
            await asyncio.sleep(0.05)
            held.set()
            with pytest.raises(CallRefusedError):
                await refused
            second = await later
            assert len(sent(station, MessageType.LOGIN)) == logins + 2
            assert sent(station, MessageType.LOGIN)[-1] < sent(station, MessageType.CALL)[-1]
            await first.aclose()
            await second.aclose()
    finally:
        await opener.close()


async def test_a_480_on_a_replaced_client_marks_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """A 480 that reaches an open whose client was replaced meanwhile (lost, a new login)
    leaves the current client as it is."""
    opener, made = stub_opener(monkeypatch)

    async def refused_after_a_loss(*_: Any, **__: Any) -> Any:
        opener._signaling_lost(ConnectionError("dropped"))
        await opener._acquire()  # another open logs in a new client
        raise CallRefusedError("refused", code=480)

    monkeypatch.setattr(live_call_mod, "open_media_call", refused_after_a_loss)
    with pytest.raises(CallRefusedError):
        await open_live(opener)
    assert len(made) == 2
    assert opener._client is cast("Any", made[1])
    assert not opener._relogin
    await opener.close()


async def test_closing_the_opener_during_a_relogin_ends_the_open(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The open waiting for the reset raises the opener's close; no login or CALL
    follows, and nothing of the opener keeps running."""
    monkeypatch.setattr(failover_mod, "RELOGIN_INTERVAL", 5.0)
    monkeypatch.setattr(failover_mod, "RELOGIN_WAIT", 5.0)
    opener = fake_opener(station)
    async with asyncio.timeout(10):
        await refuse(opener, station, "unavailable", 480)
        await refuse(opener, station, "unavailable", 480)
        client = opener._client
        requests = len(station.received)
        task = asyncio.get_running_loop().create_task(open_live(opener))
        await asyncio.sleep(0.2)  # the open waits for the reset
        assert not task.done()
        await opener.close()
        with pytest.raises(CommunicationError):
            await task
    assert client is not None
    assert client._closed
    assert opener._client is None
    later = station.received[requests:]
    assert [
        r for r in later if r.header.message_type in (MessageType.LOGIN, MessageType.CALL)
    ] == []


async def test_a_relogin_whose_new_socket_fails_raises_and_the_next_open_signs_in(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(failover_mod, "RELOGIN_INTERVAL", 5.0)
    monkeypatch.setattr(failover_mod, "RELOGIN_WAIT", 0.05)
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)
            await refuse(opener, station, "unavailable", 480)
            first = opener._client
            build = opener._signaling

            def broken() -> Any:
                client = build()

                async def fail() -> None:
                    raise OSError("no socket")

                client.open = fail  # type: ignore[method-assign]
                return client

            monkeypatch.setattr(opener, "_signaling", broken)
            with pytest.raises(OSError, match="no socket"):
                await open_live(opener)
            assert first is not None
            assert first._closed
            assert opener._client is None
            assert not opener._relogin
            monkeypatch.setattr(opener, "_signaling", build)
            stream = await open_live(opener)  # a sign-in, no re-login wait
            await stream.aclose()
    finally:
        await opener.close()


async def test_a_client_lost_after_a_480_is_replaced_by_a_sign_in(
    station: FakeRtcServer,
) -> None:
    """The next open signs a new client in; the 480's mark does not carry over to it."""
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)
            marked = opener._client
            opener._signaling_lost(ConnectionError("dropped"))
            stream = await open_live(opener)
            assert opener._client is not marked
            assert not opener._relogin
            await stream.aclose()
            await asyncio.sleep(0.05)  # a release closes the client in a task
            assert opener._client is None  # closed with its last stream
    finally:
        await opener.close()


async def test_a_480_ends_a_stream_that_failed_unread_without_the_live_stop(
    station: FakeRtcServer, device: FakeLiveDevice
) -> None:
    """A stream whose connection was lost, its reader not yet at the error, ends at a 480
    on another open without the live stop; its reader still gets its own error."""
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            first = await open_live(opener)
            await anext(first)
            cast("PipeIce", first._ice)._inbox.put_nowait(None)  # inbound media stops
            await asyncio.sleep(0.05)
            assert first.closed
            assert not first.aborted
            await refuse(opener, station, "unavailable", 480)
            assert first.aborted
            error = await drain(first)
            assert str(error) == "RTC media connection lost"
    finally:
        await opener.close()
    assert [t for t, _, _ in device.commands].count(1004) == 0


async def test_a_relogin_whose_logins_fail_raises_after_one_reset_and_the_next_open_signs_in(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The re-login at once fails (logged at DEBUG), then one reset; its failure is raised to
    the open, the client is dropped, and the next open signs in without a re-login."""
    monkeypatch.setattr(failover_mod, "RELOGIN_WAIT", 0.05)
    caplog.set_level(logging.DEBUG, logger=failover_mod.__name__)
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)
            marked = opener._client
            real = failover_mod.CallFailover._login_again
            attempts: list[str] = []

            async def never(_self: Any, _signaling: Any, _address: str) -> Exception:
                attempts.append("at once" if not attempts else "reset")
                return DeviceTimeoutError(f"no login ({attempts[-1]})")

            monkeypatch.setattr(failover_mod.CallFailover, "_login_again", never)
            build = opener._signaling
            made: list[Any] = []

            def counted() -> Any:
                made.append(build())
                return made[-1]

            monkeypatch.setattr(opener, "_signaling", counted)
            with pytest.raises(DeviceTimeoutError, match=r"no login \(reset\)"):
                await open_live(opener)
            assert attempts == ["at once", "reset"]
            assert len(made) == 1  # one reset
            assert marked is not None
            assert marked._closed
            assert made[0]._closed
            assert opener._client is None
            assert not opener._relogin
            debug = [r for r in caplog.records if "re-login after a 480 failed" in r.getMessage()]
            assert [(r.levelno, "at once" in r.getMessage()) for r in debug] == [
                (logging.DEBUG, True)
            ]
            monkeypatch.setattr(failover_mod.CallFailover, "_login_again", real)
            stream = await open_live(opener)  # a sign-in
            assert attempts == ["at once", "reset"]
            assert opener._client is made[-1]
            await stream.aclose()
    finally:
        await opener.close()


async def test_a_reset_counts_only_the_opens_on_the_new_client(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An open still under way on the client a reset replaces (in its CALL) does not count
    on the new client: the new client closes with its own last stream."""
    monkeypatch.setattr(failover_mod, "RELOGIN_INTERVAL", 5.0)
    monkeypatch.setattr(failover_mod, "RELOGIN_WAIT", 0.05)
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)
            held = await opener._acquire()  # re-logs in at once, then holds its count
            await refuse(opener, station, "unavailable", 480)
            assert opener._client is held
            stream = await open_live(opener)  # within the interval: a reset
            fresh = opener._client
            assert fresh is not None
            assert fresh is not held
            opener._release(held)  # the held open fails on the replaced client
            await stream.aclose()
            await asyncio.sleep(0.05)  # a release closes the client in a task
            assert current(opener) is None
            assert fresh._closed
    finally:
        await opener.close()


async def test_the_open_that_logs_in_again_counts_on_the_client(
    station: FakeRtcServer,
) -> None:
    """Two opens after a re-login on the same socket: the first one's release keeps the
    client for the second, the second one's closes it."""
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)
            client = opener._client
            assert client is not None
            first = await opener._acquire()  # logs the client in again
            second = await opener._acquire()
            assert first is second is client
            opener._release(first)
            await asyncio.sleep(0.05)  # a release closes the client in a task
            assert not client._closed
            assert opener._client is client
            opener._release(second)
            await asyncio.sleep(0.05)
            assert closed(client)
            assert current(opener) is None
    finally:
        await opener.close()


def test_a_marked_client_idles_the_relogin_interval() -> None:
    """A marked client idles one re-login interval: a sign-in after the idle close begins
    no sooner than the re-login pace allows, and the socket is held no longer."""
    assert live_call_mod.RELOGIN_IDLE == failover_mod.RELOGIN_INTERVAL


async def test_a_dropped_client_whose_close_fails_is_logged_at_debug(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A client the opener lets go closes in a task; a failing close is read and logged at
    DEBUG, nothing reaches the loop's exception handler."""
    caplog.set_level(logging.DEBUG, logger=live_call_mod.__name__)
    loop = asyncio.get_running_loop()
    seen: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _loop, ctx: seen.append(ctx))

    async def failing_close() -> None:
        await asyncio.sleep(0)
        raise CommunicationError("close failed")

    opener = RtcLiveOpener(rtc_config(), identity)
    try:
        opener._drop(cast(SignalingClient, SimpleNamespace(close=failing_close)))
        await opener.close()
        gc.collect()
        await asyncio.sleep(0)
    finally:
        loop.set_exception_handler(None)
    assert seen == []
    lines = [r for r in caplog.records if "close failed" in r.getMessage()]
    assert [(r.levelno, r.getMessage()) for r in lines] == [
        (
            logging.DEBUG,
            "closing the RTC live signaling client failed: CommunicationError('close failed')",
        )
    ]


async def test_close_cancels_a_pending_idle_close(station: FakeRtcServer) -> None:
    """Closing the opener leaves no idle close of a marked client pending."""
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)
            handle = opener._idle
            assert handle is not None
            assert not handle.cancelled()
    finally:
        await opener.close()
    assert opener._idle is None
    assert handle.cancelled()


async def test_an_open_cancelled_by_close_drops_a_marked_client(station: FakeRtcServer) -> None:
    """An open that releases a marked client while the opener closes arms no idle close:
    the client closes with the opener."""
    opener = fake_opener(station)
    released = asyncio.Event()

    async def in_flight(client: SignalingClient) -> Any:
        try:
            await asyncio.Event().wait()
        finally:
            opener._release(client)
            released.set()

    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)
            client = current(opener)
            assert client is not None
            assert opener._relogin
            opener._users += 1  # the open in flight holds the client
            task = asyncio.get_running_loop().create_task(in_flight(client))
            opener._opening.add(task)
            task.add_done_callback(opener._opening.discard)
            await asyncio.sleep(0)
    finally:
        await opener.close()
    assert released.is_set()
    assert opener._idle is None
    assert closed(client)


async def test_a_marked_client_no_open_uses_closes_after_the_idle_bound(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no open after a 480, the client closes after its idle bound; the re-login pace
    is kept, and the next open signs in."""
    monkeypatch.setattr(live_call_mod, "RELOGIN_IDLE", 0.2)
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)
            await refuse(opener, station, "unavailable", 480)  # a re-login, stamped
            marked = opener._client
            assert marked is not None
            stamp = opener._failover._relogin_at
            assert stamp is not None
            await asyncio.sleep(0.1)
            assert not marked._closed
            await asyncio.sleep(0.2)
            assert closed(marked)
            assert current(opener) is None
            assert not opener._relogin
            assert opener._failover._relogin_at == stamp
            stream = await open_live(opener)  # a sign-in
            assert opener._client is not marked
            assert opener._failover._relogin_at == stamp
            await stream.aclose()
    finally:
        await opener.close()


async def test_the_idle_bound_restarts_at_each_480(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(live_call_mod, "RELOGIN_IDLE", 0.4)
    monkeypatch.setattr(failover_mod, "RELOGIN_INTERVAL", 0.0)  # every re-login at once
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)
            client = opener._client
            assert client is not None
            await asyncio.sleep(0.25)
            await refuse(opener, station, "unavailable", 480)  # same socket, marked again
            assert opener._client is client
            await asyncio.sleep(0.25)  # past the first bound, within the second
            assert not client._closed
            await asyncio.sleep(0.3)
            assert client._closed
    finally:
        await opener.close()


async def test_the_idle_bound_spares_a_client_logging_in_again(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The bound passing during the next open's re-login closes nothing."""
    monkeypatch.setattr(live_call_mod, "RELOGIN_IDLE", 0.05)
    opener = fake_opener(station)
    real = opener._failover.relogin

    async def slow(*args: Any, **kwargs: Any) -> Any:
        await asyncio.sleep(0.2)  # past the idle bound
        return await real(*args, **kwargs)

    monkeypatch.setattr(opener._failover, "relogin", slow)
    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)
            client = opener._client
            stream = await open_live(opener)
            assert client is not None
            assert opener._client is client
            assert not client._closed
            assert (await anext(stream)) is not None
            await stream.aclose()
    finally:
        await opener.close()


async def test_the_idle_bound_spares_a_client_in_use(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The bound armed at the 480 passing while the next open's stream runs closes
    nothing."""
    monkeypatch.setattr(live_call_mod, "RELOGIN_IDLE", 0.1)
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(10):
            await refuse(opener, station, "unavailable", 480)
            client = opener._client
            stream = await open_live(opener)
            await asyncio.sleep(0.2)
            assert client is not None
            assert opener._client is client
            assert not client._closed
            assert (await anext(stream)) is not None
            await stream.aclose()
    finally:
        await opener.close()


@pytest.mark.parametrize("by", ["close", "cancel"])
async def test_an_open_that_fails_on_its_cancel_is_read(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, by: str
) -> None:
    """An open under way turns the cancel of close() or of its caller into an error: the
    error is read and logged at DEBUG, nothing reaches the loop's exception handler."""
    caplog.set_level(logging.DEBUG, logger=live_call_mod.__name__)
    loop = asyncio.get_running_loop()
    seen: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _loop, ctx: seen.append(ctx))
    opener = RtcLiveOpener(rtc_config(), identity, ice_factory=lambda: cast("IceAgent", None))

    async def opening(*_args: Any, **_kwargs: Any) -> None:
        await converts_its_cancel()

    monkeypatch.setattr(opener, "_open", opening)
    try:
        opened = loop.create_task(
            opener.open(channel=3, open_command=lambda _id: OPEN, stop_command=STOP, encrypted=True)
        )
        await asyncio.sleep(0)  # the open waits for its task
        await asyncio.sleep(0)  # the task runs
        if by == "close":
            await opener.close()
            with pytest.raises(CommunicationError):
                await opened
        else:
            opened.cancel()
            with pytest.raises(asyncio.CancelledError):
                await opened
            await opener.close()
        del opened
        gc.collect()
        await asyncio.sleep(0)
    finally:
        loop.set_exception_handler(None)
    assert seen == []
    what = f"{redact_serial(rtc_config().station_sn)}: opening the RTC live view failed"
    lines = [(r.levelno, r.getMessage()) for r in caplog.records if what in r.getMessage()]
    assert lines == [(logging.DEBUG, f"{what}: ValueError('cancel turned into an error')")]


@pytest.mark.parametrize("closed", [True, False])
async def test_a_data_call_nothing_holds_once_it_is_up_is_hung_up(
    monkeypatch: pytest.MonkeyPatch, closed: bool
) -> None:
    """A data call that came up after the opener closed, or after its last holder let
    go, is hung up and the wait for it fails."""
    opener = RtcLiveOpener(rtc_config(), identity, ice_factory=lambda: cast("IceAgent", None))
    client = cast("SignalingClient", object())
    hung_up: list[bool] = []

    class Placed:
        signaling = client
        usable = True

        async def close(self) -> None:
            hung_up.append(True)

    async def placing(*_args: Any, **_kwargs: Any) -> Placed:
        if closed:
            opener._closed = True
        return Placed()

    monkeypatch.setattr(live_call_mod, "open_data_call", placing)
    opener._client = client
    opener._data_users = 1 if closed else 0
    with pytest.raises(CommunicationError, match="closed while the data call opened"):
        await opener._data_call(client, True, lambda: 1)
    assert hung_up == [True]
    assert opener._data is None


async def test_a_stale_caller_leaves_the_current_clients_data_call_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An open that waited for the data call while its client was replaced gets the error
    that starts it again on the current one, and the data call streaming on the current
    client stays up."""
    opener = RtcLiveOpener(rtc_config(), identity, ice_factory=lambda: cast("IceAgent", None))
    stale, current = cast("SignalingClient", object()), cast("SignalingClient", object())
    hung_up: list[bool] = []

    class Up:
        signaling = current
        usable = True

        async def close(self) -> None:
            hung_up.append(True)

    async def placing(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("no data call is placed for a stale caller")

    monkeypatch.setattr(live_call_mod, "open_data_call", placing)
    up = Up()
    opener._client, opener._data, opener._data_users = current, cast("Any", up), 2
    with pytest.raises(SignalingError, match="signaling client is gone"):
        await opener._data_call(stale, True, lambda: 1)
    assert hung_up == []
    assert opener._data is up


async def test_dropping_a_client_hangs_its_data_call_up_at_once() -> None:
    """A stream left on a lost client still holds the data call; when the last stream
    on the current client lets go, the data call on that client is hung up with it."""
    opener = RtcLiveOpener(rtc_config(), identity, ice_factory=lambda: cast("IceAgent", None))
    hung_up: list[str] = []

    class Client:
        async def close(self) -> None:
            hung_up.append("client")

    client = cast("SignalingClient", Client())

    class Up:
        signaling = client
        usable = True

        async def close(self) -> None:
            hung_up.append("data")

    opener._client, opener._users = client, 1
    opener._data, opener._data_users = cast("Any", Up()), 1  # the lost client's stream
    opener._release(client)
    assert opener._data is None
    async with asyncio.timeout(5):
        await asyncio.wait(opener._closing)
    assert sorted(hung_up) == ["client", "data"]


@pytest.mark.parametrize("timed", [True, False])
async def test_the_fake_device_sends_the_trailer_form_asked_for(timed: bool) -> None:
    device = FakeLiveDevice(trailer_timed=timed)
    try:
        async with asyncio.timeout(5):
            stream, _signaling, _client = await live(device)
            await anext(stream)
            await stream.aclose()
    finally:
        await device.close()
    stats = stream.receive_stats
    assert (stats.trailers_timed > 0, stats.trailers_plain > 0) == (timed, not timed)


# ── a live CALL without the station's answer ─────────────────────────────────


async def test_a_lost_live_call_opens_on_a_copy(station: FakeRtcServer, quick_copies: None) -> None:
    station.lose_calls = 2
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(5):
            stream = await open_live(opener)
            assert (await anext(stream)).is_keyframe
            await stream.aclose()
    finally:
        await opener.close()
    assert len(station.placed_calls()) == 1
    assert len(sent(station, MessageType.CALL)) >= 3


async def test_a_live_call_the_station_ignores_is_placed_anew_after_the_shorter_window(
    station: FakeRtcServer, quick_copies: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Somebody waits for every live open, so its window is the shorter one."""
    monkeypatch.setattr(servers_mod, "USER_CALL_WINDOW", 0.2, raising=False)
    station.ignore_calls = 1
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(5):
            stream = await open_live(opener)
            assert (await anext(stream)).is_keyframe
            logins = len(sent(station, MessageType.LOGIN))
            assert len(station.open_call_ports()) == 1
            await stream.aclose()
    finally:
        await opener.close()
    first, second = station.placed_calls()
    assert 0.18 <= second.at - first.at < 0.5
    assert logins == 2  # the sign-in's two requests
    assert station.call_kinds() == [6, 6]


# ── an open whose signaling client changes under it ──────────────────────────


async def placed(fake: FakeRtcServer, count: int) -> None:
    async with asyncio.timeout(5):
        while len(fake.placed_calls()) < count:
            await asyncio.sleep(0.01)


async def drop_client(opener: RtcLiveOpener) -> None:
    """Close the opener's client, as an open that replaces it does."""
    client = current(opener)
    assert client is not None
    opener._client, opener._users = None, 0
    await client.close()


async def test_an_open_whose_client_another_open_replaced_opens_on_the_new_one(
    station: FakeRtcServer,
) -> None:
    """The client is lost while one open waits for the station; the next open closes it and
    signs a new one in. The waiting open places its CALL there at once."""
    station.ignore_calls = 1
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(5):
            waiting = asyncio.create_task(open_live(opener))
            await placed(station, 1)
            opener._signaling_lost(ConnectionError("dropped"))
            other = await opener._acquire()  # the next open's sign-in
            stream = await waiting
            assert opener._streams[stream] is other is current(opener)
            assert opener._users == 2
            opener._release(other)
            await stream.aclose()
            assert current(opener) is None
    finally:
        await opener.close()
    assert len(station.placed_calls()) == 2


async def test_an_open_changes_its_client_once(station: FakeRtcServer) -> None:
    station.ignore_calls = 2
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(5):
            waiting = asyncio.create_task(open_live(opener))
            for count in (1, 2):
                await placed(station, count)
                await drop_client(opener)
            with pytest.raises(SignalingError, match="ended before"):
                await waiting
    finally:
        await opener.close()
    assert len(station.placed_calls()) == 2


@pytest.mark.parametrize("left", [0.0, 0.6], ids=["none-left", "some-left"])
async def test_a_changed_client_gives_the_open_no_new_answer_time(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch, left: float
) -> None:
    """The CALLs on both clients and the login between them share the first one's bound."""
    monkeypatch.setattr(live_call_mod, "ANSWER_TIMEOUT", 0.6 + left, raising=False)
    station.ignore_calls = 9
    opener = fake_opener(station)
    loop = asyncio.get_running_loop()
    try:
        async with asyncio.timeout(5):
            waiting = asyncio.create_task(open_live(opener))
            await placed(station, 1)
            began = loop.time()
            await asyncio.sleep(0.2)
            async with opener._lock:  # another open's login, up to 0.8 s after the CALL
                await drop_client(opener)
                await asyncio.sleep(0.6)
            with pytest.raises(DeviceTimeoutError):
                await waiting
            assert loop.time() - began < 0.8 + left + 0.3
    finally:
        await opener.close()
    assert len(station.placed_calls()) == (2 if left else 1)


async def log_in_past_the_window(
    opener: RtcLiveOpener, station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> SignalingClient:
    """Refuse one open with 480 and log in again as the next one does; the login is answered
    once the window of the CALL placed just before has ended. A live CALL's copies meet
    the refusal too: at the real schedule the first one goes out after 0.5 s."""
    loop = asyncio.get_running_loop()
    ended = loop.time() + servers_mod.USER_CALL_WINDOW + 0.2
    await refuse(opener, station, "unavailable", 480)
    login = station._login
    monkeypatch.setattr(station, "_login", lambda *args: loop.call_at(ended, login, *args))
    return await opener._acquire()


async def test_an_open_whose_new_call_falls_into_a_relogin_waits_for_the_login(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One camera waits for the station; another one's CALL is refused with 480 and its next
    open logs the client in again. The first one's window ends meanwhile: its new CALL goes
    out after that login, on the same client."""
    monkeypatch.setattr(servers_mod, "USER_CALL_WINDOW", 1.0)
    station.ignore_calls = 1
    opener = fake_opener(station)

    try:
        async with asyncio.timeout(5):
            waiting = asyncio.create_task(open_live(opener))
            await placed(station, 1)
            client = current(opener)
            other = await log_in_past_the_window(opener, station, monkeypatch)
            stream = await waiting
            assert other is client is current(opener)
            opener._release(other)
            await stream.aclose()
    finally:
        await opener.close()
    calls, logins = station.placed_calls(), station.of_type(MessageType.LOGIN)
    assert len(calls) == 3
    assert calls[1].at < logins[-1].at < calls[2].at
    assert len(sent(station, MessageType.LOGIN)) == 4  # the sign-in and one re-login


async def test_a_call_that_ends_on_an_unchanged_client_ends_its_open(
    station: FakeRtcServer,
) -> None:
    station.ignore_calls = 1
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(5):
            waiting = asyncio.create_task(open_live(opener))
            await placed(station, 1)
            client = current(opener)
            assert client is not None
            client.hangup(client.calls[0])
            with pytest.raises(SignalingError, match="ended before"):
                await waiting
    finally:
        await opener.close()
    assert len(station.placed_calls()) == 1


async def test_a_refusal_is_not_repeated_on_another_client(station: FakeRtcServer) -> None:
    """An error code that arrived before the client was replaced is the open's error."""
    station.ignore_calls = 1
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(5):
            waiting = asyncio.create_task(open_live(opener))
            await placed(station, 1)
            client = current(opener)
            assert client is not None
            header = Header(message_type=MessageType.CALL, packet_id=1, serial="", code=486)
            client.calls[0].push(CallEvent(CallEventKind.REFUSED, header, {}))
            opener._client, opener._users = None, 0
            with pytest.raises(CallRefusedError):
                await waiting
            await client.close()
    finally:
        await opener.close()
    assert len(station.placed_calls()) == 1


async def open_with_data_call(opener: RtcLiveOpener) -> Any:
    """An open whose stop rides the station's data call, which it places first."""
    stop = dataclasses.replace(STOP, route=RtcCommandRoute.DATA_CALL)
    return await opener.open(
        channel=3, open_command=lambda _msg_id: OPEN, stop_command=stop, encrypted=True
    )


async def test_an_open_that_starts_again_holds_the_client_and_the_data_call_once(
    station: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first start's hold on the client that is logged in again and on the data call is
    given back: both close with the last stream."""
    monkeypatch.setattr(servers_mod, "USER_CALL_WINDOW", 1.0)
    station.data_device = device
    station.ignore_calls = 1
    opener = fake_opener(station)

    try:
        async with asyncio.timeout(5):
            waiting = asyncio.create_task(open_with_data_call(opener))
            await placed(station, 1)
            other = await log_in_past_the_window(opener, station, monkeypatch)
            stream = await waiting
            assert (opener._users, opener._data_users) == (2, 1)
            opener._release(other)
            await stream.aclose()
            assert (current(opener), opener._users, opener._data_users) == (None, 0, 0)
            assert opener._data is None
    finally:
        await opener.close()


async def test_the_data_call_of_an_open_that_starts_again_gets_no_new_answer_time(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(live_call_mod, "ANSWER_TIMEOUT", 0.6)
    station.ignore_calls = 9
    opener = fake_opener(station)
    loop = asyncio.get_running_loop()
    try:
        async with asyncio.timeout(5):
            waiting = asyncio.create_task(open_with_data_call(opener))
            await placed(station, 1)
            began = loop.time()
            await asyncio.sleep(0.3)
            await drop_client(opener)
            with pytest.raises(DeviceTimeoutError):
                await waiting
            assert loop.time() - began < 0.8
    finally:
        await opener.close()
    assert station.call_kinds() == [5, 5]


async def test_a_login_that_times_out_by_itself_keeps_its_error_on_the_second_start(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    station.ignore_calls = 1
    opener = fake_opener(station)

    async def unanswered() -> Any:
        raise DeviceTimeoutError("no RTC signaling answer to LOGIN")

    try:
        async with asyncio.timeout(5):
            waiting = asyncio.create_task(open_live(opener))
            await placed(station, 1)
            monkeypatch.setattr(opener, "_login", unanswered)
            await drop_client(opener)
            with pytest.raises(DeviceTimeoutError, match="answer to LOGIN"):
                await waiting
    finally:
        await opener.close()


def test_the_sign_in_bound_covers_a_lost_packet_in_each_step() -> None:
    first_login_wait = login_retry_delays(_Largest())[0]  # type: ignore[arg-type]
    slowest = sum(DISCOVER_WAITS) + 2 * first_login_wait
    assert 0 <= live_call_mod.SIGN_IN_TIMEOUT - slowest <= 5
    assert live_call_mod.SIGN_IN_TIMEOUT > 2 * failover_mod.RELOGIN_WAIT


async def test_an_unanswered_sign_in_ends_at_its_bound_and_the_next_open_signs_in(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(live_call_mod, "SIGN_IN_TIMEOUT", 0.3)
    station.drop_logins = 99
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(5):
            with pytest.raises(DeviceTimeoutError, match="did not log in in time"):
                await open_live(opener)
            assert asyncio.all_tasks() == {asyncio.current_task()}
            assert current(opener) is None
            station.drop_logins = 0
            async with await open_live(opener) as stream:
                await anext(stream)
    finally:
        await opener.close()


async def test_an_open_behind_another_ones_sign_in_counts_its_own_time(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second open's time runs while the first one signs in: it signs in itself only
    for what is left of it."""
    monkeypatch.setattr(live_call_mod, "SIGN_IN_TIMEOUT", 0.8)
    station.drop_logins = 99
    opener = fake_opener(station)
    loop = asyncio.get_running_loop()

    async def took() -> float:
        began = loop.time()
        with pytest.raises(DeviceTimeoutError, match="did not log in in time"):
            await open_live(opener)
        return loop.time() - began

    try:
        async with asyncio.timeout(5):
            first = asyncio.create_task(took())
            await asyncio.sleep(0.4)
            second = await took()
            assert first.done()
    finally:
        await opener.close()
    assert 0.75 < second < 1.1  # 1.2 when its time began after the first one's
    assert len(sent(station, MessageType.LOGIN)) == 2


async def test_a_cancelled_sign_in_lets_the_next_open_sign_in_at_once(
    station: FakeRtcServer,
) -> None:
    station.drop_logins = 1
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(5):
            leaving = asyncio.create_task(open_live(opener))
            while not sent(station, MessageType.LOGIN):
                await asyncio.sleep(0.01)
            waiting = asyncio.create_task(open_live(opener))
            await asyncio.sleep(0.05)
            leaving.cancel()
            async with await waiting as stream:
                await anext(stream)
            assert leaving.cancelled()
    finally:
        await opener.close()


async def test_the_sign_in_bound_leaves_out_the_wait_for_the_camera(
    station: FakeRtcServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A camera that answers its CALL late (a battery camera wakes first)."""
    monkeypatch.setattr(live_call_mod, "SIGN_IN_TIMEOUT", 0.3)
    loop = asyncio.get_running_loop()
    call = station._call
    monkeypatch.setattr(station, "_call", lambda *args: loop.call_later(0.6, call, *args))
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(5):
            async with await open_live(opener) as stream:
                await anext(stream)
    finally:
        await opener.close()


async def test_every_call_names_channel_0_and_the_open_the_camera(
    station: FakeRtcServer, device: FakeLiveDevice
) -> None:
    """In the call's first four bytes and in the ``account`` hash."""
    station.data_device = device
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(5):
            stream = await open_with_data_call(opener)
            await anext(stream)
            await stream.aclose()
    finally:
        await opener.close()
    calls = station.placed_calls()
    assert station.call_kinds() == [5, 6]
    assert [call.body[:4] for call in calls] == [bytes(4)] * 2
    user = rtc_config().user_id
    for call in calls:
        account = hashlib.md5(f"0{user}{call.header.packet_id}".encode()).hexdigest()  # noqa: S324
        assert call.payload is not None
        assert call.payload["account"] == account
    assert [channel for _, channel, _ in device.commands] == [3, 3]


@pytest.mark.parametrize("ended", [0, 1], ids=["data", "live"])
async def test_a_hang_up_ends_the_call_it_names_not_the_other_on_its_channel(
    station: FakeRtcServer, device: FakeLiveDevice, ended: int
) -> None:
    """The data call and the live call share channel 0; the uuid tells them apart."""
    station.data_device = device
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(5):
            stream = await open_with_data_call(opener)
            data = opener._data
            assert data is not None
            body, _, addr = station._calls[ended]
            station._device_packet(MessageType.HANGUP, body, None, addr)
            if ended == 0:
                while data.usable:
                    await asyncio.sleep(0.01)
                stream._frames.clear()
                assert (await anext(stream)).data
            else:
                while not stream.closed:
                    await asyncio.sleep(0)
                assert data.usable  # until the view is closed too
                assert isinstance(await drain(stream), CommunicationError)
            await stream.aclose()
    finally:
        await opener.close()


async def test_the_data_call_beside_a_live_view_beats_until_the_view_closes(
    station: FakeRtcServer, device: FakeLiveDevice, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_mod, "HEARTBEAT_INTERVAL", 0.02)
    station.data_device = device
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(5):
            stream = await open_with_data_call(opener)
            while device.heartbeats < 3:
                await asyncio.sleep(0.01)
            await stream.aclose()
            while opener._closing:
                await asyncio.sleep(0.01)
            assert opener._data is None
            seen = device.heartbeats
            await asyncio.sleep(0.2)
            assert device.heartbeats <= seen + 1
    finally:
        await opener.close()


@pytest.mark.parametrize("route", list(RtcCommandRoute))
async def test_an_open_without_a_bound_takes_its_routes_own(
    route: RtcCommandRoute, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The live call's bound holds the second send; the data call's is the handler's."""
    bounds: list[float] = []

    async def bounded(*_args: Any, timeout: float, **_kwargs: Any) -> None:
        bounds.append(timeout)

    class Data:
        request = staticmethod(bounded)

    async def data_call() -> Any:
        return Data()

    monkeypatch.setattr(MediaCommands, "open", bounded)
    client, _end = pair()
    call = await open_call(StubSignaling(offer()), client)
    stream = await live_call_mod.start_live(
        call,
        channel=3,
        heartbeat_interval=0,
        open_command=dataclasses.replace(OPEN, route=route),
        stop_command=STOP,
        skip_stop=lambda: True,
        data_call=data_call,
    )
    await stream.aclose()
    assert bounds == [15.0 if route is RtcCommandRoute.DATA_CALL else 20.0]


async def test_short_timeouts_bounds_a_silent_live_open() -> None:
    device = FakeLiveDevice(unanswered_opens=99, video=False)
    loop = asyncio.get_running_loop()
    began = loop.time()
    try:
        with short_timeouts(OPEN_TIMEOUT=0.3), pytest.raises(DeviceTimeoutError):
            async with asyncio.timeout(5):
                await live(device)
    finally:
        await device.close()
    assert loop.time() - began < 3


async def test_a_200_without_an_attachment_ends_a_live_candidates_re_sends(
    station: FakeRtcServer,
    device: FakeLiveDevice,
) -> None:
    """A HomeBase 3's 200 to a live call's INFO repeats nothing; its counter names the INFO."""
    station.data_device = device
    opener = fake_opener(station)
    try:
        async with asyncio.timeout(5):
            stream = await open_with_data_call(opener)
            await asyncio.sleep(1.2)  # two re-sends would be due
            await stream.aclose()
    finally:
        await opener.close()
    lines = [p["candidate"] for p in station.client_candidates if "candidate" in p]
    assert lines
    assert len(lines) == len(set(lines))


async def test_every_packet_of_the_command_channel_carries_the_clients_name() -> None:
    """The heartbeat, the DATA frame, its resend, the ACK and the MTU answer alike."""
    wire: Any = Wire()
    commands = MediaCommands(wire, content_key=KEY, ssrc=7, heartbeat_interval=0.05)
    try:
        commands.feed(device_data(answer(1004, 0)))
        commands.feed(
            RtcpApp(0, 9, STATION_APP_NAME, encode_cc(FrameType.MTU_REQUEST, 3, bytes(40))).encode()
        )
        with pytest.raises(DeviceTimeoutError):
            await commands.request(1700, OPEN_BODY, channel=3, timeout=0.25)
    finally:
        await commands.close()
    sent = [RtcpApp.parse(packet) for packet in wire.sent]
    assert {(app.name, app.subtype, app.ssrc) for app in sent} == {(b"ANKE", 30, 7)}
    types = [decode_cc(app.data).type for app in sent]
    assert set(types) == {
        FrameType.HEARTBEAT,
        FrameType.DATA,
        FrameType.ACK,
        FrameType.MTU_RESPONSE,
    }
    assert types.count(FrameType.DATA) > 1


# ── talkback ─────────────────────────────────────────────────────────────────


def _doorbell_talk(call: RtcCommandRoute, target: tuple[str, int]) -> Talkback:
    """A full-duplex descriptor with the 1700 forms, both on ``call``."""
    return Talkback(
        offered=True,
        route=TalkbackRoute.WEBRTC,
        connect=ConnectType.SINGLE,
        skip_command=False,
        duplex=TalkbackDuplex.FULL,
        codec=TalkbackCodec.AAC_LC,
        start=start_recipe(StartForm.DOORBELL),
        stop=stop_recipe(StopForm.DOORBELL),
        format=RTC_FORMAT,
        target=target,
        start_call=call,
        stop_call=call,
    )


@pytest.mark.parametrize("sealed", [True, False])
async def test_a_talk_with_both_commands_on_the_live_call(*, sealed: bool) -> None:
    """The 1700 start and stop beside the audio on one call, without a data call; the device
    end reads the commands and the audio under the call's own key."""
    device = FakeLiveDevice(VideoCodec.H264, sealed=sealed)
    talk = _doorbell_talk(RtcCommandRoute.LIVE_CALL, (SYNTHETIC.station_sn, 3))
    try:
        async with asyncio.timeout(10):
            stream, _, _ = await live(device, station_sn=SYNTHETIC.station_sn, sealed=sealed)
            await anext(stream)
            async with stream.async_talkback(talk) as speaker:
                await speaker.send(b"unit")
                while not device.heard:
                    await asyncio.sleep(0.01)
            on_data = dataclasses.replace(talk, start_call=RtcCommandRoute.DATA_CALL)
            with pytest.raises(UnsupportedError, match="no data call"):
                async with stream.async_talkback(on_data):
                    pytest.fail("talkback opened")
            await stream.aclose()
    finally:
        await device.close()
    live_call = RtcCommandRoute.LIVE_CALL
    assert device.talks == [(live_call, 1001, 3), (live_call, 1002, 3)]
    assert device.heard[0].frame[7:] == b"unit"
    assert device.refused == []


async def test_the_devices_reports_on_the_clients_audio_reach_the_talks_log(
    caplog: pytest.LogCaptureFixture,
) -> None:
    device = FakeLiveDevice(VideoCodec.H264)
    talk = _doorbell_talk(RtcCommandRoute.LIVE_CALL, (SYNTHETIC.station_sn, 3))
    caplog.set_level(logging.INFO, logger="eufy_home_security.rtc.talkback")
    try:
        async with asyncio.timeout(10):
            stream, _, _ = await live(device, station_sn=SYNTHETIC.station_sn)
            await anext(stream)
            async with stream.async_talkback(talk) as speaker:
                await speaker.send(b"unit")
                assert device._live is not None
                assert device._live.client is not None
                ssrc = device._live.client.audio_ssrc
                while not device.heard:
                    await asyncio.sleep(0.01)
                block = struct.pack("!IIIIII", ssrc, 0, device.heard[-1].sequence, 0, 0, 0)
                await device._live.ice.send(struct.pack("!BBHI", 0x81, 201, 7, 1) + block)
                for _ in range(3):  # the frames sent after the report
                    await anext(stream)
            await stream.aclose()
    finally:
        await device.close()
    (line,) = [r.getMessage() for r in caplog.records]
    assert "1 audio packets sent" in line
    assert line.endswith("the device reported receiving the client's audio")


async def test_a_view_that_fails_during_a_talk_ends_the_speaker_without_a_stop() -> None:
    device = FakeLiveDevice(VideoCodec.H264)
    talk = _doorbell_talk(RtcCommandRoute.LIVE_CALL, (SYNTHETIC.station_sn, 3))
    skip = False
    try:
        async with asyncio.timeout(10):
            stream, _, _ = await live(
                device, station_sn=SYNTHETIC.station_sn, skip_stop=lambda: skip
            )
            await anext(stream)
            async with stream.async_talkback(talk) as speaker:
                skip = True
                await stream.aclose()
                assert not speaker.active
    finally:
        await device.close()
    assert [command for _, command, _ in device.talks] == [1001]
