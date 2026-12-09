"""``rtc/media_command.py`` and ``rtc/live_call.py``: the live open and stop on a live call's
command route, against the fake device end."""

from __future__ import annotations

import asyncio
import json
import struct
from typing import Any, cast

import pytest

from eufy_home_security.devices.live_open import LiveOpen, LiveStop
from eufy_home_security.devices.live_view import LensView, live_view
from eufy_home_security.exceptions import (
    CommandRejectedError,
    CommunicationError,
    DeviceTimeoutError,
    ProtocolError,
    UnsupportedError,
)
from eufy_home_security.p2p.media import VideoCodec
from eufy_home_security.p2p.session import CommandIdentity
from eufy_home_security.p2p.xzyh import decode_frame, encode_frame
from eufy_home_security.rtc.command import CommandCipher, is_sealed
from eufy_home_security.rtc.ice import IceAgent
from eufy_home_security.rtc.live_call import (
    LiveCommand,
    RtcLiveOpener,
    rtc_open_command,
    rtc_stop_command,
    start_live,
)
from eufy_home_security.rtc.media import RtcpApp
from eufy_home_security.rtc.media_command import MediaCommands, command_frame
from eufy_home_security.rtc.rtcp_channel import APP_NAME, FrameType
from eufy_home_security.rtc.rtcp_channel import decode_frame as decode_cc
from eufy_home_security.rtc.rtcp_channel import encode_frame as encode_cc
from eufy_home_security.rtc.sdp import SdpInfo
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.rtc import PipeIce, rtc_config
from eufy_home_security.testing.rtc_media import MEDIA_KEY, FakeLiveDevice

from .test_media_call import DEVICE, StubSignaling, offer, open_call, pair

OPEN_BODY = json.dumps({"cmd": 1003, "mChannel": 3, "payload": {"streamtype": 2}}).encode()
OPEN = LiveCommand(1350, OPEN_BODY)
STOP = LiveCommand(1004, struct.pack("<I", 3))


async def live(
    device: FakeLiveDevice, *, signaling: StubSignaling | None = None, **kwargs: Any
) -> tuple[Any, StubSignaling, PipeIce]:
    signaling = signaling or StubSignaling(offer())
    client, end = pair()
    call = await open_call(signaling, client)
    device.attach(end)
    stream = await start_live(
        call, channel=3, open_command=OPEN, stop_command=STOP, heartbeat_interval=0, **kwargs
    )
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


async def test_an_acknowledgement_alone_is_no_open() -> None:
    device = FakeLiveDevice(answer_open=False)
    closed: list[str] = []
    try:
        with pytest.raises(DeviceTimeoutError, match="no answer to command 1350"):
            await live(device, open_timeout=0.4, on_closed=lambda: closed.append("x"))
    finally:
        await device.close()
    assert device.opened.is_set()
    assert [t for t, _, _ in device.commands] == [1350]  # no stop after a failed open
    assert closed == ["x"]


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
    return RtcpApp(subtype, 9, APP_NAME, encode_cc(FrameType.DATA, seq, body)).encode()


async def commands_on(wire: Wire) -> MediaCommands:
    return MediaCommands(
        cast("IceAgent", wire),
        content_key=MEDIA_KEY.decode(),
        ssrc=0x11223344,
        heartbeat_interval=0,
    )


async def test_a_command_is_sealed_in_azwc_with_the_clients_audio_ssrc() -> None:
    wire = Wire()
    commands = await commands_on(wire)
    try:
        task = asyncio.get_running_loop().create_task(
            commands.request(1350, OPEN_BODY, channel=3, timeout=2)
        )
        await asyncio.sleep(0.05)
        app = RtcpApp.parse(wire.sent[0])
        assert (app.name, app.subtype, app.ssrc) == (APP_NAME, 0, 0x11223344)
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


async def test_a_media_key_the_command_route_cannot_take_hangs_the_call_up() -> None:
    short = SdpInfo(
        audio_ssrc=1,
        video_ssrc=2,
        ice_ufrag=DEVICE.ice_ufrag,
        ice_pwd=DEVICE.ice_pwd,
        content_key="short",
        content_iv=DEVICE.content_iv,
    )
    signaling = StubSignaling(offer(short))
    client, _end = pair()
    call = await open_call(signaling, client, encrypted=False)
    closed: list[str] = []
    with pytest.raises(ProtocolError):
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


def test_only_a_multi_camera_open_goes_on_a_live_call() -> None:
    view = live_view(3, (), LensView.MAIN)
    opened = json.loads(rtc_open_command(LiveOpen.NVR, 3, "a" * 40, view, 7).body)
    assert (opened["cmd"], opened["mChannel"], opened["payload"]["msg_id"]) == (1003, 3, 7)
    with pytest.raises(UnsupportedError):
        rtc_open_command(LiveOpen.STATION, 3, "a" * 40, view, 7)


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
