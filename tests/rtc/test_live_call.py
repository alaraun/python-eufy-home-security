"""``rtc/media_command.py`` and ``rtc/live_call.py``: the live open and stop on a live call's
command route, against the fake device end."""

from __future__ import annotations

import asyncio
import json
import struct
from typing import Any, cast

import pytest

from eufy_home_security.exceptions import (
    CommandRejectedError,
    CommunicationError,
    DeviceTimeoutError,
)
from eufy_home_security.p2p.media import VideoCodec
from eufy_home_security.p2p.xzyh import decode_frame, encode_frame
from eufy_home_security.rtc.command import CommandCipher, encrypt_command, media_key
from eufy_home_security.rtc.ice import IceAgent
from eufy_home_security.rtc.live_call import LiveCommand, RtcLiveOpener, start_live
from eufy_home_security.rtc.media import RtcpApp
from eufy_home_security.rtc.media_command import MediaCommands, command_frame
from eufy_home_security.rtc.rtcp_channel import APP_NAME, FrameType
from eufy_home_security.rtc.rtcp_channel import decode_frame as decode_cc
from eufy_home_security.rtc.rtcp_channel import encode_frame as encode_cc
from eufy_home_security.testing.rtc import PipeIce, rtc_config
from eufy_home_security.testing.rtc_media import MEDIA_KEY, FakeLiveDevice

from .test_media_call import StubSignaling, offer, open_call, pair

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


async def test_a_refused_open_raises_its_code_and_hangs_up() -> None:
    device = FakeLiveDevice(open_code=-106)
    try:
        with pytest.raises(CommandRejectedError) as caught:
            await live(device)
    finally:
        await device.close()
    assert (caught.value.command, caught.value.code) == (1350, -106)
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


def answer(frame_type: int, code: int, *, sealed: bool = False) -> bytes:
    frame = encode_frame(
        frame_type, struct.pack("<i", code) + bytes(128), bytes([1, 0, 3, 0, 0, 0])
    )
    return encrypt_command(media_key(MEDIA_KEY), frame, 0) if sealed else frame


def device_data(body: bytes, seq: int = 0) -> bytes:
    return RtcpApp(0, 9, APP_NAME, encode_cc(FrameType.DATA, seq, body)).encode()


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
        commands.feed(device_data(answer(1350, 0, sealed=True)))
        await asyncio.wait_for(task, 2)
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


def test_message_ids_run_from_1_to_255_then_1() -> None:
    opener = RtcLiveOpener(rtc_config())
    ids = [opener.next_msg_id() for _ in range(257)]
    assert ids[:2] == [1, 2]
    assert ids[254:] == [255, 1, 2]
