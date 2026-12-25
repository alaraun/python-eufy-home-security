"""``rtc/data_call.py``: the station's data call beside its live calls, against a stub
client and the fake device end."""

from __future__ import annotations

import asyncio
import gc
import logging
import struct
from typing import Any

import pytest

from eufy_home_security.devices.rtc_routes import RtcCommandRoute
from eufy_home_security.exceptions import (
    CallRefusedError,
    CommandRejectedError,
    CommunicationError,
    DeviceTimeoutError,
    ProtocolError,
)
from eufy_home_security.p2p.xzyh import FrameType, decode_frame, encode_frame
from eufy_home_security.rtc import data_call as data_call_mod
from eufy_home_security.rtc import session as session_mod
from eufy_home_security.rtc.codec import CallKind
from eufy_home_security.rtc.command import is_sealed
from eufy_home_security.rtc.config import KCP_TYPE_MULTI
from eufy_home_security.rtc.data_call import DataCall, open_data_call
from eufy_home_security.rtc.data_channel import (
    DataMsgType,
    KcpDataChannel,
    LinkMessage,
)
from eufy_home_security.rtc.failover import CallFailover
from eufy_home_security.rtc.signaling import CallEventKind
from eufy_home_security.testing.rtc import STATION_HEARTBEAT, is_client_heartbeat
from eufy_home_security.testing.rtc_media import FakeLiveDevice

from .test__tasks import converts_its_cancel
from .test_media_call import DEVICE, IV, KEY, OTHER_SDP, StubSignaling, event, offer, pair

STOP = (1004, struct.pack("<I", 3))


def usable(call: DataCall) -> bool:
    """Whether ``call`` is usable, read afresh (not narrowed by an earlier assert)."""
    return call.usable


async def next_command(station: KcpDataChannel) -> LinkMessage:
    """The next message the station's end gets that is no heartbeat."""
    while is_client_heartbeat(message := await station.recv_message()):
        pass
    return message


def station_end(end: Any) -> KcpDataChannel:
    """The station's end of the data channel, its first heartbeat on the way."""
    station = KcpDataChannel(end, prefixed=DEVICE.data_channel)
    station.send_nowait(STATION_HEARTBEAT, msg_type=DataMsgType.HEARTBEAT)
    return station


async def open_call(signaling: StubSignaling, ice: Any, **kwargs: Any) -> DataCall:
    return await open_data_call(
        signaling,
        CallFailover("127.0.0.1", log_name="station"),
        ice=ice,
        content_key=kwargs.pop("content_key", KEY),
        content_iv=IV,
        kcp_type=kwargs.pop("kcp_type", 1),
        **kwargs,
    )


async def data_call(device: FakeLiveDevice, **kwargs: Any) -> tuple[DataCall, StubSignaling]:
    signaling = StubSignaling(offer())
    client, end = pair()
    device.attach_data(end, prefixed=DEVICE.data_channel)
    call = await open_call(signaling, client, **kwargs)
    return call, signaling


async def test_the_data_call_is_a_private_kind_5_call_to_the_station() -> None:
    device = FakeLiveDevice(routes={1004: RtcCommandRoute.DATA_CALL})
    try:
        async with asyncio.timeout(5):
            call, signaling = await data_call(device)
            await call.request(*STOP, channel=3, timeout=2)
            await call.close()
            await call.close()  # idempotent
    finally:
        await device.close()
    ((kind, channel, info),) = signaling.placed
    assert (kind, channel) == (CallKind.PRIV1, 0)
    assert info is not None
    assert not info.data_channel  # kcp_type 1: no multi-channel flag
    assert any("file_candidate" in i for i in signaling.infos)
    assert device.taken == [(RtcCommandRoute.DATA_CALL, 1004)]
    assert device.commands == [(1004, 3, struct.pack("<I", 3))]
    assert device.refused == []
    assert signaling.hangups == 1
    assert not call.usable


@pytest.mark.parametrize(
    ("own", "extra"),
    [(KEY, {}), ("C" * 16, {"crypto_key": KEY})],
    ids=["own", "crypto-key"],
)
async def test_the_commands_are_sealed_under_the_clients_own_key_or_the_crypto_key(
    own: str, extra: dict[str, str]
) -> None:
    """The device opens commands under one key, the client's own or the answer's
    ``crypto_key``; the answer's ``sdp_info`` carries another one, which is not used."""
    device = FakeLiveDevice(routes={1004: RtcCommandRoute.DATA_CALL}, key=KEY.encode())
    signaling = StubSignaling(offer(OTHER_SDP, **extra))
    client, end = pair()
    try:
        async with asyncio.timeout(5):
            device.attach_data(end, prefixed=OTHER_SDP.data_channel)
            call = await open_call(signaling, client, content_key=own)
            await call.request(*STOP, channel=3, timeout=2)
            await call.close()
    finally:
        await device.close()
    assert device.commands == [(1004, 3, struct.pack("<I", 3))]
    assert device.refused == []


async def test_a_crypto_key_shorter_than_16_bytes_opens_the_data_call() -> None:
    """A short ``crypto_key`` is the call's key zero-padded to 16 bytes, not refused."""
    signaling = StubSignaling(offer(DEVICE, crypto_key="short"))
    client, end = pair()
    station = station_end(end)
    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        assert call._cipher._key == b"short" + bytes(11)
        await call.close()
    assert signaling.hangups == 1
    await station.close()


@pytest.mark.parametrize("sealed", [True, False])
async def test_an_empty_call_key_refuses_only_a_sealed_command(sealed: bool) -> None:
    """With a call key empty up to its first NUL the data call still opens, as in the eufy
    app; a sealed command is refused with ``ProtocolError`` before anything is sent or
    awaited, a station that takes commands clear (a T8025) is served."""
    device = FakeLiveDevice(sealed=sealed)
    signaling = StubSignaling(offer())
    client, end = pair()
    try:
        async with asyncio.timeout(5):
            device.attach_data(end, prefixed=DEVICE.data_channel)
            call = await open_call(signaling, client, sealed=sealed, content_key="\x00" * 16)
            if sealed:
                with pytest.raises(ProtocolError, match="call key is empty"):
                    await call.request(*STOP, channel=3, timeout=2)
                assert all(not waiting for waiting in call._waiting.values())
                assert usable(call)
            else:
                await call.request(*STOP, channel=3, timeout=2)
            await call.close()
    finally:
        await device.close()
    assert device.commands == ([] if sealed else [(1004, 3, STOP[1])])
    assert device.refused == []


def _pending_tasks() -> set[asyncio.Task[Any]]:
    return {t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()}


@pytest.mark.parametrize("field", ["crypto_key", "crypto_iv"])
async def test_an_answer_whose_crypto_key_is_no_utf_8_text_fails_the_call(field: str) -> None:
    """An answer whose ``crypto_key`` / ``crypto_iv`` does not encode as UTF-8 fails the
    data call with ``ProtocolError``: hung up, ICE closed, no task left."""
    signaling = StubSignaling(offer(DEVICE, **{field: "\ud800" + "k" * 16}))
    client, _end = pair()
    before = _pending_tasks()
    with pytest.raises(ProtocolError, match=f"{field} is no UTF-8 text"):
        await open_call(signaling, client)
    assert signaling.hangups == 1
    assert client.closed
    assert _pending_tasks() <= before


async def test_an_error_building_the_data_call_hangs_it_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Any error raised while the connected call is built ends it: hung up, ICE closed and
    the candidate relay ended."""

    def refuse(_key: object) -> Any:
        raise ValueError("refused")

    monkeypatch.setattr(data_call_mod, "CommandCipher", refuse)
    signaling = StubSignaling(offer())
    client, end = pair()
    station = station_end(end)
    before = _pending_tasks()
    with pytest.raises(ValueError, match="refused"):
        await open_call(signaling, client)
    assert signaling.hangups == 1
    assert client.closed
    assert _pending_tasks() <= before
    await station.close()


async def test_a_multi_channel_station_gets_the_flag() -> None:
    signaling = StubSignaling(offer())
    client, end = pair()
    station = station_end(end)
    async with asyncio.timeout(5):
        call = await open_call(signaling, client, kcp_type=KCP_TYPE_MULTI)
        await call.close()
    assert signaling.placed[0][2] is not None
    assert signaling.placed[0][2].data_channel
    await station.close()


async def test_a_command_is_a_sealed_command_message() -> None:
    signaling = StubSignaling(offer())
    client, end = pair()
    async with asyncio.timeout(5):
        station = station_end(end)
        call = await open_call(signaling, client)
        try:
            request = asyncio.ensure_future(call.request(1700, b'{"x":1}', channel=3, timeout=2))
            message = await next_command(station)
            empty = asyncio.ensure_future(call.request(1004, b"", channel=0, timeout=0.2))
            bare = await next_command(station)
            request.cancel()
            with pytest.raises((asyncio.CancelledError, DeviceTimeoutError)):
                await request
            with pytest.raises(DeviceTimeoutError, match="on the RTC data call"):
                await empty
        finally:
            await call.close()
            await station.close()
    assert message.msg_type == DataMsgType.COMMAND
    assert is_sealed(message.payload)
    frame = decode_frame(message.payload)
    assert (frame.type, frame.subheader[1], frame.subheader[2]) == (1700, 0, 3)
    assert not is_sealed(bare.payload)  # a body-less command goes clear


async def test_only_a_command_message_answers_a_command() -> None:
    """An acknowledgement-shaped frame in another message type answers nothing; the
    COMMAND message after it does."""
    signaling = StubSignaling(offer())
    client, end = pair()
    async with asyncio.timeout(5):
        station = station_end(end)
        call = await open_call(signaling, client)
        try:
            request = asyncio.ensure_future(call.request(*STOP, channel=3, timeout=2))
            await next_command(station)
            refused = encode_frame(1004, struct.pack("<i", 5) + bytes(4), bytes(6))
            await station.send_message(refused, msg_type=DataMsgType.NOTIFY)
            await asyncio.sleep(0.05)
            assert not request.done()
            ok = encode_frame(1004, struct.pack("<i", 0), bytes(6))
            await station.send_message(ok, msg_type=DataMsgType.COMMAND)
            await request
        finally:
            await call.close()
            await station.close()


async def test_each_acknowledgement_answers_one_request_in_order() -> None:
    """Two stops wait on the same command type: the first acknowledgement answers only
    the first, the second answers the second."""
    signaling = StubSignaling(offer())
    client, end = pair()
    async with asyncio.timeout(5):
        station = station_end(end)
        call = await open_call(signaling, client)
        try:
            first = asyncio.ensure_future(call.request(*STOP, channel=3, timeout=2))
            await next_command(station)
            second = asyncio.ensure_future(
                call.request(1004, struct.pack("<I", 4), channel=4, timeout=2)
            )
            await next_command(station)
            ok = encode_frame(1004, struct.pack("<i", 0), bytes(6))
            await station.send_message(ok, msg_type=DataMsgType.COMMAND)
            await first
            await asyncio.sleep(0.05)
            assert not second.done()
            refused = encode_frame(1004, struct.pack("<i", -5), bytes(6))
            await station.send_message(refused, msg_type=DataMsgType.COMMAND)
            with pytest.raises(CommandRejectedError):
                await second
        finally:
            await call.close()
            await station.close()


async def test_answers_are_read_across_messages() -> None:
    """One message ends a heartbeat's answer, holds one acknowledgement whole and starts
    the next; bytes that are no frame and an answer too short for a code spoil neither."""
    signaling = StubSignaling(offer())
    client, end = pair()

    def ack(code: bytes) -> bytes:
        return b"XZYH" + struct.pack("<HI", 1004, len(code)) + bytes(6) + code

    async with asyncio.timeout(5):
        station = station_end(end)
        call = await open_call(signaling, client)
        try:
            first = asyncio.ensure_future(call.request(*STOP, channel=3, timeout=2))
            await next_command(station)
            second = asyncio.ensure_future(call.request(*STOP, channel=3, timeout=2))
            await next_command(station)
            beat = b"XZYH" + struct.pack("<HI", 0x0473, 0) + bytes(6)
            data = beat + b"??" + ack(b"\1\0") + ack(bytes(4)) + ack(struct.pack("<i", -5))
            for part in (data[:9], data[9:-7], data[-7:]):
                await station.send_message(part, msg_type=DataMsgType.COMMAND)
            await first
            with pytest.raises(CommandRejectedError):
                await second
        finally:
            await call.close()
            await station.close()


async def test_the_device_refuses_a_1700_whose_body_names_another_channel() -> None:
    device = FakeLiveDevice(answer_stop=False)
    try:
        async with asyncio.timeout(5):
            call, _ = await data_call(device)
            body = b'{"commandType":1000,"data":{"mChannel":4}}'
            with pytest.raises(DeviceTimeoutError):
                await call.request(1700, body, channel=3, timeout=0.2, flag=10)
            await call.close()
    finally:
        await device.close()
    assert device.refused == ["1700 body channel, header 3"]


async def test_an_unsealing_station_gets_clear_commands_with_their_header_flag() -> None:
    device = FakeLiveDevice(sealed=False)
    try:
        async with asyncio.timeout(5):
            call, _ = await data_call(device, sealed=False)
            body = b'{"commandType":1000,"data":{"mChannel":3}}'
            await call.request(1700, body, channel=3, timeout=2, flag=17)
            await call.request(*STOP, channel=3, timeout=2)
            await call.close()
    finally:
        await device.close()
    assert device.refused == []
    assert device.commands == [(1700, 3, body), (1004, 3, STOP[1])]
    assert device.flags == [17, 0]


@pytest.mark.parametrize("sealed", [True, False])
async def test_the_device_refuses_the_other_sealing(sealed: bool) -> None:
    device = FakeLiveDevice(sealed=not sealed, answer_stop=False)
    try:
        async with asyncio.timeout(5):
            call, _ = await data_call(device, sealed=sealed)
            with pytest.raises(DeviceTimeoutError):
                await call.request(*STOP, channel=3, timeout=0.2)
            await call.close()
    finally:
        await device.close()
    assert device.refused == [f"a {'sealed' if sealed else 'clear'} command 1004"]


@pytest.mark.parametrize("flag", [0, 9, 252])
async def test_the_device_refuses_a_1700_open_without_a_stream_number(flag: int) -> None:
    device = FakeLiveDevice()
    try:
        async with asyncio.timeout(5):
            call, _ = await data_call(device)
            body = b'{"commandType":1000,"data":{"mChannel":3}}'
            with pytest.raises(DeviceTimeoutError):
                await call.request(1700, body, channel=3, timeout=0.2, flag=flag)
            with pytest.raises(DeviceTimeoutError):
                await call.request(1004, STOP[1], channel=3, timeout=0.2, flag=10)
            await call.close()
    finally:
        await device.close()
    assert device.refused == [
        f"command 1700 header byte 0x0e {flag}",
        "command 1004 header byte 0x0e 10",
    ]


async def test_a_task_that_turns_the_close_into_an_error_is_read_and_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The close cancels the reader and the relay and reads what they end with: an error
    in place of the cancel is logged at DEBUG, not raised, and nothing reaches the loop's
    exception handler."""
    caplog.set_level(logging.DEBUG, logger=data_call_mod.__name__)
    loop = asyncio.get_running_loop()
    seen: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _loop, ctx: seen.append(ctx))
    device = FakeLiveDevice()
    try:
        async with asyncio.timeout(5):
            call, _ = await data_call(device, log_name="station")
            call.relay.cancel()
            call.relay = loop.create_task(converts_its_cancel())
            await asyncio.sleep(0)
            await call.close()
        gc.collect()
    finally:
        loop.set_exception_handler(None)
        await device.close()
    assert seen == []
    assert [
        r.getMessage() for r in caplog.records if r.getMessage().startswith("station: an RTC")
    ] == ["station: an RTC data call task failed: ValueError('cancel turned into an error')"]


@pytest.mark.parametrize("code", [1, 5, 2**31 - 1])
async def test_a_positive_result_is_success(code: int, caplog: pytest.LogCaptureFixture) -> None:
    """Its code is logged at INFO once per command type of the call; a code 0 is not."""
    caplog.set_level(logging.INFO, data_call_mod.__name__)
    device = FakeLiveDevice(open_code=code)
    try:
        async with asyncio.timeout(5):
            call, _ = await data_call(device, log_name="station")
            body = b'{"commandType":1000,"data":{"mChannel":3}}'
            for _ in range(2):
                await call.request(1700, body, channel=3, timeout=2, flag=10)
            await call.request(*STOP, channel=3, timeout=2)
            await call.close()
    finally:
        await device.close()
    lines = [r.getMessage() for r in caplog.records if "acknowledged with" in r.getMessage()]
    assert lines == [f"station: command 1700 acknowledged with {code} on the RTC data call"]


async def test_a_command_that_comes_back_as_it_was_sent_is_no_success() -> None:
    """Its tag read as a code is mostly not 0 and often positive: no station acted on it."""
    signaling = StubSignaling(offer())
    client, end = pair()
    async with asyncio.timeout(5):
        station = station_end(end)
        call = await open_call(signaling, client)
        try:
            positive = False
            while not positive:  # a random tag: about every second one
                task = asyncio.ensure_future(call.request(*STOP, channel=3, timeout=2))
                sent = (await next_command(station)).payload
                positive = struct.unpack_from("<i", sent, 16)[0] > 0
                await station.send_message(sent, msg_type=DataMsgType.COMMAND)
                with pytest.raises(CommandRejectedError):
                    await task
        finally:
            await call.close()
            await station.close()


async def test_a_negative_result_refuses() -> None:
    code = -106
    device = FakeLiveDevice(open_code=code)
    try:
        async with asyncio.timeout(5):
            call, _ = await data_call(device)
            body = b'{"commandType":1000,"data":{"mChannel":3}}'
            with pytest.raises(CommandRejectedError) as caught:
                await call.request(1700, body, channel=3, timeout=2, flag=10)
            await call.close()
    finally:
        await device.close()
    assert (caught.value.command, caught.value.code) == (1700, code)


async def test_no_answer_times_out_and_close_fails_a_waiting_request() -> None:
    device = FakeLiveDevice(answer_stop=False)
    try:
        async with asyncio.timeout(5):
            call, _ = await data_call(device)
            with pytest.raises(DeviceTimeoutError):
                await call.request(*STOP, channel=3, timeout=0.2)
            waiting = asyncio.ensure_future(call.request(*STOP, channel=3, timeout=5))
            await asyncio.sleep(0.05)
            await call.close()
            with pytest.raises(CommunicationError, match="data call"):
                await waiting
            with pytest.raises(CommunicationError, match="not up"):
                await call.request(*STOP, channel=3, timeout=1)
    finally:
        await device.close()


async def test_a_station_hang_up_ends_the_call() -> None:
    device = FakeLiveDevice()
    try:
        async with asyncio.timeout(5):
            call, signaling = await data_call(device)
            assert call.usable
            assert signaling.call_obj is not None
            signaling.call_obj.push(event(CallEventKind.HANGUP, {}))
            signaling.call_obj.end()
            await asyncio.wait({call.relay})
            assert not usable(call)
            with pytest.raises(CommunicationError):
                await call.request(*STOP, channel=3, timeout=1)
            await call.close()
    finally:
        await device.close()


async def test_a_lost_data_channel_fails_the_request_waiting_on_it() -> None:
    device = FakeLiveDevice(answer_stop=False)
    try:
        async with asyncio.timeout(5):
            call, _ = await data_call(device)
            waiting = asyncio.ensure_future(call.request(*STOP, channel=3, timeout=5))
            await asyncio.sleep(0.05)
            await call.channel.close()
            with pytest.raises(CommunicationError):
                await waiting
            assert not call.usable
            await call.close()
    finally:
        await device.close()


async def test_a_refused_call_raises_and_closes_ice() -> None:
    signaling = StubSignaling(event(CallEventKind.REFUSED, {}, code=480))
    client, _end = pair()
    with pytest.raises(CallRefusedError):
        await open_call(signaling, client)
    assert client.closed


async def test_ice_that_does_not_connect_times_out_and_hangs_up() -> None:
    signaling = StubSignaling(offer())
    client, _end = pair(connects=False)
    with pytest.raises(DeviceTimeoutError, match="data channel's ICE"):
        await open_call(signaling, client, ice_timeout=0.1)
    assert signaling.hangups == 1
    assert client.closed


async def test_a_cancel_while_connecting_hangs_up() -> None:
    signaling = StubSignaling(offer())
    client, _end = pair(connects=False)
    task = asyncio.ensure_future(open_call(signaling, client))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert signaling.hangups == 1
    assert client.closed


async def test_the_data_call_sends_heartbeats_until_it_closes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(session_mod, "HEARTBEAT_INTERVAL", 0.02, raising=False)
    device = FakeLiveDevice()
    before = _pending_tasks()
    try:
        async with asyncio.timeout(5):
            call, _ = await data_call(device)
            while device.heartbeats < 3:
                await asyncio.sleep(0.01)
            await call.request(*STOP, channel=3, timeout=2)
            await call.close()
        seen = device.heartbeats
        await asyncio.sleep(0.1)
        assert device.heartbeats <= seen + 1  # one was still on its way
    finally:
        await device.close()
    assert device.commands == [(1004, 3, STOP[1])]
    assert device.refused == []
    assert _pending_tasks() <= before


@pytest.mark.parametrize("body", [b"", bytes(8)], ids=["returned", "answered"])
async def test_an_answer_to_a_heartbeat_is_dropped_silently(
    body: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.rtc.data_call")
    signaling = StubSignaling(offer())
    client, end = pair()
    async with asyncio.timeout(5):
        station = station_end(end)
        call = await open_call(signaling, client)
        try:
            request = asyncio.ensure_future(call.request(*STOP, channel=3, timeout=2))
            await next_command(station)
            answer = encode_frame(FrameType.DEV_STATUS, body, bytes(6))
            await station.send_message(answer, msg_type=DataMsgType.COMMAND)
            await station.send_message(encode_frame(1004, b"", bytes(6)))
            await request
        finally:
            await call.close()
            await station.close()
    assert [r.getMessage() for r in caplog.records if "without a request" in r.getMessage()] == []
