"""``rtc/media_call.py``: the live call's CALL, answer, ICE and stream, against a stub client."""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Mapping
from typing import Any

import pytest

from eufy_home_security.exceptions import (
    CallRefusedError,
    CommunicationError,
    DeviceTimeoutError,
    ProtocolError,
)
from eufy_home_security.p2p.media import VideoCodec
from eufy_home_security.rtc.client import Call, CallEvent
from eufy_home_security.rtc.codec import CallKind, Header, MessageType
from eufy_home_security.rtc.config import QuickLogin
from eufy_home_security.rtc.failover import CallFailover
from eufy_home_security.rtc.media_call import MediaCall, open_media_call
from eufy_home_security.rtc.sdp import SdpInfo
from eufy_home_security.rtc.session import MAX_DEVICE_CANDIDATES
from eufy_home_security.rtc.signaling import CallEventKind
from eufy_home_security.testing.rtc import PipeIce
from eufy_home_security.testing.rtc_media import (
    MEDIA_IV,
    MEDIA_KEY,
    FakeRtcMediaSender,
    annex_b,
    keyframe,
)

DEVICE = SdpInfo(
    audio_ssrc=1,
    video_ssrc=2,
    ice_ufrag="devu",
    ice_pwd="devicepassword012345678",
    content_key=MEDIA_KEY.decode(),
    content_iv=MEDIA_IV.decode(),
)


def event(kind: CallEventKind, payload: Mapping[str, Any], code: int = 200) -> CallEvent:
    return CallEvent(
        kind, Header(message_type=MessageType.CALL, packet_id=1, serial="", code=code), payload
    )


class StubSignaling:
    """Answers the CALL from a script; records INFO and HANGUP."""

    def __init__(self, *events: CallEvent) -> None:
        self.events = events
        self.placed: list[tuple[CallKind, int, SdpInfo | None]] = []
        self.infos: list[Mapping[str, Any]] = []
        self.hangups = 0
        self.call_obj: Call | None = None

    async def call(
        self, kind: CallKind, *, channel: int = 0, sdp_info: SdpInfo | None = None
    ) -> Call:
        self.placed.append((kind, channel, sdp_info))
        call = Call(kind=kind, channel=channel, uuid="FF006x", sub_id=1, request_id=1, private=True)
        for e in self.events:
            call.push(e)
            call.codes.append(e.header.code)
            call.answered.set()
        self.call_obj = call
        return call

    def send_info(self, call: Call, payload: Mapping[str, Any]) -> None:
        self.infos.append(payload)

    def hangup(self, call: Call) -> None:
        call.ended = True
        self.hangups += 1

    discovered: tuple[str, ...] = ()

    @property
    def server(self) -> str:
        return "127.0.0.1"

    async def discover(self) -> str:
        raise AssertionError("one server: no DISCOVER")

    async def switch_server(self, address: str) -> QuickLogin:
        raise AssertionError("one server: no switch")


def offer(info: SdpInfo = DEVICE) -> CallEvent:
    return event(CallEventKind.OFFER, {"sdp_info": base64.b64encode(info.encode()).decode()})


class DeviceIce(PipeIce):
    """The client's end; ``connect`` succeeds when the credentials are the device's."""

    def __init__(self, *, connects: bool = True) -> None:
        super().__init__()
        self.connects = connects

    async def connect(self, *, remote_ufrag: str, remote_pwd: str) -> None:
        if not self.connects:
            await asyncio.Event().wait()
        assert (remote_ufrag, remote_pwd) == (DEVICE.ice_ufrag, DEVICE.ice_pwd)
        self.connected = True


def pair(*, connects: bool = True) -> tuple[DeviceIce, PipeIce]:
    client, device = DeviceIce(connects=connects), PipeIce()
    client.peer, device.peer = device, client
    return client, device


async def open_call(signaling: StubSignaling, ice: DeviceIce, **kwargs: Any) -> MediaCall:
    return await open_media_call(
        signaling,
        CallFailover("127.0.0.1", log_name="station"),
        channel=3,
        ice=ice,
        content_key="C" * 16,
        content_iv="V" * 12,
        encrypted=kwargs.pop("encrypted", True),
        **kwargs,
    )


async def test_a_live_call_streams_and_its_stop_hangs_up() -> None:
    signaling = StubSignaling(offer())
    client, device = pair()
    stops: list[str] = []

    async def stop() -> None:
        stops.append("stop")

    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        kind, channel, info = signaling.placed[0]
        assert (kind, channel) == (CallKind.PRIV_MEDIA, 3)
        assert info is not None
        assert (info.content_key, info.content_iv, info.data_channel) == ("C" * 16, "V" * 12, False)
        assert client.credentials == (info.ice_ufrag, info.ice_pwd)
        assert signaling.infos == [{"candidate": line} for line in client.lines]
        live = call.stream(stop=stop)
        tx = FakeRtcMediaSender(VideoCodec.HEVC)
        nals = keyframe(VideoCodec.HEVC)
        for datagram in tx.access_unit(nals, 0):
            await device.send(datagram)
        frame = await anext(live)
        assert stops == []
        await live.aclose()
    assert (frame.codec, frame.is_keyframe, frame.data) == (VideoCodec.HEVC, True, annex_b(nals))
    assert stops == ["stop"]
    assert signaling.hangups == 1
    assert client.closed


async def test_a_clear_call_needs_no_key() -> None:
    signaling = StubSignaling(offer())
    client, device = pair()
    async with asyncio.timeout(5):
        call = await open_call(signaling, client, encrypted=False)
        assert call.cipher is None
        live = call.stream()
        tx = FakeRtcMediaSender(VideoCodec.H264, key=None)
        nals = keyframe(VideoCodec.H264)
        for datagram in tx.access_unit(nals, 0):
            await device.send(datagram)
        assert (await anext(live)).data == annex_b(nals)
        await live.aclose()
    assert signaling.hangups == 1


async def test_device_candidates_reach_ice_and_a_hang_up_ends_the_stream() -> None:
    signaling = StubSignaling(offer())
    client, _device = pair()
    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        live = call.stream()
        assert signaling.call_obj is not None
        for n in range(MAX_DEVICE_CANDIDATES + 2):
            line = f"a=candidate:{n} 1 udp 1 10.0.0.9 {n + 1} typ host"
            signaling.call_obj.push(event(CallEventKind.INFO, {"candidate": line}))
        signaling.call_obj.push(event(CallEventKind.INFO, {"other": 1}))
        signaling.call_obj.ended = True
        signaling.call_obj.push(event(CallEventKind.HANGUP, {}))
        with pytest.raises(CommunicationError, match="RTC media connection"):
            await anext(live)
    assert len(client.remote_candidates) == MAX_DEVICE_CANDIDATES
    assert client.remote_candidates[0] == "a=candidate:0 1 udp 1 10.0.0.9 1 typ host"


async def test_a_refused_call_raises_and_hangs_up() -> None:
    signaling = StubSignaling(event(CallEventKind.REFUSED, {}, code=480))
    client, _device = pair()
    with pytest.raises(CallRefusedError):
        await open_call(signaling, client)
    assert signaling.hangups == 1
    assert client.closed


async def test_an_answer_without_sdp_info_is_a_protocol_error() -> None:
    signaling = StubSignaling(event(CallEventKind.OFFER, {"crypto_key": "x"}))
    client, _device = pair()
    with pytest.raises(ProtocolError, match="sdp_info"):
        await open_call(signaling, client)
    assert signaling.hangups == 1


async def test_a_media_key_of_another_size_is_a_protocol_error() -> None:
    bad = SdpInfo(
        audio_ssrc=1,
        video_ssrc=2,
        ice_ufrag="devu",
        ice_pwd="devicepassword012345678",
        content_key="short",
        content_iv="iv",
    )
    signaling = StubSignaling(offer(bad))
    client, _device = pair()
    with pytest.raises(ProtocolError, match="media key"):
        await open_call(signaling, client)
    assert signaling.hangups == 1
    assert client.closed


async def test_ice_that_does_not_connect_is_a_timeout() -> None:
    signaling = StubSignaling(offer())
    client, _device = pair(connects=False)
    with pytest.raises(DeviceTimeoutError, match="ICE"):
        await open_call(signaling, client, ice_timeout=0.05)
    assert signaling.hangups == 1
    assert client.closed


async def test_close_is_idempotent() -> None:
    signaling = StubSignaling(offer())
    client, _device = pair()
    call = await open_call(signaling, client)
    await call.close()
    await call.close()
    assert signaling.hangups == 1
    assert call.relay.done()


async def test_a_cancel_of_the_closer_during_close_reaches_it() -> None:
    signaling = StubSignaling(offer())
    client, _device = pair()
    call = await open_call(signaling, client)
    closer = asyncio.get_running_loop().create_task(call.close())
    await asyncio.sleep(0)  # the closer waits for the relay, whose cancel is pending
    closer.cancel()
    await asyncio.wait({closer})
    assert closer.cancelled()
    assert (signaling.hangups, client.closed, call.relay.cancelled()) == (1, True, True)


class HookedEvents(asyncio.Queue[CallEvent]):
    """A call's event queue that runs ``on_cancel`` when a read of it is cancelled."""

    on_cancel: Any = None

    async def get(self) -> CallEvent:
        try:
            return await super().get()
        except asyncio.CancelledError:
            if self.on_cancel is not None:
                asyncio.get_running_loop().call_soon(self.on_cancel)
            raise


class HookedSignaling(StubSignaling):
    def __init__(self, *events: CallEvent) -> None:
        super().__init__(*events)
        self.hooked = HookedEvents()

    async def call(
        self, kind: CallKind, *, channel: int = 0, sdp_info: SdpInfo | None = None
    ) -> Call:
        call = await super().call(kind, channel=channel, sdp_info=sdp_info)
        while not call.events.empty():
            self.hooked.put_nowait(call.events.get_nowait())
        call.events = self.hooked
        return call


async def test_a_cancel_while_a_failed_call_is_cleaned_up_reaches_the_caller() -> None:
    """ICE does not connect; the caller is cancelled while the relay ends: the cleanup
    finishes and the caller ends cancelled, not with the timeout."""
    signaling = HookedSignaling(offer())
    client, _device = pair(connects=False)
    opening = asyncio.get_running_loop().create_task(open_call(signaling, client, ice_timeout=0.05))
    signaling.hooked.on_cancel = opening.cancel
    await asyncio.wait({opening})
    assert opening.cancelled()
    assert (signaling.hangups, client.closed) == (1, True)
