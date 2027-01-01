"""``rtc/media_call.py``: the live call's CALL, answer, ICE and stream, against a stub client."""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import importlib.util
import itertools
import logging
from collections.abc import Mapping
from typing import Any, cast

import pytest

from eufy_home_security._logging import LogThrottle
from eufy_home_security.exceptions import (
    CallRefusedError,
    CommunicationError,
    DeviceTimeoutError,
    ProtocolError,
)
from eufy_home_security.p2p.media import VideoCodec
from eufy_home_security.rtc import ice as ice_mod
from eufy_home_security.rtc import media_call as media_call_mod
from eufy_home_security.rtc import session as session_mod
from eufy_home_security.rtc.client import Call, CallEvent
from eufy_home_security.rtc.codec import CallKind, Header, MessageType
from eufy_home_security.rtc.failover import CallFailover
from eufy_home_security.rtc.ice import IceTransport, candidate_type, require_aioice
from eufy_home_security.rtc.media_call import (
    MEDIA_CANDIDATE_RESENDS,
    MediaCall,
    MediaCandidates,
    media_candidate_delay,
    open_media_call,
)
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

from .turn_stand_in import TurnStandIn

CHANNEL = 3
"""The camera's channel of the calls placed here."""
KEY, IV = MEDIA_KEY.decode(), MEDIA_IV.decode()
"""The client's own key and IV on the calls placed here, which the device seals under."""
#: An answer that repeats the client's key and IV.
DEVICE = SdpInfo(
    audio_ssrc=1,
    video_ssrc=2,
    ice_ufrag="devu",
    ice_pwd="devicepassword012345678",
    content_key=KEY,
    content_iv=IV,
)


def event(kind: CallEventKind, payload: Mapping[str, Any], code: int = 200) -> CallEvent:
    return CallEvent(
        kind, Header(message_type=MessageType.CALL, packet_id=1, serial="", code=code), payload
    )


class StubSignaling:
    """Answers the CALL from a script; records INFO and HANGUP."""

    def __init__(self, *events: CallEvent, turn: Mapping[str, Any] | None = None) -> None:
        self.events = events
        self.turn = turn
        self.placed: list[tuple[CallKind, int, SdpInfo | None]] = []
        self.infos: list[Mapping[str, Any]] = []
        self.connected: list[Call] = []
        self.hangups = 0
        self.call_obj: Call | None = None

    async def call(
        self, kind: CallKind, *, channel: int = 0, sdp_info: SdpInfo | None = None
    ) -> Call:
        self.placed.append((kind, channel, sdp_info))
        call = Call(kind=kind, channel=channel, uuid="FF006x", sub_id=1, request_id=1, private=True)
        call.turn = self.turn
        for e in self.events:
            call.push(e)
            call.answers.append((e.header.code, 0))
            call.answered.set()
        self.call_obj = call
        return call

    def send_info(self, call: Call, payload: Mapping[str, Any]) -> int:
        self.infos.append(payload)
        return len(self.infos)

    def report_connected(self, call: Call) -> None:
        self.connected.append(call)

    def hangup(self, call: Call) -> None:
        call.end()
        self.hangups += 1

    discovered: tuple[str, ...] = ()

    @property
    def server(self) -> str:
        return "127.0.0.1"

    async def discover(self) -> str:
        raise AssertionError("one server: no DISCOVER")

    async def switch_server(self, address: str) -> None:
        raise AssertionError("one server: no switch")


def offer(info: SdpInfo = DEVICE, **extra: Any) -> CallEvent:
    """The device's 200 with ``info`` as its ``sdp_info`` and the ``extra`` fields."""
    return event(
        CallEventKind.OFFER, {"sdp_info": base64.b64encode(info.encode()).decode(), **extra}
    )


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
        CallFailover("127.0.0.1", log_name=kwargs.pop("log_name", "station")),
        channel=CHANNEL,
        ice=ice,
        content_key=kwargs.pop("content_key", KEY),
        content_iv=kwargs.pop("content_iv", IV),
        encrypted=kwargs.pop("encrypted", True),
        **kwargs,
    )


@pytest.mark.parametrize(
    ("repeats", "extra", "line"),
    [
        (
            True,
            {},
            "crypto_key absent, crypto_iv absent, sdp_info key repeated, sdp_info iv repeated",
        ),
        (
            False,
            {"crypto_key": MEDIA_KEY.decode()[::-1]},
            "crypto_key differs, crypto_iv absent, sdp_info key differs, sdp_info iv differs",
        ),
    ],
)
async def test_the_log_says_how_a_live_answer_carried_the_key(
    repeats: bool, extra: dict[str, Any], line: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Labels only: no key or IV of either side is logged."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.rtc")
    answered = DEVICE if repeats else OTHER_SDP
    client, _device = pair()
    call = await open_call(StubSignaling(offer(answered, **extra)), client)
    await call.close()
    assert f"station: RTC answer: {line} (live call)" in caplog.messages
    for secret in (KEY, IV, OTHER_SDP.content_key, OTHER_SDP.content_iv, *extra.values()):
        assert secret not in caplog.text


async def test_a_live_call_streams_and_its_stop_hangs_up() -> None:
    signaling = StubSignaling(offer())
    client, device = pair()
    stops: list[str] = []

    async def stop() -> None:
        stops.append("stop")

    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        kind, channel, info = signaling.placed[0]
        assert (kind, channel, call.channel) == (CallKind.PRIV_MEDIA, 0, CHANNEL)
        assert info is not None
        assert (info.content_key, info.content_iv, info.data_channel) == (KEY, IV, True)
        assert client.credentials == (info.ice_ufrag, info.ice_pwd)
        assert signaling.infos == [{"candidate": line} for line in client.lines]
        live = call.stream(trailer_channel=CHANNEL, stop=stop)
        tx = FakeRtcMediaSender(VideoCodec.HEVC, trailer_channel=CHANNEL)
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


@pytest.mark.parametrize("asked", [True, False])
async def test_the_frames_trailers_go_by_the_clients_own_request(asked: bool) -> None:
    """The client's own ``sdp_info`` decides; the answer's flag, set to the opposite here, is
    not read."""
    signaling = StubSignaling(offer(dataclasses.replace(DEVICE, frame_trailer=not asked)))
    client, device = pair()
    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        assert call.offer.frame_trailer
        call.offer = dataclasses.replace(call.offer, frame_trailer=asked)
        live = call.stream(trailer_channel=CHANNEL)
        tx = FakeRtcMediaSender(VideoCodec.HEVC, trailer_channel=CHANNEL if asked else None)
        nals = keyframe(VideoCodec.HEVC)
        for datagram in tx.access_unit(nals, 0):
            await device.send(datagram)
        frame = await anext(live)
        await live.aclose()
    assert frame.data == annex_b(nals)


async def test_the_live_view_logs_its_end_under_the_stations_log_name_and_channel(
    caplog: pytest.LogCaptureFixture,
) -> None:
    signaling = StubSignaling(offer())
    client, _device = pair()
    with caplog.at_level(logging.INFO, logger="eufy_home_security.rtc.live_stream"):
        async with asyncio.timeout(5):
            call = await open_call(signaling, client, log_name="T8030***0001")
            await call.stream(trailer_channel=CHANNEL).aclose()
    (line,) = [r.getMessage() for r in caplog.records if "RTC live call" in r.getMessage()]
    assert line.startswith("T8030***0001: RTC live call on channel 3 ended: ")


async def test_a_clear_call_needs_no_key() -> None:
    signaling = StubSignaling(offer())
    client, device = pair()
    async with asyncio.timeout(5):
        call = await open_call(signaling, client, encrypted=False)
        assert call.cipher is None
        live = call.stream(trailer_channel=CHANNEL)
        tx = FakeRtcMediaSender(VideoCodec.H264, key=None, trailer_channel=CHANNEL)
        nals = keyframe(VideoCodec.H264)
        for datagram in tx.access_unit(nals, 0):
            await device.send(datagram)
        assert (await anext(live)).data == annex_b(nals)
        await live.aclose()
    assert signaling.hangups == 1


#: An answer whose ``sdp_info`` key and IV are neither the client's nor the ones in use.
OTHER_SDP = SdpInfo(
    audio_ssrc=1,
    video_ssrc=2,
    ice_ufrag=DEVICE.ice_ufrag,
    ice_pwd=DEVICE.ice_pwd,
    content_key="s" * 16,
    content_iv="t" * 12,
)


@pytest.mark.parametrize(
    ("own", "info", "extra"),
    [
        ((KEY, IV), OTHER_SDP, {}),
        ((KEY, IV), dataclasses.replace(OTHER_SDP, content_key="short", content_iv="iv"), {}),
        ((KEY, IV), OTHER_SDP, {"crypto_key": "", "crypto_iv": ""}),
        (("C" * 16, "V" * 12), OTHER_SDP, {"crypto_key": KEY, "crypto_iv": IV}),
        (("C" * 16, IV), OTHER_SDP, {"crypto_key": KEY}),
        ((KEY, "V" * 12), OTHER_SDP, {"crypto_iv": IV}),
    ],
    ids=["own", "own-over-a-short-one", "empty", "both", "key-only", "iv-only"],
)
async def test_the_frames_open_under_the_clients_own_key_or_the_answers_crypto_key(
    own: tuple[str, str], info: SdpInfo, extra: dict[str, Any]
) -> None:
    """The in-frame cipher takes the key and IV of the client's CALL, a non-empty
    ``crypto_key`` / ``crypto_iv`` of the answer over them, each on its own; the answer's
    ``sdp_info`` key and IV are not used, nor checked."""
    signaling = StubSignaling(offer(info, **extra))
    client, device = pair()
    async with asyncio.timeout(5):
        call = await open_call(signaling, client, content_key=own[0], content_iv=own[1])
        live = call.stream(trailer_channel=CHANNEL)
        nals = keyframe(VideoCodec.HEVC)
        for datagram in FakeRtcMediaSender(VideoCodec.HEVC, trailer_channel=CHANNEL).access_unit(
            nals, 0
        ):
            await device.send(datagram)
        frame = await anext(live)
        await live.aclose()
    assert frame.data == annex_b(nals)


async def test_an_ice_connection_without_the_hold_sends_each_candidate_once_at_once() -> None:
    signaling = StubSignaling(offer())
    client, _device = pair()
    client.lines = ["candidate:host", "candidate:relay"]
    call = await open_call(signaling, client)
    await call.close()
    assert signaling.infos == [{"candidate": line} for line in client.lines]


def response(counter: int, code: int = 200, repeats: Mapping[str, Any] | None = None) -> CallEvent:
    """The station's answer to the client's INFO of packet ``counter``; a HomeBase 3's
    carries nothing, another may repeat the INFO."""
    bare = event(CallEventKind.INFO, repeats or {}, code)
    header = dataclasses.replace(bare.header, is_response=True, counter=counter)
    return dataclasses.replace(bare, header=header)


def test_a_live_calls_candidate_goes_out_again_after_500_ms_then_50_ms_later_each_time() -> None:
    assert [media_candidate_delay(n) for n in (1, 2, 3, 11)] == [0.5, 0.55, 0.6, 1.0]
    sent_at = list(itertools.accumulate(media_candidate_delay(n) for n in range(1, 20)))
    assert sent_at[MEDIA_CANDIDATE_RESENDS - 1] < 18 <= sent_at[MEDIA_CANDIDATE_RESENDS]


async def test_an_unanswered_candidate_is_given_up_after_its_re_sends(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(media_call_mod, "media_candidate_delay", lambda count: 0.001)
    signaling = StubSignaling(offer())
    client, _device = pair()
    client.lines = ["candidate:a"]
    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        await asyncio.sleep(0.2)
        assert signaling.infos == [{"candidate": "candidate:a"}] * (1 + MEDIA_CANDIDATE_RESENDS)
        await call.close()


async def test_each_candidate_is_sent_again_until_the_stations_200(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 200 to no INFO of the client, or another code, acknowledges nothing; one to any
    copy acknowledges its candidate."""
    waits: list[int] = []

    def delay(count: int) -> float:
        waits.append(count)
        return 0.05

    monkeypatch.setattr(media_call_mod, "media_candidate_delay", delay)
    signaling = StubSignaling(offer())
    client, _device = pair()
    client.lines = ["candidate:a", "candidate:b"]
    a, b = ({"candidate": line} for line in client.lines)
    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        own = signaling.call_obj
        assert own is not None
        while len(signaling.infos) < 6:
            await asyncio.sleep(0.01)
        assert signaling.infos[:6] == [a, b] * 3
        own.push(response(3))  # the second copy of a
        own.push(response(200))
        own.push(response(2, code=404))
        await asyncio.sleep(0.02)
        sent = len(signaling.infos)
        while len(signaling.infos) < sent + 2:
            await asyncio.sleep(0.01)
        assert signaling.infos[sent : sent + 2] == [b, b]
        own.push(response(2))
        await asyncio.sleep(0.02)
        sent = len(signaling.infos)
        await asyncio.sleep(0.2)
        assert len(signaling.infos) == sent
        assert waits[:6] == [1, 1, 2, 2, 3, 3]  # each candidate counts its own
        assert not client.closed
        await call.close()
    assert client.remote_candidates == []


async def test_a_hang_up_on_a_quiet_call_closes_the_connection() -> None:
    signaling = StubSignaling(offer())
    client, _device = pair()
    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        own = signaling.call_obj
        assert own is not None
        await asyncio.sleep(0.01)  # the exchange waits for an event
        own.push(event(CallEventKind.HANGUP, {}))
        own.end()
        while not client.closed:
            await asyncio.sleep(0.01)
        await call.close()


async def test_a_candidate_offered_late_waits_the_live_calls_first_time() -> None:
    """The relay candidate, held back until no direct path answers."""
    exchange, own = MediaCandidates(), Call(CallKind.PRIV_MEDIA, 0, "", 1, 1, True)
    signaling = StubSignaling()
    client, _device = pair()
    relay = asyncio.create_task(exchange.relay(signaling, own, client, "station"))
    await asyncio.sleep(0)
    began = asyncio.get_running_loop().time()
    exchange.offer(signaling, own, ["candidate:relay"])
    assert exchange._wait is not None
    due = exchange._wait.when()
    own.end()
    await relay
    assert due is not None
    assert 0.5 <= due - began < 0.6


async def test_a_hang_up_queued_behind_a_candidate_closes_the_connection() -> None:
    signaling = StubSignaling(offer())
    client, _device = pair()
    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        own = signaling.call_obj
        assert own is not None
        await asyncio.sleep(0)  # the exchange waits for an event
        own.push(event(CallEventKind.INFO, {"candidate": "candidate:x"}))
        own.push(event(CallEventKind.HANGUP, {}))
        own.end()
        while not client.closed:
            await asyncio.sleep(0.01)
        await call.close()


class StationSignaling(StubSignaling):
    """Hands every candidate the client sends to the station's ICE connection, unless it is
    not to know the client's hosts."""

    station: Any = None
    hosts = True

    def send_info(self, call: Call, payload: Mapping[str, Any]) -> int:
        counter = super().send_info(call, payload)
        call.push(response(counter))
        line = payload["candidate"]
        if self.hosts or candidate_type(line) != "host":
            candidate = require_aioice().Candidate.from_sdp(line.split(":", 1)[1])
            task = asyncio.ensure_future(self.station.add_remote_candidate(candidate))
            self.adds = [*getattr(self, "adds", []), task]
        return counter


@pytest.mark.skipif(importlib.util.find_spec("aioice") is None, reason="needs the rtc extra")
@pytest.mark.parametrize("direct", [True, False], ids=["direct", "direct-blocked"])
async def test_a_live_call_offers_the_relay_once_and_only_without_a_direct_path(
    monkeypatch: pytest.MonkeyPatch, direct: bool
) -> None:
    aioice = require_aioice()
    monkeypatch.setattr(aioice.ice, "get_host_addresses", lambda **_kw: ["127.0.0.1"])
    monkeypatch.setattr(ice_mod, "RELAY_HOLD", 0.1)
    turn = await TurnStandIn().start()
    station = aioice.Connection(ice_controlling=True, use_ipv6=False)
    if not direct:
        take_check = station.request_received
        station.request_received = lambda message, addr, protocol: (
            take_check(message, addr, protocol) if addr in turn.made else None
        )
    await station.gather_candidates()
    answer = dataclasses.replace(
        DEVICE, ice_ufrag=station.local_username, ice_pwd=station.local_password
    )
    theirs = [info({"candidate": f"candidate:{c.to_sdp()}"}) for c in station.local_candidates]
    signaling = StationSignaling(offer(answer), *theirs, turn=turn.record)
    signaling.station, signaling.hosts = station, direct
    client = IceTransport()
    opening = asyncio.create_task(open_call(signaling, cast("Any", client)))
    try:
        async with asyncio.timeout(5):
            while not signaling.infos:
                await asyncio.sleep(0.01)
            offered = signaling.placed[0][2]
            assert offered is not None
            station.remote_username = offered.ice_ufrag
            station.remote_password = offered.ice_pwd
            await station.connect()
            call = await opening
            selected = client.selected_pair()
            await asyncio.sleep(0.15)
            await call.close()
    finally:
        await client.close()
        await station.close()
        assert turn.open == 0
        turn.close()
    kinds = ["host"] if direct else ["host", "relay"]
    assert [candidate_type(i["candidate"]) for i in signaling.infos] == kinds
    assert selected is not None
    assert selected[0] == kinds[-1]


class SlowIce(DeviceIce):
    """Connects once the loop has run the call's relay over the INFOs queued so far."""

    async def connect(self, *, remote_ufrag: str, remote_pwd: str) -> None:
        for _ in range(5):
            await asyncio.sleep(0)
        await super().connect(remote_ufrag=remote_ufrag, remote_pwd=remote_pwd)


def slow_pair() -> tuple[SlowIce, PipeIce]:
    client, device = SlowIce(), PipeIce()
    client.peer, device.peer = device, client
    return client, device


def info(payload: Mapping[str, Any]) -> CallEvent:
    return event(CallEventKind.INFO, payload)


OTHER_KEY, OTHER_IV = OTHER_SDP.content_key, OTHER_SDP.content_iv


@pytest.mark.parametrize(
    "infos",
    [
        [{"sdp": "v=0", "crypto_key": OTHER_KEY, "crypto_iv": OTHER_IV}],
        [{"sdp": "v=0", "crypto_key": OTHER_KEY}],
        [{"sdp": "v=0", "crypto_iv": OTHER_IV}],
        [{"sdp": "v=0", "crypto_key": "short"}],
        [{"sdp": "", "crypto_key": OTHER_KEY}, {"sdp": "v=0", "crypto_key": OTHER_KEY}],
    ],
    ids=["key-and-iv", "key-only", "iv-only", "short-key", "empty-sdp-first"],
)
async def test_a_device_info_never_changes_the_calls_key(infos: list[dict[str, Any]]) -> None:
    """A device INFO's ``crypto_key`` / ``crypto_iv`` before the call connects leave the
    call's key and IV in place (the call takes them with the answer, as the eufy app does):
    the frames open under the client's own."""
    signaling = StubSignaling(offer(DEVICE), *(info(p) for p in infos))
    client, device = slow_pair()
    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        live = call.stream(trailer_channel=CHANNEL)
        nals = keyframe(VideoCodec.HEVC)
        for datagram in FakeRtcMediaSender(VideoCodec.HEVC, trailer_channel=CHANNEL).access_unit(
            nals, 0
        ):
            await device.send(datagram)
        frame = await anext(live)
        await live.aclose()
    assert (call.answer.call_key, call.answer.call_iv) == (KEY, IV)
    assert frame.data == annex_b(nals)


@pytest.mark.parametrize("field", ["crypto_key", "crypto_iv"])
async def test_an_answer_whose_crypto_key_is_no_utf_8_text_fails_the_live_call(
    field: str,
) -> None:
    """An answer whose ``crypto_key`` / ``crypto_iv`` does not encode as UTF-8 fails the
    live call with ``ProtocolError`` before ICE gathers: hung up, ICE closed, no task left."""
    signaling = StubSignaling(offer(DEVICE, **{field: "\ud800" + "k" * 16}))
    client, _device = pair()
    before = {t for t in asyncio.all_tasks() if not t.done()}
    with pytest.raises(ProtocolError, match=f"{field} is no UTF-8 text"):
        await open_call(signaling, client)
    assert signaling.hangups == 1
    assert client.closed
    assert signaling.infos == []  # no candidate sent
    assert {t for t in asyncio.all_tasks() if not t.done()} <= before


async def test_a_device_info_with_answer_fields_is_logged_once_per_station(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A device INFO on a live call that carries ``sdp`` / ``crypto_key`` / ``crypto_iv`` is
    logged at DEBUG with the field names (no values), once per 5 minutes per station."""
    monkeypatch.setattr(session_mod, "_INFO_THROTTLE", LogThrottle())
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.rtc.session")
    for name in ("north", "south", "north"):
        signaling = StubSignaling(
            offer(DEVICE),
            info({"sdp": "v=0", "crypto_key": OTHER_KEY}),
            info({"sdp": "v=1", "crypto_iv": OTHER_IV}),
        )
        client, _device = slow_pair()
        async with asyncio.timeout(5):
            call = await open_call(signaling, client, encrypted=False, log_name=name)
            await call.close()
    lines = [r.getMessage() for r in caplog.records if "device INFO" in r.getMessage()]
    assert lines == [
        f"{name}: RTC device INFO on the live call carried crypto_key, sdp (the call keeps its key)"
        for name in ("north", "south")
    ]


async def test_a_live_call_logs_only_the_info_fields_it_has_not_logged(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Past the throttle, a live call logs a device INFO only when it carries an answer
    field not yet seen on that call."""
    monkeypatch.setattr(session_mod, "_INFO_THROTTLE", LogThrottle(interval=0))
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.rtc.session")
    signaling = StubSignaling(
        offer(DEVICE),
        info({"sdp": "v=0", "crypto_key": OTHER_KEY}),
        info({"sdp": "v=1", "crypto_key": OTHER_KEY}),
        info({"sdp": "v=2", "crypto_iv": OTHER_IV}),
    )
    client, _device = slow_pair()
    async with asyncio.timeout(5):
        call = await open_call(signaling, client, encrypted=False)
        await call.close()
    lines = [r.getMessage() for r in caplog.records if "device INFO" in r.getMessage()]
    assert [line.split(" carried ")[1] for line in lines] == [
        "crypto_key, sdp (the call keeps its key)",
        "crypto_iv, sdp (the call keeps its key)",
    ]


@pytest.mark.parametrize(
    ("extra", "iv"),
    [
        ({"crypto_key": KEY + "tail"}, MEDIA_IV),
        ({"crypto_iv": IV + "tail0123"}, MEDIA_IV + b"tail0123"),
        ({"crypto_iv": "v" * 8}, b"v" * 8),
    ],
    ids=["long-key", "long-iv", "8-byte-iv"],
)
async def test_the_frames_open_under_a_longer_key_and_an_iv_of_another_length(
    extra: dict[str, Any], iv: bytes
) -> None:
    """As the eufy app keys the in-frame cipher: a longer call key's first 16 bytes, the
    whole call IV (8 to 63 bytes)."""
    signaling = StubSignaling(offer(DEVICE, **extra))
    client, device = pair()
    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        live = call.stream(trailer_channel=CHANNEL)
        nals = keyframe(VideoCodec.HEVC)
        for datagram in FakeRtcMediaSender(
            VideoCodec.HEVC, iv=iv, trailer_channel=CHANNEL
        ).access_unit(nals, 0):
            await device.send(datagram)
        frame = await anext(live)
        await live.aclose()
    assert frame.data == annex_b(nals)


@pytest.mark.parametrize(
    "extra",
    [{"crypto_key": "k" * 15}, {"crypto_iv": "v" * 7}],
    ids=["key-15", "iv-7"],
)
async def test_a_key_under_16_or_an_iv_under_8_bytes_fails_the_call_before_ice(
    extra: dict[str, Any],
) -> None:
    """A call key or IV the in-frame cipher cannot take fails the call before ICE gathers;
    the client's own fitting key is not used instead."""
    signaling = StubSignaling(offer(DEVICE, **extra))
    client, _device = pair()
    with pytest.raises(ProtocolError, match="media key"):
        await open_call(signaling, client)
    assert client.credentials is None  # ICE never gathered
    assert signaling.infos == []
    assert signaling.hangups == 1
    assert client.closed


async def test_device_candidates_reach_ice_and_a_hang_up_ends_the_stream() -> None:
    signaling = StubSignaling(offer())
    client, _device = pair()
    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        live = call.stream(trailer_channel=CHANNEL)
        assert signaling.call_obj is not None
        for n in range(MAX_DEVICE_CANDIDATES + 2):
            line = f"a=candidate:{n} 1 udp 1 10.0.0.9 {n + 1} typ host"
            signaling.call_obj.push(event(CallEventKind.INFO, {"candidate": line}))
        signaling.call_obj.push(event(CallEventKind.INFO, {"other": 1}))
        signaling.call_obj.push(event(CallEventKind.HANGUP, {}))
        signaling.call_obj.end()
        with pytest.raises(CommunicationError, match="RTC media connection"):
            await anext(live)
    assert len(client.remote_candidates) == MAX_DEVICE_CANDIDATES
    assert client.remote_candidates[0] == "a=candidate:0 1 udp 1 10.0.0.9 1 typ host"


async def test_a_stream_goes_on_when_its_signaling_ends_the_call_locally() -> None:
    """Another open replaced the signaling client: the media does not need it."""
    signaling = StubSignaling(offer())
    client, _device = pair()
    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        assert signaling.call_obj is not None
        signaling.call_obj.end()
        await asyncio.wait({call.relay})
        assert not client.closed
        await call.close()
    assert client.closed


async def test_the_stations_200_that_repeats_a_candidate_never_reaches_ice() -> None:
    """The client's own candidate as a remote one would connect it to itself."""
    signaling = StubSignaling(offer())
    client, _device = pair()
    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        assert signaling.call_obj is not None
        for counter, sent in enumerate(signaling.infos, 1):
            signaling.call_obj.push(response(counter, repeats=sent))
        line = "a=candidate:1 1 udp 1 10.0.0.9 1 typ host"
        signaling.call_obj.push(event(CallEventKind.INFO, {"candidate": line}))
        while not client.remote_candidates or not signaling.call_obj.events.empty():
            await asyncio.sleep(0)
        await call.close()
    assert signaling.infos
    assert client.remote_candidates == [line]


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


async def test_a_gather_that_fails_in_the_system_hangs_up_and_closes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    signaling = StubSignaling(offer())
    client, _device = pair()

    async def failing(**_kw: Any) -> list[str]:
        raise OSError("no interfaces")

    monkeypatch.setattr(client, "gather", failing)
    with pytest.raises(OSError, match="no interfaces"):
        await open_call(signaling, client)
    assert signaling.hangups == 1
    assert client.closed


@pytest.mark.parametrize("error", [RuntimeError, ValueError, AttributeError])
@pytest.mark.parametrize("step", ["gather", "connect"])
async def test_any_error_before_the_call_is_up_leaves_nothing_of_it(
    monkeypatch: pytest.MonkeyPatch, step: str, error: type[Exception]
) -> None:
    signaling = StubSignaling(offer())
    client, _device = pair()
    failed: list[bool] = []

    async def failing(**_kw: Any) -> list[str]:
        raise error("from the ICE stack")

    monkeypatch.setattr(client, step, failing)
    before = asyncio.all_tasks()
    with pytest.raises(error, match="from the ICE stack"):
        await open_call(signaling, client, on_failed=lambda: failed.append(True))
    assert (signaling.hangups, client.closed, failed) == (1, True, [True])
    assert asyncio.all_tasks() == before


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


async def test_a_480_after_the_answer_closes_the_media() -> None:
    signaling = StubSignaling(offer())
    client, _device = pair()
    async with asyncio.timeout(5):
        call = await open_call(signaling, client)
        assert signaling.call_obj is not None
        signaling.call_obj.push(event(CallEventKind.REFUSED, {}, 480))
        signaling.call_obj.end()
        await asyncio.wait({call.relay})
        assert client.closed
        await call.close()


async def test_a_live_call_reports_its_connect_once_ice_is_up() -> None:
    signaling = StubSignaling(offer())
    client, _device = pair()
    call = await open_call(signaling, client)
    assert signaling.connected == [call.call]
    await call.close()


async def test_a_live_call_whose_ice_fails_reports_no_connect() -> None:
    signaling = StubSignaling(offer())
    client, _device = pair()

    async def failing(**_kwargs: Any) -> None:
        raise OSError("no route")

    client.connect = failing  # type: ignore[method-assign]
    with pytest.raises(OSError, match="no route"):
        await open_call(signaling, client)
    assert signaling.connected == []
    assert signaling.hangups == 1
