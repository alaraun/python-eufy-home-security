"""Exercise the public speaker lease on a loopback station's live stream."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import AsyncIterator
from contextlib import aclosing, asynccontextmanager, suppress
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest

from eufy_home_security import Station, Talkback
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices import talkback as talkback_data
from eufy_home_security.devices.recipes import SubCommand
from eufy_home_security.devices.support import Support
from eufy_home_security.devices.talkback import P2P_HALF_FORMAT, StartForm, start_recipe
from eufy_home_security.exceptions import (
    CaptureStoppedError,
    CommandRejectedError,
    DeviceBusyError,
    DeviceTimeoutError,
    TalkbackBusyError,
    UnsupportedError,
)
from eufy_home_security.p2p import session as session_module
from eufy_home_security.p2p import talkback as talkback_module
from eufy_home_security.p2p import transport as transport_module
from eufy_home_security.p2p.broadcast import StreamBroadcast
from eufy_home_security.p2p.did import static_key
from eufy_home_security.p2p.media import LiveAudio, parse_audio_frame
from eufy_home_security.p2p.pppp import MsgType, decode_drw_ack, decode_packet
from eufy_home_security.p2p.session import StationSession
from eufy_home_security.p2p.session.media_stream import MediaStream
from eufy_home_security.p2p.talkback import TalkbackSpeaker
from eufy_home_security.p2p.xzyh import FrameType
from eufy_home_security.testing import SYNTHETIC, FakeStation
from eufy_home_security.testing import station as testing_station
from tests.p2p.test_session import Provider, RsaProvider, wait_until


class _TalkbackStation(FakeStation):
    def __init__(self) -> None:
        super().__init__()
        self.audio_chunks: list[int] = []
        self.command_times: list[float] = []
        self.start_seen = asyncio.Event()
        self.send_wrong_channel_first = False
        self.drop_audio_acks = False

    def _send(self, packet: bytes) -> None:
        kind, payload = decode_packet(packet)
        if kind == MsgType.DRW_ACK:
            channel, indices = decode_drw_ack(payload)
            if channel == 1:
                self.audio_chunks.extend(indices)
                if self.drop_audio_acks:
                    return
        super()._send(packet)

    def _on_talkback(self, ftype: int, subheader: bytes, plain: bytes) -> bool:
        command = self._talkback_command(ftype, plain)
        if command is not None:
            self.command_times.append(asyncio.get_running_loop().time())
        if command in (FrameType.START_TALKBACK, SubCommand.SUB_CMD_START_INTERCOM):
            self.start_seen.set()
            if self.send_wrong_channel_first:
                self.send_receipt(ftype, 1, dev_type=(subheader[2] + 1) % 256)
        return super()._on_talkback(ftype, subheader, plain)


@pytest.fixture
async def station() -> AsyncIterator[_TalkbackStation]:
    fake = _TalkbackStation()
    await fake.start()
    try:
        yield fake
    finally:
        fake.stop()


@asynccontextmanager
async def camera(
    fake: _TalkbackStation,
    *,
    standalone: bool = False,
    paired_channel: int = 1,
    rsa: bool = False,
    code: str = "T8210",
) -> AsyncIterator[tuple[StreamBroadcast, Talkback]]:
    """A camera ``code`` on the fake station (a T8210 doorbell: full duplex; a T8160:
    half duplex), its broadcast and its descriptor from the public station API."""
    channel = 0 if standalone else paired_channel
    station_sn = "T8214P2000054321" if standalone else SYNTHETIC.station_sn
    door = CloudDevice(
        device_sn=station_sn if standalone else f"{code}P200005432{channel}",
        device_type=5,
        station_sn=station_sn,
        channel=channel,
        name="Doorbell",
        p2p_did=SYNTHETIC.did if standalone else None,
        main_sw_version="9.9.9.9",
    )
    hub = CloudDevice(device_sn=station_sn, device_type=18, name="Hub", main_sw_version="3.8.2.8")
    fake.serial = station_sn
    fake.static_key = static_key(station_sn, fake.did)
    if rsa:
        fake.conn_init_version = 1
        fake.static_key_session = True
        fake.cipher_id = 1
    provider = RsaProvider(fake, rsa_key=False) if rsa else Provider(fake)
    session = StationSession(station_sn, provider, host="127.0.0.1", port=fake.discovery_port)
    try:
        station = Station(
            door if standalone else hub,
            session,
            sub_devices=[] if standalone else [door],
            login_country=lambda: "DE",
        )
        assert station.talkback_support(door.device_sn).support is Support.DECLARED
        talkback = station.talkback(door.device_sn)
        assert talkback is not None
        # Use the same session for the live view and speaker. The descriptor comes
        # from the public station API and includes the recipes for this pairing.
        yield StreamBroadcast(lambda: session.async_open_live(channel)), talkback
    finally:
        await session.async_close()


@asynccontextmanager
async def watching(
    broadcast: StreamBroadcast, talkback: Talkback | None = None
) -> AsyncIterator[AsyncIterator[bytes]]:
    """A subscribed live view, ready for ``talkback`` (default: full duplex's AAC-LC)."""
    async with aclosing(broadcast.subscribe()) as live:
        assert await anext(live)
        if talkback is None:
            await wait_until(lambda: broadcast.talkback_ready)
        else:
            await wait_until(lambda: broadcast.talkback_unready_reason(talkback) is None)
        yield live


@pytest.mark.parametrize(
    ("standalone", "start", "stop"),
    [
        (False, (1005, 1, b"\x01\0\0\0"), (1006, 1, b"\x01\0\0\0")),
        (True, (1700, 0, b'{"commandType":1001}'), (1700, 0, b'{"commandType":1002}')),
    ],
    ids=["homebase", "standalone"],
)
async def test_uses_the_cameras_commands_and_keeps_playing(
    station: _TalkbackStation,
    monkeypatch: pytest.MonkeyPatch,
    standalone: bool,
    start: tuple[int, int, bytes],
    stop: tuple[int, int, bytes],
) -> None:
    async with (
        camera(station, standalone=standalone) as (broadcast, talkback),
        watching(broadcast) as live,
    ):
        async with broadcast.async_talkback(talkback) as speaker:
            started = speaker.active
            assert started
            assert (speaker.format.sample_rate, speaker.format.samples_per_frame) == (16000, 1024)
            assert speaker.format.codec == "aac_lc"
            assert speaker.format.bitrate == 32000
            loop = asyncio.get_running_loop()
            assert isinstance(speaker, TalkbackSpeaker)
            transport = speaker._transport
            send_drw = transport.send_drw
            sent_at: list[float] = []

            def record(channel: int, frame: bytes, *, owner: object | None = None) -> int:
                if channel == 1:
                    sent_at.append(loop.time())
                return send_drw(channel, frame, owner=owner)

            monkeypatch.setattr(transport, "send_drw", record)
            before = loop.time()
            await speaker.send(b"\x12\x34")
            await speaker.send(b"\x56\x78")
            await wait_until(lambda: len(station.talkback_audio) == 2)

        assert not speaker.active
        assert broadcast.talkback_ready
        assert await anext(live)
        assert station.talkback_commands == [start, stop]
        first, second = station.talkback_audio
        assert first[0] == second[0] == start[1]
        # Paced at the client: the second frame leaves one frame after the first send began
        # (less the loop clock's resolution, by which a timer may fire early).
        assert len(sent_at) == 2
        assert sent_at[1] - before >= 0.064 - 1e-6
        for index, (_, wire) in enumerate(station.talkback_audio):
            frame = parse_audio_frame(wire)
            assert (frame.counter, frame.timestamp_ms) == (index, index * 64)
            assert frame.data == bytes.fromhex("ff f9 60 40 01 3f fc") + (
                b"\x12\x34" if index == 0 else b"\x56\x78"
            )


@pytest.mark.parametrize("skip", [False, True], ids=["bare", "no-command"])
async def test_uses_the_declared_bare_or_skipped_commands(
    station: _TalkbackStation, skip: bool
) -> None:
    async with camera(station) as (broadcast, talkback), watching(broadcast):
        descriptor = (
            replace(talkback, start=None, stop=None, skip_command=True)
            if skip
            else replace(talkback, start=start_recipe(StartForm.TALKBACK))
        )
        async with broadcast.async_talkback(descriptor) as speaker:
            await speaker.send(b"aac")
            await wait_until(lambda: bool(station.talkback_audio))
        assert station.talkback_commands == (
            [] if skip else [(1005, 1, b"\x01\0\0\0"), (1006, 1, b"\x01\0\0\0")]
        )


async def test_no_live_video_does_not_wake_the_camera(station: _TalkbackStation) -> None:
    async with camera(station) as (broadcast, talkback):
        assert not broadcast.talkback_ready
        with pytest.raises(UnsupportedError, match="Open the live view"):
            async with broadcast.async_talkback(talkback):
                pytest.fail("Talkback opened without a live view")
        assert not station.live_opens


async def test_live_view_must_receive_media_first(station: _TalkbackStation) -> None:
    station.live_pause = (0, 30)
    async with camera(station) as (broadcast, talkback), aclosing(broadcast.subscribe()) as live:
        reader = asyncio.create_task(anext(live))
        try:
            await wait_until(lambda: bool(station.live_opens))
            assert broadcast.subscribers == 1
            assert not broadcast.talkback_ready
            with pytest.raises(UnsupportedError, match="Open the live view"):
                async with broadcast.async_talkback(talkback):
                    pytest.fail("Talkback opened before media arrived")
            assert not station.talkback_commands
        finally:
            reader.cancel()
            with pytest.raises(asyncio.CancelledError):
                await reader


async def test_a_second_talker_gets_busy_until_the_first_stops(station: _TalkbackStation) -> None:
    async with camera(station) as (broadcast, talkback), watching(broadcast):
        async with broadcast.async_talkback(talkback):
            with pytest.raises(DeviceBusyError, match="already in use"):
                async with broadcast.async_talkback(talkback):
                    pytest.fail("Two callers acquired the same speaker")
            assert [command for command, _, _ in station.talkback_commands] == [1005]

        async with broadcast.async_talkback(talkback) as speaker:
            assert speaker.active
        assert [command for command, _, _ in station.talkback_commands] == [1005, 1006, 1005, 1006]


async def test_a_rejected_start_does_not_open_the_speaker_and_still_sends_stop(
    station: _TalkbackStation,
) -> None:
    station.talkback_start_code = 1
    async with camera(station) as (broadcast, talkback), watching(broadcast):
        with pytest.raises(CommandRejectedError) as err:
            async with broadcast.async_talkback(talkback):
                pytest.fail("A rejected start opened the speaker")
        assert not isinstance(err.value, TalkbackBusyError)
        assert [command for command, _, _ in station.talkback_commands] == [1005, 1006]


@pytest.mark.parametrize("code", ["T8210", "T8160"], ids=["full-duplex", "half-duplex"])
async def test_a_start_refused_as_busy_raises_talkback_busy_and_sends_stop(
    station: _TalkbackStation, code: str
) -> None:
    station.talkback_start_code = -114
    async with camera(station, code=code) as (broadcast, talkback), watching(broadcast):
        with pytest.raises(TalkbackBusyError) as err:
            async with broadcast.async_talkback(talkback):
                pytest.fail("A busy start opened the speaker")
        assert isinstance(err.value, CommandRejectedError)
        assert (err.value.command, err.value.code, err.value.from_result) == (1005, -114, True)
        assert [command for command, _, _ in station.talkback_commands] == [1005, 1006]


async def test_a_stop_refused_with_minus_114_is_a_plain_rejection(
    station: _TalkbackStation,
) -> None:
    """-114 means busy only on a start's receipt."""
    station.talkback_stop_code = -114
    async with camera(station, code="T8160") as (broadcast, talkback), watching(broadcast):
        with pytest.raises(CommandRejectedError) as err:
            async with broadcast.async_talkback(talkback):
                pass
        assert not isinstance(err.value, TalkbackBusyError)
        assert (err.value.command, err.value.code) == (1006, -114)


async def test_stop_is_sent_if_the_callers_body_raises(station: _TalkbackStation) -> None:
    async with camera(station) as (broadcast, talkback), watching(broadcast):
        with pytest.raises(RuntimeError, match="caller failed"):
            async with broadcast.async_talkback(talkback):
                raise RuntimeError("caller failed")
        assert [command for command, _, _ in station.talkback_commands] == [1005, 1006]


async def test_stop_is_sent_if_cancelled_while_starting(station: _TalkbackStation) -> None:
    station.talkback_start_code = None
    async with camera(station) as (broadcast, talkback), watching(broadcast):

        async def speak() -> None:
            async with broadcast.async_talkback(talkback):
                pytest.fail("The station never confirmed start")

        task = asyncio.create_task(speak())
        await asyncio.wait_for(station.start_seen.wait(), 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert [command for command, _, _ in station.talkback_commands] == [1005, 1006]


async def test_silent_station_raises_device_timeout(
    station: _TalkbackStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "TALKBACK_REPLY_TIMEOUT", 0.15)
    station.talkback_start_code = None
    async with camera(station) as (broadcast, talkback), watching(broadcast):
        with pytest.raises(DeviceTimeoutError, match="did not confirm talkback"):
            async with broadcast.async_talkback(talkback):
                pytest.fail("A transport ACK opened the speaker")
        assert [command for command, _, _ in station.talkback_commands] == [1005, 1006]


async def test_a_reply_for_another_camera_is_ignored(station: _TalkbackStation) -> None:
    station.send_wrong_channel_first = True
    async with (
        camera(station) as (broadcast, talkback),
        watching(broadcast),
        broadcast.async_talkback(talkback) as speaker,
    ):
        assert speaker.active


async def test_send_refuses_after_the_live_view_closes(station: _TalkbackStation) -> None:
    async with camera(station) as (broadcast, talkback), aclosing(broadcast.subscribe()) as live:
        assert await anext(live)
        await wait_until(lambda: broadcast.talkback_ready)
        async with broadcast.async_talkback(talkback) as speaker:
            await live.aclose()
            await wait_until(lambda: not speaker.active)
            with pytest.raises(UnsupportedError, match="has ended"):
                await speaker.send(b"aac")
            assert not station.talkback_audio
        assert [command for command, _, _ in station.talkback_commands] == [1005, 1006]


async def test_stopping_discards_unacknowledged_audio(
    station: _TalkbackStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(transport_module, "RETRANSMIT_AFTER", 0.3)
    station.drop_audio_acks = True
    async with camera(station) as (broadcast, talkback), watching(broadcast):
        async with broadcast.async_talkback(talkback) as speaker:
            await speaker.send(b"aac")
            await wait_until(lambda: bool(station.audio_chunks))
        await asyncio.sleep(0.5)
        assert len(station.audio_chunks) == 1
        assert broadcast.talkback_ready


async def test_an_oversized_access_unit_is_dropped_and_talkback_continues(
    station: _TalkbackStation, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.p2p.talkback")
    async with (
        camera(station) as (broadcast, talkback),
        watching(broadcast),
        broadcast.async_talkback(talkback) as speaker,
    ):
        await speaker.send(bytes(634))  # 641 bytes with ADTS
        await speaker.send(bytes(800))
        with pytest.raises(ValueError, match="access unit"):
            await speaker.send(b"")
        assert speaker.active
        await speaker.send(bytes(633))  # 640 bytes with ADTS
        await wait_until(lambda: bool(station.talkback_audio))

    assert len(station.talkback_audio) == 1
    sent = parse_audio_frame(station.talkback_audio[0][1])
    assert len(sent.data) == 640
    assert (sent.counter, sent.timestamp_ms) == (0, 0)  # a dropped frame takes no slot
    assert [r.levelno for r in caplog.records if "oversized talkback frame" in r.message] == [
        logging.DEBUG
    ]


async def test_pacing_keeps_its_clock_through_timer_jitter_and_resyncs_after_a_gap(
    station: _TalkbackStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Feed an exact 20 ms source and simulate a timer waking 1 ms late."""
    now = 100.0
    interval = 0.020
    lateness = 0.001

    async def sleep_late(seconds: float) -> None:
        nonlocal now
        now += seconds + lateness
        await asyncio.sleep(0)

    clock = SimpleNamespace(time=lambda: now)
    monkeypatch.setattr(
        talkback_module,
        "asyncio",
        SimpleNamespace(Lock=asyncio.Lock, get_running_loop=lambda: clock, sleep=sleep_late),
    )

    async with camera(station) as (broadcast, talkback), watching(broadcast):
        assert talkback.format is not None
        descriptor = replace(talkback, format=replace(talkback.format, samples_per_frame=320))
        async with broadcast.async_talkback(descriptor) as speaker:
            # Begin with 5 ms of startup latency so subsequent frames arrive
            # before the send timer is due and exercise its late wakeups.
            first_ready = now - 0.005
            for frame in range(300):
                ready_at = first_ready + frame * interval
                now = max(now, ready_at)
                await speaker.send(b"aac")
                await asyncio.sleep(0)
            assert now - ready_at < interval

            now += 3 * interval
            await speaker.send(b"aac")
            resumed_at = now
            await speaker.send(b"aac")
            assert now - resumed_at == pytest.approx(interval + lateness)
            await wait_until(lambda: len(station.talkback_audio) == 302)


@pytest.mark.parametrize(
    ("late", "next_wait"), [(0.6, 0.4), (1.1, 1.0)], ids=["keeps-clock", "resets-clock"]
)
async def test_a_late_send_keeps_the_frame_clock_until_an_interval_late(
    station: _TalkbackStation, monkeypatch: pytest.MonkeyPatch, late: float, next_wait: float
) -> None:
    """A late frame goes at once. Under one interval late the next keeps the frame clock
    (0.6 late: it waits 0.4 interval); from one interval late the clock restarts there
    (1.1 late: the next waits a full interval)."""
    now = 100.0
    slept: list[float] = []

    async def sleep(seconds: float) -> None:
        nonlocal now
        slept.append(seconds)
        now += seconds
        await asyncio.sleep(0)

    clock = SimpleNamespace(time=lambda: now)
    monkeypatch.setattr(
        talkback_module,
        "asyncio",
        SimpleNamespace(Lock=asyncio.Lock, get_running_loop=lambda: clock, sleep=sleep),
    )
    async with (
        camera(station) as (broadcast, talkback),
        watching(broadcast),
        broadcast.async_talkback(talkback) as speaker,
    ):
        interval = speaker.format.samples_per_frame / speaker.format.sample_rate
        await speaker.send(b"aac")  # the next frame is due one interval on
        now += (1 + late) * interval
        await speaker.send(b"aac")
        assert slept == []
        await speaker.send(b"aac")
        assert slept == [pytest.approx(next_wait * interval)]
        await wait_until(lambda: len(station.talkback_audio) == 3)


@pytest.mark.parametrize(
    "changes",
    [{"offered": False}, {"offered": None}, {"format": None}, {"start": None}, {"stop": None}],
    ids=["not-offered", "availability-unknown", "no-format", "no-start", "no-stop"],
)
async def test_unsupported_talkback_descriptor_sends_no_commands(
    station: _TalkbackStation, changes: dict[str, Any]
) -> None:
    async with camera(station) as (broadcast, talkback), watching(broadcast):
        descriptor = replace(talkback, **changes)
        with pytest.raises(UnsupportedError, match="no supported P2P talkback format"):
            async with broadcast.async_talkback(descriptor):
                pytest.fail("An unsupported talkback descriptor opened the speaker")
        assert not station.talkback_commands


@pytest.mark.parametrize(
    "audio",
    [b"\xff\xf9\x20\x40\x01\x3f\xfc\x12\x34", b"\x12\x34\x60\x40\x01\x3f\xfc\x12\x34"],
    ids=["other-adts-profile", "missing-adts"],
)
async def test_live_stream_with_other_audio_does_not_offer_talkback(
    station: _TalkbackStation, monkeypatch: pytest.MonkeyPatch, audio: bytes
) -> None:
    monkeypatch.setattr(testing_station, "MEDIA_AUDIO", audio)
    async with camera(station) as (broadcast, talkback), aclosing(broadcast.subscribe()) as live:
        assert await anext(live)
        assert await anext(live)
        assert not broadcast.talkback_ready

        with pytest.raises(UnsupportedError, match="Open the live view with AAC-LC audio"):
            async with broadcast.async_talkback(talkback):
                pytest.fail("Talkback opened on live audio outside the supported format")
        assert not station.talkback_commands


async def test_send_waiting_for_its_slot_refuses_when_live_view_ends(
    station: _TalkbackStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    waiting, wake = asyncio.Event(), asyncio.Event()

    async def pause(_seconds: float) -> None:
        waiting.set()
        await wake.wait()

    monkeypatch.setattr(
        talkback_module,
        "asyncio",
        SimpleNamespace(
            Lock=asyncio.Lock,
            get_running_loop=lambda: SimpleNamespace(time=lambda: 100.0),
            sleep=pause,
        ),
    )
    async with camera(station) as (broadcast, talkback), aclosing(broadcast.subscribe()) as live:
        assert await anext(live)
        await wait_until(lambda: broadcast.talkback_ready)
        async with broadcast.async_talkback(talkback) as speaker:
            await speaker.send(b"first")
            await wait_until(lambda: bool(station.talkback_audio))

            async def send_waiting() -> None:
                with pytest.raises(UnsupportedError, match="has ended"):
                    await speaker.send(b"stale")

            async with asyncio.TaskGroup() as group:
                group.create_task(send_waiting())
                await asyncio.wait_for(waiting.wait(), 2)
                await live.aclose()
                await wait_until(lambda: not speaker.active)
                wake.set()

        assert [command for command, _, _ in station.talkback_commands] == [1005, 1006]
        assert len(station.talkback_audio) == 1


async def test_a_descriptor_for_another_camera_cannot_start_talkback(
    station: _TalkbackStation,
) -> None:
    async with (
        camera(station) as (broadcast, _),
        camera(station, paired_channel=2) as (_, other_descriptor),
        watching(broadcast),
    ):
        with pytest.raises(UnsupportedError, match="this live camera"):
            async with broadcast.async_talkback(other_descriptor):
                pytest.fail("A different camera's descriptor opened the speaker")
        assert not station.talkback_commands


@pytest.mark.parametrize(
    "target",
    [(SYNTHETIC.homebase2_station_sn, 1), None],
    ids=["another-station-same-channel", "no-target"],
)
async def test_a_descriptor_for_another_station_or_without_target_cannot_start_talkback(
    station: _TalkbackStation, target: tuple[str, int] | None
) -> None:
    async with camera(station) as (broadcast, talkback), watching(broadcast):
        assert talkback.target == (SYNTHETIC.station_sn, 1)
        with pytest.raises(UnsupportedError, match="this live camera"):
            async with broadcast.async_talkback(replace(talkback, target=target)):
                pytest.fail("A descriptor for no camera of this stream opened the speaker")
        assert not station.talkback_commands


async def test_a_stream_of_another_session_cannot_start_talkback(
    station: _TalkbackStation,
) -> None:
    other = StationSession(
        SYNTHETIC.station_sn, Provider(station), host="127.0.0.1", port=station.discovery_port
    )
    async with camera(station) as (broadcast, talkback), watching(broadcast):
        stream = broadcast._stream
        assert isinstance(stream, MediaStream)
        assert stream.talkback_ready
        with pytest.raises(UnsupportedError, match="Open the live view"):
            async with other.async_talkback(stream, talkback):
                pytest.fail("A session opened the speaker on another session's stream")
        assert not station.talkback_commands


async def test_talkback_ready_follows_the_live_audio_after_aac_lc(
    station: _TalkbackStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with camera(station) as (broadcast, _), watching(broadcast) as live:
        monkeypatch.setattr(testing_station, "MEDIA_AUDIO", b"\xff\xf9\x20\x40\x01\x3f\xfc\x12")
        sent = station.media_frames_sent
        while station.media_frames_sent < sent + 2:
            assert await anext(live)
        assert not broadcast.talkback_ready


async def test_a_capture_without_subscribers_does_not_offer_talkback(
    station: _TalkbackStation,
) -> None:
    async def write(_chunk: bytes) -> None:
        return None

    async with camera(station) as (broadcast, talkback):
        stop = asyncio.Event()
        capture = asyncio.create_task(broadcast.async_capture(30, write, stop=stop))
        try:
            await wait_until(
                lambda: (
                    isinstance(broadcast._stream, MediaStream) and broadcast._stream.talkback_ready
                )
            )
            assert broadcast.subscribers == 0
            assert not broadcast.talkback_ready
            with pytest.raises(UnsupportedError, match="Open the live view"):
                async with broadcast.async_talkback(talkback):
                    pytest.fail("Talkback opened without a subscribed live view")
            assert not station.talkback_commands
        finally:
            stop.set()
            with suppress(CaptureStoppedError):  # stopped before its keyframe
                await capture


async def test_a_live_view_ending_while_start_waits_sends_stop_and_refuses(
    station: _TalkbackStation,
) -> None:
    station.talkback_start_code = None
    async with camera(station) as (broadcast, talkback), aclosing(broadcast.subscribe()) as live:
        assert await anext(live)
        await wait_until(lambda: broadcast.talkback_ready)

        async def speak() -> None:
            with pytest.raises(UnsupportedError, match="has ended"):
                async with broadcast.async_talkback(talkback):
                    pytest.fail("The speaker opened after its live view ended")

        task = asyncio.create_task(speak())
        await asyncio.wait_for(station.start_seen.wait(), 2)
        await live.aclose()
        await wait_until(lambda: not broadcast.talkback_ready)
        station.send_receipt(FrameType.START_TALKBACK, 0, dev_type=1)
        async with asyncio.timeout(5):
            await task
        assert [command for command, _, _ in station.talkback_commands] == [1005, 1006]
        assert not station.talkback_audio


async def test_a_live_view_ending_before_the_start_goes_out_sends_nothing(
    station: _TalkbackStation,
) -> None:
    """The start waits behind another command; the live view ends meanwhile."""
    async with camera(station) as (broadcast, talkback), aclosing(broadcast.subscribe()) as live:
        assert await anext(live)
        await wait_until(lambda: broadcast.talkback_ready)
        stream = broadcast._stream
        assert isinstance(stream, MediaStream)
        session = stream._session
        assert isinstance(session, StationSession)

        async def speak() -> None:
            with pytest.raises(UnsupportedError, match="has ended"):
                async with broadcast.async_talkback(talkback):
                    pytest.fail("The speaker opened after its live view ended")

        async with session._recipe_lock:
            task = asyncio.create_task(speak())
            await wait_until(lambda: session._talking)
            await live.aclose()
            await wait_until(lambda: not broadcast.talkback_ready)
        async with asyncio.timeout(5):
            await task
        assert station.talkback_commands == []
        assert not station.talkback_audio


async def test_on_an_rsa_session_an_earlier_sends_result_does_not_confirm_start(
    station: _TalkbackStation,
) -> None:
    """A start result goes to the oldest send awaiting one; the start waits for its own."""
    station.talkback_start_code = None
    async with camera(station, rsa=True) as (broadcast, talkback), watching(broadcast):
        stream = broadcast._stream
        assert isinstance(stream, MediaStream)
        session = stream._session
        assert isinstance(session, StationSession)
        link = session._p2p
        assert link is not None
        link._result_slot += 1  # an earlier 1005 send still awaiting its result
        link._results_due.setdefault(FrameType.START_TALKBACK, []).append(
            (time.monotonic() + session_module.RSA_RESULT_WINDOW, link._result_slot)
        )
        opened = asyncio.Event()

        async def speak() -> None:
            async with broadcast.async_talkback(talkback):
                opened.set()

        task = asyncio.create_task(speak())
        await asyncio.wait_for(station.start_seen.wait(), 2)
        station.send_receipt(FrameType.START_TALKBACK, 0)  # the earlier send's result
        await asyncio.sleep(0.3)
        assert not opened.is_set(), "an earlier send's result confirmed the start"
        station.send_receipt(FrameType.START_TALKBACK, 0)
        async with asyncio.timeout(5):
            await task
        assert opened.is_set()
        assert [command for command, _, _ in station.talkback_commands] == [1005, 1006]


async def test_half_duplex_talks_without_live_audio_and_drops_frames_of_ten_bytes_or_less(
    station: _TalkbackStation,
) -> None:
    station.audio_media_version = 0  # audio the app plays nothing of: no live audio
    async with camera(station, code="T8160") as (broadcast, talkback):
        assert talkback.push_to_talk
        async with watching(broadcast, talkback):
            assert broadcast.live_audio is None
            assert not broadcast.talkback_ready  # full duplex would wait for AAC-LC
            async with broadcast.async_talkback(talkback) as speaker:
                assert speaker.format is P2P_HALF_FORMAT
                await speaker.send(b"\x01\x02\x03")  # 10 bytes with ADTS: dropped
                await speaker.send(b"\x01\x02\x03\x04")  # 11 bytes with ADTS
                await wait_until(lambda: bool(station.talkback_audio))
            assert not speaker.active
    assert station.talkback_commands == [(1005, 1, b"\x01\0\0\0"), (1006, 1, b"\x01\0\0\0")]
    [(camera_channel, wire)] = station.talkback_audio
    sent = parse_audio_frame(wire)
    assert camera_channel == 1
    assert wire[4:6] == bytes(2)  # audio type 0: AAC-LC
    assert sent.data[7:] == b"\x01\x02\x03\x04"
    assert (sent.counter, sent.timestamp_ms) == (0, 0)  # the dropped frame took no slot


async def test_half_duplex_talks_over_live_audio_that_is_not_aac_lc(
    station: _TalkbackStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(testing_station, "MEDIA_AUDIO", b"\x12\x34\x60\x40\x01\x3f\xfc\x12")
    async with (
        camera(station, code="T8160") as (broadcast, talkback),
        watching(broadcast, talkback) as live,
    ):
        while broadcast.live_audio is None:
            assert await anext(live)
        assert broadcast.live_audio is LiveAudio.OTHER
        async with broadcast.async_talkback(talkback) as speaker:
            assert speaker.active
    assert [command for command, _, _ in station.talkback_commands] == [1005, 1006]


@pytest.mark.parametrize(
    ("code", "reason"),
    [("T8160", "audio is AAC-ELD"), ("T8210", "with AAC-LC audio")],
    ids=["half-duplex", "full-duplex"],
)
async def test_live_aac_eld_refuses_talkback_before_any_command(
    station: _TalkbackStation, code: str, reason: str
) -> None:
    station.audio_stream_type = 7
    async with (
        camera(station, code=code) as (broadcast, talkback),
        aclosing(broadcast.subscribe()) as live,
    ):
        while broadcast.live_audio is None:
            assert await anext(live)
        assert broadcast.live_audio is LiveAudio.AAC_ELD
        assert reason in (broadcast.talkback_unready_reason(talkback) or "")
        with pytest.raises(UnsupportedError, match=reason):
            async with broadcast.async_talkback(talkback):
                pytest.fail("Talkback opened on live AAC-ELD")
        stream = broadcast._stream
        assert isinstance(stream, MediaStream)
        with pytest.raises(UnsupportedError, match=reason):
            async with stream.async_talkback(talkback):
                pytest.fail("The session opened the speaker on live AAC-ELD")
        assert not station.talkback_commands


async def test_half_duplex_needs_a_live_view_receiving_pictures(
    station: _TalkbackStation,
) -> None:
    station.live_pause = (0, 30)
    async with (
        camera(station, code="T8160") as (broadcast, talkback),
        aclosing(broadcast.subscribe()) as live,
    ):
        assert broadcast.talkback_unready_reason(talkback) == (
            "Open the live view before starting talkback"
        )
        reader = asyncio.create_task(anext(live))
        try:
            await wait_until(lambda: bool(station.live_opens))
            await wait_until(lambda: isinstance(broadcast._stream, MediaStream))
            assert broadcast.talkback_unready_reason(talkback) == (
                "Open the live view before starting talkback"
            )
            with pytest.raises(UnsupportedError, match="Open the live view"):
                async with broadcast.async_talkback(talkback):
                    pytest.fail("Talkback opened before media arrived")
            assert not station.talkback_commands
        finally:
            reader.cancel()
            with pytest.raises(asyncio.CancelledError):
                await reader


async def test_live_aac_eld_mid_talk_ends_the_half_duplex_speaker(
    station: _TalkbackStation,
) -> None:
    async with (
        camera(station, code="T8160") as (broadcast, talkback),
        watching(broadcast, talkback) as live,
        broadcast.async_talkback(talkback) as speaker,
    ):
        station.audio_stream_type = 7
        while broadcast.live_audio is not LiveAudio.AAC_ELD:
            assert await anext(live)
        assert not speaker.active
        with pytest.raises(UnsupportedError, match="has ended"):
            await speaker.send(b"aac!")
    assert [command for command, _, _ in station.talkback_commands] == [1005, 1006]


_LIMIT = 0.4


async def test_half_duplex_stops_itself_at_the_talk_limit(
    station: _TalkbackStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(talkback_data, "HALF_DUPLEX_TALK_LIMIT", _LIMIT)
    async with camera(station, code="T8160") as (broadcast, talkback), watching(broadcast):
        assert talkback.talk_limit == _LIMIT
        async with broadcast.async_talkback(talkback) as speaker:
            # No await since the start's receipt: the limit cannot have passed yet.
            active_before = speaker.active
            assert len(station.talkback_commands) == 1
            await wait_until(lambda: len(station.talkback_commands) == 2)
            started, stopped = station.command_times
            # After the limit, once; the upper bound only catches a stop from elsewhere.
            assert _LIMIT - 0.05 <= stopped - started < 2.5
            assert (active_before, speaker.active) == (True, False)
            with pytest.raises(UnsupportedError, match=r"0 s limit"):
                await speaker.send(b"aac!")
        assert [command for command, _, _ in station.talkback_commands] == [1005, 1006]


async def test_the_exit_after_the_limit_waits_for_the_limits_stop(
    station: _TalkbackStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The exit awaits the stop the limit started: its unanswered reply is the caller's."""
    monkeypatch.setattr(talkback_data, "HALF_DUPLEX_TALK_LIMIT", _LIMIT)
    monkeypatch.setattr(session_module, "TALKBACK_REPLY_TIMEOUT", 0.3)
    station.talkback_stop_code = None
    async with camera(station, code="T8160") as (broadcast, talkback), watching(broadcast):
        with pytest.raises(DeviceTimeoutError):
            async with broadcast.async_talkback(talkback):
                await wait_until(lambda: len(station.talkback_commands) == 2)
        assert [command for command, _, _ in station.talkback_commands] == [1005, 1006]


async def test_an_exit_before_the_limit_sends_one_stop_and_no_late_one(
    station: _TalkbackStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(talkback_data, "HALF_DUPLEX_TALK_LIMIT", _LIMIT)
    async with camera(station, code="T8160") as (broadcast, talkback), watching(broadcast):
        async with broadcast.async_talkback(talkback):
            pass
        await asyncio.sleep(_LIMIT * 1.5)
        assert [command for command, _, _ in station.talkback_commands] == [1005, 1006]


async def test_full_duplex_has_no_talk_limit(
    station: _TalkbackStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(talkback_data, "HALF_DUPLEX_TALK_LIMIT", _LIMIT)
    async with camera(station) as (broadcast, talkback), watching(broadcast):
        assert talkback.talk_limit is None
        async with broadcast.async_talkback(talkback) as speaker:
            await asyncio.sleep(_LIMIT * 1.5)
            assert speaker.active
            assert len(station.talkback_commands) == 1


async def test_a_record_the_app_plays_nothing_of_leaves_the_live_audio_as_it_was(
    station: _TalkbackStation,
) -> None:
    station.audio_stream_type = 7
    async with (
        camera(station, code="T8160") as (broadcast, talkback),
        aclosing(broadcast.subscribe()) as live,
    ):
        while broadcast.live_audio is None:
            assert await anext(live)
        station.audio_media_version = 0
        sent = station.media_frames_sent
        while station.media_frames_sent < sent + 3:
            assert await anext(live)
        assert broadcast.live_audio is LiveAudio.AAC_ELD
        assert broadcast.talkback_unready_reason(talkback) is not None
