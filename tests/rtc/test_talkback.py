"""``rtc/talkback.py``: the client's audio on a live call, its speaker, and the commands around
a talk. The packets are read back with bare struct and AES-GCM, not with the library's parser."""

from __future__ import annotations

import asyncio
import logging
import random
import struct
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from eufy_home_security.devices import talkback as devices_talkback
from eufy_home_security.devices.conditions import ConditionUnit
from eufy_home_security.devices.recipes import ConnectType
from eufy_home_security.devices.rtc_routes import RtcCommandRoute
from eufy_home_security.devices.talkback import RTC_FORMAT, Talkback, talkback_of, talkback_spec
from eufy_home_security.exceptions import (
    CommandRejectedError,
    CommunicationError,
    DeviceBusyError,
    DeviceTimeoutError,
    TalkbackBusyError,
    UnsupportedError,
)
from eufy_home_security.p2p import session as p2p_session
from eufy_home_security.p2p.media import LiveAudio
from eufy_home_security.rtc import talkback as talkback_mod
from eufy_home_security.rtc.frame_crypto import MediaCipher
from eufy_home_security.rtc.talkback import (
    REPLY_TIMEOUT,
    RtcAudioSender,
    RtcTalkback,
    reported_sequence,
)
from eufy_home_security.testing import SYNTHETIC

KEY, IV = b"KKKKKKKKkkkkkkkk", b"IIIIIIiiiiii"
SSRC = 0x01020304
UNIT = bytes(range(1, 101))
LIVE, DATA = RtcCommandRoute.LIVE_CALL, RtcCommandRoute.DATA_CALL
TARGET = (SYNTHETIC.station_sn, 3)


@dataclass
class Clock:
    """The time ``asyncio.sleep`` and the loop tell the sender."""

    now: float = 100.0

    def time(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    fake = Clock()

    class _Asyncio:
        sleep = staticmethod(fake.sleep)
        get_running_loop = staticmethod(lambda: fake)

        def __getattr__(self, name: str) -> Any:
            return getattr(asyncio, name)

    monkeypatch.setattr(talkback_mod, "asyncio", _Asyncio())
    return fake


def header(packet: bytes) -> tuple[int, int, int, int, int]:
    return struct.unpack("!BBHII", packet[:12])


def adts(unit: bytes) -> bytes:
    """An MPEG-4 ADTS header (no CRC, LC, 16 kHz, mono) before ``unit``, bit by bit."""
    fields = [
        (0xFFF, 12), (0, 1), (0, 2), (1, 1), (1, 2), (8, 4), (0, 1), (1, 3), (0, 4),
        (len(unit) + 7, 13), (0x7FF, 11), (0, 2),
    ]  # fmt: skip
    bits = "".join(f"{value:0{width}b}" for value, width in fields)
    return int(bits, 2).to_bytes(7, "big") + unit


def sender_of(
    sent: list[bytes], *, sealed: bool = True, seed: int = 1
) -> tuple[RtcAudioSender, Callable[[], None]]:
    async def send(packet: bytes) -> None:
        sent.append(packet)

    cipher = MediaCipher(KEY, IV) if sealed else None
    return RtcAudioSender(send, ssrc=SSRC, cipher=cipher, rng=random.Random(seed)), lambda: None


@pytest.mark.parametrize("sealed", [True, False])
async def test_a_packet_is_plain_rtp_with_one_adts_frame(clock: Clock, *, sealed: bool) -> None:
    """Payload type 111 on the client's audio SSRC, no extension; on a sealed call the whole
    payload is AES-GCM under the call's key and IV with the tag behind it and nothing after."""
    sent: list[bytes] = []
    sender, check = sender_of(sent, sealed=sealed)
    await sender.send(UNIT, RTC_FORMAT, check)
    first, kind, _seq, _time, ssrc = header(sent[0])
    assert (first, kind & 0x7F, ssrc) == (0x80, 111, SSRC)
    payload = sent[0][12:]
    if sealed:
        assert len(payload) == 7 + len(UNIT) + 16
        payload = AESGCM(KEY).decrypt(IV, payload, None)
    assert payload == adts(UNIT)


async def test_the_marker_leads_the_call_and_the_sequence_wraps(clock: Clock) -> None:
    sent: list[bytes] = []
    sender, check = sender_of(sent)
    sender._sequence = 0xFFFE
    for _ in range(4):
        await sender.send(UNIT, RTC_FORMAT, check)
    assert [header(p)[1] >> 7 for p in sent] == [1, 0, 0, 0]
    assert [header(p)[2] for p in sent] == [0xFFFE, 0xFFFF, 0, 1]


async def test_a_frames_time_is_the_block_that_completed_it(clock: Clock) -> None:
    """16 kHz in 10 ms blocks: 1024 samples a frame on average, whole blocks each."""
    sent: list[bytes] = []
    sender, check = sender_of(sent)
    sender._clock = 0xFFFFFF00  # wraps
    for _ in range(6):
        await sender.send(UNIT, RTC_FORMAT, check)
    times = [(header(p)[3] - 0xFFFFFF00) % (1 << 32) for p in sent]
    # frame n is complete in the first block that reaches 1024 * (n + 1) samples
    expected = [
        next(b * 160 for b in range(100) if (b + 1) * 160 >= 1024 * (n + 1)) for n in range(6)
    ]
    assert times == expected == [960, 1920, 3040, 4000, 4960, 6080]


async def test_frames_leave_every_64_ms_and_the_clock_runs_over_a_pause(clock: Clock) -> None:
    sent: list[bytes] = []
    sender, check = sender_of(sent)
    sender._clock = 0
    start = clock.now
    for _ in range(3):
        await sender.send(UNIT, RTC_FORMAT, check)
    assert clock.now - start == pytest.approx(0.128)
    clock.now += 0.064 + 2.005  # the next frame was due after 0.064 s
    await sender.send(UNIT, RTC_FORMAT, check)
    assert header(sent[-1])[3] == 4000 + 32_000  # the whole blocks of 2.005 s
    assert header(sent[-1])[2] == (header(sent[0])[2] + 3) & 0xFFFF
    late = clock.now
    clock.now += 0.1  # 36 ms late: less than a frame, the rate is kept
    await sender.send(UNIT, RTC_FORMAT, check)
    await sender.send(UNIT, RTC_FORMAT, check)
    assert clock.now - late == pytest.approx(0.128)
    assert header(sent[-1])[3] == 6080 + 32_000


async def test_a_speaker_closed_while_its_frame_waited_sends_nothing(clock: Clock) -> None:
    sent: list[bytes] = []
    sender, check = sender_of(sent)
    await sender.send(UNIT, RTC_FORMAT, check)

    def closed() -> None:
        raise UnsupportedError("closed")

    with pytest.raises(UnsupportedError, match="closed"):
        await sender.send(UNIT, RTC_FORMAT, closed)
    assert (len(sent), sender.packets) == (1, 1)


def _block(ssrc: int, highest: int) -> bytes:
    return struct.pack("!IIIIII", ssrc, 0, highest, 0, 0, 0)


def test_what_the_device_reports_of_the_clients_audio() -> None:
    other = _block(0x99, 7)
    own = _block(SSRC, 0x10005)
    receiver = struct.pack("!BBHI", 0x82, 201, 13, 0x0A) + other + own
    sender = struct.pack("!BBHI", 0x81, 200, 12, 0x0A) + bytes(20) + own
    cname = struct.pack("!BBH", 0x81, 202, 1) + bytes(4)
    assert reported_sequence(receiver, SSRC) == 0x10005
    assert reported_sequence(sender, SSRC) == 0x10005
    assert reported_sequence(cname + receiver, SSRC) == 0x10005
    assert reported_sequence(receiver, 0x77) is None
    assert reported_sequence(receiver[:40], SSRC) is None  # cut short
    assert reported_sequence(cname, SSRC) is None
    assert reported_sequence(b"", SSRC) is None


# ── a talk ───────────────────────────────────────────────────────────────────


@dataclass
class View:
    showing: bool = True
    live_audio: LiveAudio | None = None


class Route:
    """A call's command route: records each command, and answers as told."""

    def __init__(self, log: list[Any], name: str) -> None:
        self.log = log
        self.name = name
        self.fail: dict[int, Exception] = {}
        self.hold: asyncio.Event | None = None

    async def request(
        self,
        frame_type: int,
        plaintext: bytes,
        *,
        channel: int,
        timeout: float,
        flag: int = 0,
        own_answer: bool = False,
    ) -> None:
        assert (timeout, flag, own_answer) == (REPLY_TIMEOUT, 0, True)
        self.log.append((self.name, frame_type, channel, plaintext))
        if self.hold is not None:
            await self.hold.wait()
        if (error := self.fail.get(frame_type)) is not None:
            raise error


class Rig:
    def __init__(self, beside: Rig | None = None) -> None:
        """A live view's speaker; ``beside``: another live view of the same station."""
        self.log: list[Any] = [] if beside is None else beside.log
        self.speakers: dict[tuple[str, int], Any] = {} if beside is None else beside.speakers
        self.view = View()
        self.live = Route(self.log, "live")
        self.data = Route(self.log, "data")
        self.sender, _ = sender_of(self.log)
        self.talk = RtcTalkback(
            self.view,
            self.sender,
            target=TARGET,
            commands=self.live,
            data_call=self.data_call,
            speakers=self.speakers,
            log_name="T8030***",
        )

    async def data_call(self) -> Route:
        self.log.append("data call")
        return self.data


def descriptor(
    code: str = "T8214",
    connect: ConnectType = ConnectType.HB3,
    call: RtcCommandRoute = DATA,
    **changes: Any,
) -> Talkback:
    """The descriptor of ``code`` (a T8214: full duplex; a T8160: half) over WebRTC."""
    spec = talkback_spec(code)
    assert spec is not None
    unit = ConditionUnit(
        serial=f"{code}P2000054321",
        parent_serial=SYNTHETIC.station_sn,
        firmware="9.9.9.9",
        parent_firmware="9.9.9.9",
        country="DE",
    )
    talk = talkback_of(spec, unit, connect, over_webrtc=True)
    return replace(talk, **{"target": TARGET, "start_call": call, "stop_call": call, **changes})


BARE = struct.pack("<I", 3)


async def test_a_talk_asks_for_the_data_call_once_before_its_start() -> None:
    rig = Rig()
    async with rig.talk.open(descriptor()) as speaker:
        assert (speaker.active, speaker.format) == (True, RTC_FORMAT)
        await speaker.send(UNIT)
    packet = rig.log.pop(2)
    assert AESGCM(KEY).decrypt(IV, packet[12:], None) == adts(UNIT)
    assert rig.log == [
        "data call",
        ("data", 1005, 3, BARE),
        ("data", 1006, 3, BARE),
    ]
    assert not speaker.active
    with pytest.raises(UnsupportedError, match="has ended"):
        await speaker.send(UNIT)


async def test_a_talk_on_the_live_call_needs_no_data_call() -> None:
    rig = Rig()
    async with rig.talk.open(descriptor(connect=ConnectType.SINGLE, call=LIVE)):
        pass
    assert rig.log == [
        ("live", 1700, 3, b'{"commandType":1001}'),
        ("live", 1700, 3, b'{"commandType":1002}'),
    ]


async def test_a_data_call_that_does_not_come_up_fails_the_talk_in_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Whatever the call's owner waits for; its own timeout keeps its text."""
    monkeypatch.setattr(talkback_mod, "TALK_DATA_CALL_TIMEOUT", 0.03)
    rig = Rig()

    async def never() -> Route:
        await asyncio.Event().wait()
        raise AssertionError

    async def own_error() -> Route:
        raise DeviceTimeoutError("no answer to the CALL")

    async with asyncio.timeout(5):
        for data_call, text in ((never, "not up within"), (own_error, "no answer to the CALL")):
            rig.talk._data_call = data_call
            with pytest.raises(DeviceTimeoutError, match=text):
                async with rig.talk.open(descriptor()):
                    pytest.fail("the speaker opened")
    assert rig.log == []


@pytest.mark.parametrize(
    ("up", "call", "stopped_on"),
    [("other", DATA, "other"), (None, DATA, "data"), ("other", LIVE, "live")],
    ids=["replaced", "none-up", "live-call"],
)
async def test_the_stop_takes_the_data_call_up_when_it_goes_out(
    up: str | None, call: RtcCommandRoute, stopped_on: str
) -> None:
    """With none up it goes to the one the talk began on, whose own error the talk raises."""
    rig = Rig()
    now: Route | None = rig.data
    rig.talk._data_call_up = lambda: now
    async with rig.talk.open(descriptor(call=call)):
        now = None if up is None else Route(rig.log, up)
    commands = [entry for entry in rig.log if isinstance(entry, tuple)]
    assert [entry[1] for entry in commands] == [1005, 1006]
    assert commands[1][0] == stopped_on


async def test_each_command_takes_its_own_call() -> None:
    rig = Rig()
    async with rig.talk.open(descriptor(start_call=LIVE, stop_call=DATA)):
        pass
    assert [entry[0] for entry in rig.log if isinstance(entry, tuple)] == ["live", "data"]


async def test_no_audio_leaves_before_the_start_is_answered() -> None:
    rig = Rig()
    rig.data.hold = asyncio.Event()
    opened = asyncio.Event()

    async def talk() -> None:
        async with rig.talk.open(descriptor()) as speaker:
            opened.set()
            await speaker.send(UNIT)

    task = asyncio.create_task(talk())
    async with asyncio.timeout(5):
        while len(rig.log) < 2:
            await asyncio.sleep(0)
        assert not opened.is_set()
        rig.data.hold.set()
        await task
    assert [type(entry) for entry in rig.log] == [str, tuple, bytes, tuple]


@pytest.mark.parametrize(
    ("error", "raised"),
    [
        (CommandRejectedError(1005, -114), TalkbackBusyError),
        (CommandRejectedError(1005, -1), CommandRejectedError),
        (DeviceTimeoutError("no answer"), DeviceTimeoutError),
    ],
    ids=["busy", "refused", "silent"],
)
async def test_a_start_not_confirmed_opens_no_speaker_and_the_stop_goes_out(
    error: Exception, raised: type[Exception]
) -> None:
    rig = Rig()
    rig.data.fail[1005] = error
    with pytest.raises(raised) as caught:
        async with rig.talk.open(descriptor()):
            pytest.fail("the speaker opened")
    assert type(caught.value) is raised
    assert [entry[1] for entry in rig.log if isinstance(entry, tuple)] == [1005, 1006]
    async with rig.talk.open(descriptor(call=LIVE)):  # the speaker is free again
        pass


async def test_a_refused_stop_is_raised_as_it_is() -> None:
    rig = Rig()
    rig.data.fail[1006] = CommandRejectedError(1006, -114)
    with pytest.raises(CommandRejectedError) as caught:
        async with rig.talk.open(descriptor()):
            pass
    assert not isinstance(caught.value, TalkbackBusyError)


async def test_a_cancelled_talk_sends_its_stop() -> None:
    rig = Rig()
    opened = asyncio.Event()

    async def talk() -> None:
        async with rig.talk.open(descriptor()):
            opened.set()
            await asyncio.Event().wait()

    task = asyncio.create_task(talk())
    async with asyncio.timeout(5):
        await opened.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert [entry[1] for entry in rig.log if isinstance(entry, tuple)] == [1005, 1006]


@pytest.mark.parametrize(
    ("view", "reason"),
    [
        (View(showing=False), "Open the live view"),
        (View(live_audio=LiveAudio.AAC_ELD), "AAC-ELD"),
        (View(live_audio=None), None),
        (View(live_audio=LiveAudio.AAC_LC), None),
    ],
    ids=["no-picture", "eld", "no-audio", "lc"],
)
async def test_what_a_live_view_must_carry(view: View, reason: str | None) -> None:
    rig = Rig()
    rig.talk._view = view
    if reason is None:
        assert rig.talk.unready_reason() is None
        return
    assert reason in (rig.talk.unready_reason() or "")
    with pytest.raises(UnsupportedError, match=reason):
        async with rig.talk.open(descriptor()):
            pytest.fail("talkback opened")
    assert rig.log == []


async def test_live_audio_turning_aac_eld_ends_the_speaker() -> None:
    rig = Rig()
    async with rig.talk.open(descriptor()) as speaker:
        rig.view.live_audio = LiveAudio.AAC_ELD
        assert not speaker.active
        with pytest.raises(UnsupportedError, match="AAC-ELD"):
            await speaker.send(UNIT)


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"target": (SYNTHETIC.station_sn, 2)}, "descriptor for this live camera"),
        ({"target": None}, "descriptor for this live camera"),
        ({"offered": None}, "no supported WebRTC talkback format"),
        ({"start_call": None}, "no supported WebRTC talkback format"),
        ({"stop": None}, "no supported WebRTC talkback format"),
    ],
)
async def test_a_descriptor_of_another_camera_or_without_a_format_is_refused(
    changes: dict[str, Any], reason: str
) -> None:
    rig = Rig()
    with pytest.raises(UnsupportedError, match=reason):
        async with rig.talk.open(descriptor(**changes)):
            pytest.fail("talkback opened")
    assert rig.log == []


async def test_a_second_talk_on_the_live_view_is_refused() -> None:
    rig = Rig()
    async with rig.talk.open(descriptor()) as speaker:
        with pytest.raises(DeviceBusyError):
            async with rig.talk.open(descriptor()):
                pytest.fail("a second talk opened")
        assert speaker.active


def commands(rig: Rig) -> list[int]:
    return [entry[1] for entry in rig.log if isinstance(entry, tuple)]


async def test_a_camera_takes_one_talk_over_all_views() -> None:
    """Refused before the data call is asked for; another camera is free."""
    one = Rig()
    two = Rig(beside=one)
    async with one.talk.open(descriptor()) as speaker:
        before = list(one.log)
        with pytest.raises(DeviceBusyError, match="already in use on this camera"):
            async with two.talk.open(descriptor()):
                pytest.fail("a second talk opened")
        assert one.log == before
        assert speaker.active
        two.talk._target = (TARGET[0], 5)
        async with two.talk.open(descriptor(target=(TARGET[0], 5))):
            pass
        assert speaker.active
    async with Rig(beside=one).talk.open(descriptor()):
        pass


@pytest.mark.parametrize("ending", ["limit", "closed", "lost", "abandoned"])
async def test_a_talk_ended_in_its_open_context_frees_the_camera_and_leaves_the_next_alone(
    monkeypatch: pytest.MonkeyPatch, ending: str
) -> None:
    """The next talk, on another view (after the limit on the same one), keeps its speaker
    and gets no stop when the first context ends late."""
    one = Rig()
    two = one if ending == "limit" else Rig(beside=one)
    first = one.talk.open(descriptor("T8160"))
    monkeypatch.setattr(devices_talkback, "HALF_DUPLEX_TALK_LIMIT", 0.02)
    async with asyncio.timeout(5):
        old = await first.__aenter__()
        monkeypatch.setattr(devices_talkback, "HALF_DUPLEX_TALK_LIMIT", 60.0)
        if ending == "closed":
            await one.talk.end()
        elif ending == "lost":
            one.view.showing = False
            one.talk.connection_lost()
        elif ending == "abandoned":
            one.talk.abandon()
        while one.speakers:
            await asyncio.sleep(0.005)
        sent = [1005] if ending == "abandoned" else [1005, 1006]
        assert commands(one) == sent
        assert not old.active
        async with two.talk.open(descriptor("T8160")) as speaker:
            await first.__aexit__(None, None, None)
            assert commands(one) == [*sent, 1005]
            assert one.speakers == {TARGET: speaker}
            assert speaker.active
            with pytest.raises(DeviceBusyError):
                async with Rig(beside=one).talk.open(descriptor()):
                    pytest.fail("a third talk opened")
    assert commands(one) == [*sent, 1005, 1006]
    assert one.speakers == {}


async def test_the_camera_stays_taken_until_the_stop_is_answered() -> None:
    one = Rig()
    two = Rig(beside=one)
    async with asyncio.timeout(5):
        async with one.talk.open(descriptor()):
            one.data.hold = asyncio.Event()
            closing = asyncio.create_task(one.talk.end())
            await asyncio.sleep(0)
            with pytest.raises(DeviceBusyError):
                async with two.talk.open(descriptor()):
                    pytest.fail("opened before the stop was answered")
            one.data.hold.set()
            await closing
            async with two.talk.open(descriptor()):
                pass


@pytest.mark.parametrize("ending", ["refused", "silent", "cancelled", "stop-failed"])
async def test_a_failed_talk_frees_the_camera(ending: str) -> None:
    one = Rig()
    two = Rig(beside=one)
    if ending == "stop-failed":  # the data call was lost
        one.data.fail[1006] = CommunicationError("the RTC data call is not up")
    elif ending != "cancelled":
        refused = CommandRejectedError(1005, -1)
        one.data.fail[1005] = refused if ending == "refused" else DeviceTimeoutError("no answer")
    else:
        one.data.hold = asyncio.Event()

    async def talk() -> None:
        async with one.talk.open(descriptor()):
            pass

    async with asyncio.timeout(5):
        task = asyncio.create_task(talk())
        if one.data.hold is not None:
            while not commands(one):
                await asyncio.sleep(0)
            task.cancel()
            one.data.hold.set()
        await asyncio.wait({task})
        assert task.cancelled() or task.exception() is not None
        assert one.speakers == {}
        async with two.talk.open(descriptor()) as speaker:
            assert speaker.active


@pytest.mark.parametrize("ending", ["closed", "lost", "abandoned", "cancelled"])
async def test_a_talk_that_waits_for_the_data_call_frees_the_camera_when_it_ends(
    ending: str,
) -> None:
    """At once, and it sends no start when the call comes up after all. A view that ended
    ends the wait too; an abandoned one leaves the call its own end, which may be the 480
    that ended the view."""
    one = Rig()
    two = Rig(beside=one)
    placed = asyncio.Event()

    left: list[str] = []
    asked = asyncio.Event()

    async def placing() -> Route:
        asked.set()
        try:
            await placed.wait()
        except asyncio.CancelledError:
            left.append("cancelled")
            raise
        return one.data

    one.talk._data_call = placing

    async def talk() -> None:
        async with one.talk.open(descriptor()):
            pytest.fail("the speaker opened")

    async with asyncio.timeout(5):
        task = asyncio.create_task(talk())
        await asked.wait()
        assert one.speakers
        if ending == "closed":
            await one.talk.end()
        elif ending == "lost":
            one.talk.connection_lost()
        elif ending == "abandoned":
            one.talk.abandon()
        else:
            task.cancel()
            await asyncio.wait({task})
        assert one.speakers == {}
        if ending in ("closed", "lost"):
            await asyncio.wait({task})
            with pytest.raises(UnsupportedError, match="The live view"):
                task.result()
        else:
            assert task.done() is (ending == "cancelled")
        assert left == ([] if ending == "abandoned" else ["cancelled"])
        async with two.talk.open(descriptor()) as speaker:
            placed.set()
            await asyncio.wait({task})
            assert commands(one) == [1005]
            assert one.speakers == {TARGET: speaker}
    assert task.cancelled() or isinstance(task.exception(), UnsupportedError)


@pytest.mark.parametrize("answered", [True, False])
async def test_a_live_open_waits_for_the_stops_of_the_talks_before_it(
    monkeypatch: pytest.MonkeyPatch, *, answered: bool
) -> None:
    """Until the stop was answered, and no longer than a stop waits for its answer."""
    rig = Rig()
    async with asyncio.timeout(5):
        await talkback_mod.talks_freed(rig.speakers)  # no talk: no wait
        async with rig.talk.open(descriptor()):
            rig.data.hold = asyncio.Event()
            rig.talk.connection_lost()
            if not answered:
                monkeypatch.setattr(talkback_mod, "REPLY_TIMEOUT", 0.05)
            waiting = asyncio.create_task(talkback_mod.talks_freed(rig.speakers))
            await asyncio.sleep(0.02)
            assert not waiting.done()
            if answered:
                rig.data.hold.set()
            async with asyncio.timeout(1):
                await waiting
            assert (rig.speakers == {}) is answered
            rig.data.hold.set()


async def test_each_talk_logs_its_own_end_once(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger=talkback_mod.__name__)
    rig = Rig()
    async with rig.talk.open(descriptor()) as speaker:
        await speaker.send(UNIT)
        rig.talk.connection_lost()
        while rig.speakers:
            await asyncio.sleep(0)
        async with rig.talk.open(descriptor()) as again:
            await again.send(UNIT)
            await again.send(UNIT)
    lines = [r.getMessage() for r in caplog.records]
    assert ["1 audio packets" in lines[0], "2 audio packets" in lines[1]] == [True, True]
    assert len(lines) == 2


async def test_a_press_ends_at_its_limit_with_one_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    rig = Rig()
    press = descriptor("T8160")
    assert (press.push_to_talk, press.talk_limit) == (True, 60.0)
    monkeypatch.setattr(devices_talkback, "HALF_DUPLEX_TALK_LIMIT", 0.05)
    async with asyncio.timeout(5):
        async with rig.talk.open(press) as speaker:
            while ("data", 1006, 3, BARE) not in rig.log:
                await asyncio.sleep(0.01)
            assert not speaker.active
            with pytest.raises(UnsupportedError, match="limit"):
                await speaker.send(UNIT)
    assert [entry[1] for entry in rig.log if isinstance(entry, tuple)] == [1005, 1006]


async def test_closing_the_view_ends_the_talk_with_one_stop() -> None:
    rig = Rig()
    async with rig.talk.open(descriptor()) as speaker:
        await rig.talk.end()
        assert rig.log[-1] == ("data", 1006, 3, BARE)
        with pytest.raises(UnsupportedError, match="live view was closed"):
            await speaker.send(UNIT)
    assert [entry[1] for entry in rig.log if isinstance(entry, tuple)] == [1005, 1006]
    assert rig.talk.unready_reason() is not None
    await rig.talk.end()  # no talk under way


async def test_a_view_dropped_without_its_stop_sends_no_talk_stop() -> None:
    rig = Rig()
    async with rig.talk.open(descriptor()) as speaker:
        rig.talk.abandon()
        assert not speaker.active
    assert [entry[1] for entry in rig.log if isinstance(entry, tuple)] == [1005]


@pytest.mark.parametrize("reported", [False, True])
async def test_the_end_of_a_talk_logs_what_left_and_what_the_device_reported(
    caplog: pytest.LogCaptureFixture, *, reported: bool
) -> None:
    caplog.set_level(logging.INFO, logger=talkback_mod.__name__)
    rig = Rig()
    async with rig.talk.open(descriptor()) as speaker:
        await speaker.send(UNIT)
        await speaker.send(UNIT)
        if reported:
            rig.talk.rtcp(report(header(rig.log[-1])[2]))
    (line,) = [r.getMessage() for r in caplog.records]
    assert "talkback on channel 3 ended: 2 audio packets sent (246 bytes)" in line
    assert ("reported none of them" in line) is not reported
    caplog.clear()
    async with rig.talk.open(descriptor()):  # each talk counts its own
        pass
    (line,) = [r.getMessage() for r in caplog.records]
    assert "0 audio packets sent (0 bytes)" in line
    assert "reported none of them" in line


def report(highest: int) -> bytes:
    """A receiver report of the device on the client's audio."""
    return struct.pack("!BBHI", 0x81, 201, 7, 0x0A) + _block(SSRC, highest)


def last_line(caplog: pytest.LogCaptureFixture) -> str:
    return caplog.records[-1].getMessage()


@pytest.mark.parametrize("first", [0x7000, 0xFFFE, 0x10005], ids=["plain", "wrap", "wrapped"])
@pytest.mark.parametrize(
    ("offset", "heard"),
    [(-1, False), (0, True), (2, True), (3, False)],
    ids=["earlier-talk", "first", "last", "not-sent"],
)
async def test_only_a_report_that_names_a_packet_of_the_talk_shows_it_heard(
    caplog: pytest.LogCaptureFixture, *, first: int, offset: int, heard: bool
) -> None:
    """Three packets from ``first`` on, over the wrap of the 16-bit number too; the device
    counts wraps above bit 16."""
    caplog.set_level(logging.INFO, logger=talkback_mod.__name__)
    rig = Rig()
    rig.sender._sequence = first
    async with rig.talk.open(descriptor()) as speaker:
        for _ in range(3):
            await speaker.send(UNIT)
        rig.talk.rtcp(report(first + offset))
    assert ("the device reported receiving" in last_line(caplog)) is heard
    assert ("reported none of them yet" in last_line(caplog)) is not heard


async def test_a_report_stays_with_the_talk_it_came_in(caplog: pytest.LogCaptureFixture) -> None:
    """The last packet of a talk, reported in it and again in the next one."""
    caplog.set_level(logging.INFO, logger=talkback_mod.__name__)
    rig = Rig()
    async with rig.talk.open(descriptor()) as speaker:
        await speaker.send(UNIT)
        last = header(rig.log[-1])[2]
        rig.talk.rtcp(report(last))
        rig.talk.rtcp(report(0))  # a later report without a number takes nothing back
    assert "the device reported receiving" in last_line(caplog)
    async with rig.talk.open(descriptor()) as speaker:
        await speaker.send(UNIT)
        rig.talk.rtcp(report(last))
    assert "reported none of them yet" in last_line(caplog)


@pytest.mark.parametrize("stuck", [0, 0x7000], ids=["nothing-received", "stuck"])
async def test_a_number_that_does_not_move_never_shows_a_long_talk_heard(
    caplog: pytest.LogCaptureFixture, stuck: int
) -> None:
    """The talk passes the number again after 65536 packets, while the device repeats it."""
    caplog.set_level(logging.INFO, logger=talkback_mod.__name__)
    rig = Rig()
    rig.sender._sequence = stuck + 1
    async with rig.talk.open(descriptor()):
        rig.talk.rtcp(report(stuck))
        rig.sender._sequence += 0x10010
        rig.sender.packets += 0x10010
        rig.talk.rtcp(report(stuck))
    assert "reported none of them yet" in last_line(caplog)


async def test_a_talk_that_leaves_as_its_view_closes_sends_one_stop() -> None:
    rig = Rig()
    opened, leave = asyncio.Event(), asyncio.Event()

    async def talk() -> None:
        async with rig.talk.open(descriptor()):
            opened.set()
            await leave.wait()

    async with asyncio.timeout(5):
        task = asyncio.create_task(talk())
        await opened.wait()
        rig.data.hold = asyncio.Event()  # the stop's answer is still to come
        leave.set()
        while len(rig.log) < 3:
            await asyncio.sleep(0)
        closing = asyncio.create_task(rig.talk.end())
        await asyncio.sleep(0)
        assert not closing.done()  # the live stop waits for the talk's
        rig.data.hold.set()
        await asyncio.gather(task, closing)
    assert [entry[1] for entry in rig.log if isinstance(entry, tuple)] == [1005, 1006]


async def test_an_oversized_unit_is_dropped_and_an_empty_one_raises() -> None:
    rig = Rig()
    async with rig.talk.open(descriptor()) as speaker:
        await speaker.send(bytes(769))
        with pytest.raises(ValueError, match="access unit"):
            await speaker.send(b"")
        assert rig.sender.packets == 0
        await speaker.send(bytes(768))
        assert rig.sender.packets == 1


def test_the_wait_for_an_answer_is_the_p2p_one() -> None:
    assert REPLY_TIMEOUT == p2p_session.TALKBACK_REPLY_TIMEOUT
