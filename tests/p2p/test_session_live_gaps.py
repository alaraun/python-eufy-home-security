"""Quiet gaps in a live stream, and the order of a live stop and the next command.

A live stream that goes quiet waits for media, as the eufy app's player does: after
``MEDIA_LIVE_WAIT`` its held last frame is delivered and the stream stays open; it ends
only after ``MEDIA_LIVE_IDLE_TIMEOUT`` without media. A live stop is a command like any
other: the next command on the session goes out after its receipt, bounded by
``MEDIA_STOP_RECEIPT_WAIT``.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import AsyncIterator
from typing import Any

import pytest

import eufy_home_security.p2p.session as session_mod
from eufy_home_security.exceptions import StationUnreachableError
from eufy_home_security.p2p.did import static_key
from eufy_home_security.p2p.media import MediaDecoder, MediaFrame, MediaKind, generate_media_rsa_key
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.p2p.session.media_stream import MediaStream
from eufy_home_security.p2p.xzyh import FrameType
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import (
    MEDIA_AUDIO,
    MEDIA_KEYFRAME,
    MEDIA_PFRAME,
    FakeStation,
    audio_record,
    media_keyframe,
    video_record,
)
from tests.p2p.test_session import RsaProvider

STANDALONE_SN = "T8170P2000054321"


@pytest.fixture
async def station() -> AsyncIterator[FakeStation]:
    fake = FakeStation()
    fake.serial = STANDALONE_SN
    fake.static_key = static_key(STANDALONE_SN, fake.did)
    await fake.start()
    yield fake
    fake.stop()


@pytest.fixture
def short_live(monkeypatch: pytest.MonkeyPatch) -> None:
    """Live waits shortened; the playback idle end is shorter still, so a live stream
    that ended on it would end inside every gap these tests make."""
    monkeypatch.setattr(session_mod, "MEDIA_LIVE_WAIT", 0.15)
    monkeypatch.setattr(session_mod, "MEDIA_LIVE_IDLE_TIMEOUT", 1.5)
    monkeypatch.setattr(session_mod, "MEDIA_IDLE_TIMEOUT", 0.1)
    monkeypatch.setattr(session_mod, "MEDIA_DRAIN_GAP", 0.05)
    monkeypatch.setattr(session_mod, "MEDIA_LIVE_FIRST_FRAME_TIMEOUT", 3.0)


def _session(station: FakeStation) -> StationSession:
    async def provider(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", station.ecc_private_key_hex)

    return StationSession(STANDALONE_SN, provider, host="127.0.0.1", port=station.discovery_port)


async def _until(predicate: object, timeout: float = 3.0) -> None:
    assert callable(predicate)
    async with asyncio.timeout(timeout):
        while not predicate():
            await asyncio.sleep(0.01)


def test_the_live_waits_are_the_apps() -> None:
    """The eufy app's player waits 3 s, then fails a live view after 25 s more without
    media (28 s in all) and fails one that shows no frame within 25 s; a command such as
    the stop holds the device's command queue up to 20 s for its receipt."""
    assert session_mod.MEDIA_LIVE_WAIT == 3.0
    assert session_mod.MEDIA_LIVE_IDLE_TIMEOUT == session_mod.MEDIA_LIVE_WAIT + 25.0
    assert session_mod.MEDIA_LIVE_FIRST_FRAME_TIMEOUT == 25.0
    assert session_mod.MEDIA_STOP_RECEIPT_WAIT == 20.0
    # A playback keeps its own short fallback end.
    assert session_mod.MEDIA_IDLE_TIMEOUT == 3.0


async def test_a_live_stream_waits_through_a_quiet_gap(
    station: FakeStation, short_live: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Media that pauses longer than the wait and then resumes keeps the stream open:
    the frame held at the pause is delivered during it, and frames after the gap follow
    on the same stream."""
    # Margins wide against a loaded host: the wait is 80 frame intervals, the pause 4
    # waits, and the bounds asserted about half of each.
    monkeypatch.setattr(session_mod, "MEDIA_LIVE_WAIT", 0.4)
    monkeypatch.setattr(session_mod, "MEDIA_LIVE_IDLE_TIMEOUT", 4.0)
    station.live_pause = (12, 1.6)
    session = _session(station)
    try:
        await session.async_start()
        stream = await session.async_open_live(channel=0)
        arrivals: list[tuple[float, int, MediaFrame]] = []
        async with asyncio.timeout(8):
            async for frame in stream:
                arrivals.append((time.monotonic(), station.media_frames_sent, frame))
                if station.media_frames_sent >= 20 and frame.kind is MediaKind.VIDEO:
                    break
        assert not stream.closed, "the gap did not end the stream"
        assert stream.stalls == 1
        # Read while the station is paused (12 frames sent): the frames its last records
        # completed, then the held one at the wait; the next video comes after the pause.
        paused = [(at, f) for at, sent, f in arrivals if sent == 12]
        held = [at for at, f in paused if f.kind is MediaKind.VIDEO][-1]
        resumed = next(at for at, sent, f in arrivals if sent > 12 and f.kind is MediaKind.VIDEO)
        assert held - paused[0][0] >= 0.2, "the held frame went out at the wait"
        assert resumed - held >= 0.7, "well before media resumed"
        await stream.aclose()
    finally:
        await session.async_close()


async def test_a_gap_right_after_the_first_keyframe_delivers_it_at_the_wait(
    station: FakeStation, short_live: None
) -> None:
    """A device that pauses right after its first keyframe: the keyframe is delivered at
    the wait, not when media resumes or the first-frame timeout ends."""
    station.live_pause = (1, 1.5)
    session = _session(station)
    try:
        await session.async_start()
        opened = time.monotonic()
        stream = await session.async_open_live(channel=0)
        async with asyncio.timeout(3):
            frame = await anext(stream)
        assert frame.is_keyframe
        assert time.monotonic() - opened < 1.0
        assert stream.stalls == 1
        assert station.media_frames_sent == 1, "media has not resumed yet"
        await stream.aclose()
    finally:
        await session.async_close()


async def test_a_live_stream_ends_after_its_idle_timeout(
    station: FakeStation, short_live: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A gap past ``MEDIA_LIVE_IDLE_TIMEOUT`` ends the stream (``ended``), its held frame
    delivered first, and the stop goes out."""
    monkeypatch.setattr(session_mod, "MEDIA_LIVE_IDLE_TIMEOUT", 0.5)
    station.live_pause = (8, 5.0)
    session = _session(station)
    try:
        await session.async_start()
        stream = await session.async_open_live(channel=0)
        started = time.monotonic()
        async with asyncio.timeout(4):
            frames = [frame async for frame in stream]
        assert stream.ended
        assert not stream.end_frame
        assert time.monotonic() - started >= 0.5
        assert sum(f.kind is MediaKind.VIDEO for f in frames) >= 8
        await _until(lambda: station.bare_stops == 1)
    finally:
        await session.async_close()


async def test_the_held_frame_goes_out_at_the_wait_and_the_stream_stays_open(
    station: FakeStation, caplog: pytest.LogCaptureFixture
) -> None:
    """At the wait the held frame and the audio behind it are delivered; the stream is
    not closed. A record without a start code after the gap cannot join a frame already
    delivered: it is dropped and video resumes at the next keyframe. The wait and the
    resume are logged once each."""
    _, rsa_key = generate_media_rsa_key()
    session = _session(station)
    stream = MediaStream(
        session,
        command=1003,
        channel=0,
        decoder=MediaDecoder(rsa_key),
        stop_body=None,
        first_frame_timeout=1.0,
        idle_timeout=2.0,
        wait_timeout=0.1,
    )
    key = media_keyframe(rsa_key.public_key(), bytes(range(16)))
    stream._feed(FrameType.VIDEO_FRAME, video_record(key, keyframe=True))
    stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
    stream._feed(FrameType.AUDIO_FRAME, audio_record(MEDIA_AUDIO))
    logger = "eufy_home_security.p2p.session.media_stream"
    with caplog.at_level(logging.DEBUG, logger=logger):
        assert (await anext(stream)).data == MEDIA_KEYFRAME
        started = time.monotonic()
        held = await anext(stream)
        assert held.data == MEDIA_PFRAME
        assert time.monotonic() - started >= 0.08
        assert (await anext(stream)).kind is MediaKind.AUDIO
        assert not stream.closed
        assert not stream.ended
        assert stream.stalls == 1
        stream._feed(FrameType.VIDEO_FRAME, video_record(b"\x41\x9a" + bytes(20), keyframe=False))
        stream._feed(FrameType.VIDEO_FRAME, video_record(key, keyframe=True))
        stream._feed(FrameType.VIDEO_FRAME, video_record(MEDIA_PFRAME, keyframe=False))
        assert (await anext(stream)).data == MEDIA_KEYFRAME
        # A second gap is a second wait.
        assert (await anext(stream)).data == MEDIA_PFRAME
        assert stream.stalls == 2
        assert not stream.closed
    waits = [r for r in caplog.records if "waiting for media" in r.getMessage()]
    resumes = [r for r in caplog.records if "resumed after" in r.getMessage()]
    assert (len(waits), len(resumes)) == (2, 1)
    await stream.aclose()
    await session.async_close()


async def test_a_reopen_waits_for_the_stops_receipt(station: FakeStation, short_live: None) -> None:
    """A live open right after a stop goes out only once the stop's receipt came: a
    device still stopping would lose it."""
    station.stop_receipt_delay = 0.6
    station.live_open_lost_while_stopping = True
    session = _session(station)
    try:
        await session.async_start()
        first = await session.async_open_live(channel=0)
        async with asyncio.timeout(3):
            assert (await anext(first)).kind is MediaKind.VIDEO
        await first.aclose()
        async with asyncio.timeout(3):
            again = await session.async_open_live(channel=0)
            frame = await anext(again)
        assert frame.is_keyframe
        assert station.opens_while_stopping == 0
        assert station.stop_receipts_sent == 1
        await again.aclose()
    finally:
        await session.async_close()


async def test_any_command_after_a_stop_waits_for_its_receipt(
    station: FakeStation, short_live: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stop holds the session's next command of any kind, not only an open."""
    monkeypatch.setattr(session_mod, "PARAM_SETTLE", 0.05)
    station.stop_receipt_delay = 0.8
    session = _session(station)
    try:
        await session.async_start()
        stream = await session.async_open_live(channel=0)
        async with asyncio.timeout(3):
            await anext(stream)
        await stream.aclose()
        stopped = time.monotonic()
        # A receipt of another frame type does not answer the stop.
        station.send_receipt(FrameType.DOORBELL_PAYLOAD, 0)
        await session.async_get_params()
        assert time.monotonic() - stopped >= 0.7
        assert station.stop_receipts_sent == 1
    finally:
        await session.async_close()


async def test_a_stop_without_a_receipt_holds_the_next_command_only_so_long(
    station: FakeStation,
    short_live: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """With no receipt for the stop, the next command waits ``MEDIA_STOP_RECEIPT_WAIT``
    and then goes out; the commands after it do not wait again or log it again."""
    monkeypatch.setattr(session_mod, "MEDIA_STOP_RECEIPT_WAIT", 0.3)
    station.stop_receipt_delay = None
    session = _session(station)
    try:
        await session.async_start()
        stream = await session.async_open_live(channel=0)
        async with asyncio.timeout(3):
            await anext(stream)
        await stream.aclose()
        stopped = time.monotonic()
        async with asyncio.timeout(3):
            again = await session.async_open_live(channel=0)
            assert (await anext(again)).is_keyframe
        assert time.monotonic() - stopped >= 0.25
        monkeypatch.setattr(session_mod, "PARAM_SETTLE", 0.05)
        caplog.clear()
        with caplog.at_level(logging.DEBUG, logger="eufy_home_security.p2p.session"):
            await session.async_get_params()
            await session.async_get_params()
        gave_up = [r for r in caplog.records if "no receipt for the live stop" in r.getMessage()]
        assert gave_up == []
        await again.aclose()
    finally:
        await session.async_close()


async def test_a_lost_link_drops_the_wait_for_the_stops_receipt(
    station: FakeStation, short_live: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stop whose link is lost before its receipt holds nothing on the next link."""
    monkeypatch.setattr(session_mod, "PARAM_SETTLE", 0.05)
    station.stop_receipt_delay = None
    session = _session(station)
    try:
        await session.async_start()
        stream = await session.async_open_live(channel=0)
        async with asyncio.timeout(3):
            await anext(stream)
        await stream.aclose()
        await _until(lambda: station.bare_stops == 1)
        station.send_close()
        await _until(lambda: not session.connected)
        async with asyncio.timeout(5):
            await session.async_get_params()
    finally:
        await session.async_close()


async def _stopped_live(session: StationSession, station: FakeStation) -> float:
    """Open a live stream, read a frame, close it; returns when its stop went out."""
    await session.async_start()
    stream = await session.async_open_live(channel=0)
    async with asyncio.timeout(3):
        await anext(stream)
    await stream.aclose()
    stopped = time.monotonic()
    await _until(lambda: station.bare_stops >= 1)
    return stopped


async def test_a_lost_link_releases_a_command_waiting_for_the_stops_receipt(
    station: FakeStation, short_live: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A command already waiting for the stop's receipt when the link drops goes on at
    the loss, not at the end of ``MEDIA_STOP_RECEIPT_WAIT``."""
    monkeypatch.setattr(session_mod, "PARAM_SETTLE", 0.05)
    monkeypatch.setattr(session_mod, "MEDIA_STOP_RECEIPT_WAIT", 6.0)
    station.stop_receipt_delay = None
    session = _session(station)
    try:
        await _stopped_live(session, station)
        waiting = asyncio.create_task(session.async_get_params())
        await asyncio.sleep(0.3)
        assert not waiting.done(), "the command waits for the stop's receipt"
        lost = time.monotonic()
        station.send_close()
        async with asyncio.timeout(4):
            await asyncio.wait({waiting})
        assert time.monotonic() - lost < 3.0
        waiting.exception()  # the link loss may fail it: either way it was let go
    finally:
        await session.async_close()


async def test_a_stop_whose_send_failed_holds_nothing(
    station: FakeStation, short_live: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stop that did not go out has no receipt to wait for: the next command goes out
    at once."""
    monkeypatch.setattr(session_mod, "PARAM_SETTLE", 0.05)
    monkeypatch.setattr(session_mod, "MEDIA_STOP_RECEIPT_WAIT", 3.0)
    session = _session(station)
    try:
        await session.async_start()
        stream = await session.async_open_live(channel=0)
        async with asyncio.timeout(3):
            await anext(stream)
        send = session._send_secure

        def refuse_the_stop(plaintext: bytes, **kwargs: Any) -> int:
            if kwargs.get("frame_type") == FrameType.STOP_REALTIME_MEDIA:
                raise StationUnreachableError("the link is going")
            return send(plaintext, **kwargs)

        monkeypatch.setattr(session, "_send_secure", refuse_the_stop)
        await stream.aclose()
        stopped = time.monotonic()
        await session.async_get_params()
        assert time.monotonic() - stopped < 1.5
        assert station.bare_stops == 0
    finally:
        await session.async_close()


async def test_device_ping_answers_go_out_while_a_stop_waits_for_its_receipt(
    station: FakeStation, short_live: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Answers to the device's 1152 pings are not commands: they go out while the stop's
    receipt is still due."""
    monkeypatch.setattr(session_mod, "MEDIA_STOP_RECEIPT_WAIT", 6.0)
    monkeypatch.setattr(session_mod, "PARAM_SETTLE", 0.05)
    station.stop_receipt_delay = None
    station.device_ping_every = 0.1
    station.device_ping_close_after = 1000
    session = _session(station)
    try:
        stopped = await _stopped_live(session, station)
        answered = station.device_ping_replies
        async with asyncio.timeout(3):
            await _until(lambda: station.device_ping_replies >= answered + 3)
        assert time.monotonic() - stopped < 3.0
        assert session._media_slot._stop is not None, "the stop's receipt is still due"
    finally:
        await session.async_close()


async def test_a_stop_without_a_receipt_is_logged_at_info_once_per_session(
    station: FakeStation,
    short_live: None,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The first stop of a session that gets no receipt within the wait is logged at INFO
    (the next command waited the whole wait); later ones at DEBUG only."""
    monkeypatch.setattr(session_mod, "MEDIA_STOP_RECEIPT_WAIT", 0.2)
    monkeypatch.setattr(session_mod, "PARAM_SETTLE", 0.05)
    station.stop_receipt_delay = None
    session = _session(station)
    logger = "eufy_home_security.p2p.session"
    try:
        with caplog.at_level(logging.DEBUG, logger=logger):
            await _stopped_live(session, station)
            await session.async_get_params()
            stream = await session.async_open_live(channel=0)
            async with asyncio.timeout(3):
                await anext(stream)
            await stream.aclose()
            await session.async_get_params()
    finally:
        await session.async_close()
    gave_up = [r for r in caplog.records if "no receipt for the live stop" in r.getMessage()]
    assert [r.levelno for r in gave_up] == [logging.INFO, logging.DEBUG]
    assert "within 0.2s" in gave_up[0].getMessage()


def _rsa_session(station: FakeStation) -> StationSession:
    """A session to ``station`` on the RSA handshake, its stop receipts withheld."""
    station.conn_init_version = 1
    station.static_key_session = True
    station.cipher_id = 1
    station.stop_receipt_delay = None
    return StationSession(
        STANDALONE_SN,
        RsaProvider(station, rsa_key=False),
        host="127.0.0.1",
        port=station.discovery_port,
    )


async def test_on_an_rsa_session_a_stop_given_up_leaves_the_next_result_to_the_next_stop(
    station: FakeStation, short_live: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stop whose result did not come within the wait no longer awaits one: the next
    stop's prompt result answers that stop, and the command after it goes out at once."""
    monkeypatch.setattr(session_mod, "MEDIA_STOP_RECEIPT_WAIT", 0.3)
    monkeypatch.setattr(session_mod, "PARAM_SETTLE", 0.05)
    session = _rsa_session(station)
    try:
        await _stopped_live(session, station)  # its result never comes
        await session.async_get_params()  # waits the stop's wait out
        monkeypatch.setattr(session_mod, "MEDIA_STOP_RECEIPT_WAIT", 6.0)
        station.stop_receipt_delay = 0.0
        stream = await session.async_open_live(channel=0)
        async with asyncio.timeout(3):
            await anext(stream)
        await stream.aclose()
        stopped = time.monotonic()
        await _until(lambda: station.stop_receipts_sent == 1)
        async with asyncio.timeout(4):
            await session.async_get_params()
        assert time.monotonic() - stopped < 3.0
    finally:
        await session.async_close()


async def test_on_an_rsa_session_only_the_stops_own_result_answers_it(
    station: FakeStation, short_live: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An RSA session binds each result to its send: the result of an earlier send of the
    stop's frame type, still awaiting it, does not answer the stop; the stop's own
    result then does."""
    monkeypatch.setattr(session_mod, "MEDIA_STOP_RECEIPT_WAIT", 6.0)
    monkeypatch.setattr(session_mod, "PARAM_SETTLE", 0.05)
    session = _rsa_session(station)
    try:
        await session.async_start()
        stream = await session.async_open_live(channel=0)
        async with asyncio.timeout(3):
            await anext(stream)
        link = session._p2p
        assert link is not None
        link._result_slot += 1  # an earlier send of the stop's type awaiting its result
        link._results_due.setdefault(FrameType.STOP_REALTIME_MEDIA, []).append(
            (time.monotonic() + session_mod.RSA_RESULT_WINDOW, link._result_slot)
        )
        await stream.aclose()
        await _until(lambda: station.bare_stops == 1)
        station.send_receipt(FrameType.STOP_REALTIME_MEDIA, 0)  # the earlier send's result
        waiting = asyncio.create_task(session.async_get_params())
        await asyncio.sleep(0.4)
        assert not waiting.done(), "an earlier send's result does not answer the stop"
        answered = time.monotonic()
        station.send_receipt(FrameType.STOP_REALTIME_MEDIA, 0)
        async with asyncio.timeout(3):
            await waiting
        assert time.monotonic() - answered < 2.0
    finally:
        await session.async_close()
