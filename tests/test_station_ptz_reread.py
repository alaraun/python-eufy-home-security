"""The preset re-read after a live or preset image of a pan/tilt camera: it goes out on the
running stream, before the stream's stop, so the job never waits for that stop's receipt."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import datetime
from typing import Any

import pytest

import eufy_home_security.p2p.session as session_mod
import eufy_home_security.p2p.session.media_stream as media_stream_mod
import eufy_home_security.station as station_mod
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.events import (
    CameraBusyChanged,
    Event,
    EventSource,
    PresetsChanged,
    SecurityEvent,
)
from eufy_home_security.images import CameraImage, ImageSource
from eufy_home_security.p2p.did import static_key
from eufy_home_security.p2p.session import P2PCredentials, StationSession
from eufy_home_security.station import Station
from eufy_home_security.testing import SYNTHETIC, FakeStation

SN = "T8170P2000054321"
REJECTED = -1


@pytest.fixture
async def fake() -> AsyncIterator[FakeStation]:
    station = FakeStation()
    station.serial = SN
    station.static_key = static_key(SN, station.did)
    await station.start()
    yield station
    station.stop()


@pytest.fixture
async def ptz(fake: FakeStation) -> AsyncIterator[Station]:
    """A standalone T8170 (pan/tilt with presets) on ``fake``, its parameters read once."""

    async def credentials(*, refresh: bool, cipher_id: int | None = None) -> P2PCredentials:
        return P2PCredentials(SYNTHETIC.account_id, "user", fake.ecc_private_key_hex)

    session = StationSession(SN, credentials, host="127.0.0.1", port=fake.discovery_port)
    device = CloudDevice(
        device_sn=SN,
        device_type=18,
        name="PTZ",
        p2p_did=SYNTHETIC.did,
        station_sn=SN,
        channel=0,
    )
    station = Station(device, session)
    await station.async_update()
    yield station
    await station.async_close()


@pytest.fixture(autouse=True)
def short_settle(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(station_mod, "SETTLE_STANDALONE", 0.1)
    monkeypatch.setattr(station_mod, "FULL_RESOLUTION_TIMEOUT", 0.3)


def _detection() -> SecurityEvent:
    return SecurityEvent(
        source=EventSource.CLOUD,
        station_sn=SN,
        device_sn=SN,
        msg_type=18,
        event_type=3102,
        event_time_ms=int(datetime.now().astimezone().timestamp() * 1000),
    )


Job = Callable[[Station], Awaitable[CameraImage]]

JOBS: dict[str, Job] = {
    "preset-image": lambda st: st.async_preset_image(SN, 1, settle=0.1),
    "camera-live": lambda st: st.async_camera_image(SN, ImageSource.LIVE),
    "camera-live-full": lambda st: st.async_camera_image(
        SN, ImageSource.LIVE, full_resolution=True
    ),
    "event-live": lambda st: st.async_event_image(_detection(), ImageSource.LIVE),
    "event-live-full": lambda st: st.async_event_image(
        _detection(), ImageSource.LIVE, full_resolution=True
    ),
}


def _wire_log(fake: FakeStation, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """``"query"`` per 6034 and ``"stop"`` per live stop, in the order ``fake`` got them."""
    log: list[str] = []
    on_payload, on_stop = fake._on_doorbell_payload, fake._stop_receipt

    def payload(obj: dict[str, Any], subheader: bytes) -> None:
        if obj.get("commandType") == 6034:
            log.append("query")
        on_payload(obj, subheader)

    def stop(ftype: int) -> None:
        log.append("stop")
        on_stop(ftype)

    monkeypatch.setattr(fake, "_on_doorbell_payload", payload)
    monkeypatch.setattr(fake, "_stop_receipt", stop)
    return log


@pytest.mark.parametrize("job", list(JOBS), ids=list(JOBS))
async def test_the_reread_goes_out_before_the_stop_so_no_stop_wait(
    ptz: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch, job: str
) -> None:
    """A device that never receipts its live stop: the job reads the slots on the running
    stream and returns without waiting ``MEDIA_STOP_RECEIPT_WAIT`` for the stop."""
    monkeypatch.setattr(session_mod, "MEDIA_STOP_RECEIPT_WAIT", 30.0)
    fake.stop_receipt_delay = None
    events: list[Event] = []
    ptz.subscribe(events.append)
    log = _wire_log(fake, monkeypatch)

    async with asyncio.timeout(3):
        image = await JOBS[job](ptz)

    assert image.source is ImageSource.LIVE
    assert fake.preset_queries_while_streaming == [True]
    assert log == ["query", "stop"]
    # The answer was in before the capture let the camera go.
    order = [type(e) for e in events if isinstance(e, PresetsChanged | CameraBusyChanged)]
    assert order == [CameraBusyChanged, PresetsChanged, CameraBusyChanged]
    assert ptz.presets(SN) is not None


async def test_a_preset_image_after_a_view_waits_for_one_stop_only(
    ptz: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A view ended just before: the go-to waits for that view's stop, and the re-read
    adds no second wait for the preset stream's own stop."""
    wait = 1.0
    monkeypatch.setattr(session_mod, "MEDIA_STOP_RECEIPT_WAIT", wait)
    fake.stop_receipt_delay = None
    stream = await ptz.async_open_live(SN)
    async with stream:
        await anext(aiter(stream))

    started = time.monotonic()
    async with asyncio.timeout(2 * wait + 2):
        await ptz.async_preset_image(SN, 1, settle=0.1)
    elapsed = time.monotonic() - started

    assert wait - 0.05 <= elapsed < 2 * wait
    assert fake.preset_queries_while_streaming == [True]


async def test_the_reread_reports_only_changed_slots(ptz: Station, fake: FakeStation) -> None:
    events: list[Event] = []
    ptz.subscribe(events.append)

    def changes() -> list[PresetsChanged]:
        return [e for e in events if isinstance(e, PresetsChanged)]

    await ptz.async_camera_image(SN, ImageSource.LIVE)
    assert len(changes()) == 1
    await ptz.async_camera_image(SN, ImageSource.LIVE)
    assert len(changes()) == 1  # the same slots: no event
    fake.preset_points[4]["enable"] = 1
    await ptz.async_preset_image(SN, 1, settle=0.1)
    assert len(changes()) == 2
    assert [s.index for s in changes()[-1].presets if s.enabled] == [0, 1, 2, 4]
    assert fake.preset_queries_while_streaming == [True, True, True]


@pytest.mark.parametrize("job", ["preset-image", "camera-live"])
async def test_a_failing_reread_still_returns_the_image(
    ptz: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch, job: str
) -> None:
    def code() -> int:
        return REJECTED if fake.doorbell_payloads[-1].get("commandType") == 6034 else 0

    monkeypatch.setattr(fake, "doorbell_receipt_code", code)

    async with asyncio.timeout(5):
        image = await JOBS[job](ptz)

    assert image.source is ImageSource.LIVE
    assert ptz.presets(SN) is None
    assert [b["commandType"] for b in fake.doorbell_payloads].count(6034) == 1  # refused
    assert not ptz.is_capturing(SN)


async def test_the_next_command_still_waits_for_the_streams_stop(
    ptz: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The wait moved, not lost: the stop goes out after the re-read, and the next command
    waits for its receipt."""
    monkeypatch.setattr(session_mod, "MEDIA_STOP_RECEIPT_WAIT", 30.0)
    fake.stop_receipt_delay = 0.4

    await ptz.async_camera_image(SN, ImageSource.LIVE)
    assert fake.stop_receipts_sent == 0
    started = time.monotonic()
    async with asyncio.timeout(5):
        await ptz.async_refresh_presets(SN)

    assert time.monotonic() - started >= 0.3
    assert fake.stop_receipts_sent == 1
    assert fake.preset_queries_while_streaming == [True, False]


@pytest.mark.parametrize("job", ["camera-live", "preset-image"])
async def test_a_busy_reread_keeps_its_unread_stream_open(
    ptz: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch, job: str
) -> None:
    """A supervised session (as in Home Assistant) and a camera answering the read busy
    three times: nobody reads the stream meanwhile and its queue fills, yet the session
    does not reclaim it, so no live stop goes out during the read and the busy retries
    wait for no stop's receipt."""
    await ptz.session.async_start(probe_every=60.0, stale_after=120.0)
    delay = 0.8
    monkeypatch.setattr(station_mod, "PTZ_BUSY_DELAY", delay)
    monkeypatch.setattr(session_mod, "MEDIA_STOP_RECEIPT_WAIT", 6.0)
    monkeypatch.setattr(media_stream_mod, "MEDIA_QUEUE_FRAMES", 20)
    fake.stop_receipt_delay = None
    log: list[str] = []
    on_stop, real_code = fake._stop_receipt, fake.doorbell_receipt_code

    def stop(ftype: int) -> None:
        log.append("stop")
        on_stop(ftype)

    def code() -> int:
        if fake.doorbell_payloads[-1].get("commandType") == 6034:
            log.append("query")
            if log.count("query") <= 3:
                return station_mod.PTZ_BUSY_CODE
        return real_code()

    monkeypatch.setattr(fake, "_stop_receipt", stop)
    monkeypatch.setattr(fake, "doorbell_receipt_code", code)

    started = time.monotonic()
    async with asyncio.timeout(15):
        image = await JOBS[job](ptz)
    elapsed = time.monotonic() - started

    assert image.source is ImageSource.LIVE
    assert log == ["query"] * 4 + ["stop"]
    assert fake.preset_queries_while_streaming == [True]  # the one taken
    assert ptz.session._media_counters.dropped_for_reader > 0  # the queue did fill
    assert ptz.presets(SN) is not None
    # three busy pauses and the round trips, no MEDIA_STOP_RECEIPT_WAIT among them
    assert elapsed < 3 * delay + 2.0, f"job took {elapsed:.2f}s"


@pytest.mark.parametrize("job", ["camera-live", "camera-live-full", "event-live"])
async def test_the_live_reread_follows_the_keyframe(
    ptz: Station, monkeypatch: pytest.MonkeyPatch, job: str
) -> None:
    """The slots are read once the image's keyframe is in hand, not before it."""
    order: list[str] = []
    fresh, held = station_mod._fresh_keyframe_frame, station_mod._held_size_keyframe
    reread = ptz._ptz.refresh_presets_while_awake

    async def fresh_frame(*args: Any, **kwargs: Any) -> Any:
        frame = await fresh(*args, **kwargs)
        order.append("keyframe")
        return frame

    async def held_frame(*args: Any, **kwargs: Any) -> Any:
        frame = await held(*args, **kwargs)
        order.append("keyframe")
        return frame

    async def read(device_sn: str) -> None:
        order.append("read")
        await reread(device_sn)

    monkeypatch.setattr(station_mod, "_fresh_keyframe_frame", fresh_frame)
    monkeypatch.setattr(station_mod, "_held_size_keyframe", held_frame)
    monkeypatch.setattr(ptz._ptz, "refresh_presets_while_awake", read)

    async with asyncio.timeout(5):
        await JOBS[job](ptz)

    # the full-resolution hold takes several keyframes; the read follows the last
    assert order.count("read") == 1
    assert order[-1] == "read"
    assert len(order) >= 2


async def test_the_preset_reread_follows_the_settle(
    ptz: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A preset image reads the slots after the settled keyframe, when the camera has
    stopped turning, not as the stream opens."""
    settle = 0.4
    reads: list[float] = []
    reread = ptz._ptz.refresh_presets_while_awake

    async def read(device_sn: str) -> None:
        reads.append(time.monotonic())
        await reread(device_sn)

    monkeypatch.setattr(ptz._ptz, "refresh_presets_while_awake", read)
    started = time.monotonic()
    async with asyncio.timeout(5):
        await ptz.async_preset_image(SN, 1, settle=settle)

    assert len(reads) == 1
    assert reads[0] - started >= settle
    assert fake.preset_queries_while_streaming == [True]
