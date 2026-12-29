"""When a camera image was recorded: ``CameraImage.started_at``."""

from __future__ import annotations

import asyncio
import dataclasses
import os
import struct
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

import pytest

import eufy_home_security.station as station_module
from eufy_home_security.devices.timezones import encode_zone
from eufy_home_security.exceptions import ModelDataError
from eufy_home_security.images import CameraImage, ImageSource
from eufy_home_security.p2p.messages import HISTORY_RECORD_COUNTER
from eufy_home_security.station import Station
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import FakeStation

from . import test_station_recordings as recordings
from .test_station import _standalone
from .test_station_recordings import FORMAT, _freeze, _in_zone

fake, station = recordings.fake, recordings.station  # fixtures

SOLO_SN = "T8170P2000054321"
JPEG = b"\xff\xd8\xff\xe0" + bytes(40) + b"\xff\xd9"
#: An instant on three dates: the host's 15th, Tokyo's 16th, Kiritimati's 17th.
INSTANT = datetime(2026, 9, 16, 11, 30, tzinfo=UTC)  # hygiene: ok
HOST_OFFSET, TOKYO_OFFSET, KIRITIMATI_OFFSET = (timedelta(hours=h) for h in (-12, 9, 14))
STORED = [ImageSource.THUMBNAIL, ImageSource.TRIGGER_FRAME]


@pytest.fixture(autouse=True)
def host_west() -> Iterator[None]:
    """The host is twelve hours behind UTC for the test."""
    old = os.environ.get("TZ")
    os.environ["TZ"] = "HOST12"
    time.tzset()
    try:
        yield
    finally:
        if old is None:
            del os.environ["TZ"]
        else:
            os.environ["TZ"] = old
        time.tzset()


def _row(day: datetime, start_time: object, time_zone: str | None) -> dict[str, object]:
    """A camera's row of the station day ``day``, with a still and a recording."""
    row: dict[str, object] = {
        "record_id": int(day.strftime("%Y%m%d")) * HISTORY_RECORD_COUNTER + 5,
        "device_sn": SYNTHETIC.camera_sn,
        "start_time": start_time,
        "thumb_path": "/zx/hdd_data0/Camera00/5.jpg",
        "storage_path": "/zx/hdd_data0/Camera00/5.zxvideo",
        "frame_num": 6,
    }
    return row if time_zone is None else {**row, "time_zone": time_zone}


async def _image(
    station: Station, fake: FakeStation, source: ImageSource = ImageSource.THUMBNAIL
) -> CameraImage:
    fake.images["/zx/hdd_data0/Camera00/5.jpg"] = JPEG
    return await station.async_camera_image(SYNTHETIC.camera_sn, source, days=2)


async def _solo_image(
    fake: FakeStation, stamp: str, *, zone: str | None = None, update: bool = True
) -> CameraImage:
    """The newest still of a standalone camera set to ``zone``, its file named ``stamp``."""
    path = f"/media/mmcblk0p1/Camera00/event/202609/20260917/{stamp}_snapshot.jpg"
    fake.event_summaries = {SOLO_SN: {"event_count": 1, "crop_hb3_path": path}}
    fake.images[path] = JPEG
    raw = None if zone is None else {"time_zone": encode_zone(zone)}
    solo = await _standalone(fake, SOLO_SN, raw=raw, update=update)
    try:
        return await solo.async_camera_image(SOLO_SN, ImageSource.THUMBNAIL)
    finally:
        await solo.async_close()


@pytest.mark.parametrize("source", STORED)
@pytest.mark.parametrize(
    "case",
    [
        ("+0900", "Pacific/Kiritimati", TOKYO_OFFSET),
        ("+0900", None, TOKYO_OFFSET),
        (None, "Pacific/Kiritimati", KIRITIMATI_OFFSET),
        ("", "Pacific/Kiritimati", KIRITIMATI_OFFSET),
        (None, None, HOST_OFFSET),
    ],
    ids=["row-against-zone", "row", "zone", "zone-blank-offset", "host"],
)
async def test_an_image_starts_by_its_rows_offset_then_the_stations_zone_then_the_hosts(
    station: Station,
    fake: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    source: ImageSource,
    case: tuple[str | None, str | None, timedelta],
) -> None:
    time_zone, zone, offset = case
    dates = {(INSTANT + o).date() for o in (HOST_OFFSET, TOKYO_OFFSET, KIRITIMATI_OFFSET)}
    assert len(dates) == 3
    now = INSTANT + timedelta(minutes=5)
    _freeze(monkeypatch, now, module=station_module)
    if zone is not None:
        _in_zone(station, zone)
    local = INSTANT + offset
    fake.rows = [_row(local, local.strftime(FORMAT), time_zone)]
    if zone is None and offset != HOST_OFFSET:  # listed by the host's days there
        fake.rows[0]["record_id"] = _row(now + HOST_OFFSET, "", None)["record_id"]
    image = await _image(station, fake, source)
    assert image.source is source
    assert image.started_at == INSTANT
    assert image.started_at.utcoffset() == offset
    assert image.recorded_at == local.strftime(FORMAT)


@pytest.mark.parametrize(
    ("zone", "offset"), [("Pacific/Kiritimati", KIRITIMATI_OFFSET), (None, HOST_OFFSET)]
)
async def test_a_standalone_still_starts_by_the_cameras_zone_then_the_hosts(
    fake: FakeStation, zone: str | None, offset: timedelta
) -> None:
    """The still's file name carries local time and no offset."""
    local = INSTANT + offset
    image = await _solo_image(fake, local.strftime("%Y%m%d%H%M%S"), zone=zone)
    assert image.started_at == INSTANT
    assert image.started_at.utcoffset() == offset
    assert image.recorded_at == local.strftime(FORMAT)


@pytest.mark.parametrize("stamp", ["latest", "99999999999999", "00000000000000"])
async def test_a_standalone_still_without_a_time_in_its_name_has_no_start(
    fake: FakeStation, stamp: str
) -> None:
    image = await _solo_image(fake, stamp, zone="Asia/Tokyo")
    assert (image.data, image.started_at) == (JPEG, None)


@dataclasses.dataclass(frozen=True)
class Start:
    """A row's ``start_time``, its ``time_zone`` and the station's zone, and their instant."""

    text: object
    offset: str | None
    zone: str | None
    instant: datetime | None = None


@pytest.mark.parametrize(
    "start",
    [
        # 02:30 comes twice: without an offset the first pass, with one the pass it names
        Start(
            "2026-10-25 02:30:00",  # hygiene: ok
            None,
            "Europe/Berlin",
            datetime(2026, 10, 25, 0, 30, tzinfo=UTC),  # hygiene: ok
        ),
        Start(
            "2026-10-25 02:30:00",  # hygiene: ok
            "+0100",
            "Europe/Berlin",
            datetime(2026, 10, 25, 1, 30, tzinfo=UTC),  # hygiene: ok
        ),
        # 02:30 never comes: read by the offset before the change
        Start(
            "2026-03-29 02:30:00",  # hygiene: ok
            None,
            "Europe/Berlin",
            datetime(2026, 3, 29, 1, 30, tzinfo=UTC),  # hygiene: ok
        ),
        Start(int(INSTANT.timestamp()), "+0900", "Asia/Tokyo", INSTANT),
        # no time, or one whose UTC instant does not exist
        Start("0000-00-00 00:00:00", None, "Asia/Tokyo"),
        Start("0001-01-01 00:00:00", None, None),
        Start("0001-01-01 00:00:00", None, "Asia/Tokyo"),
        Start("0001-01-01 00:00:00", "+0900", None),
        Start("9999-12-31 23:59:59", None, None),
        Start("", "+0900", "Asia/Tokyo"),
    ],
    ids=lambda s: f"{s.text}{s.offset or ''}-{s.zone}",
)
async def test_an_images_start_is_an_instant_or_none(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch, start: Start
) -> None:
    """Compared with UTC, which a time that keeps its zone never equals in an hour that
    zone repeats or skips. A row without a usable start still gives its image."""
    _freeze(monkeypatch, INSTANT, module=station_module)
    if start.zone is not None:
        _in_zone(station, start.zone)
    today = INSTANT.astimezone(None if start.zone is None else ZoneInfo(start.zone))
    fake.rows = [_row(today, start.text, start.offset)]
    image = await _image(station, fake)
    assert (image.data, image.started_at) == (JPEG, start.instant)
    assert image.recorded_at == (str(start.text) or None)


def _unreadable_file(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(key: str) -> ZoneInfo:
        raise PermissionError(key)

    monkeypatch.setattr(station_module, "ZoneInfo", refuse)


def _cut_off_file(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(key: str) -> ZoneInfo:
        raise struct.error("unpack requires a buffer of 44 bytes")

    monkeypatch.setattr(station_module, "ZoneInfo", refuse)


def _damaged_table(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(raw: str | None) -> str | None:
        raise ModelDataError("timezones.json: empty")

    monkeypatch.setattr(station_module, "decode_zone", refuse)


@pytest.mark.parametrize("fault", [_unreadable_file, _cut_off_file, _damaged_table])
@pytest.mark.parametrize("standalone", [False, True], ids=["hub", "standalone"])
async def test_an_image_is_read_in_the_hosts_zone_where_the_stations_cannot_be_read(
    station: Station,
    fake: FakeStation,
    monkeypatch: pytest.MonkeyPatch,
    fault: Callable[[pytest.MonkeyPatch], None],
    *,
    standalone: bool,
) -> None:
    fault(monkeypatch)
    local = INSTANT + HOST_OFFSET
    if standalone:
        stamp = local.strftime("%Y%m%d%H%M%S")
        image = await _solo_image(fake, stamp, zone="Asia/Tokyo", update=False)
    else:
        _freeze(monkeypatch, INSTANT, module=station_module)
        _in_zone(station, "Asia/Tokyo")
        fake.rows = [_row(local, local.strftime(FORMAT), None)]
        image = await _image(station, fake)
    assert (image.data, image.started_at) == (JPEG, INSTANT)


async def test_a_cancel_while_the_zone_is_read_ends_the_image_call(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    reading = asyncio.Event()

    async def held() -> None:
        reading.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(station, "async_device_zone", held)
    call = asyncio.create_task(_image(station, fake))
    async with asyncio.timeout(5):
        await reading.wait()
        call.cancel()
        with pytest.raises(asyncio.CancelledError):
            await call
    assert fake.history_queries == []


async def test_an_image_reads_the_stations_zone_once(
    station: Station, fake: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One reading serves the day asked and the start, and asks the station nothing."""
    reads: list[Any] = []

    def counted(key: str) -> ZoneInfo:
        reads.append(key)
        return ZoneInfo(key)

    monkeypatch.setattr(station_module, "ZoneInfo", counted)
    _freeze(monkeypatch, INSTANT, module=station_module)
    _in_zone(station, "Asia/Tokyo")
    local = INSTANT + TOKYO_OFFSET
    fake.rows = [_row(local, local.strftime(FORMAT), None)]
    assert (await _image(station, fake)).started_at == INSTANT
    assert reads == ["Asia/Tokyo"]
    assert len(fake.history_queries) == 1
