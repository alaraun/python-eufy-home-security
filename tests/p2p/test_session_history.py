"""A station session's history queries: which stations the client asks for local events."""

from __future__ import annotations

import asyncio
import gc
import logging
import time
import traceback
from collections.abc import AsyncIterator, Callable
from datetime import date
from typing import Any

import pytest

from eufy_home_security.devices._history_verb_data import NO_LOCAL_EVENTS
from eufy_home_security.devices.app_models import APP_STATIONS
from eufy_home_security.devices.types import MODELS, DeviceKind
from eufy_home_security.events import HistoryRecord
from eufy_home_security.exceptions import (
    DeviceTimeoutError,
    RecordNotFoundError,
    UnsupportedError,
)
from eufy_home_security.p2p.messages import HISTORY_RECORD_COUNTER, lists_local_events
from eufy_home_security.p2p.session import StationSession
from eufy_home_security.p2p.session import history as history_module
from eufy_home_security.recordings import RecordingRef
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import FakeStation
from tests.p2p.test_session import Provider

SENSOR = min(c for c, m in MODELS.items() if m.kind is DeviceKind.SENSOR) + SYNTHETIC.camera_sn[5:]
DAY = 20261025 * HISTORY_RECORD_COUNTER
NOT_ASKED = "never asks this station for its local events"


async def _session(fake: FakeStation) -> AsyncIterator[StationSession]:
    await fake.start()
    session = StationSession(
        fake.serial, Provider(fake), host="127.0.0.1", port=fake.discovery_port
    )
    try:
        yield session
    finally:
        await session.async_close()
        fake.stop()


def _row(record_id: int, device_sn: str, start: str) -> dict[str, object]:
    return {"record_id": record_id, "device_sn": device_sn, "start_time": start}


# -- which stations the app asks for local events -------------------------------------


@pytest.mark.parametrize(
    ("code", "kept"),
    [
        ("T8010", True),  # a HomeBase 2
        ("T8030", True),  # the HomeBase 3 group
        ("T8021", True),  # a bridge that locks pair with
        ("T8530", True),  # a video lock
        ("T85D1", True),  # a lock outside the app's lock list
        ("T8520", False),  # a smart lock without a camera
        ("T7400", False),  # a smart safe
        ("T7402", False),
        ("T8790", False),  # a smart drop
        ("T87B0", False),  # a tracker
    ],
)
def test_the_app_s_stations_without_a_local_event_list(code: str, kept: bool) -> None:
    assert lists_local_events(code + SYNTHETIC.station_sn[5:]) is kept


def test_the_no_local_events_table_is_made_of_catalogued_products() -> None:
    assert NO_LOCAL_EVENTS
    assert set(NO_LOCAL_EVENTS) <= set(MODELS)


def test_every_hub_keeps_a_local_event_list() -> None:
    """No station the app addresses as a hub, and no catalogued kind-STATION product, is
    gated: the gate only ever drops standalone safes, locks, drops and trackers."""
    hubs = {c for c, m in MODELS.items() if m.kind is DeviceKind.STATION} | set(APP_STATIONS)
    assert len(hubs) > 10
    assert {"T8010", "T8030"} <= hubs
    gated = sorted(c for c in hubs if not lists_local_events(c + SYNTHETIC.station_sn[5:]))
    assert gated == []


@pytest.mark.parametrize("code", ["T8520", "T7400", "T8790", "T87B0"])
async def test_a_station_without_a_local_event_list_is_refused_before_sending(code: str) -> None:
    """As the eufy app: a station it never asks for its local events (a smart safe, a lock
    without a camera, a smart drop, a tracker) is never asked; the app shows the cloud's
    event list for it. Every session path raises :class:`UnsupportedError` (as
    ``Station.async_history_record`` does on a standalone device), sends nothing and
    opens no session."""
    fake = FakeStation(serial=code + SYNTHETIC.station_sn[5:])
    fake.rows = [_row(DAY + 1, fake.serial, "2026-10-25 12:00:01")]  # hygiene: ok
    ref = RecordingRef(date(2026, 10, 25), DAY + 1, fake.serial, started="20261025120001")
    async for session in _session(fake):
        with pytest.raises(UnsupportedError, match=NOT_ASKED):
            await session.async_list_history("20261024", "20261025")
        with pytest.raises(UnsupportedError, match=NOT_ASKED):
            await session.async_list_history_by_day("20261025", device_sn=SENSOR)
        with pytest.raises(UnsupportedError, match=NOT_ASKED):
            await session.async_history_record(DAY + 1)
        with pytest.raises(UnsupportedError, match=NOT_ASKED):
            await session.async_find_history_record(ref)
        assert fake.history_queries == []
        assert not session.connected


# -- one walk per day for the requests that arrive while it starts ---------------------

HB2 = SYNTHETIC.homebase2_station_sn  # history verb 10017, pages of 20
HB3 = SYNTHETIC.station_sn  # the HomeBase 3 group: 10011, pages of 50
CAMERAS = tuple(f"{SYNTHETIC.camera_sn[:-1]}{n}" for n in range(7))
DAYS = ("20261024", "20261025")
ONE_DAY = DAYS[1:]
"""One day: two walks of one listing each cannot meet again on a later day."""
STATIONS = pytest.mark.parametrize("serial", [HB2, HB3], ids=["10017", "10011"])


def _day_rows(day: str, rows: int, cameras: tuple[str, ...] = CAMERAS) -> list[dict[str, object]]:
    """``rows`` rows of ``day``, newest last, spread over ``cameras`` in turn."""
    stamp = f"{day[:4]}-{day[4:6]}-{day[6:]}"
    return [
        _row(
            int(day) * HISTORY_RECORD_COUNTER + n,
            cameras[n % len(cameras)],
            f"{stamp} {8 + n // 3600:02d}:{n // 60 % 60:02d}:{n % 60:02d}",
        )
        for n in range(1, rows + 1)
    ]


def _station(serial: str, rows: int = 110) -> FakeStation:
    """A station with ``rows`` rows on each of :data:`DAYS` (several pages either verb)."""
    fake = FakeStation(serial=serial)
    fake.rows = [row for day in DAYS for row in _day_rows(day, rows)]
    return fake


def _ids(rows: list[HistoryRecord]) -> list[int]:
    return [r.record_id for r in rows]


async def _alone(serial: str, days: tuple[str, ...] = DAYS, **kwargs: Any) -> tuple[list[int], int]:
    """A listing on a session of its own: its record ids and the queries it sent."""
    fake = _station(serial)
    async for session in _session(fake):
        rows = await session.async_list_history(*days, **kwargs)
        return _ids(rows), len(fake.history_queries)
    raise AssertionError("no session")


class _LoopErrors:
    """What reaches the event loop's exception handler while installed."""

    def __init__(self) -> None:
        self.seen: list[dict[str, Any]] = []
        self._loop = asyncio.get_running_loop()

    def __enter__(self) -> _LoopErrors:
        self._loop.set_exception_handler(lambda _loop, ctx: self.seen.append(ctx))
        return self

    def __exit__(self, *exc: object) -> None:
        self._loop.set_exception_handler(None)

    async def settle(self) -> list[dict[str, Any]]:
        for _ in range(5):
            await asyncio.sleep(0)
        gc.collect()
        return self.seen


@pytest.mark.parametrize(
    "serial",
    ["T8021" + SYNTHETIC.station_sn[5:], HB3],
    ids=["10017-station-wide", "10011"],
)
async def test_concurrent_listings_of_one_station_share_one_walk_per_day(
    serial: str, caplog: pytest.LogCaptureFixture
) -> None:
    """Seven camera listings started together cost one walk of each day, not seven: each
    request for a day joins the walk that is waiting for its first page, as the eufy app
    joins a fetch of the same station and day. Every camera gets the rows it gets alone,
    and the walks are forgotten once their first page came."""
    alone = [await _alone(serial, device_sn=camera) for camera in CAMERAS]
    one_walk = alone[0][1]
    assert one_walk > 2 * len(DAYS)  # every day takes more than one page
    assert all(queries == one_walk for _ids_, queries in alone)
    fake = _station(serial)
    async for session in _session(fake):
        with caplog.at_level(logging.DEBUG, logger=history_module.__name__):
            listed = await asyncio.gather(
                *(session.async_list_history(*DAYS, device_sn=c) for c in CAMERAS)
            )
        assert len(fake.history_queries) == one_walk
        assert [_ids(rows) for rows in listed] == [ids for ids, _queries in alone]
        assert session._history._walks == {}
    pages = [r.getMessage() for r in caplog.records if ", page " in r.getMessage()]
    asked = [line for line in pages if "(shared)" not in line]
    assert len(asked) == one_walk  # one unmarked line per page asked
    assert len(pages) == one_walk * len(CAMERAS)


async def test_hb2_native_camera_walks_are_device_specific() -> None:
    """Different native device filters must not share a walk."""
    fake = _station(HB2)
    fake.local_events_device_query = "filter"

    async for session in _session(fake):
        listed = await asyncio.gather(
            *(session.async_list_history(*DAYS, device_sn=c) for c in CAMERAS[:2])
        )

        for camera, rows in zip(CAMERAS[:2], listed, strict=True):
            expected = [
                int(day) * HISTORY_RECORD_COUNTER + n
                for day in reversed(DAYS)
                for n in range(110, 0, -1)
                if CAMERAS[n % len(CAMERAS)] == camera
            ]
            assert _ids(rows) == expected
            assert all(row.device_sn == camera for row in rows)

        assert len(fake.history_queries) == 2 * len(DAYS)
        for camera in CAMERAS[:2]:
            assert sum(
                q.get("device_info") == [{"device_sn": camera}] for q in fake.history_queries
            ) == len(DAYS)

        assert session._history._walks == {}


async def test_hb2_same_native_camera_shares_a_walk() -> None:
    """Compatible native camera requests share pages."""
    fake = _station(HB2)
    fake.local_events_device_query = "filter"
    camera = CAMERAS[0]

    async for session in _session(fake):
        first, second = await asyncio.gather(
            session.async_list_history(*ONE_DAY, device_sn=camera),
            session.async_list_history(*ONE_DAY, device_sn=camera),
        )
        assert _ids(first) == _ids(second)
        assert len(first) == 15
        assert all(row.device_sn == camera for row in first)
        assert len(fake.history_queries) == 1
        assert fake.history_queries[0]["device_info"] == [{"device_sn": camera}]
        assert session._history._walks == {}


async def test_hb2_station_wide_requests_still_share_walks() -> None:
    """Station-wide queries may share pages despite different local filters."""
    fake = _station(HB2)
    fake.local_events_device_query = "filter"

    async for session in _session(fake):
        first, second = await asyncio.gather(
            session.async_list_history(*ONE_DAY, keep=lambda row: row.device_sn == CAMERAS[0]),
            session.async_list_history(*ONE_DAY, keep=lambda row: row.device_sn == CAMERAS[1]),
        )
        assert len(first) == 15
        assert len(second) == 16
        assert all(row.device_sn == CAMERAS[0] for row in first)
        assert all(row.device_sn == CAMERAS[1] for row in second)
        assert len(fake.history_queries) == 6
        assert all("device_info" not in q for q in fake.history_queries)
        assert session._history._walks == {}


async def test_hb2_fallback_is_station_scoped_and_restores_sharing() -> None:
    """A foreign row disables native camera filtering for this session only."""
    fake = _station(HB2)
    fake.local_events_device_query = "ignore"

    async for session in _session(fake):
        rows = await session.async_list_history(*ONE_DAY, device_sn=CAMERAS[0], count=1)
        assert len(rows) == 1
        assert rows[0].device_sn == CAMERAS[0]
        assert len(fake.history_queries) == 2
        assert fake.history_queries[0]["device_info"] == [{"device_sn": CAMERAS[0]}]
        assert "device_info" not in fake.history_queries[1]
        assert fake.history_queries[1]["start_time"] == "0"

        fake.history_queries.clear()

        listed = await asyncio.gather(
            *(session.async_list_history(*ONE_DAY, device_sn=c) for c in CAMERAS[:2])
        )

        assert [len(rows) for rows in listed] == [15, 16]
        for camera, rows in zip(CAMERAS[:2], listed, strict=True):
            assert all(row.device_sn == camera for row in rows)

        assert len(fake.history_queries) == 6
        assert all("device_info" not in q for q in fake.history_queries)
        assert session._history._walks == {}

    # A newly created session starts with the recorded capability.
    fresh = _station(HB2)
    fresh.local_events_device_query = "filter"

    async for session in _session(fresh):
        rows = await session.async_list_history(*ONE_DAY, device_sn=CAMERAS[0])
        assert len(rows) == 15
        assert len(fresh.history_queries) == 1
        assert fresh.history_queries[0]["device_info"] == [{"device_sn": CAMERAS[0]}]


async def test_hb2_fallback_restarts_active_walk_and_changes_next_day() -> None:
    """Recover the current day and use the downgraded policy on older days."""
    fake = _station(HB2)
    fake.local_events_device_query = "ignore"
    camera = CAMERAS[0]

    async for session in _session(fake):
        rows = await session.async_list_history(*DAYS, device_sn=camera)
        expected = [
            int(day) * HISTORY_RECORD_COUNTER + n
            for day in reversed(DAYS)
            for n in range(110, 0, -1)
            if CAMERAS[n % len(CAMERAS)] == camera
        ]
        assert _ids(rows) == expected

        newest = [q for q in fake.history_queries if q["start_date"] == DAYS[1]]
        older = [q for q in fake.history_queries if q["start_date"] == DAYS[0]]

        assert len(newest) == 7
        assert len(older) == 6
        assert newest[0]["device_info"] == [{"device_sn": camera}]
        assert newest[1]["start_time"] == "0"
        assert all("device_info" not in q for q in newest[1:] + older)
        assert session._history._walks == {}


@pytest.mark.parametrize("answer", ["empty", "matching", "missing-device"])
async def test_hb2_fallback_requires_positive_evidence(answer: str) -> None:
    """Absence of rows or of a device identifier is not filter rejection."""
    fake = _station(HB2)
    fake.local_events_device_query = "ignore"
    camera = CAMERAS[0]
    fake.rows = []

    if answer != "empty":
        fake.rows.append(
            _row(DAY + 1, camera, "2026-10-25 12:00:01")  # hygiene: ok
        )
    if answer == "missing-device":
        fake.rows.append(
            _row(DAY + 2, "", "2026-10-25 12:00:02")  # hygiene: ok
        )

    async for session in _session(fake):
        for _ in range(2):
            rows = await session.async_list_history(*ONE_DAY, device_sn=camera)
            assert len(rows) == (0 if answer == "empty" else 1)
            assert all(row.device_sn == camera for row in rows)

        assert len(fake.history_queries) == 2
        assert all(q.get("device_info") == [{"device_sn": camera}] for q in fake.history_queries)


async def test_hb2_fallback_is_not_triggered_by_timeout() -> None:
    """A communication failure says nothing about native filter support."""
    fake = _station(HB2)
    fake.local_events_device_query = "filter"
    fake.history_ignored = 2
    camera = CAMERAS[0]

    async for session in _session(fake):
        with pytest.raises(DeviceTimeoutError):
            await session.async_list_history(*ONE_DAY, device_sn=camera, timeout=0.2)

        fake.history_queries.clear()
        rows = await session.async_list_history(*ONE_DAY, device_sn=camera)

        assert len(rows) == 15
        assert len(fake.history_queries) == 1
        assert fake.history_queries[0]["device_info"] == [{"device_sn": camera}]


async def test_hb2_fallback_does_not_disable_native_sensor_queries() -> None:
    """The adaptive camera policy leaves existing sensor queries unchanged."""
    fake = _station(HB2)
    fake.local_events_device_query = "ignore"

    async for session in _session(fake):
        await session.async_list_history(*ONE_DAY, device_sn=CAMERAS[0], count=1)

        fake.history_queries.clear()
        fake.local_events_device_query = "filter"
        fake.rows = [
            _row(DAY + 1, SENSOR, "2026-10-25 12:00:01"),  # hygiene: ok
            _row(DAY + 2, CAMERAS[0], "2026-10-25 12:00:02"),  # hygiene: ok
        ]

        rows = await session.async_list_history(*ONE_DAY, device_sn=SENSOR)

        assert _ids(rows) == [DAY + 1]
        assert len(fake.history_queries) == 1
        assert fake.history_queries[0]["device_info"] == [{"device_sn": SENSOR}]


async def test_hb2_reference_lookup_participates_in_adaptive_fallback(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Reference lookups detect and respect the station's fallback policy."""
    fake = _station(HB2)
    fake.local_events_device_query = "ignore"
    camera = CAMERAS[0]
    ref = RecordingRef(date(2026, 10, 25), DAY + 7, camera, started="20261025080007")

    async for session in _session(fake):
        first = await session.async_find_history_record(ref)
        assert first.record_id == ref.record_id
        assert first.device_sn == camera
        assert len(fake.history_queries) == 1
        assert fake.history_queries[0]["device_info"] == [{"device_sn": camera}]

        fake.history_queries.clear()

        second = await session.async_find_history_record(ref)
        assert second == first

        rows = await session.async_list_history(*ONE_DAY, device_sn=camera, count=1)
        assert len(rows) == 1
        assert rows[0].device_sn == camera
        assert len(fake.history_queries) == 2
        assert all("device_info" not in q for q in fake.history_queries)

    warnings = [
        record.getMessage()
        for record in caplog.records
        if "native camera history filter returned" in record.getMessage()
    ]
    assert len(warnings) == 1
    assert HB2 not in warnings[0]
    assert camera not in warnings[0]


@pytest.mark.parametrize("page_size", [2, 20])
@pytest.mark.parametrize("count", [None, 3])
async def test_hb2_fallback_recovers_missing_recordings(
    monkeypatch: pytest.MonkeyPatch,
    page_size: int,
    count: int | None,
) -> None:
    """A partially honoured native filter must not lose valid recordings."""
    fake = _station(HB2)
    camera, other = CAMERAS[:2]
    fake.local_events_device_query = "ignore"

    # Complete station inventory, independent of the query.
    fake.rows = [
        _row(DAY + n, sn, f"2026-10-25 08:00:{n:02d}")  # hygiene: ok
        for n, sn in (
            (7, camera),
            (6, camera),
            (5, other),
            (4, camera),
            (3, other),
            (2, camera),
            (1, other),
        )
    ]

    original = FakeStation._answer_local_events

    def partial_filter(station: FakeStation, inner: dict[str, Any]) -> None:
        # Only selective queries suffer the simulated firmware defect.
        if station is not fake or not inner["payload"].get("device_info"):
            original(station, inner)
            return

        complete = station.rows
        station.rows = [
            row for row in complete if row["record_id"] in {DAY + n for n in (7, 6, 5, 2)}
        ]
        try:
            original(station, inner)
        finally:
            station.rows = complete

    monkeypatch.setattr(FakeStation, "_answer_local_events", partial_filter)

    expected = [DAY + n for n in (7, 6, 4, 2)]

    async for session in _session(fake):
        # Establish a complete station-wide baseline.
        baseline = await session.async_list_history(*ONE_DAY, page_size=page_size)
        assert _ids([row for row in baseline if row.device_sn == camera]) == expected

        fake.history_queries.clear()

        # The selective reply omits recording 4 and includes recording 5
        # belonging to another camera. Fallback must recover recording 4.
        recovered = await session.async_list_history(
            *ONE_DAY,
            device_sn=camera,
            page_size=page_size,
            count=count,
        )

        assert _ids(recovered) == expected[:count]
        assert all(row.device_sn == camera for row in recovered)
        assert len(set(_ids(recovered))) == len(recovered)

        # A new station-wide walk must restart at the newest page.
        queries = fake.history_queries
        assert queries[0]["device_info"] == [{"device_sn": camera}]

        fallback = [i for i, query in enumerate(queries) if "device_info" not in query]
        assert fallback
        assert queries[fallback[0]]["start_time"] == "0"
        assert all("device_info" not in query for query in queries[fallback[0] :])

        # The downgraded policy remains active.
        fake.history_queries.clear()
        again = await session.async_list_history(*ONE_DAY, device_sn=camera, page_size=page_size)
        assert _ids(again) == expected
        assert fake.history_queries
        assert all("device_info" not in query for query in fake.history_queries)
        assert session._history._walks == {}


async def test_hb2_shared_native_walk_survives_fallback() -> None:
    """Readers recover together through a replacement station-wide walk."""
    fake = _station(HB2)
    fake.local_events_device_query = "ignore"
    camera = CAMERAS[0]

    async for session in _session(fake):
        short, full = await asyncio.gather(
            session.async_list_history(*ONE_DAY, device_sn=camera, count=1),
            session.async_list_history(*ONE_DAY, device_sn=camera),
        )
        assert len(full) == 15
        assert short == full[:1]
        assert all(row.device_sn == camera for row in full)
        assert len(fake.history_queries) == 7
        assert fake.history_queries[0]["device_info"] == [{"device_sn": camera}]
        assert fake.history_queries[1]["start_time"] == "0"
        assert all("device_info" not in q for q in fake.history_queries[1:])
        assert session._history._walks == {}

        fake.history_queries.clear()
        again = await session.async_list_history(*ONE_DAY, device_sn=camera)
        assert again == full
        assert len(fake.history_queries) == 6
        assert all("device_info" not in q for q in fake.history_queries)
        assert session._history._walks == {}


@STATIONS
async def test_listings_one_after_another_each_walk_the_days(serial: str) -> None:
    """No rows are kept between requests: a listing that starts after another one's walk
    had its first page walks the days again, as the eufy app's screens do."""
    _, one_walk = await _alone(serial)
    fake = _station(serial)
    async for session in _session(fake):
        for camera in CAMERAS:
            rows = await session.async_list_history(*DAYS, device_sn=camera)
            expected = [
                int(day) * HISTORY_RECORD_COUNTER + n
                for day in reversed(DAYS)
                for n in range(110, 0, -1)
                if CAMERAS[n % len(CAMERAS)] == camera
            ]
            assert _ids(rows) == expected

        # An ignored native filter costs one extra query per session,
        # not one extra query per camera.
        fallback_cost = 1 if serial == HB2 else 0
        assert len(fake.history_queries) == one_walk * len(CAMERAS) + fallback_cost

        if serial == HB2:
            assert fake.history_queries[0]["device_info"] == [{"device_sn": CAMERAS[0]}]
        assert all("device_info" not in q for q in fake.history_queries[fallback_cost:])
        assert session._history._walks == {}


@STATIONS
async def test_a_joiner_needing_more_rows_walks_the_day_on(serial: str) -> None:
    """The walk goes as far as its furthest reader: a listing that needs one row stops
    at the first page, one that needs the whole day has the walk ask the rest."""
    first, _queries = await _alone(serial, device_sn=CAMERAS[0], count=1)
    everything, one_walk = await _alone(serial, device_sn=CAMERAS[0])
    fake = _station(serial)
    async for session in _session(fake):
        short, full = await asyncio.gather(
            session.async_list_history(*DAYS, device_sn=CAMERAS[0], count=1),
            session.async_list_history(*DAYS, device_sn=CAMERAS[0]),
        )
        assert (_ids(short), _ids(full)) == (first, everything)
        assert len(fake.history_queries) == one_walk


@STATIONS
async def test_a_request_after_the_walk_s_first_page_walks_the_day_again(serial: str) -> None:
    """Once a walk's first page arrived, a request for the same day starts its own walk
    (the eufy app starts the fetch over then); the running walk goes on for its readers."""
    _, one_walk = await _alone(serial, ONE_DAY)
    fake = _station(serial)
    async for session in _session(fake):
        late: list[asyncio.Task[list[HistoryRecord]]] = []

        def keep(
            _row: HistoryRecord,
            late: list[asyncio.Task[list[HistoryRecord]]] = late,
            session: StationSession = session,
        ) -> bool:
            if not late:
                late.append(asyncio.ensure_future(session.async_list_history(*ONE_DAY)))
            return True

        early = await session.async_list_history(*ONE_DAY, keep=keep)
        assert _ids(await late[0]) == _ids(early)
        assert len(fake.history_queries) == 2 * one_walk


@STATIONS
async def test_a_failed_walk_fails_every_reader_and_the_next_request_walks_again(
    serial: str,
) -> None:
    """A page left unanswered twice raises :class:`DeviceTimeoutError` in every listing
    reading the walk; the walk is not joined after that, the next listing asks again."""
    everything, one_walk = await _alone(serial)
    fake = _station(serial)
    fake.history_ignored = 2  # the first page and its resend
    async for session in _session(fake):
        async with asyncio.timeout(5):
            failed = await asyncio.gather(
                session.async_list_history(*DAYS, timeout=0.2),
                session.async_list_history(
                    *DAYS, keep=lambda row: row.device_sn == CAMERAS[1], timeout=0.2
                ),
                return_exceptions=True,
            )
        assert [type(e) for e in failed] == [DeviceTimeoutError, DeviceTimeoutError]
        assert len(fake.history_queries) == 2
        assert _ids(await session.async_list_history(*DAYS)) == everything
        assert len(fake.history_queries) == 2 + one_walk
        assert session._history._walks == {}


@STATIONS
async def test_every_reader_of_a_failed_walk_gets_the_walk_s_own_traceback(serial: str) -> None:
    """The walk's error reaches each reader with the traceback of the failed page plus that
    reader's own frames, not one grown by the readers that raised it before."""
    fake = _station(serial)
    fake.history_ignored = 2  # the first page and its resend

    async def frames(session: StationSession) -> list[str]:
        try:
            await session.async_list_history(*DAYS, timeout=0.2)
        except DeviceTimeoutError as err:
            return [frame.name for frame in traceback.extract_tb(err.__traceback__)]
        raise AssertionError("the walk did not fail")

    async for session in _session(fake):
        async with asyncio.timeout(5):
            seen = await asyncio.gather(*(frames(session) for _ in range(3)))
        assert len(fake.history_queries) == 2
    assert seen == [seen[0]] * 3
    assert "_history_page" in seen[0]  # the failed query's own frames


@STATIONS
async def test_a_cancelled_reader_leaves_the_walk_to_the_others(serial: str) -> None:
    """Cancelling one listing neither cancels the page the others wait for nor ends the
    walk: the page is asked again after its timeout, a later request still joins, and the
    remaining listings get every row; nothing reaches the loop's exception handler."""
    everything, one_walk = await _alone(serial)
    fake = _station(serial)
    fake.history_ignored = 1
    async for session in _session(fake):
        with _LoopErrors() as errors:
            gone = asyncio.ensure_future(session.async_list_history(*DAYS, timeout=0.3))
            stays = asyncio.ensure_future(session.async_list_history(*DAYS, timeout=0.3))
            await asyncio.sleep(0.1)
            gone.cancel()
            with pytest.raises(asyncio.CancelledError):
                await gone
            late = asyncio.ensure_future(session.async_list_history(*DAYS, timeout=0.3))
            assert [_ids(await stays), _ids(await late)] == [everything, everything]
            assert await errors.settle() == []
        assert len(fake.history_queries) == 1 + one_walk  # the unanswered page, then the walk


@STATIONS
async def test_cancelling_the_last_reader_ends_the_walk(serial: str) -> None:
    """With its only listing cancelled, the walk's page is not asked again after its
    timeout, the walk is forgotten and nothing reaches the loop's exception handler."""
    fake = _station(serial)
    fake.history_ignored = 1
    async for session in _session(fake):
        with _LoopErrors() as errors:
            only = asyncio.ensure_future(session.async_list_history(*DAYS, timeout=0.2))
            await asyncio.sleep(0.05)
            only.cancel()
            with pytest.raises(asyncio.CancelledError):
                await only
            await asyncio.sleep(0.4)
            assert await errors.settle() == []
        assert len(fake.history_queries) == 1
        assert session._history._walks == {}


class _HistoryClock:
    """The history module's ``time``: a real ``time()``, and a ``monotonic()`` that reads a
    whole second of real time plus :attr:`offset`, so a difference of readings is exact."""

    def __init__(self) -> None:
        self._real = float(int(time.monotonic()))
        self.offset = 0.0

    def monotonic(self) -> float:
        return self._real + self.offset

    @staticmethod
    def time() -> float:
        return time.time()


@STATIONS
@pytest.mark.parametrize(
    ("waited", "joined"),
    [
        (history_module.HISTORY_JOIN_WINDOW - 0.001, True),
        (history_module.HISTORY_JOIN_WINDOW, False),
    ],
    ids=["just-under-the-window", "at-the-window"],
)
async def test_a_walk_is_joined_only_within_the_join_window(
    serial: str, waited: float, joined: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A request joins a walk still without its first page while the walk began less than
    :data:`HISTORY_JOIN_WINDOW` seconds ago; at the window's length it walks the day itself."""
    clock = _HistoryClock()
    monkeypatch.setattr(history_module, "time", clock)
    everything, one_walk = await _alone(serial, ONE_DAY)
    fake = _station(serial)
    fake.history_ignored = 1
    async for session in _session(fake):
        first = asyncio.ensure_future(session.async_list_history(*ONE_DAY, timeout=0.3))
        await asyncio.sleep(0.05)  # its first page is asked and left unanswered
        clock.offset = waited
        second = await session.async_list_history(*ONE_DAY, timeout=0.3)
        assert _ids(second) == _ids(await first) == everything
        assert len(fake.history_queries) == 1 + (1 if joined else 2) * one_walk


@STATIONS
async def test_a_joiner_does_not_extend_the_join_window(
    serial: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The window runs from the walk's start: after a request joined halfway through it, a
    request at the window's length walks the day itself."""
    clock = _HistoryClock()
    monkeypatch.setattr(history_module, "time", clock)
    everything, one_walk = await _alone(serial, ONE_DAY)
    fake = _station(serial)
    fake.history_ignored = 1
    async for session in _session(fake):
        first = asyncio.ensure_future(session.async_list_history(*ONE_DAY, timeout=0.3))
        await asyncio.sleep(0.05)  # its first page is asked and left unanswered
        clock.offset = history_module.HISTORY_JOIN_WINDOW / 2
        joiner = asyncio.ensure_future(session.async_list_history(*ONE_DAY, timeout=0.3))
        await asyncio.sleep(0)
        clock.offset = history_module.HISTORY_JOIN_WINDOW
        late = await session.async_list_history(*ONE_DAY, timeout=0.3)
        assert _ids(late) == _ids(await first) == _ids(await joiner) == everything
        # the unanswered page, the walk shared by the first two, the late request's own walk
        assert len(fake.history_queries) == 1 + 2 * one_walk


@STATIONS
async def test_an_older_walk_s_first_page_leaves_the_newer_walk_joinable(
    serial: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A walk past the window that gets its first page after a newer walk of the same day
    began forgets only itself: a request while the newer walk waits for its first page
    still joins that one."""
    clock = _HistoryClock()
    monkeypatch.setattr(history_module, "time", clock)
    everything, one_walk = await _alone(serial, ONE_DAY)
    fake = _station(serial)
    fake.history_ignored = 1  # the first walk's first page waits for its resend
    async for session in _session(fake):
        third: list[asyncio.Task[list[HistoryRecord]]] = []

        def keep(
            _row: HistoryRecord,
            third: list[asyncio.Task[list[HistoryRecord]]] = third,
            session: StationSession = session,
        ) -> bool:
            # the first walk's first page is read while the second walk waits for its own
            if not third:
                third.append(
                    asyncio.ensure_future(session.async_list_history(*ONE_DAY, timeout=0.3))
                )
            return True

        first = asyncio.ensure_future(session.async_list_history(*ONE_DAY, keep=keep, timeout=0.3))
        await asyncio.sleep(0.05)
        clock.offset = history_module.HISTORY_JOIN_WINDOW  # the first walk takes no joiners
        second = asyncio.ensure_future(session.async_list_history(*ONE_DAY, timeout=0.3))
        results = [await first, await second, await third[0]]
        assert [_ids(r) for r in results] == [everything] * 3
        # the unanswered page, the first walk, the second walk joined by the third request
        assert len(fake.history_queries) == 1 + 2 * one_walk


def test_the_join_window_is_the_app_s() -> None:
    assert history_module.HISTORY_JOIN_WINDOW == 8.0


def _sensor_list(session: StationSession) -> Any:
    return session.async_list_history(*ONE_DAY, device_sn=SENSOR)


@pytest.mark.parametrize(
    ("serial", "other", "walks"),
    [
        pytest.param(HB2, _sensor_list, 2, id="10017-a-sensor-s-list-names-it"),
        pytest.param(HB3, _sensor_list, 1, id="10011-a-sensor-s-list-is-station-wide"),
        pytest.param(
            HB2,
            lambda s: s.async_list_history(*ONE_DAY, page_size=30),
            2,
            id="10017-another-page-size",
        ),
        pytest.param(
            HB3,
            lambda s: s.async_list_history(*ONE_DAY, page_size=30),
            2,
            id="10011-another-page-size",
        ),
        pytest.param(
            HB2,
            lambda s: s.async_list_history(*ONE_DAY, timeout=1.0),
            2,
            id="10017-another-timeout",
        ),
        pytest.param(
            HB3,
            lambda s: s.async_list_history(*ONE_DAY, timeout=1.0),
            2,
            id="10011-another-timeout",
        ),
        pytest.param(
            HB2,
            lambda s: s.async_list_history(
                *ONE_DAY, before=int(ONE_DAY[0]) * HISTORY_RECORD_COUNTER + 60
            ),
            1,
            id="10017-a-cursor-is-not-sent",
        ),
        pytest.param(
            HB3,
            lambda s: s.async_list_history(
                *ONE_DAY, before=int(ONE_DAY[0]) * HISTORY_RECORD_COUNTER + 60
            ),
            2,
            id="10011-a-cursor-is-sent",
        ),
    ],
)
async def test_requests_share_a_walk_only_when_they_ask_the_same_pages(
    serial: str, other: Callable[[StationSession], Any], walks: int
) -> None:
    """A walk is shared by requests that send the same queries under the same bound: the
    same verb, day, page size, ``device_info``, (under 10011) start cursor and ``timeout``.
    Each gets the rows it gets alone."""
    fake = _station(serial)
    async for session in _session(fake):
        expected = _ids(await other(session))
        alone = len(fake.history_queries)
        everything = _ids(await session.async_list_history(*ONE_DAY))
        plain = len(fake.history_queries) - alone
        fake.history_queries.clear()
        listed = await asyncio.gather(session.async_list_history(*ONE_DAY), other(session))
        assert [_ids(rows) for rows in listed] == [everything, expected]
        sent = len(fake.history_queries)
        assert sent == (max(plain, alone) if walks == 1 else plain + alone)
        named = [q.get("device_info") for q in fake.history_queries if q.get("device_info")]
        assert len(named) == (alone if other is _sensor_list and serial == HB2 else 0)


@STATIONS
async def test_a_day_with_more_pages_than_the_limit_is_cut_at_the_limit(
    serial: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A day still paging after :data:`HISTORY_MAX_PAGES` pages ends there, with a warning;
    the rows of the pages read are listed."""
    everything, _queries = await _alone(serial, ONE_DAY)
    monkeypatch.setattr(history_module, "HISTORY_MAX_PAGES", 2)
    fake = _station(serial)
    async for session in _session(fake):
        with caplog.at_level(logging.WARNING, logger=history_module.__name__):
            rows = await session.async_list_history(*ONE_DAY)
        assert len(fake.history_queries) == 2
    if serial == HB3:  # a 10011 page starts with the previous page's oldest row
        listed = 2 * history_module.HISTORY_PAGE_SIZE - 1
    else:
        # A normal 10017 continuation also replays the boundary row.
        listed = 2 * history_module.HISTORY_LOCAL_PAGE_SIZE - 1
    assert _ids(rows) == everything[:listed]
    assert len(everything) > listed
    assert "still had rows after 2 pages" in caplog.text


async def test_hb2_fallback_recovers_omitted_reference(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Recover an exact reference omitted by a defective selective reply."""
    fake = _station(HB2)
    camera, other = CAMERAS[:2]
    fake.local_events_device_query = "ignore"
    fake.rows = [
        _row(DAY + 4, camera, "2026-10-25 08:00:04"),  # hygiene: ok
        _row(DAY + 3, other, "2026-10-25 08:00:03"),  # hygiene: ok
    ]
    ref = RecordingRef(date(2026, 10, 25), DAY + 4, camera, started="20261025080004")
    original = FakeStation._answer_local_events

    def partial(station: FakeStation, inner: dict[str, Any]) -> None:
        complete = station.rows
        if station is fake and inner["payload"].get("device_info"):
            station.rows = [row for row in complete if row["device_sn"] == other]
        try:
            original(station, inner)
        finally:
            station.rows = complete

    monkeypatch.setattr(FakeStation, "_answer_local_events", partial)

    async for session in _session(fake):
        found = await session.async_find_history_record(ref)
        assert found.record_id == ref.record_id
        assert found.device_sn == camera
        assert len(fake.history_queries) == 2
        assert fake.history_queries[0]["device_info"] == [{"device_sn": camera}]
        assert "device_info" not in fake.history_queries[1]
        assert fake.history_queries[0]["start_time"] == fake.history_queries[1]["start_time"]


async def test_hb2_fallback_does_not_double_count_replayed_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A late downgrade must not replay diagnostic callbacks for unchanged rows."""
    fake = _station(HB2)
    camera, other = CAMERAS[:2]
    fake.local_events_device_query = "ignore"
    fake.rows = [
        _row(
            DAY + n,
            other if n == 3 else camera,
            f"2026-10-25 08:00:{n:02d}",  # hygiene: ok
        )
        for n in range(1, 24)
    ]
    original = FakeStation._answer_local_events

    def partial(station: FakeStation, inner: dict[str, Any]) -> None:
        complete = station.rows
        if station is fake and inner["payload"].get("device_info"):
            station.rows = [row for row in complete if row["record_id"] != DAY + 2]
        try:
            original(station, inner)
        finally:
            station.rows = complete

    monkeypatch.setattr(FakeStation, "_answer_local_events", partial)

    inspected: list[int] = []

    def inspect(row: HistoryRecord) -> bool:
        inspected.append(row.record_id)
        return False

    async for session in _session(fake):
        found = await session.async_scan_camera_history(ONE_DAY[0], camera, keep=inspect)
        assert found is None
        assert len(inspected) == 23
        assert sorted(inspected) == [DAY + n for n in range(1, 24)]

        queries = fake.history_queries
        assert len(queries) == 4
        assert all(q.get("device_info") == [{"device_sn": camera}] for q in queries[:2])
        assert all("device_info" not in q for q in queries[2:])
        assert queries[2]["start_time"] == "0"
        assert session._history._walks == {}


_FILTER_WARNING = "native camera history filter returned"


def _filter_warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if _FILTER_WARNING in r.getMessage()]


async def test_hb2_an_uncatalogued_camera_is_named_and_falls_back() -> None:
    """A serial the catalogue does not know counts as a camera: named, and dropped to
    station-wide on another device's row."""
    unknown = "TZZZZ" + SYNTHETIC.camera_sn[5:]
    assert unknown[:5] not in MODELS
    fake = _station(HB2)
    fake.local_events_device_query = "ignore"
    fake.rows = [
        _row(DAY + 3, unknown, "2026-10-25 08:00:03"),  # hygiene: ok
        _row(DAY + 2, CAMERAS[0], "2026-10-25 08:00:02"),  # hygiene: ok
        _row(DAY + 1, unknown, "2026-10-25 08:00:01"),  # hygiene: ok
    ]

    async for session in _session(fake):
        rows = await session.async_list_history(*ONE_DAY, device_sn=unknown)
        assert _ids(rows) == [DAY + 3, DAY + 1]
        queries = fake.history_queries
        assert len(queries) == 2
        assert queries[0]["device_info"] == [{"device_sn": unknown}]
        assert "device_info" not in queries[1]


async def test_hb2_a_sensor_answer_with_other_rows_keeps_the_camera_filter(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Only an answer to a query naming a camera can turn the camera filter off."""
    fake = _station(HB2)
    fake.local_events_device_query = "ignore"
    fake.rows = [
        _row(DAY + 2, CAMERAS[0], "2026-10-25 08:00:02"),  # hygiene: ok
        _row(DAY + 1, SENSOR, "2026-10-25 08:00:01"),  # hygiene: ok
    ]

    async for session in _session(fake):
        assert _ids(await session.async_list_history(*ONE_DAY, device_sn=SENSOR)) == [DAY + 1]
        fake.history_queries.clear()
        fake.local_events_device_query = "filter"
        rows = await session.async_list_history(*ONE_DAY, device_sn=CAMERAS[0])
        assert _ids(rows) == [DAY + 2]
        assert [q.get("device_info") for q in fake.history_queries] == [[{"device_sn": CAMERAS[0]}]]
    assert _filter_warnings(caplog) == []


async def test_hb2_concurrent_camera_walks_warn_once(caplog: pytest.LogCaptureFixture) -> None:
    """Two camera walks whose named answers both carry other devices' rows: one WARNING,
    and each camera still gets its own rows."""
    fake = _station(HB2)
    fake.local_events_device_query = "ignore"

    async for session in _session(fake):
        with caplog.at_level(logging.WARNING, logger=history_module.__name__):
            listed = await asyncio.gather(
                *(session.async_list_history(*ONE_DAY, device_sn=c) for c in CAMERAS[:2])
            )
        assert [len(rows) for rows in listed] == [15, 16]
        for camera, rows in zip(CAMERAS[:2], listed, strict=True):
            assert all(row.device_sn == camera for row in rows)
        named = [q for q in fake.history_queries if "device_info" in q]
        assert len(named) == 2  # both first pages went out naming their camera
    assert len(_filter_warnings(caplog)) == 1


async def test_hb2_a_lookup_stops_naming_the_camera_after_a_foreign_page() -> None:
    """A lookup by ref whose first named page carries another device's rows asks every
    later page station-wide."""
    fake = _station(HB2)
    camera, other = CAMERAS[:2]
    fake.local_events_device_query = "ignore"
    # a full page of the other camera's rows in the ref's own second hides the ref
    fake.rows = [
        _row(DAY + 10 + n, other, "2026-10-25 08:00:04")  # hygiene: ok
        for n in range(20)
    ]
    fake.rows.append(_row(DAY + 4, camera, "2026-10-25 08:00:04"))  # hygiene: ok
    ref = RecordingRef(date(2026, 10, 25), DAY + 4, camera, started="20261025080004")

    async for session in _session(fake):
        with pytest.raises(RecordNotFoundError):
            await session.async_find_history_record(ref)
        queries = fake.history_queries
        assert queries[0]["device_info"] == [{"device_sn": camera}]
        assert len(queries) == 3
        assert all("device_info" not in q for q in queries[1:])
        assert [q["start_time"] for q in queries] == [
            "20261025080005",
            "20261025080005",
            "20261025080004",
        ]


async def test_hb2_a_restarted_day_keeps_rows_met_on_newer_days(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A day walk read again station-wide still leaves out a row a newer day already
    gave (the listing's seen ids survive the restart)."""
    fake = _station(HB2)
    camera, other = CAMERAS[:2]
    fake.local_events_device_query = "ignore"
    older = 20261024 * HISTORY_RECORD_COUNTER
    fake.rows = [
        _row(DAY + 2, camera, "2026-10-25 08:00:02"),  # hygiene: ok
        _row(DAY + 1, other, "2026-10-25 08:00:01"),  # hygiene: ok
        _row(older + 2, camera, "2026-10-24 08:00:02"),  # hygiene: ok
        _row(older + 1, other, "2026-10-24 08:00:01"),  # hygiene: ok
        {"record_id": 7, "device_sn": camera},  # no day: listed under every day
    ]
    original = FakeStation._answer_local_events

    def newer_day_filtered(station: FakeStation, inner: dict[str, Any]) -> None:
        complete = station.rows
        payload = inner["payload"]
        if station is fake and payload.get("device_info") and payload["start_date"] == DAYS[1]:
            station.rows = [row for row in complete if row["device_sn"] == camera]
        try:
            original(station, inner)
        finally:
            station.rows = complete

    monkeypatch.setattr(FakeStation, "_answer_local_events", newer_day_filtered)

    async for session in _session(fake):
        rows = await session.async_list_history(*DAYS, device_sn=camera)
        assert _ids(rows) == [DAY + 2, 7, older + 2]
        days = [(q["start_date"], "device_info" in q) for q in fake.history_queries]
        assert days == [(DAYS[1], True), (DAYS[0], True), (DAYS[0], False)]


async def test_hb2_a_replayed_row_with_other_fields_is_judged_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """After a restart, a kept/skipped decision is reused only for a row whose raw fields
    are unchanged; a row the station-wide answer gives with other fields is asked again."""
    fake = _station(HB2)
    camera, other = CAMERAS[:2]
    fake.local_events_device_query = "ignore"
    fake.rows = [
        _row(DAY + n, other if n == 3 else camera, f"2026-10-25 08:00:{n:02d}")  # hygiene: ok
        for n in range(1, 24)
    ]
    original = FakeStation._answer_local_events

    def marked(station: FakeStation, inner: dict[str, Any]) -> None:
        complete = station.rows
        if station is fake:
            named = bool(inner["payload"].get("device_info"))
            station.rows = [{**row, "mark": 0 if named else 1} for row in complete]
        try:
            original(station, inner)
        finally:
            station.rows = complete

    monkeypatch.setattr(FakeStation, "_answer_local_events", marked)

    async for session in _session(fake):
        rows = await session.async_list_history(
            *ONE_DAY, device_sn=camera, keep=lambda row: row.raw.get("mark") == 1
        )
        assert len(rows) == 22
        assert all(row.device_sn == camera for row in rows)


# -- timestamp cursor boundary completeness (10017) -------------------------------


@pytest.mark.parametrize("inclusive", [False, True], ids=["exclusive", "inclusive"])
@pytest.mark.parametrize(
    ("page_size", "known_at_boundary", "tie_size", "native"),
    [
        (20, 1, 2, False),
        (50, 1, 2, False),
        (100, 1, 2, False),
        (20, 2, 3, False),
        (20, 1, 21, False),
        (20, 1, 100, False),
        (20, 1, 2, True),
    ],
    ids=[
        "split-20",
        "split-50",
        "split-100",
        "two-known-boundary-rows",
        "tie-group-21",
        "tie-group-100",
        "native-camera",
    ],
)
async def test_timestamp_boundary_membership(
    page_size: int,
    known_at_boundary: int,
    tie_size: int,
    native: bool,
    inclusive: bool,
) -> None:
    """Neither cursor reading may omit other rows at a boundary."""
    fake = FakeStation(serial=HB2)
    fake.local_events_up_to_cursor = inclusive
    fake.local_events_device_query = "filter"

    newer = page_size - known_at_boundary
    older = 5
    total = newer + tie_size + older

    cameras = (CAMERAS[0],) if native else CAMERAS
    rows = _day_rows(DAYS[1], total, cameras)
    rows.reverse()

    boundary = rows[newer]["start_time"]
    for row in rows[newer : newer + tie_size]:
        row["start_time"] = boundary

    fake.rows = rows

    expected = [int(str(row["record_id"])) for row in rows]

    async for session in _session(fake):
        listed = await session.async_list_history(
            DAYS[1],
            count=None,
            page_size=page_size,
            device_sn=CAMERAS[0] if native else None,
        )

        actual = _ids(listed)
        assert fake.history_queries
        assert fake.history_queries[0]["count"] == page_size
        assert len(fake.history_queries) >= 2

        missing = set(expected) - set(actual)
        assert not missing, f"10017 timestamp pagination omitted identities: {sorted(missing)}"
        assert len(actual) == len(set(actual))
        assert set(actual) == set(expected)


@pytest.mark.parametrize("inclusive", [False, True], ids=["exclusive", "inclusive"])
@pytest.mark.parametrize(
    ("page_size", "known", "tie_size", "wire_counts"),
    [
        (20, 1, 2, [20, 20]),
        (50, 1, 2, [50, 50]),
        (100, 1, 2, [100, 100]),
        (20, 2, 3, [20, 20]),
        (20, 1, 21, [20, 20, 20, 40]),
        (20, 1, 100, [20, 20, 20, 40, 20, 60, 20, 80, 20, 100, 20, 120]),
    ],
)
async def test_timestamp_wire_counts(
    page_size: int,
    known: int,
    tie_size: int,
    wire_counts: list[int],
    inclusive: bool,
) -> None:
    """Expand only on a full overlap-only page and reset after progress."""
    fake = FakeStation(serial=HB2)
    fake.local_events_up_to_cursor = inclusive
    newer = page_size - known
    rows = _day_rows(DAYS[1], newer + tie_size + 5)
    rows.reverse()

    boundary = rows[newer]["start_time"]
    for row in rows[newer : newer + tie_size]:
        row["start_time"] = boundary

    fake.rows = rows
    expected = {int(str(row["record_id"])) for row in rows}

    async for session in _session(fake):
        actual = _ids(await session.async_list_history(DAYS[1], page_size=page_size, count=None))
        assert set(actual) == expected
        assert len(actual) == len(expected)

        assert [q["count"] for q in fake.history_queries] == wire_counts


@pytest.mark.parametrize("inclusive", [False, True])
@pytest.mark.parametrize("total", [0, 19, 20, 21, 40, 41, 80])
async def test_timestamp_unique_rows_and_final_overlap(
    inclusive: bool,
    total: int,
) -> None:
    """Empty, short and overlap-only final pages terminate without loss."""
    fake = FakeStation(serial=HB2)
    fake.local_events_up_to_cursor = inclusive
    fake.rows = _day_rows(DAYS[1], total)

    expected = [int(str(row["record_id"])) for row in reversed(fake.rows)]

    async for session in _session(fake):
        actual = _ids(await session.async_list_history(DAYS[1], page_size=20, count=None))

        assert actual == expected
        assert fake.history_queries[0]["count"] == 20

        assert all(q["count"] == 20 for q in fake.history_queries)
        if not inclusive:
            assert len(fake.history_queries) == 1 + max(0, (total - 1) // 19)


@pytest.mark.parametrize("tie_size", [2, 21, 100])
async def test_timestamp_inclusive_boundary_membership(
    tie_size: int,
) -> None:
    """An inclusive station may replay both the boundary and its next second."""
    fake = FakeStation(serial=HB2)
    fake.local_events_up_to_cursor = True

    newer = 19
    rows = _day_rows(DAYS[1], newer + tie_size + 5)
    rows.reverse()

    boundary = rows[newer]["start_time"]
    for row in rows[newer : newer + tie_size]:
        row["start_time"] = boundary

    fake.rows = rows
    expected = {int(str(row["record_id"])) for row in rows}

    async for session in _session(fake):
        actual = _ids(await session.async_list_history(DAYS[1], page_size=20, count=None))

        assert set(actual) == expected
        assert len(actual) == len(expected)
        assert fake.history_queries[0]["count"] == 20


async def test_timestamp_collisions_in_shared_walk() -> None:
    """Readers of a station-wide walk share physical overlap compensation."""
    serial = "T8021" + SYNTHETIC.station_sn[5:]
    fake = FakeStation(serial=serial)

    rows = _day_rows(DAYS[1], 85)
    rows.reverse()

    for index in (19, 39, 59):
        rows[index + 1]["start_time"] = rows[index]["start_time"]

    fake.rows = rows
    cameras = CAMERAS[:3]

    expected = [
        {int(str(row["record_id"])) for row in rows if row["device_sn"] == camera}
        for camera in cameras
    ]

    async for session in _session(fake):
        complete = await session.async_list_history(DAYS[1], page_size=20, count=None)
        one_walk = len(fake.history_queries)
        assert len(complete) == len(rows)

        fake.history_queries.clear()

        listed = await asyncio.gather(
            *(
                session.async_list_history(
                    DAYS[1],
                    page_size=20,
                    count=None,
                    device_sn=camera,
                )
                for camera in cameras
            )
        )

        for result, wanted in zip(listed, expected, strict=True):
            actual = _ids(result)
            assert set(actual) == wanted
            assert len(actual) == len(wanted)

        assert len(fake.history_queries) == one_walk
        assert session._history._walks == {}


async def test_timestamp_native_filter_overlap_count() -> None:
    """Overlap is counted over the selected camera's physical rows."""
    fake = FakeStation(serial=HB2)
    fake.local_events_device_query = "filter"

    camera, other = CAMERAS[:2]
    rows = _day_rows(DAYS[1], 30, (camera,))
    rows.reverse()
    boundary = rows[19]["start_time"]
    rows[20]["start_time"] = boundary

    unrelated = _day_rows(DAYS[1], 10, (other,))
    for index, row in enumerate(unrelated, start=101):
        row["record_id"] = DAY + index
        row["start_time"] = boundary

    fake.rows = rows + unrelated
    expected = {int(str(row["record_id"])) for row in rows}

    async for session in _session(fake):
        actual = _ids(
            await session.async_list_history(
                DAYS[1],
                page_size=20,
                count=None,
                device_sn=camera,
            )
        )

        assert set(actual) == expected
        assert len(actual) == len(expected)
        assert [q["count"] for q in fake.history_queries] == [20, 20]
        assert all(q.get("device_info") for q in fake.history_queries)


@pytest.mark.parametrize("inclusive", [False, True])
async def test_timestamp_midnight_rollover(
    inclusive: bool,
) -> None:
    """T+1 crosses midnight without changing the queried station day."""
    fake = FakeStation(serial=HB2)
    fake.local_events_up_to_cursor = inclusive

    rows = _day_rows(DAYS[1], 4)
    for row in rows:
        row["start_time"] = "2026-10-25 23:59:59"  # hygiene: ok

    fake.rows = rows

    expected = {int(str(row["record_id"])) for row in rows}

    async for session in _session(fake):
        actual = _ids(await session.async_list_history(DAYS[1], page_size=2, count=None))

        assert set(actual) == expected
        assert len(actual) == len(expected)

        queries = fake.history_queries

        assert [q["count"] for q in queries] == [2, 2, 4, 2, 6]
        assert [q["start_time"] for q in queries] == ["0", *(["20261026000000"] * 4)]
        assert all(q["start_date"] == DAYS[1] for q in queries)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("start_time", "invalid", "invalid pagination timestamp"),
        ("record_id", 0, "no stable pagination identity"),
    ],
)
async def test_timestamp_invalid_full_page(
    field: str,
    value: object,
    message: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An unusable pagination key ends the day with its received rows and a warning."""
    fake = FakeStation(serial=HB2)
    fake.rows = _day_rows(DAYS[1], 20)

    fake.rows[-1][field] = value

    expected = {int(str(row["record_id"])) for row in fake.rows}
    async for session in _session(fake):
        with caplog.at_level(logging.WARNING, logger=history_module.__name__):
            actual = _ids(await session.async_list_history(DAYS[1], page_size=20, count=None))

        assert set(actual) == expected
        assert len(actual) == len(expected)
        assert message in caplog.text
        assert len(fake.history_queries) == 1
        assert session._history._walks == {}


async def test_timestamp_shared_warning_and_recovery(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A bad day retains rows for shared readers; older days and a fresh walk still work."""
    serial = "T8021" + SYNTHETIC.station_sn[5:]
    fake = FakeStation(serial=serial)
    older = _day_rows(DAYS[0], 60)
    newer = _day_rows(DAYS[1], 60)
    fake.rows = older + newer

    original = FakeStation._answer_local_events
    corrupt = True

    def answer(
        station: FakeStation,
        inner: dict[str, Any],
    ) -> None:
        if station is fake and corrupt:
            query = inner.get("payload") or {}
            if query.get("start_date") == DAYS[1] and query.get("start_time") not in ("0", None):
                # Simulate firmware ignoring the continuation cursor.
                inner = {
                    **inner,
                    "payload": {**query, "start_time": "0"},
                }

        original(station, inner)

    monkeypatch.setattr(FakeStation, "_answer_local_events", answer)

    async for session in _session(fake):
        with caplog.at_level(logging.WARNING, logger=history_module.__name__):
            results = await asyncio.gather(
                *(
                    session.async_list_history(
                        *DAYS,
                        page_size=20,
                        count=None,
                        device_sn=camera,
                    )
                    for camera in CAMERAS[:3]
                )
            )

        for camera, result in zip(CAMERAS[:3], results, strict=True):
            expected = {
                int(str(row["record_id"]))
                for row in older + newer[-20:]
                if row["device_sn"] == camera
            }
            assert set(_ids(result)) == expected
            assert len(result) == len(expected)
        assert caplog.text.count("local history returned rows beyond its cursor") == 1
        assert sum(q["start_date"] == DAYS[1] for q in fake.history_queries) == 2
        assert session._history._walks == {}

        corrupt = False
        fake.history_queries.clear()

        recovered = _ids(await session.async_list_history(*DAYS, page_size=20, count=None))

        expected = {int(str(row["record_id"])) for row in fake.rows}

        assert set(recovered) == expected
        assert len(recovered) == len(expected)
        assert session._history._walks == {}


async def test_timestamp_missing_time_preserves_received_rows(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Missing timestamps prevent paging, not access to received rows."""
    fake = FakeStation(serial=HB2)
    fake.rows = _day_rows(DAYS[1], 20)
    fake.rows[-1]["start_time"] = ""

    expected = {int(str(row["record_id"])) for row in fake.rows}

    async for session in _session(fake):
        with caplog.at_level(logging.WARNING, logger=history_module.__name__):
            actual = _ids(await session.async_list_history(DAYS[1], page_size=20, count=None))

        assert set(actual) == expected
        assert len(actual) == len(expected)
        assert len(fake.history_queries) == 1
        assert "incomplete start_time data" in caplog.text
        assert session._history._walks == {}


@pytest.mark.parametrize("inclusive", [False, True], ids=["exclusive", "inclusive"])
async def test_timestamp_capped_station_preserves_membership(
    inclusive: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A station capped at the normal page size must not silently truncate a day."""
    fake = FakeStation(serial=HB2)
    fake.local_events_up_to_cursor = inclusive
    fake.rows = _day_rows(DAYS[1], 45)
    expected = {int(str(row["record_id"])) for row in fake.rows}
    requested: list[int] = []
    original = FakeStation._answer_local_events

    def capped(station: FakeStation, inner: dict[str, Any]) -> None:
        if station is not fake:
            original(station, inner)
            return
        query = inner["payload"]
        count = int(query["count"])
        requested.append(count)
        original(station, {**inner, "payload": {**query, "count": min(count, 20)}})

    monkeypatch.setattr(FakeStation, "_answer_local_events", capped)
    async for session in _session(fake):
        actual = _ids(await session.async_list_history(DAYS[1], count=None, page_size=20))
        missing = expected - set(actual)
        assert not missing, (
            f"capped station omitted identities: {len(missing)} missing, "
            f"{len(actual)}/{len(expected)} returned, requests={requested}"
        )
        assert set(actual) == expected
        assert len(actual) == len(expected)
        assert requested
        assert all(count == 20 for count in requested)


@pytest.mark.parametrize("inclusive", [False, True], ids=["exclusive", "inclusive"])
@pytest.mark.parametrize("boundary_crowd", [0, 1, 19, 20, 21])
@pytest.mark.parametrize("next_second_crowd", [0, 1, 19, 20, 21])
@pytest.mark.parametrize("newer_count", [0, 19])
async def test_timestamp_adjacent_second_crowd_matrix(
    inclusive: bool,
    boundary_crowd: int,
    next_second_crowd: int,
    newer_count: int,
) -> None:
    """Both cursor readings must preserve adjacent-second crowds and older rows."""
    fake = FakeStation(serial=HB2)
    fake.local_events_up_to_cursor = inclusive
    rows = _day_rows(DAYS[1], 5 + boundary_crowd + next_second_crowd + newer_count)
    stamps = [row["start_time"] for row in _day_rows(DAYS[1], 7 + newer_count)]
    first_end = 5 + boundary_crowd
    second_end = first_end + next_second_crowd
    for row in rows[5:first_end]:
        row["start_time"] = stamps[5]
    for row in rows[first_end:second_end]:
        row["start_time"] = stamps[6]
    for index, row in enumerate(rows[second_end:]):
        row["start_time"] = stamps[7 + index]
    fake.rows = rows
    expected = {int(str(row["record_id"])) for row in rows}

    async for session in _session(fake):
        actual = _ids(await session.async_list_history(DAYS[1], count=None, page_size=20))
        assert set(actual) == expected
        assert len(actual) == len(expected)
        counts = [q["count"] for q in fake.history_queries]
        assert counts[0] == 20
        assert len(counts) < 20
        # This case distinguishes the two cursor readings: the inclusive
        # station must count the entire following second as well as the boundary.
        if boundary_crowd == next_second_crowd == 20 and newer_count == 0:
            assert counts == [20, 20, 40, 20, 60 if inclusive else 40]


@pytest.mark.parametrize(
    ("anomaly", "reason"),
    [
        ("over-count", "exceeded its requested count"),
        ("changed-time", "changed a pagination identity's timestamp"),
        ("backwards", "pagination moved backwards"),
    ],
)
async def test_timestamp_anomalous_page_retains_rows(
    anomaly: str,
    reason: str,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Malformed physical pages end the walk but retain the identities received."""
    fake = FakeStation(serial=HB2)
    fake.local_events_up_to_cursor = anomaly == "backwards"
    fake.rows = _day_rows(DAYS[1], 60)
    rows = fake.rows
    original = FakeStation._answer_local_events

    def answer(station: FakeStation, inner: dict[str, Any]) -> None:
        if station is not fake:
            original(station, inner)
            return
        query = inner["payload"]
        if anomaly == "over-count":
            original(station, {**inner, "payload": {**query, "count": 21}})
            return
        if query["start_time"] == "0":
            original(station, inner)
            return
        if anomaly == "changed-time":
            station.rows = [
                {**row, "start_time": rows[39]["start_time"]} if index == 40 else row
                for index, row in enumerate(rows)
            ]
        else:
            station.rows = [{**row, "start_time": rows[41]["start_time"]} for row in rows[:20]]
        try:
            original(station, inner)
        finally:
            station.rows = rows

    monkeypatch.setattr(FakeStation, "_answer_local_events", answer)
    if anomaly == "over-count":
        received = rows[-21:]
    elif anomaly == "changed-time":
        received = rows[-39:]
    else:
        received = rows[-20:] + rows[:20]
    expected = {int(str(row["record_id"])) for row in received}

    async for session in _session(fake):
        with caplog.at_level(logging.WARNING, logger=history_module.__name__):
            actual = _ids(await session.async_list_history(DAYS[1], page_size=20, count=None))
        assert set(actual) == expected
        assert len(actual) == len(expected)
        assert caplog.text.count(reason) == 1
        assert len(fake.history_queries) == (1 if anomaly == "over-count" else 2)
        assert session._history._walks == {}


async def test_timestamp_no_progress_after_expansion(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A full repeated page after expansion ends the walk with a warning."""
    fake = FakeStation(serial=HB2)
    rows = _day_rows(DAYS[1], 20)
    for row in rows:
        row["start_time"] = rows[-1]["start_time"]
    fake.rows = rows

    original = FakeStation._answer_local_events

    def answer(station: FakeStation, inner: dict[str, Any]) -> None:
        if station is fake and inner["payload"]["count"] == 40:
            station.rows = rows + rows
            try:
                original(station, inner)
            finally:
                station.rows = rows
        else:
            original(station, inner)

    monkeypatch.setattr(FakeStation, "_answer_local_events", answer)
    expected = [int(str(row["record_id"])) for row in reversed(rows)]

    async for session in _session(fake):
        with caplog.at_level(logging.WARNING, logger=history_module.__name__):
            actual = _ids(await session.async_list_history(DAYS[1], page_size=20, count=None))

        assert actual == expected
        assert len(actual) == len(set(actual))
        assert [q["count"] for q in fake.history_queries] == [20, 20, 40]
        assert caplog.text.count("pagination made no progress") == 1
        assert session._history._walks == {}


@pytest.mark.parametrize("inclusive", [False, True], ids=["exclusive", "inclusive"])
async def test_timestamp_hard_cap_crowd_limitation(
    inclusive: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cap can hide a crowd larger than capacity; an expanded short page is ambiguous."""
    fake = FakeStation(serial=HB2)
    fake.local_events_up_to_cursor = inclusive
    rows = _day_rows(DAYS[1], 26)
    for row in rows[5:]:
        row["start_time"] = rows[-1]["start_time"]
    fake.rows = rows
    requested: list[int] = []
    original = FakeStation._answer_local_events

    def capped(station: FakeStation, inner: dict[str, Any]) -> None:
        if station is not fake:
            original(station, inner)
            return
        query = inner["payload"]
        count = int(query["count"])
        requested.append(count)
        original(station, {**inner, "payload": {**query, "count": min(count, 20)}})

    monkeypatch.setattr(FakeStation, "_answer_local_events", capped)
    async for session in _session(fake):
        actual = _ids(await session.async_list_history(DAYS[1], page_size=20, count=None))
        assert actual == [int(str(row["record_id"])) for row in reversed(rows[-20:])]
        assert requested == [20, 20, 40]
        assert session._history._walks == {}
