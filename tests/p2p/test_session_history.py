"""A station session's history queries: which stations the client asks for local events."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import date

import pytest

from eufy_home_security.devices._history_verb_data import NO_LOCAL_EVENTS
from eufy_home_security.devices.app_models import APP_STATIONS
from eufy_home_security.devices.types import MODELS, DeviceKind
from eufy_home_security.exceptions import UnsupportedError
from eufy_home_security.p2p.messages import HISTORY_RECORD_COUNTER, lists_local_events
from eufy_home_security.p2p.session import StationSession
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
