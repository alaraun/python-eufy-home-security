"""Whether a lock without a held session is online (``EufySecurity.device_online``,
``DeviceOnlineChanged``): the repeated offline status, what the lock itself says, and when the
device list is fetched for it."""

from __future__ import annotations

import asyncio
import dataclasses
import json
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any

import pytest

from eufy_home_security import client as client_module
from eufy_home_security import lock_online
from eufy_home_security._logging import redact_serial
from eufy_home_security.client import EufySecurity
from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices.locks import LockState
from eufy_home_security.devices.online import OnlineReading, OnlineSource
from eufy_home_security.devices.types import MODELS
from eufy_home_security.events import (
    DetectionType,
    DeviceOnlineChanged,
    Event,
    EventBus,
    EventSource,
    LockStateChanged,
    ProductLine,
    PushMessageType,
    SecurityEvent,
    StationStateChanged,
)
from eufy_home_security.exceptions import CommunicationError, StationUnreachableError
from eufy_home_security.identity import StationClaims
from eufy_home_security.inclusion import Reach
from eufy_home_security.lock_online import LockOnline
from eufy_home_security.p2p.session import StationSession
from eufy_home_security.push.decode import decode_push
from eufy_home_security.storage import MemoryStore
from eufy_home_security.testing import (
    SYNTHETIC,
    FakeCloud,
    FakeLock,
    FakeStation,
    build_eufy_security,
    warm_store,
)
from tests.virtual_time import run_virtual

LOCK_SN = "T85D0P2000000001"
LOCK2_SN = "T85L0P2000000002"
HUB_SN = "T8030P2000000009"
T0 = 1_700_000_000.0
CLOUD, MQTT, PUSH, SESSION = (
    OnlineSource.CLOUD,
    OnlineSource.MQTT,
    OnlineSource.PUSH,
    OnlineSource.SESSION,
)
MINUTE, HOUR = 60.0, 3600.0
OFFLINE_PUSH, UNLOCK_PUSH, LOW_BATTERY_PUSH = 516, 257, 513
RING, PERSON = DetectionType.DOORBELL_PRESS, DetectionType.PERSON


def entry(
    serial: str = LOCK_SN, status: str | None = "1", parent: str | None = None, **params: str
) -> dict[str, Any]:
    """A Wi-Fi lock's device-list entry whose own status (1140) is ``status``, undated as the
    cloud's is; ``params`` (``p1131="1"``) adds others."""
    values = {int(k[1:]): v for k, v in params.items()}
    if status is not None:
        values[1140] = status
    return {
        "device_sn": serial,
        "device_type": 202,
        "device_name": "Door",
        "device_new_pn": serial[:5],
        "parent_sn": parent or serial,
        "params": [
            {"param_type": k, "param_value": v, "update_time": 0} for k, v in values.items()
        ],
    }


def push(
    event_type: int | None, *, at: float | None = None, serial: str = LOCK_SN, **fields: Any
) -> SecurityEvent:
    named: dict[str, Any] = {"device_sn": serial, "station_sn": serial, **fields}
    return SecurityEvent(
        source=EventSource.CLOUD,
        event_type=event_type,
        event_time_ms=None if at is None else int(at * 1000),
        **named,
    )


class Rig:
    """A :class:`LockOnline` on a clock the test moves; its scope is the locks last listed."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *serials: str) -> None:
        self.now = 1000.0
        self.serials = serials or (LOCK_SN,)
        self.live: set[str] = set()
        self.events: list[DeviceOnlineChanged] = []
        self.woken = 0
        clock = SimpleNamespace(monotonic=lambda: self.now, time=lambda: T0 + self.now - 1000.0)
        monkeypatch.setattr(lock_online, "time", clock)
        bus = EventBus()
        bus.subscribe(self._on_event)
        self.online = LockOnline(
            bus,
            lambda: {sn: CloudDevice.from_api(entry(sn)) for sn in self.serials},
            live=self.live.__contains__,
            changed=lambda _serial: None,
            wake=self._wake,
        )

    def _on_event(self, event: Event) -> None:
        assert isinstance(event, DeviceOnlineChanged)
        assert self.online.reading(event.device_sn) == (
            None
            if event.online is None or event.source is None
            else OnlineReading(
                online=event.online, source=event.source, observed_at=0, code=event.code
            )
        )
        self.events.append(event)

    def _wake(self) -> None:
        self.woken += 1

    @property
    def said(self) -> list[bool | None]:
        return [e.online for e in self.events]

    def fetched(
        self,
        status: str | Mapping[str, str] | None,
        *,
        asked: float | None = None,
        by_consumer: bool = False,
        **params: str,
    ) -> None:
        """A list asked for at ``asked`` (now) arrives now, fetched by the client's timer or
        by the consumer's own call."""
        by_serial = status if isinstance(status, Mapping) else dict.fromkeys(self.serials, status)
        if not by_consumer:
            self.online.begin_fetch()
        devices = [
            CloudDevice.from_api(entry(sn, value, **params)) for sn, value in by_serial.items()
        ]
        listed = {d.device_sn: d for d in devices}
        self.online.apply(listed, asked=self.now if asked is None else asked)

    def is_online(self, serial: str = LOCK_SN) -> bool | None:
        reading = self.online.reading(serial)
        return None if reading is None else reading.online

    def go_offline(self) -> None:
        self.fetched("0")
        self.now += MINUTE
        self.fetched("0")
        assert self.is_online() is False


@pytest.fixture
def rig(monkeypatch: pytest.MonkeyPatch) -> Rig:
    return Rig(monkeypatch)


def test_only_an_offline_status_repeated_after_the_wait_reads_offline(rig: Rig) -> None:
    rig.fetched("1")
    assert rig.online.next_fetch() is None
    rig.now += HOUR
    rig.fetched("0")
    assert rig.is_online() is True
    due = rig.now + MINUTE
    assert rig.online.next_fetch() == due
    rig.now = due - 0.1
    rig.fetched("0")  # a fetch for a push, say: too early to confirm
    assert rig.is_online() is True
    assert rig.online.next_fetch() == due
    rig.now = due
    rig.fetched("0")
    reading = rig.online.reading(LOCK_SN)
    assert reading == OnlineReading(online=False, source=CLOUD, observed_at=0)
    assert reading.observed_at == T0 + HOUR + MINUTE
    assert rig.said == [True, False]
    assert rig.online.offline_confirmed == 1
    rig.now += HOUR
    rig.fetched("0")
    assert rig.said == [True, False]
    assert rig.online.offline_confirmed == 1
    again = rig.online.reading(LOCK_SN)
    assert again is not None
    assert again.observed_at == T0 + 2 * HOUR + MINUTE


def test_a_repeat_counts_from_a_fetch_asked_after_the_wait(rig: Rig) -> None:
    rig.fetched("0")
    rig.now += MINUTE + 5
    rig.fetched("0", asked=rig.now - 6)
    assert rig.is_online() is None
    rig.fetched("0", asked=rig.now - 5)
    assert rig.is_online() is False


def test_a_status_back_online_before_the_repeat_changes_nothing(rig: Rig) -> None:
    rig.fetched("1")
    rig.now += HOUR
    rig.fetched("0")
    rig.now += MINUTE
    rig.fetched("1")
    assert rig.online.next_fetch() is None
    rig.now += HOUR
    rig.fetched("0")  # a first one again, not the repeat
    assert rig.said == [True]
    assert rig.is_online() is True


def test_a_slow_answer_starts_the_wait_when_it_arrives(rig: Rig) -> None:
    rig.now += 5
    rig.fetched("0", asked=rig.now - 5)
    assert rig.online.next_fetch() == rig.now + MINUTE


def test_an_answer_that_was_asked_before_the_last_one_is_dropped(rig: Rig) -> None:
    rig.now += 10
    rig.fetched("1")
    rig.fetched("0", asked=rig.now - 1)
    assert rig.online.next_fetch() is None


@pytest.mark.parametrize("first", ["1", None], ids=["online", "unknown"])
def test_the_lock_itself_reads_online_at_once(rig: Rig, first: str | None) -> None:
    rig.fetched(first)
    rig.now += HOUR
    rig.go_offline()
    rig.now += 5
    rig.online.heard(LOCK_SN, MQTT)
    reading = rig.online.reading(LOCK_SN)
    assert reading == OnlineReading(online=True, source=MQTT, observed_at=0)
    assert reading.observed_at == T0 + rig.now - 1000
    assert rig.online.next_fetch() is None  # the outage is over
    assert rig.said[-2:] == [False, True]


def test_a_message_between_the_two_fetches_cancels_the_confirmation(rig: Rig) -> None:
    rig.fetched("1")
    rig.now += HOUR
    rig.fetched("0")
    rig.now += 30
    rig.online.heard(LOCK_SN, MQTT)
    assert rig.online.next_fetch() is None
    rig.now += 30
    rig.fetched("0")  # a first one again
    assert rig.is_online() is True
    assert rig.online.next_fetch() == rig.now + MINUTE
    assert rig.said == [True]


def test_a_message_as_old_as_a_later_fetchs_request_does_not_outweigh_it(rig: Rig) -> None:
    rig.online.heard(LOCK_SN, MQTT)
    rig.fetched("0")
    assert rig.online.next_fetch() == rig.now + MINUTE


@pytest.mark.parametrize("before", [1.0, 0.0])
def test_a_message_no_newer_than_the_fetchs_request_does_not_count(rig: Rig, before: float) -> None:
    rig.now += HOUR
    rig.fetched("0")
    rig.now += 1
    rig.online.heard(LOCK_SN, PUSH, age=1 + before)
    assert rig.said == []
    rig.now += MINUTE
    rig.fetched("0")
    assert rig.said == [False]


def test_a_message_while_the_confirming_fetch_is_out_outweighs_its_answer(rig: Rig) -> None:
    rig.fetched("0")
    rig.now += MINUTE
    asked = rig.now
    rig.now += 1
    rig.online.heard(LOCK_SN, MQTT)
    rig.now += 1
    rig.fetched("0", asked=asked)
    assert rig.is_online() is True
    assert rig.online.next_fetch() is None


def test_an_older_message_does_not_replace_a_newer_one(rig: Rig) -> None:
    rig.now += HOUR
    rig.online.heard(LOCK_SN, MQTT)
    rig.online.heard(LOCK_SN, PUSH, age=30)
    reading = rig.online.reading(LOCK_SN)
    assert reading is not None
    assert reading.source is MQTT


def test_a_live_session_outweighs_an_offline_status(rig: Rig) -> None:
    rig.live.add(LOCK_SN)
    rig.fetched("0")
    rig.now += MINUTE
    rig.fetched("0")
    assert rig.online.reading(LOCK_SN) == OnlineReading(online=True, source=SESSION, observed_at=0)
    rig.live.clear()
    rig.now += HOUR
    rig.go_offline()


def test_a_list_that_does_not_tell_makes_the_reading_unknown(rig: Rig) -> None:
    rig.go_offline()
    rig.now += HOUR
    rig.fetched(None)
    assert rig.said == [False, None]
    assert rig.events[-1] == DeviceOnlineChanged(device_sn=LOCK_SN, online=None)
    assert rig.online.next_fetch() is None
    rig.now += HOUR
    rig.fetched("0")
    rig.now += HOUR
    rig.fetched({})  # the lock left the list: the first offline status counts no more
    rig.now += HOUR
    rig.fetched("0")
    assert rig.is_online() is None


def test_another_offline_reason_is_reported(rig: Rig) -> None:
    rig.go_offline()
    rig.now += HOUR
    rig.fetched("0", p1131="3")
    assert rig.said == [False, False]
    assert rig.events[-1].code == 3
    assert rig.events[-1].observed_at == T0 + HOUR + MINUTE


def test_a_failed_confirming_fetch_is_not_repeated(rig: Rig) -> None:
    rig.fetched("1")
    rig.now += MINUTE
    rig.fetched("0")
    rig.now += MINUTE
    rig.online.begin_fetch()  # and no answer
    assert rig.online.next_fetch() is None
    assert rig.is_online() is True
    rig.now += HOUR
    rig.fetched("0")  # the next ordinary fetch confirms
    assert rig.said == [True, False]
    rig.fetched("1")
    rig.now += HOUR
    rig.fetched("0")  # the next outage is asked for again
    assert rig.online.next_fetch() == rig.now + MINUTE


def test_an_offline_lock_is_fetched_every_15_minutes_for_6_hours(rig: Rig) -> None:
    rig.go_offline()
    began = rig.now
    asked: list[float] = []
    while (due := rig.online.next_fetch()) is not None:
        asked.append(due - began)
        rig.now = due
        if len(asked) % 2:
            rig.online.begin_fetch()  # a fetch that fails waits as long
        else:
            rig.fetched("0")
    assert asked == [15 * MINUTE * n for n in range(1, 25)]
    rig.now += HOUR
    rig.fetched("0")
    assert rig.online.next_fetch() is None


def test_a_consumers_own_refresh_puts_the_next_fetch_off(rig: Rig) -> None:
    rig.go_offline()
    rig.now += 10 * MINUTE
    rig.fetched("0", by_consumer=True)
    assert rig.online.next_fetch() == rig.now + 15 * MINUTE


def test_each_outage_has_its_own_6_hours(monkeypatch: pytest.MonkeyPatch) -> None:
    rig = Rig(monkeypatch, LOCK_SN, LOCK2_SN)
    rig.fetched({LOCK_SN: "0", LOCK2_SN: "1"})
    rig.now += MINUTE
    rig.fetched({LOCK_SN: "0", LOCK2_SN: "1"})
    rig.now += 7 * HOUR
    rig.fetched("0")
    assert rig.online.next_fetch() == rig.now + MINUTE  # the second lock's confirmation
    rig.now += MINUTE
    rig.fetched("0")
    assert rig.online.next_fetch() == rig.now + 15 * MINUTE
    assert rig.said == [True, False, False]


def test_an_offline_push_asks_for_one_fetch_in_10_minutes(rig: Rig) -> None:
    rig.fetched("1")
    rig.now += MINUTE
    rig.online.on_push(push(OFFLINE_PUSH))
    assert rig.online.next_fetch() == rig.now
    assert rig.woken
    assert rig.said == [True]  # the push itself says nothing
    rig.fetched("1")
    assert rig.online.next_fetch() is None
    rig.now += 10 * MINUTE - 1
    rig.online.on_push(push(OFFLINE_PUSH))
    assert rig.online.next_fetch() is None
    rig.now += 1
    rig.online.on_push(push(OFFLINE_PUSH))
    assert rig.online.next_fetch() == rig.now


@pytest.mark.parametrize("answered", [True, False], ids=["by-the-consumer", "failed"])
def test_a_fetch_for_a_push_is_made_once(rig: Rig, answered: bool) -> None:
    rig.online.on_push(push(OFFLINE_PUSH))
    if answered:
        rig.fetched("1", by_consumer=True)
    else:
        rig.online.begin_fetch()
    assert rig.online.next_fetch() is None


@pytest.mark.parametrize(
    "event",
    [
        push(OFFLINE_PUSH, serial=LOCK2_SN),
        push(OFFLINE_PUSH, at=T0 - 301),
        push(LOW_BATTERY_PUSH),
        push(OFFLINE_PUSH, device_sn=None),
        SecurityEvent(source=EventSource.CLOUD, event_type=OFFLINE_PUSH),
    ],
    ids=["another-lock", "old", "no-lock-push", "no-device", "no-serial"],
)
def test_other_pushes_ask_for_nothing(rig: Rig, event: SecurityEvent) -> None:
    rig.online.on_push(event)
    assert rig.online.next_fetch() is None
    assert rig.said == []


def test_a_push_the_lock_caused_counts_from_its_own_time(rig: Rig) -> None:
    rig.now += HOUR
    rig.go_offline()
    now = T0 + rig.now - 1000
    rig.now += 100
    rig.online.on_push(push(UNLOCK_PUSH, at=now - 30))  # before the fetch that confirmed
    assert rig.is_online() is False
    rig.online.on_push(push(UNLOCK_PUSH, at=now + 1))
    reading = rig.online.reading(LOCK_SN)
    assert reading == OnlineReading(online=True, source=PUSH, observed_at=0)
    assert reading.observed_at == now + 1
    rig.online.on_push(push(UNLOCK_PUSH, at=now + 5000))  # dated ahead of this clock
    reading = rig.online.reading(LOCK_SN)
    assert reading is not None
    assert reading.observed_at == now + 100


@pytest.mark.parametrize(("before", "counts"), [(10, True), (29, True), (30, False), (45, False)])
def test_a_push_dated_a_little_before_the_list_still_counts(
    rig: Rig, before: float, counts: bool
) -> None:
    """Its time is another clock's: under 30 s before the request it may be the newer one."""
    rig.go_offline()
    asked = T0 + rig.now - 1000
    rig.now += 5
    rig.online.on_push(push(UNLOCK_PUSH, at=asked - before))
    assert rig.is_online() is counts
    if counts:
        reading = rig.online.reading(LOCK_SN)
        assert reading is not None
        assert reading.observed_at == asked - before  # shown as dated


def test_a_push_that_arrived_before_the_list_was_asked_for_does_not_outweigh_it(rig: Rig) -> None:
    """Whatever its date: it was sent before it arrived."""
    rig.now += HOUR
    rig.online.on_push(push(UNLOCK_PUSH, at=T0 + rig.now - 1000 - 10))
    assert rig.is_online() is True
    rig.now += 1
    rig.fetched("0")
    assert rig.online.next_fetch() == rig.now + MINUTE


def test_a_push_dated_before_a_list_on_its_way_outweighs_its_answer(rig: Rig) -> None:
    asked = rig.now
    rig.now += 5
    rig.online.on_push(push(UNLOCK_PUSH, at=T0 - 10))
    rig.now += 1
    rig.fetched("0", asked=asked)
    assert rig.is_online() is True
    assert rig.online.next_fetch() is None


def test_an_old_push_does_not_undo_a_message_newer_than_the_list(rig: Rig) -> None:
    rig.now += HOUR
    asked = rig.now
    rig.now += 1
    rig.online.heard(LOCK_SN, MQTT)
    rig.now += 1
    rig.online.on_push(push(UNLOCK_PUSH, at=T0 + rig.now - 1000 - 50))
    rig.fetched("0", asked=asked)
    assert rig.online.next_fetch() is None


def test_a_late_push_counts_beside_a_message_heard_before_the_list(rig: Rig) -> None:
    rig.now += HOUR
    rig.online.heard(LOCK_SN, MQTT)
    rig.now += 1
    rig.fetched("0")
    rig.now += 2
    rig.online.on_push(push(UNLOCK_PUSH, at=T0 + rig.now - 1000 - 6))
    assert rig.online.next_fetch() is None  # the pending confirmation is dropped
    reading = rig.online.reading(LOCK_SN)
    assert reading is not None
    assert reading.source is MQTT  # dated later


SECURITY = PushMessageType.SECURITY


@pytest.mark.parametrize(
    "event",
    [
        *(push(kind) for kind in DetectionType),
        push(None, msg_type=SECURITY, short_form=True),
        push(None, msg_type=SECURITY, fetch_id="1a"),
        push(UNLOCK_PUSH, msg_type=SECURITY, short_form=True),
        push(262),
        push(517),
    ],
    ids=[
        *(kind.name.lower() for kind in DetectionType),
        "motion-without-a-code",
        "face-without-a-code",
        "unlock",
        "lock",
        "jam",
    ],
)
def test_a_push_only_the_lock_can_cause_ends_its_offline_reading(
    rig: Rig, event: SecurityEvent
) -> None:
    rig.go_offline()
    rig.now += 1
    woken = rig.woken
    rig.online.on_push(event)
    assert rig.online.reading(LOCK_SN) == OnlineReading(online=True, source=PUSH, observed_at=0)
    assert rig.said == [False, True]
    assert rig.online.next_fetch() is None
    assert rig.woken == woken


@pytest.mark.parametrize(
    "event",
    [
        push(OFFLINE_PUSH),
        push(OFFLINE_PUSH, msg_type=SECURITY, short_form=True),
        push(LOW_BATTERY_PUSH),
        push(None, msg_type=PushMessageType.BATTERY_LOW),
        push(518),  # an alert the library does not name
        push(9999),
        push(9999, msg_type=SECURITY, short_form=True),  # shown as motion
        push(9999, msg_type=SECURITY, fetch_id="1a"),  # shown as a person
        push(9999, msg_type=PushMessageType.MOTION_SENSOR),
        push(None),
        push(None, msg_type=PushMessageType.SMARTLOCK),
        push(None, msg_type=PushMessageType.UPGRADE_STATUS),
        push(None, msg_type=PushMessageType.ARMING, guard_mode=0),
        push(None, msg_type=PushMessageType.ALARM, alarm_type=3),
        push(3107, product_line=ProductLine.BABY_CARE),
        decode_push({"type": "10100", "device_sn": LOCK_SN, "event_type": "3103"}),
    ],
    ids=[
        "offline",
        "offline-in-short-form",
        "low-battery",
        "low-battery-message",
        "forced",
        "unknown-code",
        "unknown-code-in-short-form",
        "unknown-code-with-a-face",
        "unknown-code-of-a-motion-sensor",
        "nothing-named",
        "lock-message",
        "firmware",
        "arming",
        "alarm",
        "another-product-line",
        "account",
    ],
)
def test_a_push_that_may_not_come_from_the_lock_leaves_it_offline(
    rig: Rig, event: SecurityEvent
) -> None:
    rig.go_offline()
    rig.now += 1
    rig.online.on_push(event)
    assert rig.said == [False]


@pytest.mark.parametrize(("before", "counts"), [(29, True), (30, False), (HOUR, False)])
def test_a_ring_counts_from_its_own_time(rig: Rig, before: float, counts: bool) -> None:
    """One delivered late, or once more, does not bring back a lock listed offline after it."""
    rig.now += 2 * HOUR
    rig.go_offline()
    asked = T0 + rig.now - 1000
    rig.now += 5
    rig.online.on_push(push(RING, at=asked - before))
    assert rig.is_online() is counts


def test_a_further_copy_of_a_push_counts_from_its_own_time_only(rig: Rig) -> None:
    rig.now += HOUR
    rang = T0 + rig.now - 1000
    rig.go_offline()
    rig.now += 5
    rig.online.on_push(push(PERSON, at=rang, enriches=True))
    rig.online.on_push(push(PERSON, enriches=True))  # undated: later than its first copy
    assert rig.is_online() is False
    rig.online.on_push(push(PERSON, at=T0 + rig.now - 1000, enriches=True))
    assert rig.is_online() is True


@pytest.mark.parametrize(
    ("named", "counts"),
    [
        ({"device_sn": None}, True),
        ({"device_sn": LOCK_SN, "station_sn": HUB_SN}, True),
        ({"device_sn": None, "station_sn": HUB_SN}, False),
        ({"device_sn": "T8020P2000000001"}, False),
        ({"device_sn": LOCK2_SN, "station_sn": LOCK2_SN}, False),
        ({"device_sn": None, "station_sn": None}, False),
    ],
    ids=["its-station-only", "behind-a-hub", "the-hub-only", "paired-to-it", "another", "nothing"],
)
def test_a_push_counts_for_the_device_it_is_about(
    rig: Rig, named: dict[str, Any], counts: bool
) -> None:
    """One that names no device is about its station: a lock on its own, never a paired one."""
    rig.go_offline()
    rig.now += 1
    rig.online.on_push(push(RING, **named))
    assert rig.is_online() is counts


def test_a_reading_dates_from_the_request_of_its_list(rig: Rig) -> None:
    rig.now += 5
    rig.fetched("1", asked=rig.now - 5)
    reading = rig.online.reading(LOCK_SN)
    assert reading is not None
    assert reading.observed_at == T0


@pytest.mark.parametrize("source", [MQTT, PUSH, SESSION])
def test_an_offline_reading_the_lock_ends_itself_is_counted(rig: Rig, source: OnlineSource) -> None:
    rig.go_offline()
    assert rig.online.offline_ended_by_lock == 0
    rig.now += 1
    rig.online.heard(LOCK_SN, source)
    rig.online.heard(LOCK_SN, source)  # online already
    assert rig.online.offline_ended_by_lock == 1
    rig.now += 1
    rig.go_offline()
    rig.now += HOUR
    rig.fetched("1")  # ended by the list
    assert (rig.online.offline_confirmed, rig.online.offline_ended_by_lock) == (2, 1)


def test_a_lock_this_client_no_longer_serves_has_no_reading(rig: Rig) -> None:
    rig.fetched("0")
    rig.serials = ()
    assert rig.online.next_fetch() is None
    rig.now += 1
    rig.online.heard(LOCK_SN, MQTT)
    assert rig.said == []
    rig.serials = (LOCK_SN,)
    rig.now += MINUTE
    rig.fetched("0")
    rig.serials = ()
    assert rig.is_online() is None
    rig.fetched({LOCK_SN: "0"})
    assert rig.said == [False]
    rig.serials = (LOCK_SN,)
    assert rig.is_online() is None  # a new reading starts from nothing


# ── the client: on a loop whose clock jumps from timer to timer ──────────────


class Account:
    """A client on a :class:`FakeCloud`, on virtual time, that notes when it fetched the device
    list (seconds from its creation) and what it said about each lock."""

    def __init__(
        self,
        monkeypatch: pytest.MonkeyPatch,
        *devices: dict[str, Any],
        store: MemoryStore | None = None,
        **kwargs: Any,
    ) -> None:
        loop = asyncio.get_running_loop()
        self._began = loop.time()
        clock = SimpleNamespace(monotonic=loop.time, time=lambda: T0 + loop.time())
        monkeypatch.setattr(lock_online, "time", clock)
        monkeypatch.setattr(client_module, "time", clock)
        self.cloud = kwargs.pop("cloud", None) or FakeCloud(devices=list(devices))
        self.eufy: EufySecurity = build_eufy_security(
            email=kwargs.pop("email", SYNTHETIC.email),
            store=store or MemoryStore(),
            cloud=self.cloud,
            **kwargs,
        )
        self.said: list[tuple[str, bool | None]] = []
        self.fetches: list[float] = []
        self.on_fetch: Callable[[], None] | None = None
        self.eufy.subscribe(self._on_event)
        fetch = self.eufy.cloud.async_fetch_devices

        async def noted(**options: bool) -> list[CloudDevice]:
            self.fetches.append(self.now)
            devices = await fetch(**options)
            if self.on_fetch is not None:
                self.on_fetch()
            return devices

        monkeypatch.setattr(self.eufy.cloud, "async_fetch_devices", noted)

    def _on_event(self, event: Event) -> None:
        if isinstance(event, DeviceOnlineChanged):
            self.said.append((event.device_sn, event.online))

    @property
    def now(self) -> float:
        return asyncio.get_running_loop().time() - self._began

    async def start(self, *, refresh: bool = True) -> None:
        await self.eufy.async_discover(refresh=refresh)
        await self.eufy.async_start(push=False)

    def set_status(self, status: str | None, index: int = 0) -> None:
        """The cloud's status of a device from its next list on."""
        self.cloud.set_online_status(self.cloud.devices[index]["device_sn"], hub_status=status)

    def is_online(self, serial: str = LOCK_SN) -> bool | None:
        reading = self.eufy.device_online(serial)
        return None if reading is None else reading.online


def test_the_cached_list_says_nothing_until_a_fetch(monkeypatch: pytest.MonkeyPatch) -> None:
    """A video lock on its own: the cache keeps its parameters, the status included."""

    async def main() -> None:
        cloud = FakeCloud(devices=[own_station(LOCK_SN, "1", p6000="4")])
        store = warm_store(email=SYNTHETIC.email, cloud=cloud)
        account = Account(monkeypatch, cloud=cloud, store=store)
        assert account.eufy.device_online(LOCK_SN) is None  # before a discovery
        await account.eufy.async_discover()
        assert account.eufy.device_list_source == "cache"
        assert account.is_online() is None
        await account.eufy.async_start(push=False)
        await asyncio.sleep(0)
        await asyncio.sleep(1)
        assert account.fetches == [0]  # the fetch at start, as before
        assert account.is_online() is True
        await account.eufy.async_close()
        assert account.is_online() is None

    run_virtual(main())


def test_the_status_flips_both_ways_without_an_update_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """A lock that goes offline between two hourly lists: the confirming fetch, one every 15
    minutes while it is offline, and the hourly ones again once it is back."""

    async def main() -> None:
        account = Account(monkeypatch, entry())
        await account.start()
        await asyncio.sleep(30 * MINUTE)
        account.set_status("0")
        await asyncio.sleep(HOUR)
        assert account.fetches == [0, HOUR, HOUR + MINUTE, HOUR + 16 * MINUTE]
        assert account.said == [(LOCK_SN, True), (LOCK_SN, False)]
        account.set_status("1")
        await asyncio.sleep(2 * HOUR)
        back = HOUR + 31 * MINUTE
        assert account.fetches[4:] == [back, back + HOUR]
        assert account.said[2:] == [(LOCK_SN, True)]
        assert account.eufy._lock_online.extra_fetches == 3
        await account.eufy.async_close()

    run_virtual(main())


@pytest.mark.parametrize(
    ("status", "fetches", "extra"), [("1", 24, 0), ("0", 42, 25)], ids=["normal", "outage"]
)
def test_a_days_fetches(
    monkeypatch: pytest.MonkeyPatch, status: str, fetches: int, extra: int
) -> None:
    """A day with a lock that is online, and one with a lock that goes offline and stays so."""

    async def main() -> None:
        account = Account(monkeypatch, entry())
        await account.start()
        account.set_status(status)
        account.fetches.clear()
        await asyncio.sleep(24 * HOUR + 1)
        assert len(account.fetches) == fetches
        assert account.eufy._lock_online.extra_fetches == extra
        await account.eufy.async_close()

    run_virtual(main())


def test_a_failed_confirming_fetch_changes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    async def main() -> None:
        account = Account(monkeypatch, entry())
        await account.start()
        account.set_status("0")
        await asyncio.sleep(HOUR + 1)
        account.cloud.call_errors.append(CommunicationError("no answer"))
        await asyncio.sleep(MINUTE)
        assert account.eufy.device_list_source == "fallback"
        assert account.said == [(LOCK_SN, True)]
        await asyncio.sleep(HOUR)
        assert account.fetches == [0, HOUR, HOUR + MINUTE, 2 * HOUR]  # the hourly one stays put
        assert account.said == [(LOCK_SN, True), (LOCK_SN, False)]
        await account.eufy.async_close()

    run_virtual(main())


@pytest.mark.parametrize("error", [CommunicationError("no answer"), None], ids=["raised", "cache"])
def test_a_fetch_for_a_push_that_fails_leaves_the_hourly_one_in_place(
    monkeypatch: pytest.MonkeyPatch, error: CommunicationError | None
) -> None:
    """Whether the refresh raises or falls back to the cached list."""

    async def main() -> None:
        account = Account(monkeypatch, entry())
        await account.start()
        await asyncio.sleep(55 * MINUTE)
        if error is None:
            account.cloud.call_errors.append(CommunicationError("no answer"))
        else:
            fail = account.eufy.cloud.async_get_devices

            async def failing(**options: bool) -> list[CloudDevice]:
                monkeypatch.setattr(account.eufy.cloud, "async_get_devices", fail)
                account.fetches.append(account.now)
                raise error

            monkeypatch.setattr(account.eufy.cloud, "async_get_devices", failing)
        account.eufy._on_push(push(OFFLINE_PUSH))
        await asyncio.sleep(HOUR + 6 * MINUTE)
        assert account.fetches == [0, 55 * MINUTE, HOUR, 2 * HOUR]
        await account.eufy.async_close()

    run_virtual(main())


def test_a_day_of_failing_fetches_keeps_the_pace(monkeypatch: pytest.MonkeyPatch) -> None:
    """The hourly ones on their hours, and one per 15 minutes for 6 hours in between."""

    async def main() -> None:
        account = Account(monkeypatch, entry())
        await account.start()
        account.set_status("0")
        await asyncio.sleep(HOUR + MINUTE + 1)
        assert account.is_online() is False
        began = account.now - 1  # the fetch that confirmed it: the hour starts here
        account.fetches.clear()
        account.cloud.call_errors.extend(CommunicationError("no answer") for _ in range(100))
        await asyncio.sleep(24 * HOUR)
        quarters = {began + 15 * MINUTE * n for n in range(1, 25)}
        hours = {began + HOUR * n for n in range(1, 25)}
        assert account.fetches == sorted(quarters | hours)
        assert account.is_online() is False
        await account.eufy.async_close()

    run_virtual(main())


@pytest.mark.parametrize("why", ["login", "hold-off", "kicked-out"])
def test_an_extra_fetch_is_not_sent_when_it_would_cost_a_login_or_is_held_off(
    monkeypatch: pytest.MonkeyPatch, why: str
) -> None:
    async def main() -> None:
        account = Account(monkeypatch, entry())
        await account.start()
        account.set_status("0")
        await asyncio.sleep(HOUR + 1)
        cloud = account.eufy.cloud
        with monkeypatch.context() as patch:
            if why == "login":
                patch.setattr(cloud, "regions_with_session", list)
            elif why == "kicked-out":
                patch.setattr(type(cloud), "session_replaced", True)
            else:
                status = SimpleNamespace(request_hold_off=900.0)
                patch.setattr(cloud, "cloud_status", lambda: status)
            await asyncio.sleep(MINUTE)
        assert account.fetches == [0, HOUR]
        await asyncio.sleep(HOUR - MINUTE - 2)
        assert account.fetches == [0, HOUR]
        await asyncio.sleep(5)  # the ordinary fetch keeps its time, and confirms
        assert account.fetches == [0, HOUR, 2 * HOUR]
        assert account.said[1:] == [(LOCK_SN, False)]
        assert account.eufy._lock_online.extra_fetches == 0
        await account.eufy.async_close()

    run_virtual(main())


@pytest.mark.parametrize("how", ["loop", "discovery"])
def test_a_message_while_a_list_is_on_its_way_outweighs_it(
    monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    """The client dates a list by its request, not by its answer."""

    async def main() -> None:
        account = Account(monkeypatch, entry())
        await account.start()
        account.set_status("0")
        await asyncio.sleep(HOUR + 1)
        fetch = account.eufy.cloud.async_fetch_devices

        async def slow(**options: bool) -> list[CloudDevice]:
            devices = await fetch(**options)
            monkeypatch.setattr(account.eufy.cloud, "async_fetch_devices", fetch)
            await asyncio.sleep(2)
            account.eufy._lock_online.heard(LOCK_SN, MQTT)
            await asyncio.sleep(2)
            return devices

        monkeypatch.setattr(account.eufy.cloud, "async_fetch_devices", slow)
        if how == "discovery":
            await account.eufy.async_discover(refresh=True)
        else:
            await asyncio.sleep(MINUTE + 5)
        assert account.eufy._lock_online.next_fetch() is None  # no first offline status again
        assert account.said == [(LOCK_SN, True)]
        await account.eufy.async_close()

    run_virtual(main())


def test_a_consumers_refresh_wakes_the_loop_for_the_confirming_fetch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def main() -> None:
        account = Account(monkeypatch, entry())
        await account.start()
        account.set_status("0")
        await asyncio.sleep(10 * MINUTE)
        await account.eufy.async_refresh_cloud_state()
        await asyncio.sleep(MINUTE + 1)
        assert account.fetches == [0, 10 * MINUTE, 11 * MINUTE]
        assert account.said == [(LOCK_SN, True), (LOCK_SN, False)]
        await account.eufy.async_close()

    run_virtual(main())


def test_a_reopened_client_starts_without_a_reading(monkeypatch: pytest.MonkeyPatch) -> None:
    async def main() -> None:
        account = Account(monkeypatch, entry())
        await account.start()
        account.set_status("0")
        await asyncio.sleep(HOUR + 2 * MINUTE)
        assert account.is_online() is False
        account.eufy._on_push(push(OFFLINE_PUSH))
        await account.eufy.async_close()
        online = account.eufy._lock_online
        await account.eufy.async_discover()
        assert account.eufy.device_list_source == "cache"
        assert account.is_online() is None
        assert online.next_fetch() is None
        assert (online.offline_confirmed, online.extra_fetches) == (0, 0)  # of this run
        account.said.clear()
        await account.eufy.async_refresh_cloud_state()
        assert account.said == []  # a first offline status again
        account.eufy._on_push(push(OFFLINE_PUSH))  # its own 10 minutes too
        assert online.next_fetch() == asyncio.get_running_loop().time()
        await account.eufy.async_close()

    run_virtual(main())


def test_a_close_while_a_fetch_is_awaited_leaves_no_task(monkeypatch: pytest.MonkeyPatch) -> None:
    async def main() -> None:
        account = Account(monkeypatch, entry())
        await account.start()
        account.set_status("0")
        await asyncio.sleep(HOUR + 30)
        assert account.eufy._lock_online.next_fetch() is not None
        await account.eufy.async_close()
        await asyncio.sleep(HOUR)
        assert account.fetches == [0, HOUR]
        assert account.said == [(LOCK_SN, True)]

    run_virtual(main())


def test_a_closed_client_takes_nothing_more(monkeypatch: pytest.MonkeyPatch) -> None:
    """A list still on its way when it closes, a push after that."""

    async def main() -> None:
        account = Account(monkeypatch, entry())
        await account.start()
        fetch = account.eufy.cloud.async_fetch_devices

        async def slow(**options: bool) -> list[CloudDevice]:
            devices = await fetch(**options)
            await asyncio.sleep(2)
            return devices

        monkeypatch.setattr(account.eufy.cloud, "async_fetch_devices", slow)
        refresh = asyncio.ensure_future(account.eufy.async_refresh_cloud_state())
        await asyncio.sleep(1)
        await account.eufy.async_close()
        account.said.clear()
        await refresh
        account.eufy._on_push(push(UNLOCK_PUSH))
        assert account.said == []
        await account.eufy.async_discover()
        assert account.is_online() is None
        await account.eufy.async_close()

    run_virtual(main())


def test_an_account_without_such_a_lock_makes_no_extra_fetch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A battery camera on its own that eufy lists as offline is no lock."""

    async def main() -> None:
        serial = "T8170P2000000001"
        camera = entry(serial, "0", p1101="80") | {"device_type": 48, "p2p_did": SYNTHETIC.did}
        account = Account(monkeypatch, camera)
        await account.start()
        account.fetches.clear()
        account.eufy._on_push(push(OFFLINE_PUSH, serial=serial))
        await asyncio.sleep(3 * HOUR + 1)
        assert account.fetches == [HOUR, 2 * HOUR, 3 * HOUR]
        assert account.eufy.device_online(serial) is None
        assert account.said == []
        await account.eufy.async_close()

    run_virtual(main())


def test_an_offline_push_fetches_the_list_at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    async def main() -> None:
        account = Account(monkeypatch, entry())
        await account.start()
        await asyncio.sleep(10 * MINUTE)
        account.set_status("0")
        account.eufy._on_push(push(OFFLINE_PUSH))
        await asyncio.sleep(1)
        assert account.fetches == [0, 10 * MINUTE]
        account.eufy._on_push(push(UNLOCK_PUSH))  # the lock itself: no confirmation needed
        await asyncio.sleep(2 * MINUTE)
        assert account.fetches == [0, 10 * MINUTE]
        assert account.said == [(LOCK_SN, True)]
        await account.eufy.async_close()

    run_virtual(main())


def test_a_lock_that_leaves_the_list_reads_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    async def main() -> None:
        account = Account(monkeypatch, entry(), entry(LOCK2_SN))
        await account.start()
        del account.cloud.devices[0]
        await asyncio.sleep(HOUR + 1)
        assert LOCK_SN in account.eufy.listed_devices  # until the next discovery
        assert account.said == [(LOCK_SN, True), (LOCK2_SN, True), (LOCK_SN, None)]
        assert account.is_online(LOCK2_SN) is True
        await account.eufy.async_close()

    run_virtual(main())


@pytest.mark.parametrize("listed", ["same-region", "other-region", "refused-region", "unlisted"])
def test_a_lock_behind_a_station_this_client_does_not_build(
    monkeypatch: pytest.MonkeyPatch, listed: str
) -> None:
    """Its own status and its station's decide, whichever login scope lists the station; one a
    refused scope still holds from an earlier list, or an unlisted one, tells nothing."""

    async def main() -> None:
        lock = entry(LOCK_SN, None, HUB_SN, p1131="1")
        hub = entry(HUB_SN, "0")
        hub.update(parent_sn=None, p2p_did=SYNTHETIC.did)
        hub["device_type"] = 18
        cloud = FakeCloud(devices=[lock, hub] if listed == "same-region" else [lock])
        if listed in ("other-region", "refused-region"):
            cloud.region_devices["us"] = [hub]
        store = MemoryStore()
        if listed == "refused-region":  # it listed the station in an earlier run
            earlier = Account(monkeypatch, cloud=cloud, store=store)
            await earlier.eufy.async_discover(refresh=True)
            await earlier.eufy.async_close()
        account = Account(monkeypatch, cloud=cloud, store=store, include={HUB_SN: Reach.REMOTE})
        if listed == "refused-region":
            monkeypatch.setattr(account.eufy.cloud, "refused_regions", lambda: ["us"])
        await account.start()
        assert (HUB_SN in account.eufy.remote_stations) is (listed != "unlisted")
        await asyncio.sleep(2 * MINUTE)
        known = listed in ("same-region", "other-region")
        assert account.said == ([(LOCK_SN, False)] if known else [])
        assert account.eufy.device_online(HUB_SN) is None
        await account.eufy.async_close()

    run_virtual(main())


def test_only_the_serving_account_reports_and_refreshes_a_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def main() -> None:
        claims = StationClaims()
        first = Account(monkeypatch, entry(status="0"), claims=claims)
        second = Account(monkeypatch, entry(status="1"), claims=claims, email="member@example.com")
        await first.start()
        await second.start()
        await asyncio.sleep(2 * MINUTE)
        assert (first.said, first.is_online()) == ([(LOCK_SN, False)], False)
        assert (second.said, second.is_online()) == ([], None)
        assert (len(first.fetches), len(second.fetches)) == (2, 1)
        await first.eufy.async_close()
        await second.eufy.async_close()

    run_virtual(main())


VIDEO_LOCK_SN = "T8530P2000000001"


def own_station(serial: str, status: str = "1", **params: str) -> dict[str, Any]:
    """A battery device that is its own station, reached on demand."""
    device = entry(serial, status, p1101="80", **params)
    for param in device["params"]:
        if param["param_type"] != 1140:
            param["update_time"] = T0
    return device | {
        "device_type": MODELS[serial[:5]].cloud_device_type,
        "p2p_did": SYNTHETIC.did,
        "device_channel": 0,
    }


def _sub_state(account: Account, serial: str) -> tuple[bool | None, int | None]:
    state = account.eufy.stations[serial].state
    assert state is not None
    (device,) = state.devices.values()
    return device.online, device.offline_code


def test_a_video_lock_on_its_own_reports_the_same_in_its_stations_state(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Its own status there would be 1131, which says nothing about a device on its own."""

    async def main() -> None:
        account = Account(monkeypatch, own_station(VIDEO_LOCK_SN, p1131="1"))
        states: list[bool | None] = []

        def on_event(event: Event) -> None:
            if isinstance(event, StationStateChanged):
                states.extend(d.online for d in event.state.devices.values())

        account.eufy.subscribe(on_event)
        await account.eufy.async_discover(refresh=True)
        assert account.eufy.stations[VIDEO_LOCK_SN].connects_on_demand
        assert _sub_state(account, VIDEO_LOCK_SN) == (True, None)
        await account.eufy.async_start(push=False)
        account.cloud.set_online_status(VIDEO_LOCK_SN, hub_status="0", device_status="3")
        states.clear()
        await asyncio.sleep(HOUR + 1)
        assert _sub_state(account, VIDEO_LOCK_SN) == (True, None)
        assert False not in states
        await asyncio.sleep(MINUTE)
        reading = account.eufy.device_online(VIDEO_LOCK_SN)
        assert reading == OnlineReading(online=False, source=CLOUD, observed_at=0, code=3)
        assert _sub_state(account, VIDEO_LOCK_SN) == (False, 3)
        assert states[-1] is False
        account.eufy._lock_online.heard(VIDEO_LOCK_SN, SESSION)
        assert _sub_state(account, VIDEO_LOCK_SN) == (True, None)
        with monkeypatch.context() as patch:
            patch.setattr(StationSession, "connected", property(lambda _session: True))
            await account.eufy.async_refresh_cloud_state()
            await asyncio.sleep(1)
            assert account.eufy._lock_online.next_fetch() is None  # its session is up
        with monkeypatch.context() as patch:
            patch.setattr(account.eufy, "_served_elsewhere", lambda _device: True)
            assert account.eufy.device_online(VIDEO_LOCK_SN) is None  # another account's lock
        assert account.said == [
            (VIDEO_LOCK_SN, True),
            (VIDEO_LOCK_SN, False),
            (VIDEO_LOCK_SN, True),
        ]
        await account.eufy.async_close()

    run_virtual(main())


@pytest.mark.parametrize("device_sn", [VIDEO_LOCK_SN, None], ids=["named", "its-station-only"])
def test_a_ring_ends_the_offline_reading_of_a_video_lock_on_its_own(
    monkeypatch: pytest.MonkeyPatch, device_sn: str | None
) -> None:
    """Before the consumer gets the ring, with one event; the lock is not woken, the list not
    fetched and the lock's state not touched. A second delivery later changes nothing."""

    async def main() -> None:
        account = Account(monkeypatch, own_station(VIDEO_LOCK_SN))
        await account.start()
        account.set_status("0")
        await asyncio.sleep(HOUR + 2 * MINUTE)
        assert account.is_online(VIDEO_LOCK_SN) is False
        fetches = len(account.fetches)
        events: list[Event] = []
        online: list[bool | None] = []

        def on_event(event: Event) -> None:
            events.append(event)
            if isinstance(event, SecurityEvent):
                online.append(account.is_online(VIDEO_LOCK_SN))

        account.eufy.subscribe(on_event)
        ring = push(
            RING,
            at=T0 + asyncio.get_running_loop().time(),
            station_sn=VIDEO_LOCK_SN,
            device_sn=device_sn,
        )
        account.eufy._on_push(ring)
        reading = account.eufy.device_online(VIDEO_LOCK_SN)
        assert reading == OnlineReading(online=True, source=PUSH, observed_at=0)
        assert _sub_state(account, VIDEO_LOCK_SN) == (True, None)
        assert online == [True]
        delivered = (
            ring if device_sn is not None else dataclasses.replace(ring, device_sn=VIDEO_LOCK_SN)
        )
        assert [e for e in events if isinstance(e, SecurityEvent)] == [delivered]
        assert sum(isinstance(e, DeviceOnlineChanged) for e in events) == 1
        assert not any(isinstance(e, LockStateChanged) for e in events)
        await asyncio.sleep(10 * MINUTE)
        assert len(account.fetches) == fetches
        assert not account.eufy.stations[VIDEO_LOCK_SN].session.connected
        assert account.eufy._lock_online.offline_ended_by_lock == 1
        await account.eufy.async_refresh_cloud_state()
        await asyncio.sleep(2 * MINUTE)
        assert account.is_online(VIDEO_LOCK_SN) is False
        account.eufy.deduplicator = None  # delivered again as if forgotten
        account.eufy._on_push(ring)
        assert account.is_online(VIDEO_LOCK_SN) is False
        await account.eufy.async_close()

    run_virtual(main())


def test_an_undated_copy_of_a_push_delivered_before_does_not_end_an_outage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def main() -> None:
        account = Account(monkeypatch, own_station(VIDEO_LOCK_SN))
        await account.start()
        account.eufy._on_push(push(PERSON, serial=VIDEO_LOCK_SN, unique_id="u1"))
        account.set_status("0")
        await asyncio.sleep(HOUR + 2 * MINUTE)
        picture = "https://example.invalid/a.jpg"
        account.eufy._on_push(push(PERSON, serial=VIDEO_LOCK_SN, unique_id="u1", pic_url=picture))
        assert account.is_online(VIDEO_LOCK_SN) is False
        account.eufy._on_push(push(PERSON, serial=VIDEO_LOCK_SN, unique_id="u2"))
        assert account.is_online(VIDEO_LOCK_SN) is True
        await account.eufy.async_close()

    run_virtual(main())


def test_a_device_paired_to_a_lock_keeps_its_own_status(monkeypatch: pytest.MonkeyPatch) -> None:
    async def main() -> None:
        account = Account(monkeypatch, own_station(VIDEO_LOCK_SN))
        await account.eufy.async_discover(refresh=True)
        station = account.eufy.stations[VIDEO_LOCK_SN]
        child = entry("T8020P2000000001", None, VIDEO_LOCK_SN) | {"device_channel": 3}
        station.update_sub_devices([CloudDevice.from_api(child)])
        dump = station.session.merged_params()
        dump.devices[3] = {1131: "2"}
        states = station._state(dump).devices
        assert (states[0].online, states[0].offline_code) == (True, None)
        assert (states[3].online, states[3].offline_code) == (False, 2)
        await account.eufy.async_close()

    run_virtual(main())


# ── a lock reached over its own session ──────────────────────────────────────

BATTERY_LOCK_SN = "T8506P2000000001"


@asynccontextmanager
async def offline_own_lock(
    monkeypatch: pytest.MonkeyPatch, serial: str = BATTERY_LOCK_SN
) -> AsyncIterator[tuple[EufySecurity, FakeStation]]:
    """A client whose lock on its own, behind a :class:`FakeStation`, eufy lists as offline:
    every list repeats that, and each is taken as the confirming one."""
    monkeypatch.setattr(lock_online, "OFFLINE_CONFIRM_SECONDS", 0.0)
    fake = FakeStation(serial=serial)
    await fake.start()
    lock = FakeLock(serial=serial, channel=1, user_id=SYNTHETIC.account_id)
    fake.locks[1] = lock
    member = {
        "admin_user_id": SYNTHETIC.account_id,
        "action_user_id": SYNTHETIC.account_id,
        "member_type": 2,
        "short_user_id": "0001",
    }
    cloud = FakeCloud(
        devices=[own_station(serial, "0") | {"device_channel": 1, "member": member}],
        cipher_keys={serial: fake.ecc_private_key_hex},
        lock_public_keys=lock.public_keys(),
    )
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=MemoryStore(), cloud=cloud, stations={serial: fake}
    )
    try:
        await eufy.async_discover(refresh=True)
        await eufy.async_refresh_cloud_state()
        assert eufy.device_online(serial) == OnlineReading(
            online=False, source=CLOUD, observed_at=0
        )
        yield eufy, fake
    finally:
        await eufy.async_close()
        fake.stop()


async def _command(eufy: EufySecurity) -> None:
    assert await eufy.async_lock(BATTERY_LOCK_SN) is LockState.LOCKED


async def _parameter_read(eufy: EufySecurity) -> None:
    await eufy.stations[BATTERY_LOCK_SN].session.async_get_params()


async def _setting_write(eufy: EufySecurity) -> None:
    await eufy.stations[BATTERY_LOCK_SN].session.async_send_command(
        1035, payload={"a": 1}, timeout=0.1
    )


async def _live_view(eufy: EufySecurity) -> None:
    await eufy.stations[BATTERY_LOCK_SN].session.async_open_live(1)


async def _connect(eufy: EufySecurity) -> None:
    await eufy.stations[BATTERY_LOCK_SN].session.async_connect()


@pytest.mark.parametrize(
    "use",
    [_command, _parameter_read, _setting_write, _live_view, _connect],
    ids=lambda f: f.__name__,
)
async def test_a_lock_reached_over_its_session_reads_online(
    monkeypatch: pytest.MonkeyPatch, use: Callable[[EufySecurity], Awaitable[None]]
) -> None:
    """Whatever used the session, and for every list fetched while the link is up."""
    async with offline_own_lock(monkeypatch) as (eufy, _fake):
        session = OnlineReading(online=True, source=SESSION, observed_at=0)
        await use(eufy)
        for _ in range(3):
            assert eufy.stations[BATTERY_LOCK_SN].session.connected
            assert eufy.device_online(BATTERY_LOCK_SN) == session
            await eufy.async_refresh_cloud_state()
        eufy.stations[BATTERY_LOCK_SN].session._teardown("idle")
        await eufy.async_refresh_cloud_state()
        await eufy.async_refresh_cloud_state()
        assert eufy.device_online(BATTERY_LOCK_SN) == OnlineReading(
            online=False, source=CLOUD, observed_at=0
        )
        await _connect(eufy)  # the next link
        assert eufy.device_online(BATTERY_LOCK_SN) == session
        assert eufy._lock_online.offline_ended_by_lock == 2


async def test_a_lock_that_does_not_answer_the_handshake_stays_offline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An open socket to it is no answer."""
    monkeypatch.setattr("eufy_home_security.p2p.session.HANDSHAKE_TIMEOUT", 0.1)
    async with offline_own_lock(monkeypatch) as (eufy, fake):
        fake.answer_conn_init = False
        connects = asyncio.ensure_future(_connect(eufy))
        session = eufy.stations[BATTERY_LOCK_SN].session
        while not session.link_generation:
            await asyncio.sleep(0.005)
        assert not session.connected  # the socket is open, the handshake not answered yet
        await eufy.async_refresh_cloud_state()
        with pytest.raises(StationUnreachableError, match="handshake"):
            await connects
        reading = eufy.device_online(BATTERY_LOCK_SN)
        assert reading == OnlineReading(online=False, source=CLOUD, observed_at=0)
        assert eufy._lock_online.offline_ended_by_lock == 0


@pytest.mark.parametrize(("own", "expected"), [("1", (True, None)), ("2", (False, 2))])
def test_a_camera_on_its_own_keeps_its_own_status_in_its_stations_state(
    monkeypatch: pytest.MonkeyPatch, own: str, expected: tuple[bool, int | None]
) -> None:
    async def main() -> None:
        serial = "T8170P2000000001"
        account = Account(monkeypatch, own_station(serial, "0", p1131=own))
        await account.eufy.async_discover(refresh=True)
        assert _sub_state(account, serial) == expected
        assert account.eufy.stations[serial]._online_reading is None
        await account.eufy.async_close()

    run_virtual(main())


def test_a_lock_on_its_own_with_a_held_session_has_no_reading(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Its session says whether it is reached (``Station.connected``)."""

    async def main() -> None:
        monkeypatch.setattr(client_module, "reached_on_demand", lambda *_args: False)
        account = Account(monkeypatch, own_station(VIDEO_LOCK_SN, "0", p1131="1"))
        await account.eufy.async_discover(refresh=True)
        station = account.eufy.stations[VIDEO_LOCK_SN]
        assert not station.connects_on_demand
        assert station._online_reading is None
        assert account.eufy._lock_online.next_fetch() is None
        await account.eufy.async_close()

    run_virtual(main())


def _reported(report: dict[str, Any], serial: str) -> dict[str, Any]:
    (device,) = (d for d in report["devices"] if d["device_sn"] == redact_serial(serial))
    found: dict[str, Any] = device
    return found


def test_the_account_report_carries_the_readings_and_their_values_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """For the locks in scope, and the two statuses for a battery camera or doorbell on its
    own; no other parameter's value."""

    async def main() -> None:
        lock = entry(p1131="0", p6001="62", p1101="61", p1176="private-1", p6000="private-2")
        lock["params"][0] |= {"update_time": 1_700_000_100}
        behind = entry(LOCK2_SN, None, HUB_SN, p1131="1", p1912="private-4")
        camera = own_station("T8170P2000000001", "0", p1131="1", p1176="private-3")
        wired = own_station("T8410P2000000001", "1", p1131="1")
        paired = entry("T8160P2000000001", None, HUB_SN, p1131="1") | {"device_type": 19}
        hub = entry(HUB_SN, "1", p1224="1") | {"parent_sn": None, "p2p_did": SYNTHETIC.did}
        safe = own_station("T7400P2000000001", "1", p1131="1")
        unbundled = own_station("T8360P2000000001", "1", p1131="1", p2111="0")
        account = Account(monkeypatch, lock, behind, camera, wired, paired, hub, safe, unbundled)
        await account.eufy.async_discover(refresh=True)
        account.cloud.set_online_status(LOCK_SN, hub_status="0", device_status="0")
        await account.eufy.async_refresh_cloud_state()
        await asyncio.sleep(MINUTE)
        await account.eufy.async_refresh_cloud_state()
        report = (await account.eufy.async_account_report(ciphers=False)).as_dict()
        counts = [v for k, v in report.items() if k.startswith("offline_")]
        assert counts == [1, 0, 0]
        found = _reported(report, LOCK_SN)
        assert found["online"] == {
            "online": False,
            "source": "cloud",
            "observed_at": T0 + 1000 + MINUTE,
            "code": None,
        }
        listed = {p["param_id"]: p["value"] for p in found["status_params"]}
        assert listed == {1140: "0", 1131: "0", 6001: "62", 1101: "61", 6000: None}
        (state,) = _reported(report, LOCK2_SN)["status_params"]
        assert (state["param_id"], state["value"]) == (1912, None)
        found = _reported(report, "T8170P2000000001")
        assert found["online"] is None
        assert {p["param_id"]: p["value"] for p in found["status_params"]} == {1140: "0", 1131: "1"}
        found = _reported(report, "T8360P2000000001")
        assert {p["param_id"]: p["value"] for p in found["status_params"]} == {1140: "1", 1131: "1"}
        for serial in ("T8410P2000000001", "T8160P2000000001", HUB_SN, safe["device_sn"]):
            assert _reported(report, serial)["status_params"] == []
        assert "private" not in json.dumps(report)
        await asyncio.sleep(1)
        account.eufy._on_push(push(UNLOCK_PUSH))
        report = (await account.eufy.async_account_report(ciphers=False)).as_dict()
        assert (report["offline_confirmed"], report["offline_ended_by_lock"]) == (1, 1)
        await account.eufy.async_close()

    run_virtual(main())


async def test_the_account_report_dates_each_status_value() -> None:
    lock = entry(p6001="62" + "9" * 40, p6000="4")
    for param in lock["params"]:
        if param["param_type"] != 1140:
            param["update_time"] = 1_700_000_000 + param["param_type"]
    eufy = build_eufy_security(
        email=SYNTHETIC.email, store=MemoryStore(), cloud=FakeCloud(devices=[lock])
    )
    await eufy.async_discover(refresh=True)
    report = (await eufy.async_account_report(ciphers=False)).as_dict()
    status, state, level = _reported(report, LOCK_SN)["status_params"]
    assert status == {"param_id": 1140, "value": "1", "updated_at": 0}
    assert level == {"param_id": 6001, "value": "62" + "9" * 14, "updated_at": 1_700_006_001}
    assert state == {"param_id": 6000, "value": None, "updated_at": 1_700_006_000}
    await eufy.async_close()


@pytest.mark.parametrize("own", [True, False], ids=["on-its-own", "without-a-station"])
@pytest.mark.parametrize(
    ("held", "code", "state"),
    [
        ("3", 262, LockState.LOCKED),
        ("4", UNLOCK_PUSH, LockState.UNLOCKED),
        ("4", 517, LockState.JAMMED),
    ],
    ids=["lock", "unlock", "jam"],
)
def test_a_lock_push_never_shows_the_state_from_before_the_outage(
    monkeypatch: pytest.MonkeyPatch, own: bool, held: str, code: int, state: LockState
) -> None:
    """Whenever a consumer looks, the lock is offline or in the state the push names."""

    async def main() -> None:
        serial = VIDEO_LOCK_SN if own else LOCK_SN
        account = Account(monkeypatch, (own_station if own else entry)(serial, p6000=held))
        await account.start()
        clock = asyncio.get_running_loop().time
        for states in (
            account.eufy._listed_locks,
            *(s._locks for s in account.eufy.stations.values()),
        ):
            monkeypatch.setattr(states, "_now_ms", lambda: int((T0 + clock()) * 1000))
        account.set_status("0")
        await asyncio.sleep(HOUR + 2 * MINUTE)
        assert account.is_online(serial) is False
        shown: list[LockState | None] = []

        def on_event(_event: Event) -> None:
            if account.is_online(serial):
                reading = account.eufy.lock_state(serial)
                shown.append(None if reading is None else reading.state)

        account.eufy.subscribe(on_event)
        account.eufy._on_push(push(code, serial=serial, at=T0 + clock()))
        assert set(shown) == {state}
        await account.eufy.async_close()

    run_virtual(main())


@pytest.mark.parametrize("msg_type", [SECURITY, PushMessageType.INDOOR, PushMessageType.SMARTLOCK])
def test_a_ring_counts_whatever_its_message_type(rig: Rig, msg_type: PushMessageType) -> None:
    rig.go_offline()
    rig.now += 1
    rig.online.on_push(push(RING, msg_type=msg_type))
    assert rig.is_online() is True


def test_a_dropped_duplicate_does_not_end_an_outage(monkeypatch: pytest.MonkeyPatch) -> None:
    async def main() -> None:
        account = Account(monkeypatch, own_station(VIDEO_LOCK_SN))
        await account.start()
        ring = push(RING, serial=VIDEO_LOCK_SN, unique_id="u1")
        account.eufy._on_push(ring)
        account.set_status("0")
        await asyncio.sleep(HOUR + 2 * MINUTE)
        account.eufy._on_push(ring)
        assert account.is_online(VIDEO_LOCK_SN) is False
        await account.eufy.async_close()

    run_virtual(main())


def test_a_lock_push_too_old_for_the_state_still_ends_an_outage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sent after the last list was asked for, delivered over 300 s later: the state stays."""

    async def main() -> None:
        account = Account(monkeypatch, entry(p6000="4"))
        await account.start()
        clock = asyncio.get_running_loop().time
        states = account.eufy._listed_locks
        monkeypatch.setattr(states, "_now_ms", lambda: int((T0 + clock()) * 1000))
        account.set_status("0")
        await asyncio.sleep(HOUR + 11 * MINUTE)
        assert account.is_online() is False
        account.eufy._on_push(push(UNLOCK_PUSH, at=T0 + clock() - 320))
        assert account.is_online() is True
        reading = account.eufy.lock_state(LOCK_SN)
        assert reading is not None
        assert reading.state is LockState.LOCKED
        await account.eufy.async_close()

    run_virtual(main())
