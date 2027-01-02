from __future__ import annotations

import dataclasses
import os
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from eufy_home_security.devices.support import Evidence, Support
from eufy_home_security.events import (
    ALARM_PUSH_MAX_AGE_SECONDS,
    DETECTION_KINDS,
    EVENT_TIME_MAX_MS,
    EVENT_TIME_MIN_MS,
    GUARD_PUSH_MAX_AGE_SECONDS,
    GUARD_REPORT_SLACK_SECONDS,
    MEDIA_PATH_MAX,
    MEDIA_PATH_PREFIX,
    PRODUCT_LINE_MEANINGS,
    PUSH_KIND_EVIDENCE,
    RECORDING_SUFFIX,
    AlarmChanged,
    AlarmPhase,
    AlarmStopSource,
    AlarmTracker,
    ArmingSource,
    CloudProblem,
    ConnectionChanged,
    DetectionType,
    DisconnectCause,
    Event,
    EventBus,
    EventDeduplicator,
    EventSource,
    GuardModeChanged,
    GuardModeOrigin,
    GuardModeTracker,
    HistoryRecord,
    ProductLine,
    PushChanged,
    PushMessageType,
    PushPictureSource,
    SecurityEvent,
    coerce_int,
    coerce_str,
    is_event_time_ms,
    is_station_recording_path,
    is_station_still_path,
)
from eufy_home_security.exceptions import (
    AuthenticationError,
    CipherUnusableError,
    CommunicationError,
    DeviceTimeoutError,
    EufySecurityError,
    HandshakeError,
    KeyRejectedError,
    LoginLimitedError,
    ProtocolError,
    RateLimitedError,
    RefreshCooldownError,
    SessionReplacedError,
    StationUnreachableError,
    UnsupportedConnInitError,
)
from eufy_home_security.models import E2EKey, E2EKeyType, FrameCipher, GuardMode
from eufy_home_security.testing import SYNTHETIC
from tests.json_depth import past_the_bound


def test_connection_changed_equality_ignores_the_error() -> None:
    up = ConnectionChanged(station_sn=SYNTHETIC.station_sn, connected=True)
    assert up == ConnectionChanged(station_sn=SYNTHETIC.station_sn, connected=True)
    down = ConnectionChanged(
        station_sn=SYNTHETIC.station_sn,
        connected=False,
        cause=DisconnectCause.UNREACHABLE,
        error=StationUnreachableError("a"),
    )
    assert down == dataclasses.replace(down, error=StationUnreachableError("b"))
    assert hash(down) == hash(dataclasses.replace(down, error=None))


def test_push_changed_equality_ignores_the_error() -> None:
    down = PushChanged(running=False, error=CommunicationError("a"))
    assert down == PushChanged(running=False)
    assert down != PushChanged(running=True)


@pytest.mark.parametrize(
    ("error", "cause"),
    [
        (HandshakeError("x"), DisconnectCause.KEY_REJECTED),
        (KeyRejectedError("x"), DisconnectCause.KEY_REJECTED),
        (
            CipherUnusableError("x", cipher_id=40, reason="rsa_unparsable"),
            DisconnectCause.KEY_UNUSABLE,
        ),
        (
            UnsupportedConnInitError("x", length=36, version=8, encryption=0),
            DisconnectCause.UNSUPPORTED,
        ),
        (RateLimitedError(), DisconnectCause.CREDENTIALS_UNAVAILABLE),
        (RefreshCooldownError(), DisconnectCause.CREDENTIALS_UNAVAILABLE),
        (DeviceTimeoutError("x"), DisconnectCause.PROBE_UNANSWERED),
        (StationUnreachableError("x"), DisconnectCause.UNREACHABLE),
        (ProtocolError("x"), DisconnectCause.PROTOCOL),
        (EufySecurityError("x"), DisconnectCause.PROTOCOL),
    ],
)
def test_disconnect_cause_for_error(error: EufySecurityError, cause: DisconnectCause) -> None:
    assert DisconnectCause.for_error(error) is cause


@pytest.mark.parametrize(
    ("error", "covered"),
    [
        (AuthenticationError("x"), True),
        (SessionReplacedError(), True),
        (RateLimitedError(code=26145), True),
        (LoginLimitedError(), True),  # the login budget is the cloud's limit, applied locally
        (RefreshCooldownError(), False),  # the library's own cooldown
        (KeyRejectedError("x"), False),
        (None, False),
    ],
)
def test_cloud_problem_covers_cloud_errors_but_not_the_local_cooldown(
    error: EufySecurityError | None, covered: bool
) -> None:
    assert CloudProblem.covers(error) is covered


def test_security_event_enums() -> None:
    ev = SecurityEvent(source=EventSource.P2P, msg_type=18, event_type=3102)
    assert ev.message_type is PushMessageType.INDOOR
    assert ev.detection is DetectionType.PERSON
    assert SecurityEvent(source=EventSource.CLOUD, event_type=9999).detection is None


@pytest.mark.parametrize(
    ("source", "cipher", "authenticated"),
    [
        (EventSource.P2P, FrameCipher.GCM, True),  # tag verified under the session key
        (EventSource.P2P, FrameCipher.ECB, False),  # static key: derivable on the LAN
        (EventSource.CLOUD, None, True),  # not a P2P frame: TLS from eufy's servers
    ],
)
def test_security_event_authenticated_follows_the_frame_cipher(
    source: EventSource, cipher: FrameCipher | None, authenticated: bool
) -> None:
    event = SecurityEvent(source=source, frame_cipher=cipher)
    assert event.authenticated is authenticated


def test_history_record_parses_str_extra() -> None:
    row = {
        "record_id": 2026091400034,
        "device_sn": "T8030P2000012345",
        "station_sn": "T8030P2000012345",
        "start_time": "2026-09-14 15:14:43",  # hygiene: ok
        "end_time": "2026-09-14 15:14:43",  # hygiene: ok
        "storage_type": 5,
        "thumb_path": "",
        "storage_path": "/zx/rec.zxvideo",
        "str_extra": '{"arm_mode":63,"cur_mode":63,"msg_type":9,"user":2,"user_name":"someone"}',
    }
    rec = HistoryRecord.from_row(row)
    assert rec.record_id == 2026091400034
    assert rec.storage_type == 5
    assert rec.thumb_path is None  # empty string normalises to None
    assert rec.storage_path == "/zx/rec.zxvideo"
    assert (rec.msg_type, rec.arm_mode, rec.user_name) == (9, 63, "someone")
    assert rec.message_type is PushMessageType.ARMING
    assert rec.raw == row  # the whole row is preserved
    assert rec.raw is not row  # as a defensive copy


@pytest.mark.parametrize(
    "extra", ["not json", past_the_bound({"arm_mode": 63, "msg_type": 9})], ids=["text", "deep"]
)
def test_history_record_tolerates_missing_and_bad_extra(extra: str) -> None:
    rec = HistoryRecord.from_row({"str_extra": extra})
    assert rec.record_id == 0
    assert rec.arm_mode is None
    assert rec.msg_type is None
    assert rec.device_sn is None


def test_a_history_record_compares_without_its_ref() -> None:
    """The same row compares equal whether or not a listing set its reference."""
    rec = HistoryRecord.from_row({"record_id": 2818, "device_sn": SYNTHETIC.camera_sn})
    listed = dataclasses.replace(rec, ref="v1.k.20260916.2818.00000000")
    assert rec.ref is None
    assert listed == rec
    assert hash(listed) == hash(rec)


def _clip_row(**extra: object) -> dict[str, object]:
    return {
        "record_id": 2026100100010,
        "device_sn": "T8160P2000067890",
        "start_time": "2026-10-01 07:24:14",  # hygiene: ok
        "end_time": "2026-10-01 07:24:20",  # hygiene: ok
        "time_zone": "+0300",
        "storage_path": "/zx/hdd_data0/Camera01/202610/20261001072414/20261001072414.zxvideo",
        "frame_num": 90,
        "folder_size": 1717081,
        **extra,
    }


def test_a_homebase2_row_exposes_native_dat_recording_path() -> None:
    """The trigger-frame/media path scan must recognise validated native clips."""
    path = "/media/mmcblk0p1/Camera05/A123_20310203112233.dat"
    record = HistoryRecord.from_row(_clip_row(storage_path=path))
    assert record.video_path == path
    assert record.frame_count == 90


@pytest.mark.parametrize(
    ("cipher_id", "expected", "key"),
    [
        (0x0400000A, 0x0400000A, E2EKey(E2EKeyType.PIN, 10)),
        ("83886087", 0x05000007, E2EKey(E2EKeyType.CIPHER, 7)),  # a station's text
        (84, 84, None),
        ("", None, None),
    ],
)
def test_a_history_record_names_the_key_its_recording_is_encrypted_under(
    cipher_id: object, expected: int | None, key: E2EKey | None
) -> None:
    record = HistoryRecord.from_row(_clip_row(cipher_id=cipher_id))
    assert (record.cipher_id, record.e2e_key) == (expected, key)


def test_a_row_without_a_cipher_id_names_no_e2e_key() -> None:
    record = HistoryRecord.from_row(_clip_row())
    assert (record.cipher_id, record.e2e_key) == (None, None)


def test_a_history_record_names_its_recording_times_and_size() -> None:
    rec = HistoryRecord.from_row(_clip_row())
    assert rec.video_path == rec.storage_path
    plus3 = timezone(timedelta(hours=3))
    assert rec.started_at == datetime(2026, 10, 1, 7, 24, 14, tzinfo=plus3)
    assert rec.ended_at == datetime(2026, 10, 1, 7, 24, 20, tzinfo=plus3)
    assert rec.started_at is not None
    assert rec.started_at.utcoffset() == timedelta(hours=3)
    assert rec.duration_s == 6.0
    assert (rec.frame_count, rec.size_bytes) == (90, 1717081)


@pytest.mark.parametrize(
    "path",
    ["", "/zx/../etc/x.zxvideo", "/zx/hdd_data0/Camera01/x.jpg", "/var/x.zxvideo", 5],
)
def test_a_history_record_without_a_valid_recording_has_no_video_path(path: object) -> None:
    assert HistoryRecord.from_row(_clip_row(storage_path=path)).video_path is None


@pytest.mark.parametrize(
    ("time_zone", "offset"),
    [("-0530", timedelta(hours=-5, minutes=-30)), ("+02:00", timedelta(hours=2))],
)
def test_a_history_record_reads_its_times_in_its_own_offset(
    time_zone: str, offset: timedelta
) -> None:
    started = HistoryRecord.from_row(_clip_row(time_zone=time_zone)).started_at
    assert started is not None
    assert started.utcoffset() == offset


@pytest.mark.parametrize("time_zone", [None, "", "Europe/Tallinn", "+2500"])
def test_a_history_record_without_a_usable_offset_is_read_in_the_host_zone(
    time_zone: object,
) -> None:
    started = HistoryRecord.from_row(_clip_row(time_zone=time_zone)).started_at
    assert started == datetime(2026, 10, 1, 7, 24, 14).astimezone()


def test_a_history_record_read_near_a_time_takes_a_zone_only_where_it_has_no_offset() -> None:
    plus2 = timezone(timedelta(hours=2))
    near = datetime(2026, 10, 1, 5, 0, tzinfo=UTC)
    own = HistoryRecord.from_row(_clip_row())
    assert own.times_near(near, plus2) == (own.started_at, own.ended_at)  # its own +0300
    bare = HistoryRecord.from_row(_clip_row(time_zone=""))
    assert bare.times_near(near, plus2) == (
        datetime(2026, 10, 1, 7, 24, 14, tzinfo=plus2),
        datetime(2026, 10, 1, 7, 24, 20, tzinfo=plus2),
    )
    assert bare.times_near(near) == (bare.started_at, bare.ended_at)  # the host's zone


@pytest.fixture
def host_berlin() -> Iterator[None]:
    """The host's zone is Europe/Berlin for the test."""
    old = os.environ.get("TZ")
    os.environ["TZ"] = "Europe/Berlin"
    time.tzset()
    try:
        yield
    finally:
        if old is None:
            del os.environ["TZ"]
        else:
            os.environ["TZ"] = old
        time.tzset()


@pytest.mark.parametrize("hour", [0, 1])
@pytest.mark.parametrize("zone_of", ["station", "host"])
def test_a_history_record_in_a_repeated_hour_is_read_nearest_the_time_given(
    request: pytest.FixtureRequest, hour: int, zone_of: str
) -> None:
    """The half past two of the day Berlin's clock goes back happens twice, an hour
    apart, in the station's zone or, without one, in the host's."""
    berlin: ZoneInfo | None = ZoneInfo("Europe/Berlin")
    if zone_of == "host":
        request.getfixturevalue("host_berlin")
        berlin = None
    row = HistoryRecord.from_row(
        _clip_row(
            start_time="2026-10-25 02:30:00",  # hygiene: ok
            end_time="2026-10-25 02:30:20",  # hygiene: ok
            time_zone="",
        )
    )
    near = datetime(2026, 10, 25, hour, 31, tzinfo=UTC)  # hygiene: ok
    started, ended = row.times_near(near, berlin)
    assert started == datetime(2026, 10, 25, hour, 30, tzinfo=UTC)  # hygiene: ok
    assert ended == datetime(2026, 10, 25, hour, 30, 20, tzinfo=UTC)  # hygiene: ok
    far = row.times_near(datetime(2026, 10, 25, 1 - hour, 59, tzinfo=UTC), berlin)  # hygiene: ok
    assert far[0] == datetime(2026, 10, 25, 1 - hour, 30, tzinfo=UTC)  # hygiene: ok


@pytest.mark.parametrize(
    ("start", "expected"),
    [
        (1_759_292_654, datetime(2025, 10, 1, 4, 24, 14, tzinfo=UTC)),
        (1_759_292_654_000, datetime(2025, 10, 1, 4, 24, 14, tzinfo=UTC)),
        ("not a time", None),
        ("2026-13-01 00:00:00", None),  # hygiene: ok
    ],
)
def test_a_history_record_time_is_epoch_or_formatted(start: object, expected: object) -> None:
    assert HistoryRecord.from_row(_clip_row(start_time=start)).started_at == expected


def test_a_history_record_without_times_or_counts_reports_none() -> None:
    rec = HistoryRecord.from_row(
        _clip_row(start_time="", end_time=None, frame_num=-1, folder_size="x")
    )
    assert (rec.started_at, rec.ended_at, rec.duration_s) == (None, None, None)
    assert (rec.frame_count, rec.size_bytes) == (None, None)
    backwards = HistoryRecord.from_row(_clip_row(end_time="2026-10-01 07:24:00"))  # hygiene: ok
    assert backwards.duration_s is None


def test_bus_isolates_failing_subscribers() -> None:
    bus = EventBus()
    seen: list[Event] = []

    def boom(_: Event) -> None:
        raise RuntimeError("subscriber bug")

    bus.subscribe(boom)
    unsub = bus.subscribe(seen.append)
    ev = SecurityEvent(source=EventSource.P2P)
    bus.emit(ev)
    unsub()
    bus.emit(ev)
    assert seen == [ev]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (5, 5),
        (" 7 ", 7),
        ("12.0", 12),
        (3.0, 3),
        (3.5, None),
        ("3.5", None),
        (True, None),
        (float("nan"), None),
        ("x", None),
        (None, None),
        ([1], None),
    ],
)
def test_coerce_int(value: object, expected: int | None) -> None:
    assert coerce_int(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [("a ", "a"), ("", None), ("  ", None), (5, "5"), (True, None), ({"k": 1}, None)],
)
def test_coerce_str(value: object, expected: str | None) -> None:
    assert coerce_str(value) == expected


@pytest.mark.parametrize(
    ("value_ms", "expected"),
    [
        (EVENT_TIME_MIN_MS - 1, False),
        (EVENT_TIME_MIN_MS, True),
        (EVENT_TIME_MAX_MS - 1, True),
        (EVENT_TIME_MAX_MS, False),
    ],
)
def test_the_event_time_range_includes_its_lower_bound_only(value_ms: int, expected: bool) -> None:
    assert is_event_time_ms(value_ms) is expected


def test_history_record_normalises_field_types() -> None:
    rec = HistoryRecord.from_row(
        {
            "record_id": True,
            "start_time": 1_700_000_000_000,
            "storage_type": "5",
            "str_extra": '{"user_name": 5, "msg_type": true, "arm_mode": "63"}',
        }
    )
    assert rec.record_id == 0  # a bool is not an id
    assert rec.start_time == "1700000000000"  # time fields are always strings
    assert rec.storage_type == 5
    assert rec.user_name == "5"
    assert rec.msg_type is None
    assert rec.arm_mode == 63


@pytest.mark.parametrize(
    "make",
    [
        lambda raw: SecurityEvent(source=EventSource.CLOUD, station_sn="T8030X", raw=raw),
        lambda raw: HistoryRecord(record_id=1, raw=raw),
    ],
)
def test_raw_is_a_read_only_snapshot_ignored_by_equality_and_hash(make: Any) -> None:
    source: dict[str, Any] = {"k": 1}
    event = make(source)
    source["k"] = 2
    assert event.raw == {"k": 1}  # a snapshot, not the caller's dict
    with pytest.raises(TypeError):
        event.raw["k"] = 3
    with pytest.raises(dataclasses.FrozenInstanceError):
        event.raw = {}
    twin = make({"other": True})
    assert event == twin
    assert hash(event) == hash(twin)
    assert len({event, twin}) == 1
    assert "raw" not in repr(event)


def test_bus_same_callback_twice_is_two_subscriptions() -> None:
    bus = EventBus()
    seen: list[Event] = []
    first = bus.subscribe(seen.append)
    bus.subscribe(seen.append)
    first()
    first()  # idempotent: must not remove the second subscription
    ev = SecurityEvent(source=EventSource.P2P)
    bus.emit(ev)
    assert seen == [ev]


def test_bus_skips_subscribers_removed_during_emit() -> None:
    bus = EventBus()
    seen: list[str] = []
    unsubs: list[Any] = []

    def remover(_: Event) -> None:
        seen.append("remover")
        unsubs[0]()
        bus.subscribe(lambda _e: seen.append("late"))  # added mid-emit: next event only

    bus.subscribe(remover)
    unsubs.append(bus.subscribe(lambda _e: seen.append("removed")))
    bus.emit(SecurityEvent(source=EventSource.P2P))
    assert seen == ["remover"]


def test_push_enum_members_carry_their_evidence() -> None:
    assert PushMessageType.INDOOR.evidence.support is Support.VERIFIED
    assert PushMessageType.ARMING.evidence.support is Support.VERIFIED
    assert PushMessageType.ALARM.evidence.support is Support.VERIFIED
    assert PushMessageType.ALARM_DELAY.evidence.support is Support.DECLARED
    assert PushMessageType.ALARM_DELAY.evidence.source == "eufy app CusPushMode"
    assert DetectionType.PERSON.evidence.support is Support.VERIFIED
    assert DetectionType.DOG_POOP.evidence.support is Support.DECLARED
    assert AlarmStopSource.APP.evidence.support is Support.VERIFIED
    for member in (AlarmStopSource.KEYPAD, AlarmStopSource.HOMEBASE, *ArmingSource):
        assert member.evidence.support is Support.DECLARED
        assert member.evidence.source == "eufy app CusPushMode"


@pytest.mark.parametrize(
    ("user", "source"),
    [(1, ArmingSource.KEYPAD), (5, ArmingSource.KEY_FOB), (2, ArmingSource.APP), (None, None)],
)
def test_arming_source_for_user(user: int | None, source: ArmingSource | None) -> None:
    assert ArmingSource.for_user(user) is source


def test_arming_source_needs_an_arming_push_that_is_authenticated() -> None:
    arm = SecurityEvent(source=EventSource.P2P, msg_type=9, arming_user=1)
    assert arm.arming_source is ArmingSource.KEYPAD
    assert dataclasses.replace(arm, frame_cipher=FrameCipher.ECB).arming_source is None
    assert dataclasses.replace(arm, msg_type=10).arming_source is None
    assert dataclasses.replace(arm, arming_user=None).arming_source is None


def test_rejected_fields_are_frozen() -> None:
    event = SecurityEvent(source=EventSource.CLOUD, rejected_fields={"thumb_path"})  # type: ignore[arg-type]
    assert isinstance(event.rejected_fields, frozenset)
    assert hash(event) == hash(
        SecurityEvent(source=EventSource.CLOUD, rejected_fields=frozenset({"thumb_path"}))
    )


# ── de-duplication ───────────────────────────────────────────────────────────

_P2P = SecurityEvent(
    source=EventSource.P2P,
    device_sn="camera-a",
    msg_type=18,
    event_type=3102,
    event_time_ms=1_700_000_000_400,  # P2P trigger_time: true milliseconds
    frame_cipher=FrameCipher.GCM,
    thumb_path="/zx/Camera00/thumb.jpg",
)
_CLOUD = SecurityEvent(
    source=EventSource.CLOUD,
    device_sn="camera-a",
    msg_type=18,
    event_type=3102,
    event_time_ms=1_700_000_000_000,  # FCM event_time: whole seconds
    push_id="span-1",
)


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_the_dedupe_key_is_second_granular_and_names_a_detection_not_its_kind() -> None:
    assert _P2P.dedupe_key == _CLOUD.dedupe_key == "camera-a:1700000000:detection"
    motion = dataclasses.replace(_P2P, event_type=DetectionType.MOTION)
    assert motion.dedupe_key == _P2P.dedupe_key
    doorbell = dataclasses.replace(_P2P, event_type=DetectionType.DOORBELL_PRESS)
    assert doorbell.dedupe_key == "camera-a:1700000000:3103"
    assert dataclasses.replace(_P2P, event_type=None).dedupe_key == "camera-a:1700000000:"
    assert dataclasses.replace(_P2P, device_sn=None).dedupe_key is None
    assert dataclasses.replace(_P2P, event_time_ms=None).dedupe_key is None


def test_the_dedupe_key_is_the_unique_id_when_there_is_one() -> None:
    p2p = dataclasses.replace(_P2P, unique_id="u-1")
    cloud = dataclasses.replace(_CLOUD, unique_id="u-1", event_time_ms=1_700_000_003_300)
    assert p2p.dedupe_key == cloud.dedupe_key == "unique:u-1"
    dedupe = EventDeduplicator()
    assert dedupe.admit(cloud) is cloud
    enrichment = dedupe.admit(p2p)  # a later second, still the same occurrence
    assert enrichment is not None
    assert enrichment.enriches
    other = dataclasses.replace(p2p, unique_id="u-2")
    assert dedupe.admit(other) is other  # another occurrence in the same second


def test_the_cloud_copy_after_the_p2p_copy_is_dropped() -> None:
    dedupe = EventDeduplicator()
    assert dedupe.admit(_P2P) is _P2P
    assert dedupe.admit(_CLOUD) is None
    assert dedupe.admit(_P2P) is None
    assert (dedupe.dropped_duplicates, dedupe.dropped_repeats) == (2, 0)


def test_a_p2p_copy_with_new_media_after_the_cloud_copy_is_an_enrichment() -> None:
    dedupe = EventDeduplicator()
    assert dedupe.admit(_CLOUD) is _CLOUD
    enrichment = dedupe.admit(_P2P)
    assert enrichment == _P2P  # enriches is delivery metadata, not identity
    assert enrichment is not None
    assert enrichment.enriches
    assert enrichment.thumb_path == _P2P.thumb_path
    assert dedupe.admit(_P2P) is None  # no media the earlier copies lacked
    crop = dataclasses.replace(_P2P, crop_path="/zx/Camera00/crop.jpg")
    enriched = dedupe.admit(crop)
    assert enriched is not None
    assert enriched.enriches
    assert dedupe.dropped_duplicates == 1


def test_a_repeat_is_dropped_only_when_its_occurrence_was_seen() -> None:
    dedupe = EventDeduplicator()
    repeat = dataclasses.replace(_P2P, push_count=2)
    assert dedupe.admit(repeat) is repeat  # its first copy was lost: the only copy
    assert dedupe.admit(repeat) is None
    assert (dedupe.dropped_repeats, dedupe.dropped_duplicates) == (1, 0)


def test_station_events_and_events_without_a_key_are_always_admitted() -> None:
    dedupe = EventDeduplicator()
    alarm = dataclasses.replace(_P2P, msg_type=PushMessageType.ALARM, alarm_type=3)
    stop = dataclasses.replace(alarm, alarm_type=AlarmStopSource.APP)  # same trigger_time
    keyless = SecurityEvent(source=EventSource.CLOUD, msg_type=18)
    for event in (alarm, stop, alarm, keyless, keyless):
        assert dedupe.admit(event) is event
    assert (dedupe.dropped_duplicates, dedupe.dropped_repeats) == (0, 0)


def test_the_dedupe_key_is_the_session_without_a_unique_id() -> None:
    first = dataclasses.replace(_CLOUD, session_id="s-1")
    later = dataclasses.replace(first, event_time_ms=1_700_000_004_000, fetch_id="1a2b")
    assert first.dedupe_key == later.dedupe_key == "session:camera-a:s-1"
    assert dataclasses.replace(first, unique_id="u-1").dedupe_key == "unique:u-1"
    assert dataclasses.replace(first, event_time_ms=None).dedupe_key == first.dedupe_key


def _short(event_type: int | None = DetectionType.MOTION, **fields: Any) -> SecurityEvent:
    """A short-key (``a`` 1) cloud push of camera-a."""
    return SecurityEvent(
        source=EventSource.CLOUD,
        device_sn="camera-a",
        msg_type=PushMessageType.SECURITY,
        event_type=event_type,
        event_time_ms=1_700_000_000_000,
        short_form=True,
        **fields,
    )


@pytest.mark.parametrize(
    ("event_type", "fetch_id", "person_name", "detection"),
    [
        (3101, None, None, DetectionType.MOTION),
        (3102, None, None, DetectionType.PERSON),  # no face id: the station's verdict
        (3101, "1a2b3c", None, DetectionType.PERSON),
        (None, "1a2b3c", None, DetectionType.PERSON),
        (3101, "3107", None, DetectionType.VEHICLE),
        (3107, "1a2b3c", None, DetectionType.VEHICLE),
        (3101, "3106", None, DetectionType.PET),
        (3106, "1a2b3c", None, DetectionType.PET),
        (3112, "1a2b3c", None, DetectionType.STRANGER_PERSON),
        (3101, "1a2b3c", "Alice", DetectionType.IDENTITY_PERSON),
        (3101, None, "Alice", DetectionType.IDENTITY_PERSON),
        (None, None, "Alice", DetectionType.IDENTITY_PERSON),  # a name before the motion default
        # a doorbell press stays a press, as the app's doorbell and lock pushes show it
        (3103, "1a2b3c", None, DetectionType.DOORBELL_PRESS),
        (3103, "3107", "Alice", DetectionType.DOORBELL_PRESS),
        (3103, None, None, DetectionType.DOORBELL_PRESS),
        # no face id and no catalogued kind: motion, as the app shows it
        (None, None, None, DetectionType.MOTION),
        (0, None, None, DetectionType.MOTION),
        (9999, None, None, DetectionType.MOTION),
        (3104, None, None, DetectionType.CRYING),  # a catalogued kind stands
    ],
)
def test_a_security_push_is_classified_as_the_eufy_app_names_it(
    event_type: int | None,
    fetch_id: str | None,
    person_name: str | None,
    detection: DetectionType | None,
) -> None:
    event = _short(event_type, fetch_id=fetch_id, person_name=person_name)
    assert event.detection is detection
    assert event.event_type == event_type  # the wire value stays
    changed = detection is not None and detection != event_type
    expected = PUSH_KIND_EVIDENCE if changed else (detection.evidence if detection else None)
    assert event.detection_evidence == expected


@pytest.mark.parametrize(
    ("event_type", "fetch_id", "detection"),
    [
        (None, None, None),
        (0, None, None),
        (3101, None, DetectionType.MOTION),
        (None, "1a2b3c", DetectionType.PERSON),
    ],
)
def test_a_long_key_security_push_gets_no_motion_default(
    event_type: int | None, fetch_id: str | None, detection: DetectionType | None
) -> None:
    """Only the short form (``a``) is motion without a kind; the long form keeps its result."""
    event = dataclasses.replace(_short(event_type, fetch_id=fetch_id), short_form=False)
    assert event.detection is detection


def test_a_motion_sensor_push_is_classified_as_the_eufy_app_names_it() -> None:
    """Type 14 means motion without model or payload-field gating."""

    event = SecurityEvent(
        source=EventSource.CLOUD,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        msg_type=PushMessageType.MOTION_SENSOR,
    )
    assert event.detection is DetectionType.MOTION
    assert event.detection_evidence == Evidence(
        Support.DECLARED, "eufy app notification text of a msg_type 14 push"
    )

    other = SecurityEvent(
        source=EventSource.CLOUD,
        station_sn=SYNTHETIC.station_sn,
        device_sn=SYNTHETIC.camera_sn,
        msg_type=3,
    )
    assert other.detection is None


def test_fetch_id_and_person_name_classify_only_a_security_push() -> None:
    indoor = dataclasses.replace(_CLOUD, event_type=3101, fetch_id="1a2b3c", person_name="Al")
    assert indoor.detection is DetectionType.MOTION


@pytest.mark.parametrize(
    ("fetch_id", "face_id"),
    [
        ("1a2b3c", 0x1A2B3C),
        ("3107", None),
        ("3106", None),
        ("0", None),
        ("ffffffffffffffff", None),  # past a signed 64-bit long
        (None, None),
    ],
)
def test_the_face_id_is_the_hex_fetch_id_unless_it_names_a_kind(
    fetch_id: str | None, face_id: int | None
) -> None:
    event = _short(fetch_id=fetch_id)
    assert event.face_id == face_id


def test_a_later_push_that_names_a_face_enriches_the_motion_it_upgrades() -> None:
    dedupe = EventDeduplicator()
    motion = _short()
    assert dedupe.admit(motion) is motion
    person = dataclasses.replace(motion, fetch_id="1a2b3c")
    upgraded = dedupe.admit(person)
    assert upgraded is not None
    assert upgraded.enriches
    assert upgraded.detection is DetectionType.PERSON
    assert dedupe.admit(person) is None  # nothing new
    assert dedupe.admit(motion) is None  # less specific: adds nothing
    named = dataclasses.replace(person, person_name="Alice")
    identified = dedupe.admit(named)
    assert identified is not None
    assert identified.enriches
    assert dedupe.dropped_duplicates == 2


def test_a_security_push_without_a_kind_is_the_detection_a_later_face_enriches() -> None:
    dedupe = EventDeduplicator()
    kindless = _short(None)
    assert kindless.dedupe_key == "camera-a:1700000000:detection"
    assert dedupe.admit(kindless) is kindless
    upgraded = dedupe.admit(dataclasses.replace(kindless, fetch_id="1a2b3c"))
    assert upgraded is not None
    assert upgraded.enriches
    assert upgraded.detection is DetectionType.PERSON


def test_a_kind_change_in_one_second_is_one_detection_enriched() -> None:
    dedupe = EventDeduplicator()
    motion = dataclasses.replace(_P2P, event_type=DetectionType.MOTION)
    assert dedupe.admit(motion) is motion
    person = dedupe.admit(_P2P)
    assert person is not None
    assert person.enriches
    vehicle = dedupe.admit(dataclasses.replace(_P2P, event_type=DetectionType.VEHICLE))
    assert vehicle is not None
    assert vehicle.enriches  # another kind as specific as the person
    assert dedupe.admit(motion) is None


def test_pushes_of_one_session_are_one_detection() -> None:
    dedupe = EventDeduplicator()
    first = _short(session_id="s-1")
    assert dedupe.admit(first) is first
    later = dataclasses.replace(
        first, event_time_ms=1_700_000_005_000, pic_url="https://example.invalid/p.jpg"
    )
    pictured = dedupe.admit(later)
    assert pictured is not None
    assert pictured.enriches  # a picture source the first push lacked
    assert dedupe.admit(later) is None
    other = dataclasses.replace(first, session_id="s-2")
    assert dedupe.admit(other) is other


# One HomeBase 3 recording: a person detection, then a doorbell press under its unique_id
# with the press's own session_id (both channels carry the same inner payload).
_RECORDING = "u-rec"
_PERSON_P2P = dataclasses.replace(_P2P, unique_id=_RECORDING, session_id="s-1", push_count=1)
_PRESS_P2P = dataclasses.replace(
    _PERSON_P2P,
    event_type=DetectionType.DOORBELL_PRESS,
    event_time_ms=1_700_000_004_300,
    session_id="s-2",
)
_PRESS_CLOUD = dataclasses.replace(
    _CLOUD,
    event_type=DetectionType.DOORBELL_PRESS,
    event_time_ms=1_700_000_004_000,
    unique_id=_RECORDING,
    session_id="s-2",
    push_count=1,
)
#: The kinds that are their own occurrence, not a classification of the recording's detection.
_OWN_OCCURRENCE_KINDS = frozenset(
    {
        DetectionType.DOORBELL_PRESS,
        DetectionType.CRYING,
        DetectionType.SOUND,
    }
)


def test_the_kinds_outside_the_detection_classification_are_the_own_occurrence_kinds() -> None:
    assert frozenset(DetectionType) - DETECTION_KINDS == _OWN_OCCURRENCE_KINDS


def test_a_kind_of_its_own_is_keyed_by_its_session_inside_the_recording() -> None:
    assert _PERSON_P2P.dedupe_key == "unique:u-rec"
    assert _PRESS_P2P.dedupe_key == _PRESS_CLOUD.dedupe_key == "unique:u-rec:own:s-2"
    assert dataclasses.replace(_PRESS_P2P, session_id=None).dedupe_key == "unique:u-rec:3103"
    kindless = dataclasses.replace(_PRESS_P2P, event_type=None)
    assert kindless.dedupe_key == "unique:u-rec"  # names no kind: the recording's detection
    no_recording = dataclasses.replace(_PRESS_CLOUD, unique_id=None)
    assert no_recording.dedupe_key == "session:camera-a:s-2:own"
    shared = dataclasses.replace(no_recording, session_id="s-1")
    assert shared.dedupe_key != dataclasses.replace(_CLOUD, session_id="s-1").dedupe_key
    pet_line = dataclasses.replace(_PRESS_CLOUD, product_line=ProductLine.PET)
    assert pet_line.detection is None  # "pet moving" on that line: still a kind of its own
    assert pet_line.dedupe_key == "unique:u-rec:own:s-2"


def test_a_doorbell_press_after_the_detection_of_its_recording_is_its_own_occurrence() -> None:
    dedupe = EventDeduplicator()
    assert dedupe.admit(_PERSON_P2P) is _PERSON_P2P
    press = dedupe.admit(_PRESS_P2P)
    assert press is _PRESS_P2P
    assert not press.enriches
    assert dedupe.admit(_PRESS_CLOUD) is None  # its own cloud copy
    assert (dedupe.dropped_duplicates, dedupe.dropped_repeats) == (1, 0)
    for copy in (_PRESS_P2P, _PRESS_CLOUD):
        assert dedupe.admit(dataclasses.replace(copy, push_count=2)) is None
    assert (dedupe.dropped_duplicates, dedupe.dropped_repeats) == (1, 2)


def test_a_detection_after_a_press_of_its_recording_is_its_own_occurrence() -> None:
    dedupe = EventDeduplicator()
    assert dedupe.admit(_PRESS_CLOUD) is _PRESS_CLOUD
    person = dedupe.admit(_PERSON_P2P)
    assert person is _PERSON_P2P
    assert not person.enriches
    assert dedupe.admit(dataclasses.replace(_CLOUD, unique_id=_RECORDING)) is None
    copy = dedupe.admit(_PRESS_P2P)  # the press's P2P copy adds its media path
    assert copy is not None
    assert copy.enriches


def test_a_second_press_in_the_same_recording_is_another_occurrence() -> None:
    dedupe = EventDeduplicator()
    for event in (_PERSON_P2P, _PRESS_P2P):
        assert dedupe.admit(event) is event
    again = dataclasses.replace(_PRESS_P2P, session_id="s-3", event_time_ms=1_700_000_024_300)
    second = dedupe.admit(again)
    assert second is again
    assert not second.enriches
    assert dedupe.admit(dataclasses.replace(_PRESS_CLOUD, session_id="s-3")) is None


@pytest.mark.parametrize("second_kind", list(DetectionType), ids=lambda kind: kind.name)
@pytest.mark.parametrize("first_kind", list(DetectionType), ids=lambda kind: kind.name)
def test_two_pushes_of_one_recording_merge_only_as_classifications_of_one_detection(
    first_kind: DetectionType, second_kind: DetectionType
) -> None:
    """Each pair of kinds under one unique_id, each push with its own session: a kind of
    its own is a new occurrence whichever comes first; two detection kinds stay one."""
    dedupe = EventDeduplicator()
    first = dataclasses.replace(_CLOUD, event_type=first_kind, unique_id=_RECORDING)
    first = dataclasses.replace(first, session_id="s-1")
    second = dataclasses.replace(first, event_type=second_kind, session_id="s-2")
    assert dedupe.admit(first) is first
    admitted = dedupe.admit(second)
    if {first_kind, second_kind} <= DETECTION_KINDS:
        assert admitted is None or admitted.enriches
    else:
        assert admitted is second
        assert not admitted.enriches
        assert dedupe.admit(dataclasses.replace(second, source=EventSource.P2P)) is None


def test_every_kind_of_its_own_is_keyed_by_its_session_alone() -> None:
    crying = dataclasses.replace(_PRESS_CLOUD, event_type=DetectionType.CRYING)
    assert crying.dedupe_key == "unique:u-rec:own:s-2"
    for code in (DetectionType.DOORBELL_PRESS, DetectionType.SOUND, 3199):  # 3199: no enum
        assert dataclasses.replace(crying, event_type=code).dedupe_key == crying.dedupe_key
    assert dataclasses.replace(crying, session_id=None).dedupe_key == "unique:u-rec:3104"
    unnamed = dataclasses.replace(crying, event_type=3199, session_id=None)
    assert unnamed.dedupe_key == "unique:u-rec:3199"  # the code itself, named by no enum
    no_recording = dataclasses.replace(crying, unique_id=None)
    assert no_recording.dedupe_key == "session:camera-a:s-2:own"
    press = dataclasses.replace(_PRESS_CLOUD, unique_id=None)
    assert press.dedupe_key == no_recording.dedupe_key
    for kind in (DetectionType.DOG, DetectionType.DOG_LICK, DetectionType.DOG_POOP):
        assert dataclasses.replace(_PRESS_CLOUD, event_type=kind).dedupe_key == "unique:u-rec"


#: Codes of kinds of their own (3199: a code no enum names).
_OWN_CODES: list[int] = [
    DetectionType.SOUND,
    DetectionType.CRYING,
    DetectionType.DOORBELL_PRESS,
    3199,
]


@pytest.mark.parametrize("push_count", [1, 2], ids=["first", "repeat"])
@pytest.mark.parametrize("source", [EventSource.CLOUD, EventSource.P2P], ids=["cloud", "p2p"])
@pytest.mark.parametrize("unique_id", [_RECORDING, None], ids=["unique", "session"])
@pytest.mark.parametrize(
    ("first_code", "second_code"),
    [(first, second) for first in _OWN_CODES for second in _OWN_CODES if first != second],
    ids=str,
)
def test_the_first_push_of_each_kind_of_its_own_in_a_session_is_a_new_alert(
    first_code: int, second_code: int, unique_id: str | None, source: EventSource, push_count: int
) -> None:
    """Another kind of its own in the session merges into the session's occurrence but is
    never an enrichment of it, in either order, whichever channel's copy arrives first and
    also as a repeat whose first copy was lost; its own copies and repeats are still
    dropped, and its push in another session is another occurrence."""
    second = dataclasses.replace(
        _PRESS_CLOUD if source is EventSource.CLOUD else _PRESS_P2P,
        event_type=second_code,
        unique_id=unique_id,
        push_count=push_count,
        thumb_path="/zx/second.jpg",
        pic_url="https://example.invalid/second.jpg",
    )
    first = dataclasses.replace(
        _PRESS_CLOUD, unique_id=unique_id, event_type=first_code, thumb_path=None, pic_url=None
    )
    assert first.dedupe_key == second.dedupe_key
    dedupe = EventDeduplicator()
    assert dedupe.admit(first) is first
    alert = dedupe.admit(second)
    assert alert is second
    assert not alert.enriches
    other = EventSource.P2P if source is EventSource.CLOUD else EventSource.CLOUD
    assert dedupe.admit(dataclasses.replace(second, source=other, push_count=1)) is None
    assert dedupe.admit(dataclasses.replace(second, push_count=3)) is None
    assert (dedupe.dropped_duplicates, dedupe.dropped_repeats) == (1, 1)
    assert dedupe.admit(dataclasses.replace(first, push_count=2)) is None
    later = dataclasses.replace(second, session_id="s-3", push_count=1)
    assert dedupe.admit(later) is later  # another session: another occurrence


@pytest.mark.parametrize(
    "order",
    [
        (DetectionType.SOUND, DetectionType.CRYING),
        (DetectionType.CRYING, DetectionType.SOUND),
        (DetectionType.SOUND, DetectionType.DOORBELL_PRESS, DetectionType.CRYING),
    ],
    ids=lambda order: "-".join(kind.name.lower() for kind in order),
)
def test_a_baby_cameras_kinds_of_one_session_each_arrive_as_their_own_alert(
    order: tuple[DetectionType, ...],
) -> None:
    """A baby camera's sound and crying pushes of one session (cloud copies on the baby-care
    line, P2P copies without a line, each kind at its own time), in either order: each kind's
    first push is delivered with ``enriches`` False, its P2P copy never as a new alert, and a
    second cloud push of a kind already delivered is dropped."""
    dedupe = EventDeduplicator()
    for index, kind in enumerate(order):
        at = 1_700_000_004_000 + 2_000 * index
        cloud = dataclasses.replace(
            _PRESS_CLOUD, event_type=kind, product_line=ProductLine.BABY_CARE, event_time_ms=at
        )
        assert cloud.detection is kind
        alert = dedupe.admit(cloud)
        assert alert is cloud
        assert not alert.enriches
        p2p = dataclasses.replace(_PRESS_P2P, event_type=kind, event_time_ms=at + 300)
        assert p2p.dedupe_key == cloud.dedupe_key
        copy = dedupe.admit(p2p)
        assert copy is None or copy.enriches
    dropped = dedupe.dropped_duplicates
    for kind in order:
        assert dedupe.admit(dataclasses.replace(_PRESS_CLOUD, event_type=kind)) is None
    assert (dedupe.dropped_duplicates - dropped, dedupe.dropped_repeats) == (len(order), 0)


def test_the_p2p_copy_of_a_pet_cameras_moving_push_is_no_new_alert_after_its_cloud_copy() -> None:
    """On the pet line 3103 is the pet moving: its cloud copy names no press but is the
    session's first 3103 (an alert of its own), and the P2P copy of the same push (no
    product line) reads a press but is not the occurrence's first 3103."""
    sound = dataclasses.replace(
        _PRESS_CLOUD, event_type=DetectionType.SOUND, product_line=ProductLine.PET
    )
    moving = dataclasses.replace(_PRESS_CLOUD, product_line=ProductLine.PET)
    assert moving.detection is None
    assert _PRESS_P2P.detection is DetectionType.DOORBELL_PRESS
    assert sound.dedupe_key == moving.dedupe_key == _PRESS_P2P.dedupe_key
    dedupe = EventDeduplicator()
    assert dedupe.admit(sound) is sound
    alert = dedupe.admit(moving)
    assert alert is moving
    assert not alert.enriches
    admitted = dedupe.admit(_PRESS_P2P)
    assert admitted is None or admitted.enriches


def test_a_second_push_of_a_later_kind_under_its_own_unique_id_is_that_kinds_occurrence() -> None:
    """A ``push_count`` 2 push of the session's second kind with its own ``unique_id`` and
    the recording path, at that kind's trigger time, matches the kind's alert by moment: an
    enrichment, never a second new crying."""
    dedupe = EventDeduplicator()
    sound = dataclasses.replace(_PRESS_CLOUD, event_type=DetectionType.SOUND)
    crying = dataclasses.replace(
        _PRESS_CLOUD, event_type=DetectionType.CRYING, event_time_ms=1_700_000_009_000
    )
    assert dedupe.admit(sound) is sound
    assert dedupe.admit(crying) is crying
    second = dataclasses.replace(
        crying, unique_id="u-second", push_count=2, video_path="/zx/Camera00/a.dat"
    )
    admitted = dedupe.admit(second)
    assert admitted is not None
    assert admitted.enriches
    assert dedupe.admit(dataclasses.replace(second, push_count=3)) is None


def test_a_later_kinds_second_push_joins_the_sessions_occurrence() -> None:
    """The ``push_count`` 2 push of the session's second kind is matched to the session's own
    occurrence: it brings the recording path, so the session's P2P copy with that path adds
    nothing and is dropped."""
    dedupe = EventDeduplicator()
    sound = dataclasses.replace(_PRESS_CLOUD, event_type=DetectionType.SOUND)
    crying = dataclasses.replace(
        _PRESS_CLOUD, event_type=DetectionType.CRYING, event_time_ms=1_700_000_009_000
    )
    assert dedupe.admit(sound) is sound
    assert dedupe.admit(crying) is crying
    second = dataclasses.replace(
        crying, unique_id="u-second", push_count=2, video_path="/zx/Camera00/a.dat"
    )
    admitted = dedupe.admit(second)
    assert admitted is not None
    assert admitted.enriches
    copy = dataclasses.replace(
        sound, source=EventSource.P2P, push_id=None, video_path="/zx/Camera00/a.dat"
    )
    assert dedupe.admit(copy) is None


def test_a_push_that_reads_as_a_detection_is_never_a_new_alert_of_its_occurrence() -> None:
    """A security push of a code no enum names with a face id is a person detection, not a
    kind of its own: after a motion push of its recording it enriches that detection and
    is never delivered as a new alert."""
    dedupe = EventDeduplicator()
    motion = dataclasses.replace(
        _PRESS_CLOUD, msg_type=1, event_type=DetectionType.MOTION, session_id="s-9"
    )
    face = dataclasses.replace(motion, event_type=3199, fetch_id="1a")
    assert face.detection is DetectionType.PERSON
    assert face.dedupe_key == motion.dedupe_key
    assert dedupe.admit(motion) is motion
    admitted = dedupe.admit(face)
    assert admitted is not None
    assert admitted.enriches


@pytest.mark.parametrize(("line", "code"), [(ProductLine.PET, 3111), (ProductLine.BABY_CARE, 3107)])
def test_a_line_code_repeat_under_another_unique_id_at_the_same_moment_is_dropped(
    line: ProductLine, code: int
) -> None:
    """The cloud repeat names the product line, the P2P copy does not: the moment both
    copies share reads the code alike."""
    p2p = dataclasses.replace(_P2P, event_type=code, unique_id="u-1", push_count=1)
    cloud = dataclasses.replace(
        _CLOUD,
        event_type=code,
        product_line=line,
        unique_id="u-2",
        event_time_ms=p2p.event_time_ms,
        push_count=2,
    )
    assert cloud.product_line_meaning is not None
    dedupe = EventDeduplicator()
    assert dedupe.admit(p2p) is p2p
    assert dedupe.admit(cloud) is None
    assert dedupe.dropped_repeats == 1


def test_a_line_code_copy_leaves_the_rank_a_later_detection_must_reach() -> None:
    """A pet camera's barking names no detection on its line: it adds its thumbnail to the
    recording's detection but no rank, so a person push still upgrades the motion."""
    motion = dataclasses.replace(
        _CLOUD, event_type=DetectionType.MOTION, unique_id=_RECORDING, session_id="s-1"
    )
    barking = dataclasses.replace(
        motion, event_type=3111, product_line=ProductLine.PET, thumb_path="/zx/bark.jpg"
    )
    assert barking.detection is None
    dedupe = EventDeduplicator()
    assert dedupe.admit(motion) is motion
    pictured = dedupe.admit(barking)
    assert pictured is not None
    assert pictured.enriches
    person = dedupe.admit(dataclasses.replace(motion, event_type=DetectionType.PERSON))
    assert person is not None
    assert person.enriches


def test_a_baby_cameras_kinds_in_another_session_or_without_one_are_other_occurrences() -> None:
    crying = dataclasses.replace(
        _PRESS_CLOUD, event_type=DetectionType.CRYING, product_line=ProductLine.BABY_CARE
    )
    sound = dataclasses.replace(
        crying, event_type=DetectionType.SOUND, event_time_ms=1_700_000_006_000
    )
    dedupe = EventDeduplicator()
    assert dedupe.admit(crying) is crying
    later = dataclasses.replace(sound, session_id="s-3")  # another session of the recording
    assert dedupe.admit(later) is later
    no_session = dataclasses.replace(crying, session_id=None)
    assert dedupe.admit(no_session) is no_session
    other_kind = dataclasses.replace(sound, session_id=None)  # without a session: per kind
    assert dedupe.admit(other_kind) is other_kind


def test_a_pet_cameras_dog_push_in_the_session_of_its_pet_detection_enriches_it() -> None:
    pet = dataclasses.replace(
        _PRESS_CLOUD, event_type=DetectionType.PET, product_line=ProductLine.PET
    )
    dedupe = EventDeduplicator()
    assert dedupe.admit(pet) is pet
    for kind in (DetectionType.DOG, DetectionType.DOG_LICK, DetectionType.DOG_POOP):
        dog = dataclasses.replace(pet, event_type=kind)
        admitted = dedupe.admit(dog)
        assert admitted is not None
        assert admitted.enriches


@pytest.mark.parametrize(
    ("first", "second", "enriches"),
    [
        (DetectionType.MOTION, DetectionType.DOG, True),
        (DetectionType.DOG, DetectionType.PET, True),
        (DetectionType.DOG, DetectionType.MOTION, False),
        (DetectionType.DOG, DetectionType.STRANGER_PERSON, True),
        (DetectionType.STRANGER_PERSON, DetectionType.DOG, False),
    ],
    ids=lambda value: getattr(value, "name", str(value)),
)
@pytest.mark.parametrize(
    "dog", [DetectionType.DOG, DetectionType.DOG_LICK, DetectionType.DOG_POOP], ids=str
)
def test_a_dog_kind_ranks_as_a_pet(
    dog: DetectionType, first: DetectionType, second: DetectionType, *, enriches: bool
) -> None:
    """``DOG`` in the cases stands for each of the dog kinds."""
    first, second = (dog if kind is DetectionType.DOG else kind for kind in (first, second))
    dedupe = EventDeduplicator()
    push = dataclasses.replace(_CLOUD, unique_id=_RECORDING, push_count=1)
    assert dedupe.admit(dataclasses.replace(push, event_type=first)) is not None
    admitted = dedupe.admit(dataclasses.replace(push, event_type=second))
    assert (admitted is not None and admitted.enriches) is enriches


_LINE_CODES = [
    (line, code)
    for line, meanings in PRODUCT_LINE_MEANINGS.items()
    for code in meanings.event_types
]


@pytest.mark.parametrize("cloud_first", [False, True], ids=["p2p_first", "cloud_first"])
@pytest.mark.parametrize("shape", ["unique", "session", "time"])
@pytest.mark.parametrize(
    ("line", "code"), _LINE_CODES, ids=[f"{line.name}_{code}" for line, code in _LINE_CODES]
)
def test_both_copies_of_a_product_line_push_are_one_occurrence(
    line: ProductLine, code: int, shape: str, *, cloud_first: bool
) -> None:
    """Only the cloud copy names the product line, so the key reads the code the same way
    on both copies whatever the line means by it."""
    ids: dict[str, Any] = {
        "unique": {"unique_id": _RECORDING, "session_id": "s-1"},
        "session": {"session_id": "s-1"},
        "time": {},
    }[shape]
    p2p = dataclasses.replace(_P2P, event_type=code, push_count=1, **ids)
    cloud = dataclasses.replace(_CLOUD, event_type=code, product_line=line, push_count=1, **ids)
    assert cloud.product_line_meaning is not None
    assert p2p.dedupe_key == cloud.dedupe_key
    dedupe = EventDeduplicator()
    first, second = (cloud, p2p) if cloud_first else (p2p, cloud)
    assert dedupe.admit(first) is first
    admitted = dedupe.admit(second)
    assert admitted is None or admitted.enriches


@pytest.mark.parametrize(
    ("fields", "sources"),
    [
        ({"fetch_id": "1a2b3c", "pic_url": "https://example.invalid/p.jpg"},
         (PushPictureSource.FACE, PushPictureSource.PIC_URL)),
        ({"pic_url": "/zx/hdd_data0/Camera00/snapshort.jpg"}, (PushPictureSource.PIC_URL,)),
        ({"fetch_id": "3106", "pic_url": "ftp://example.invalid/p.jpg"}, ()),
        ({}, ()),
    ],
)  # fmt: skip
def test_a_push_names_its_fetchable_pictures_face_first(
    fields: dict[str, Any], sources: tuple[PushPictureSource, ...]
) -> None:
    assert _short(**fields).picture_sources == sources


# ── guard-mode ordering ──────────────────────────────────────────────────────

_NOW_MS = 1_789_130_470_000
_OTHER_STATION_SN = "T8030P2000000002"


def _guard_push(
    at_ms: int, *, station: str = SYNTHETIC.station_sn, source: EventSource = EventSource.CLOUD
) -> SecurityEvent:
    return SecurityEvent(
        source=source, station_sn=station, msg_type=9, guard_mode=1, event_time_ms=at_ms
    )


def _tracker() -> GuardModeTracker:
    return GuardModeTracker(now_ms=lambda: _NOW_MS)


def test_stale_and_out_of_order_guard_pushes_are_dropped() -> None:
    tracker = _tracker()
    admitted = [
        tracker.admit_push(_guard_push(_NOW_MS - (GUARD_PUSH_MAX_AGE_SECONDS + 60) * 1000)),
        tracker.admit_push(_guard_push(_NOW_MS - 10_000)),
        tracker.admit_push(_guard_push(_NOW_MS - 60_000)),  # older than the one applied
        tracker.admit_push(_guard_push(_NOW_MS - 60_000, station=_OTHER_STATION_SN)),  # own order
    ]
    assert admitted == [False, True, False, True]


def test_guard_pushes_are_ordered_in_whole_seconds() -> None:
    tracker = _tracker()
    p2p_ms = _NOW_MS - 2_300
    assert tracker.admit_push(_guard_push(p2p_ms, source=EventSource.P2P))
    cloud_ms = p2p_ms // 1000 * 1000  # the cloud copy of the same change: whole seconds
    assert tracker.admit_push(_guard_push(cloud_ms))
    assert tracker.stamps == {SYNTHETIC.station_sn: p2p_ms}  # a stamp never moves back
    assert not tracker.admit_push(_guard_push(cloud_ms - 1))


def test_a_report_orders_the_pushes_after_it() -> None:
    tracker = _tracker()
    tracker.note_report(SYNTHETIC.station_sn, EventSource.P2P, GuardMode.HOME)
    slack_ms = GUARD_REPORT_SLACK_SECONDS * 1000
    assert tracker.stamps == {SYNTHETIC.station_sn: _NOW_MS - slack_ms}
    assert not tracker.admit_push(_guard_push(_NOW_MS - slack_ms - 1000))  # an earlier change
    assert tracker.admit_push(_guard_push(_NOW_MS - 1000))  # the push for the reported change


@pytest.mark.parametrize("source", [EventSource.P2P, EventSource.CLOUD])
def test_a_push_dated_before_the_stations_own_report_contradicts_it(source: EventSource) -> None:
    """Only the station's own report counts: the device list's copy can be older than it."""
    tracker = _tracker()
    tracker.note_report(SYNTHETIC.station_sn, source, GuardMode.AWAY)
    for station in (SYNTHETIC.station_sn, _OTHER_STATION_SN):
        tracker.changed(station, GuardMode.AWAY, GuardMode.AWAY)
    own = source is EventSource.P2P
    push = _guard_push(_NOW_MS - 1)  # HOME
    assert tracker.contradicts_report(push) is own
    assert not tracker.contradicts_report(dataclasses.replace(push, event_time_ms=_NOW_MS))
    assert not tracker.contradicts_report(dataclasses.replace(push, event_time_ms=None))
    assert not tracker.contradicts_report(dataclasses.replace(push, guard_mode=None))
    assert not tracker.contradicts_report(dataclasses.replace(push, station_sn=None))
    assert not tracker.contradicts_report(dataclasses.replace(push, station_sn=_OTHER_STATION_SN))


@pytest.mark.parametrize(
    ("held", "selected", "in_force", "contradicts"),
    [
        ((GuardMode.HOME, GuardMode.HOME), GuardMode.AWAY, None, True),
        ((GuardMode.HOME, GuardMode.HOME), GuardMode.HOME, GuardMode.HOME, False),
        # the report named only the mode in force: the push completes the selection
        ((GuardMode.SCHEDULE, GuardMode.AWAY), GuardMode.AWAY, GuardMode.AWAY, False),
        ((GuardMode.HOME, GuardMode.HOME), GuardMode.SCHEDULE, GuardMode.HOME, False),
        ((GuardMode.HOME, GuardMode.HOME), GuardMode.SCHEDULE, None, False),
        # another slot's mode
        ((GuardMode.SCHEDULE, GuardMode.AWAY), GuardMode.SCHEDULE, GuardMode.HOME, True),
        # the mode in force is not known
        ((GuardMode.SCHEDULE, None), GuardMode.SCHEDULE, GuardMode.HOME, False),
    ],
)
def test_a_push_contradicts_a_report_by_the_mode_in_force(
    held: tuple[GuardMode, GuardMode | None],
    selected: GuardMode,
    in_force: GuardMode | None,
    contradicts: bool,
) -> None:
    tracker = _tracker()
    tracker.note_report(SYNTHETIC.station_sn, EventSource.P2P, GuardMode.HOME)
    tracker.changed(SYNTHETIC.station_sn, *held)
    push = dataclasses.replace(_guard_push(_NOW_MS - 5000), guard_mode=selected, mode=in_force)
    assert tracker.contradicts_report(push) is contradicts


def test_a_guard_push_without_a_time_is_admitted_and_stamps_nothing() -> None:
    tracker = _tracker()
    assert tracker.admit_push(
        SecurityEvent(source=EventSource.CLOUD, station_sn=SYNTHETIC.station_sn, guard_mode=1)
    )
    assert tracker.stamps == {}


def test_a_mode_is_a_change_only_when_the_pair_differs() -> None:
    tracker = _tracker()
    station = SYNTHETIC.station_sn
    assert tracker.changed(station, GuardMode.HOME, GuardMode.HOME)
    assert not tracker.changed(station, 1, 1)  # the same codes
    assert tracker.changed(station, GuardMode.AWAY, GuardMode.AWAY)
    assert tracker.changed(_OTHER_STATION_SN, GuardMode.AWAY, GuardMode.AWAY)
    # a schedule boundary moves only the effective mode: one change per boundary
    assert tracker.changed(station, GuardMode.SCHEDULE, GuardMode.AWAY)
    assert tracker.changed(station, GuardMode.SCHEDULE, GuardMode.HOME)
    assert not tracker.changed(station, GuardMode.SCHEDULE, GuardMode.HOME)


def test_the_effective_mode_of_a_push() -> None:
    tracker = _tracker()
    station = SYNTHETIC.station_sn
    assert tracker.active_mode(station, GuardMode.SCHEDULE, 1) is GuardMode.HOME  # pushed
    assert tracker.active_mode(station, GuardMode.AWAY, None) is GuardMode.AWAY
    assert tracker.active_mode(station, GuardMode.SCHEDULE, None) is None  # nothing known
    tracker.changed(station, GuardMode.SCHEDULE, GuardMode.DISARMED)
    assert tracker.active_mode(station, GuardMode.SCHEDULE, None) is GuardMode.DISARMED


# ── alarm lifecycle ───────────────────────────────────────────────────────────


def _alarm_push(
    alarm_type: int, at_ms: int | None, *, cipher: FrameCipher | None = None
) -> SecurityEvent:
    return SecurityEvent(
        source=EventSource.CLOUD if cipher is None else EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        channel=1,
        msg_type=PushMessageType.ALARM,
        alarm_type=alarm_type,
        event_time_ms=at_ms,
        frame_cipher=cipher,
    )


def _utc(ms: int) -> datetime:
    return datetime.fromtimestamp(ms / 1000, UTC)


def _p2p_alarm(alarming: bool) -> AlarmChanged:
    return AlarmChanged(station_sn=SYNTHETIC.station_sn, alarming=alarming, source=EventSource.P2P)


class _MsClock:
    def __init__(self) -> None:
        self.now = _NOW_MS

    def __call__(self) -> int:
        return self.now


def test_an_alarm_on_both_channels_is_one_start_and_one_end() -> None:
    clock = _MsClock()
    alarms = AlarmTracker(now_ms=clock)
    assert alarms.report(_p2p_alarm(True))
    assert alarms.alarming(SYNTHETIC.station_sn)
    assert alarms.push(_alarm_push(3, _NOW_MS - 20)) is None  # its cloud copy
    assert alarms.push(_alarm_push(25, _NOW_MS - 10)) is None  # the siren's
    clock.now += 12_000
    assert alarms.report(_p2p_alarm(False))  # stopped from the app
    assert not alarms.report(_p2p_alarm(False))
    assert alarms.push(_alarm_push(AlarmStopSource.APP, clock.now - 5)) is None
    assert alarms.push(_alarm_push(3, _NOW_MS + 300)) is None  # a late trigger copy
    assert not alarms.alarming(SYNTHETIC.station_sn)
    assert alarms.alarming(_OTHER_STATION_SN) is False


def test_a_cloud_only_alarm() -> None:
    clock = _MsClock()
    alarms = AlarmTracker(now_ms=clock)
    started = alarms.push(_alarm_push(25, _NOW_MS - 1_000))
    assert started == AlarmChanged(
        station_sn=SYNTHETIC.station_sn,
        alarming=True,
        source=EventSource.CLOUD,
        channel=1,
        event_type=25,
        event_time=_utc(_NOW_MS - 1_000),  # the push's own time
    )
    assert started.at == _utc(_NOW_MS)  # when the tracker saw it
    clock.now += 5_000
    stopped = alarms.push(_alarm_push(AlarmStopSource.KEYPAD, _NOW_MS))
    assert stopped is not None
    assert (stopped.alarming, stopped.stop_source) == (False, AlarmStopSource.KEYPAD)
    assert (stopped.at, stopped.event_time) == (_utc(clock.now), _utc(_NOW_MS))
    untimed = alarms.push(_alarm_push(3, None))  # no time: now
    assert untimed is not None
    assert untimed.event_time is None
    clock.now += 1_000
    disarm = alarms.disarmed(SYNTHETIC.station_sn, EventSource.CLOUD)
    assert disarm == AlarmChanged(
        station_sn=SYNTHETIC.station_sn, alarming=False, source=EventSource.CLOUD
    )
    assert (disarm.at, disarm.event_time) == (_utc(clock.now), None)
    assert alarms.disarmed(SYNTHETIC.station_sn, EventSource.CLOUD) is None


def test_an_alarm_change_built_without_a_time_is_stamped_now_in_utc() -> None:
    before = datetime.now(UTC)
    change = _p2p_alarm(True)
    assert change.at.tzinfo is UTC
    assert before <= change.at <= datetime.now(UTC)
    assert change == dataclasses.replace(change, at=before - timedelta(days=1))  # not compared


@pytest.mark.parametrize(
    "push",
    [
        _alarm_push(3, _NOW_MS - (ALARM_PUSH_MAX_AGE_SECONDS + 1) * 1000),  # a redelivery
        _alarm_push(3, _NOW_MS, cipher=FrameCipher.ECB),  # forgeable
        dataclasses.replace(_alarm_push(3, _NOW_MS), msg_type=PushMessageType.ALARM_DELAY),
        dataclasses.replace(_alarm_push(3, _NOW_MS), msg_type=PushMessageType.ARMING),
        dataclasses.replace(_alarm_push(3, _NOW_MS), station_sn=None),
    ],
)
def test_pushes_that_move_no_alarm(push: SecurityEvent) -> None:
    alarms = AlarmTracker(now_ms=lambda: _NOW_MS)
    assert alarms.push(push) is None
    assert not alarms.alarming(SYNTHETIC.station_sn)


def test_persisted_stamps_merge_forward_and_skip_malformed_entries() -> None:
    tracker = _tracker()
    tracker.admit_push(_guard_push(_NOW_MS - 1000))
    tracker.load(
        {
            SYNTHETIC.station_sn: _NOW_MS - 5000,
            _OTHER_STATION_SN: _NOW_MS - 7000,
            "b": True,
            "s": "1",
        }
    )
    tracker.load([["not", "a mapping"]])
    assert tracker.stamps == {
        SYNTHETIC.station_sn: _NOW_MS - 1000,
        _OTHER_STATION_SN: _NOW_MS - 7000,
    }


def test_a_key_is_forgotten_after_max_age_or_when_the_ring_is_full() -> None:
    clock = _Clock()
    dedupe = EventDeduplicator(max_entries=2, max_age=10.0, clock=clock)
    assert dedupe.admit(_P2P) is _P2P
    clock.now = 9.9
    assert dedupe.admit(_P2P) is None
    clock.now = 10.0
    assert dedupe.admit(_P2P) is _P2P
    for event_type in (DetectionType.DOORBELL_PRESS, DetectionType.CRYING):
        dedupe.admit(dataclasses.replace(_P2P, event_type=event_type))
    assert dedupe.admit(_P2P) is _P2P  # the oldest key made room


@pytest.mark.parametrize(("max_entries", "dropped"), [(2, False), (3, True)])
def test_the_moment_of_a_later_kinds_alert_takes_one_slot_of_the_ring(
    max_entries: int, dropped: bool
) -> None:
    """The crying alert's moment takes one slot: with room for two keys it pushes out the
    session's key, the oldest, and the sound's other copy counts as new; with room for three
    the session's key, its first moment and the alert's moment all fit and the copy is
    dropped."""
    dedupe = EventDeduplicator(max_entries=max_entries)
    sound = dataclasses.replace(_PRESS_CLOUD, event_type=DetectionType.SOUND)
    crying = dataclasses.replace(
        _PRESS_CLOUD, event_type=DetectionType.CRYING, event_time_ms=1_700_000_009_000
    )
    assert dedupe.admit(sound) is sound
    assert dedupe.admit(crying) is crying
    copy = dataclasses.replace(sound, source=EventSource.P2P, push_id=None)
    assert dedupe.admit(copy) is (None if dropped else copy)


@pytest.mark.parametrize("limits", [{"max_entries": 0}, {"max_age": 0.0}])
def test_the_ring_limits_must_be_positive(limits: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="positive"):
        EventDeduplicator(**limits)


# HomeBase 2 native .dat paths used by history rows and push trigger frames.


def test_existing_zxvideo_path_is_preserved() -> None:
    assert is_station_recording_path(f"{MEDIA_PATH_PREFIX}record{RECORDING_SUFFIX}")


@pytest.mark.parametrize("camera", ["00", "03", "05", "99"])
def test_homebase2_recording_path(camera: str) -> None:
    assert is_station_recording_path(f"/media/mmcblk0p1/Camera{camera}/20310203112233.dat")


@pytest.mark.parametrize(
    "path",
    [
        None,
        9,
        "",
        "/media/mmcblk0p1/Camera05/../20310203112233.dat",
        "/media/mmcblk0p1/Camera05/20310203112233.dat/another",
        "/media/mmcblk0p1/Camera5/20310203112233.dat",
        "/media/mmcblk0p1/Camera005/20310203112233.dat",
        "/media/mmcblk0p1/Camera05/2031020311223.dat",
        "/media/mmcblk0p1/Camera05/20310203112233.mp4",
        "/media/mmcblk0p1/CameraAB/20310203112233.dat",
        "/media/mmcblk0p1/Camera05/203102031122334.dat",
        "/media/mmcblk0p1/video/20310203112233.dat",
        "/media/mmcblk0p1/Camera05/2031020311223é.dat",
        "/media/mmcblk0p1/Camera05/20310203112233.dat\n",
        "/media/sda1/Camera05/20310203112233.dat",
    ],
)
def test_reject_other_homebase2_shapes(path: object) -> None:
    assert not is_station_recording_path(path)


@pytest.mark.parametrize("camera", ["00", "05", "12", "99"])
@pytest.mark.parametrize("prefix", ["A123", "F001", "z987"])
def test_homebase2_doorbell_prefixed_recording_path(camera: str, prefix: str) -> None:
    assert is_station_recording_path(f"/media/mmcblk0p1/Camera{camera}/{prefix}_20310203112233.dat")


@pytest.mark.parametrize(
    "filename",
    [
        "1234_20310203112233.dat",  # prefix must start with a letter
        "A12_20310203112233.dat",
        "A1234_20310203112233.dat",
        "A123-20310203112233.dat",
        "A123_2031020311223.dat",
        "A123_203102031122332.dat",
        "A123_20310203112233.mp4",
        "A123_20310203112233.dat/extra",
        "../A123_20310203112233.dat",
        "A123_20310203112233.dat\n",
        "A12é_20310203112233.dat",
    ],
)
def test_reject_bad_doorbell_recording_filename(filename: str) -> None:
    assert not is_station_recording_path(f"/media/mmcblk0p1/Camera05/{filename}")


# Station stills: /zx/ ones and a HomeBase 2's under /media/.

_HB2_CAMERA_DIR = "/media/mmcblk0p1/Camera05/"


@pytest.mark.parametrize(
    "path",
    [
        f"{MEDIA_PATH_PREFIX}hdd_data0/Camera00/203102/20310203112233/snapshort.jpg",
        "/media/mmcblk0p1/Camera00/20310203112233.jpg",
        "/media/mmcblk0p1/Camera99/A123_20310203112233.jpg",
        "/media/mmcblk0p1/Camera05/event/203102/20310203/20310203112233_snapshot.jpg",
        "/media/mmcblk0p1/Camera12/20310203112233-1.jpg",
        "/media/mmcblk0p1/Camera5/20310203112233.jpg",
        "/media/mmcblk0p1/CameraAB/20310203112233.jpg",
        "/media/mmcblk0p1/20310203112233.jpg",
        "/media/mmcblk0p2/thumb/20310203112233.jpg",
        "/media/sdcard/Camera05/20310203112233.thumb.jpg",
        "/media/a/b.jpg",
        _HB2_CAMERA_DIR + "a" * (MEDIA_PATH_MAX - len(_HB2_CAMERA_DIR) - 4) + ".jpg",
    ],
)
def test_a_still_path_of_either_station_layout_is_accepted(path: str) -> None:
    assert is_station_still_path(path)


@pytest.mark.parametrize(
    "path",
    [
        None,
        9,
        "",
        "/zx/../x.jpg",
        "/zx/x.zxvideo",
        "/media/x.jpg",
        "/media/",
        "/media/a/",
        "media/a/b.jpg",
        "/mediax/a/b.jpg",
        "/media2/a/b.jpg",
        "05/20310203112233.jpg",
        "/media/mmcblk0p1/Camera\u0660\u0665/20310203112233.jpg",
        "/media/mmcblk0p1/Camera05",
        "/media/mmcblk0p1/Camera05/",
        "/media/mmcblk0p1/Camera05/.jpg",
        "/media/mmcblk0p1/Camera05/.hidden.jpg",
        "/media/mmcblk0p1/Camera05/a..jpg",
        "/media/mmcblk0p1/Camera05./a.jpg",
        "/media/./a/b.jpg",
        "/media/a/./b.jpg",
        "/media/../a/b.jpg",
        "/media/mmcblk0p1/Camera05/../20310203112233.jpg",
        "/media/mmcblk0p1/Camera05/event/../../x.jpg",
        "/media//a/b.jpg",
        "/media/mmcblk0p1/Camera05//20310203112233.jpg",
        "/media/mmcblk0p1/Camera05/20310203112233.jpg/",
        "/media/mmcblk0p1/Camera05/20310203112233jpg",
        "/media/mmcblk0p1/Camera05/x_jpg",
        "/media/mmcblk0p1/Camera05/20310203112233.jpeg",
        "/media/mmcblk0p1/Camera05/20310203112233.JPG",
        "/media/mmcblk0p1/Camera05/20310203112233.dat",
        "/media/mmcblk0p1/Camera05/a b.jpg",
        "/media/mmcblk0p1/Camera05/a\\b.jpg",
        "/media/mmcblk0p1/Camera05/a:b.jpg",
        "/media/mmcblk0p1/Camera05/2031020311223\u00e9.jpg",
        "/media/mmcblk0p1/Camera05/20310203112233.jpg\n",
        "/media/mmcblk0p1/Camera05/\x00.jpg",
        _HB2_CAMERA_DIR + "a" * (MEDIA_PATH_MAX - len(_HB2_CAMERA_DIR) - 3) + ".jpg",
    ],
)
def test_other_still_paths_are_rejected(path: object) -> None:
    assert not is_station_still_path(path)


@pytest.mark.parametrize(
    "path",
    [
        "/media/sda1/Camera05/20310203112233.dat",
        "/media/mmcblk0p1/video/20310203112233.dat",
        "/media/mmcblk0p1/Camera05/event/20310203112233.dat",
        "/media/mmcblk0p1/Camera05/20310203112233.x.dat",
    ],
)
def test_the_wider_still_layout_leaves_the_recording_rule_as_it_is(path: str) -> None:
    assert not is_station_recording_path(path)
    assert is_station_still_path(path.removesuffix(".dat") + ".jpg")


def test_a_homebase_2_still_is_no_recording_and_a_recording_no_still() -> None:
    still = "/media/mmcblk0p1/Camera05/20310203112233.jpg"
    recording = "/media/mmcblk0p1/Camera05/20310203112233.dat"
    assert (is_station_recording_path(still), is_station_still_path(recording)) == (False, False)


def test_a_guard_mode_change_is_a_report_unless_named_a_push() -> None:
    event = GuardModeChanged(
        station_sn=SYNTHETIC.station_sn, mode=GuardMode.HOME, source=EventSource.P2P
    )
    assert event.origin is GuardModeOrigin.REPORT


# ── product lines (the cloud push's app_tab) ──────────────────────────────────

# The eufy app's push codes of each product line, sorted by how the library's security
# enums name them: the same meaning, another meaning, or no member at all.
_SAME_EVENT_TYPES: dict[ProductLine, tuple[int, ...]] = {
    ProductLine.BABY_CARE: (3101, 3102, 3104, 3105, 3106),
    ProductLine.PET: (3101, 3102, 3104, 3105, 3106, 3108, 3109, 3110),
}
_OTHER_EVENT_TYPES: dict[ProductLine, tuple[int, ...]] = {
    ProductLine.BABY_CARE: (3107, 3108),  # the baby leaving / entering the safety zone
    ProductLine.PET: (3103, 3107, 3111, 3112),  # pet moving (2), barking, a diary entry
}
# Temperatures, care areas, activity, the sock's own codes, feeding area to clean.
_UNNAMED_EVENT_TYPES = (0, *range(1, 15), 3113, 3298, 3299, 3300, 3601, 3602, 3603)
_SAME_MSG_TYPES: dict[ProductLine, tuple[int, ...]] = {
    ProductLine.BABY_CARE: (2, 6, 10, 16, 18, 21),
    ProductLine.PET: (2, 10, 16, 18),
}
_OTHER_MSG_TYPES = (20,)  # a temperature alarm, LOCK on a security push
_UNNAMED_MSG_TYPES = (26, 100)


def _line_push(line: ProductLine | None, **fields: Any) -> SecurityEvent:
    return SecurityEvent(source=EventSource.CLOUD, product_line=line, **fields)


def test_the_product_line_table_holds_exactly_the_codes_read_otherwise() -> None:
    assert {line: set(m.event_types) for line, m in PRODUCT_LINE_MEANINGS.items()} == {
        line: set(codes) for line, codes in _OTHER_EVENT_TYPES.items()
    }
    assert {line: set(m.msg_types) for line, m in PRODUCT_LINE_MEANINGS.items()} == {
        line: set(_OTHER_MSG_TYPES) for line in _OTHER_EVENT_TYPES
    }
    assert all(
        meaning for m in PRODUCT_LINE_MEANINGS.values() for meaning in m.event_types.values()
    )
    assert not {*_UNNAMED_EVENT_TYPES} & {member.value for member in DetectionType}
    assert not {*_UNNAMED_MSG_TYPES} & {member.value for member in PushMessageType}


@pytest.mark.parametrize(
    ("line", "code"), [(line, code) for line, codes in _OTHER_EVENT_TYPES.items() for code in codes]
)
def test_a_code_another_product_line_reads_otherwise_names_no_detection(
    line: ProductLine, code: int
) -> None:
    """On a baby-care or pet push such an ``event_type`` is no security detection; it
    stays raw, and the same code on a security push (or over P2P) keeps its meaning."""
    for msg_type in (PushMessageType.INDOOR, PushMessageType.SECURITY):
        event = _line_push(line, msg_type=msg_type, event_type=code)
        assert (event.detection, event.detection_evidence, event.event_type) == (None, None, code)
    named = _line_push(line, msg_type=PushMessageType.SECURITY, event_type=code, person_name="A")
    assert named.detection is None  # before the msg_type 1 rule's side fields
    assert _line_push(line, msg_type=18, event_type=code).product_line_meaning
    for other in (ProductLine.SECURITY, None):
        same = _line_push(other, msg_type=18, event_type=code)
        assert (same.detection, same.product_line_meaning) == (DetectionType(code), None)


def test_the_product_line_meaning_names_the_event_type_before_the_msg_type() -> None:
    pet, care = ProductLine.PET, ProductLine.BABY_CARE
    assert _line_push(care, msg_type=18, event_type=3107).product_line_meaning == (
        "baby left the safety zone"
    )
    assert _line_push(pet, msg_type=20, event_type=3111).product_line_meaning == "pet barking"
    assert _line_push(pet, msg_type=20, event_type=3101).product_line_meaning == (
        "temperature alarm"
    )
    assert _line_push(pet, msg_type=20).product_line_meaning == "temperature alarm"
    for event in (
        _line_push(care, msg_type=18, event_type=3101),
        _line_push(care),
        _line_push(ProductLine.SECURITY, msg_type=20, event_type=3107),
    ):
        assert event.product_line_meaning is None


@pytest.mark.parametrize(
    ("line", "code"), [(line, code) for line, codes in _SAME_EVENT_TYPES.items() for code in codes]
)
def test_a_code_with_the_security_meaning_keeps_its_detection(line: ProductLine, code: int) -> None:
    assert _line_push(line, msg_type=18, event_type=code).detection is DetectionType(code)


@pytest.mark.parametrize("line", list(_OTHER_EVENT_TYPES))
def test_a_temperature_alarm_is_no_lock_push_on_another_product_line(line: ProductLine) -> None:
    for code in _OTHER_MSG_TYPES:
        event = _line_push(line, msg_type=code)
        assert (event.message_type, event.msg_type) == (None, code)
        for other in (ProductLine.SECURITY, None):
            assert _line_push(other, msg_type=code).message_type is PushMessageType(code)
    for code in _SAME_MSG_TYPES[line]:
        assert _line_push(line, msg_type=code).message_type is PushMessageType(code)


def _content_alarm(
    content: object,
    *,
    line: ProductLine | None = ProductLine.BABY_CARE,
    alarm_type: int | None = None,
    msg_type: int = PushMessageType.ALARM,
    at_ms: int | None = None,
) -> SecurityEvent:
    return SecurityEvent(
        source=EventSource.CLOUD,
        station_sn=SYNTHETIC.station_sn,
        msg_type=msg_type,
        alarm_type=alarm_type,
        event_time_ms=at_ms,
        product_line=line,
        raw={"content": content},
    )


@pytest.mark.parametrize("line", [*ProductLine, None])
def test_an_alarm_push_without_a_type_is_stopped_by_its_turned_off_text(
    line: ProductLine | None,
) -> None:
    """Without an inner ``type`` the cloud message's text tells a stop, as the eufy app
    reads it on every product line: one containing "turned off" (case-sensitive)."""
    assert _content_alarm("Alarm turned off", line=line).alarm_phase is AlarmPhase.STOPPED
    for content in ("Alarm triggered", "Alarm Turned Off", None, 5, ["turned off"]):
        assert _content_alarm(content, line=line).alarm_phase is AlarmPhase.TRIGGERED


def test_only_the_whole_turned_off_phrase_stops_an_alarm_push_without_a_type() -> None:
    """The phrase anywhere in the text stops it; "turned" or "off" alone does not."""
    stopped = _content_alarm("The siren was turned off from the app")
    assert stopped.alarm_phase is AlarmPhase.STOPPED
    for content in ("Alarm turned on", "Siren off"):
        assert _content_alarm(content).alarm_phase is AlarmPhase.TRIGGERED


def test_the_inner_alarm_type_decides_before_the_text() -> None:
    assert _content_alarm("Alarm turned off", alarm_type=3).alarm_phase is AlarmPhase.TRIGGERED
    assert _content_alarm("Alarm triggered", alarm_type=16).alarm_phase is AlarmPhase.STOPPED
    assert _content_alarm("Alarm turned off", alarm_type=0).alarm_phase is None
    delay = _content_alarm("Alarm turned off", msg_type=PushMessageType.ALARM_DELAY)
    assert delay.alarm_phase is AlarmPhase.DELAY


def test_the_turned_off_text_is_read_on_a_cloud_push_only() -> None:
    p2p = SecurityEvent(
        source=EventSource.P2P,
        station_sn=SYNTHETIC.station_sn,
        msg_type=PushMessageType.ALARM,
        frame_cipher=FrameCipher.GCM,
        raw={"content": "Alarm turned off"},
    )
    assert p2p.alarm_phase is AlarmPhase.TRIGGERED


def test_a_baby_camera_alarm_ends_on_its_turned_off_push() -> None:
    clock = _MsClock()
    alarms = AlarmTracker(now_ms=clock)
    started = alarms.push(_content_alarm("Alarm triggered", at_ms=_NOW_MS - 1_000))
    assert started is not None
    assert started.alarming
    clock.now += 5_000
    stopped = alarms.push(_content_alarm("Alarm turned off", at_ms=_NOW_MS))
    assert stopped is not None
    assert (stopped.alarming, stopped.stop_source, stopped.event_type) == (False, None, None)
    assert not alarms.alarming(SYNTHETIC.station_sn)
