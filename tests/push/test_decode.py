"""decode_push: FCM data message → SecurityEvent."""

from __future__ import annotations

import base64
import dataclasses
import json
from typing import Any

import pytest

from eufy_home_security.devices.locks import PUSH_METHODS, PUSH_STATES, PUSH_USER_EVENTS
from eufy_home_security.events import (
    AlarmPhase,
    ArmingSource,
    DetectionType,
    EventDeduplicator,
    EventScope,
    EventSource,
    ProductLine,
    PushMessageType,
    SecurityEvent,
)
from eufy_home_security.models import FrameCipher
from eufy_home_security.p2p.notify import decode_camera_push
from eufy_home_security.push.decode import (
    SERVER_PUSH_MIN_TYPE,
    decode_push,
    is_security_push,
    push_product_line,
)
from eufy_home_security.testing import SYNTHETIC


def _message(payload: dict[str, Any], **outer: str) -> dict[str, Any]:
    encoded = base64.b64encode(json.dumps(payload).encode()).decode()
    return {"payload": encoded, "app_tab": "eufy_security", **outer}


def test_guard_mode_is_lifted_from_arming() -> None:
    event = decode_push(
        _message(
            {"arming": 1, "mode": 1, "msg_type": 9, "name": "HomeBase"},
            type="30",
            station_sn=SYNTHETIC.station_sn,
            event_time="1789213725",
        )
    )
    assert event.source is EventSource.CLOUD
    assert event.guard_mode == 1
    assert event.station_sn == SYNTHETIC.station_sn
    assert event.msg_type == 9


@pytest.mark.parametrize(
    "message",
    [
        _message({"msg_type": 18, "event_type": 3102}, type="30"),  # lifted fields
        _message({}, type=str(SERVER_PUSH_MIN_TYPE)),  # raw-only server push
        _message({}, type="30") | {"payload": "not base64"},  # undecodable
    ],
)
def test_cloud_events_are_not_p2p_frames_and_are_authenticated(message: dict[str, Any]) -> None:
    event = decode_push(message)
    assert event.frame_cipher is None
    assert event.authenticated  # TLS from eufy's servers


def test_camera_detection_fields() -> None:
    event = decode_push(
        _message(
            {
                "msg_type": 18,
                "event_type": 3102,
                "name": "Front",
                "channel": 1,
                "pic_url": "https://example/x.jpg",
            },
            type="19",
            station_sn=SYNTHETIC.station_sn,
            device_sn=SYNTHETIC.camera_sn,
            event_time="1789130460170",
        )
    )
    assert event.device_sn == SYNTHETIC.camera_sn
    assert event.channel == 1
    assert event.event_type == 3102
    assert event.device_name == "Front"
    assert event.pic_url == "https://example/x.jpg"
    assert event.event_time_ms == 1789130460170  # ms passes through unscaled


def test_short_keys_decode_to_the_same_event() -> None:
    event = decode_push(
        _message(
            {"a": 9, "s": SYNTHETIC.camera_sn, "c": 1, "n": "Front", "t": 1789130460, "f": "Alice"}
        )
    )
    assert event.msg_type == 9
    assert event.device_sn == SYNTHETIC.camera_sn
    assert event.channel == 1
    assert event.device_name == "Front"
    assert event.person_name == "Alice"
    # `t` is SECONDS on the short form — normalised to ms on the way in.
    assert event.event_time_ms == 1789130460000


@pytest.mark.parametrize(
    ("inner", "detection"),
    [
        ({"a": 1, "event_type": 3101, "i": "1a2b3c"}, DetectionType.PERSON),
        ({"a": 1, "event_type": 3101, "i": "3107"}, DetectionType.VEHICLE),
        ({"a": 1, "event_type": 3101, "i": "3106"}, DetectionType.PET),
        ({"a": 1, "event_type": 3101, "f": "Alice", "i": "1a2b3c"}, DetectionType.IDENTITY_PERSON),
        ({"a": 1, "event_type": 3101, "i": ""}, DetectionType.MOTION),
        ({"a": 1, "event_type": 3102}, DetectionType.PERSON),  # a pushed 3102 without a face
        ({"a": 1, "c": 0, "k": 18, "n": "Front"}, DetectionType.MOTION),  # no kind on the wire
        ({"a": 1, "f": "", "i": ""}, DetectionType.MOTION),
        ({"a": 1, "f": "Alice"}, DetectionType.IDENTITY_PERSON),
    ],
)
def test_a_short_key_security_push_lifts_its_face_id_and_kind(
    inner: dict[str, Any], detection: DetectionType
) -> None:
    event = decode_push(_message({"s": SYNTHETIC.camera_sn, "t": 1789130460, **inner}))
    assert event.short_form
    assert event.fetch_id == (inner.get("i") or None)
    assert event.detection is detection
    assert event.event_type == inner.get("event_type")


def test_a_malformed_fetch_id_or_session_id_is_rejected() -> None:
    event = decode_push(
        _message({"a": 1, "event_type": 3101, "i": "not hex", "session_id": "has space"})
    )
    assert (event.fetch_id, event.session_id) == (None, None)
    assert {"fetch_id", "session_id"} <= event.rejected_fields
    assert event.detection is DetectionType.MOTION
    # A rejected face id is no empty one: without a catalogued kind the push names none.
    assert decode_push(_message({"a": 1, "i": "not hex"})).detection is None
    # Any other rejected field leaves the motion default alone.
    other = decode_push(_message({"a": 1, "session_id": "has space"}))
    assert other.rejected_fields == {"session_id"}
    assert other.detection is DetectionType.MOTION


@pytest.mark.parametrize(
    ("inner", "outer"),
    [
        ({"msg_type": 1, "device_sn": SYNTHETIC.camera_sn}, {}),
        ({"device_sn": SYNTHETIC.camera_sn}, {"msg_type": "1"}),
    ],
    ids=["long-key", "outer-msg-type"],
)
def test_a_security_push_without_the_short_form_gets_no_motion_default(
    inner: dict[str, Any], outer: dict[str, str]
) -> None:
    event = decode_push(_message(inner, **outer))
    assert event.msg_type == 1
    assert not event.short_form
    assert event.detection is None


def test_url_safe_alphabet_and_trailing_nul_tolerated() -> None:
    payload = json.dumps({"arming": 0, "mode": 63}).encode() + b"\x00\x00"
    encoded = base64.urlsafe_b64encode(payload).decode().rstrip("=")
    event = decode_push({"payload": encoded, "type": "30"})
    assert event.guard_mode == 0


@pytest.mark.parametrize("payload", ["", "not base64!!", base64.b64encode(b"{nope").decode()])
def test_undecodable_payload_never_raises(payload: str) -> None:
    event = decode_push({"payload": payload, "type": "19", "station_sn": "T8030X"})
    assert event.station_sn == "T8030X"
    assert event.guard_mode is None


def test_push_id_is_the_span_id_and_the_dedupe_key_is_second_granular() -> None:
    event = decode_push(_message({"arming": 1}, span_id="abc123"))
    assert event.push_id == "abc123"
    assert event.dedupe_key is None  # no device
    detection = decode_push(
        _message({"s": SYNTHETIC.camera_sn, "event_type": 3102}, event_time="1700000000")
    )
    assert detection.event_time_ms == 1_700_000_000_000
    assert detection.dedupe_key == f"{SYNTHETIC.camera_sn}:1700000000:detection"


def test_the_event_time_is_the_inner_time_the_p2p_copy_carries() -> None:
    # On hardware the outer event_time of a detection is the inner create_time
    # + 2979-3313 ms, so a key from the outer time lands a second after the P2P copy's.
    created_ms = 1_789_223_110_416
    inner = {
        "msg_type": 18,
        "event_type": 3102,
        "device_sn": SYNTHETIC.camera_sn,
        "create_time": created_ms,
        "trigger_time": created_ms,
        "unique_id": "0123456789abcdef0123456789abcdef",
        "record_id": 2026091600049,
    }
    outer = str(created_ms + 3_000)
    cloud = decode_push(_message(inner, event_time=outer), now_ms=lambda: NOW_MS)
    local = decode_camera_push(
        {"cmd": 2037, "payload": json.dumps(inner)},
        station_sn=SYNTHETIC.station_sn,
        now_ms=lambda: NOW_MS,
    )
    assert local is not None
    assert cloud.event_time_ms == local.event_time_ms == created_ms
    assert cloud.dedupe_key == local.dedupe_key == "unique:0123456789abcdef0123456789abcdef"
    assert cloud.record_id == 2026091600049
    del inner["unique_id"]
    without_id = decode_push(_message(inner, event_time=outer), now_ms=lambda: NOW_MS)
    assert without_id.dedupe_key == f"{SYNTHETIC.camera_sn}:{created_ms // 1000}:detection"
    no_inner_time = decode_push(_message({"msg_type": 18}, event_time=outer))
    assert no_inner_time.event_time_ms == created_ms + 3_000


def test_video_path_from_file_path() -> None:
    event = decode_push(_message({"msg_type": 1, "file_path": "/zx/Camera00/clip.zxvideo"}))
    assert event.video_path == "/zx/Camera00/clip.zxvideo"
    bad = decode_push(_message({"msg_type": 1, "file_path": "/Camera00/clip.mp4"}))
    assert bad.video_path is None
    assert bad.rejected_fields == {"video_path"}


def test_channel_zero_is_kept_not_treated_as_falsy() -> None:
    event = decode_push(_message({"c": 0, "s": SYNTHETIC.camera_sn}))
    assert event.channel == 0


@pytest.mark.parametrize(
    ("app_tab", "expected"),
    [
        ("eufy_security", True),
        (None, True),
        ("", True),
        ("eufy_care", True),
        ("eufy_pet", True),
        ("eufy_unlisted", True),
        ("eufy_home", False),
        ("eufy_life", False),
    ],
)
def test_is_security_push_routes_by_app_tab(app_tab: str | None, expected: bool) -> None:
    """Only the tabs of another product line's handler (robot vacuums, scales) are dropped;
    baby-care, pet, unlisted and absent tabs reach a device-event handler."""
    data = {"payload": ""} if app_tab is None else {"payload": "", "app_tab": app_tab}
    assert is_security_push(data) is expected


def test_is_security_push_keeps_a_non_text_app_tab() -> None:
    """A tab that is no string names no other product line: kept, never raised on."""
    assert is_security_push({"payload": "", "app_tab": ["eufy_home"]}) is True


@pytest.mark.parametrize(
    ("app_tab", "expected"),
    [
        ("eufy_security", ProductLine.SECURITY),
        (None, ProductLine.SECURITY),
        ("", ProductLine.SECURITY),
        ("eufy_unlisted", ProductLine.SECURITY),
        (["eufy_care"], ProductLine.SECURITY),
        ("eufy_care", ProductLine.BABY_CARE),
        ("eufy_pet", ProductLine.PET),
        ("eufy_home", None),
        ("eufy_life", None),
    ],
)
def test_the_product_line_is_the_app_tab_s_handler(app_tab: object, expected: object) -> None:
    """Absent, empty, unlisted and non-text tabs go to the security handler; another
    product line's tab names none."""
    data = {"payload": ""} if app_tab is None else {"payload": "", "app_tab": app_tab}
    assert push_product_line(data) is expected
    event = decode_push(data)
    assert event.product_line is expected
    server = decode_push({**data, "type": str(SERVER_PUSH_MIN_TYPE)})
    assert server.product_line is expected


def test_a_baby_monitor_sound_push_decodes_as_a_sound_detection() -> None:
    """A baby-care push (``msg_type`` 18) is read like a camera detection push."""
    sn = "T8354" + SYNTHETIC.camera_sn[5:]
    inner = {
        "channel": 0,
        "device_sn": sn,
        "event_type": 3105,
        "msg_type": 18,
        "file_path": "",
        "pic_url": "",
        "session_id": "20260102_030405",
        "unique_id": "0123456789abcdef0123456789abcdef",
        "trigger_time": 1767323045000,
        "notification_style": 1,
        "critical": 1,
    }
    msg = _message(inner, app_tab="eufy_care", type="86", station_sn=sn, device_sn=sn)
    assert is_security_push(msg)
    event = decode_push(msg)
    assert (event.station_sn, event.device_sn) == (sn, sn)
    assert event.message_type is PushMessageType.INDOOR
    assert event.detection is DetectionType.SOUND
    assert event.event_time_ms == 1767323045000
    # a sound is an occurrence of its own inside the recording, one per session
    assert event.dedupe_key == "unique:0123456789abcdef0123456789abcdef:own:20260102_030405"
    assert (event.video_path, event.pic_url) == (None, None)
    assert event.product_line is ProductLine.BABY_CARE
    zone = decode_push({**msg, "payload": _message({**inner, "event_type": 3107})["payload"]})
    assert (zone.event_type, zone.detection) == (3107, None)  # the baby leaving its safety zone


def test_a_baby_camera_alarm_stop_is_read_from_the_message_text() -> None:
    sn = "T8354" + SYNTHETIC.camera_sn[5:]
    outer = {"app_tab": "eufy_care", "type": "86", "station_sn": sn, "device_sn": sn}
    stop = decode_push(_message({"a": 10}, **outer, content="Alarm turned off"))
    assert (stop.message_type, stop.alarm_type) == (PushMessageType.ALARM, None)
    assert stop.alarm_phase is AlarmPhase.STOPPED
    start = decode_push(_message({"a": 10}, **outer, content="Alarm triggered"))
    assert start.alarm_phase is AlarmPhase.TRIGGERED


def test_server_push_is_raw_only() -> None:
    msg = _message(
        {"arming": 1, "name": "HomeBase"},
        type=str(SERVER_PUSH_MIN_TYPE),
        station_sn=SYNTHETIC.station_sn,
        span_id="srv1",
    )
    event = decode_push(msg)
    assert event.push_id == "srv1"
    assert (event.guard_mode, event.station_sn, event.device_name) == (None, None, None)
    assert event.raw == msg


@pytest.mark.parametrize(
    ("event_time", "expected"),
    [
        ("1789130460", 1789130460000),  # outer seconds are scaled
        ("1789130460.5", 1789130460500),
        (1789130460.0, 1789130460000),
        ("1789130460170", 1789130460170),
        ("0", None),
        ("-5", None),
        ("nan", None),
        ("soon", None),
    ],
)
def test_event_time_parsing(event_time: object, expected: int | None) -> None:
    msg: dict[str, Any] = _message({"msg_type": 1})
    msg["event_time"] = event_time
    assert decode_push(msg).event_time_ms == expected


def test_name_fallbacks() -> None:
    event = decode_push(_message({"device_name": "Garage", "event_type": 3111, "nick_name": "Bob"}))
    assert event.device_name == "Garage"
    assert event.person_name == "Bob"


@pytest.mark.parametrize("form", ["a", "msg_type"])
@pytest.mark.parametrize(
    ("event_type", "detection"),
    [
        (3101, DetectionType.MOTION),
        (3102, DetectionType.PERSON),
        (3112, DetectionType.STRANGER_PERSON),
        (3103, DetectionType.DOORBELL_PRESS),
        (3111, DetectionType.IDENTITY_PERSON),
    ],
)
def test_a_nick_name_does_not_decide_the_kind(
    form: str, event_type: int, detection: DetectionType
) -> None:
    """``nick_name`` is the recognised person only on event 3111; some lock pushes name their user in it."""
    event = decode_push(_message({form: 1, "event_type": event_type, "nick_name": "Bob"}))
    assert event.detection is detection
    assert event.person_name == ("Bob" if event_type == 3111 else None)


@pytest.mark.parametrize(
    "extra", [{}, {"i": "1a2b3c"}, {"i": "3107"}, {"f": "Alice"}, {"nick_name": "Bob"}]
)
@pytest.mark.parametrize("event_type", sorted(PUSH_STATES))
def test_a_push_that_sets_a_locks_state_is_no_detection(
    event_type: int, extra: dict[str, str]
) -> None:
    event = decode_push(_message({"a": 1, "event_type": event_type, **extra}))
    assert event.detection is None
    assert event.lock_method is PUSH_METHODS.get(event_type)


def test_a_push_that_is_no_lock_state_names_no_lock_method() -> None:
    for inner in ({"a": 1, "event_type": 3103}, {"a": 1}):
        assert decode_push(_message(inner)).lock_method is None


def test_a_short_form_unlock_and_lock_of_one_session_are_two_events() -> None:
    dedupe = EventDeduplicator()
    for event_type in (260, 262):
        event = decode_push(
            _message(
                {"a": 1, "event_type": event_type, "s": SYNTHETIC.camera_sn, "session_id": "s1"}
            )
        )
        assert dedupe.admit(event) is event


def test_a_doorbell_bodys_text_event_type_names_the_person() -> None:
    body = {"msg_type": "18", "event_type": "3111", "nick_name": "Bob"}
    event = decode_push({"doorbell": json.dumps(body)})
    assert event.detection is DetectionType.IDENTITY_PERSON
    assert event.person_name == "Bob"


def test_a_blank_person_name_leaves_the_nick_name() -> None:
    inner = {"msg_type": 18, "event_type": 3111, "person_name": " ", "nick_name": "Bob"}
    assert decode_push(_message(inner)).person_name == "Bob"


@pytest.mark.parametrize("event_type", [3113, 3305, 3307])
def test_a_nick_name_on_an_unnamed_event_is_not_lifted(event_type: int) -> None:
    inner = {"msg_type": 18, "event_type": event_type, "nick_name": "Bob"}
    assert decode_push(_message(inner)).person_name is None


@pytest.mark.parametrize("form", ["a", "msg_type"])
@pytest.mark.parametrize("event_type", sorted(PUSH_STATES))
def test_a_lock_operation_with_a_user_name_is_no_recognised_person(
    form: str, event_type: int
) -> None:
    event = decode_push(_message({form: 1, "event_type": event_type, "nick_name": "Bob"}))
    assert event.detection is None
    assert event.person_name == ("Bob" if event_type in PUSH_USER_EVENTS else None)


@pytest.mark.parametrize("event_type", sorted(PUSH_USER_EVENTS))
def test_a_named_lock_push_lifts_the_user_from_nick_name(event_type: int) -> None:
    event = decode_push(_message({"msg_type": 1, "event_type": event_type, "nick_name": "Bob"}))
    assert event.detection is None
    assert event.person_name == "Bob"


@pytest.mark.parametrize("event_type", [257, 258, 262, 265, 516, 517, 519])
def test_an_unnamed_lock_push_does_not_lift_nick_name(event_type: int) -> None:
    event = decode_push(_message({"msg_type": 1, "event_type": event_type, "nick_name": "Bob"}))
    assert event.detection is None
    assert event.person_name is None


@pytest.mark.parametrize("event_type", [260, 262])
def test_the_person_name_field_wins_over_a_locks_nick_name(event_type: int) -> None:
    event = decode_push(
        _message(
            {
                "msg_type": 1,
                "event_type": event_type,
                "person_name": "Alice",
                "nick_name": "Bob",
            }
        )
    )
    assert event.detection is None
    assert event.person_name == "Alice"


def test_a_blank_nick_name_on_a_lock_push_names_no_user() -> None:
    event = decode_push(_message({"msg_type": 1, "event_type": 260, "nick_name": " "}))
    assert event.person_name is None


@pytest.mark.parametrize("event_type", [3101, 3111])
def test_the_person_name_field_wins_over_nick_name(event_type: int) -> None:
    event = decode_push(
        _message({"a": 1, "event_type": event_type, "f": "Alice", "nick_name": "Bob"})
    )
    assert event.detection is DetectionType.IDENTITY_PERSON
    assert event.person_name == "Alice"


NOW_MS = 1_789_223_130_000


def test_second_times_are_checked_after_the_ms_conversion() -> None:
    msg = _message({"msg_type": 18}, event_time="1700000000")
    event = decode_push(msg, now_ms=lambda: NOW_MS)
    assert event.event_time_ms == 1_700_000_000_000
    assert event.rejected_fields == frozenset()


def test_a_future_time_is_rejected_and_takes_the_guard_mode_with_it() -> None:
    ahead = str(NOW_MS // 1000 + 3600)
    msg = _message({"msg_type": 9, "arming": 1}, event_time=ahead)
    event = decode_push(msg, now_ms=lambda: NOW_MS)
    assert (event.event_time_ms, event.guard_mode) == (None, None)
    assert event.rejected_fields == {"event_time_ms", "guard_mode"}


def test_arming_push_fields() -> None:
    """An arming payload mixing short and long keys, as the cloud sends it."""
    event = decode_push(
        _message(
            {
                "a": 9,
                "s": SYNTHETIC.station_sn,
                "n": "Base",
                "t": "1789223120",
                "arming": 1,
                "mode": 1,
                "alarm": 0,
                "alarm_delay": 0,
                "user": 2,
                "user_name": "someone",
            },
            type="43",
        ),
        now_ms=lambda: NOW_MS,
    )
    assert event.scope is EventScope.STATION
    assert (event.guard_mode, event.mode, event.alarm_delay) == (1, 1, 0)
    assert (event.arming_user, event.user_name) == (2, "someone")
    assert event.arming_source is ArmingSource.APP
    assert event.alarm_phase is None
    assert event.event_time_ms == 1_789_223_120_000


def test_alarm_type_is_the_inner_type_never_the_device_type() -> None:
    event = decode_push(_message({"msg_type": 10, "type": 16}, type="43"))
    assert event.alarm_type == 16
    assert event.alarm_phase is AlarmPhase.STOPPED  # a cloud push is authenticated
    for off in (0, 1):  # an off type that is no stop: neither a start nor a stop
        assert decode_push(_message({"msg_type": 10, "type": off}, type="43")).alarm_phase is None
    no_inner = decode_push(_message({"msg_type": 10}, type="16"))
    assert no_inner.alarm_type is None
    assert no_inner.alarm_phase is AlarmPhase.TRIGGERED


_SHARED_FIELDS = (
    "device_sn",
    "channel",
    "device_name",
    "msg_type",
    "event_type",
    "event_time_ms",
    "person_name",
    "push_count",
    "alarm_type",
    "alarm_delay",
    "mode",
    "arming_user",
    "user_name",
    "unique_id",
    "record_id",
    "video_path",
    "rejected_fields",
    "scope",
    "alarm_phase",
    "arming_source",
)


@pytest.mark.parametrize(
    "inner",
    [
        {"msg_type": 10, "type": 16},
        {"msg_type": 10, "type": 3},
        {"msg_type": 16, "alarm_delay": 30},
        {"msg_type": 9, "arming": 1, "mode": 1, "user": 5, "user_name": "someone"},
        {"msg_type": 18, "event_type": 3111, "nick_name": "Alice", "push_count": 2},
        {"msg_type": 1, "event_type": 260, "nick_name": "Alice"},
        {"msg_type": 18, "event_type": 3102, "file_path": "/etc/passwd.zxvideo"},
        {"msg_type": 18, "event_type": 3102, "unique_id": "ab" * 16, "record_id": 7},
        {"msg_type": 18, "event_type": 3102, "unique_id": "a b", "record_id": -1},
    ],
)
def test_both_channels_lift_the_same_fields(inner: dict[str, Any]) -> None:
    payload = inner | {
        "device_sn": SYNTHETIC.camera_sn,
        "channel": 1,
        "name": "Front",
        "trigger_time": 1_789_223_120_000,
        "event_time": 1_789_223_120,
    }
    cloud = decode_push(_message(payload, type="19"), now_ms=lambda: NOW_MS)
    local = decode_camera_push(
        {"cmd": 2037, "payload": json.dumps(payload)},
        station_sn=SYNTHETIC.station_sn,
        frame_cipher=FrameCipher.GCM,
        now_ms=lambda: NOW_MS,
    )
    assert local is not None
    for name in _SHARED_FIELDS:
        assert getattr(cloud, name) == getattr(local, name), name


def _standalone_pair(file_path: str) -> tuple[SecurityEvent, SecurityEvent]:
    """A standalone camera's two cloud pushes for one detection."""
    sn = "T8170P2000054321"
    common = {
        "msg_type": 18,
        "event_type": 3102,
        "device_sn": sn,
        "channel": 0,
        "trigger_time": 1790956653093,
        "session_id": "20261002_185734",  # hygiene: ok
    }
    first = {**common, "create_time": 1790956654114, "file_path": "", "push_count": 1}
    second = {**common, "create_time": 1790956656034, "file_path": file_path, "push_count": 2}
    outer = {"type": "48", "station_sn": sn, "device_sn": sn}
    return (
        decode_push(_message({**first, "unique_id": "a" * 32}, **outer)),
        decode_push(_message({**second, "unique_id": "b" * 32}, **outer)),
    )


def test_a_standalone_cameras_second_push_with_the_recording_enriches_the_first() -> None:
    first, second = _standalone_pair("/zx/Camera00/20261002185734.zxvideo")
    assert first.dedupe_key != second.dedupe_key
    dedupe = EventDeduplicator()
    assert dedupe.admit(first) is first
    enrichment = dedupe.admit(second)
    assert enrichment is not None
    assert enrichment.enriches
    assert enrichment.video_path == "/zx/Camera00/20261002185734.zxvideo"
    assert dedupe.admit(second) is None  # a redelivery of the second copy


def test_a_standalone_cameras_second_push_without_new_media_is_a_repeat() -> None:
    first, second = _standalone_pair("")
    dedupe = EventDeduplicator()
    assert dedupe.admit(first) is first
    assert dedupe.admit(second) is None
    assert dedupe.dropped_repeats == 1


def test_a_first_push_at_the_same_moment_is_still_its_own_detection() -> None:
    """Only a re-announcement (push_count > 1) is matched by its moment."""
    first, second = _standalone_pair("")
    other = dataclasses.replace(second, push_count=1)
    dedupe = EventDeduplicator()
    assert dedupe.admit(first) is first
    assert dedupe.admit(other) is other


@pytest.mark.parametrize("short_e", [None, 0, 1, "0", "1"])
def test_motion_sensor_short_key_push_is_motion_even_without_e(short_e: int | str | None) -> None:
    """FCM msg_type 14 is motion whether short key e is absent, 0 or 1."""

    now_ms = 1792799978000
    payload = {
        "a": 14,
        "s": SYNTHETIC.camera_sn,
        "n": "Synthetic motion",
        "t": str(now_ms // 1000 - 2),
    }
    if short_e is not None:
        payload["e"] = short_e
    event = decode_push(
        {
            "app_tab": "eufy_security",
            "type": "10",
            "station_sn": SYNTHETIC.station_sn,
            "device_sn": SYNTHETIC.camera_sn,
            "event_time": str(now_ms // 1000 - 2),
            "payload": base64.b64encode(json.dumps(payload).encode()).decode(),
        },
        now_ms=lambda: now_ms,
    )
    assert event.msg_type == PushMessageType.MOTION_SENSOR
    assert event.detection is DetectionType.MOTION


# ── the event body: `doorbell` before `payload` ──────────────────────────────

#: A video doorbell that is its own station.
DOORBELL_SN = "T8200" + SYNTHETIC.camera_sn[5:]


def _press(**fields: Any) -> dict[str, Any]:
    """A doorbell body: every field a string, as the cloud sends it."""
    return {
        "event_type": "3103",
        "event_time": str(NOW_MS // 1000 - 2),
        "device_sn": DOORBELL_SN,
        "station_sn": DOORBELL_SN,
        **fields,
    }


def _b64(body: dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(body).encode()).decode()


def _person_payload() -> str:
    return _b64({"msg_type": 18, "event_type": 3102, "device_sn": SYNTHETIC.camera_sn})


def test_a_plain_json_doorbell_body_is_a_doorbell_press() -> None:
    msg = {"app_tab": "eufy_security", "type": "5", "doorbell": json.dumps(_press())}
    event = decode_push(msg, now_ms=lambda: NOW_MS)
    assert event.detection is DetectionType.DOORBELL_PRESS
    assert event.event_type == 3103
    assert (event.station_sn, event.device_sn) == (DOORBELL_SN, DOORBELL_SN)
    assert event.event_time_ms == (NOW_MS // 1000 - 2) * 1000


def test_the_doorbell_body_is_read_instead_of_the_payload() -> None:
    msg = {"type": "5", "doorbell": json.dumps(_press()), "payload": _person_payload()}
    event = decode_push(msg, now_ms=lambda: NOW_MS)
    assert event.detection is DetectionType.DOORBELL_PRESS
    assert event.device_sn == DOORBELL_SN


def test_a_doorbell_body_is_never_a_server_push() -> None:
    msg = {"type": str(SERVER_PUSH_MIN_TYPE), "doorbell": json.dumps(_press()), "span_id": "s1"}
    event = decode_push(msg, now_ms=lambda: NOW_MS)
    assert event.detection is DetectionType.DOORBELL_PRESS
    assert (event.device_sn, event.push_id) == (DOORBELL_SN, "s1")


def test_an_empty_doorbell_field_falls_back_to_the_payload() -> None:
    msg = {"type": "5", "doorbell": "", "payload": _person_payload()}
    event = decode_push(msg, now_ms=lambda: NOW_MS)
    assert event.detection is DetectionType.PERSON
    assert event.device_sn == SYNTHETIC.camera_sn


def test_a_whitespace_doorbell_field_is_still_the_body() -> None:
    """Any non-empty ``doorbell`` text is the body, blanks too: the payload is not read."""
    msg = {"type": "5", "doorbell": "  ", "payload": _person_payload()}
    event = decode_push(msg, now_ms=lambda: NOW_MS)
    assert (event.event_type, event.detection, event.device_sn) == (None, None, None)


def test_a_base64_doorbell_body_decodes() -> None:
    event = decode_push({"type": "5", "doorbell": _b64(_press())}, now_ms=lambda: NOW_MS)
    assert event.detection is DetectionType.DOORBELL_PRESS


def test_a_plain_json_payload_decodes() -> None:
    body = {"msg_type": 18, "event_type": 3102, "device_sn": SYNTHETIC.camera_sn}
    event = decode_push({"type": "19", "payload": " \n" + json.dumps(body)})
    assert event.detection is DetectionType.PERSON
    assert event.device_sn == SYNTHETIC.camera_sn


@pytest.mark.parametrize("field", ["doorbell", "payload"])
@pytest.mark.parametrize(
    ("pic_url", "expected"),
    [
        ("https://example/1.jpg,https://example/2.jpg", "https://example/1.jpg"),
        ("https://example/1.jpg", "https://example/1.jpg"),
        (",https://example/2.jpg", "https://example/2.jpg"),
        (" , ", None),
        ("", None),
    ],
)
def test_the_picture_url_is_the_first_item_of_the_pic_url_list(
    field: str, pic_url: str, expected: str | None
) -> None:
    msg = {"type": "5", field: json.dumps(_press(pic_url=pic_url))}
    assert decode_push(msg, now_ms=lambda: NOW_MS).pic_url == expected


@pytest.mark.parametrize("field", ["doorbell", "payload"])
@pytest.mark.parametrize(
    "event_time",
    [str(NOW_MS // 1000 - 2), str(NOW_MS - 2_000)],  # seconds, then ms
    ids=["s", "ms"],
)
def test_a_create_time_that_is_no_ms_time_falls_back_to_the_event_time(
    field: str, event_time: str
) -> None:
    body = _press(create_time=NOW_MS // 1000 - 5, event_time=event_time)  # seconds
    event = decode_push({"type": "5", field: json.dumps(body)}, now_ms=lambda: NOW_MS)
    assert event.event_time_ms == NOW_MS - 2_000
    assert event.rejected_fields == frozenset()


def test_a_create_time_that_is_no_ms_time_without_an_event_time_is_rejected() -> None:
    body = _press(create_time=NOW_MS // 1000 - 5)
    del body["event_time"]
    event = decode_push({"type": "5", "doorbell": json.dumps(body)}, now_ms=lambda: NOW_MS)
    assert event.event_time_ms is None
    assert event.rejected_fields == {"event_time_ms"}


def test_an_inner_time_ahead_of_the_clock_is_rejected_not_replaced() -> None:
    """Only a value that is no epoch in ms falls back; one that is too far ahead stays."""
    body = _press(create_time=NOW_MS + 3_600_000)
    event = decode_push({"type": "5", "doorbell": json.dumps(body)}, now_ms=lambda: NOW_MS)
    assert event.event_time_ms is None
    assert event.rejected_fields == {"event_time_ms"}


def _deep(depth: int) -> str:
    """A press whose extra field nests ``depth`` objects deep."""
    nested = '{"x":' * depth + "1" + "}" * depth
    return json.dumps(_press())[:-1] + f', "extra": {nested}}}'


@pytest.mark.parametrize(
    "doorbell",
    [
        "{nope",
        "[3103]",
        "not base64!!",
        base64.b64encode(b"{nope").decode(),
        json.dumps(_press())[:-1] + ', "x": NaN}',
        _deep(100),  # deeper than the JSON depth bound: refused whole
    ],
)
def test_a_malformed_doorbell_body_never_raises_and_lifts_no_event_field(doorbell: str) -> None:
    msg = {"type": "5", "station_sn": SYNTHETIC.station_sn, "doorbell": doorbell}
    event = decode_push(msg, now_ms=lambda: NOW_MS)
    assert event.station_sn == SYNTHETIC.station_sn
    assert (event.event_type, event.detection, event.device_sn) == (None, None, None)


def test_a_body_within_the_depth_bound_decodes() -> None:
    event = decode_push({"type": "5", "doorbell": _deep(40)}, now_ms=lambda: NOW_MS)
    assert event.detection is DetectionType.DOORBELL_PRESS
