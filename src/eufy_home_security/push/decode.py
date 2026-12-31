"""Decode an eufy FCM data message into a :class:`SecurityEvent`.

A message is a flat string map (``app_data``). The event itself is the body in a
non-empty ``doorbell`` field (a video doorbell's push), else in ``payload``, as the
eufy app reads it: JSON text, or base64 (either alphabet, padding optional) of
NUL-terminated JSON, not encrypted. Older firmware uses single-letter keys inside it,
newer firmware the long names, and a single payload has been seen mixing both — so
the short keys are mapped onto the long ones rather than choosing a dialect.

Two outer fields decide what is lifted at all:

* ``app_tab`` names the handler a message is for. The eufy account's FCM channel also
  carries pushes for other product lines (robot vacuums, eufy Life products such as
  scales and lights); :func:`is_security_push` is False for those and the listener
  drops them. Security, baby-care (``eufy_care``) and pet (``eufy_pet``) pushes share
  one body and are kept, as are a message without ``app_tab`` and an unlisted value
  (the eufy app's default handler is the security one): :func:`push_product_line`,
  lifted as ``SecurityEvent.product_line``.
* ``type`` is the device type; at or above :data:`SERVER_PUSH_MIN_TYPE` it is an
  account-level server push (device removed, invitation, alarm notify) whose
  payload has a different, undocumented shape. Those decode *raw-only*: nothing
  but ``dedupe_key`` is lifted, the message stays in ``raw``. Below it, the outer
  ``type`` is never an alarm cause: ``alarm_type`` comes from the inner payload.
  A message with a ``doorbell`` body is a video doorbell's push (device type 5)
  whatever its ``type``, never a server push.

The inner payload is the same object the station pushes over P2P, so both
decoders lift it through one :class:`~..events.PushFieldReader`.
"""

from __future__ import annotations

import base64
import binascii
import math
from collections.abc import Callable, Mapping
from typing import Any, Final

from ..events import (
    RECORDING_SUFFIX,
    EventSource,
    ProductLine,
    PushFieldReader,
    SecurityEvent,
    coerce_int,
    coerce_str,
    is_event_time_ms,
    wall_ms,
)
from ..p2p._json import parse_json

# Short key -> long name. The long names are the app's own field names (its toString
# prints them), not obfuscated ones.
SHORT_KEYS: Final[Mapping[str, str]] = {
    "a": "msg_type",
    "s": "device_sn",
    "c": "channel",
    "n": "name",
    "p": "file_path",
    "t": "event_time",
    "m": "online",
    "e": "sensor_open",
    "k": "cipher",
    "f": "person_name",
    "i": "fetch_id",
    "j": "sense_id",
}

#: Outer fields that carry the event body, in the order they are read.
BODY_FIELDS: Final = ("doorbell", "payload")

#: Outer ``type`` at or above this is an account-level server push (raw-only).
SERVER_PUSH_MIN_TYPE: Final = 10100

#: The ``app_tab`` values the eufy app hands to another product line's handler (robot
#: vacuums; eufy Life products such as scales and lights). Every other value, and a
#: message without one, goes to a handler of the device event body read here: security
#: (the default), baby care or pet.
OTHER_PRODUCT_APP_TABS: Final = ("eufy_home", "eufy_life")

# Below this an epoch value is seconds (every FCM `event_time` seen and the
# short-key `t`), at or above it milliseconds.
_MS_THRESHOLD: Final = 10_000_000_000


def body_field(data: Mapping[str, Any]) -> str | None:
    """The outer field the event body is read from: the first of :data:`BODY_FIELDS`
    holding a non-empty string; None when neither does."""
    for name in BODY_FIELDS:
        value = data.get(name)
        if isinstance(value, str) and value:
            return name
    return None


def decode_payload(value: object) -> dict[str, Any]:
    """Decode an event body to a dict with short keys expanded; {} if it is not one.

    A body whose text starts with ``{`` is JSON, anything else base64 of
    NUL-terminated JSON. The JSON is parsed strictly, its nesting bounded.
    """
    if not isinstance(value, str) or not value.strip():
        return {}
    text = value.strip()
    if text.startswith("{"):
        body = text
    else:
        text = text.replace("_", "/").replace("-", "+")
        try:
            raw = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
        except (binascii.Error, ValueError):
            return {}
        body = raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
    try:
        parsed = parse_json(body)
    except ValueError:
        return {}
    if not isinstance(parsed, dict):
        return {}
    for short, long in SHORT_KEYS.items():
        if short in parsed and long not in parsed:
            parsed[long] = parsed[short]
    return parsed


def _first(*values: object) -> object:
    """The first value that is neither None nor an empty string."""
    for value in values:
        if value is not None and value != "":
            return value
    return None


def _ms(value: object) -> int | None:
    """An epoch in seconds or milliseconds (int, float or string) as ms; None if not one."""
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(str(value).strip())
    except ValueError:
        return None
    if not math.isfinite(num) or num <= 0:
        return None
    return int(num * 1000) if num < _MS_THRESHOLD else int(num)


def _pic_url(value: object) -> str | None:
    """The picture URL of a ``pic_url`` field, read as a comma-separated list: its first
    non-blank item."""
    text = coerce_str(value)
    if text is None:
        return None
    return next((url for item in text.split(",") if (url := coerce_str(item))), None)


def push_clip_path(data: Mapping[str, Any]) -> str | None:
    """The recording a push's body names (``file_path``), of any file type and unchecked:
    for comparing its name, never a path to open. None when it names none."""
    field = body_field(data)
    return None if field is None else coerce_str(decode_payload(data[field]).get("file_path"))


def push_product_line(data: Mapping[str, Any]) -> ProductLine | None:
    """The product line whose handler the eufy app hands a message to, by its ``app_tab``:
    None for one of :data:`OTHER_PRODUCT_APP_TABS`, :attr:`ProductLine.SECURITY` for an
    absent, empty, unlisted or non-text one."""
    tab = data.get("app_tab")
    if tab in OTHER_PRODUCT_APP_TABS:
        return None
    return next((line for line in ProductLine if line == tab), ProductLine.SECURITY)


def is_security_push(data: Mapping[str, Any]) -> bool:
    """False for a message whose ``app_tab`` is one of :data:`OTHER_PRODUCT_APP_TABS`;
    True for every other message, as the eufy app routes them."""
    return push_product_line(data) is not None


def decode_push(data: Mapping[str, Any], *, now_ms: Callable[[], int] = wall_ms) -> SecurityEvent:
    """Turn one FCM data message into a :class:`SecurityEvent`. Never raises.

    ``guard_mode`` is the inner ``arming`` field — the one guard-mode source that
    also covers changes made outside P2P (an arm from the app). It is not lifted
    when the event time was rejected: a push that cannot be ordered must not move
    the reported mode (``guard_mode`` is then listed in ``rejected_fields`` too).
    ``push_id`` is the outer ``span_id``. The event time is the inner payload's
    ``trigger_time``/``create_time`` (ms) when it has one — the time the P2P copy
    carries, where the outer ``event_time`` is about 3 s later — else the outer (or
    inner, short key ``t``) ``event_time``, converted to ms before it is validated (more
    than 10 digits is ms, else seconds). An inner time outside the plausible ms range (a
    seconds ``create_time``) yields to that ``event_time`` when there is one. The inner
    object is the body of :func:`body_field`. Everything else stays
    in ``raw`` (the message as received; :func:`decode_payload` re-derives the inner
    object). A server push (``type`` ≥ :data:`SERVER_PUSH_MIN_TYPE`) lifts only
    ``push_id`` and ``product_line``; a push with a ``doorbell`` body is never one.
    """
    try:
        push_id = coerce_str(_first(data.get("span_id")))
        product_line = push_product_line(data)
        field = body_field(data)
        device_type = coerce_int(data.get("type"))
        # A doorbell body makes the push a video doorbell's (device type 5), whatever its type.
        if field != "doorbell" and device_type is not None and device_type >= SERVER_PUSH_MIN_TYPE:
            return SecurityEvent(
                source=EventSource.CLOUD, push_id=push_id, product_line=product_line, raw=data
            )
        inner = decode_payload(data[field]) if field is not None else {}
        reader = PushFieldReader(EventSource.CLOUD, now_ms=now_ms)
        common = reader.common(inner)
        for name in ("channel", "msg_type", "event_type"):
            if common[name] is None:
                common[name] = coerce_int(data.get(name))
        time_ms = reader.payload_time(inner)
        event_ms = _ms(_first(data.get("event_time"), inner.get("event_time")))
        # An inner time that is no epoch in ms (a seconds create_time) yields to event_time.
        if time_ms is None or (event_ms is not None and not is_event_time_ms(time_ms)):
            time_ms = event_ms
        event_time_ms = reader.event_time(time_ms)
        guard_mode = reader.guard_mode(inner)
        video_path = reader.path("video_path", inner.get("file_path"), RECORDING_SUFFIX)
        return SecurityEvent(
            source=EventSource.CLOUD,
            station_sn=coerce_str(_first(data.get("station_sn"), inner.get("station_sn"))),
            device_sn=coerce_str(_first(data.get("device_sn"), inner.get("device_sn"))),
            event_time_ms=event_time_ms,
            guard_mode=guard_mode,
            pic_url=_pic_url(inner.get("pic_url")),
            video_path=video_path,
            push_id=coerce_str(_first(push_id, inner.get("span_id"))),
            product_line=product_line,
            rejected_fields=frozenset(reader.rejected),
            raw=data,
            **common,
        )
    except Exception:
        return SecurityEvent(source=EventSource.CLOUD, raw=data)
