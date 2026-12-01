"""Alarm frames (0x04B1 tone, 0x04B2 siren, 0x0578 light, 0x048C alarm delay)."""

from __future__ import annotations

import struct
from datetime import UTC, datetime

import pytest

from eufy_home_security.events import AlarmChanged, AlarmDelayChanged, AlarmStopSource, EventSource
from eufy_home_security.p2p.alarm import AlarmFrame, decode_alarm_frame
from eufy_home_security.p2p.xzyh import Frame, FrameCipher, FrameType
from eufy_home_security.testing import SYNTHETIC


def _frame(ftype: int, channel: int) -> Frame:
    return Frame(ftype, bytes([FrameCipher.GCM, 0x3F, channel, 2, 0, 0x12]), b"")


def _u32(*values: int) -> bytes:
    return struct.pack(f"<{len(values)}I", *values)


@pytest.mark.parametrize(
    ("ftype", "channel", "plain", "decoded"),
    [
        (FrameType.ALARM_TONE_NOTIFY, 1, _u32(3, 30), AlarmFrame(1201, 1, (3, 30))),
        (FrameType.SIREN_NOTIFY, 1, _u32(25, 30), AlarmFrame(1202, 1, (25, 30))),
        (FrameType.LIGHT_NOTIFY, 1, _u32(1), AlarmFrame(1400, 1, (1,))),
        (FrameType.ALARM_TONE_NOTIFY, 255, _u32(16, 0) + b"\x00", AlarmFrame(1201, 255, (16, 0))),
        (FrameType.ALARM_TONE_NOTIFY, 1, _u32(3), None),  # too short
        (FrameType.ALARM_MODE_NOTIFY, 255, _u32(0, 0), None),  # not an alarm frame
    ],
)
def test_decode_alarm_frame(
    ftype: int, channel: int, plain: bytes, decoded: AlarmFrame | None
) -> None:
    assert decode_alarm_frame(_frame(ftype, channel), plain) == decoded


def test_a_frame_without_a_channel_byte_is_not_decoded() -> None:
    frame = Frame(FrameType.LIGHT_NOTIFY, b"\x08\x00", b"")
    assert decode_alarm_frame(frame, _u32(1)) is None


def test_the_cached_value_is_the_first_u32() -> None:
    assert AlarmFrame(1201, 1, (3, 30)).value == "3"
    assert AlarmFrame(1400, 1, (0,)).value == "0"


_AT = datetime(2026, 9, 1, 12, 0, tzinfo=UTC)


def _change(**fields: object) -> AlarmChanged:
    return AlarmChanged(
        station_sn=SYNTHETIC.station_sn,
        source=EventSource.P2P,
        **fields,  # type: ignore[arg-type]
    )


@pytest.mark.parametrize(
    ("frame", "change"),
    [
        (
            AlarmFrame(1201, 1, (3, 30)),
            _change(alarming=True, channel=1, event_type=3, duration_s=30),
        ),
        (AlarmFrame(1201, 0, (0, 0)), _change(alarming=False, channel=0)),
        (
            AlarmFrame(1201, 255, (16, 0)),
            _change(alarming=False, channel=255, event_type=16, stop_source=AlarmStopSource.APP),
        ),
        (AlarmFrame(1201, 1, (3, 0)), _change(alarming=True, channel=1, event_type=3)),
        (AlarmFrame(1201, 1, (1, 0)), _change(alarming=False, channel=1, event_type=1)),
        (AlarmFrame(1202, 1, (25, 30)), None),  # the siren is not the alarm's state
        (AlarmFrame(1400, 1, (1,)), None),
    ],
)
def test_the_tone_frame_is_the_alarm_state(frame: AlarmFrame, change: AlarmChanged | None) -> None:
    got = frame.alarm_change(SYNTHETIC.station_sn, at=_AT)
    assert got == change
    if got is not None:
        assert (got.at, got.event_time) == (_AT, None)  # a frame carries no time of its own


@pytest.mark.parametrize(
    ("event_type", "on"),
    [(0, False), (1, False), (15, False), (16, False), (17, False), (10, True), (25, True)],
)
def test_the_stop_codes_read_off_and_every_other_event_type_on(event_type: int, on: bool) -> None:
    """0 ended, 1 stopped by the device, 15/16/17 stopped by keypad, app or HomeBase."""
    assert AlarmFrame(1202, 1, (event_type, 0)).alarm_on is on
    assert AlarmFrame(1201, 1, (event_type, 0)).alarm_on is on


@pytest.mark.parametrize(
    ("values", "state"),
    [
        ((10, 30), True),
        ((25, 1), True),
        ((10, 0), None),  # an on type with no time left
        ((0, 0), False),
        ((1, 0), False),
        ((16, 0), False),
        ((16, 5), None),  # an off type with time left
        ((0, 30), None),
    ],
)
def test_the_state_needs_time_left_for_on_and_none_for_off(
    values: tuple[int, int], state: bool | None
) -> None:
    assert AlarmFrame(1202, 1, values).alarm_state is state


@pytest.mark.parametrize(
    ("values", "by_type", "state"),
    [
        ((53, 0), True, True),
        ((53, 0), False, None),
        ((16, 5), True, False),
        ((16, 5), False, None),
        ((25, 30), False, True),
        ((0, 0), True, False),
    ],
)
def test_a_channel_read_by_type_takes_the_type_alone(
    values: tuple[int, int], by_type: bool, state: bool | None
) -> None:
    assert AlarmFrame(1202, 1, values).state(by_type=by_type) is state


@pytest.mark.parametrize(("seconds", "left"), [(30, 30), (1000, 1000), (1001, 1), (30000, 30)])
def test_a_time_left_above_1000_is_milliseconds(seconds: int, left: int) -> None:
    assert AlarmFrame(1202, 1, (10, seconds)).seconds_left == left


def _delay(**fields: object) -> AlarmDelayChanged:
    return AlarmDelayChanged(station_sn=SYNTHETIC.station_sn, at=_AT, **fields)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("values", "change"),
    [
        ((6, 30), _delay(delaying=True, channel=255, alarm_type=6, seconds=30)),
        ((6, 30000), _delay(delaying=True, channel=255, alarm_type=6, seconds=30)),  # ms
        ((0, 0), _delay(delaying=False, channel=255)),
        ((16, 0), _delay(delaying=False, channel=255, alarm_type=16)),
        ((6, 0), None),  # no time left: no state
        ((0, 5), None),
    ],
)
def test_an_alarm_delay_frame_starts_or_ends_the_delay(
    values: tuple[int, int], change: AlarmDelayChanged | None
) -> None:
    """``[alarm type, seconds until the alarm]``: an on type with time left starts the
    delay, an off type with none ends it, as the alarm tone reads."""
    assert decode_alarm_frame(_frame(FrameType.ALARM_DELAY_NOTIFY, 255), _u32(*values)) == (
        AlarmFrame(1164, 255, values)
    )
    assert AlarmFrame(1164, 255, values).delay_change(SYNTHETIC.station_sn, at=_AT) == change


def test_only_the_delay_frame_reports_a_delay() -> None:
    assert AlarmFrame(1201, 1, (3, 30)).delay_change(SYNTHETIC.station_sn, at=_AT) is None
