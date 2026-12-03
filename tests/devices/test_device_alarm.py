"""The device-alarm lookups over the generated data."""

from __future__ import annotations

from collections.abc import Mapping

import pytest

from eufy_home_security.devices import device_alarm
from eufy_home_security.devices.device_alarm import (
    AlarmRequest,
    DeviceAlarm,
    DeviceAlarms,
    device_alarms,
)
from eufy_home_security.devices.recipes import ConnectType


def _alarms(code: str, connect: ConnectType = ConnectType.HB3) -> DeviceAlarms:
    alarms = device_alarms(code, connect)
    assert alarms is not None
    return alarms


@pytest.mark.parametrize(
    ("code", "connect", "tone"),
    [
        ("T8160", ConnectType.HB3, False),  # SET_DEVS_TONE_FILE on its channel
        ("T8150", ConnectType.HB3, True),  # SET_TONE_FILE behind a HomeBase
        ("T8030", ConnectType.HB3, True),  # a HomeBase's own
        ("T8170", ConnectType.SINGLE, True),  # starts with 1201, stops with 1202
    ],
)
def test_an_alarm_started_with_set_tone_file_is_the_station_tone(
    code: str, connect: ConnectType, tone: bool
) -> None:
    assert _alarms(code, connect).station_tone is tone


def test_the_choice_is_the_one_whose_start_sends_the_event_type() -> None:
    alarms = _alarms("T8160")
    assert alarms.choice_for(10) is DeviceAlarm.SOUND
    assert alarms.choice_for(23) is DeviceAlarm.SOUND_AND_LIGHT
    assert alarms.choice_for(25) is None  # a detection's siren
    assert alarms.choice_for(None) is None


def test_no_choice_is_named_where_several_send_the_type() -> None:
    def req(kind: int) -> tuple[int, dict[str, int]]:
        return 1202, {"type": kind}

    raw = {"default": 0, "choices": {c: (req(kind), req(0)) for c, kind in enumerate((10, 10, 23))}}
    alarms = device_alarm._alarms(raw)
    assert alarms.choice_for(10) is None
    assert alarms.choice_for(23) is DeviceAlarm.SOUND_AND_LIGHT


def test_a_request_without_a_type_names_no_choice() -> None:
    """A HomeBase's own alarm sends no type: no event type names its choice."""
    alarms = _alarms("T8010")
    assert alarms.choices == (DeviceAlarm.SOUND,)
    assert alarms.choice_for(None) is None


@pytest.mark.parametrize("code", ["T8160", "T8150", "T8030", "T8170"])
def test_an_alarm_started_with_a_tone_command_is_no_alarm_test(code: str) -> None:
    connect = ConnectType.SINGLE if code == "T8170" else ConnectType.HB3
    assert _alarms(code, connect).alarm_test is False


def test_an_alarm_with_any_tone_start_is_no_alarm_test() -> None:
    """One choice starts with the accessory's alarm test, another with SET_DEVS_TONE_FILE."""
    raw = {"default": 0, "choices": {0: ((1826, {}), (1871, {})), 1: ((1202, {}), (1202, {}))}}
    assert device_alarm._alarms(raw).alarm_test is False


def test_an_alarm_without_start_requests_is_no_alarm_test() -> None:
    assert DeviceAlarms(default=DeviceAlarm.SOUND, start={}, stop={}).alarm_test is False


def test_an_alarm_with_any_siren_start_is_not_the_station_tone() -> None:
    """One choice starts with SET_TONE_FILE, another with SET_DEVS_TONE_FILE."""
    raw = {"default": 0, "choices": {0: ((1201, {}), (1201, {})), 1: ((1202, {}), (1202, {}))}}
    assert device_alarm._alarms(raw).station_tone is False


def _requests(alarms: DeviceAlarms) -> tuple[set[tuple[int, str]], set[tuple[int, str]]]:
    def pairs(requests: Mapping[DeviceAlarm, AlarmRequest]) -> set[tuple[int, str]]:
        return {(r.command, repr(dict(r.params))) for r in requests.values()}

    return pairs(alarms.start), pairs(alarms.stop)


@pytest.mark.parametrize("connect", list(ConnectType))
@pytest.mark.parametrize(
    ("code", "stop"),
    [
        ("T8970", 1871),  # siren: alarm test, manual stop
        ("T8920", 1871),  # water and freeze sensor
        ("T90R0", 61017),  # its handler stops with the device's siren stop
    ],
)
def test_a_siren_accessory_starts_its_alarm_test_wherever_it_is_reached(
    code: str, stop: int, connect: ConnectType
) -> None:
    """The handler's 1350 sub-commands with empty params, under every connect type: the
    app's alarm test of an accessory."""
    alarms = _alarms(code, connect)
    assert _requests(alarms) == ({(1826, "{}")}, {(stop, "{}")})
    assert alarms.station_tone is False
    assert alarms.alarm_test is True
    assert alarms.default is DeviceAlarm.SOUND
    assert alarms.choices == (DeviceAlarm.SOUND,)  # light and both send the same


@pytest.mark.parametrize("code", ["T8025", "T8030", "T8040"])
def test_a_homebase_offers_one_choice_where_all_send_its_siren_request(code: str) -> None:
    assert _alarms(code, ConnectType.SINGLE).choices == (DeviceAlarm.SOUND,)


def test_choices_that_differ_on_the_wire_stay() -> None:
    assert _alarms("T8160").choices == (DeviceAlarm.SOUND, DeviceAlarm.SOUND_AND_LIGHT)


@pytest.mark.parametrize("connect", list(ConnectType))
def test_a_handler_that_sends_its_stop_for_a_start_offers_no_alarm(connect: ConnectType) -> None:
    """A flood sensor whose alarm button sends the manual stop (1872) either way."""
    assert device_alarms("T90F0", connect) is None


@pytest.mark.parametrize(
    ("code", "by_type"),
    [
        ("T8970", True),  # a siren: app category SirenSensor > Sensor
        ("t90s0", True),  # a smoke sensor; the code is read in any case
        ("T870G", True),  # a sensor whose alarm is the camera form (1202)
        ("T8160", False),  # a camera
        ("T8030", False),  # a HomeBase
        ("T8110E", False),  # a product code that is no catalogued prefix
        (None, False),
    ],
)
def test_the_frames_of_a_model_the_app_files_as_a_sensor_read_by_type(
    code: str | None, by_type: bool
) -> None:
    assert device_alarm.frames_read_by_type(code) is by_type


@pytest.mark.parametrize("bad", [(None, {}), ("1826", {}), (True, {}), (1826, [])])
def test_a_request_takes_any_command_and_refuses_a_malformed_one(
    bad: tuple[object, object],
) -> None:
    assert device_alarm._request((1826, {})) == AlarmRequest(1826, {})
    with pytest.raises(ValueError, match="not a device alarm request"):
        device_alarm._request(bad)
