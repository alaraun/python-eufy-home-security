"""The settings of a lock in its device-list parameters (``devices.lock_settings``)."""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import Mapping
from datetime import time

import pytest

from eufy_home_security.cloud.models import CloudDevice, CloudParam
from eufy_home_security.devices import lock_settings as module
from eufy_home_security.devices.lock_settings import (
    ListedLockSettings,
    LockSettings,
    LockVolume,
    read_lock_settings,
    reported_fields,
)

LOCK_SN = "T8520P2000000001"
T0 = 1_700_000_000.0
EVERY = {
    6500: "1",
    6501: "0",
    6502: "1",
    6503: "0",
    6504: "1",
    6505: "2",
    6600: "90",
    6601: "172d",
    6602: "0507",
    6603: "7",
    6604: "300",
    6605: "0",
    6606: "1",
}


def params(values: Mapping[int, str], at: float | None = T0) -> list[CloudParam]:
    return [CloudParam(number, value, at) for number, value in values.items()]


def lock(values: Mapping[int, str], serial: str = LOCK_SN, at: float | None = T0) -> CloudDevice:
    listed = [{"param_type": k, "param_value": v, "update_time": at} for k, v in values.items()]
    return CloudDevice.from_api({"device_sn": serial, "params": listed})


def test_every_number_gives_its_field() -> None:
    assert read_lock_settings(params(EVERY)) == LockSettings(
        auto_lock=True,
        auto_lock_schedule=False,
        one_touch_locking=True,
        wrong_try_protection=False,
        scramble_passcode=True,
        volume=LockVolume.MEDIUM,
        auto_lock_seconds=90,
        auto_lock_schedule_start=time(23, 45),
        auto_lock_schedule_end=time(5, 7),
        wrong_try_attempts=7,
        wrong_try_lockdown_seconds=300,
        notification_locked=False,
        notification_unlocked=True,
    )


@pytest.mark.parametrize("number", EVERY)
def test_a_number_gives_one_field_only(number: int) -> None:
    alone = read_lock_settings(params({number: EVERY[number]}))
    every = read_lock_settings(params(EVERY))
    (name,) = reported_fields(alone)
    assert getattr(alone, name) == getattr(every, name)


def test_each_field_has_one_number() -> None:
    names = [name for name, _ in module._PARAMS.values()]
    assert sorted(names) == sorted(f.name for f in dataclasses.fields(LockSettings) if f.compare)


@pytest.mark.parametrize(
    ("number", "raw", "value"),
    [
        (6500, "0", False),
        (6500, " 1 ", True),
        (6505, "0", LockVolume.OFF),
        (6505, "1", LockVolume.LOW),
        (6505, "3", LockVolume.HIGH),
        (6600, "0", 0),
        (6600, "65535", 65535),
        (6601, "0000", time(0, 0)),
        (6601, "173B", time(23, 59)),
        (6603, "255", 255),
    ],
)
def test_values_at_the_edge_are_read(number: int, raw: str, value: object) -> None:
    settings = read_lock_settings(params({number: raw}))
    (name,) = reported_fields(settings)
    assert getattr(settings, name) == value


@pytest.mark.parametrize(
    ("number", "raw"),
    [
        (6500, "2"),
        (6500, "-1"),
        (6500, "true"),
        (6500, ""),
        (6505, "4"),
        (6505, "-1"),
        (6600, "65536"),
        (6600, "-1"),
        (6600, "1.5"),
        (6601, "ffff"),
        (6601, "1800"),
        (6601, "173c"),
        (6601, "700"),
        (6601, "172d00"),
        (6601, "17:00"),
        (6602, "007 "),
        (6603, "256"),
        (6604, "two"),
    ],
)
def test_a_value_out_of_range_leaves_only_its_own_field_unread(number: int, raw: str) -> None:
    unread: list[int] = []
    settings = read_lock_settings(params({**EVERY, number: raw}), unreadable=unread.append)
    rest = read_lock_settings(params({k: v for k, v in EVERY.items() if k != number}))
    assert settings == rest
    assert unread == [number]


def test_no_number_is_no_reading() -> None:
    assert read_lock_settings([]) is None
    # 6506, 6607 and 6608 have no known meaning, 1919 is another form of the notifications.
    others = {1101: "61", 1919: "7", 6000: "4", 6506: "1", 6607: "1", 6608: "1"}
    assert read_lock_settings(params(others)) is None


def test_only_unreadable_numbers_are_a_reading_without_values() -> None:
    settings = read_lock_settings(params({6500: "x"}))
    assert settings == LockSettings()
    assert settings.observed_at is None
    assert reported_fields(settings) == ()
    assert reported_fields(None) == ()


def test_the_reading_dates_from_the_newest_value_read() -> None:
    listed = [
        *params({6500: "1"}, T0),
        *params({6505: "1"}, T0 + 60),
        *params({6600: "x"}, T0 + 120),  # unreadable
        *params({1101: "61"}, T0 + 180),  # no setting
        *params({6503: "1"}, None),
    ]
    settings = read_lock_settings(listed)
    assert settings is not None
    assert settings.observed_at == T0 + 60
    for undated in (0, None):
        settings = read_lock_settings(params({6500: "1"}, undated))
        assert settings is not None
        assert settings.observed_at is None


def test_the_time_takes_no_part_in_equality_and_is_no_setting() -> None:
    settings = read_lock_settings(params({6500: "0"}))
    assert settings == read_lock_settings(params({6500: "0"}, T0 + 1))
    assert reported_fields(settings) == ("auto_lock",)


def test_a_repeated_reading_is_no_change_but_takes_its_time() -> None:
    listed = ListedLockSettings()
    assert listed.reading(LOCK_SN) is None
    first = listed.take([lock({6500: "1"})])
    assert first == [(LOCK_SN, LockSettings(auto_lock=True))]
    assert listed.take([lock({6500: "1"}, at=T0 + 60)]) == []
    reading = listed.reading(LOCK_SN)
    assert reading is not None
    assert reading.observed_at == T0 + 60
    assert listed.take([lock({6500: "0"})]) == [(LOCK_SN, LockSettings(auto_lock=False))]


def test_a_list_that_names_fewer_settings_replaces_the_reading() -> None:
    listed = ListedLockSettings()
    listed.take([lock({6500: "1", 6505: "1"})])
    assert listed.take([lock({6505: "1"})]) == [(LOCK_SN, LockSettings(volume=LockVolume.LOW))]


def test_a_list_that_names_no_setting_leaves_the_last_ones() -> None:
    listed = ListedLockSettings()
    listed.take([lock({6500: "1"})])
    for entry in (lock({}), lock({6000: "4"})):
        assert listed.take([entry]) == []
        assert listed.reading(LOCK_SN) == LockSettings(auto_lock=True)


def test_a_lock_no_longer_taken_is_forgotten() -> None:
    other = "T8506P2000000002"
    listed = ListedLockSettings()
    assert len(listed.take([lock({6500: "1"}), lock({6500: "0"}, other)])) == 2
    assert listed.take([lock({6500: "0"}, other)]) == []
    assert listed.reading(LOCK_SN) is None
    assert listed.reading(other) == LockSettings(auto_lock=False)
    assert listed.take([lock({6500: "1"})]) == [(LOCK_SN, LockSettings(auto_lock=True))]


def test_an_unreadable_value_is_logged_once_by_number_only(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security")
    listed = ListedLockSettings()
    for _ in range(3):
        listed.take([lock({6500: "1", 6601: "ffff", 6604: "secret"})])
    lines = [r.getMessage() for r in caplog.records]
    assert [n for line in lines for n in ("6601", "6604") if n in line] == ["6601", "6604"]
    assert len(lines) == 2
    assert not any(text in line for line in lines for text in ("ffff", "secret", LOCK_SN))


def test_only_another_regions_copy_is_ordered_by_its_time() -> None:
    def lock(region: str, at: float | None, **values: str) -> CloudDevice:
        params = [
            {"param_type": int(k[1:]), "param_value": v, "update_time": at}
            for k, v in values.items()
        ]
        return CloudDevice.from_api(
            {"device_sn": LOCK_SN, "cloud_region": region, "params": params}
        )

    listed = ListedLockSettings()
    on, off = LockSettings(auto_lock=True), LockSettings(auto_lock=False)
    assert listed.take([lock("eu", T0, p6500="1")]) == [(LOCK_SN, on)]
    for at in (T0 - 1, None):
        assert listed.take([lock("us", at, p6500="0")]) == []
    assert listed.take([lock("eu", T0 - 1, p6500="0")]) == [(LOCK_SN, off)]  # the same region's
    assert listed.take([lock("us", T0 - 1, p6500="1")]) == [(LOCK_SN, on)]  # as new
    # A newer value that cannot be read is news too.
    assert listed.take([lock("eu", T0, p6500="x")]) == [(LOCK_SN, LockSettings())]


def test_the_newest_of_a_number_listed_twice_wins() -> None:
    newest = CloudParam(6500, "1", T0)
    for params in ([newest, CloudParam(6500, "0", T0 - 1)], [CloudParam(6500, "0", None), newest]):
        assert read_lock_settings(params) == LockSettings(auto_lock=True)
