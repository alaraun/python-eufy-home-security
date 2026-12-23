"""Whether a device-list record says a device is online (``devices.online``)."""

from __future__ import annotations

from collections.abc import Mapping
from types import SimpleNamespace
from typing import Any

import pytest

from eufy_home_security.cloud.models import CloudDevice
from eufy_home_security.devices import online
from eufy_home_security.devices.online import ListedOnline, hub_connect_type, listed_online

LOCK_SN = "T8502P2000000001"
HUB_SN = "T8030P2000000001"
ONLINE, OFFLINE = ListedOnline(online=True), ListedOnline(online=False)


def record(serial: str, params: Mapping[int, str], parent: str | None = None) -> CloudDevice:
    """A device-list record listing ``params``, undated as the cloud's own status is."""
    entry: dict[str, Any] = {"device_sn": serial, "device_type": 0, "device_new_pn": serial[:5]}
    listed = [{"param_type": k, "param_value": v, "update_time": 0} for k, v in params.items()]
    return CloudDevice.from_api(entry | {"parent_sn": parent, "params": listed})


@pytest.mark.parametrize("parent", [LOCK_SN, None])
@pytest.mark.parametrize(
    ("params", "expected"),
    [
        ({1140: "1"}, ONLINE),
        ({1140: "true"}, ONLINE),
        ({1140: "TRUE"}, ONLINE),
        ({1140: "True"}, OFFLINE),  # a spelling the app does not read as true
        ({1140: "0"}, OFFLINE),
        ({1140: "false"}, OFFLINE),
        ({1140: "2"}, OFFLINE),
        ({1140: "1", 1131: "0"}, ONLINE),  # its own station: 1140 alone decides
        ({1140: "0", 1131: "1"}, OFFLINE),
        ({1140: "0", 1131: "3"}, ListedOnline(online=False, code=3)),
        ({1140: ""}, None),
        ({1140: " "}, None),
        ({1131: "1"}, None),
        ({}, None),
        ({1140: "0", 6271: "1"}, None),  # outdoor mode
        ({1140: "0", 6271: "0"}, OFFLINE),
    ],
)
def test_a_device_that_is_its_own_station_reads_its_station_flag(
    params: dict[int, str], expected: ListedOnline | None, parent: str | None
) -> None:
    device = record(LOCK_SN, params, parent)
    assert listed_online(device, {LOCK_SN: device}) == expected


@pytest.mark.parametrize(
    ("own", "hub", "expected"),
    [
        ("1", "1", ONLINE),
        ("true", "TRUE", ONLINE),
        ("0", "1", OFFLINE),
        ("1", "0", OFFLINE),
        ("2", "1", ListedOnline(online=False, code=2)),
        ("5", "0", ListedOnline(online=False, code=5)),
        ("x", "1", OFFLINE),
        (None, "1", None),
        ("", "1", None),
        ("0", None, None),
        ("1", "", None),
    ],
)
def test_a_paired_device_needs_its_own_flag_and_its_stations(
    own: str | None, hub: str | None, expected: ListedOnline | None
) -> None:
    device = record(LOCK_SN, {} if own is None else {1131: own}, HUB_SN)
    station = record(HUB_SN, {} if hub is None else {1140: hub})
    assert listed_online(device, {LOCK_SN: device, HUB_SN: station}) == expected


def test_a_paired_device_whose_station_is_not_listed_reads_unknown() -> None:
    device = record(LOCK_SN, {1131: "1", 1140: "1"}, HUB_SN)
    assert listed_online(device, {LOCK_SN: device}) is None


@pytest.mark.parametrize(
    ("connect", "expected"),
    [(0, OFFLINE), (1, ONLINE), (None, None)],
)
def test_a_connect_type_other_than_0_leaves_the_station_out(
    monkeypatch: pytest.MonkeyPatch, connect: int | None, expected: ListedOnline | None
) -> None:
    monkeypatch.setattr(online, "hub_connect_type", lambda _device: connect)
    device = record(LOCK_SN, {1131: "1"}, HUB_SN)
    station = record(HUB_SN, {1140: "0"})
    assert listed_online(device, {HUB_SN: station}) == expected


def test_a_model_without_a_connect_type_is_reached_through_its_station() -> None:
    assert hub_connect_type(record(LOCK_SN, {}, HUB_SN)) == 0


def test_a_connect_type_no_parameter_reports_cannot_be_read() -> None:
    assert hub_connect_type(record("T90E0P2000000001", {}, HUB_SN)) is None


@pytest.mark.parametrize(
    ("params", "expected"), [({7: "0"}, 0), ({7: "2"}, 2), ({7: "x"}, None), ({}, None)]
)
def test_a_connect_type_a_parameter_reports_is_read_from_the_record(
    monkeypatch: pytest.MonkeyPatch, params: dict[int, str], expected: int | None
) -> None:
    model = {online.CONNECT_TYPE_SETTING: SimpleNamespace(read_param=7)}
    monkeypatch.setattr(online, "settings_of", lambda *_args: model)
    assert hub_connect_type(record(LOCK_SN, params, HUB_SN)) == expected
