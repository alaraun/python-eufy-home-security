"""Settings whose parameter holds a JSON object: a read of one member (``read.member``),
and the radar zone's distances (``read.zone``, the ``$zone`` write form)."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from eufy_home_security.devices import model_settings
from eufy_home_security.devices.model_settings import Setting, WriteContext, WritePath
from eufy_home_security.devices.radar_zones import encode_rows

CHILD = WriteContext(
    standalone=False, channel=3, device_sn="T0000CHILDSN0001", station_sn="T0000STATION0001"
)


def _member_setting(member: Any = "model", **read: Any) -> Setting:
    entry = {
        "kind": "enum",
        "values": [0, 1],
        "access": "ro",
        "section": "detection",
        "role": "setting",
        "read": {"param": 2705, "map": None, "member": member, **read},
    }
    return model_settings._build("T0000", "radar_mode", entry)


def _b64(obj: object) -> str:
    return base64.b64encode(json.dumps(obj).encode()).decode()


@pytest.mark.parametrize(
    ("raw", "value"),
    [
        ('{"block_list":[0,0,0,65535,65535],"model":1}', 1),
        ('{"model":0}', 0),
        ('{"model":"1"}', 1),
        (_b64({"model": 1}), 1),
        ("1", 1),  # a plain value reads as it is
        ("0", 0),
        ('{"block_list":[0]}', None),  # an object without the member
        ('{"model":{"x":1}}', None),  # a member that is no scalar
        ('{"model":[1]}', None),
        ('{"model":null}', None),
        ('{"model":2}', None),  # outside the values
        ("2", None),
        ("", None),
    ],
)
def test_a_member_read_takes_the_member_of_a_json_object(raw: str, value: int | None) -> None:
    assert _member_setting().decode(raw) == value


def test_a_member_read_maps_the_member_s_text() -> None:
    setting = _member_setting(map={"5": 0, "12": 1})
    assert setting.decode('{"model":12,"restore":1}') == 1
    assert setting.decode('{"model":5}') == 0
    assert setting.decode("12") == 1
    assert setting.decode('{"model":true}') is None


@pytest.mark.parametrize("member", [1, "", ["model"], True])
def test_a_member_read_names_a_member(member: object) -> None:
    with pytest.raises(TypeError, match=r"read\.member"):
        _member_setting(member)


# ── radar zone distances ────────────────────────────────────────────────────


def _zone_entry(angle: Any = None, **change: Any) -> dict[str, Any]:
    zone = {"param": 2705, "angle": angle}
    entry = {
        "kind": "enum",
        "values": [1, 2, 3, 4, 5],
        "access": "rw",
        "control": "select",
        "section": "detection",
        "role": "setting",
        "read": {"param": 2705, "map": None, "zone": {"angle": angle}},
        "write": {
            "cmd": 1350,
            "subCmd": 2705,
            "params": {"$zone": zone},
            "update": {
                "needUpdate": True,
                "cmd": 2705,
                "paramValue": {"$jsontext": {"$zone": zone}},
            },
        },
    }
    entry.update(change)
    return entry


def _zone_setting(angle: int | None = None) -> Setting:
    return model_settings._build("T0000", "radar_distance", _zone_entry(angle))


def _stored(distances: tuple[int, ...], mode: int) -> str:
    return json.dumps({"block_list": list(encode_rows(distances)), "model": mode})


@pytest.mark.parametrize(
    ("angle", "raw", "value"),
    [
        (None, _stored((2, 2, 2, 4, 2, 2, 2, 2), 1), 4),  # the Standard read: angle D's
        (1, _stored((2, 2, 2, 4, 2, 2, 2, 2), 1), 2),
        (4, _stored((2, 2, 2, 4, 2, 2, 2, 2), 1), 4),
        (8, _stored((1, 1, 1, 1, 1, 1, 1, 5), 0), 5),
        (None, "", 3),  # nothing stored: the default zone
        (2, "not json", 3),
        (2, _stored((5, 0, 5, 5, 5, 5, 5, 5), 1), None),  # in no row: no distance shown
    ],
)
def test_a_zone_read_gives_one_angle_s_distance(angle: int | None, raw: str, value: int) -> None:
    assert _zone_setting(angle).decode(raw) == value


def test_a_standard_distance_write_sets_every_angle_and_keeps_the_mode() -> None:
    setting = _zone_setting()
    stored = _stored((1, 2, 3, 4, 5, 4, 3, 2), 1)
    wire = setting.encode(2, replace_params(CHILD, {2705: stored}))
    body = {"block_list": [0, 0, 65535, 65535, 65535], "model": 1}
    assert (wire.path, wire.cmd, wire.params) == (WritePath.SUB_1350, 2705, body)
    assert list(wire.params or {}) == ["block_list", "model"]
    assert wire.updates == ((2705, json.dumps(body, separators=(",", ":"))),)


def test_an_angle_write_keeps_the_other_angles() -> None:
    setting = _zone_setting(3)
    stored = _stored((1, 2, 3, 4, 5, 4, 3, 2), 1)
    wire = setting.encode(5, replace_params(CHILD, {2705: stored}))
    assert wire.params == {"block_list": list(encode_rows((1, 2, 5, 4, 5, 4, 3, 2))), "model": 1}
    assert setting.decode(wire.updates[0][1]) == 5
    assert _zone_setting(2).decode(wire.updates[0][1]) == 2


def test_a_zone_write_without_a_stored_zone_starts_from_the_default() -> None:
    wire = _zone_setting(1).encode(5, CHILD)
    assert wire.params == {"block_list": [0, 0, 0, 65534, 65534], "model": 0}


def test_a_zone_write_reads_the_stored_zone_when_reported() -> None:
    setting = _zone_setting(1)
    assert setting.stored_params == {2705}
    assert setting.write_params == frozenset()  # not required: the default stands in


@pytest.mark.parametrize("value", [0, 6, "x"])
def test_a_zone_write_takes_a_distance_of_one_to_five(value: object) -> None:
    with pytest.raises(ValueError, match="is not one of"):
        _zone_setting().encode(value, CHILD)


@pytest.mark.parametrize(
    "change",
    [
        {"read": {"param": 2705, "map": None, "zone": {"angle": 9}}},
        {"read": {"param": 2705, "map": None, "zone": {"angle": "A"}}},
        {"read": {"param": 2705, "map": None, "zone": {}}},
        {"read": {"param": 2705, "map": None, "zone": {"angle": None, "x": 1}}},
        {"values": [0, 1, 2, 3, 4, 5]},  # a distance the zone does not write
        {"kind": "range", "values": None, "min": 1, "max": 5, "step": 1, "control": "slider"},
    ],
)
def test_a_malformed_zone_read_is_refused(change: dict[str, Any]) -> None:
    with pytest.raises((TypeError, ValueError), match="zone"):
        model_settings._build("T0000", "radar_distance", _zone_entry(**change))


def _mode_setting(**change: Any) -> Setting:
    entry: dict[str, Any] = {
        "kind": "enum",
        "values": [0, 1],
        "labels": {"0": "Standard", "1": "Advanced"},
        "access": "ro",
        "section": "detection",
        "role": "setting",
        "read": {"param": 2705, "map": None, "zone": {"mode": True}},
    }
    entry.update(change)
    return model_settings._build("T0000", "radar_mode", entry)


@pytest.mark.parametrize(
    ("raw", "value"),
    [
        (_stored((2, 2, 2, 2, 2, 2, 2, 2), 1), 1),
        (_stored((2, 2, 2, 2, 2, 2, 2, 2), 0), 0),
        ('{"model":"1"}', 1),  # quoted digits, the default rows
        ("", 0),  # nothing stored: the default zone, Standard
        ("not json", 0),
        ('{"block_list":[0,0,0,65535,65535]}', 0),  # no mode: Standard
        ('{"block_list":"x","model":1}', 0),  # unreadable rows: the default zone
        ('{"model":1.5}', 0),
        ('{"model":2}', 1),  # past the last mode: the last one, as the app's list shows it
        ('{"model":-1}', 0),
    ],
)
def test_a_zone_mode_read_gives_the_mode_the_app_shows(raw: str, value: int) -> None:
    assert _mode_setting().decode(raw) == value


@pytest.mark.parametrize(
    "change",
    [
        {"read": {"param": 2705, "map": None, "zone": {"mode": False}}},
        {"read": {"param": 2705, "map": None, "zone": {"mode": 1}}},
        {"read": {"param": 2705, "map": None, "zone": {"mode": True, "angle": None}}},
        {"values": [0, 1, 2]},  # a mode the zone does not have
        {"values": [1, 2, 3, 4, 5], "labels": {}},
    ],
)
def test_a_malformed_zone_mode_read_is_refused(change: dict[str, Any]) -> None:
    with pytest.raises((TypeError, ValueError), match="zone"):
        _mode_setting(**change)


@pytest.mark.parametrize("zone", [{"param": 2705, "angle": 0}, {"param": "x", "angle": None}, {}])
def test_a_malformed_zone_write_is_refused_on_write(zone: dict[str, Any]) -> None:
    entry = _zone_entry()
    entry["write"]["params"] = {"$zone": zone}
    with pytest.raises((TypeError, ValueError), match="zone"):
        model_settings._build("T0000", "radar_distance", entry).encode(3, CHILD)


def replace_params(ctx: WriteContext, params: dict[int, str]) -> WriteContext:
    return WriteContext(
        standalone=ctx.standalone,
        channel=ctx.channel,
        device_sn=ctx.device_sn,
        station_sn=ctx.station_sn,
        params=params,
    )
