"""A parameter that holds two settings in one number (``devices/split_params.py``): each
setting reads its own part (``read.split``) and a write (``$split``) keeps the other one."""

from __future__ import annotations

from typing import Any

import pytest

from eufy_home_security.devices import model_settings
from eufy_home_security.devices.model_settings import Setting, WriteContext, WritePath, settings_of
from eufy_home_security.devices.recipes import ConnectType
from eufy_home_security.devices.split_params import SplitPart, split_part

PARAM = 1705
SPLIT = {"by": 5, "part": "low", "sizes": [4, 2]}
QUALITY = "live_streaming_resolution"
ENCODING = "video_quality_encode_format"
DISPLAYS = "video_quality_streaming_smart_displays"
VALID = ("0", "1", "2", "3", "5", "6", "7", "8")
#: Texts that hold no pair of parts: the gap, past the end, no whole number.
OTHER = ("4", "9", "10", "-1", "06", "1.0", " 1", "x", "", "1000000000000000000000")
CHILD = WriteContext(
    standalone=False, channel=3, device_sn="T0000CHILDSN0001", station_sn="T0000STATION0001"
)


def test_each_part_is_read_from_the_number() -> None:
    low, high = SplitPart(5, (4, 2), "low"), SplitPart(5, (4, 2), "high")
    assert [low.own(raw) for raw in VALID] == [0, 1, 2, 3, 0, 1, 2, 3]
    assert [high.own(raw) for raw in VALID] == [0, 0, 0, 0, 1, 1, 1, 1]
    assert [part.own(raw) for part in (low, high) for raw in OTHER] == [None] * 2 * len(OTHER)


def test_a_merge_keeps_the_other_part() -> None:
    low, high = SplitPart(5, (4, 2), "low"), SplitPart(5, (4, 2), "high")
    assert [low.merge(raw, 2) for raw in VALID] == [2, 2, 2, 2, 7, 7, 7, 7]
    assert [high.merge(raw, 1) for raw in VALID] == [5, 6, 7, 8, 5, 6, 7, 8]
    assert [high.merge(raw, 0) for raw in VALID] == [0, 1, 2, 3, 0, 1, 2, 3]
    assert (low.merge(None, 3), high.merge(None, 1)) == (3, 5)  # not reported: 0


@pytest.mark.parametrize("raw", OTHER)
def test_a_merge_into_a_number_without_the_parts_is_refused(raw: str) -> None:
    with pytest.raises(ValueError, match="does not hold"):
        SplitPart(5, (4, 2), "low").merge(raw, 1)


@pytest.mark.parametrize(("part", "value"), [("low", 4), ("low", -1), ("high", 2)])
def test_a_merge_of_a_part_out_of_range_is_refused(part: str, value: int) -> None:
    with pytest.raises(ValueError, match="part"):
        SplitPart(5, (4, 2), part).merge("0", value)


@pytest.mark.parametrize(
    "change",
    [
        {"by": 0},
        {"by": True},
        {"by": "5"},
        {"by": 3},  # the low part would reach into the high one
        {"part": "middle"},
        {"part": None},
        {"sizes": [4]},
        {"sizes": [4, 0]},
        {"sizes": [4, True]},
        {"sizes": 4},
        {"extra": 1},
    ],
)
def test_a_malformed_split_is_refused(change: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="split"):
        split_part({**SPLIT, **change})
    assert split_part(SPLIT) == SplitPart(5, (4, 2), "low")


# ── a settings entry ────────────────────────────────────────────────────────


def _entry(**change: Any) -> dict[str, Any]:
    form = {"$split": {"param": PARAM, **SPLIT, "map": {"0": 0, "8": 1, "9": 2, "10": 3}}}
    return {
        "kind": "enum",
        "values": [0, 8, 9, 10],
        "access": "rw",
        "control": "select",
        "section": "recording",
        "role": "setting",
        "read": {"param": PARAM, "map": {"0": 0, "1": 8, "2": 9, "3": 10}, "split": SPLIT},
        "write": {
            "cmd": PARAM,
            "params": {"quality": form},
            "update": {"needUpdate": True, "cmd": PARAM, "paramValue": {"$jsontext": form}},
        },
        **change,
    }


def _build(entry: dict[str, Any]) -> Setting:
    return model_settings._build("T0000", QUALITY, entry)


def test_a_split_setting_encodes_its_part_into_the_given_value() -> None:
    setting = _build(_entry())
    assert setting.stored_params == {PARAM}
    wire = setting.encode(9, WriteContext(**{**_fields(CHILD), "params": {PARAM: "8"}}))
    assert (wire.path, wire.cmd, wire.value) == (WritePath.ECB, PARAM, 7)
    assert wire.updates == ((PARAM, "7"),)
    assert setting.encode(9, CHILD).value == 2  # not reported
    with pytest.raises(ValueError, match="does not hold"):
        setting.encode(9, WriteContext(**{**_fields(CHILD), "params": {PARAM: "4"}}))


def _fields(ctx: WriteContext) -> dict[str, Any]:
    return {n: getattr(ctx, n) for n in ("standalone", "channel", "device_sn", "station_sn")}


@pytest.mark.parametrize(
    "change",
    [
        {"read": {"param": PARAM, "map": {"0": 0}, "split": {"by": 5}}},
        {"read": {"param": PARAM, "map": None, "split": SPLIT}},
        # one half of the rule without the other
        {"read": {"param": PARAM, "map": {"0": 0}}},
        {"write": {"cmd": PARAM, "params": {"quality": "$v"}}},
        {"read": {"param": 1706, "map": {"0": 0}, "split": SPLIT}},
        {"read": {"param": PARAM, "map": {"0": 0}, "split": {**SPLIT, "part": "high"}}},
    ],
)
def test_a_half_split_entry_is_refused(change: dict[str, Any]) -> None:
    with pytest.raises((TypeError, ValueError), match="split"):
        _build(_entry(**change))


def test_a_read_only_split_setting_needs_no_write() -> None:
    entry = _entry(access="ro")
    del entry["write"], entry["control"]
    assert _build(entry).decode("7") == 9


# ── the bundled products ────────────────────────────────────────────────────

QUALITIES = {"0": 0, "1": 8, "2": 9, "3": 10, "5": 0, "6": 8, "7": 9, "8": 10}
HIGH = {raw: 0 if int(raw) >= 5 else 1 for raw in VALID}  # 0 High / Smartphone first
SPLIT_PRODUCTS = {
    "T8203": (QUALITY, ENCODING),
    "T8210": (QUALITY, ENCODING, DISPLAYS),
    "T8210C": (QUALITY, DISPLAYS),
    "T8213": (QUALITY, ENCODING, DISPLAYS),
    "T8220": (QUALITY,),
    "T8221": (QUALITY,),
    "T8222": (QUALITY,),
}
KINDS = (None, *ConnectType)


def _bundled(code: str, connect: Any, standalone: bool) -> dict[str, Setting]:
    return {
        k: s
        for k, s in settings_of(code, standalone=standalone, connect=connect).items()
        if s.read_param == PARAM
    }


@pytest.mark.parametrize("code", SPLIT_PRODUCTS)
def test_every_stored_value_of_a_split_product_is_read_and_kept(code: str) -> None:
    """In every context: 0-3 and 5-8 read as a value of each setting, the others as
    unknown, and a write of each choice changes its own part only."""
    contexts = [(kind, False) for kind in KINDS] + [(None, True)]
    for connect, standalone in contexts:
        settings = _bundled(code, connect, standalone)
        assert tuple(sorted(settings)) == tuple(sorted(SPLIT_PRODUCTS[code]))
        for key, setting in settings.items():
            reads = QUALITIES if key == QUALITY else HIGH
            assert {raw: setting.decode(raw) for raw in VALID} == reads
            assert [setting.decode(raw) for raw in ("4", "9", "10")] == [None] * 3
            assert setting.decode("") == 0
            for raw in VALID:
                ctx = WriteContext(**{**_fields(CHILD), "params": {PARAM: raw}})
                low, high = int(raw) % 5, int(raw) // 5 * 5
                for value in setting.values:
                    wanted = (
                        [0, 8, 9, 10].index(value) + high  # type: ignore[arg-type]
                        if key == QUALITY
                        else low + (5 if value == 0 else 0)
                    )
                    assert setting.encode(value, ctx).value == wanted, (key, raw, value)
