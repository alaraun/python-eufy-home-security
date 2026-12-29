"""Parameter-dump accumulation."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from eufy_home_security.models import GuardMode
from eufy_home_security.p2p.params import OwnBlocks, ParamDump, standalone_aliases
from eufy_home_security.testing import SYNTHETIC


def _param(dev: int, pid: int, value: str) -> dict[str, object]:
    return {"dev_type": dev, "param_type": pid, "param_value": value}


def test_ingest_groups_by_dev_type_and_keeps_meta() -> None:
    dump = ParamDump()
    merged = dump.ingest(
        {
            "main_sw_version": "3.8.6.0",
            "sec_sw_version": "1.4.0.8",
            "params": [
                _param(255, 1224, "0"),
                _param(255, 1176, "192.0.2.10"),
                _param(0, 1101, "93"),
                _param(1, 1101, "98"),  # a second device's battery, not collapsed
                {"param_type": None},  # skipped
            ],
        }
    )
    assert merged == 4
    assert dump.station[1224] == "0"
    assert dump.devices[0][1101] == "93"  # a second device's battery, not collapsed
    assert dump.devices[1][1101] == "98"
    assert dump.meta["main_sw_version"] == "3.8.6.0"


def test_ingest_aliases_and_standalone_aliases() -> None:
    dump = ParamDump()
    merged = dump.ingest(
        {
            "params": [
                _param(48, 1224, "1"),
                _param(48, 1101, "99"),
                _param(1, 1101, "98"),
            ]
        },
        aliases={48: (255, 0)},
    )
    assert merged == 3
    assert dump.devices[255] == {1224: "1", 1101: "99"}
    assert dump.devices[0] == {1224: "1", 1101: "99"}
    assert dump.devices[1] == {1101: "98"}
    assert 48 not in dump.devices
    assert dump.guard_mode == GuardMode.HOME
    assert standalone_aliases(48, 0) == {48: (255, 0)}


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _bypass(channel: int, pid: int, value: str) -> dict[str, object]:
    return {
        "channel": channel,
        "device_sn": SYNTHETIC.camera_sn,
        "param_type": pid,
        "param_value": _b64(value),
    }


def test_ingest_files_bypass_entries_under_their_channel_decoded() -> None:
    """``db_bypass_str`` adds a paired device's own params, base64-decoded once."""
    quality = _b64(json.dumps({"mode_0": {"quality": 2}, "mode_1": {"quality": 0}, "cur_mode": 0}))
    dump = ParamDump()
    merged = dump.ingest(
        {
            "params": [_param(255, 1224, "1"), _param(2, 1705, "3")],
            "db_bypass_str": [
                _bypass(2, 2730, quality),
                _bypass(2, 6243, "0"),
                {"channel": 2, "param_type": 6015, "param_value": "not base64!"},
                {"channel": None, "param_type": 6248, "param_value": _b64("0")},
                "junk",
            ],
        }
    )
    assert merged == 4
    assert dump.devices[2] == {1705: "3", 2730: quality, 6243: "0"}
    assert dump.station == {1224: "1"}


def test_bypass_entry_keeps_the_params_value_of_the_same_id() -> None:
    dump = ParamDump()
    dump.ingest(
        {"params": [_param(2, 1019, "1")], "db_bypass_str": [_bypass(2, 1019, "0")]},
        aliases={2: (2, 7)},
    )
    assert dump.devices[2] == {1019: "1"}
    assert dump.devices[7] == {1019: "1"}
    later = ParamDump()
    later.ingest({"params": [_param(2, 1019, "1")]})
    later.ingest({"db_bypass_str": [_bypass(2, 1019, "0")]})
    assert later.devices[2] == {1019: "0"}


def test_ingest_keeps_the_objects_and_the_keys_it_does_not_read() -> None:
    first = {"params": [_param(255, 1224, "1")], "main_sw_version": "3.8.7.4", "new_key": {"a": 1}}
    second = {"params": [], "new_key": {"a": 2}, "db_bypass_str": []}
    dump = ParamDump()
    dump.ingest(first)
    dump.ingest(second)
    assert dump.received == [first, second]
    assert dump.unread == {"new_key": {"a": 2}}


def test_guard_mode_property() -> None:
    dump = ParamDump()
    dump.ingest({"params": [_param(255, 1224, "1")]})
    assert dump.guard_mode is GuardMode.HOME
    # an unknown code degrades to the raw int
    other = ParamDump()
    other.ingest({"params": [_param(255, 1224, "99")]})
    assert other.guard_mode == 99
    # no guard-mode param anywhere
    empty = ParamDump()
    empty.ingest({"params": [_param(0, 1101, "50")]})
    assert empty.guard_mode is None
    # 1224 on a sub-device is found as a fallback
    fallback = ParamDump()
    fallback.ingest({"params": [_param(0, 1224, "63")]})
    assert fallback.guard_mode is GuardMode.DISARMED


def test_active_mode_is_param_1151() -> None:
    dump = ParamDump()
    dump.ingest({"params": [_param(255, 1224, "2"), _param(255, 1151, "0")]})
    assert (dump.guard_mode, dump.active_mode) == (GuardMode.SCHEDULE, GuardMode.AWAY)
    assert ParamDump().active_mode is None


def test_flatten() -> None:
    dump = ParamDump()
    dump.ingest({"params": [_param(255, 1224, "1"), _param(0, 1101, "12")]})
    assert dump.flatten() == {(255, 1224): "1", (0, 1101): "12"}


def test_malformed_params_are_skipped_not_raised() -> None:
    for params in ("abc", {"param_type": 1224}, [None], 7):
        assert ParamDump().ingest({"params": params}) == 0
    dump = ParamDump()
    merged = dump.ingest(
        {
            "params": [
                {"dev_type": 255, "param_type": float("inf"), "param_value": "1"},
                {"dev_type": 1.9, "param_type": 1101, "param_value": "1"},
                {"dev_type": True, "param_type": 1101, "param_value": "1"},
                {"dev_type": "0", "param_type": "1101", "param_value": 55},  # decimal strs ok
                {"dev_type": 0, "param_type": 1102, "param_value": {"x": 1}},  # not a scalar
            ]
        }
    )
    assert merged == 1
    assert dump.devices == {0: {1101: "55"}}


def test_guard_mode_rejects_non_integer_codes() -> None:
    for raw in ("1.9", "Infinity", " 1", "", "0x3f"):
        dump = ParamDump()
        dump.devices[255] = {1224: raw}
        assert dump.guard_mode is None, raw


_JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=8),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=12), children, max_size=4)
    ),
    max_leaves=30,
)
_PARAM = st.fixed_dictionaries(
    {},
    optional={"dev_type": _JSON, "param_type": _JSON, "param_value": _JSON},
)


@given(params=st.one_of(_JSON, st.lists(st.one_of(_PARAM, _JSON), max_size=6)))
@settings(max_examples=200)
def test_any_json_ingests_and_reads_without_raising(params: Any) -> None:
    dump = ParamDump()
    dump.ingest({"params": params, "main_sw_version": params})
    _ = dump.guard_mode
    dump.flatten()
    assert all(isinstance(v, str) for p in dump.devices.values() for v in p.values())


def _own(*labels: tuple[int, int, str], own: OwnBlocks | None = None) -> ParamDump:
    """The dump of a device that is its own station (cloud type 46, channel 0)."""
    dump = ParamDump()
    dump.ingest(
        {"params": [_param(*entry) for entry in labels]},
        own=own or OwnBlocks((255, 0), known=(46,)),
    )
    return dump


@pytest.mark.parametrize("label", [0, 6, 46, 48, 1000])
def test_an_own_stations_lone_block_is_its_own_whatever_the_label(label: int) -> None:
    dump = _own((label, 1101, "77"), (label, 1224, "0"))
    assert dump.devices == {255: {1101: "77", 1224: "0"}, 0: {1101: "77", 1224: "0"}}
    assert dump.reported == {255, 0}
    assert dump.relabelled == {label} - {46}


def test_an_own_stations_blocks_without_255_are_one_device() -> None:
    dump = _own((0, 1101, "77"), (1000, 1142, "-50"))
    assert dump.devices == {ch: {1101: "77", 1142: "-50"} for ch in (255, 0)}
    assert dump.reported == {255, 0}
    assert dump.relabelled == {0, 1000}


@pytest.mark.parametrize("labels", [(0, 1000), (1000, 0), (46, 0), (0, 46)])
def test_the_last_entry_wins_between_labels_other_than_255(labels: tuple[int, int]) -> None:
    first, last = labels
    dump = _own((first, 1101, "1"), (last, 1101, "2"))
    assert dump.devices == {255: {1101: "2"}, 0: {1101: "2"}}


@pytest.mark.parametrize("split", [False, True])
@pytest.mark.parametrize("station_first", [False, True])
def test_a_255_value_wins_for_the_station_and_another_label_for_the_device(
    split: bool, station_first: bool
) -> None:
    entries = [(1000, 1101, "device"), (255, 1101, "station"), (255, 1224, "1"), (0, 1142, "-50")]
    if station_first:
        entries.reverse()
    own = OwnBlocks((255, 0))
    dump = ParamDump()
    for part in [[e] for e in entries] if split else [entries]:
        dump.ingest({"params": [_param(*e) for e in part]}, own=own)
    assert dump.devices == {
        255: {1101: "station", 1224: "1", 1142: "-50"},
        0: {1101: "device", 1224: "1", 1142: "-50"},
    }


@pytest.mark.parametrize("stranger_first", [False, True])
@pytest.mark.parametrize("name", [46, 255, 1000])
def test_an_unlisted_channel_beside_the_devices_name_keeps_its_block(
    name: int, stranger_first: bool
) -> None:
    """It may be a device the cloud list does not name yet: none of its values is taken for
    the station's, an id only it sends included."""
    entries = [(name, 1101, "own"), (3, 1101, "other"), (3, 1142, "-50")]
    if stranger_first:
        entries.reverse()
    dump = _own(*entries, own=OwnBlocks((255, 0), known=(46,)))
    assert dump.devices == {
        255: {1101: "own"},
        0: {1101: "own"},
        3: {1101: "other", 1142: "-50"},
    }
    assert 3 in dump.reported
    assert dump.relabelled == {name} - {46, 255}


@pytest.mark.parametrize("name", [46, 255])
@pytest.mark.parametrize("label", [0, 46, 1000])
def test_a_label_that_is_no_unlisted_channel_is_the_devices_beside_its_name(
    name: int, label: int
) -> None:
    """Its own channel's number, its cloud type, and one no channel can have."""
    dump = _own((name, 1101, "90"), (label, 1142, "-50"))
    assert dump.devices == {255: {1101: "90", 1142: "-50"}, 0: {1101: "90", 1142: "-50"}}


def test_channel_0_is_an_unlisted_one_where_the_devices_own_is_another() -> None:
    dump = _own(
        (46, 1101, "90"), (2, 1142, "-50"), (0, 1101, "12"), own=OwnBlocks((255, 2), known=(46,))
    )
    own = {1101: "90", 1142: "-50"}
    assert dump.devices == {255: own, 2: own, 0: {1101: "12"}}


def test_a_paired_device_on_the_cloud_types_number_does_not_name_the_station() -> None:
    dump = _own(
        (46, 1101, "64"), (3, 1101, "90"), own=OwnBlocks((255, 0), known=(46,), paired={46})
    )
    assert dump.devices == {46: {1101: "64"}, 255: {1101: "90"}, 0: {1101: "90"}}


@pytest.mark.parametrize("label", [6, 255])
def test_an_unlisted_channels_bypass_entry_keeps_its_block(label: int) -> None:
    """Also beside a label that does not name the device: the entry names a channel."""
    dump = ParamDump()
    entry = {"channel": 3, "param_type": 2730, "param_value": base64.b64encode(b"2").decode()}
    dump.ingest(
        {"params": [_param(label, 1224, "1")], "db_bypass_str": [entry]}, own=OwnBlocks((255, 0))
    )
    assert dump.devices == {255: {1224: "1"}, 0: {1224: "1"}, 3: {2730: "2"}}


def test_a_later_dump_keeps_the_255_value_until_the_labels_are_forgotten() -> None:
    own = OwnBlocks((255, 0))
    _own((255, 1101, "station"), own=own)
    assert _own((0, 1101, "device"), own=own).devices == {0: {1101: "device"}}
    own.forget()
    assert _own((0, 1101, "device"), own=own).devices == {
        255: {1101: "device"},
        0: {1101: "device"},
    }
    own.forget()
    assert _own((255, 1101, "9"), own=own).devices == {255: {1101: "9"}, 0: {1101: "9"}}


def test_only_a_255_label_leaves_the_own_channel_unreported() -> None:
    dump = _own((255, 1224, "1"))
    assert dump.devices == {255: {1224: "1"}, 0: {1224: "1"}}
    assert dump.reported == {255}
    assert dump.relabelled == set()


def test_a_paired_devices_block_is_never_the_stations() -> None:
    lone = _own((3, 1101, "88"), own=OwnBlocks((255, 0), paired={3}))
    assert lone.devices == {3: {1101: "88"}}
    assert (lone.reported, lone.relabelled) == ({3}, set())
    # a paired device on the station's own channel: that block is the paired device's
    shared = _own((0, 1101, "88"), (6, 1224, "1"), own=OwnBlocks((255, 0), known=(6,), paired={0}))
    assert shared.devices == {0: {1101: "88"}, 255: {1224: "1"}}
    assert shared.reported == {0, 255}
    alone = _own((6, 1224, "1"), own=OwnBlocks((255, 0), known=(6,), paired={0}))
    assert (alone.devices, alone.reported) == ({255: {1224: "1"}}, {255})


def test_an_own_stations_bypass_entries_are_filed_as_its_params() -> None:
    dump = ParamDump()
    entry = {"param_type": 2730, "param_value": base64.b64encode(b"2").decode()}
    dump.ingest(
        {
            "params": [_param(1000, 2730, "1")],
            "db_bypass_str": [
                {**entry, "channel": 0},
                {**entry, "channel": 0, "param_type": 2731},
                {**entry, "channel": 3},
            ],
        },
        own=OwnBlocks((255, 0), paired={3}),
    )
    assert dump.devices == {
        255: {2730: "1", 2731: "2"},
        0: {2730: "1", 2731: "2"},
        3: {2730: "2"},
    }


def test_without_an_own_station_every_label_is_its_own_block() -> None:
    dump = ParamDump()
    dump.ingest({"params": [_param(1000, 1101, "3"), _param(0, 1101, "4")]})
    assert dump.devices == {1000: {1101: "3"}, 0: {1101: "4"}}
    assert dump.reported == {1000, 0}
    assert dump.relabelled == set()
