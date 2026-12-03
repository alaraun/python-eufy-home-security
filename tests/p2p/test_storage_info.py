from __future__ import annotations

import dataclasses
import json
import struct
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from eufy_home_security.exceptions import ProtocolError
from eufy_home_security.p2p.messages import device_msg
from eufy_home_security.p2p.storage_info import (
    CMD_HUB_STORAGE,
    CMD_SD_INFO,
    CMD_STORAGE,
    MIB,
    SD_STATUS_DEFAULT_GROUP,
    SD_STATUS_GROUPS,
    STORAGE_GET_DISK_INFO,
    STORAGE_QUERY_INFO,
    DiskInfo,
    EmmcInfo,
    MediumState,
    StorageInfo,
    StorageMedium,
    StorageQuery,
    compare_versions,
    disk_list_query_payload,
    disk_list_record,
    hub_storage_query_payload,
    parse_disk_list,
    parse_hub_storage,
    parse_sd_card_info,
    parse_storage_info,
    result_code,
    sd_status_group,
    storage_query,
    storage_query_payload,
    storage_record,
)
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import (
    synthetic_disk_list_body,
    synthetic_hub_storage,
    synthetic_storage_body,
)


def test_query_payloads_are_the_apps() -> None:
    """The handlers' params: 1307 v2 ``{cmd: 11001, version: 0, mChannel: 255}``,
    55000 v9 ``{account_id, type: 1, value: 0}``."""
    assert storage_query_payload() == {"cmd": 11001, "version": 0, "mChannel": 255}
    assert (CMD_STORAGE, STORAGE_QUERY_INFO, CMD_HUB_STORAGE) == (1307, 11001, 55000)
    assert hub_storage_query_payload("u1") == {"account_id": "u1", "type": 1, "value": 0}


@pytest.mark.parametrize(
    ("serial", "firmware", "standalone", "query"),
    [
        ("T8030P2000054321", "3.8.7.4", False, StorageQuery.DISK_INFO),
        ("T8025P2000054321", None, False, StorageQuery.DISK_INFO),
        ("T9000P2000054321", None, False, StorageQuery.DISK_INFO),
        ("T8N00P2000054321", None, False, StorageQuery.DISK_INFO),
        ("T8010P2000054321", "3.4.2.6h", False, StorageQuery.HUB_STORAGE),
        ("T8010P2000054321", "3.3.7.7", False, StorageQuery.HUB_STORAGE),
        ("T8010P2000054321", "3.3.7.6", False, StorageQuery.SD_INFO),
        ("T8010P2000054321", None, False, StorageQuery.SD_INFO),
        ("T8001P2000054321", None, False, StorageQuery.SD_INFO),
        ("T8002P2000054321", None, False, StorageQuery.SD_INFO),
        ("T8020P2000054321", None, False, StorageQuery.SD_INFO),
        ("T8023P2000054321", None, False, StorageQuery.SD_INFO),
        ("T8024P2000054321", None, True, StorageQuery.NONE),
        ("T8170P2000054321", None, True, StorageQuery.SD_INFO),
        ("T7000P2000054321", None, False, StorageQuery.DISK_INFO),
        ("T8040P2000054321", None, False, StorageQuery.DISK_LIST),
    ],
)
def test_the_storage_query_is_the_one_the_apps_handler_builds(
    serial: str, firmware: str | None, standalone: bool, query: StorageQuery
) -> None:
    assert storage_query(serial, firmware, standalone=standalone) is query


def test_the_disk_list_query_is_the_apps() -> None:
    """The v7 handler's params with no disk named: ``{cmd: 11020, version: 0, body: {}}``;
    the request's ``transaction`` follows as the last member (``device_msg``)."""
    assert STORAGE_GET_DISK_INFO == 11020
    assert disk_list_query_payload() == {"cmd": 11020, "version": 0, "body": {}}
    assert list(disk_list_query_payload()) == ["cmd", "version", "body"]


def test_the_disk_list_query_goes_on_the_wire_in_the_apps_form() -> None:
    """The command object the app's request client builds from the handler's params:
    the station channel, the params as the payload, the request id as their last
    member (a vector built independently from the app's handler)."""
    wire = device_msg(
        "ACC", CMD_STORAGE, disk_list_query_payload(), channel=255, transaction="1700000000000"
    )
    assert wire == (
        b'{"account_id":"ACC","cmd":1307,"mChannel":255,"mValue3":0,'
        b'"payload":{"cmd":11020,"version":0,"body":{},"transaction":"1700000000000"}}'
    )


@pytest.mark.parametrize("as_text", [False, True], ids=["object", "json-text"])
def test_a_disk_list_record_is_recognised_with_its_code_and_body(as_text: bool) -> None:
    body = synthetic_disk_list_body()
    payload: Any = {"cmd": 11020, "code": 0, "body": json.dumps(body) if as_text else body}
    record = disk_list_record({"cmd": 1307, "payload": json.dumps(payload) if as_text else payload})
    assert record is not None
    assert (record.code, record.body) == (0, body)


@pytest.mark.parametrize(
    "obj",
    [
        {"cmd": 1307, "payload": {"cmd": 11001, "body": {}}},
        {"cmd": 1306, "payload": {"cmd": 11020, "body": {}}},
        {"cmd": 1307, "payload": "not json"},
        {"cmd": 1307, "payload": [1]},
    ],
    ids=["disk-info-record", "other-command", "bad-text", "not-an-object"],
)
def test_other_frames_are_no_disk_list_record(obj: dict[str, Any]) -> None:
    assert disk_list_record(obj) is None


def test_a_disk_list_record_is_no_disk_info_record() -> None:
    assert storage_record({"cmd": 1307, "payload": {"cmd": 11020, "body": {}}}) is None


@pytest.mark.parametrize(
    ("payload", "code", "body"),
    [
        ({"cmd": 11020, "code": 5}, 5, None),
        ({"cmd": 11020, "mIntRet": -3, "body": "{}"}, -3, {}),
        ({"cmd": 11020, "body": "not json"}, 0, None),
    ],
    ids=["code-no-body", "mintret-text-body", "bad-body-text"],
)
def test_a_disk_list_records_code_and_body_are_read_as_they_come(
    payload: dict[str, Any], code: int, body: dict[str, Any] | None
) -> None:
    record = disk_list_record({"cmd": 1307, "payload": payload})
    assert record is not None
    assert (record.code, record.body) == (code, body)


def test_a_disk_list_gives_the_emmc_and_the_disk_in_mib() -> None:
    """Sizes come in bytes and become MiB (floor); the ``EMMC`` entry is the eMMC, the
    first other entry the disk."""
    info = parse_disk_list(synthetic_disk_list_body())
    emmc, disk = info.emmc, info.disk
    assert emmc is not None
    assert disk is not None
    assert (emmc.path, emmc.size_mib, emmc.nominal_size_mib, emmc.used_mib) == (
        "/dev/mmcblk0",
        16000,
        16384,
        3000,
    )
    assert (emmc.system_mib, emmc.recordings_used_mib, emmc.free_mib) == (5000, 100, 13000)
    assert (disk.path, disk.model, disk.size_mib, disk.nominal_size_mib) == (
        "/dev/sda",
        "ExampleSSD256GB",
        238418,
        256000,
    )
    assert (disk.used_mib, disk.system_mib, disk.recordings_used_mib, disk.temperature_c) == (
        14500,
        13000,
        1500,
        38,
    )
    assert (disk.serial, disk.label) == (SYNTHETIC.disk_serial, SYNTHETIC.disk_label)
    assert disk.used_gib == 14.16


def test_a_disk_list_leaves_what_it_does_not_carry_unknown() -> None:
    """The fields the 11020 reply has no counterpart for stay None (``docs/protocol/
    commands.md`` § Storage)."""
    info = parse_disk_list(synthetic_disk_list_body())
    assert info.external is None
    assert (info.storage_days, info.storage_events, info.continuous_video_hours) == (None,) * 3
    assert (info.format_transaction, info.format_error, info.body_version) == (None,) * 3
    for medium in (info.disk, info.emmc):
        assert medium is not None
        assert (medium.disk_type, medium.health, medium.work_status, medium.parted_status) == (
            (None,) * 4
        )
        assert (medium.wear_percent, medium.station_used_percent, medium.status_group) == (
            (None,) * 3
        )
        assert (medium.recordings_capacity_mib, medium.filesystem_used_mib) == (None, None)
        assert (medium.data_partition_mib, medium.swap_mib) == (None, None)


def test_the_nominal_size_reads_alike_on_the_record_and_the_disk_list() -> None:
    """``nominal_size_mib`` is the label size in GB x 1024 on both forms: a 500 GB disk is
    512000 in the record's ``disk_size``, and its disk-list ``capacity_1000`` of 500e9
    bytes reads the same."""
    record = parse_storage_info({"hdd_info": {"disk_path": "/dev/sda", "disk_size": 512000}})
    listed = parse_disk_list(
        {"disks": [{"type": "SSD", "dev_path": "/dev/sda", "capacity_1000": 500 * 10**9}]}
    )
    assert record.disk is not None
    assert listed.disk is not None
    assert record.disk.nominal_size_mib == listed.disk.nominal_size_mib == 512000


def test_the_nominal_size_of_a_byte_exact_label_is_bytes_x_1024_over_10_to_9() -> None:
    """``capacity_1000`` that is not a whole GB: x 1024, then / 10**9, rounded down."""
    disk = parse_disk_list({"disks": [{"type": "SSD", "capacity_1000": 500107862016}]}).disk
    assert disk is not None
    assert disk.nominal_size_mib == 500107862016 * 1024 // 10**9 == 512110


def test_a_4_tb_disk_keeps_its_size() -> None:
    """A disk of several TB, in the shape of the app's own sample: sizes in bytes."""
    entry = {
        "dev_path": "/dev/sdb",
        "model": "ST4000",
        "type": "HDD_CMR",
        "capacity_1024": 4000787030016,
        "capacity_1000": 4000000000000,
        "used_size": 2000393515008,
        "video_data_size": 1800354163507,
        "temperature": 37,
    }
    disk = parse_disk_list({"disks": [entry]}).disk
    assert disk is not None
    assert (disk.size_mib, disk.nominal_size_mib, disk.used_mib) == (3814697, 4096000, 1907723)
    assert (disk.size_gib, disk.recordings_used_mib) == (3725.29, 1716951)


def test_the_disk_list_sizes_are_the_apps_totals() -> None:
    """The total the app shows: a disk's ``capacity_1000`` (its single-disk view), the
    eMMC's ``capacity_1024`` (its local card), each in bytes."""
    info = parse_disk_list(
        {
            "disks": [
                {"type": "EMMC", "capacity_1024": 15 * 2**30, "capacity_1000": 16 * 10**9},
                {"type": "SSD", "capacity_1024": 476940 * 2**20, "capacity_1000": 500 * 10**9},
            ]
        }
    )
    assert info.emmc is not None
    assert info.disk is not None
    assert (info.emmc.size_mib, info.emmc.size_gib) == (15360, 15.0)
    assert (info.disk.size_mib, info.disk.size_gib) == (476837, 465.66)


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"disks": "x"},
        {"disks": {"type": "SSD"}},
        {"totalSpace": 0},
        {"totalSpace": -5},
        {"totalSpace": True},
        {"totalSpace": "abc"},
        {"totalSpace": ""},
        {"totalSpace": "inf"},
        {"totalSpace": None},
    ],
    ids=[
        "empty",
        "disks-text",
        "disks-object",
        "legacy-zero",
        "legacy-negative",
        "legacy-boolean",
        "legacy-text",
        "legacy-empty-text",
        "legacy-infinite",
        "legacy-null",
    ],
)
def test_a_disk_list_of_neither_shape_raises(body: dict[str, Any]) -> None:
    """Neither a ``disks`` list nor a positive legacy ``totalSpace``: the app shows no
    disk, the library raises."""
    with pytest.raises(ProtocolError, match="disks"):
        parse_disk_list(body)


def test_a_legacy_body_is_the_emmc_as_the_app_maps_it() -> None:
    """A body without ``disks`` but with ``totalSpace`` (MiB) is one eMMC: used is the
    total less ``freeSpace``, ``videoSpace`` and ``sysSpace`` the recordings and system
    figures, ``status`` the raw status code."""
    info = parse_disk_list(
        {"totalSpace": 16000, "freeSpace": 12000, "videoSpace": 100, "sysSpace": 5000, "status": 0}
    )
    emmc = info.emmc
    assert emmc is not None
    assert info.disk is None
    assert (emmc.size_mib, emmc.used_mib, emmc.free_mib) == (16000, 4000, 12000)
    assert (emmc.recordings_used_mib, emmc.system_mib, emmc.work_status) == (100, 5000, 0)
    assert (emmc.nominal_size_mib, emmc.path, emmc.model) == (None, None, None)


@pytest.mark.parametrize(
    ("body", "size", "used", "status"),
    [
        ({"totalSpace": "16000.7", "freeSpace": "4000"}, 16000, 12000, None),
        ({"totalSpace": 100}, 100, 100, None),
        ({"totalSpace": 100, "freeSpace": 250, "status": 22}, 100, 0, 22),
        ({"totalSpace": 100, "freeSpace": "x", "status": "1"}, 100, 100, 1),
    ],
    ids=["numeric-text", "no-free", "free-over-total", "odd-free-and-status"],
)
def test_a_legacy_bodys_figures_read_as_the_app_reads_them(
    body: dict[str, Any], size: int, used: int, status: int | None
) -> None:
    emmc = parse_disk_list(body).emmc
    assert emmc is not None
    assert (emmc.size_mib, emmc.used_mib, emmc.work_status) == (size, used, status)


def test_a_null_disk_list_with_a_total_is_the_older_form() -> None:
    emmc = parse_disk_list({"disks": None, "totalSpace": 2048}).emmc
    assert emmc is not None
    assert emmc.size_mib == 2048


def test_an_oversized_legacy_figure_is_no_size() -> None:
    """The older form's figures take the bound every size takes (1 << 40 MiB)."""
    with pytest.raises(ProtocolError, match="disks"):
        parse_disk_list({"totalSpace": 2**41})
    emmc = parse_disk_list({"totalSpace": 100, "videoSpace": 2**41, "sysSpace": 2**40}).emmc
    assert emmc is not None
    assert (emmc.recordings_used_mib, emmc.system_mib) == (None, 2**40)


def test_a_disk_list_wins_over_legacy_figures() -> None:
    info = parse_disk_list({"disks": [], "totalSpace": 16000})
    assert (info.disk, info.emmc) == (None, None)


@pytest.mark.parametrize(
    "body",
    [None, "", 0, False, "absent"],
    ids=["null", "empty-text", "zero", "false", "absent"],
)
def test_a_reply_without_a_body_has_none_even_with_figures_in_its_payload(body: object) -> None:
    """Figures carried beside the body are not read: the record has no body."""
    payload: dict[str, Any] = {"cmd": 11020, "code": 0, "totalSpace": 1024}
    if body != "absent":
        payload["body"] = body
    record = disk_list_record({"cmd": 1307, "payload": payload})
    assert record is not None
    assert record.body is None


def test_an_empty_object_body_is_the_body() -> None:
    """``{}`` is an object, so it is the body, and it lists nothing."""
    record = disk_list_record({"cmd": 1307, "payload": {"cmd": 11020, "body": {}, "totalSpace": 9}})
    assert record is not None
    assert record.body == {}


def test_an_empty_disk_list_is_a_station_without_media() -> None:
    info = parse_disk_list({"disks": []})
    assert (info.disk, info.emmc, info.external) == (None, None, None)


@pytest.mark.parametrize(
    ("body", "has_disk", "has_emmc"),
    [
        ({"disks": [1, None, {"type": "EMMC"}]}, False, True),
        ({"disks": [{"type": "SSD", "dev_path": "/dev/sdb"}, {"type": "HDD"}]}, True, False),
    ],
    ids=["entries-not-objects", "two-disks"],
)
def test_a_disk_list_skips_entries_that_are_no_object_and_takes_the_first_disk(
    body: dict[str, Any], has_disk: bool, has_emmc: bool
) -> None:
    info = parse_disk_list(body)
    assert (info.disk is not None, info.emmc is not None) == (has_disk, has_emmc)
    if has_disk:
        assert info.disk is not None
        assert info.disk.path == "/dev/sdb"  # the first non-eMMC entry


def test_a_disk_list_size_that_is_no_byte_count_is_unknown() -> None:
    entry = {
        "type": "SSD",
        "dev_path": "/dev/sda",
        "capacity_1000": -1,
        "used_size": True,
        "sys_data_size": "x",
    }
    disk = parse_disk_list({"disks": [entry]}).disk
    assert disk is not None
    assert (disk.size_mib, disk.nominal_size_mib, disk.used_mib, disk.system_mib) == (None,) * 4
    assert MIB == 1 << 20


@pytest.mark.parametrize(
    ("a", "b", "result"),
    [
        ("3.4.2.6h", "3.3.7.7", 1),
        ("3.3.7.7", "3.3.7.7", 0),
        ("3.3.7", "3.3.7.7", -1),
        ("3.3.7.7h", "3.3.7.7", -1),
        ("", "3.3.7.7", -1),
        ("10.0", "9.9.9", 1),
    ],
)
def test_versions_compare_as_in_the_app(a: str, b: str, result: int) -> None:
    """Parts compare as numbers; a part that is not one (``"7h"``) counts as 0."""
    assert compare_versions(a, b) == result


def test_a_hub_storage_reply_gives_the_emmc_and_the_disk() -> None:
    info = parse_hub_storage({"cmd": 55000, **synthetic_hub_storage()})
    assert info is not None
    emmc, disk = info.emmc, info.disk
    assert emmc is not None
    assert disk is not None
    assert (emmc.size_mib, emmc.used_mib, emmc.free_mib, emmc.used_percent) == (
        16000,
        4000,
        12000,
        25.0,
    )
    assert (disk.size_mib, disk.used_mib, disk.work_status) == (1000000, 250000, 0)
    assert info.external is None


@pytest.mark.parametrize(
    ("top", "disk_used"),
    [({"usb_status": 26}, 0), ({"usb_status": 1}, 0), ({"usb_status": 3}, 250000)],
    ids=["status-26-empty", "status-1-empty", "other-status"],
)
def test_a_hub_storage_status_the_app_shows_as_empty_counts_nothing_used(
    top: dict[str, Any], disk_used: int
) -> None:
    info = parse_hub_storage({"cmd": 55000, **synthetic_hub_storage(), **top})
    assert info is not None
    assert info.disk is not None
    assert info.disk.used_mib == disk_used


def test_a_hub_storage_reply_without_a_disk_or_as_a_string() -> None:
    reply = synthetic_hub_storage()
    no_disk = parse_hub_storage({"cmd": 55000, **reply, "hdd_exist": 0})
    assert no_disk is not None
    assert no_disk.disk is None
    assert no_disk.emmc is not None
    as_text = parse_hub_storage({"cmd": "55000", **reply, "payload": json.dumps(reply["payload"])})
    assert as_text == parse_hub_storage({"cmd": 55000, **reply})
    empty = parse_hub_storage({"cmd": 55000, "payload": {"emmc_total": 0, "hdd_total": 0}})
    assert empty == StorageInfo()
    assert parse_hub_storage({"cmd": 1307, **reply}) is None
    assert parse_hub_storage({"cmd": 55000, "payload": "{no"}) is None
    assert result_code({"mIntRet": -1}) == -1
    assert result_code({"code": "x"}) == -1
    assert result_code({}) == 0


@pytest.mark.parametrize(
    ("health", "healthy"), [(0, True), (1, False), (2, False), (3, False), (4, True)]
)
def test_a_medium_is_unhealthy_for_the_codes_the_app_flags(health: int, healthy: bool) -> None:
    """The app's storage parser shows health 1 and 2 (and 3) as a fault, nothing else."""
    assert EmmcInfo(health=health).healthy is healthy


def test_a_full_record_parses_into_the_apps_figures() -> None:
    info = parse_storage_info(synthetic_storage_body())
    assert (info.storage_days, info.storage_events, info.body_version) == (30, 120, 2)
    assert (info.format_transaction, info.format_error, info.formatting) == (None, 0, False)
    assert info.external is None
    disk = info.disk
    assert disk is not None
    assert (disk.model, disk.disk_type, disk.path) == ("ExampleSSD256GB", 1, "/dev/sda")
    assert (disk.size_mib, disk.nominal_size_mib) == (238475, 256000)
    assert (disk.system_mib, disk.recordings_used_mib, disk.used_mib) == (13000, 1500, 14500)
    assert (disk.recordings_capacity_mib, disk.filesystem_used_mib) == (220000, 2100)
    assert (disk.used_gib, disk.size_gib) == (14.16, 232.89)
    assert (disk.free_mib, disk.free_gib, disk.used_percent) == (223975, 218.73, 6.1)
    assert (disk.temperature_c, disk.healthy, disk.ready, disk.formatting) == (
        38,
        True,
        True,
        False,
    )
    assert (disk.serial, disk.label) == (SYNTHETIC.disk_serial, SYNTHETIC.disk_label)
    emmc = info.emmc
    assert emmc is not None
    assert (
        emmc.size_mib,
        emmc.used_mib,
        emmc.filesystem_used_mib,
        emmc.free_mib,
    ) == (16000, 3000, 3000, 13000)
    assert (emmc.used_gib, emmc.size_gib) == (2.93, 15.62)
    assert (emmc.used_percent, emmc.station_used_percent, emmc.wear_percent) == (25.0, 25, 2)
    assert (emmc.swap_mib, emmc.data_partition_mib, emmc.healthy) == (2048, 12000, True)


def test_used_is_the_app_formula() -> None:
    """The documented app figures: 8065 + 18819 + 2237 MiB shown as 28.44 of 465.76 GB."""
    body = synthetic_storage_body()
    body["hdd_info"].update(
        system_size=8065, system_size_data=18819, video_used=2237, disk_size_1024=476940
    )
    disk = parse_storage_info(body).disk
    assert disk is not None
    assert (disk.used_mib, disk.used_gib, disk.size_gib) == (29121, 28.44, 465.76)


def test_disk_serial_and_label_stay_out_of_repr() -> None:
    info = parse_storage_info(synthetic_storage_body())
    assert SYNTHETIC.disk_serial not in repr(info)
    assert SYNTHETIC.disk_label not in repr(info)
    # still part of equality: a format (new label) is a change
    relabelled = parse_storage_info(synthetic_storage_body(label="hdd_other"))
    assert relabelled != info


def test_formatting_is_parted_status_2() -> None:
    body = synthetic_storage_body()
    body["hdd_info"]["parted_status"] = 2
    info = parse_storage_info(body)
    assert info.disk is not None
    assert (info.disk.formatting, info.disk.ready, info.formatting) == (True, False, True)


@pytest.mark.parametrize(
    "hdd",
    [
        None,
        "not an object",
        {},
        {"disk_size_1024": 0, "disk_size": 0, "disk_path": ""},
    ],
)
def test_no_internal_disk(hdd: Any) -> None:
    body = synthetic_storage_body()
    if hdd is None:
        del body["hdd_info"]
    else:
        body["hdd_info"] = hdd
    info = parse_storage_info(body)
    assert info.disk is None
    assert info.emmc is not None


def test_an_external_disk_carries_path_size_and_use() -> None:
    body = synthetic_storage_body()
    body["move_disk_info"] = {"disk_path": "/dev/sdb1", "disk_size": 100000, "disk_used": 2500}
    external = parse_storage_info(body).external
    assert external == DiskInfo(
        path="/dev/sdb1", size_mib=100000, used_mib=2500, filesystem_used_mib=2500
    )
    assert (external.used_percent, external.free_mib, external.healthy) == (2.5, 97500, None)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("video_used", "12x"),
        ("video_used", -5),
        ("video_used", 1.5),
        ("video_used", True),
        ("video_used", 1 << 50),
        ("system_size_data", None),
        ("cur_temperate", 900),
        ("hdd_label", 42),
        ("hdd_label", "bad\x00label"),
        ("device_module", "   "),
    ],
)
def test_a_bad_field_becomes_none_alone(field: str, value: Any) -> None:
    body = synthetic_storage_body()
    body["hdd_info"][field] = value
    disk = parse_storage_info(body).disk
    assert disk is not None
    assert disk.size_mib == 238475  # the rest still parses
    derived = {
        "video_used": (disk.recordings_used_mib, disk.used_mib),
        "system_size_data": (disk.system_mib, disk.used_mib),
        "cur_temperate": (disk.temperature_c,),
        "hdd_label": (disk.label,),
        "device_module": (disk.model,),
    }[field]
    assert all(v is None for v in derived)
    if field in ("video_used", "system_size_data"):
        assert (disk.free_mib, disk.used_percent, disk.used_gib) == (None, None, None)


def test_decimal_strings_are_numbers() -> None:
    body = synthetic_storage_body()
    body["emmc_info"]["eol_percent"] = "7"
    body["emmc_info"]["data_used_percent"] = 101
    emmc = parse_storage_info(body).emmc
    assert emmc is not None
    assert (emmc.wear_percent, emmc.station_used_percent, emmc.used_percent) == (7, None, 18.8)


def _reply(payload: object) -> dict[str, Any]:
    return {"cmd": 1307, "payload": payload}


def test_storage_record_recognises_the_reply() -> None:
    body = synthetic_storage_body()
    record = storage_record(_reply({"cmd": 11001, "mIntRet": 0, "body": body}))
    assert record is not None
    assert (record.code, record.body) == (0, body)
    as_text = storage_record(_reply(json.dumps({"cmd": "11001", "body": body})))
    assert as_text is not None
    assert as_text.body == body
    rejected = storage_record(_reply({"cmd": 11001, "mIntRet": -104}))
    assert rejected is not None
    assert (rejected.code, rejected.body) == (-104, None)
    odd = storage_record(_reply({"cmd": 11001, "mIntRet": "x", "body": []}))
    assert odd is not None
    assert (odd.code, odd.body) == (-1, None)


@pytest.mark.parametrize(
    "obj",
    [
        {"cmd": 1306, "payload": {"cmd": 11001, "body": {}}},
        _reply({"cmd": 11003, "body": {"media_type": "hdd"}}),
        _reply("{not json"),
        _reply(None),
        {"cmd": 2037, "payload": "{}"},
    ],
)
def test_storage_record_ignores_everything_else(obj: dict[str, Any]) -> None:
    assert storage_record(obj) is None


_JSON = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=8),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=12), children, max_size=4)
    ),
    max_leaves=40,
)
_SECTION = st.dictionaries(
    st.sampled_from(
        sorted({*synthetic_storage_body()["hdd_info"], *synthetic_storage_body()["emmc_info"]})
    ),
    _JSON,
)


@given(
    top=st.dictionaries(st.text(max_size=12), _JSON, max_size=4),
    hdd=_SECTION | _JSON,
    move=_SECTION | _JSON,
    emmc=_SECTION | _JSON,
)
@settings(max_examples=200)
def test_any_record_parses_without_raising(
    top: dict[str, Any], hdd: Any, move: Any, emmc: Any
) -> None:
    body = {**top, "hdd_info": hdd, "move_disk_info": move, "emmc_info": emmc}
    info = parse_storage_info(body)
    assert isinstance(info, StorageInfo)
    for disk in (info.disk, info.external, info.emmc):
        if disk is not None:
            _ = (
                disk.free_mib,
                disk.used_percent,
                disk.used_gib,
                disk.size_gib,
                disk.free_gib,
                disk.recordings_used_gib,
                disk.recordings_capacity_gib,
                disk.healthy,
                disk.formatting,
                disk.ready,
            )
    assert storage_record(_reply({"cmd": 11001, "body": body})) is not None


def test_disk_and_emmc_share_one_shape() -> None:
    assert issubclass(DiskInfo, StorageMedium)
    assert issubclass(EmmcInfo, StorageMedium)
    assert {f.name for f in dataclasses.fields(DiskInfo)} == {
        f.name for f in dataclasses.fields(EmmcInfo)
    }

    def public_properties(cls: type) -> set[str]:
        return {
            name
            for name in dir(cls)
            if not name.startswith("_") and isinstance(getattr(cls, name), property)
        }

    assert public_properties(DiskInfo) == public_properties(EmmcInfo)


def test_a_field_the_other_record_carries_is_parsed_on_either() -> None:
    body = synthetic_storage_body()
    body["emmc_info"]["cur_temperate"] = 42
    body["emmc_info"]["parted_status"] = 2
    body["emmc_info"]["device_module"] = "EMMC-TEST"
    body["hdd_info"]["eol_percent"] = 5
    body["hdd_info"]["data_used_percent"] = 60
    body["hdd_info"]["swap_size"] = 1024
    body["hdd_info"]["data_partition_size"] = 8000

    info = parse_storage_info(body)
    assert info.emmc is not None
    assert (info.emmc.temperature_c, info.emmc.parted_status, info.emmc.model) == (
        42,
        2,
        "EMMC-TEST",
    )

    assert info.disk is not None
    assert (
        info.disk.wear_percent,
        info.disk.station_used_percent,
        info.disk.swap_mib,
        info.disk.data_partition_mib,
    ) == (5, 60, 1024, 8000)


def test_used_percent_is_computed_without_a_station_figure() -> None:
    body = synthetic_storage_body()
    body["hdd_info"].update(
        video_used=25000, system_size=0, system_size_data=0, disk_size_1024=100000
    )
    del body["emmc_info"]["data_used_percent"]
    body["emmc_info"].update(disk_used=1000, disk_size=10000)
    info = parse_storage_info(body)
    assert info.disk is not None
    assert info.emmc is not None
    assert (info.disk.station_used_percent, info.disk.used_percent) == (None, 25.0)
    assert (info.emmc.station_used_percent, info.emmc.used_percent) == (None, 10.0)


def test_the_emmc_prefers_the_stations_used_percent() -> None:
    body = synthetic_storage_body()
    body["emmc_info"] = {
        "disk_nominal": 15974,
        "disk_size": 16000,
        "system_size": 5206,
        "disk_used": 3067,
        "data_used_percent": 20,
        "swap_size": 2048,
        "video_size": 10364,
        "video_used": 201,
        "data_partition_size": 12816,
        "eol_percent": 1,
        "work_status": 0,
        "health": 0,
    }

    emmc = parse_storage_info(body).emmc
    assert emmc is not None
    assert (
        emmc.used_percent,
        emmc.free_mib,
        emmc.used_gib,
        emmc.size_gib,
        emmc.recordings_used_gib,
        emmc.healthy,
        emmc.formatting,
        emmc.temperature_c,
    ) == (20.0, 12933, 3.0, 15.62, 0.2, True, None, None)


def test_parse_sd_card_info_parses_the_binary_triple() -> None:
    # status 0, total 7140 MB, free 7108 MB (the live T8170 reply: 0.4% used).
    info = parse_sd_card_info(struct.pack("<3i", 0, 7140, 7108))
    assert isinstance(info, EmmcInfo)
    assert info.size_mib == 7140
    assert info.free_mib == 7108
    assert info.used_mib == 32
    assert info.work_status == 0
    assert info.used_percent == 0.4


def test_parse_sd_card_info_used_percent_exact() -> None:
    info = parse_sd_card_info(struct.pack("<3i", 0, 8000, 3000))
    assert info is not None
    assert info.used_mib == 5000
    assert info.used_percent == 62.5


def test_parse_sd_card_info_clamps_free_to_total() -> None:
    # free above total (a transient reading) clamps: used 0, not negative.
    info = parse_sd_card_info(struct.pack("<3i", 0, 100, 200))
    assert info is not None
    assert info.free_mib == 100
    assert info.used_mib == 0
    assert info.used_percent == 0.0


def test_parse_sd_card_info_none_only_for_a_short_body() -> None:
    assert parse_sd_card_info(b"") is None
    assert parse_sd_card_info(struct.pack("<2i", 0, 7140)) is None  # under 12 bytes
    assert parse_sd_card_info(struct.pack("<3i", 0, 7140, 7108) + b"\x00") is not None


def test_a_normal_answer_with_a_size_is_a_usable_medium() -> None:
    info = parse_sd_card_info(struct.pack("<3i", 0, 7140, 7108))
    assert info is not None
    assert (info.status_group, info.state, info.usable) == (0, MediumState.NORMAL, True)


@pytest.mark.parametrize(
    ("status", "total", "free", "group", "state"),
    [
        (4, 0, 0, 2, MediumState.NO_CARD),  # the answer of a camera with no usable card
        (0, 0, 0, 0, MediumState.NORMAL),  # a normal status without a size
        (0, -1, 3000, 0, MediumState.NORMAL),  # a negative total
        (31, 0, 0, 2, MediumState.NO_CARD),
    ],
    ids=["no-card", "normal-zero-total", "negative-total", "no-card-31"],
)
def test_an_answer_without_a_size_is_a_medium_that_is_not_usable(
    status: int, total: int, free: int, group: int, state: MediumState
) -> None:
    info = parse_sd_card_info(struct.pack("<3i", status, total, free))
    assert isinstance(info, EmmcInfo)
    assert (info.size_mib, info.used_mib, info.filesystem_used_mib) == (None, None, None)
    assert (info.free_mib, info.used_percent, info.size_gib) == (None, None, None)
    assert info.work_status == status
    assert (info.status_group, info.state, info.usable) == (group, state, False)


def test_a_non_normal_status_with_a_size_keeps_the_sizes_and_is_not_usable() -> None:
    info = parse_sd_card_info(struct.pack("<3i", 22, 8000, 3000))
    assert info is not None
    assert (info.size_mib, info.used_mib, info.used_percent) == (8000, 5000, 62.5)
    assert (info.work_status, info.status_group) == (22, 4)
    assert (info.state, info.usable) == (MediumState.CORRUPTED, False)


@pytest.mark.parametrize("total", [8000, 0])
def test_the_answer_is_grouped_by_the_grouping_passed(total: int) -> None:
    """A product's own grouping (here: 30 is not normal) replaces the library's table."""
    payload = struct.pack("<3i", 30, total, 2000 if total else 0)
    assert sd_status_group(30) == 0
    info = parse_sd_card_info(payload, group={30: 1}.__getitem__)
    assert info is not None
    assert (info.work_status, info.status_group) == (30, 1)
    assert (info.state, info.usable) == (MediumState.OTHER, False)


@pytest.mark.parametrize(
    ("status", "group"),
    [
        *((s, 0) for s in (0, 25, 30)),
        *((s, 1) for s in (27, 28)),
        *((s, 2) for s in (4, 31)),
        (22, 4),
        (11, 6),
        *((s, 7) for s in (5, 6)),
        *((s, 8) for s in (2, 3)),
        *((s, 9) for s in (7, 14, 16, 17, 23)),
        *((s, 10) for s in (1, 9, 10, 12, 19, 20, 26)),
        (15, 11),
        *((s, 12) for s in (13, 18, 21)),
        (8, 13),
        (29, 18),
        (33, 22),
        # codes the app groups nowhere fall to its default group 1
        *((s, 1) for s in (-1, 24, 32, 34, 1 << 30)),
    ],
)
def test_sd_status_group_is_the_apps_grouping(status: int, group: int) -> None:
    assert sd_status_group(status) == group


def test_sd_status_groups_list_each_code_once() -> None:
    codes = [code for group in SD_STATUS_GROUPS.values() for code in group]
    assert len(codes) == len(set(codes))
    assert SD_STATUS_DEFAULT_GROUP not in (0, 2, 4)


@pytest.mark.parametrize(
    ("group", "state"),
    [
        (0, MediumState.NORMAL),
        (2, MediumState.NO_CARD),
        (4, MediumState.CORRUPTED),
        *((g, MediumState.OTHER) for g in (1, 3, 6, 8, 9, 10, 13, 18, 22)),
    ],
)
def test_medium_state_names_the_groups_the_app_names(group: int, state: MediumState) -> None:
    medium = EmmcInfo(size_mib=1000, used_mib=0, status_group=group)
    assert medium.state is state
    assert medium.usable is (state is MediumState.NORMAL)


def test_a_record_without_an_sd_status_has_no_state() -> None:
    emmc = parse_storage_info(synthetic_storage_body()).emmc
    assert emmc is not None
    assert (emmc.status_group, emmc.state, emmc.usable) == (None, None, None)


def test_hub_storage_statuses_are_not_grouped() -> None:
    """``emmc_status`` / ``usb_status`` stay raw: 1 and 26 mean empty there, not the
    ``SDINFO_EX`` group 10."""
    info = parse_hub_storage(
        {"cmd": 55000, **synthetic_hub_storage(), "emmc_status": 1, "usb_status": 26}
    )
    assert info is not None
    for medium, status in ((info.emmc, 1), (info.disk, 26)):
        assert medium is not None
        assert medium.work_status == status
        assert (medium.status_group, medium.state, medium.usable) == (None, None, None)


def test_cmd_sd_info_is_1144() -> None:
    assert CMD_SD_INFO == 1144
