"""Station storage queries and their records: disk and eMMC figures (pure).

The eufy app asks each station model its own storage query (:func:`storage_query`):

- ``1307`` / ``11001`` (:attr:`StorageQuery.DISK_INFO`): ``{"cmd": 1307, "payload":
  {"cmd": 11001, "version": 0, "mChannel": 255}}``, answered with a ``0x0547`` whose
  ``payload.body`` holds the internal disk (``hdd_info``), an external disk
  (``move_disk_info``) and the built-in eMMC (``emmc_info``), every size in **MiB**. The
  station also pushes the record unasked (when a format finishes, and as the answer to
  another client's query), so :func:`storage_record` recognises it wherever it arrives.
- ``1307`` / ``11020`` (:attr:`StorageQuery.DISK_LIST`): ``{"cmd": 1307, "payload":
  {"cmd": 11020, "version": 0, "body": {}, "transaction"}}``, answered with a ``0x0547``
  whose ``payload`` carries ``code`` and a ``body`` (an object or a JSON string) listing
  the station's media in ``disks``, every size in **bytes** (:func:`parse_disk_list`).
- ``55000`` (:attr:`StorageQuery.HUB_STORAGE`, a HomeBase 2 from firmware 3.3.7.7):
  ``{"cmd": 55000, "payload": {"account_id", "type": 1, "value": 0}}``, answered with a
  ``0x0547`` ``{"cmd": 55000, "hdd_exist", "emmc_status", "usb_status", "payload":
  {"emmc_total", "emmc_free", "hdd_total", "hdd_free"}}`` (:func:`parse_hub_storage`).
- ``1144`` (:attr:`StorageQuery.SD_INFO`, ``SDINFO_EX``): a bare command frame, answered
  by a frame of the same type with three ``int32`` (:func:`parse_sd_card_info`): the
  device's local medium (a camera's SD card or built-in eMMC) and its status, grouped
  as the device model's handler groups it (:class:`MediumState`).

The record comes off the network: every field is validated on its own, and a missing
or malformed one becomes ``None`` rather than an error. See
``docs/protocol/commands.md`` (Storage) for the wire format.
"""

from __future__ import annotations

import math
import struct
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Final

from ..exceptions import ProtocolError
from ..models import STORAGE_STATUS_NORMAL
from ._json import json_int, loads_json

#: The storage command (``NOTIFY_STORAGE``); its verb sits in ``payload.cmd``.
CMD_STORAGE: Final = 1307
#: Verb: read the storage record.
STORAGE_QUERY_INFO: Final = 11001
#: Verb: read the disk list (``APP_CMD_GET_DISK_INFO``).
STORAGE_GET_DISK_INFO: Final = 11020
#: Verb: format a disk (destructive; the library never sends it).
STORAGE_FORMAT: Final = 11003
#: The local-medium query (``SDINFO_EX``, ``GET_SD_INFO_EXT``): a bare command frame of
#: this type answered by a frame of the same type with three ``int32`` (see
#: :func:`parse_sd_card_info`).
CMD_SD_INFO: Final = 1144
#: The HomeBase 2 storage query (``APP_CMD_GET_HUB_STORAGE_INFO``).
CMD_HUB_STORAGE: Final = 55000
#: The first HomeBase 2 firmware the app asks :data:`CMD_HUB_STORAGE` (older: 1144).
HUB_STORAGE_FIRMWARE: Final = "3.3.7.7"

MIB_PER_GIB: Final = 1024
#: Bytes per MiB (the disk list's sizes are bytes).
MIB: Final = 1 << 20
#: Bytes per decimal GB, the unit a disk's label states its size in.
GB: Final = 10**9
_MAX_MIB: Final = 1 << 40
"""Sizes above this (a zettabyte) are garbage, not a disk."""
_TEMPERATURE_RANGE: Final = (-40, 150)
_MAX_TEXT: Final = 256
_PARTED_READY: Final = 1
_PARTED_FORMATTING: Final = 2
_HEALTH_FAULTS: Final = frozenset({1, 2, 3})


class StorageQuery(StrEnum):
    """Which storage query a station answers, as the eufy app picks it per model."""

    DISK_INFO = "disk_info"
    """``1307`` / ``11001``: the HomeBase 3 family's storage record."""
    DISK_LIST = "disk_list"
    """``1307`` / ``11020``: the station's disk list (:func:`parse_disk_list`)."""
    HUB_STORAGE = "hub_storage"
    """``55000``: a HomeBase 2 from firmware :data:`HUB_STORAGE_FIRMWARE`."""
    SD_INFO = "sd_info"
    """``1144`` (``SDINFO_EX``): the local medium's figures and status alone."""
    NONE = "none"
    """The app asks this model no storage query."""


STORAGE_QUERY_BY_MODEL: Final[Mapping[str, StorageQuery]] = MappingProxyType(
    {
        "T8030": StorageQuery.DISK_INFO,
        "T8025": StorageQuery.DISK_INFO,
        "T9000": StorageQuery.DISK_INFO,
        "T8N00": StorageQuery.DISK_INFO,
        "T7000": StorageQuery.DISK_INFO,
        "T8040": StorageQuery.DISK_LIST,
        "T8001": StorageQuery.SD_INFO,
        "T8002": StorageQuery.SD_INFO,
        "T8020": StorageQuery.SD_INFO,
        "T8023": StorageQuery.SD_INFO,
        "T8024": StorageQuery.NONE,
    }
)
"""The query each station handler of the app builds for ``get_storage_info``, by serial
prefix **[declared: app]**. A HomeBase 2 (``T8010``) depends on its firmware, see
:func:`storage_query`."""

_HOMEBASE_2: Final = "T8010"


def compare_versions(a: str, b: str) -> int:
    """-1, 0 or 1, as the eufy app compares versions: dot-separated parts compared as
    numbers, a part that is not a number (``"6h"``) or is missing counting as 0."""
    left, right = a.split("."), b.split(".")
    for i in range(max(len(left), len(right))):
        x = _version_part(left[i]) if i < len(left) else 0.0
        y = _version_part(right[i]) if i < len(right) else 0.0
        if x != y:
            return 1 if x > y else -1
    return 0


def _version_part(part: str) -> float:
    try:
        value = float(part) if part.strip() else 0.0
    except ValueError:
        return 0.0
    return value if math.isfinite(value) else 0.0


def storage_query(serial: str, firmware: str | None, *, standalone: bool) -> StorageQuery:
    """The storage query the app sends the station ``serial`` on ``firmware``.

    A HomeBase 2 gets :attr:`~StorageQuery.HUB_STORAGE` from firmware
    :data:`HUB_STORAGE_FIRMWARE` and :attr:`~StorageQuery.SD_INFO` before it (or with no
    firmware known); other models follow :data:`STORAGE_QUERY_BY_MODEL`. A model it does
    not list gets :attr:`~StorageQuery.SD_INFO` when standalone (the app's default for a
    device that is not a station) and :attr:`~StorageQuery.DISK_INFO` otherwise.
    """
    model = serial[:5]
    if model == _HOMEBASE_2:
        if compare_versions(firmware or "", HUB_STORAGE_FIRMWARE) >= 0:
            return StorageQuery.HUB_STORAGE
        return StorageQuery.SD_INFO
    if (query := STORAGE_QUERY_BY_MODEL.get(model)) is not None:
        return query
    return StorageQuery.SD_INFO if standalone else StorageQuery.DISK_INFO


def storage_query_payload() -> dict[str, int]:
    """The ``payload`` of a ``1307`` storage read, as the app's handlers send it."""
    return {"cmd": STORAGE_QUERY_INFO, "version": 0, "mChannel": 255}


def disk_list_query_payload() -> dict[str, Any]:
    """The ``payload`` of a ``1307`` disk-list read with no disk named, as the app's
    handler sends it (the request's ``transaction`` follows as its last member)."""
    return {"cmd": STORAGE_GET_DISK_INFO, "version": 0, "body": {}}


def hub_storage_query_payload(account_id: str) -> dict[str, Any]:
    """The ``payload`` of a :data:`CMD_HUB_STORAGE` read, as the app sends it."""
    return {"account_id": account_id, "type": 1, "value": 0}


# ── validation ───────────────────────────────────────────────────────────────


def _int(
    obj: Mapping[str, Any], key: str, low: int = -(1 << 31), high: int = (1 << 31) - 1
) -> int | None:
    value = json_int(obj.get(key))
    return value if value is not None and low <= value <= high else None


def _mib(obj: Mapping[str, Any], key: str) -> int | None:
    return _int(obj, key, 0, _MAX_MIB)


def _percent(obj: Mapping[str, Any], key: str) -> int | None:
    return _int(obj, key, 0, 100)


def _text(obj: Mapping[str, Any], key: str) -> str | None:
    value = obj.get(key)
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text if text and len(text) <= _MAX_TEXT and text.isprintable() else None


def _object(obj: Mapping[str, Any], key: str) -> Mapping[str, Any] | None:
    value = obj.get(key)
    return value if isinstance(value, Mapping) else None


# ── the SDINFO_EX status ─────────────────────────────────────────────────────


SD_STATUS_GROUPS: Final[Mapping[int, frozenset[int]]] = MappingProxyType(
    {
        0: STORAGE_STATUS_NORMAL,
        1: frozenset({27, 28}),
        2: frozenset({4, 31}),
        4: frozenset({22}),
        6: frozenset({11}),
        7: frozenset({5, 6}),
        8: frozenset({2, 3}),
        9: frozenset({7, 14, 16, 17, 23}),
        10: frozenset({1, 9, 10, 12, 19, 20, 26}),
        11: frozenset({15}),
        12: frozenset({13, 18, 21}),
        13: frozenset({8}),
        18: frozenset({29}),
        22: frozenset({33}),
    }
)
"""The display group of each ``SDINFO_EX`` status code, by group: the union of the
products' tables **[declared: app]**. A model whose file carries a grouping groups by its
handler's own table (:func:`~..devices.model_settings.sd_status_groups`); this table is
the library's choice for any other device (a model without a file, or whose handler reads
no status). See docs/protocol/commands.md. The app also names groups 3, 5 and 14, which
no code reaches."""
SD_STATUS_DEFAULT_GROUP: Final = 1
"""The group of a status code :data:`SD_STATUS_GROUPS` does not list."""

_GROUP_OF_STATUS: Final[Mapping[int, int]] = MappingProxyType(
    {code: group for group, codes in SD_STATUS_GROUPS.items() for code in codes}
)


def sd_status_group(status: int) -> int:
    """The display group of the ``SDINFO_EX`` status ``status`` in the library's table
    :data:`SD_STATUS_GROUPS`, for a device whose model has no grouping of its own."""
    return _GROUP_OF_STATUS.get(status, SD_STATUS_DEFAULT_GROUP)


class MediumState(StrEnum):
    """What the app shows for a medium's status group (:attr:`StorageMedium.state`)."""

    NORMAL = "normal"
    """Group 0: in use, with no prompt in the app **[declared: app]** (status 0 on a
    working eMMC **[verified]**)."""
    NO_CARD = "no_card"
    """Group 2: the app's "no SD card" prompt (status 4, and 31 on most models)
    **[declared: app]**."""
    CORRUPTED = "corrupted"
    """Group 4: the app's "SD card corrupted" prompt (status 22) **[declared: app]**."""
    OTHER = "other"
    """Any other group: not normal, the app's meaning not named here (see
    :attr:`StorageMedium.status_group`)."""


MEDIUM_STATE_BY_GROUP: Final[Mapping[int, MediumState]] = MappingProxyType(
    {0: MediumState.NORMAL, 2: MediumState.NO_CARD, 4: MediumState.CORRUPTED}
)
"""The status groups whose meaning the app names (:class:`MediumState`)."""


# ── the record ───────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True, kw_only=True)
class StorageMedium:
    """One storage medium of the record, with the same fields for every kind.

    :class:`DiskInfo` (the internal disk, an external disk) and :class:`EmmcInfo` (the
    built-in eMMC) share this shape, so a consumer can read either the same way. A
    figure a record does not carry stays None (a disk record has no wear, an eMMC
    record no temperature, device path or serial). Sizes are MiB, and the ``*_gib``
    figures are rounded to two decimals, like the app's.

    ``serial`` and ``label`` identify the physical disk: they are left out of
    ``repr`` and must go through :func:`~eufy_home_security.redact` in a log.
    """

    model: str | None = None
    """``device_module``, e.g. the drive's model string."""
    disk_type: int | None = None
    """``hdd_type`` (1 = a SATA SSD on the one station seen)."""
    path: str | None = None
    """The block device (``disk_path``, e.g. ``/dev/sda``)."""
    size_mib: int | None = None
    """The real size: the app's total."""
    nominal_size_mib: int | None = None
    """The advertised size: the label size in GB x 1024 (MiB), 512000 for a 500 GB disk.
    The ``1307`` record's ``disk_size`` (``disk_nominal`` for the eMMC) as it comes; the
    disk list's ``capacity_1000`` bytes x 1024 / 10**9."""
    used_mib: int | None = None
    """What counts as used; see the subclasses for its source."""
    system_mib: int | None = None
    """Reserved system areas."""
    recordings_used_mib: int | None = None
    """``video_used``."""
    recordings_capacity_mib: int | None = None
    """``video_size``: what recordings may occupy."""
    filesystem_used_mib: int | None = None
    """``disk_used``: the file system's own figure."""
    data_partition_mib: int | None = None
    """``data_partition_size``."""
    swap_mib: int | None = None
    """``swap_size``."""
    temperature_c: int | None = None
    """``cur_temperate``, °C."""
    health: int | None = None
    """``health``: the app flags 1, 2 and 3 as a fault and names no other code."""
    work_status: int | None = None
    """The medium's status code: ``work_status`` on a ``1307`` record (0 idle, other codes
    unknown), ``emmc_status`` / ``usb_status`` on a ``55000`` record, and on an
    ``SDINFO_EX`` (``1144``) record the raw status code that :attr:`status_group`
    groups."""
    parted_status: int | None = None
    """``parted_status``: 1 ready, 2 formatting."""
    wear_percent: int | None = None
    """``eol_percent``: life used, 0-100 (end of life at 100)."""
    station_used_percent: int | None = None
    """The station's own use percentage (``data_used_percent``), when it reports one."""
    status_group: int | None = None
    """The display group of an ``SDINFO_EX`` status, as the device model's handler groups
    :attr:`work_status` (:func:`parse_sd_card_info`); None for a record that carries no
    such status (``1307``, ``55000``)."""
    label: str | None = field(default=None, repr=False)
    """``hdd_label``: the file-system label, new on every format."""
    serial: str | None = field(default=None, repr=False)
    """``serial_number`` of the drive."""

    @property
    def free_mib(self) -> int | None:
        """``size_mib - used_mib`` (never below 0)."""
        if self.size_mib is None or self.used_mib is None:
            return None
        return max(self.size_mib - self.used_mib, 0)

    @property
    def used_percent(self) -> float | None:
        """Use, 0-100 with one decimal: the station's own figure when it reports one
        (the app shows that), otherwise ``used_mib`` of ``size_mib``."""
        if self.station_used_percent is not None:
            return float(self.station_used_percent)
        if self.size_mib is None or self.used_mib is None or self.size_mib == 0:
            return None
        return round(min(self.used_mib * 100 / self.size_mib, 100.0), 1)

    @property
    def used_gib(self) -> float | None:
        """The app's "used" figure (it labels GiB as GB)."""
        return _gib(self.used_mib)

    @property
    def size_gib(self) -> float | None:
        """The app's total."""
        return _gib(self.size_mib)

    @property
    def free_gib(self) -> float | None:
        return _gib(self.free_mib)

    @property
    def recordings_used_gib(self) -> float | None:
        return _gib(self.recordings_used_mib)

    @property
    def recordings_capacity_gib(self) -> float | None:
        return _gib(self.recordings_capacity_mib)

    @property
    def healthy(self) -> bool | None:
        """False for a fault code the app flags (``health`` 1, 2, 3), else True; None
        when the record has no health code."""
        return None if self.health is None else self.health not in _HEALTH_FAULTS

    @property
    def state(self) -> MediumState | None:
        """The app's meaning of :attr:`status_group` (:data:`MEDIUM_STATE_BY_GROUP`, else
        :attr:`MediumState.OTHER`); None without a status group."""
        if self.status_group is None:
            return None
        return MEDIUM_STATE_BY_GROUP.get(self.status_group, MediumState.OTHER)

    @property
    def usable(self) -> bool | None:
        """True for a normal status and a size; False for any other status or no size
        (no card, an unusable one, a total of 0); None without a status group."""
        if self.status_group is None:
            return None
        return self.state is MediumState.NORMAL and bool(self.size_mib)

    @property
    def formatting(self) -> bool | None:
        """Whether a format is in progress (``parted_status`` 2)."""
        return None if self.parted_status is None else self.parted_status == _PARTED_FORMATTING

    @property
    def ready(self) -> bool | None:
        """Whether the medium is partitioned and in use (``parted_status`` 1)."""
        return None if self.parted_status is None else self.parted_status == _PARTED_READY


@dataclass(frozen=True, slots=True, kw_only=True)
class DiskInfo(StorageMedium):
    """A disk in the storage record: the internal one (``hdd_info``) or an external one.

    ``size_mib`` is ``disk_size_1024`` and ``nominal_size_mib`` ``disk_size``;
    ``used_mib`` is the app's "used", ``system_size + system_size_data + video_used``,
    and ``system_mib`` the first two. So :attr:`used_gib` / :attr:`size_gib` match the
    app. An external disk (``move_disk_info``) carries only a path, a size and a use;
    its units are assumed to be MiB like the rest (no external disk has been seen).
    """


@dataclass(frozen=True, slots=True, kw_only=True)
class EmmcInfo(StorageMedium):
    """The station's built-in eMMC (``emmc_info``).

    ``size_mib`` is ``disk_size``, ``nominal_size_mib`` ``disk_nominal``, ``system_mib``
    ``system_size``, and ``used_mib`` = ``filesystem_used_mib`` = ``disk_used``.
    :attr:`used_percent` is the station's ``data_used_percent`` (the figure of param
    1190 and the app), which is not exactly ``used_mib`` of ``size_mib`` (20 against
    19.2 on the one station seen).
    """


@dataclass(frozen=True, slots=True, kw_only=True)
class StorageInfo:
    """One storage record of a station.

    ``disk`` is None when the record describes no internal disk: ``hdd_info`` is
    missing, or it carries neither a size nor a device path. ``external`` is None
    unless ``move_disk_info`` names a path or a size. Both "no disk" rules follow the
    record's shape: a station without a disk has not been seen.
    """

    storage_days: int | None = None
    """Days of recordings kept."""
    storage_events: int | None = None
    """Event records kept."""
    continuous_video_hours: int | None = None
    """``con_video_hours``."""
    format_transaction: str | None = None
    """The id of the last format request (``""`` → None)."""
    format_error: int | None = None
    """``format_errcode`` of the last format (0 = none)."""
    body_version: int | None = None
    disk: DiskInfo | None = None
    external: DiskInfo | None = None
    emmc: EmmcInfo | None = None

    @property
    def formatting(self) -> bool:
        """Whether any disk in the record is being formatted."""
        return any(d is not None and d.formatting for d in (self.disk, self.external))


def _gib(mib: int | None) -> float | None:
    return None if mib is None else round(mib / MIB_PER_GIB, 2)


def _sum(*values: int | None) -> int | None:
    if any(v is None for v in values):
        return None
    return sum(v for v in values if v is not None)


def _common(obj: Mapping[str, Any]) -> dict[str, Any]:
    """The fields that ``hdd_info`` and ``emmc_info`` name alike, as keyword arguments.

    Both records go through it, so a field one of them gains later is not lost.
    """
    return {
        "model": _text(obj, "device_module"),
        "disk_type": _int(obj, "hdd_type"),
        "path": _text(obj, "disk_path"),
        "recordings_used_mib": _mib(obj, "video_used"),
        "recordings_capacity_mib": _mib(obj, "video_size"),
        "filesystem_used_mib": _mib(obj, "disk_used"),
        "data_partition_mib": _mib(obj, "data_partition_size"),
        "swap_mib": _mib(obj, "swap_size"),
        "temperature_c": _int(obj, "cur_temperate", *_TEMPERATURE_RANGE),
        "health": _int(obj, "health"),
        "work_status": _int(obj, "work_status"),
        "parted_status": _int(obj, "parted_status"),
        "wear_percent": _percent(obj, "eol_percent"),
        "station_used_percent": _percent(obj, "data_used_percent"),
        "label": _text(obj, "hdd_label"),
        "serial": _text(obj, "serial_number"),
    }


def _parse_disk(hdd: Mapping[str, Any]) -> DiskInfo | None:
    size = _mib(hdd, "disk_size_1024")
    nominal = _mib(hdd, "disk_size")
    common = _common(hdd)
    if not size and not nominal and common["path"] is None:
        return None
    system = _sum(_mib(hdd, "system_size"), _mib(hdd, "system_size_data"))
    return DiskInfo(
        size_mib=size or None,
        nominal_size_mib=nominal or None,
        used_mib=_sum(system, common["recordings_used_mib"]),
        system_mib=system,
        **common,
    )


def _parse_external(move: Mapping[str, Any]) -> DiskInfo | None:
    size = _mib(move, "disk_size")
    common = _common(move)
    if not size and common["path"] is None:
        return None
    return DiskInfo(size_mib=size or None, used_mib=common["filesystem_used_mib"], **common)


def _parse_emmc(emmc: Mapping[str, Any]) -> EmmcInfo:
    common = _common(emmc)
    return EmmcInfo(
        size_mib=_mib(emmc, "disk_size"),
        nominal_size_mib=_mib(emmc, "disk_nominal"),
        system_mib=_mib(emmc, "system_size"),
        used_mib=common["filesystem_used_mib"],
        **common,
    )


def parse_storage_info(body: Mapping[str, Any]) -> StorageInfo:
    """A :class:`StorageInfo` from a record's ``body``; never raises on odd content."""
    hdd = _object(body, "hdd_info")
    move = _object(body, "move_disk_info")
    emmc = _object(body, "emmc_info")
    return StorageInfo(
        storage_days=_int(body, "storage_days", 0),
        storage_events=_int(body, "storage_events", 0),
        continuous_video_hours=_int(body, "con_video_hours", 0),
        format_transaction=_text(body, "format_transaction"),
        format_error=_int(body, "format_errcode"),
        body_version=_int(body, "body_version"),
        disk=None if hdd is None else _parse_disk(hdd),
        external=None if move is None else _parse_external(move),
        emmc=None if emmc is None else _parse_emmc(emmc),
    )


#: The disk list's ``type`` of the built-in eMMC.
DISK_TYPE_EMMC: Final = "EMMC"


def _byte_count(obj: Mapping[str, Any], key: str) -> int | float | None:
    """A size in bytes; None when absent or not a size."""
    value = obj.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or not 0 <= value <= _MAX_MIB * MIB:
        return None
    return value


def _bytes_mib(obj: Mapping[str, Any], key: str) -> int | None:
    """A size in bytes as whole MiB (rounded down); None when absent or not a size."""
    value = _byte_count(obj, key)
    return None if value is None else int(value // MIB)


def _label_mib(obj: Mapping[str, Any], key: str) -> int | None:
    """A label size in decimal bytes as GB x 1024 (rounded down), the unit of the
    record's nominal size; None when absent or not a size."""
    value = _byte_count(obj, key)
    return None if value is None else int(value * 1024 // GB)


#: The ``disks`` field each medium's total comes from, as the app's storage screen
#: shows it: a disk's single-disk view reads ``capacity_1000``, the eMMC's local card
#: ``capacity_1024`` (both in bytes).
_TOTAL_KEY: Final[Mapping[type[StorageMedium], str]] = MappingProxyType(
    {DiskInfo: "capacity_1000", EmmcInfo: "capacity_1024"}
)


def _list_medium[M: StorageMedium](cls: type[M], entry: Mapping[str, Any]) -> M:
    """One ``disks`` entry of a disk list as ``cls``; see :func:`parse_disk_list`."""
    return cls(
        model=_text(entry, "model"),
        path=_text(entry, "dev_path"),
        size_mib=_bytes_mib(entry, _TOTAL_KEY[cls]),
        nominal_size_mib=_label_mib(entry, "capacity_1000"),
        used_mib=_bytes_mib(entry, "used_size"),
        system_mib=_bytes_mib(entry, "sys_data_size"),
        recordings_used_mib=_bytes_mib(entry, "video_data_size"),
        temperature_c=_int(entry, "temperature", *_TEMPERATURE_RANGE),
        label=_text(entry, "label"),
        serial=_text(entry, "serial"),
    )


def parse_disk_list(body: Mapping[str, Any]) -> StorageInfo:
    """A :class:`StorageInfo` from a disk-list reply's ``body`` (``1307`` / ``11020``).

    ``body.disks`` lists the media, each size in bytes (turned into MiB, rounded down):
    the entry whose ``type`` is ``"EMMC"`` becomes :attr:`StorageInfo.emmc`, the first
    other entry :attr:`StorageInfo.disk`, the disk the app's storage screen shows for a
    station in its single-disk mode. ``size_mib`` is the total that screen shows: a
    disk's ``capacity_1000``, the eMMC's ``capacity_1024`` (the screen divides the bytes
    by 2**30 and labels them GB, so ``size_gib`` is its figure). An empty list is a
    station without media (both None). An entry that is not an object is skipped, and
    an odd field reads None. Per medium it fills ``model``, ``path`` (``dev_path``),
    ``size_mib``, ``nominal_size_mib`` (``capacity_1000`` as GB x 1024), ``used_mib``
    (``used_size``), ``system_mib`` (``sys_data_size``), ``recordings_used_mib``
    (``video_data_size``), ``temperature_c``, ``label`` and ``serial``. The reply has no
    counterpart for the other fields, which stay None: the record-level figures,
    ``external`` (a second disk is not reported), and per medium ``disk_type``,
    ``health``, ``work_status``, ``parted_status`` (its type, health and status are
    texts), the wear and the station's use percentage, the recordings capacity, the
    file-system, data-partition and swap figures and the status group.

    A body without a ``disks`` list but with a positive ``totalSpace`` is the older
    firmware's form, which the app shows as one eMMC (:func:`_legacy_emmc`). Any other
    body raises :class:`~..exceptions.ProtocolError` (the app shows no disk then).
    """
    disks = body.get("disks")
    if not isinstance(disks, list):
        emmc = _legacy_emmc(body)
        if emmc is None:
            raise ProtocolError("the disk list carries neither a disks list nor a totalSpace")
        return StorageInfo(emmc=emmc)
    entries = [d for d in disks if isinstance(d, Mapping)]
    emmc_entry = next((d for d in entries if d.get("type") == DISK_TYPE_EMMC), None)
    disk_entry = next((d for d in entries if d.get("type") != DISK_TYPE_EMMC), None)
    return StorageInfo(
        disk=None if disk_entry is None else _list_medium(DiskInfo, disk_entry),
        emmc=None if emmc_entry is None else _list_medium(EmmcInfo, emmc_entry),
    )


def _legacy_figure(value: object) -> float | None:
    """A figure of the older disk-list form: MiB as a number or a numeric text, as the
    app reads it; None when it is not a finite size."""
    if isinstance(value, str):
        try:
            value = float(value)
        except ValueError:
            return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or not 0 <= value <= _MAX_MIB:
        return None
    return value


def _legacy_mib(value: object) -> int | None:
    """:func:`_legacy_figure` as whole MiB, after the app's rounding to bytes."""
    figure = _legacy_figure(value)
    return None if figure is None else round(figure * MIB) // MIB


def _legacy_emmc(body: Mapping[str, Any]) -> EmmcInfo | None:
    """The eMMC of a disk list in the older firmware's form, as the app maps it: a
    positive ``totalSpace`` (MiB) is the size, used is the total less ``freeSpace`` (none
    taken as 0, never below 0), ``videoSpace`` and ``sysSpace`` the recordings and system
    figures, ``status`` the raw status code (:attr:`StorageMedium.work_status`, ungrouped).
    None when ``totalSpace`` is not a positive figure."""
    total = _legacy_figure(body.get("totalSpace"))
    if total is None or total <= 0:
        return None
    total_bytes = round(total * MIB)
    free = _legacy_figure(body.get("freeSpace"))
    used_bytes = max(0, total_bytes - (0 if free is None else round(free * MIB)))
    return EmmcInfo(
        size_mib=total_bytes // MIB,
        used_mib=used_bytes // MIB,
        recordings_used_mib=_legacy_mib(body.get("videoSpace")),
        system_mib=_legacy_mib(body.get("sysSpace")),
        work_status=_int(body, "status"),
    )


#: The ``SDINFO_EX`` (1144) response payload: three little-endian ``int32``.
SD_INFO_LEN: Final = 12


def parse_sd_card_info(
    payload: bytes, *, group: Callable[[int], int] = sd_status_group
) -> EmmcInfo | None:
    """A device's local medium (SD card or built-in eMMC) from a ``SDINFO_EX`` (1144) frame.

    The device answers frame type 1144 with a 12-byte body (GCM-tagged but clear, like
    a receipt): three little-endian ``int32`` — a status code, the total size and the
    free size, in the device's own **MB** (base 1000, as the app formats them).
    ``used`` is ``total - free`` (the response carries no system reserve), and
    :attr:`~StorageMedium.used_percent` derives from it: the figure the eMMC diagnostic
    shows. The status is ``work_status``, its group ``status_group``: ``group`` of the
    status, the device model's grouping where the caller has one, else
    :func:`sd_status_group`. :attr:`~StorageMedium.usable` is False for a status other
    than normal or a total that is not positive, whose sizes are then None. None only
    for a body too short to be an answer.

    The field order is by observation: the free size never exceeds the total, so with a
    status of 0 the layout ``[status, total, free]`` is the only consistent reading of a
    live ``[0, 7140, 7108]`` (a T8170's ~8 GB eMMC).
    """
    if len(payload) < SD_INFO_LEN:
        return None
    status, total, free = struct.unpack_from("<3i", payload)
    status_group = group(status)
    if total <= 0:
        return EmmcInfo(work_status=status, status_group=status_group)
    free = max(min(free, total), 0)
    used = total - free
    return EmmcInfo(
        size_mib=total,
        used_mib=used,
        filesystem_used_mib=used,
        work_status=status,
        status_group=status_group,
    )


#: ``emmc_status`` / ``usb_status`` codes for which the app shows the medium as empty.
_HUB_STATUS_EMPTY: Final = frozenset({1, 26})


def _mb(obj: Mapping[str, Any], key: str) -> int | None:
    """A size the station sends as a JSON number (int or float), rounded; None when
    missing, negative or garbage."""
    value = obj.get(key)
    if isinstance(value, bool) or not isinstance(value, int | float):
        value = json_int(value)
    if value is None or not math.isfinite(value) or not 0 <= value <= _MAX_MIB:
        return None
    return round(value)


def _hub_medium[M: StorageMedium](
    cls: type[M], total: int | None, free: int | None, status: int | None
) -> M | None:
    if not total:
        return None
    free = total if status in _HUB_STATUS_EMPTY or free is None else min(free, total)
    used = total - free
    return cls(size_mib=total, used_mib=used, filesystem_used_mib=used, work_status=status)


def parse_hub_storage(obj: Mapping[str, Any]) -> StorageInfo | None:
    """A :class:`StorageInfo` from a :data:`CMD_HUB_STORAGE` ``0x0547`` JSON object, or
    None when ``obj`` is not one.

    ``payload`` (an object or a JSON string) carries ``emmc_total``, ``emmc_free``,
    ``hdd_total`` and ``hdd_free`` in the station's **MB** (the app shows them as MB,
    and as GB divided by 1000); they fill ``size_mib`` / ``used_mib`` as they come. The
    top level carries ``emmc_status``, ``usb_status`` (the disk's) and ``hdd_exist``.
    Like the app, a medium whose status is 1 or 26 counts as empty, and a disk counts
    only with ``hdd_total`` > 0 and ``hdd_exist`` 1 (or absent). Each status becomes
    the medium's ``work_status``, ungrouped (``status_group`` None): the app reads these
    codes only as empty or not, never through the ``SDINFO_EX`` grouping.
    """
    if json_int(obj.get("cmd")) != CMD_HUB_STORAGE:
        return None
    payload = obj.get("payload")
    if isinstance(payload, str):
        try:
            payload = loads_json(payload)
        except ProtocolError:
            return None
    if not isinstance(payload, Mapping):
        return None
    emmc = _hub_medium(
        EmmcInfo, _mb(payload, "emmc_total"), _mb(payload, "emmc_free"), _int(obj, "emmc_status")
    )
    disk = None
    if _int(obj, "hdd_exist") in (None, 1):
        disk = _hub_medium(
            DiskInfo, _mb(payload, "hdd_total"), _mb(payload, "hdd_free"), _int(obj, "usb_status")
        )
    return StorageInfo(emmc=emmc, disk=disk)


def result_code(obj: Mapping[str, Any]) -> int:
    """A storage reply's result code: ``mIntRet`` or ``code`` (absent = 0, not an
    integer = -1)."""
    for key in ("mIntRet", "code"):
        if key in obj:
            parsed = json_int(obj[key])
            return -1 if parsed is None else parsed
    return 0


@dataclass(frozen=True, slots=True)
class StorageRecord:
    """A ``1307`` / ``11001`` reply: its result code and its ``body`` (None when absent)."""

    code: int
    body: Mapping[str, Any] | None


def storage_record(obj: Mapping[str, Any]) -> StorageRecord | None:
    """The storage record in a ``0x0547`` JSON object, or None when it is not one.

    ``payload`` may arrive as an object or as a JSON string. The result code is
    ``mIntRet`` (or ``code``; absent = 0); a code that is not an integer is -1.
    """
    if json_int(obj.get("cmd")) != CMD_STORAGE:
        return None
    payload = obj.get("payload")
    if isinstance(payload, str):
        try:
            payload = loads_json(payload)
        except ProtocolError:
            return None
    if not isinstance(payload, Mapping) or json_int(payload.get("cmd")) != STORAGE_QUERY_INFO:
        return None
    return StorageRecord(result_code(payload), _object(payload, "body"))


def disk_list_record(obj: Mapping[str, Any]) -> StorageRecord | None:
    """The disk-list reply in a ``0x0547`` JSON object (``1307`` whose ``payload.cmd`` is
    :data:`STORAGE_GET_DISK_INFO`), or None when it is not one.

    ``payload`` and its ``body`` may each arrive as an object or as a JSON string; a
    ``body`` that is neither is None. Without a ``body`` (absent, null, empty) the
    payload itself is the body, as the app reads ``resp.body || resp``. The result code
    is read as for :func:`storage_record`.
    """
    if json_int(obj.get("cmd")) != CMD_STORAGE:
        return None
    payload = _json_object(obj.get("payload"))
    if payload is None or json_int(payload.get("cmd")) != STORAGE_GET_DISK_INFO:
        return None
    raw = payload.get("body")
    body = payload if raw is None or raw is False or raw in ("", 0) else _json_object(raw)
    return StorageRecord(result_code(payload), body)


def _json_object(value: object) -> Mapping[str, Any] | None:
    """``value`` as an object: as it is, or parsed from a JSON string; else None."""
    if isinstance(value, str):
        try:
            value = loads_json(value)
        except ProtocolError:
            return None
    return value if isinstance(value, Mapping) else None
