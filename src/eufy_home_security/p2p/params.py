"""Parameter-dump model.

The station's PARAM_NOTIFY (0x044F) frames carry a JSON object whose ``params``
list interleaves the parameters of every device in the home, each tagged with a
``dev_type``: 255 is the station itself (guard mode, storage, firmware, LAN IP),
and 0/1/… are the paired sub-devices (cameras, sensors), each with its own
battery, RSSI and name. Flattening would collapse per-device values (three
different battery params), so a dump is grouped by ``dev_type``. A second list,
:data:`BYPASS_KEY`, adds a paired device's own params under its channel. A device that is
its own station uses other labels, all of them its own (:class:`OwnBlocks`).

:class:`ParamDump` is a mutable accumulator: several frames merge into one view.
"""

from __future__ import annotations

import base64
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any

from ..models import STATION_CHANNEL, GuardMode
from ._json import json_int

#: param_type of the selected guard mode (a string int), reported on the station's
#: dev_type (== its channel, 255): 2 while Schedule is selected. The arming command
#: uses the same id (``messages.CMD_SET_ARMING`` is derived from this).
GUARD_MODE_PARAM = 1224
#: param_type of the effective guard mode, the mode in force (the app's
#: ``GET_ALARM_MODE``): a schedule slot's mode while Schedule is selected, else equal
#: to :data:`GUARD_MODE_PARAM`. The ``0x047F`` report carries the same value.
ACTIVE_MODE_PARAM = 1151
#: The dump's second list: a paired device's own params (``channel``, ``device_sn``,
#: ``param_type``, base64 ``param_value``) that the station's ``params`` table lacks,
#: such as a T8170's 2730/2731 qualities behind a HomeBase 3. The eufy app reads both.
BYPASS_KEY = "db_bypass_str"
#: Frame-level (not per-param) fields worth keeping.
_META_KEYS = ("main_sw_version", "sec_sw_version", "hb_bind_type", "app_cloud_encrypt")
#: Every top-level key :meth:`ParamDump.ingest` reads; any other lands in
#: :attr:`ParamDump.unread`.
READ_KEYS: frozenset[str] = frozenset({"params", BYPASS_KEY, *_META_KEYS})


class OwnBlocks:
    """How the dump of a device that is its own station is filed.

    Its labels vary: its cloud ``device_type`` (T8170), 1000 (T8442), 0 and 1000 (T8360),
    255. All are its own but the channels of its paired devices [declared: eufy app], and
    are filed under the station (255) and under its own channel. 255 wins under 255, any
    other label under the channel; between those others the last entry of an id wins.

    In one object with a label that is surely the device's (:meth:`names_it`), a number
    that may be an unlisted device's channel (:meth:`is_stranger`) keeps its own block.
    """

    def __init__(
        self, targets: Sequence[int], *, known: Iterable[int] = (), paired: Iterable[int] = ()
    ) -> None:
        self.targets = tuple(targets)
        #: Labels expected of this device (its cloud ``device_type``, 255).
        self.known = frozenset({STATION_CHANNEL, *known})
        #: Channels of the devices paired to it; their blocks are theirs.
        self.paired = frozenset(paired)
        self._station_ids: set[int] = set()
        self._device_ids: set[int] = set()

    def forget(self) -> None:
        """Drop which ids came under which label (a new link, another list of paired devices)."""
        self._station_ids.clear()
        self._device_ids.clear()

    def names_it(self, label: int | None) -> bool:
        """Whether ``label`` is surely the device's: 255, its cloud ``device_type``, or a
        number no channel can have (1000)."""
        return (
            label is not None
            and label not in self.paired
            and (label in self.known or label > STATION_CHANNEL)
        )

    def is_stranger(self, label: int) -> bool:
        """Whether ``label`` may be the channel of a device paired since the last cloud list."""
        return 0 <= label < STATION_CHANNEL and label not in self.known.union(self.targets)

    def blocks(self, label: int) -> tuple[int, ...]:
        """The blocks ``label`` reports for, whichever ids it carries."""
        if label in self.paired:
            return (label,)
        if label == STATION_CHANNEL:
            return (STATION_CHANNEL,)
        return tuple(t for t in self.targets if t not in self.paired)

    def file(self, label: int, pid: int) -> tuple[int, ...]:
        """The blocks the value of ``pid`` under ``label`` goes to; remembers its label."""
        if label in self.paired:
            return (label,)
        station = label == STATION_CHANNEL
        (self._station_ids if station else self._device_ids).add(pid)
        return tuple(
            t
            for t in self.targets
            if t not in self.paired
            and (
                pid not in (self._device_ids if station else self._station_ids)
                or station == (t == STATION_CHANNEL)
            )
        )


class ParamDump:
    """Accumulates decoded 0x044F parameter objects, grouped by ``dev_type``."""

    def __init__(self) -> None:
        self.devices: dict[int, dict[int, str]] = {}
        self.meta: dict[str, Any] = {}
        #: Each ingested object as decoded, in arrival order.
        self.received: list[Mapping[str, Any]] = []
        #: Top-level keys outside :data:`READ_KEYS`, with the last value received.
        self.unread: dict[str, Any] = {}
        #: Labels of an own station's blocks that name neither the station nor its cloud
        #: ``device_type`` (see :class:`OwnBlocks`).
        self.relabelled: set[int] = set()
        #: The blocks the dump reported for. An own station's channel is missing here while
        #: only values labelled 255 fill it: its own block may still follow.
        self.reported: set[int] = set()

    def ingest(
        self,
        obj: Mapping[str, Any],
        *,
        aliases: Mapping[int, Sequence[int]] | None = None,
        own: OwnBlocks | None = None,
    ) -> int:
        """Merge one decoded 0x044F object; return the number of params merged.

        ``aliases`` files a block under other ``dev_type`` values instead of its own: a
        standalone device's block (labelled its cloud ``device_type``) goes under the
        station (255) and the device's own channel (see :func:`standalone_aliases`).
        ``own`` files the dump of a device that is its own station instead (see
        :class:`OwnBlocks`); ``aliases`` is not read then.

        Tolerant of malformed dumps: a non-list ``params``, a non-object entry, an
        id that is not an int or decimal string, or a value that is not a string
        or int is skipped. Int values are stored as their decimal string. ``obj`` is
        kept in :attr:`received`; its keys outside :data:`READ_KEYS` in :attr:`unread`.
        """
        self.received.append(obj)
        for key, extra in obj.items():
            if key not in READ_KEYS:
                self.unread[key] = extra
        params = obj.get("params")
        if not isinstance(params, list):
            params = []
        merged = 0
        taken: set[tuple[int, int]] = set()
        named = own is not None and any(
            own.names_it(json_int(p.get("dev_type", 0))) for p in params if isinstance(p, Mapping)
        )

        def targets(label: int, pid: int) -> Sequence[int]:
            if own is None:
                blocks = (aliases or {}).get(label, (label,))
                self.reported.update(blocks)
                return blocks
            if named and own.is_stranger(label):
                self.reported.add(label)
                return (label,)
            self.reported.update(own.blocks(label))
            if label not in own.known | own.paired:
                self.relabelled.add(label)
            return own.file(label, pid)

        for param in params:
            if not isinstance(param, Mapping):
                continue
            pid = json_int(param.get("param_type"))
            dev = json_int(param.get("dev_type", 0))
            value = param.get("param_value")
            if pid is None or dev is None:
                continue
            if isinstance(value, int) and not isinstance(value, bool):
                value = str(value)
            elif not isinstance(value, str):
                continue
            for target in targets(dev, pid):
                self.devices.setdefault(target, {})[pid] = value
                taken.add((target, pid))
            merged += 1
        named = True  # a bypass entry names a channel, whatever the labels beside it
        merged += self._ingest_bypass(obj.get(BYPASS_KEY), targets, taken)
        for key in _META_KEYS:
            if key in obj:
                self.meta[key] = obj[key]
        return merged

    def _ingest_bypass(
        self,
        entries: object,
        targets: Callable[[int, int], Sequence[int]],
        taken: set[tuple[int, int]],
    ) -> int:
        """Merge :data:`BYPASS_KEY` entries: a paired device's own params, by channel.

        Each value is base64 of the param's string and is stored decoded. An entry
        without an int channel and id, or whose value is not base64 of UTF-8 text, is
        skipped; an id this object's ``params`` already set for that channel keeps the
        ``params`` value.
        """
        if not isinstance(entries, list):
            return 0
        merged = 0
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            pid = json_int(entry.get("param_type"))
            channel = json_int(entry.get("channel"))
            raw = entry.get("param_value")
            if pid is None or channel is None or not isinstance(raw, str):
                continue
            try:
                value = base64.b64decode(raw, validate=True).decode()
            except (ValueError, UnicodeDecodeError):
                continue
            for target in targets(channel, pid):
                if (target, pid) not in taken:
                    self.devices.setdefault(target, {})[pid] = value
            merged += 1
        return merged

    @property
    def station(self) -> dict[int, str]:
        """The station's own parameters (dev_type 255)."""
        return self.devices.get(STATION_CHANNEL, {})

    @property
    def guard_mode(self) -> GuardMode | int | None:
        """The selected guard mode: param 1224 on the station, else on any device.

        Returns a :class:`GuardMode` when the code is a known member, the raw int
        when it is not, and None when no device reports param 1224.
        """
        return self._mode(GUARD_MODE_PARAM)

    @property
    def active_mode(self) -> GuardMode | int | None:
        """The effective guard mode (param 1151), by the rule of :attr:`guard_mode`."""
        return self._mode(ACTIVE_MODE_PARAM)

    def _mode(self, param: int) -> GuardMode | int | None:
        for params in (self.station, *self.devices.values()):
            code = json_int(params.get(param))
            if code is None:
                continue
            try:
                return GuardMode(code)
            except ValueError:
                return code
        return None

    def flatten(self) -> dict[tuple[int, int], str | None]:
        """Every parameter as ``{(dev_type, param_type): value}``."""
        return {
            (dev, pid): value
            for dev, params in self.devices.items()
            for pid, value in params.items()
        }


def standalone_aliases(device_type: int, channel: int) -> dict[int, tuple[int, ...]]:
    """Where a standalone device's block goes: under the station (255) and its channel.

    A T8170 labels every parameter with its cloud ``device_type`` (48), where a HomeBase
    labels its own with 255 and each paired device's with that device's channel. Filing
    the block under both keeps one shape for consumers: the guard mode and the station
    state read 255, the device's battery, signal and settings read its channel.
    """
    return {device_type: (STATION_CHANNEL, channel)}
