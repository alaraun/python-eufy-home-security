"""A radar doorbell's detection zone: how far it detects at each of eight angles.

The device keeps the zone in one parameter as JSON text ``{"block_list": [row, ...],
"model": mode}`` (2705 on a T8213). Each of the five rows stands for a distance step
(1-5) and names the angles A-H (bits 0-7) that detect at least that far: a row naming
every angle is written 0, one naming none 65535, any other 65280 plus the bits of the
angles it leaves out. An angle's distance is the last row naming it (0: none). ``model``
is the mode: Standard (one distance for every angle) or Advanced (one per angle). The
eufy app's settings screen writes the whole zone: a mode switch the default zone with the
new mode, a distance the stored zone with that distance set (every angle, or the one
angle picked) and its mode kept. Declared (eufy app); see docs/protocol/commands.md
§ Radar zone.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

from ..p2p._json import parse_json

__all__ = [
    "ADVANCED_MODE",
    "ANGLES",
    "DEFAULT_ZONE",
    "DISTANCES",
    "MODES",
    "STANDARD_MODE",
    "STANDARD_SHOWN_ANGLE",
    "RadarZone",
    "decode_rows",
    "encode_rows",
    "parse_zone",
    "zone_distance",
    "zone_mode",
]

#: The angles of the zone, as the app's area picker names them (A = bit 0).
ANGLES: Final = ("A", "B", "C", "D", "E", "F", "G", "H")
#: The distance steps a write sets (one row each).
DISTANCES: Final = (1, 2, 3, 4, 5)
STANDARD_MODE: Final = 0
ADVANCED_MODE: Final = 1
#: The modes the app's mode list offers, in its order.
MODES: Final = (STANDARD_MODE, ADVANCED_MODE)
#: The angle whose distance the Standard read shows (the app's screen shows angle D's).
STANDARD_SHOWN_ANGLE: Final = 4
_FULL_ROW: Final = 0
_EMPTY_ROW: Final = 0xFFFF
_ROW_BASE: Final = 0xFF00
_ANGLE_BITS: Final = 0xFF
_QUOTED_INT: Final = re.compile(r"-?\d+")


@dataclass(frozen=True, slots=True)
class RadarZone:
    """A stored zone: its rows (``block_list``) and its mode (``model``)."""

    block_list: tuple[int, ...]
    mode: int

    def distances(self) -> tuple[int, ...]:
        """Each angle's distance, A first (0: in no row)."""
        return decode_rows(self.block_list)

    def with_distance(self, distance: int, angle: int | None) -> RadarZone:
        """This zone with ``distance`` set at ``angle`` (1-8: A-H) or, for None, at every
        angle; the other angles and the mode kept. ValueError outside 1-5 or A-H."""
        if distance not in DISTANCES:
            raise ValueError(f"radar distance {distance!r} is not one of {list(DISTANCES)}")
        if angle is not None:
            _check_angle(angle)
        current = list(self.distances())
        for i in range(len(ANGLES)):
            if angle is None or i == angle - 1:
                current[i] = distance
        return RadarZone(encode_rows(current), self.mode)

    def body(self) -> dict[str, Any]:
        """The JSON object the device stores and a write sends, rows first."""
        return {"block_list": list(self.block_list), "model": self.mode}


#: The zone a device without a stored one has: Standard, every angle at 3.
DEFAULT_ZONE: Final = RadarZone(
    (_FULL_ROW, _FULL_ROW, _FULL_ROW, _EMPTY_ROW, _EMPTY_ROW), STANDARD_MODE
)


def encode_rows(distances: Sequence[int]) -> tuple[int, ...]:
    """The five rows of per-angle ``distances`` (A first)."""
    rows = []
    for step in DISTANCES:
        mask = sum(1 << i for i, d in enumerate(distances) if d >= step)
        # no angle gives 65535 (the empty row) here too
        rows.append(_FULL_ROW if mask == _ANGLE_BITS else (mask ^ _ANGLE_BITS) + _ROW_BASE)
    return tuple(rows)


def decode_rows(block_list: Sequence[int]) -> tuple[int, ...]:
    """Each angle's distance in ``block_list``: the last row naming it (0: none). A row
    names an angle whose bit is clear (65280 names every angle, as 0 does)."""
    out = [0] * len(ANGLES)
    for step, row in enumerate(block_list, start=1):
        named = row ^ _EMPTY_ROW
        for i in range(len(ANGLES)):
            if named >> i & 1:
                out[i] = step
    return tuple(out)


def _check_angle(angle: int) -> None:
    if isinstance(angle, bool) or not 1 <= angle <= len(ANGLES):
        raise ValueError(f"radar angle {angle!r} is not 1-{len(ANGLES)} (A-H)")


def _whole(raw: object) -> int | None:
    """A JSON integer as the app's parser takes one: a whole number or its quoted digits."""
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, float) and raw.is_integer():
        return int(raw)
    if isinstance(raw, str) and _QUOTED_INT.fullmatch(raw):
        return int(raw)
    return None


def parse_zone(raw: str | None) -> RadarZone:
    """The zone a stored value holds, as the eufy app reads it: the default zone for an
    unreported, empty or unreadable value (no JSON object, a row or mode that is no
    integer); a missing or null list is the default list, a missing or null mode
    Standard."""
    if not raw:
        return DEFAULT_ZONE
    try:
        found = parse_json(raw)
    except ValueError:
        return DEFAULT_ZONE
    if not isinstance(found, dict):
        return DEFAULT_ZONE
    rows: tuple[int, ...] = DEFAULT_ZONE.block_list
    listed = found.get("block_list")
    if listed is not None:
        if not isinstance(listed, list):
            return DEFAULT_ZONE
        parsed = [_whole(r) for r in listed]
        if any(r is None for r in parsed):
            return DEFAULT_ZONE
        rows = tuple(r for r in parsed if r is not None)
    mode = 0
    if found.get("model") is not None:
        whole = _whole(found["model"])
        if whole is None:
            return DEFAULT_ZONE
        mode = whole
    return RadarZone(rows, mode)


def zone_distance(raw: str | None, angle: int | None) -> int:
    """The distance a stored zone gives ``angle`` (1-8: A-H), or for None the Standard
    distance (:data:`STANDARD_SHOWN_ANGLE`'s); 0 when no row names the angle."""
    if angle is not None:
        _check_angle(angle)
    shown = STANDARD_SHOWN_ANGLE if angle is None else angle
    return parse_zone(raw).distances()[shown - 1]


def zone_mode(raw: str | None) -> int:
    """The mode a stored zone shows in the app's mode list: its mode moved into
    :data:`MODES` (below the first: the first, past the last: the last), Standard for
    an unreported or unreadable zone (:func:`parse_zone`)."""
    return min(max(parse_zone(raw).mode, MODES[0]), MODES[-1])
