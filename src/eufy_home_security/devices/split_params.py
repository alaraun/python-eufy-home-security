"""A parameter that holds two settings in one number.

The number is ``low + by * high``: the low part is one setting's choice, the high part the
other's. A doorbell's 1705 holds the streaming quality (0-3) and, times 5, whether the
video encoding format is High (0 or 1), so 7 is Medium with High encoding. A write sets one
part and keeps the other. Declared (eufy app); see docs/reference/models-schema.md
§ Split reads.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

__all__ = ["PARTS", "SplitPart", "split_part"]

#: The parts of the number, in the order of :attr:`SplitPart.sizes`.
PARTS: Final = ("low", "high")
_NUMBER: Final = re.compile(r"0|[1-9][0-9]{0,8}")


@dataclass(frozen=True, slots=True)
class SplitPart:
    """One setting's part (:data:`PARTS`) of a number ``low + by * high``; ``sizes`` counts
    the values of the low and of the high part (each from 0)."""

    by: int
    sizes: tuple[int, int]
    part: str

    def _parts(self, raw: str) -> list[int] | None:
        """``[low, high]`` of a stored value; None for one that is no number (as the device
        writes it, without sign, blanks or leading zeros) or holds no such pair."""
        if not _NUMBER.fullmatch(raw):
            return None
        high, low = divmod(int(raw), self.by)
        return [low, high] if low < self.sizes[0] and high < self.sizes[1] else None

    def own(self, raw: str) -> int | None:
        """This part of a stored value; None when the value does not hold the two parts."""
        parts = self._parts(raw)
        return None if parts is None else parts[PARTS.index(self.part)]

    def merge(self, raw: str | None, value: int) -> int:
        """The stored value with this part set to ``value`` and the other kept; None (not
        reported) counts as 0, as in the eufy app. ValueError for a stored value that does
        not hold the two parts, or a ``value`` the part does not have."""
        parts = self._parts("0" if raw is None else raw)
        if parts is None:
            raise ValueError(f"the stored value {raw!r} does not hold the two settings")
        index = PARTS.index(self.part)
        if value not in range(self.sizes[index]):
            raise ValueError(f"{value!r} is no value of the {self.part} part")
        parts[index] = value
        return parts[0] + self.by * parts[1]


def split_part(raw: Any) -> SplitPart:
    """The ``{by, part, sizes}`` object of a settings file; ValueError for another shape."""
    if not isinstance(raw, Mapping) or set(raw) != {"by", "part", "sizes"}:
        raise ValueError(f"split is not {{by, part, sizes}}: {raw!r}")
    by, part, sizes = raw["by"], raw["part"], raw["sizes"]
    if part not in PARTS:
        raise ValueError(f"split part {part!r} is not one of {list(PARTS)}")
    if not isinstance(sizes, list) or len(sizes) != len(PARTS) or not all(map(_count, sizes)):
        raise ValueError(f"split sizes {sizes!r} are not two counts")
    if not _count(by) or by < sizes[0]:
        raise ValueError(f"split by {by!r} does not clear the low part of {sizes[0]} values")
    return SplitPart(by, (sizes[0], sizes[1]), part)


def _count(raw: object) -> bool:
    return type(raw) is int and raw > 0
