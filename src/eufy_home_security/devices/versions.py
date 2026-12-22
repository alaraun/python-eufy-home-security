"""Firmware version comparison as the eufy app's thing-description conditions do it.

A version is split on ``.``; each side's leading run of numeric parts (a part counts when
it is an integer after dropping trailing ASCII letters, ``"9h"`` -> 9) is compared field by
field as 32-bit integers, a missing or non-numeric field counting as 0. Equal so far, the
parts after the longer run decide: a side with parts left over is bigger than one without;
both with parts, the last integer part of each is compared when the parts before it are
equal. A missing version (``""``) compares as 0 everywhere. **[declared: eufy app]**
Pure functions: no I/O.
"""

from __future__ import annotations

import re
from typing import Final

_TRAILING_LETTERS: Final = re.compile(r"[a-zA-Z]+$")
_INTEGER: Final = re.compile(r"[+-]?\d{1,64}")  # int() raises on thousands of digits
_INT_MIN: Final = -(2**31)
_INT_MAX: Final = 2**31 - 1


def _int_or_none(part: str) -> int | None:
    """``part`` as a 32-bit integer (optional sign, up to 64 digits), or None."""
    if not _INTEGER.fullmatch(part):
        return None
    value = int(part)
    return value if _INT_MIN <= value <= _INT_MAX else None


def _field(part: str) -> int | None:
    return _int_or_none(_TRAILING_LETTERS.sub("", part))


def _numeric_run(parts: list[str]) -> int:
    for i, part in enumerate(parts):
        if _field(part) is None:
            return i
    return len(parts)


def _fields(a: str, b: str) -> tuple[list[str], list[str], int]:
    left, right = a.split("."), b.split(".")
    return left, right, max(_numeric_run(left), _numeric_run(right))


def _at(parts: list[str], i: int) -> int:
    return _field(parts[i] if i < len(parts) else "0") or 0


def _last_int(parts: list[str]) -> int:
    """Index of the last part that is an integer as written, or -1."""
    for i in range(len(parts) - 1, -1, -1):
        if _int_or_none(parts[i]) is not None:
            return i
    return -1


def version_bigger_than(a: str, b: str) -> bool:
    """Whether version ``a`` is strictly bigger than ``b``."""
    left, right, run = _fields(a, b)
    for i in range(run):
        diff = (_at(left, i) - _at(right, i) - _INT_MIN) % 2**32 + _INT_MIN  # int32 wrap
        if diff:
            return diff > 0
    rest_a, rest_b = left[run:], right[run:]
    if not rest_a or not rest_b:
        return bool(rest_a)
    i, j = _last_int(rest_a), _last_int(rest_b)
    if (rest_a[:i] if i >= 0 else rest_a) != (rest_b[:j] if j >= 0 else rest_b):
        return False
    return (int(rest_a[i]) if i >= 0 else 0) > (int(rest_b[j]) if j >= 0 else 0)


def version_equals(a: str, b: str) -> bool:
    """Whether versions ``a`` and ``b`` are equal."""
    left, right, run = _fields(a, b)
    if any(_at(left, i) != _at(right, i) for i in range(run)):
        return False
    return left[run:] == right[run:]


_BUILD: Final = re.compile(r"[0-9.]+")


def _build_number(version: str) -> int:
    text = version.replace(" ", "")
    run = _BUILD.match(text)
    return _int_or_none((run.group() if run else text).replace(".", "")) or 0


def remote_build_reached(version: str, threshold: str) -> bool:
    """Whether ``version`` reaches ``threshold`` as the app gates a feature that compares the
    digits as one number: spaces dropped, cut at the first character that is no digit or
    dot, dots dropped (``"3.4.2.6h"`` -> 3426), so the fields are not compared one by one.
    False when either side is empty, 0 or does not parse. **[declared: eufy app]**"""
    left, right = _build_number(version), _build_number(threshold)
    return bool(left and right) and left >= right


_REMOTE_DROP: Final = re.compile(r"[^0-9.]")


def _remote_fields(version: str) -> list[int] | None:
    parts = _REMOTE_DROP.sub("", version).split(".")
    while parts and not parts[-1]:
        parts.pop()  # a trailing dot splits off nothing
    if not parts:
        return None
    fields = [_int_or_none(p) for p in parts]
    return None if any(f is None for f in fields) else [f for f in fields if f is not None]


def remote_version_at_least(version: str, threshold: str) -> bool:
    """Whether ``version`` reaches ``threshold`` as the app compares a device firmware with a
    Remote Config version: every character but digits and dots dropped, fields compared as
    integers with missing ones 0; False when either side is empty or has a field that does
    not parse. **[declared: eufy app]**"""
    left, right = _remote_fields(version), _remote_fields(threshold)
    if left is None or right is None:
        return False
    width = max(len(left), len(right))
    left += [0] * (width - len(left))
    right += [0] * (width - len(right))
    return left >= right
