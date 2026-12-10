"""A doorbell's MiniBase Chimes, as the eufy app's MiniBase Chime screen shows and writes them.

The doorbell stores one list of chime entries (the setting
:data:`~.model_settings.CHIME_SETTING`): per chime its switch, ringtone and volume. The
screen lists the chimes the account owns, each with its stored entry or a new one, and a
change of one chime writes the whole list back (:func:`merged_chimes`). The rules (the
tones, each chime product's volume range and route, the chimes a doorbell leaves out, a
doorbell's limit of enabled chimes) are generated data (``scripts/gen_chimes.py``).
Declared (eufy app), not tested on hardware. See ``docs/how-to/home-assistant.md``
§ MiniBase Chimes.
"""

from __future__ import annotations

import math
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, Protocol

from .._logging import redact, redact_serial
from . import _chime_data as _data
from .support import Evidence, Support

__all__ = [
    "CHIME_TONES",
    "VOLUME_MIN",
    "ChimeDevice",
    "ChimeProduct",
    "MiniBaseChime",
    "association_blocked",
    "association_limit",
    "chime_devices",
    "chime_product",
    "chimes_from",
    "default_volume",
    "handler_entry",
    "merged_chimes",
    "screen_entries",
    "stored_chimes",
]

CHIME_TONES: Final[Mapping[int, str]] = MappingProxyType(dict(_data.TONES))
"""The ringtones a chime takes (the entry's ``voice_type``) and their labels."""
VOLUME_MIN: Final[int] = _data.VOLUME_MIN
"""The lowest volume of every chime."""

_DECLARED: Final = Evidence(
    Support.DECLARED,
    "declared (eufy app): the doorbell's chime list as the app's MiniBase Chime screen writes "
    "it; not tested on hardware",
)
_MISSING: Final[Any] = object()  # a member the entry does not carry
_DIGITS: Final = re.compile(r"-?[0-9]+")
_UNSET_VOLUME: Final = 13  # the handler's volume for an entry without a readable one


class ChimeDevice(Protocol):
    """The device-list fields a chime is listed by (a :class:`~..cloud.models.CloudDevice`)."""

    @property
    def device_sn(self) -> str: ...

    @property
    def name(self) -> str: ...

    @property
    def account_is_owner(self) -> bool: ...

    @property
    def mac_address(self) -> str | None: ...


@dataclass(frozen=True, slots=True)
class ChimeProduct:
    """A chime product the screen lists, matched by its serial's prefix ``code``."""

    code: str
    volume_max: int
    repeater: bool
    """The app writes such a chime to its repeater before the doorbell's list, a path the
    library does not send: its entry is listed but not written."""


_PRODUCTS: Final[tuple[ChimeProduct, ...]] = tuple(
    ChimeProduct(code, int(rule["volume_max"]), bool(rule["repeater"]))
    for code, rule in _data.CHIMES.items()
)


@dataclass(frozen=True, slots=True, kw_only=True, repr=False)
class MiniBaseChime:
    """One chime of a doorbell's MiniBase Chime screen.

    ``chime_sn`` (with ``doorbell_sn``) identifies it; ``name`` is the chime's device name.
    ``enabled``, ``tone`` (a key of ``tones``) and ``volume`` (``volume_min`` to
    ``volume_max``) are the doorbell's stored entry for it, or the screen's starting values
    (off, tone 0, half the range) while it has none (``stored`` False); all three are None
    before the doorbell has reported its list, and ``tone`` is None for a stored tone that
    is not one of ``tones``. ``writable`` is False for a chime the app writes through its
    repeater first: listed, but not written by the library. ``evidence`` grades the write.
    """

    doorbell_sn: str
    chime_sn: str
    product_code: str
    name: str
    enabled: bool | None
    tone: int | None
    volume: int | None
    volume_min: int
    volume_max: int
    stored: bool
    writable: bool
    tones: Mapping[int, str] = CHIME_TONES
    evidence: Evidence = _DECLARED

    @property
    def tone_label(self) -> str | None:
        """The label of ``tone``; None when it is None."""
        return None if self.tone is None else self.tones.get(self.tone)

    def __repr__(self) -> str:
        """Serials redacted, the name masked: a descriptor lands in logs and diagnostics."""
        return (
            f"MiniBaseChime(doorbell_sn={redact_serial(self.doorbell_sn)!r}, "
            f"chime_sn={redact_serial(self.chime_sn)!r}, product_code={self.product_code!r}, "
            f"name={redact(self.name)!r}, enabled={self.enabled!r}, tone={self.tone!r}, "
            f"volume={self.volume!r}, stored={self.stored!r}, writable={self.writable!r})"
        )


def chime_product(serial: str) -> ChimeProduct | None:
    """The chime product whose code ``serial`` starts with; None for any other device."""
    return next((p for p in _PRODUCTS if serial.startswith(p.code)), None)


def default_volume(volume_max: int) -> int:
    """A new entry's volume: half the range, a half rounded up."""
    return math.floor(volume_max / 2 + 0.5)


def association_limit(doorbell_code: str | None) -> int | None:
    """How many chimes the doorbell model takes enabled at once; None for no limit."""
    return _data.DOORBELLS.get(doorbell_code or "")


def chime_devices(doorbell_sn: str, devices: Iterable[ChimeDevice]) -> tuple[ChimeDevice, ...]:
    """The chimes the doorbell ``doorbell_sn`` lists: the devices the account owns whose
    serial names a chime product, without the products the doorbell leaves out, ordered by
    serial (a digit run compared as a number)."""
    hidden = tuple(
        code
        for prefix, codes in _data.EXCLUDED.items()
        if doorbell_sn.startswith(prefix)
        for code in codes
    )
    found: dict[str, ChimeDevice] = {}
    for device in devices:
        serial = device.device_sn
        if (
            device.account_is_owner
            and chime_product(serial) is not None
            and not serial.startswith(hidden)
        ):
            found.setdefault(serial, device)
    return tuple(found[s] for s in sorted(found, key=_serial_key))


def _serial_key(serial: str) -> tuple[tuple[int, int, str], ...]:
    return tuple(
        (0, int(part), "") if part.isdigit() else (1, 0, part.lower())
        for part in re.split(r"([0-9]+)", serial)
        if part
    )


def stored_chimes(value: object) -> list[dict[str, Any]]:
    """The entries of a decoded chime list (``{"chimes": [...]}``); an entry that is no
    object is left out, and anything else reads as no entries."""
    chimes = value.get("chimes") if isinstance(value, Mapping) else None
    if not isinstance(chimes, list):
        return []
    return [dict(entry) for entry in chimes if isinstance(entry, Mapping)]


def screen_entries(
    stored: Sequence[Mapping[str, Any]], devices: Sequence[ChimeDevice]
) -> list[dict[str, Any]]:
    """Each listed chime's entry, in the order of ``devices``: its stored one (the first
    with its serial) with the volume kept within the chime's range and a missing MAC filled
    from the device, else a new one: off, tone 0, half the range, the device's MAC."""
    entries: list[dict[str, Any]] = []
    for device in devices:
        product = chime_product(device.device_sn)
        if product is None:
            continue
        mac = device.mac_address or ""
        found = next((e for e in stored if e.get("chime_sn") == device.device_sn), None)
        if found is None:
            entries.append(
                {
                    "chime_mac": mac,
                    "chime_sn": device.device_sn,
                    "enable": 0,
                    "volume": default_volume(product.volume_max),
                    "voice_type": 0,
                    "is_play": 0,
                    "trigger_type": 1,
                }
            )
            continue
        entry = {**found, "volume": _clamped(found.get("volume"), product)}
        if not entry.get("chime_mac"):
            entry["chime_mac"] = mac
        entries.append(entry)
    return entries


def _clamped(volume: object, product: ChimeProduct) -> int:
    number = _to_int(volume, None)
    if number is None:
        return default_volume(product.volume_max)
    return min(max(number, VOLUME_MIN), product.volume_max)


def merged_chimes(
    stored: Sequence[Mapping[str, Any]],
    entries: Sequence[Mapping[str, Any]],
    chime_sn: str,
    changes: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """The list a change of one chime writes: the stored entries of chimes not in
    ``entries`` (the listed ones) first, then ``entries`` with ``changes`` applied to
    ``chime_sn``'s; every entry but the changed one with ``is_play`` 0, and each in the
    handler's form (:func:`handler_entry`)."""
    listed = {entry.get("chime_sn") for entry in entries}
    kept = [{**e, "is_play": 0} for e in stored if e.get("chime_sn") not in listed]
    shown = [
        {**e, **changes} if e.get("chime_sn") == chime_sn else {**e, "is_play": 0} for e in entries
    ]
    return [handler_entry(entry) for entry in (*kept, *shown)]


def handler_entry(entry: Mapping[str, Any]) -> dict[str, Any]:
    """``entry`` as the doorbell's handler sends it: ``chime_mac`` and ``chime_sn`` as
    given (left out when missing), ``enable`` and ``is_play`` 1 for true, 1 or their texts
    else 0, ``volume`` and ``voice_type`` as integers (an integral number, or a text or
    one-item list of digits; else 13 for the volume and None for the tone),
    ``trigger_type`` 1, in that order; other members dropped."""
    out: dict[str, Any] = {k: entry[k] for k in ("chime_mac", "chime_sn") if k in entry}
    out["enable"] = _bool_int(entry.get("enable", _MISSING))
    out["volume"] = _to_int(entry.get("volume", _MISSING), _UNSET_VOLUME)
    out["voice_type"] = _to_int(entry.get("voice_type", _MISSING), None)
    out["is_play"] = _bool_int(entry.get("is_play", _MISSING))
    out["trigger_type"] = 1
    return out


def _is_one(value: object) -> bool:
    """The number 1 (a bool is no number here)."""
    return type(value) in (int, float) and value == 1


def _bool_int(value: object) -> int:
    return 1 if value is True or _is_one(value) or value in ("true", "1") else 0


def _to_int(value: object, default: int | None) -> int | None:
    if value is _MISSING or value is None or value == "":
        return default
    if type(value) is int:
        return value
    if type(value) is float:
        return int(value) if value.is_integer() else default
    text = _text(value).strip()
    return int(text) if _DIGITS.fullmatch(text) else default


def _text(value: object) -> str:
    """``value`` as a script's string conversion writes it."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return ",".join("" if item is None else _text(item) for item in value)
    if isinstance(value, Mapping):
        return "[object Object]"
    return str(value)


def association_blocked(
    entries: Sequence[Mapping[str, Any]], chime_sn: str, limit: int | None
) -> bool:
    """Whether switching ``chime_sn`` on would pass the doorbell's ``limit`` of enabled
    chimes: never for no limit (None or 0) or a chime already on (``enable`` 1); else when
    ``entries`` already hold ``limit`` enabled ones."""
    if limit is None or limit <= 0:
        return False
    own = next((e for e in entries if e.get("chime_sn") == chime_sn), None)
    if own is not None and _is_one(own.get("enable")):
        return False
    return sum(_is_one(e.get("enable")) for e in entries) >= limit


def chimes_from(
    doorbell_sn: str, devices: Iterable[ChimeDevice], value: object
) -> tuple[MiniBaseChime, ...]:
    """The chimes of the doorbell ``doorbell_sn`` among ``devices``, with their state from
    ``value``, the doorbell's decoded chime list (None: not reported yet)."""
    listed = [
        (device, product)
        for device in chime_devices(doorbell_sn, devices)
        if (product := chime_product(device.device_sn)) is not None
    ]
    stored = stored_chimes(value)
    entries = screen_entries(stored, [device for device, _ in listed])
    stored_sns = {entry.get("chime_sn") for entry in stored}
    known = value is not None
    out: list[MiniBaseChime] = []
    for (device, product), entry in zip(listed, entries, strict=True):
        tone = _to_int(entry.get("voice_type"), None)
        out.append(
            MiniBaseChime(
                doorbell_sn=doorbell_sn,
                chime_sn=device.device_sn,
                product_code=product.code,
                name=device.name,
                enabled=_is_one(entry.get("enable")) if known else None,
                tone=tone if known and tone in CHIME_TONES else None,
                volume=entry["volume"] if known else None,
                volume_min=VOLUME_MIN,
                volume_max=product.volume_max,
                stored=device.device_sn in stored_sns,
                writable=not product.repeater,
            )
        )
    return tuple(out)
