"""Generate ``src/eufy_home_security/devices/app_models.py`` from the eufy app's product tables.

Four source files of the eufy Security app (the build ``scripts/data/app_version.json``
names, or ``--app-version``) name the products:
the device configuration (``device_configuration.json``: per product code its parent in
a category tree, ``T8162`` → ``BatteryCamera`` → ``Camera`` → ``Base``), the model
constants (one ``String`` constant per serial prefix, e.g. ``CAMERA2C = "T8113"``), the
device-type map (``<map>.put(<type>, new String[]{<prefixes>})``, the type an int or a
``TYPE_*`` name) and the device-type ints (the ``TYPE_*`` ints that map refers to by name).
A fifth, the app's station check (the source of the one function that tells a station by
its serial prefix), gives the prefixes the app addresses as a station; a sixth, the app's
view-mode check (the source of the one function that tells, by serial prefix, a device
whose live player adds no view mode to a live open), gives those prefixes.

The output lists, per five-character prefix any of them names: a constant naming it
(the model constant, else the ``TYPE_*`` name of its device type), its device kind,
the cloud ``device_type`` when the map gives one, and its product categories, nearest
first. The kind is the app's product category (:data:`CATEGORY_KINDS`), as the app
decides whether a product shows a camera card and opens a live view. A product the
configuration files under no category takes the kind its constant's name reads as
(:data:`KIND_RULES`); such a prefix whose constants read as different kinds is left out
and reported. The station prefixes are every prefix the station check names, as a
literal or as a model constant (:func:`check_prefixes`), and so are the view-mode
check's. The keep-alive products are the product codes whose configured features
(:func:`feature_products`) hold :data:`PERIOD_PING`: the products whose link the app keeps
alive for a window after a command. ``--check`` compares with the committed module.

Runs on a maintainer host (the app's code is not shipped):

    gen_app_models.py --device-config FILE --constants FILE --type-map FILE
                      --device-types FILE --station-check FILE
                      --view-mode-check FILE [--app-version V]
                      [--out FILE] [--check] [--allow-shrink]

It refuses (exit 1, nothing written) when the inputs give no rows, no station prefix, no
view-mode prefix or no keep-alive product, a check whose ``startsWith`` names no
five-character prefix, or fewer than :data:`SHRINK_MARGIN` of the rows ``--out`` holds
unless ``--allow-shrink``.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "src" / "eufy_home_security" / "devices" / "app_models.py"
# the app build every generator's inputs come from: scripts/data/app_version.json
DEFAULT_APP_VERSION = json.loads(
    (ROOT / "scripts" / "data" / "app_version.json").read_text(encoding="utf-8")
)["app_version"]
#: The share of ``--out``'s rows a run must keep without ``--allow-shrink``.
SHRINK_MARGIN = 0.9
PREFIX = re.compile(r"T[0-9A-Z]{4}")
#: A product code key of the device configuration (``T8110E``, ``T87B0-V``); every
#: other key is a category label.
PRODUCT_CODE = re.compile(r"T[0-9][0-9A-Z-]*")
#: The configuration's root, which every product and category descends from.
ROOT_CATEGORY = "Base"
#: The configured feature of a product whose link the app keeps alive after a command.
PERIOD_PING = "period_ping"

_CONSTANT = re.compile(r'public static final String ([A-Z0-9_]+) = "([^"]*)";')
_ROW = re.compile(r'^    \("', re.MULTILINE)
_TYPE_INT = re.compile(r"public static final int (TYPE_[A-Za-z0-9_]+) = (\d+);")
_TYPE_PUT = re.compile(
    r"\b[A-Za-z_]\w*\.put\((?:Integer\.valueOf\()?(?:[A-Za-z]\w*\.)?([A-Za-z0-9_]+)\)?, "
    r"new String\[\]\{([^}]*)\}\);"
)
_TYPE_NAME_PREFIX = re.compile(r"^TYPE_(?:DEVICE_)?")
_STRING = re.compile(r'"([^"\\]*)"')
_NAME = re.compile(r"\b([A-Z][A-Z0-9_]*)\b")
#: A ``startsWith`` call's arguments, receiver form or Kotlin's static ``$default`` form.
_STARTS_WITH = re.compile(r"\bstartsWith(?:\$default)?\(([^()]*)\)")

#: Kind by the words of the app's constant name, first match wins. A siren accessory
#: (``SIREN_SENSOR``) is no sensor and a chime (``DOORBELL_CHIME_8028``) no doorbell:
#: they sound, they do not trigger or ring.
KIND_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("other", ("SIREN", "CHIME")),
    ("station", ("STATION",)),
    ("keypad", ("KEYPAD",)),
    ("lock", ("LOCK",)),
    ("doorbell", ("DOORBELL",)),
    ("sensor", ("SENSOR",)),
    ("camera", ("CAM", "CAMERA", "DOGCAM", "FLOODLIGHT", "FLOODLIGHT2", "WALLLIGHT")),
)
OTHER = "other"

#: Kind by the app's product category; the nearest category of a product that is listed
#: here decides, any other category reads as ``other``. A video doorbell and a video lock
#: are cameras to the app too, a siren a sensor (see :data:`KIND_RULES`).
CATEGORY_KINDS: dict[str, str] = {
    "HomeBase": "station",
    "VideoDoorbell": "doorbell",
    "VideoSmartLock": "lock",
    "SmartLock": "lock",
    "SirenSensor": "other",
    "Sensor": "sensor",
    "Camera": "camera",
}

Row = tuple[str, str | None, str, int | None, tuple[str, ...]]


def kind_of(constant: str) -> str:
    """The device kind a constant's name reads as (:data:`KIND_RULES`), else ``other``."""
    words = set(constant.split("_"))
    words |= {w.rstrip("0123456789") for w in words}  # CAMERA2C → CAMERA, CAMERA3 → CAMERA
    words |= {re.sub(r"\d.*$", "", w) for w in words}
    for kind, markers in KIND_RULES:
        if words & set(markers):
            return kind
    return OTHER


def category_kind(categories: tuple[str, ...]) -> str | None:
    """The kind of a product with ``categories`` (nearest first, :data:`CATEGORY_KINDS`);
    None for a product under no category."""
    for category in categories:
        if category in CATEGORY_KINDS:
            return CATEGORY_KINDS[category]
    return OTHER if categories else None


def categories(text: str) -> dict[str, tuple[str, ...]]:
    """Each five-character product code of the device configuration with its categories,
    nearest first, the root left out. A product filed under another product (a variant
    code) inherits that product's categories. A parent cycle raises ``ValueError``."""
    entries = json.loads(text)
    label = {key.upper(): key for key in entries}
    parent = {key.upper(): (value.get("parent") or "").upper() for key, value in entries.items()}
    out: dict[str, tuple[str, ...]] = {}
    for key in label:
        if not PRODUCT_CODE.fullmatch(key) or not PREFIX.fullmatch(key):
            continue
        chain: list[str] = []
        seen = {key}
        node = parent[key]
        while node and node in label:
            if node in seen:
                raise ValueError(f"{key}: parent cycle at {label[node]}")
            seen.add(node)
            if not PRODUCT_CODE.fullmatch(node) and label[node] != ROOT_CATEGORY:
                chain.append(label[node])
            node = parent[node]
        out[key] = tuple(chain)
    return out


def feature_products(text: str, feature: str) -> frozenset[str]:
    """The product codes of the device configuration whose features hold ``feature``.

    A key's features are its parent's (as parsed so far: the keys are read in file order),
    plus its ``extras``, less its ``excludes``; keys compare in upper case. Category labels
    are left out of the result."""
    features: dict[str, frozenset[str]] = {}
    for key, value in json.loads(text).items():
        parent = (value.get("parent") or "").upper()
        own = features.get(parent, frozenset()) | set(value.get("extras") or ())
        features[key.upper()] = own - set(value.get("excludes") or ())
    return frozenset(k for k, f in features.items() if PRODUCT_CODE.fullmatch(k) and feature in f)


def constants(text: str) -> dict[str, list[str]]:
    """Each five-character prefix with the constant names that hold it, in file order."""
    found: dict[str, list[str]] = {}
    for name, value in _CONSTANT.findall(text):
        if PREFIX.fullmatch(value):
            found.setdefault(value, []).append(name)
    return found


def type_names(type_ints: str) -> dict[int, str]:
    """Each device type the ints name exactly once, with that name less its ``TYPE_``
    (``TYPE_DEVICE_CAMERA3_PRO = 26`` → ``CAMERA3_PRO``)."""
    names: dict[int, list[str]] = {}
    for name, value in _TYPE_INT.findall(type_ints):
        names.setdefault(int(value), []).append(_TYPE_NAME_PREFIX.sub("", name))
    return {number: listed[0] for number, listed in names.items() if len(listed) == 1}


def device_types(type_map: str, type_ints: str) -> dict[str, int]:
    """Each prefix the device-type map names, with its type; a name the ints do not define
    is skipped. A prefix named under two types raises ``ValueError``."""
    ints = {name: int(value) for name, value in _TYPE_INT.findall(type_ints)}
    out: dict[str, int] = {}
    for key, listed in _TYPE_PUT.findall(type_map):
        number = int(key) if key.isdigit() else ints.get(key)
        if number is None:
            continue
        for prefix in re.findall(r'"([^"]+)"', listed):
            if not PREFIX.fullmatch(prefix):
                continue
            if prefix in out and out[prefix] != number:
                raise ValueError(f"{prefix} is mapped to device types {out[prefix]} and {number}")
            out[prefix] = number
    return out


def check_prefixes(check: str, constants_text: str) -> frozenset[str]:
    """The serial prefixes an app check by serial prefix names: its prefix literals and the
    model constants it refers to by name (resolved through ``constants_text``).

    Raises ValueError where a ``startsWith`` of the check names a literal or a model constant
    that is no five-character prefix (the library compares the serial's first five
    characters)."""
    values = dict(_CONSTANT.findall(constants_text))
    for args in _STARTS_WITH.findall(check):
        for literal in _STRING.findall(args):
            if not PREFIX.fullmatch(literal):
                raise ValueError(f"startsWith literal {literal!r} is no five-character prefix")
        for name in _NAME.findall(args):
            if name in values and not PREFIX.fullmatch(values[name]):
                value = values[name]
                raise ValueError(
                    f"startsWith constant {name} = {value!r} is no five-character prefix"
                )
    found = {s for s in _STRING.findall(check) if PREFIX.fullmatch(s)}
    found |= {values[n] for n in _NAME.findall(check) if PREFIX.fullmatch(values.get(n, ""))}
    return frozenset(found)


def build(
    named: dict[str, list[str]],
    types: dict[str, int],
    categorised: dict[str, tuple[str, ...]],
    typed_names: dict[int, str],
) -> tuple[list[Row], list[str]]:
    """The rows ``(prefix, constant, kind, device_type, categories)`` sorted by prefix, and
    the prefixes left out because they have no category and their constants read as
    different kinds.

    The constant is the shortest name reading as the row's kind, a model constant before
    the device type's name; else the shortest model constant, the device type's name or
    None. Under the generic ``Sensor``
    category, which also holds the keypad, a constant reading as a keypad keeps it one.
    """
    rows: list[Row] = []
    conflicts: list[str] = []
    for prefix in sorted(set(named) | set(types) | set(categorised)):
        device_type = types.get(prefix)
        type_name = typed_names.get(device_type) if device_type is not None else None
        names = named.get(prefix) or ([type_name] if type_name else [])
        cats = categorised.get(prefix, ())
        kind = category_kind(cats)
        name_kinds = {kind_of(n) for n in names}
        if kind is None:
            if len(name_kinds) > 1:
                listed = ", ".join(f"{n} ({kind_of(n)})" for n in names)
                conflicts.append(f"{prefix}: {listed}")
                continue
            kind = name_kinds.pop() if name_kinds else OTHER
        elif kind == "sensor" and "keypad" in name_kinds:
            kind = "keypad"
        typed = [type_name] if type_name else []
        choice = (
            [n for n in names if kind_of(n) == kind]
            or [n for n in typed if kind_of(n) == kind]
            or names
        )
        constant = min(choice, key=len) if choice else None
        rows.append((prefix, constant, kind, device_type, cats))
    return rows, conflicts


def _literal(row: Row) -> str:
    prefix, constant, kind, device_type, cats = row
    name = "None" if constant is None else f'"{constant}"'
    chain = "(" + ", ".join(f'"{c}"' for c in cats) + ("," if len(cats) == 1 else "") + ")"
    return f'    ("{prefix}", {name}, "{kind}", {device_type}, {chain}),'


def render(
    rows: list[Row],
    app_version: str,
    stations: frozenset[str],
    no_view_mode: frozenset[str],
    period_ping: frozenset[str],
) -> str:
    """The generated module's text."""
    lines = [
        f'"""Product models of the eufy Security app {app_version}: generated by',
        "``scripts/gen_app_models.py``, do not edit.",
        "",
        "Per serial prefix: the app's constant naming it (None where none does), its device",
        "kind, the cloud ``device_type`` from the app's device-type map (None where it gives",
        "none) and the app's product categories, nearest first (empty where the app files",
        "it under none). :data:`APP_STATIONS`: the serial prefixes the app addresses as a",
        "station. :data:`APP_NO_VIEW_MODE`: the serial prefixes whose live player adds no",
        "view mode to a live open. :data:`APP_PERIOD_PING`: the product codes whose link the",
        'app keeps alive for a window after a command."""',
        "",
        "from __future__ import annotations",
        "",
        "from typing import Final",
        "",
        f'APP_VERSION: Final = "{app_version}"',
        "",
        "# fmt: off",
        "APP_MODELS: Final[tuple[tuple[str, str | None, str, int | None, tuple[str, ...]], ...]] = (",
    ]
    lines += [_literal(row) for row in rows]
    lines += [")", "#: A command to a station of these prefixes itself names channel 255."]
    lines += ["APP_STATIONS: Final[frozenset[str]] = frozenset({"]
    lines += [f'    "{prefix}",' for prefix in sorted(stations)]
    lines += ["})", "#: A live open on a device of these prefixes carries no view mode outside a"]
    lines += ["#: multi-live view (devices/live_view.py ``player_view``)."]
    lines += ["APP_NO_VIEW_MODE: Final[frozenset[str]] = frozenset({"]
    lines += [f'    "{prefix}",' for prefix in sorted(no_view_mode)]
    lines += ["})", "#: Product codes whose link is kept alive for a window after a command"]
    lines += ["#: (devices/model_settings.py ``keepalive_window``)."]
    lines += ["APP_PERIOD_PING: Final[frozenset[str]] = frozenset({"]
    lines += [f'    "{code}",' for code in sorted(period_ping)]
    lines += ["})", "# fmt: on", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument(
        "--device-config", type=Path, required=True, help="the app's device configuration JSON"
    )
    parser.add_argument(
        "--constants", type=Path, required=True, help="the app's model constants file"
    )
    parser.add_argument(
        "--type-map", type=Path, required=True, help="the app's device-type map file"
    )
    parser.add_argument(
        "--device-types", type=Path, required=True, help="the app's device-type ints file"
    )
    parser.add_argument(
        "--station-check", type=Path, required=True, help="the app's station check source"
    )
    parser.add_argument(
        "--view-mode-check", type=Path, required=True, help="the app's view-mode check source"
    )
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument(
        "--app-version", default=DEFAULT_APP_VERSION, help="the app build the inputs are from"
    )
    parser.add_argument("--check", action="store_true", help="compare with --out, write nothing")
    parser.add_argument(
        "--allow-shrink", action="store_true", help="write even when rows drop beyond the margin"
    )
    args = parser.parse_args(argv)
    sources = (
        args.device_config,
        args.constants,
        args.type_map,
        args.device_types,
        args.station_check,
        args.view_mode_check,
    )
    missing = [str(p) for p in sources if not p.is_file()]
    if missing:
        print(f"missing input: {', '.join(missing)}", file=sys.stderr)
        return 2
    type_ints = args.device_types.read_text(encoding="utf-8")
    constants_text = args.constants.read_text(encoding="utf-8")
    try:
        stations = check_prefixes(args.station_check.read_text(encoding="utf-8"), constants_text)
        no_view_mode = check_prefixes(
            args.view_mode_check.read_text(encoding="utf-8"), constants_text
        )
    except ValueError as exc:
        print(f"{exc}; nothing written", file=sys.stderr)
        return 1
    config = args.device_config.read_text(encoding="utf-8")
    rows, conflicts = build(
        constants(constants_text),
        device_types(args.type_map.read_text(encoding="utf-8"), type_ints),
        categories(config),
        type_names(type_ints),
    )
    period_ping = feature_products(config, PERIOD_PING)
    for line in conflicts:
        print(f"left out, kinds differ: {line}", file=sys.stderr)
    if not rows:
        print("no models in the inputs; nothing written", file=sys.stderr)
        return 1
    if not stations:
        print("no station prefix in --station-check; nothing written", file=sys.stderr)
        return 1
    if not no_view_mode:
        print("no prefix in --view-mode-check; nothing written", file=sys.stderr)
        return 1
    if not period_ping:
        print(f"no {PERIOD_PING} product in --device-config; nothing written", file=sys.stderr)
        return 1
    before = len(_ROW.findall(args.out.read_text(encoding="utf-8"))) if args.out.is_file() else 0
    if len(rows) < before * SHRINK_MARGIN and not args.allow_shrink:
        print(
            f"{len(rows)} models against {before} in {args.out}; nothing written "
            "(--allow-shrink to write)",
            file=sys.stderr,
        )
        return 1
    text = render(rows, args.app_version, stations, no_view_mode, period_ping)
    if args.check:
        same = args.out.is_file() and args.out.read_text(encoding="utf-8") == text
        print("check: up to date" if same else f"check: {args.out} differs")
        return 0 if same else 1
    args.out.write_text(text, encoding="utf-8")
    print(f"{len(rows)} models written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
