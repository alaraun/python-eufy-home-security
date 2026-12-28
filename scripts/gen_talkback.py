"""Generate ``devices/_talkback_data.py``: talkback per product, from the thing descriptions
and handlers the eufy app runs.

For every cached product whose thing description declares
:data:`~eufy_home_security.devices.talkback.START_ACTION`, the file records:

- ``available``: the action's ``available_conditions`` as groups of ``{type, qualifier,
  value}``, the groups of every action whose identifier starts with it joined (one
  without conditions: always, ``[]``).
- ``skip_command``: ``mediaConfig.skipIntercomCmd`` of the ``sdk_model_config`` property's
  default (false when absent).
- ``duplex`` and ``audio_type``: each entry of
  :data:`~eufy_home_security.devices.talkback.DUPLEX_PROPERTY` and
  :data:`~eufy_home_security.devices.talkback.AUDIO_TYPE_PROPERTY` (``__v`` variants
  included) as identifier, default (an enum's default entry first, else ``defaultValue``;
  None: none named), available and read conditions.
- ``start`` and ``stop``: per connect type, the library form whose recipe equals the
  handler's for the start and stop actions, run offline (``scripts/thing_models.py``
  harness, Node) standalone and behind each station kind of ``PARENT_CONNECT_TYPES``
  under two firmware versions, each without and with the station's firmware
  (:data:`STATION_FIRMWARES`); None where the handler sends nothing. A recipe's
  ``webRtc`` flag is left out of the comparison: the app takes the route from the device
  (:mod:`eufy_home_security.devices.webrtc`), not from the recipe.

The generator stops on anything it has no rule for: a condition type
:data:`~eufy_home_security.devices.talkback.CONDITION_TYPES` lacks, an associated or
unparsable condition, a request marked for a WebRTC live call (``rtcSendRoute``:
:func:`~eufy_home_security.devices.talkback.talk_call` counts every one as unmarked), a
request no form reproduces, forms that differ between firmware versions, a product without
the stop action, a stop action with available conditions, a default that is not text, and an
``sdk_model_config`` with conditions, variants or a default that is no JSON object. Runs on a
maintainer host only; nothing at runtime executes vendor code.

    gen_talkback.py [--cache DIR] [--out FILE] [--check]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from collections.abc import Mapping, Sequence
from itertools import product as product_of
from pathlib import Path
from types import ModuleType
from typing import Any

from eufy_home_security.devices.conditions import regex_compiles, td_conditions
from eufy_home_security.devices.recipes import HANDLER_UNUSED_KEYS, ConnectType
from eufy_home_security.devices.talkback import (
    AUDIO_TYPE_PROPERTY,
    CONDITION_TYPES,
    DUPLEX_PROPERTY,
    START_ACTION,
    STOP_ACTION,
    StartForm,
    StopForm,
    start_recipe,
    stop_recipe,
)

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CACHE = ROOT / ".work" / "cache" / "things_all"
DEFAULT_OUT = ROOT / "src" / "eufy_home_security" / "devices" / "_talkback_data.py"
# the app build every generator's inputs come from: scripts/data/app_version.json
APP_VERSION = json.loads(
    (ROOT / "scripts" / "data" / "app_version.json").read_text(encoding="utf-8")
)["app_version"]
#: The route flag the app does not read from a recipe (see the module docstring).
ROUTE_FLAG = "webRtc"
#: The handler's mark for the WebRTC call of a request; the table has no column for one.
CALL_MARK = "rtcSendRoute"
#: The station firmwares a handler is run under (None: not named), as its marks may depend on it.
STATION_FIRMWARES = (None, "9.9.9.9")
MODEL_CONFIG = "sdk_model_config"

type Conditions = list[list[list[str]]]
type Entry = dict[str, Any]


class GenerationError(SystemExit):
    """The cache holds something this generator has no rule for."""


def _script(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    if spec is None or spec.loader is None:
        raise ImportError(f"scripts/{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# serial_for, contexts, VERSIONS and the request device: one definition for the generators
QR = _script("gen_quick_response")
# a property's default as the app reads it: one definition for the generators
WR = _script("gen_webrtc_routing")


def conditions(code: str, where: str, raw: Any) -> Conditions:
    """``raw`` (a thing description's condition list) as groups; a condition type
    :data:`CONDITION_TYPES` lacks or a pattern that does not compile stops."""
    out: Conditions = []
    for group in td_conditions(raw):
        for cond in group:
            kind, qualifier, value = cond["type"], cond["qualifier"], cond["value"]
            if kind not in CONDITION_TYPES:
                raise GenerationError(f"{code} {where}: condition type {kind!r}")
            if (qualifier == "RE" or kind in ("device_sn", "parent_sn")) and not regex_compiles(
                value
            ):
                raise GenerationError(f"{code} {where}: pattern {value!r}")
        out.append([[c["type"], c["qualifier"], c["value"]] for c in group])
    return out


def available(code: str, actions: Sequence[Mapping[str, Any]]) -> Conditions:
    """The joined ``available_conditions`` of every action whose identifier starts with
    :data:`START_ACTION`; ``[]`` when one of them has none."""
    joined: Conditions = []
    for action in actions:
        if not str(action.get("identifier", "")).startswith(START_ACTION):
            continue
        groups = conditions(code, START_ACTION, action.get("available_conditions"))
        if not groups:
            return []
        joined.extend(groups)
    return joined


def stop_conditions(code: str, actions: Sequence[Mapping[str, Any]]) -> None:
    """Stop when an action whose identifier starts with :data:`STOP_ACTION` carries
    ``available_conditions``: the table has no rule for a stop the app withholds."""
    for action in actions:
        ident = str(action.get("identifier", ""))
        if ident.startswith(STOP_ACTION) and td_conditions(action.get("available_conditions")):
            raise GenerationError(f"{code} {ident}: available conditions")


def _default(prop: Mapping[str, Any]) -> str | None:
    """``prop``'s default as the app reads it (``gen_webrtc_routing.default_value``: an
    enum's default entry first, a non-text ``defaultValue`` stops); None when it names none."""
    return WR.default_value(prop) or None


def property_entries(code: str, props: Sequence[Mapping[str, Any]], base: str) -> list[list[Any]]:
    """Each property whose identifier starts with ``base``: identifier, default,
    available and read conditions."""
    return [
        [
            ident,
            _default(prop),
            conditions(code, ident, prop.get("available_conditions")),
            conditions(code, ident, prop.get("read_conditions")),
        ]
        for prop in props
        if (ident := str(prop.get("identifier", ""))).startswith(base)
    ]


def skip_command(code: str, props: Sequence[Mapping[str, Any]]) -> bool:
    """``mediaConfig.skipIntercomCmd`` of the product's ``sdk_model_config`` default."""
    entries = [p for p in props if str(p.get("identifier", "")).startswith(MODEL_CONFIG)]
    if not entries:
        return False
    (prop,) = entries if len(entries) == 1 else (None,)
    if prop is None or prop.get("identifier") != MODEL_CONFIG:
        raise GenerationError(f"{code} {MODEL_CONFIG}: variants")
    if td_conditions(prop.get("available_conditions")) or td_conditions(
        prop.get("read_conditions")
    ):
        raise GenerationError(f"{code} {MODEL_CONFIG}: conditions")
    try:
        config = json.loads(WR.default_value(prop) or "{}")
    except ValueError as err:
        raise GenerationError(f"{code} {MODEL_CONFIG}: no JSON") from err
    media = config.get("mediaConfig", {}) if isinstance(config, dict) else None
    skip = media.get("skipIntercomCmd", False) if isinstance(media, dict) else None
    if not isinstance(skip, bool):
        raise GenerationError(f"{code} {MODEL_CONFIG}: mediaConfig {media!r}")
    return skip


def check_unmarked(code: str, identifier: str, recipe: Mapping[str, Any]) -> None:
    """Stop on a ``recipe`` marked for the WebRTC live call."""
    if recipe.get(CALL_MARK):
        raise GenerationError(f"{code} {identifier}: {CALL_MARK} {recipe[CALL_MARK]!r}")


def comparable(recipe: Mapping[str, Any]) -> dict[str, Any]:
    """``recipe`` without the keys the library does not send or wait for."""
    return {k: v for k, v in recipe.items() if k not in HANDLER_UNUSED_KEYS and k != ROUTE_FLAG}


def classify_start(code: str, recipe: Mapping[str, Any]) -> StartForm | None:
    """The start form of ``recipe``, None for an empty one; anything else stops."""
    wanted = comparable(recipe)
    if not wanted:
        return None
    for form in StartForm:
        if comparable(start_recipe(form).as_handler_dict()) == wanted:
            return form
    raise GenerationError(f"{code} {START_ACTION}: unknown request {wanted!r}")


def classify_stop(code: str, recipe: Mapping[str, Any]) -> StopForm | None:
    """The stop form of ``recipe``, None for an empty one; anything else stops."""
    wanted = comparable(recipe)
    if not wanted:
        return None
    for form in StopForm:
        if comparable(stop_recipe(form).as_handler_dict()) == wanted:
            return form
    raise GenerationError(f"{code} {STOP_ACTION}: unknown request {wanted!r}")


def one[T](code: str, what: str, values: Sequence[T]) -> T:
    """The value every firmware version gave; a split stops the generator."""
    if len(set(values)) != 1:
        raise GenerationError(f"{code} {what}: the firmware versions disagree: {values!r}")
    return values[0]


def forms(tm: ModuleType, cache: Path, code: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Per connect type, the start and stop forms of ``code``'s handler."""
    serial = QR.serial_for(code)
    keys: list[tuple[ConnectType, str]] = []
    requests: list[dict[str, Any]] = []
    for kind, parent in QR.contexts().items():
        for version in QR.VERSIONS:
            device = QR._device(serial, parent, version)
            for identifier, firmware in product_of((START_ACTION, STOP_ACTION), STATION_FIRMWARES):
                keys.append((kind, identifier))
                request = {
                    "kind": "action",
                    "identifier": identifier,
                    "payload": None,
                    "device": device,
                }
                if firmware is not None:
                    station = {"firmware_main_version": firmware}
                    request["extra_value"] = {"parentExtraData": station}
                requests.append(request)
    replies = tm.run_driver(tm.handler_file(cache, code), requests)
    found: dict[tuple[ConnectType, str], list[Any]] = {}
    for (kind, identifier), reply in zip(keys, replies, strict=True):
        recipe = QR._recipe(tm, identifier, reply)
        check_unmarked(code, identifier, recipe)
        classify = classify_start if identifier == START_ACTION else classify_stop
        found.setdefault((kind, identifier), []).append(classify(code, recipe))
    start, stop = {}, {}
    for kind in QR.contexts():
        first = one(code, f"{START_ACTION} {kind}", found[kind, START_ACTION])
        last = one(code, f"{STOP_ACTION} {kind}", found[kind, STOP_ACTION])
        start[kind.value] = None if first is None else first.value
        stop[kind.value] = None if last is None else last.value
    return start, stop


def product(tm: ModuleType, cache: Path, code: str) -> Entry | None:
    """``code``'s entry, or None when its thing description does not declare the start."""
    td = tm.load_td(cache, code)
    declared = set(tm.identifiers(td, "actions"))
    if START_ACTION not in declared:
        return None
    if STOP_ACTION not in declared:
        raise GenerationError(f"{code}: {START_ACTION} without {STOP_ACTION}")
    actions = [a for a in td.get("actions") or [] if isinstance(a, Mapping)]
    stop_conditions(code, actions)
    props = [p for p in td.get("properties") or [] if isinstance(p, Mapping)]
    start, stop = forms(tm, cache, code)
    return {
        "available": available(code, actions),
        "skip_command": skip_command(code, props),
        "duplex": property_entries(code, props, DUPLEX_PROPERTY),
        "audio_type": property_entries(code, props, AUDIO_TYPE_PROPERTY),
        "start": start,
        "stop": stop,
    }


def generate(cache: Path) -> dict[str, Entry]:
    tm = QR._harness()
    products: dict[str, Entry] = {}
    for code in tm.cached_product_codes(cache):
        entry = product(tm, cache, code)
        if entry is not None:
            products[code] = entry
    return products


def _literal(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return str(value)
    return json.dumps(value)


def _block(value: Any, indent: str) -> list[str]:
    """``value`` as Python source lines (the first without indent): a condition (a list
    of strings) on one line, every other list or dict one item per line with a trailing
    comma."""
    inner = indent + "    "
    if isinstance(value, dict):
        lines = ["{"]
        for key, item in value.items():
            head, *rest = _block(item, inner)
            lines.append(f"{inner}{json.dumps(key)}: {head}")
            lines.extend(rest)
            lines[-1] += ","
        return [*lines, f"{indent}}}"]
    if isinstance(value, list) and value and not all(isinstance(v, str) for v in value):
        lines = ["["]
        for item in value:
            head, *rest = _block(item, inner)
            lines.append(f"{inner}{head}")
            lines.extend(rest)
            lines[-1] += ","
        return [*lines, f"{indent}]"]
    return [_literal(value)]


def render(products: Mapping[str, Entry]) -> str:
    """The module text: one block per product."""
    lines = [
        '"""Generated by scripts/gen_talkback.py from the eufy app\'s thing descriptions and',
        "product handlers; do not edit. Per product code declaring ``start_intercom``: its",
        "available conditions, whether the app skips the start and stop commands, the duplex",
        "and audio-type property entries (identifier, default, available and read",
        "conditions) and, per connect type, the library start and stop forms that reproduce",
        "the handler's requests (None: the handler sends nothing). Conditions are groups of",
        '``[type, qualifier, value]``."""',
        "",
        "from typing import Any, Final",
        "",
        f"APP_VERSION: Final = {json.dumps(APP_VERSION)}",
        "",
    ]
    head, *rest = _block(dict(products), "")
    lines.append(f"TALKBACK: Final[dict[str, dict[str, Any]]] = {head}")
    lines.extend(rest)
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate devices/_talkback_data.py.")
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--check", action="store_true", help="compare with --out, write nothing")
    args = parser.parse_args(argv)
    if (refused := QR._harness().node.node_refusal("gen_talkback")) is not None:
        return refused
    text = render(generate(args.cache))
    if args.check:
        same = args.out.exists() and args.out.read_text(encoding="utf-8") == text
        print("up to date" if same else f"{args.out} differs")
        return 0 if same else 1
    args.out.write_text(text, encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
