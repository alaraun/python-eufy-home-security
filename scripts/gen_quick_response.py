"""Generate ``devices/_quick_response_data.py``: the quick-response actions per product.

For every cached product whose thing description declares
:data:`~eufy_home_security.devices.quick_response.PLAY_ACTION` or
:data:`~eufy_home_security.devices.quick_response.LIST_ACTION`, the file records per
declared action:

- ``form``: the library form whose request equals the handler's for every input, run
  offline (``scripts/thing_models.py`` harness, Node) standalone and behind each station
  kind of ``PARENT_CONNECT_TYPES`` under two firmware versions; None where the handler
  sends nothing. Any other request, or forms that differ between contexts, stops the
  generator: a new form needs code, not data. A recipe's ``webRtc`` flag is left out of
  the comparison: the app takes the route from the device
  (:mod:`eufy_home_security.devices.webrtc`), not from the recipe.
- ``available``: the action's ``available_conditions`` as groups of ``[type, qualifier,
  value]``, the groups of every action whose identifier starts with it joined (the app
  offers the action when any of them passes; one without conditions: always, ``[]``). A
  condition type :data:`~eufy_home_security.devices.webrtc.CONDITION_TYPES` lacks stops
  the generator.
- for the list, ``id_text``: whether the handler's parse passes a response's
  ``voice_id`` on as reported (True) or reads it as an integer (False), each checked
  against :func:`~eufy_home_security.devices.quick_response.handler_entry` on
  :data:`PARSE_PROBES`; a handler matching neither stops the generator.

Runs on a maintainer host only; nothing at runtime executes vendor code.

    gen_quick_response.py [--cache DIR] [--out FILE] [--check]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import ModuleType
from typing import Any

from eufy_home_security.devices.conditions import td_conditions
from eufy_home_security.devices.model_settings import product_code_of
from eufy_home_security.devices.quick_response import (
    LIST_ACTION,
    PLAY_ACTION,
    ListForm,
    PlayForm,
    handler_entry,
    list_recipe,
    play_request,
)
from eufy_home_security.devices.recipes import (
    HANDLER_UNUSED_KEYS,
    PARENT_CONNECT_TYPES,
    ConnectType,
)
from eufy_home_security.devices.webrtc import CONDITION_TYPES

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CACHE = ROOT / ".work" / "cache" / "things_all"
DEFAULT_OUT = ROOT / "src" / "eufy_home_security" / "devices" / "_quick_response_data.py"
CHANNEL = 1
#: Firmware versions each request is run with; a form must hold under both.
VERSIONS = ("1.0.0.0", "9.9.9.9")
#: Voice ids the play action is driven with: the value must reach the request unchanged.
VOICE_PROBES = (3, 105)
#: The route flag the app does not read from a recipe (see the module docstring).
ROUTE_FLAG = "webRtc"
PARSE_ACTION = f"{LIST_ACTION}_parse_payload"
#: ``voice_list`` entries the list parse is driven with, one request each.
PARSE_PROBES: tuple[Any, ...] = (
    {"voice_id": 3, "voice_name": "a", "voice_path": "p"},
    {"voice_id": "3", "voice_name": "a"},
    {"voice_id": "  7 "},
    {"voice_id": "007"},
    {"voice_id": "-2"},
    {"voice_id": "+5"},
    {"voice_id": "x"},
    {"voice_id": "0x10"},
    {"voice_id": ""},
    {"voice_id": 3.7},
    {"voice_id": 7.0},
    {"voice_id": -3},
    {"voice_id": True},
    {"voice_id": None},
    {"voice_name": "n", "voice_path": None},
    5,
)

type Groups = list[list[list[str]]]
type Entry = dict[str, Any]


class GenerationError(SystemExit):
    """The cache holds something this generator has no rule for."""


def _harness() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "thing_models", ROOT / "scripts" / "thing_models.py"
    )
    if spec is None or spec.loader is None:
        raise ImportError("scripts/thing_models.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["thing_models"] = module
    spec.loader.exec_module(module)
    return module


def serial_for(code: str) -> str:
    """A synthetic serial whose product code is ``code``."""
    for digit in "0123456789":
        serial = f"{code[:5]}P{digit}000054321"
        if product_code_of(None, serial) == code:
            return serial
    return f"{code[:5]}P2000054321"


def contexts() -> dict[ConnectType, str | None]:
    """Each connect type with a parent serial that yields it (None: standalone)."""
    out: dict[ConnectType, str | None] = {ConnectType.SINGLE: None}
    for prefix, kind in sorted(PARENT_CONNECT_TYPES.items()):
        out.setdefault(kind, f"{prefix}P0000000001")
    return out


def available(code: str, actions: Sequence[Mapping[str, Any]], base: str) -> Groups:
    """The joined ``available_conditions`` of every action whose identifier starts with
    ``base``; ``[]`` when one of them has none."""
    joined: Groups = []
    for action in actions:
        if not str(action.get("identifier", "")).startswith(base):
            continue
        groups = td_conditions(action.get("available_conditions"))
        if not groups:
            return []
        for group in groups:
            out = []
            for cond in group:
                kind, qualifier, value = cond["type"], cond["qualifier"], cond["value"]
                if kind not in CONDITION_TYPES:
                    raise GenerationError(f"{code} {base}: condition type {kind!r}")
                if qualifier == "RE" or kind in ("device_sn", "parent_sn"):
                    re.compile(value)
                out.append([kind, qualifier, value])
            joined.append(out)
    return joined


def comparable(recipe: Mapping[str, Any]) -> dict[str, Any]:
    """``recipe`` without the keys the library does not send or wait for."""
    return {k: v for k, v in recipe.items() if k not in HANDLER_UNUSED_KEYS and k != ROUTE_FLAG}


def classify_play(code: str, recipes: Sequence[Mapping[str, Any]]) -> PlayForm | None:
    """The play form of ``recipes`` (one per :data:`VOICE_PROBES` input, in order), None
    for empty recipes; anything else stops the generator."""
    wanted = [comparable(r) for r in recipes]
    if all(not w for w in wanted):
        return None
    if all(w == play_request(v) for w, v in zip(wanted, VOICE_PROBES, strict=True)):
        return PlayForm.ECB_1706
    raise GenerationError(f"{code} {PLAY_ACTION}: unknown request {wanted!r}")


def classify_list(code: str, recipe: Mapping[str, Any]) -> ListForm | None:
    """The list form of ``recipe``, None for an empty one; anything else stops."""
    wanted = comparable(recipe)
    if not wanted:
        return None
    if wanted == comparable(list_recipe().as_handler_dict()):
        return ListForm.NOTIFY_6237
    raise GenerationError(f"{code} {LIST_ACTION}: unknown request {wanted!r}")


def classify_parse(code: str, parsed: Sequence[Any]) -> bool:
    """``id_text`` for the handler whose parse gave ``parsed`` (its ``data`` list for each
    of :data:`PARSE_PROBES`, in order); a parse matching neither reading stops."""
    for id_text in (False, True):
        if all(
            out == [handler_entry(probe, id_text=id_text)]
            for out, probe in zip(parsed, PARSE_PROBES, strict=True)
        ):
            return id_text
    raise GenerationError(f"{code} {PARSE_ACTION}: unknown parse {list(parsed)!r}")


def one[T](code: str, action: str, values: Sequence[T]) -> T:
    """The value every context gave; a split stops the generator."""
    distinct = {json.dumps(v, sort_keys=True, default=str) for v in values}
    if len(distinct) != 1:
        raise GenerationError(f"{code} {action}: the contexts disagree: {sorted(distinct)}")
    return values[0]


def _device(serial: str, parent: str | None, version: str) -> dict[str, Any]:
    return {
        "device_sn": serial,
        "parent_sn": parent or serial,
        "device_channel": 0 if parent is None else CHANNEL,
        "main_sw_version": version,
    }


def _recipe(tm: ModuleType, identifier: str, reply: Mapping[str, Any]) -> dict[str, Any]:
    """The reply's recipe; an empty one when the handler builds none."""
    try:
        recipe: dict[str, Any] = tm.recipe_from_reply(identifier, reply)
    except tm.HarnessError:
        if "error" in reply:
            raise GenerationError(f"{identifier}: the handler threw: {reply['error']}") from None
        return {}
    return recipe


def _parsed(code: str, reply: Mapping[str, Any]) -> Any:
    data = reply.get("data")
    p2p = data.get("p2p") if isinstance(data, Mapping) else None
    shaped = p2p.get("mapOf") if isinstance(p2p, Mapping) else None
    if reply.get("code") != 0 or not isinstance(shaped, Mapping):
        raise GenerationError(f"{code} {PARSE_ACTION}: no parse result in {reply!r}")
    return shaped.get("data")


def product(tm: ModuleType, cache: Path, code: str) -> Entry | None:
    """``code``'s entry, or None when its thing description declares neither action."""
    td = tm.load_td(cache, code)
    actions = [a for a in td.get("actions") or [] if isinstance(a, Mapping)]
    declared = set(tm.identifiers(td, "actions"))
    has_play, has_list = PLAY_ACTION in declared, LIST_ACTION in declared
    if not (has_play or has_list):
        return None
    serial = serial_for(code)
    keys: list[tuple[str, int]] = []
    requests: list[dict[str, Any]] = []
    for parent in contexts().values():
        for version in VERSIONS:
            device = _device(serial, parent, version)
            if has_play:
                for voice in VOICE_PROBES:
                    keys.append((PLAY_ACTION, len(keys)))
                    requests.append(
                        {
                            "kind": "action",
                            "identifier": PLAY_ACTION,
                            "payload": {"voiceId": voice},
                            "device": device,
                        }
                    )
            if has_list:
                keys.append((LIST_ACTION, len(keys)))
                requests.append(
                    {"kind": "action", "identifier": LIST_ACTION, "payload": {}, "device": device}
                )
                for probe in PARSE_PROBES:
                    keys.append((PARSE_ACTION, len(keys)))
                    requests.append(
                        {
                            "kind": "parse",
                            "action": PARSE_ACTION,
                            "input": {"voice_list": [probe]},
                            "device": device,
                        }
                    )
    replies = tm.run_driver(tm.handler_file(cache, code), requests)
    by_action: dict[str, list[Any]] = {}
    for (action, _), reply in zip(keys, replies, strict=True):
        by_action.setdefault(action, []).append(reply)
    entry: Entry = {"play": None, "list": None}
    if has_play:
        plays = by_action[PLAY_ACTION]
        per_run = [
            classify_play(
                code,
                [_recipe(tm, PLAY_ACTION, r) for r in plays[i : i + len(VOICE_PROBES)]],
            )
            for i in range(0, len(plays), len(VOICE_PROBES))
        ]
        form = one(code, PLAY_ACTION, per_run)
        entry["play"] = {
            "form": None if form is None else form.value,
            "available": available(code, actions, PLAY_ACTION),
        }
    if has_list:
        lists = [classify_list(code, _recipe(tm, LIST_ACTION, r)) for r in by_action[LIST_ACTION]]
        parses = by_action[PARSE_ACTION]
        n = len(PARSE_PROBES)
        texts = [
            classify_parse(code, [_parsed(code, r) for r in parses[i : i + n]])
            for i in range(0, len(parses), n)
        ]
        form = one(code, LIST_ACTION, lists)
        entry["list"] = {
            "form": None if form is None else form.value,
            "available": available(code, actions, LIST_ACTION),
            "id_text": one(code, PARSE_ACTION, texts),
        }
    return entry


def generate(cache: Path) -> dict[str, Entry]:
    tm = _harness()
    products: dict[str, Entry] = {}
    for code in tm.cached_product_codes(cache):
        entry = product(tm, cache, code)
        if entry is not None:
            products[code] = entry
    return products


def _literal(value: Any) -> str:
    return "None" if value is None else json.dumps(value)


def render(products: Mapping[str, Entry]) -> str:
    """The module text: one block per product, ``play`` then ``list``."""
    lines = [
        '"""Generated by scripts/gen_quick_response.py from the eufy app\'s thing descriptions',
        "and product handlers; do not edit. Per product code, for the quick-response play",
        "and list actions (None: not declared): the library form that reproduces the",
        "handler's request (None: the handler sends nothing), the available conditions",
        '(groups of ``[type, qualifier, value]``) and, for the list, ``id_text``."""',
        "",
        "from typing import Any, Final",
        "",
        "QUICK_RESPONSE: Final[dict[str, dict[str, Any]]] = {",
    ]
    for code, entry in products.items():
        lines.append(f"    {json.dumps(code)}: {{")
        for action in ("play", "list"):
            spec = entry[action]
            if spec is None:
                lines.append(f"        {json.dumps(action)}: None,")
                continue
            lines.append(f"        {json.dumps(action)}: {{")
            lines.append(f'            "form": {_literal(spec["form"])},')
            if spec["available"]:
                lines.append('            "available": [')
                for group in spec["available"]:
                    lines.append("                [")
                    lines.extend(f"                    {json.dumps(c)}," for c in group)
                    lines.append("                ],")
                lines.append("            ],")
            else:
                lines.append('            "available": [],')
            if "id_text" in spec:
                lines.append(f'            "id_text": {spec["id_text"]},')
            lines.append("        },")
        lines.append("    },")
    lines.append("}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate devices/_quick_response_data.py.")
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--check", action="store_true", help="compare with --out, write nothing")
    args = parser.parse_args(argv)
    if (refused := _harness().node.node_refusal("gen_quick_response")) is not None:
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
