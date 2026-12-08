"""Generate ``devices/_chime_data.py``: the rules of a doorbell's MiniBase Chime screen.

- ``DOORBELLS``: every cached product whose thing description declares
  :data:`~eufy_home_security.devices.model_settings.CHIME_SETTING`, with how many chimes it
  takes enabled at once: its ``setting_model_config`` default's
  ``config.max_chime_association_count`` when a positive integer, else None (no limit).
  Each such handler is run offline (``scripts/thing_models.py`` harness, Node) on
  :data:`ENTRY_PROBES`: the chimes it sends must equal
  :func:`~eufy_home_security.devices.chimes.handler_entry` of each probe, member order
  included; any other form stops the generator.
- ``TONES``, ``VOLUME_MIN``, ``CHIMES`` (per chime product: its volume range's top and
  whether the app writes it through its repeater first) and ``EXCLUDED`` (per doorbell
  serial prefix: the chime products its screen leaves out): the chime screen's rules,
  from the private input ``--rules`` (``app_chime_rules.json``).

Runs on a maintainer host only; nothing at runtime executes vendor code.

    gen_chimes.py [--cache DIR] [--rules FILE] [--out FILE] [--check]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import ModuleType
from typing import Any, TypeGuard

from eufy_home_security.devices.chimes import handler_entry
from eufy_home_security.devices.model_settings import CHIME_SETTING

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CACHE = ROOT / ".work" / "cache" / "things_all"
DEFAULT_RULES = ROOT / ".work" / "tools" / "data" / "app_chime_rules.json"
DEFAULT_OUT = ROOT / "src" / "eufy_home_security" / "devices" / "_chime_data.py"
CONFIG_PROPERTY = "setting_model_config"
LIMIT_MEMBER = "max_chime_association_count"
DOORBELL_SN = "T9ZZ0P0000054321"  # the handler reads no serial for this write
#: Chime entries each handler is driven with, one write each: the handler's form of each
#: must be the library's.
ENTRY_PROBES: tuple[dict[str, Any], ...] = (
    {"chime_mac": "02000000a001", "chime_sn": "T8023P0000000011", "enable": 1, "volume": 13,
     "voice_type": 3, "is_play": 1, "trigger_type": 1},
    {"chime_sn": "T8023P0000000011", "enable": True, "volume": "20", "voice_type": "3",
     "is_play": "1"},
    {"chime_mac": None, "chime_sn": "T8023P0000000011", "enable": "true", "volume": 7.0,
     "voice_type": " 9 ", "is_play": 2, "trigger_type": 0, "extra": 5},
    {"chime_sn": "T8023P0000000011", "enable": "yes", "volume": 7.5, "voice_type": True,
     "is_play": False},
    {"enable": 1.0, "volume": "", "voice_type": [4], "is_play": None},
    {"volume": "-3", "voice_type": [1, 2], "is_play": "0"},
    {"volume": {"a": 1}, "voice_type": "0x5", "enable": 0},
    {"volume": None, "voice_type": [[6]], "enable": "1", "is_play": 1.5},
)  # fmt: skip


class GenerationError(SystemExit):
    """An input this generator has no rule for."""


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


def _int(value: object) -> TypeGuard[int]:
    return type(value) is int


def rules(data: Mapping[str, Any]) -> dict[str, Any]:
    """The screen's rules from the input file; GenerationError for one the library cannot
    take (a tone that is not a digit text or repeats, an empty label or list, a volume
    range below 2 steps, a chime without a bool route, an exclusion naming no chime
    product, no ``source``)."""
    if not isinstance(data.get("source"), str) or not data["source"].strip():
        raise GenerationError("rules: no source")
    tones: list[list[Any]] = []
    for tone in data.get("tones") or []:
        value, label = str(tone.get("value")), tone.get("label")
        if not value.isdigit() or not isinstance(label, str) or not label:
            raise GenerationError(f"rules: tone {tone!r}")
        if any(t[0] == int(value) for t in tones):
            raise GenerationError(f"rules: tone {value} twice")
        tones.append([int(value), label])
    if not tones:
        raise GenerationError("rules: no tones")
    low = data.get("volume_min")
    if not _int(low) or low < 1:
        raise GenerationError(f"rules: volume_min {low!r}")
    chimes: dict[str, dict[str, Any]] = {}
    for code, rule in (data.get("chimes") or {}).items():
        top, repeater = rule.get("volume_max"), rule.get("repeater")
        if not _int(top) or top <= low or not isinstance(repeater, bool):
            raise GenerationError(f"rules: chime {code} {rule!r}")
        chimes[code] = {"volume_max": top, "repeater": repeater}
    if not chimes:
        raise GenerationError("rules: no chime products")
    excluded: dict[str, list[str]] = {}
    for prefix, codes in (data.get("excluded") or {}).items():
        unknown = [c for c in codes if c not in chimes]
        if unknown:
            raise GenerationError(f"rules: {prefix} leaves out unknown products {unknown}")
        excluded[prefix] = list(codes)
    return {"tones": tones, "volume_min": low, "chimes": chimes, "excluded": excluded}


def association_limit(td: Mapping[str, Any]) -> int | None:
    """The doorbell's limit of enabled chimes: the ``setting_model_config`` default's
    ``config.max_chime_association_count`` when a positive integer, else None."""
    for prop in td.get("properties") or []:
        if not isinstance(prop, Mapping) or prop.get("identifier") != CONFIG_PROPERTY:
            continue
        default = ((prop.get("data_type") or {}).get("specs") or {}).get("defaultValue")
        try:
            config = json.loads(default) if isinstance(default, str) else None
        except ValueError:
            return None
        inner = config.get("config") if isinstance(config, Mapping) else None
        limit = inner.get(LIMIT_MEMBER) if isinstance(inner, Mapping) else None
        return limit if _int(limit) and limit > 0 else None
    return None


def check_entries(code: str, sent: Sequence[Sequence[Mapping[str, Any]]]) -> None:
    """Stop unless ``sent`` (the chimes the handler sent for each of :data:`ENTRY_PROBES`,
    in order) is the library's form of each probe, member order included."""
    for probe, chimes in zip(ENTRY_PROBES, sent, strict=True):
        wanted = handler_entry(probe)
        got = list(chimes)
        if len(got) != 1 or list(got[0].items()) != list(wanted.items()):
            raise GenerationError(f"{code}: the handler sends {got!r} for {probe!r}")


def doorbell(tm: ModuleType, cache: Path, code: str) -> tuple[bool, int | None]:
    """Whether ``code`` declares the chime list, and its limit; its handler checked."""
    td = tm.load_td(cache, code)
    if CHIME_SETTING not in tm.identifiers(td, "properties"):
        return False, None
    device = {"device_sn": DOORBELL_SN, "parent_sn": DOORBELL_SN, "device_channel": 0}
    requests = [
        {
            "kind": "set",
            "identifier": CHIME_SETTING,
            "payload": {"chimes": [probe]},
            "device": device,
        }
        for probe in ENTRY_PROBES
    ]
    replies = tm.run_driver(tm.handler_file(cache, code), requests)
    sent = []
    for reply in replies:
        try:
            recipe = tm.recipe_from_reply(CHIME_SETTING, reply)
        except tm.HarnessError as err:
            raise GenerationError(f"{code}: {err}") from None
        params = recipe.get("params")
        chimes = params.get("chimes") if isinstance(params, Mapping) else None
        if not isinstance(chimes, list):
            raise GenerationError(f"{code}: no chime list in {recipe!r}")
        sent.append(chimes)
    check_entries(code, sent)
    return True, association_limit(td)


def generate(cache: Path) -> dict[str, int | None]:
    tm = _harness()
    found: dict[str, int | None] = {}
    for code in tm.cached_product_codes(cache):
        declares, limit = doorbell(tm, cache, code)
        if declares:
            found[code] = limit
    return found


def render(table: Mapping[str, Any], doorbells: Mapping[str, int | None]) -> str:
    """The module text."""
    lines = [
        '"""Generated by scripts/gen_chimes.py from the eufy app\'s MiniBase Chime screen,',
        "thing descriptions and product handlers; do not edit. The ringtones and their labels,",
        "the lowest volume, per chime product (a serial prefix) its volume range's top and",
        "whether the app writes it through its repeater first, per doorbell serial prefix the",
        "chime products its screen leaves out, and per doorbell product its limit of enabled",
        'chimes (None: no limit)."""',
        "",
        "from typing import Any, Final",
        "",
        "TONES: Final[tuple[tuple[int, str], ...]] = (",
        *(f"    ({value}, {json.dumps(label)})," for value, label in table["tones"]),
        ")",
        f"VOLUME_MIN: Final = {table['volume_min']}",
        "CHIMES: Final[dict[str, dict[str, Any]]] = {",
        *(
            f'    {json.dumps(code)}: {{"volume_max": {rule["volume_max"]}, '
            f'"repeater": {rule["repeater"]}}},'
            for code, rule in table["chimes"].items()
        ),
        "}",
        "EXCLUDED: Final[dict[str, tuple[str, ...]]] = {",
        *(
            f"    {json.dumps(prefix)}: ({''.join(f'{json.dumps(c)}, ' for c in codes).rstrip()}),"
            for prefix, codes in table["excluded"].items()
        ),
        "}",
        "DOORBELLS: Final[dict[str, int | None]] = {",
        *(f"    {json.dumps(code)}: {limit}," for code, limit in doorbells.items()),
        "}",
    ]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate devices/_chime_data.py.")
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--check", action="store_true", help="compare with --out, write nothing")
    args = parser.parse_args(argv)
    if (refused := _harness().node.node_refusal("gen_chimes")) is not None:
        return refused
    table = rules(json.loads(args.rules.read_text(encoding="utf-8")))
    text = render(table, generate(args.cache))
    if args.check:
        same = args.out.exists() and args.out.read_text(encoding="utf-8") == text
        print("up to date" if same else f"{args.out} differs")
        return 0 if same else 1
    args.out.write_text(text, encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
