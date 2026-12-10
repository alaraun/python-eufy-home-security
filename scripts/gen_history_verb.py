"""Generate ``devices/_history_verb_data.py``: the history-list verb each station takes.

Inputs: the generated settings files (``devices/data/models/<PN>.json``, written by
``gen_models.py`` from the thing descriptions), whose ``query_event_list_cmd`` default is
the verb a product's thing description names; :data:`HB3_GROUP`, the stations the
eufy app lists with 10011 whatever their thing description names; and the app's product
lists behind its local-storage check (:func:`no_local_events`). The rule that reads the
data is :func:`eufy_home_security.p2p.messages.history_query_verb`. A verb other than
10011 or 10017, one declared by a product variant (a code longer than a serial prefix),
and a group that differs from the products declaring 10011 stop the generator. Run it
after ``gen_models.py``.

    gen_history_verb.py [--models DIR] [--out FILE] [--check]
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Collection, Mapping
from pathlib import Path

from eufy_home_security.devices.app_models import APP_STATIONS
from eufy_home_security.devices.types import MODELS

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "src" / "eufy_home_security" / "devices"
DEFAULT_MODELS = PACKAGE / "data" / "models"
DEFAULT_OUT = PACKAGE / "_history_verb_data.py"
FIELD = "query_event_list_cmd"
PREFIX_LENGTH = 5
#: The two history verbs (``p2p.messages.DB_QUERY_HISTORY``, ``DB_QUERY_LOCAL_EVENTS``),
#: copied so the generator runs over a broken table; a test pins them to the originals.
GROUP_VERB = 10011
VERBS = frozenset({GROUP_VERB, 10017})

#: The eufy app's HomeBase 3 group, by serial prefix: the stations whose event list it
#: always reads with 10011, whatever their thing description names.
HB3_GROUP: tuple[str, ...] = ("T7000", "T8025", "T8030", "T8040", "T8N00", "T9000")

#: The eufy app's product lists behind its local-storage check, by serial prefix: it never
#: asks a smart safe, a smart lock other than a video lock, a smart drop or a tracker for
#: its local events (it shows the cloud's event list for them).
SMART_SAFES: tuple[str, ...] = ("T7400", "T7401", "T7402")
SMART_LOCKS: tuple[str, ...] = (
    *("T8500", "T8501", "T8502", "T8503", "T8504", "T8506", "T8510", "T8520", "T8530"),
    *("T8531", "T8532", "T85D0", "T85D2", "T85F0", "T85F1", "T85F2", "T85F3", "T85L0"),
    *("T85L1", "T85M0", "T85M1", "T85P0", "T85P1", "T85V0"),
)
VIDEO_LOCKS: tuple[str, ...] = ("T8530", "T8531", "T8532", "T85M0", "T85M1", "T85V0")
SMART_DROPS: tuple[str, ...] = ("T8790",)
TRACKERS: tuple[str, ...] = ("T87B0", "T87B1", "T87B2", "T87B3", "T87B4", "T87B5")


def declared_verbs(models: Path) -> dict[str, int]:
    """Per product code, the history verb its settings file declares (``FIELD``)."""
    table: dict[str, int] = {}
    for path in sorted(models.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        setting = data.get("settings", {}).get(FIELD)
        if setting is None:
            continue
        code = data["product_code"]
        raw = setting.get("default")
        if not isinstance(raw, str | int) or not str(raw).isdigit() or int(raw) not in VERBS:
            raise SystemExit(f"{code}: {FIELD} default {raw!r} is not a verb")
        if len(code) != PREFIX_LENGTH:
            raise SystemExit(f"{code}: a variant declares {FIELD}; no rule for it")
        table[code] = int(raw)
    return table


def hb3_group(declared: Mapping[str, int]) -> list[str]:
    """:data:`HB3_GROUP`, sorted; stops on a prefix the app does not address as a station
    and on a group that differs from the products ``declared`` with 10011."""
    unknown = sorted(set(HB3_GROUP) - APP_STATIONS)
    if unknown:
        raise SystemExit(f"HB3 group: {', '.join(unknown)} not an app station")
    by_data = {code for code, verb in declared.items() if verb == GROUP_VERB}
    if by_data != set(HB3_GROUP):
        raise SystemExit(
            f"HB3 group differs from the products declaring {GROUP_VERB}: "
            f"only in the group {sorted(set(HB3_GROUP) - by_data)}, "
            f"only declared {sorted(by_data - set(HB3_GROUP))}"
        )
    return sorted(HB3_GROUP)


def no_local_events(catalogue: Collection[str]) -> list[str]:
    """The stations the app never asks for local events, sorted: the safes, the locks
    other than video locks, the smart drops and the trackers; stops on a video lock the
    lock list lacks, on a prefix ``catalogue`` lacks and on one of :data:`HB3_GROUP`."""
    stray = sorted(set(VIDEO_LOCKS) - set(SMART_LOCKS))
    if stray:
        raise SystemExit(f"video locks outside the lock list: {', '.join(stray)}")
    codes = {*SMART_SAFES, *(set(SMART_LOCKS) - set(VIDEO_LOCKS)), *SMART_DROPS, *TRACKERS}
    unknown = sorted(codes - set(catalogue))
    if unknown:
        raise SystemExit(f"no local events: {', '.join(unknown)} not catalogued")
    grouped = sorted(codes & set(HB3_GROUP))
    if grouped:
        raise SystemExit(f"no local events: {', '.join(grouped)} in the HB3 group")
    return sorted(codes)


def render(declared: Mapping[str, int], group: list[str], no_local: list[str]) -> str:
    """The module text."""
    lines = [
        '"""Generated by scripts/gen_history_verb.py from the generated settings files and',
        "the eufy app's HomeBase 3 group; do not edit. :data:`QUERY_EVENT_LIST_CMD`: per",
        "product code, the history verb its thing description names (``query_event_list_cmd``).",
        ":data:`HB3_GROUP`: the serial prefixes the app lists with 10011 whatever their thing",
        "description names. :data:`NO_LOCAL_EVENTS`: the serial prefixes of the stations the",
        'app never asks for their local events (it shows the cloud\'s event list for them)."""',
        "",
        "from typing import Final",
        "",
        "QUERY_EVENT_LIST_CMD: Final[dict[str, int]] = {" + ("" if declared else "}"),
    ]
    lines.extend(f"    {json.dumps(code)}: {verb}," for code, verb in sorted(declared.items()))
    if declared:
        lines.append("}")
    lines += ["", "HB3_GROUP: Final[frozenset[str]] = frozenset("]
    if group:
        lines.append("    {")
        lines.extend(f"        {json.dumps(code)}," for code in group)
        lines.append("    }")
    else:
        lines.append("    ()")
    lines.append(")")
    lines += ["", "NO_LOCAL_EVENTS: Final[frozenset[str]] = frozenset("]
    if no_local:
        lines.append("    {")
        lines.extend(f"        {json.dumps(code)}," for code in no_local)
        lines.append("    }")
    else:
        lines.append("    ()")
    lines.append(")")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate devices/_history_verb_data.py.")
    parser.add_argument("--models", type=Path, default=DEFAULT_MODELS)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--check", action="store_true", help="compare with --out, write nothing")
    args = parser.parse_args(argv)
    declared = declared_verbs(args.models)
    text = render(declared, hb3_group(declared), no_local_events(MODELS))
    if args.check:
        same = args.out.exists() and args.out.read_text(encoding="utf-8") == text
        print("up to date" if same else f"{args.out} differs")
        return 0 if same else 1
    args.out.write_text(text, encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
