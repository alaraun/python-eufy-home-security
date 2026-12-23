"""A parameter that holds two settings in one number, for the settings generator.

The title file's ``split_params`` input names the parameter, how the number is built and,
per product, which settings share it::

    {"<param>": {"by": 5,
                 "settings": {"<identifier>": {"part": "low", "map": {"<value>": <part>}}},
                 "models": {"<PN>": {"<identifier>": "handler" | "page"}},
                 "source": "<where the app has the rule>"}}

A listed setting reads its own part and writes it into the stored number
(docs/reference/models-schema.md § Split reads). The rule is checked against the product's
handler in every context: ``handler`` says the handler has the same rule, so any difference
stops the run; ``page`` says the product's settings page has the rule and its handler
differs, so a handler that no longer differs stops the run too. In both, what the handler
writes for a choice must hold that choice's part.
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from typing import Any

import gen_models_codec as codec
from gen_models_codec import GeneratorError

from eufy_home_security.devices.model_settings import SPLIT_FORM
from eufy_home_security.devices.split_params import PARTS, SplitPart, split_part

HANDLER, PAGE = "handler", "page"

type Read = Callable[[codec.Context, int, str, Sequence[str]], list[Any]]
"""``(context, parameter, identifier, raw values) -> the handler's value for each stored raw value``."""
type Write = Callable[
    [codec.Context, int, str, Sequence[tuple[str | None, Any]]], list[dict[str, Any] | None]
]
"""``(context, parameter, identifier, (stored raw or None, value) pairs) -> each write's recipe``."""


@dataclass(frozen=True)
class Share:
    """One setting's share of a parameter: its part of the number and each value's part."""

    param: int
    ident: str
    split: SplitPart
    parts: Mapping[str, int]


@dataclass(frozen=True)
class SplitRule:
    """One ``split_params`` input: each setting's share and, per product, whose rule each
    setting follows."""

    shares: Mapping[str, Share]
    models: Mapping[str, Mapping[str, str]]


def parse_rule(param: str, raw: Any) -> SplitRule:
    """The rule of one ``split_params`` entry; GeneratorError for a malformed one."""
    try:
        if set(raw) != {"by", "settings", "models", "source"} or not raw["source"].strip():
            raise ValueError("needs by, settings, models and a source")
        ranges: dict[str, set[int]] = {}
        for ident, item in raw["settings"].items():
            values = list(item["map"].values())
            if set(item) != {"part", "map"} or sorted(values) != list(range(len(values))):
                raise ValueError(f"{ident}: the part's values are not 0 and up, each once")
            if ranges.setdefault(item["part"], set(values)) != set(values):
                raise ValueError(f"{ident}: another number of {item['part']} values")
        if set(ranges) != set(PARTS):
            raise ValueError(f"needs a setting for each of {list(PARTS)}")
        sizes = [len(ranges[part]) for part in PARTS]
        shares = {
            ident: Share(
                int(param),
                ident,
                split_part({"by": raw["by"], "part": item["part"], "sizes": sizes}),
                item["map"],
            )
            for ident, item in raw["settings"].items()
        }
        for code, follows in raw["models"].items():
            if not follows or not set(follows) <= set(shares):
                raise ValueError(f"{code}: lists other settings than {sorted(shares)}")
            if not set(follows.values()) <= {HANDLER, PAGE}:
                raise ValueError(f"{code}: a setting follows neither {HANDLER} nor {PAGE}")
        return SplitRule(shares, raw["models"])
    except (AttributeError, KeyError, TypeError, ValueError) as err:
        raise GeneratorError(f"split parameter {param}: {err}") from None


def apply(
    product_code: str,
    per_context: Mapping[str, dict[str, Any]],
    contexts: Mapping[str, codec.Context],
    rules: Mapping[str, Any],
    *,
    page_rules: bool,
    read: Read,
    write: Write,
) -> int:
    """Rewrite each listed setting of ``product_code`` in every context's settings as its
    part of the number, after checking the rule against the handler (``read``, ``write``).
    ``page_rules`` False: the app draws the product's settings from the handler alone, so a
    ``page`` rule is refused. Returns the settings rewritten (of one context)."""
    done = 0
    for param, raw in rules.items():
        rule = parse_rule(param, raw)
        stated = rule.models.get(product_code)
        if stated is None:
            continue
        where = f"{product_code}: split parameter {param}"
        declared = {i for i in rule.shares for s in per_context.values() if i in s}
        if set(stated) != declared:
            raise GeneratorError(f"{where}: lists {sorted(stated)}, declared {sorted(declared)}")
        for ident, follows in stated.items():
            if follows == PAGE and not page_rules:
                raise GeneratorError(f"{where}: {ident} follows a page the product does not have")
            share = rule.shares[ident]
            found: list[str] = []
            for name, settings in per_context.items():
                _check_entry(f"{where}: {ident} ({name})", settings.get(ident), share)
                context = contexts[name]
                found += [
                    f"{name}: {text}"
                    for text in (
                        *_read_differences(settings[ident], share, partial(read, context)),
                        *_write_differences(settings[ident], share, partial(write, context)),
                    )
                ]
            if follows == HANDLER and found:
                raise GeneratorError(f"{where}: {ident}: the handler has another rule: {found[0]}")
            if follows == PAGE and not found:
                raise GeneratorError(f"{where}: {ident}: the handler has the rule: list {HANDLER}")
            for settings in per_context.values():
                _rewrite(settings[ident], share)
            done += 1
    return done


def _slot(entry: Mapping[str, Any]) -> str:
    """The one member of a write's params that takes the value."""
    params = entry["write"]["params"]
    (slot,) = (k for k, v in params.items() if isinstance(v, dict) and set(v) == {"$map"})
    return str(slot)


def _check_entry(where: str, entry: Any, share: Share) -> None:
    """GeneratorError unless ``entry`` is a choice read from the parameter alone and written
    to it as one number that holds the choice's part."""
    try:
        read, write = entry["read"], entry["write"]
        if (
            entry["access"] != "rw"
            or [codec.value_key(v) for v in entry["values"]] != list(share.parts)
            or set(read) != {"param", "map"}
            or set(write) != {"cmd", "params", "update"}
            or {read["param"], write["cmd"], write["update"]["cmd"]} != {share.param}
            or not write["update"]["needUpdate"]
        ):
            raise ValueError("no choice read from and written to the parameter")
        sent = write["params"][_slot(entry)]["$map"]
        stored = write["update"]["paramValue"]["$map"]
        for key, part in share.parts.items():
            if share.split.own(str(sent[key])) != part or str(sent[key]) != stored[key]:
                raise ValueError(f"the handler writes {sent[key]!r} for {key}, not part {part}")
    except (KeyError, TypeError, ValueError) as err:
        raise GeneratorError(f"{where}: {err!r}") from None


def _numbers(split: SplitPart) -> list[str]:
    """Every stored value that holds the two parts."""
    lows, highs = split.sizes
    return [str(low + split.by * high) for high in range(highs) for low in range(lows)]


def _read_differences(
    entry: Mapping[str, Any], share: Share, read: Callable[..., list[Any]]
) -> Iterator[str]:
    """Where the handler reads a stored number otherwise than the rule."""
    choices = dict(zip(share.parts.values(), entry["values"], strict=True))
    raws = _numbers(share.split)
    for raw, got in zip(raws, read(share.param, share.ident, raws), strict=True):
        want = choices[share.split.own(raw)]
        if got is None or codec.value_key(got) != codec.value_key(want):
            yield f"reads {raw} as {got!r}, not {want}"


def _write_differences(
    entry: Mapping[str, Any], share: Share, write: Callable[..., list[dict[str, Any] | None]]
) -> Iterator[str]:
    """Where the handler writes a choice over a stored number, or with none stored,
    otherwise than the rule."""
    slot = _slot(entry)
    asked = [(raw, value) for raw in (None, *_numbers(share.split)) for value in entry["values"]]
    recipes = write(share.param, share.ident, asked)
    for (raw, value), recipe in zip(asked, recipes, strict=True):
        wanted = str(share.split.merge(raw, share.parts[codec.value_key(value)]))
        try:
            sent = [recipe["params"][slot], recipe["update"]["paramValue"]] if recipe else []
        except (KeyError, TypeError):
            sent = []
        if [str(x) for x in sent] != [wanted, wanted]:
            yield f"writes {sent} for {value} over {raw}, not {wanted}"


def _rewrite(entry: dict[str, Any], share: Share) -> None:
    """``entry`` as its part of the number; what an empty value reads is kept."""
    split = share.split
    shape = {"by": split.by, "part": split.part, "sizes": list(split.sizes)}
    old = entry["read"]["map"] or {}
    choices = zip(share.parts.values(), entry["values"], strict=True)
    entry["read"] = {
        "param": share.param,
        "map": {
            **({"": old[""]} if "" in old else {}),
            **{str(part): value for part, value in choices},
        },
        "split": shape,
    }
    form = {SPLIT_FORM: {"param": share.param, **shape, "map": dict(share.parts)}}
    entry["write"]["params"][_slot(entry)] = form
    entry["write"]["update"]["paramValue"] = {"$jsontext": copy.deepcopy(form)}
