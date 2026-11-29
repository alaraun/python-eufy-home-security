"""Doorbell quick responses: which products the eufy app offers them on, and how it sends them.

``_quick_response_data.py`` is written by ``scripts/gen_quick_response.py`` from the
products' thing descriptions and the handlers the eufy app runs. A product is listed when
its thing description declares :data:`PLAY_ACTION` or :data:`LIST_ACTION`; per action the
table holds the form the library sends it in (None: the handler sends nothing the library
has), the action's ``available_conditions`` (the app offers the action only where one of
them passes, any ``__v`` variant included) and, for the list, how the handler reads a
response's id (:attr:`QuickResponseList.id_text`). **[declared: eufy app]**; see
docs/protocol/commands.md, *Quick responses*. Pure lookups and parsers: no I/O.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Final, cast

from ..exceptions import ProtocolError
from ..p2p.messages import ECB_VALUE_FIELDS
from ..p2p.xzyh import FrameType
from ._quick_response_data import QUICK_RESPONSE
from .conditions import Condition, Groups
from .recipes import Recipe, RecipeCommand, ResultFrom

PLAY_ACTION: Final = "play_quickresponse_p2p"
"""The thing-model action that plays a quick response on the device."""
LIST_ACTION: Final = "get_quickresponse_list_p2p"
"""The thing-model action that reads the device's list of quick responses."""
PLAY_COMMAND: Final = 1706
"""The ECB scalar command that plays a response: ``[u32 channel][u32 voice id][account]``."""
LIST_SUB_COMMAND: Final = 6237
"""The command the 1350 list query carries, and the ``cmd`` of its 1351 notify."""
VOICE_IDS: Final = range(-(2**31), 2**31)
"""The ids a quick response can carry: the 32-bit integers."""


class PlayForm(StrEnum):
    """How the library sends :data:`PLAY_ACTION` exactly as a product's handler does."""

    ECB_1706 = "ecb_1706"
    """The ECB scalar :data:`PLAY_COMMAND` carrying the voice id (:func:`play_request`)."""


class ListForm(StrEnum):
    """How the library sends :data:`LIST_ACTION` exactly as a product's handler does."""

    NOTIFY_6237 = "notify_6237"
    """A 1350 command of :data:`LIST_SUB_COMMAND` with no data, answered by a 1351 notify
    of the same command (:func:`list_recipe`)."""


@dataclass(frozen=True, slots=True, kw_only=True)
class QuickResponsePlay:
    """A product's :data:`PLAY_ACTION`: the form the library sends it in, None where the
    handler sends nothing, and the conditions the app offers it under (empty: always)."""

    form: PlayForm | None
    available: Groups


@dataclass(frozen=True, slots=True, kw_only=True)
class QuickResponseList:
    """A product's :data:`LIST_ACTION`, as :class:`QuickResponsePlay`."""

    form: ListForm | None
    available: Groups
    id_text: bool
    """Whether the handler passes a response's ``voice_id`` on as reported; False: it reads
    it as an integer first (:func:`handler_entry`)."""


@dataclass(frozen=True, slots=True, kw_only=True)
class QuickResponseActions:
    """What a product's thing description and handler declare for quick responses; an
    action the thing description does not declare is None."""

    play: QuickResponsePlay | None
    list: QuickResponseList | None


def _groups(raw: list[list[list[str]]]) -> Groups:
    return tuple(
        tuple(
            Condition(kind=kind, qualifier=qualifier, value=value) for kind, qualifier, value in g
        )
        for g in raw
    )


def _actions(raw: Mapping[str, Any]) -> QuickResponseActions:
    play, listing = raw["play"], raw["list"]
    return QuickResponseActions(
        play=None
        if play is None
        else QuickResponsePlay(
            form=None if play["form"] is None else PlayForm(play["form"]),
            available=_groups(play["available"]),
        ),
        list=None
        if listing is None
        else QuickResponseList(
            form=None if listing["form"] is None else ListForm(listing["form"]),
            available=_groups(listing["available"]),
            id_text=listing["id_text"],
        ),
    )


_TABLE: Final[Mapping[str, QuickResponseActions]] = MappingProxyType(
    {code: _actions(raw) for code, raw in QUICK_RESPONSE.items()}
)


def quick_response_actions(product_code: str | None) -> QuickResponseActions | None:
    """What ``product_code`` declares for quick responses; None when its thing description
    declares neither action (or the product is not in the generated table)."""
    if product_code is None:
        return None
    return _TABLE.get(product_code.upper())


def play_request(voice_id: int) -> dict[str, Any]:
    """The handler recipe the library's :data:`PLAY_COMMAND` frame carries out: its value
    is the recipe's ``voiceId`` field (:data:`~..p2p.messages.ECB_VALUE_FIELDS`)."""
    return {"cmd": PLAY_COMMAND, "params": {ECB_VALUE_FIELDS[PLAY_COMMAND].name: voice_id}}


def list_recipe() -> Recipe:
    """The list query (:data:`LIST_ACTION`): a 1350 command of :data:`LIST_SUB_COMMAND`
    with no data, answered by a 1351 notify naming it."""
    return Recipe(
        identifier=LIST_ACTION,
        cmd=RecipeCommand.SET_PAYLOAD,
        sub_cmd=LIST_SUB_COMMAND,
        notify_cmd=FrameType.NOTIFY_PAYLOAD,
        notify_sub_cmd=LIST_SUB_COMMAND,
        result_from=ResultFrom.NOTIFY,
    )


_HANDLER_INT: Final = re.compile(r"-?[0-9]+")
_APP_INT: Final = re.compile(r"[+-]?[0-9]+")


def _handler_int(value: object) -> int | None:
    """A ``voice_id`` as the integer-reading handlers take it: an integral number as is, a
    text of ASCII digits (an optional ``-``, surrounding whitespace ignored) as its number,
    anything else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if math.isfinite(value) and value.is_integer() else None
    if isinstance(value, str) and _HANDLER_INT.fullmatch(text := value.strip()):
        return int(text)
    return None


def handler_entry(entry: object, *, id_text: bool) -> dict[str, Any]:
    """One ``voice_list`` entry as the product's handler hands it to the app: ``voice_id``
    (read as an integer unless ``id_text``; without ``id_text`` always present), ``desc``
    from ``voice_name`` and ``voice_link`` from ``voice_path``, each only when the entry
    has it. An entry that is no object gives no fields (a ``voice_id`` of None without
    ``id_text``)."""
    if not isinstance(entry, Mapping):
        return {} if id_text else {"voice_id": None}
    out: dict[str, Any] = {}
    if not id_text:
        out["voice_id"] = _handler_int(entry.get("voice_id"))
    elif "voice_id" in entry:
        out["voice_id"] = entry["voice_id"]
    if "voice_name" in entry:
        out["desc"] = entry["voice_name"]
    if "voice_path" in entry:
        out["voice_link"] = entry["voice_path"]
    return out


@dataclass(frozen=True, slots=True)
class QuickResponse:
    """One quick response the device holds: the id :func:`play_request` sends, its name
    and its file on the device, each None when the device names none."""

    voice_id: int
    name: str | None = None
    path: str | None = None


def _app_id(value: object) -> int:
    """A response id as the app reads the handler's: a 32-bit integer (an integral number,
    or a text of ASCII digits with an optional sign); ProtocolError otherwise."""
    integral = isinstance(value, float) and math.isfinite(value) and value.is_integer()
    if integral or (isinstance(value, str) and _APP_INT.fullmatch(value)):
        value = int(cast("float | str", value))
    if isinstance(value, bool) or not isinstance(value, int) or value not in VOICE_IDS:
        raise ProtocolError(f"quick response id {value!r} is not a 32-bit integer")
    return value


def _app_text(value: object, field: str) -> str | None:
    """A response's name or path as the app reads it: text as is, a number or flag as its
    JSON text, null as None; ProtocolError for an object or list."""
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        return str(value)
    raise ProtocolError(f"quick response {field} {value!r} is not text")


def parse_quick_responses(
    payload: Mapping[str, Any], *, id_text: bool
) -> tuple[QuickResponse, ...]:
    """The responses of a list notify's ``payload`` (its ``voice_list``), in list order.

    Each entry goes through the product's handler (:func:`handler_entry`), then is read as
    the app reads it. No ``voice_list``, null or an empty one is no responses. Raises
    :class:`~..exceptions.ProtocolError` when ``voice_list`` is no list or an entry has no
    32-bit integer id or a name or path that is not text, a number or null: the app then
    shows no list at all (**[declared: eufy app]**; an entry without an id is refused as
    well, where the app would read it as id 0).
    """
    raw = payload.get("voice_list")
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ProtocolError(f"voice_list is not a list: {type(raw).__name__}")
    out: list[QuickResponse] = []
    for entry in raw:
        shaped = handler_entry(entry, id_text=id_text)
        out.append(
            QuickResponse(
                voice_id=_app_id(shaped.get("voice_id")),
                name=_app_text(shaped.get("desc"), "name"),
                path=_app_text(shaped.get("voice_link"), "path"),
            )
        )
    return tuple(out)
