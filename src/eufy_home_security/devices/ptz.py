"""Which pan/tilt/zoom recipe the app's handler sends for a product, per connect type (generated data).

``_ptz_data.py`` is written by ``scripts/gen_ptz.py`` from the product handlers the eufy
app runs. A product is listed when its thing description declares at least one action of
:data:`PTZ_IDENTIFIERS`; per declared action and connect type the table names the
:class:`PtzForm` whose library recipe equals the handler's, or none (the handler sends
something the library does not, a WebRTC route among them). The app sends an action only
when the device's thing description declares it, so an action the product does not
declare is never sent.

Per product that declares ``set_picture_zoom``, the file also records the view-mode
property that keeps the app's zoom out of dual view, or none: the app offers zoom only
where the action's available conditions pass and the player configuration's view-mode
property (``config.switchLandscape`` of ``player_model_config``) does not read dual. A
product whose two rules name no view-mode property zooms in every view **[declared: eufy
app]**. It also records the zoom levels the app offers for the product (its zoom buttons,
:func:`zoom_levels`). Pure lookups: no I/O.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from ._ptz_data import APP_VERSION, PTZ, ZOOM_LEVELS, ZOOM_VIEW_GATES
from .recipes import ConnectType, PtzAction


class PtzForm(StrEnum):
    """A pan/tilt/zoom recipe the library sends exactly as a product's handler does."""

    STANDARD = "standard"
    """The T8170 handler's recipe: the :mod:`.recipes` builders' defaults."""
    PLAIN = "plain"
    """Without the T8170's extra fields: a pan/tilt step (6030) of ``cmd_type`` and
    ``rotate_type`` only, a preset query (6034) without ``value``."""


PTZ_IDENTIFIERS: Final = (
    "ptz_action_control",
    "query_preset_positions",
    "set_ptz_cruise_preview",
    PtzAction.SLOT_PICTURE.value,
    PtzAction.STORE.value,
    PtzAction.DELETE.value,
    PtzAction.SET_DEFAULT.value,
    "set_picture_zoom",
)
"""The thing-model actions behind the library's pan/tilt, preset and zoom calls."""

DUAL_VIEW_VALUES: Final[Mapping[str, str]] = MappingProxyType({"view_mode": "0"})
"""Per view-mode property the library reads, the value the app reads as dual view
(``view_mode`` 0 = Dual, reported as param 6243 = 12)."""

ZOOM_LEVELS_FALLBACK: Final = (1, 3)
"""The zoom levels the app offers where a product's player configuration names none."""

_TABLE: Final[Mapping[str, Mapping[str, Mapping[ConnectType, PtzForm | None]]]] = MappingProxyType(
    {
        code: MappingProxyType(
            {
                identifier: MappingProxyType(
                    {
                        ConnectType(kind): None if form is None else PtzForm(form)
                        for kind, form in forms.items()
                    }
                )
                for identifier, forms in actions.items()
            }
        )
        for code, actions in PTZ.items()
    }
)


def app_version() -> str:
    """The eufy app build whose handlers the table was generated from."""
    return APP_VERSION


def has_ptz_recipes(product_code: str | None) -> bool:
    """Whether the table lists ``product_code`` (its thing description declares a
    pan/tilt/zoom action)."""
    return product_code is not None and product_code.upper() in _TABLE


def ptz_actions(product_code: str | None) -> frozenset[str]:
    """The actions of :data:`PTZ_IDENTIFIERS` the product's thing description declares."""
    if product_code is None:
        return frozenset()
    return frozenset(_TABLE.get(product_code.upper(), {}))


def ptz_form(product_code: str | None, identifier: str, connect: ConnectType) -> PtzForm | None:
    """The form the library sends ``identifier`` in to ``product_code`` under ``connect``:
    the one whose recipe equals the handler's. None when the product is not listed, does
    not declare the action, or its handler sends a recipe the library does not."""
    if product_code is None:
        return None
    return _TABLE.get(product_code.upper(), {}).get(identifier, {}).get(connect)


def zoom_view_gate(product_code: str | None) -> str | None:
    """The view-mode property of :data:`DUAL_VIEW_VALUES` that keeps ``product_code``'s
    zoom out of dual view; None when no app rule ties its zoom to a view mode, or the
    product declares no zoom."""
    if product_code is None:
        return None
    return ZOOM_VIEW_GATES.get(product_code.upper())


def zooms_in_dual_view(product_code: str | None) -> bool:
    """Whether the app offers ``product_code``'s zoom in dual view too: it declares
    ``set_picture_zoom`` and no app rule ties it to a view mode. False for a product
    without that data, which keeps zoom to single view."""
    if product_code is None:
        return False
    code = product_code.upper()
    return code in ZOOM_VIEW_GATES and ZOOM_VIEW_GATES[code] is None


def zoom_levels(product_code: str | None) -> tuple[int, ...]:
    """The zoom levels (1x, 3x, ...) the app offers for ``product_code``'s picture zoom,
    in every view where it offers zoom; ``()`` for a product that declares no zoom."""
    if product_code is None:
        return ()
    return ZOOM_LEVELS.get(product_code.upper(), ())
