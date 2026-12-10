"""The zoom view gate and zoom levels scripts/gen_ptz.py reads from a thing description."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gen = _load("gen_ptz")

SINGLE_ONLY = {
    "condition_list": [
        {
            "conditions": [
                {"prop_id": "view_mode", "qualifier": "=", "type": "associated_field", "value": "1"}
            ]
        }
    ]
}


def _td(
    available: dict[str, Any] | None = None, *landscapes: str | None, zoom: bool = True
) -> dict[str, Any]:
    """A thing description with ``set_picture_zoom`` (its available conditions) and one
    ``player_model_config`` property per landscape key (the first the base, the rest
    ``__v`` variants)."""
    actions = (
        [{"identifier": "set_picture_zoom", "available_conditions": available or {}}]
        if zoom
        else []
    )
    props = []
    for index, key in enumerate(landscapes):
        config = {} if key is None else {"switchLandscape": key}
        props.append(
            {
                "identifier": "player_model_config" + ("" if index == 0 else f"__v{index}"),
                "data_type": {"specs": {"defaultValue": json.dumps({"config": config})}},
            }
        )
    return {"actions": actions, "properties": props}


@pytest.mark.parametrize(
    ("td", "gate"),
    [
        (_td(SINGLE_ONLY, "view_mode"), "view_mode"),
        (_td(SINGLE_ONLY), "view_mode"),
        (_td(None, "view_mode"), "view_mode"),
        (_td(None, "view_mode", "view_mode"), "view_mode"),
        (_td(None, "sdk_start_player", "sdk_start_player"), None),
        (_td(None, None), None),
        (_td(None), None),
    ],
)
def test_the_gate_is_the_view_mode_either_app_rule_names(td: dict[str, Any], gate: str) -> None:
    assert gen.zoom_view_gate("T9ZZ1", td) == gate


def test_a_product_without_zoom_has_no_gate() -> None:
    assert gen.zoom_view_gate("T9ZZ1", _td(SINGLE_ONLY, "view_mode", zoom=False)) is None


@pytest.mark.parametrize(
    ("td", "message"),
    [
        # a view-mode key whose dual reading the library does not implement
        (_td(None, "watch_view_mode"), "watch_view_mode"),
        # variants that disagree on the key
        (_td(None, "view_mode", "sdk_start_player"), "switchLandscape"),
        # a condition the rule cannot express
        (
            _td({"condition_list": [{"conditions": [{"type": "device_version", "value": "1"}]}]}),
            "device_version",
        ),
        (
            _td(
                {
                    "condition_list": [
                        {
                            "conditions": [
                                {
                                    "prop_id": "view_mode",
                                    "qualifier": "=",
                                    "type": "associated_field",
                                    "value": "0",
                                }
                            ]
                        }
                    ]
                }
            ),
            "dual",
        ),
        (
            _td(
                {
                    "condition_list": [
                        {
                            "conditions": [
                                {
                                    "prop_id": "view_mode",
                                    "qualifier": "!=",
                                    "type": "associated_field",
                                    "value": "0",
                                }
                            ]
                        }
                    ]
                }
            ),
            "!=",
        ),
        # the parent station's view mode, not the camera's
        (
            _td(
                {
                    "condition_list": [
                        {
                            "conditions": [
                                {
                                    "prop_id": "view_mode",
                                    "qualifier": "=",
                                    "type": "parent_associated_field",
                                    "value": "1",
                                }
                            ]
                        }
                    ]
                }
            ),
            "not a view-mode one",
        ),
        # a condition on another property
        (
            _td(
                {
                    "condition_list": [
                        {
                            "conditions": [
                                {
                                    "prop_id": "night_vision",
                                    "qualifier": "=",
                                    "type": "associated_field",
                                    "value": "1",
                                }
                            ]
                        }
                    ]
                }
            ),
            "not a view-mode one",
        ),
        # the two rules name different properties
        (_td(SINGLE_ONLY, "video_watch_view_mode"), "gated on"),
        # a player config that is not JSON
        (
            {
                "actions": [{"identifier": "set_picture_zoom"}],
                "properties": [
                    {
                        "identifier": "player_model_config",
                        "data_type": {"specs": {"defaultValue": "{"}},
                    }
                ],
            },
            "player_model_config",
        ),
    ],
)
def test_what_the_rule_cannot_read_stops_the_generator(td: dict[str, Any], message: str) -> None:
    with pytest.raises(SystemExit, match=message):
        gen.zoom_view_gate("T9ZZ1", td)


def _zoom_td(*items: object, zoom: bool = True) -> dict[str, Any]:
    """A thing description with ``set_picture_zoom`` and one ``player_model_config`` per
    ``items`` entry (its ``pictureZoomItems``; ``...`` leaves the key out)."""
    td = _td(None, zoom=zoom)
    for index, value in enumerate(items):
        config = {} if value is ... else {"pictureZoomItems": value}
        td["properties"].append(
            {
                "identifier": "player_model_config" + ("" if index == 0 else f"__v{index}"),
                "data_type": {"specs": {"defaultValue": json.dumps({"config": config})}},
            }
        )
    return td


@pytest.mark.parametrize(
    ("td", "levels"),
    [
        (_zoom_td([1, 3, 5]), (1, 3, 5)),
        (_zoom_td([1, 3, 5], [1, 3, 5]), (1, 3, 5)),
        (_zoom_td([2]), (2,)),
        # no key, an empty list, or no player config: the app's [1, 3]
        (_zoom_td(...), (1, 3)),
        (_zoom_td([]), (1, 3)),
        (_zoom_td(), (1, 3)),
    ],
)
def test_the_zoom_levels_are_the_player_configs_items(
    td: dict[str, Any], levels: tuple[int, ...]
) -> None:
    assert gen.zoom_levels("T9ZZ1", td) == levels


@pytest.mark.parametrize(
    "td",
    [
        _zoom_td([1, 3], [1, 3, 5]),
        _zoom_td([1, 5], ...),
        _zoom_td(["1", "3"]),
        _zoom_td([0, 3]),
        _zoom_td([True, 3]),
        _zoom_td("1,3"),
        _zoom_td(""),
    ],
)
def test_zoom_levels_the_rule_cannot_read_stop_the_generator(td: dict[str, Any]) -> None:
    with pytest.raises(SystemExit, match="pictureZoomItems"):
        gen.zoom_levels("T9ZZ1", td)


def test_the_cache_lists_gates_and_levels_of_zoom_products_only(tmp_path: Path) -> None:
    """Read from a cache without Node: a product without ``set_picture_zoom`` is left out."""
    for code, td in {
        "T9ZZ1": _zoom_td([1, 3, 5]),
        "T9ZZ2": _zoom_td([1, 3, 5], zoom=False),
        "T9ZZ3": _td(SINGLE_ONLY, "view_mode"),
    }.items():
        (tmp_path / code).mkdir()
        (tmp_path / code / "td.json").write_text(json.dumps(td), encoding="utf-8")
    gates, levels = gen.zoom_view_gates(tmp_path)
    assert gates == {"T9ZZ1": None, "T9ZZ3": "view_mode"}
    assert levels == {"T9ZZ1": (1, 3, 5), "T9ZZ3": (1, 3)}


def test_the_gates_and_levels_render_into_the_module() -> None:
    text = gen.render(
        {"T9ZZ1": {"set_picture_zoom": {"SINGLE": "standard"}}}, {"T9ZZ1": None}, {"T9ZZ1": (1, 3)}
    )
    assert 'ZOOM_VIEW_GATES: Final[dict[str, str | None]] = {\n    "T9ZZ1": None,\n}' in text
    assert 'ZOOM_LEVELS: Final[dict[str, tuple[int, ...]]] = {\n    "T9ZZ1": (1, 3),\n}' in text
    text = gen.render(
        {}, {"T9ZZ1": "view_mode", "T9ZZ2": None}, {"T9ZZ1": (2,), "T9ZZ2": (1, 3, 5)}
    )
    assert '    "T9ZZ1": "view_mode",\n    "T9ZZ2": None,\n' in text
    assert '    "T9ZZ1": (2,),\n    "T9ZZ2": (1, 3, 5),\n' in text
    namespace: dict[str, Any] = {}
    exec(compile(text, "<generated>", "exec"), namespace)  # noqa: S102 - the generator's own text
    assert namespace["ZOOM_LEVELS"] == {"T9ZZ1": (2,), "T9ZZ2": (1, 3, 5)}
