"""The generated pan/tilt/zoom table (devices/_ptz_data.py)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from eufy_home_security.devices import ptz
from eufy_home_security.devices._ptz_data import ZOOM_LEVELS, ZOOM_VIEW_GATES
from eufy_home_security.devices.ptz import (
    PTZ_IDENTIFIERS,
    ZOOM_LEVELS_FALLBACK,
    PtzForm,
    has_ptz_recipes,
    ptz_actions,
    ptz_form,
    zoom_levels,
    zoom_view_gate,
    zooms_in_dual_view,
)
from eufy_home_security.devices.recipes import PARENT_CONNECT_TYPES, ConnectType, PtzAction

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / ".work" / "cache" / "things_all"


def test_every_listed_action_names_every_connect_type() -> None:
    kinds = {ConnectType.SINGLE, *PARENT_CONNECT_TYPES.values()}
    assert ptz._TABLE
    for code, actions in ptz._TABLE.items():
        assert code == code.upper()
        assert actions, code
        assert set(actions) <= set(PTZ_IDENTIFIERS), code
        for forms in actions.values():
            assert set(forms) == kinds, code


@pytest.mark.parametrize(
    ("code", "action", "connect", "form"),
    [
        # the golden cases (tests/fixtures/thing_models)
        ("T8170", "ptz_action_control", ConnectType.SINGLE, PtzForm.STANDARD),
        ("T8170", "query_preset_positions", ConnectType.SINGLE, PtzForm.STANDARD),
        ("T8410", "ptz_action_control", ConnectType.SINGLE, PtzForm.PLAIN),
        ("T8410C", "ptz_action_control", ConnectType.SINGLE, PtzForm.STANDARD),
        ("T8425", "ptz_action_control", ConnectType.HB3, PtzForm.PLAIN),
        ("T8425", "query_preset_positions", ConnectType.HB3, PtzForm.PLAIN),
        ("T8425", "set_ptz_cruise_preview", ConnectType.HB3, PtzForm.STANDARD),
        ("T8425", "set_picture_zoom", ConnectType.HB3, PtzForm.STANDARD),
        # the app reaches a camera behind these stations over WebRTC only
        ("T8425", "ptz_action_control", ConnectType.NVR, None),
        # a pan/tilt step the handler sends as a 1350 command object
        ("T8423", "ptz_action_control", ConnectType.SINGLE, None),
        # declared, but the handler builds no recipe for it
        ("T84A1", "query_preset_positions", ConnectType.SINGLE, None),
    ],
)
def test_the_handlers_form(
    code: str, action: str, connect: ConnectType, form: PtzForm | None
) -> None:
    assert ptz_form(code, action, connect) is form
    assert ptz_form(code.lower(), action, connect) is form


def test_an_action_the_thing_description_does_not_declare_has_no_form() -> None:
    assert "set_picture_zoom" not in ptz_actions("T8410")
    assert ptz_form("T8410", "set_picture_zoom", ConnectType.SINGLE) is None
    assert "set_preset_positions" not in ptz_actions("T86C1")
    assert "set_preset_positions" in ptz_actions("t8425")


def test_the_user_facing_preset_actions_are_thing_model_actions() -> None:
    assert {a.value for a in PtzAction} == {
        "set_preset_positions",
        "delete_preset_positions",
        "default_preset_positions",
        "get_preset_position_pic",
    }
    assert set(PtzAction) <= set(PTZ_IDENTIFIERS)


@pytest.mark.parametrize(
    ("code", "gate"),
    [
        # the action's available conditions and the player config both name view_mode
        ("T8170", "view_mode"),
        ("t8425", "view_mode"),
        # neither names a view mode: zoom in every view (T8174 is routed by data alone)
        ("T8172", None),
        ("t8172", None),
        ("T8174", None),
        ("T7100", None),
    ],
)
def test_the_view_mode_that_gates_zoom(code: str, gate: str | None) -> None:
    assert zoom_view_gate(code) == gate
    assert zooms_in_dual_view(code) is (gate is None)


def test_zoom_in_dual_view_needs_the_products_data() -> None:
    """A product that declares no zoom, or no product, keeps the single-view rule."""
    assert zoom_view_gate("T8410") is None
    assert not zooms_in_dual_view("T8410")
    assert not zooms_in_dual_view("T8160")
    assert not zooms_in_dual_view(None)


def test_every_zoom_product_has_a_view_gate_entry() -> None:
    assert set(ZOOM_VIEW_GATES) == {c for c, a in ptz._TABLE.items() if "set_picture_zoom" in a}
    assert set(ZOOM_VIEW_GATES.values()) <= {None, *ptz.DUAL_VIEW_VALUES}


@pytest.mark.parametrize(
    ("code", "levels"),
    [
        # the player configuration's pictureZoomItems
        ("T8180", (1, 3, 5)),
        ("t8180", (1, 3, 5)),
        # none named: the app's 1x and 3x
        ("T8172", (1, 3)),
        ("T8170", (1, 3)),
        # no zoom declared
        ("T8410", ()),
        (None, ()),
    ],
)
def test_the_zoom_levels_the_app_offers(code: str | None, levels: tuple[int, ...]) -> None:
    assert zoom_levels(code) == levels


def test_every_zoom_product_has_zoom_levels() -> None:
    assert set(ZOOM_LEVELS) == set(ZOOM_VIEW_GATES)
    assert ZOOM_LEVELS_FALLBACK == (1, 3)
    assert all(levels and min(levels) >= 1 for levels in ZOOM_LEVELS.values())


def test_an_unlisted_product_has_no_recorded_action() -> None:
    assert has_ptz_recipes("T8425")
    assert not has_ptz_recipes("T8160")
    assert not has_ptz_recipes(None)
    assert ptz_actions(None) == frozenset()
    assert ptz_form(None, "ptz_action_control", ConnectType.SINGLE) is None
    assert ptz.app_version()


@pytest.mark.needs_node
@pytest.mark.skipif(not CACHE.is_dir(), reason="needs the private thing-model cache")
def test_the_table_is_what_the_generator_writes() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_ptz.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    assert result.returncode == 0, result.stdout + result.stderr
