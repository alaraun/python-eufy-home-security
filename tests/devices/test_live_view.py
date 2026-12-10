"""The app's live view of a camera with lenses (devices/live_view.py)."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

from eufy_home_security.devices.live_view import (
    PIP_CORD_DEFAULT,
    Lens,
    LensView,
    ViewMode,
    default_lens_view,
    live_view,
    multi_live_view_mode,
    parse_lenses,
    player_input,
    player_view,
    rtc_player_input,
)
from eufy_home_security.devices.recipes import StitchMode
from eufy_home_security.devices.webrtc import RouteDevice
from eufy_home_security.exceptions import UnsupportedError
from eufy_home_security.testing import SYNTHETIC
from tests.json_depth import past_the_bound

GOLDEN = Path(__file__).resolve().parent.parent / "fixtures" / "thing_models" / "T8172.json"
KEY = "0123456789ABCDEF" * 16
TWO = (Lens(1, 0), Lens(1, 1))


def _entry(chn: int, index: int, sensor: int) -> dict[str, int]:
    return {"cameraType": 0, "chn": chn, "index": index, "sensor": sensor}


@pytest.mark.parametrize(
    ("value", "lenses"),
    [
        ('[{"type":1,"id":0},{"type":1,"id":1}]', TWO),
        ('[{"type":"2","id":"1"}]', (Lens(2, 1),)),
        (None, ()),
        ("", ()),
        ("[]", ()),
        ("not json", ()),
        ("null", ()),
        ("5", ()),
        ('{"type":1,"id":0}', ()),
        ('[{"type":1}]', (Lens(1, 0),)),
        ('[{"id":1,"extra":2}]', (Lens(0, 1),)),
        ('[{"type":1,"id":0},3]', ()),
        ('[{"type":1,"id":0},{"type":1,"id":null}]', ()),
        ('[{"type":1,"id":0},{"type":"x","id":1}]', ()),
        pytest.param(f"[{past_the_bound({'type': 1, 'id': 0})}]", (), id="deep"),
    ],
)
def test_the_lens_list_reads_as_the_app_reads_it(value: str | None, lenses: tuple[Lens]) -> None:
    assert parse_lenses(value) == lenses


def test_the_live_page_opens_stacked_with_lenses_and_on_the_fixed_lens_without() -> None:
    assert default_lens_view(TWO) is LensView.STACKED
    assert default_lens_view((Lens(1, 1),)) is LensView.STACKED
    assert default_lens_view(()) is LensView.MAIN


@pytest.mark.parametrize(
    ("view", "stitch", "entries", "video_type", "cord"),
    [
        (LensView.MAIN, StitchMode.SINGLE, [_entry(3, 0, 0)], 0, None),
        (LensView.SUB, StitchMode.SINGLE, [_entry(3, 0, 1)], 1, None),
        (LensView.STACKED, StitchMode.STACKED, [_entry(3, 0, 0), _entry(3, 1, 1)], 0, None),
        (LensView.PIP, StitchMode.PIP, [_entry(3, 0, 0), _entry(3, 1, 1)], 9, PIP_CORD_DEFAULT),
    ],
)
def test_each_layout_of_a_two_lens_camera(
    view: LensView,
    stitch: StitchMode,
    entries: list[dict[str, int]],
    video_type: int,
    cord: tuple[float, ...] | None,
) -> None:
    got = live_view(3, TWO, view)
    assert (got.view, got.stitch_mode, got.audio_chn) == (view, stitch, 3)
    assert [dict(e) for e in got.chn_list] == entries
    assert (got.station_video_type, got.pip_cord) == (video_type, cord)


def test_a_layout_of_several_lenses_keeps_the_list_order_and_places_the_fixed_lens_first() -> None:
    got = live_view(2, (Lens(1, 1), Lens(1, 0), Lens(1, 2)), LensView.STACKED)
    assert [dict(e) for e in got.chn_list] == [_entry(2, 1, 1), _entry(2, 0, 0), _entry(2, 1, 2)]


@pytest.mark.parametrize("view", [LensView.STACKED, LensView.PIP])
def test_a_layout_of_several_lenses_without_a_lens_list_names_the_fixed_lens(
    view: LensView,
) -> None:
    assert [dict(e) for e in live_view(4, (), view).chn_list] == [_entry(4, 0, 0)]


def test_one_lens_names_the_lens_asked_for_with_or_without_a_lens_list() -> None:
    assert [dict(e) for e in live_view(4, (), LensView.SUB).chn_list] == [_entry(4, 0, 1)]


def _golden_inputs() -> dict[str, dict[str, Any]]:
    """The HomeBase 3 player inputs of the golden cases, by layout."""
    cases = json.loads(GOLDEN.read_text(encoding="utf-8"))["cases"]
    by_mode = {
        StitchMode.SINGLE: {0: "main", 1: "sub"},
        StitchMode.STACKED: {0: "stacked"},
        StitchMode.PIP: {9: "pip"},
    }
    out = {}
    for case in cases:
        payload = case["payload"]
        if case["identifier"] == "open_live_stream" and "stitch_mode" in payload:
            name = by_mode[StitchMode(payload["stitch_mode"])][payload["station_video_type"]]
            out[name] = payload
    return out


@pytest.mark.parametrize("view", list(LensView))
def test_the_homebase3_player_input_is_the_golden_cases(view: LensView) -> None:
    got = player_input(
        account_id=SYNTHETIC.account_id,
        key_hex=KEY,
        view=live_view(3, TWO, view),
        station_fields=True,
    )
    assert got == _golden_inputs()[view.value]


def test_the_player_input_elsewhere_carries_no_view() -> None:
    got = player_input(
        account_id="a", key_hex="k", view=live_view(3, TWO, LensView.PIP), station_fields=False
    )
    assert got == {
        "key": "k",
        "userId": "a",
        "ClientOS": "ANDROID",
        "streamType": 0,
        "cameraType": 0,
        "entryType": 0,
    }


@pytest.mark.parametrize(
    ("view", "mode"),
    [
        (LensView.MAIN, ViewMode.SINGLE_MAIN),
        (LensView.SUB, ViewMode.SINGLE_SUB),
        (LensView.STACKED, ViewMode.STITCH_MAIN_TOP_SUB_BOTTOM),
        (LensView.PIP, ViewMode.PIP_SUB_BOTTOM_RIGHT),
    ],
)
def test_each_layout_names_its_multi_live_view_mode(view: LensView, mode: ViewMode) -> None:
    assert multi_live_view_mode(live_view(3, TWO, view)) is mode


@pytest.mark.parametrize(
    ("video_type", "mode"),
    [
        (0, ViewMode.SINGLE_MAIN),
        (1, ViewMode.SINGLE_SUB),
        (5, ViewMode.PIP_MAIN_BOTTOM_RIGHT),
        (9, ViewMode.PIP_SUB_BOTTOM_RIGHT),
        (3, ViewMode.DEFAULT),
    ],
)
def test_a_picture_in_picture_view_mode_follows_its_station_video_type(
    video_type: int, mode: ViewMode
) -> None:
    view = dataclasses.replace(live_view(3, TWO, LensView.PIP), station_video_type=video_type)
    assert multi_live_view_mode(view) is mode


@pytest.mark.parametrize(
    ("view", "entries", "mode"),
    [
        (LensView.MAIN, (), ViewMode.DEFAULT),
        (LensView.STACKED, (), ViewMode.STITCH_MAIN_TOP_SUB_BOTTOM),
        (LensView.SUB, (_entry(3, 1, 0), _entry(3, 0, 1)), ViewMode.SINGLE_SUB),
        (LensView.STACKED, (_entry(3, 1, 0), _entry(3, 0, 1)), ViewMode.STITCH_MAIN_BOTTOM_SUB_TOP),
    ],
    ids=["one-lens-empty", "stacked-empty", "one-lens-moving-first", "stacked-moving-on-top"],
)
def test_the_multi_live_view_mode_reads_the_lens_at_index_0(
    view: LensView, entries: tuple[dict[str, int], ...], mode: ViewMode
) -> None:
    got = dataclasses.replace(live_view(3, TWO, view), chn_list=entries)
    assert multi_live_view_mode(got) is mode


def test_a_view_without_a_lens_at_index_0_names_no_multi_live_view_mode() -> None:
    view = dataclasses.replace(live_view(3, TWO, LensView.STACKED), chn_list=(_entry(3, 1, 1),))
    with pytest.raises(UnsupportedError, match="index 0"):
        multi_live_view_mode(view)


def _behind(code: str, station_code: str, firmware: str = "1.0.0.0") -> list[RouteDevice]:
    hub = station_code + SYNTHETIC.station_sn[5:]
    return [
        RouteDevice(
            serial=code + "P2000067890", product_code=code, station_serial=hub, firmware=firmware
        ),
        RouteDevice(serial=hub, product_code=station_code, station_serial=hub),
    ]


@pytest.mark.parametrize(
    ("code", "station_code", "firmware", "view_mode"),
    [
        ("T8215", "T8030", "1.0.0.0", -1),  # no multi-live flag: the default
        ("T8217", "T8030", "1.0.0.0", -1),  # its flag reads false
        ("T8174", "T8030", "1.0.0.0", -1),  # its flag is not available behind a HomeBase 3
        ("T8172", "T8030", "1.0.0.0", None),  # a prefix the player adds none for
        ("T8172", "T9000", "0.0.5.9", None),  # below the flag's firmware bound
    ],
)
def test_outside_a_multi_live_view_the_player_adds_its_default_view_mode(
    code: str, station_code: str, firmware: str, view_mode: int | None
) -> None:
    devices = _behind(code, station_code, firmware)
    view = live_view(3, TWO, LensView.STACKED)
    assert player_view(view, devices[0].serial, devices) == dataclasses.replace(
        view, view_mode=view_mode
    )


@pytest.mark.parametrize(
    ("code", "station_code", "firmware"),
    [("T8172", "T9000", "0.0.6.0"), ("T8174", "T8N00", "1.0.0.0"), ("T8404", "T9000", "1.0.0.0")],
)
@pytest.mark.parametrize("lens_view", list(LensView))
def test_a_multi_live_view_opens_as_one_lens_named_by_its_view_mode(
    code: str, station_code: str, firmware: str, lens_view: LensView
) -> None:
    devices = _behind(code, station_code, firmware)
    view = live_view(3, TWO, lens_view)
    got = player_view(view, devices[0].serial, devices)
    assert got == dataclasses.replace(
        view, stitch_mode=StitchMode.SINGLE, view_mode=int(multi_live_view_mode(view))
    )


def test_a_device_not_listed_gets_the_default_view_mode() -> None:
    view = live_view(3, (), LensView.MAIN)
    assert player_view(view, "T8174P2000067890", []).view_mode == -1


@pytest.mark.parametrize("station_fields", [True, False])
def test_the_player_input_carries_the_view_mode_with_the_view(station_fields: bool) -> None:
    view = dataclasses.replace(live_view(3, TWO, LensView.MAIN), view_mode=0)
    got = player_input(account_id="a", key_hex="k", view=view, station_fields=station_fields)
    assert got.get("view_mode") == (0 if station_fields else None)
    rtc = rtc_player_input(account_id="a", view=view, msg_id=1)
    assert rtc["view_mode"] == 0
    assert "view_mode" not in rtc_player_input(
        account_id="a", view=live_view(3, TWO, LensView.MAIN), msg_id=1
    )
