"""The radar detection zone codec (devices/radar_zones.py): five distance rows over eight
angles, stored as ``{"block_list": [...], "model": mode}``."""

from __future__ import annotations

import base64
import itertools
import json

import pytest

from eufy_home_security.devices import radar_zones
from eufy_home_security.devices.radar_zones import (
    ADVANCED_MODE,
    ANGLES,
    DEFAULT_ZONE,
    DISTANCES,
    STANDARD_MODE,
    RadarZone,
    decode_rows,
    encode_rows,
    parse_zone,
    zone_distance,
)


def test_the_zone_has_eight_angles_five_distances_and_two_modes() -> None:
    assert ANGLES == ("A", "B", "C", "D", "E", "F", "G", "H")
    assert DISTANCES == (1, 2, 3, 4, 5)
    assert (STANDARD_MODE, ADVANCED_MODE) == (0, 1)


def test_the_default_zone_is_standard_with_every_angle_at_three() -> None:
    assert RadarZone((0, 0, 0, 65535, 65535), STANDARD_MODE) == DEFAULT_ZONE
    assert DEFAULT_ZONE.distances() == (3,) * 8


@pytest.mark.parametrize(
    ("distances", "rows"),
    [
        ((3,) * 8, (0, 0, 0, 65535, 65535)),
        ((5,) * 8, (0, 0, 0, 0, 0)),  # every row full: 0
        ((0,) * 8, (65535,) * 5),  # no angle in any row: 65535
        ((2, 0, 0, 0, 0, 0, 0, 0), (65534, 65534, 65535, 65535, 65535)),  # A: bit 0
        ((5, 5, 5, 5, 5, 5, 5, 1), (0, 65408, 65408, 65408, 65408)),  # H: bit 7 left out
        ((3, 3, 5, 3, 3, 3, 3, 3), (0, 0, 0, 65531, 65531)),  # C: bit 2
    ],
)
def test_a_row_names_the_angles_that_reach_its_distance(
    distances: tuple[int, ...], rows: tuple[int, ...]
) -> None:
    """Row i holds the angles whose distance is at least i: a full row is 0, an empty
    one 65535, any other 65280 plus the bits of the angles it leaves out."""
    assert encode_rows(distances) == rows


def test_decoding_inverts_encoding() -> None:
    for distances in itertools.product((0, 1, 3, 5), repeat=8):
        assert decode_rows(encode_rows(distances)) == distances


@pytest.mark.parametrize(
    ("rows", "distances"),
    [
        ((65280, 65280, 65535, 65535, 65535), (2,) * 8),  # 65280 also names every angle
        ((65534, 65535, 65534, 65535, 65535), (3, 0, 0, 0, 0, 0, 0, 0)),  # last row wins
        ((0, 0, 0, 0, 0, 0), (6,) * 8),  # a sixth row reads 6
        ((65535, 65535, 65535, 65535, 65535), (0,) * 8),
        ((), (0,) * 8),
    ],
)
def test_an_angle_s_distance_is_the_last_row_that_names_it(
    rows: tuple[int, ...], distances: tuple[int, ...]
) -> None:
    assert decode_rows(rows) == distances


def _text(block_list: object, model: object) -> str:
    return json.dumps({"block_list": block_list, "model": model})


@pytest.mark.parametrize(
    ("raw", "zone"),
    [
        (_text([0, 0, 65535, 65535, 65535], 1), RadarZone((0, 0, 65535, 65535, 65535), 1)),
        ('{"model": 1}', RadarZone((0, 0, 0, 65535, 65535), 1)),
        ('{"block_list": [0, 0, 0, 0, 65535]}', RadarZone((0, 0, 0, 0, 65535), 0)),
        (_text([0.0, 65535.0], 1.0), RadarZone((0, 65535), 1)),
        (_text(["0", 65535], "1"), RadarZone((0, 65535), 1)),  # quoted integers too
        (_text([0], None), RadarZone((0,), 0)),
        (_text(None, 1), RadarZone((0, 0, 0, 65535, 65535), 1)),
        (None, DEFAULT_ZONE),
        ("", DEFAULT_ZONE),
        ("not json", DEFAULT_ZONE),
        ("[0, 0]", DEFAULT_ZONE),
        (_text([0, "x"], 1), DEFAULT_ZONE),
        (_text([0, True], 1), DEFAULT_ZONE),
        (_text([0, 0.5], 1), DEFAULT_ZONE),
        (_text([0, None], 1), DEFAULT_ZONE),
        (_text(7, 1), DEFAULT_ZONE),
        (_text([0], True), DEFAULT_ZONE),
        (base64.b64encode(_text([0], 1).encode()).decode(), DEFAULT_ZONE),
    ],
)
def test_a_stored_zone_that_does_not_parse_is_the_default(raw: str | None, zone: RadarZone) -> None:
    """As the eufy app reads it: the JSON text's members, the default zone for an empty
    or unreadable value; a missing list is the default list, a missing mode Standard."""
    assert parse_zone(raw) == zone


def test_a_distance_written_to_every_angle_keeps_the_mode() -> None:
    zone = RadarZone((65534, 65535, 65535, 65535, 65535), ADVANCED_MODE)
    assert zone.with_distance(2, None) == RadarZone((0, 0, 65535, 65535, 65535), ADVANCED_MODE)


def test_a_distance_written_to_one_angle_keeps_the_others() -> None:
    stored = RadarZone(encode_rows((1, 2, 3, 4, 5, 4, 3, 2)), ADVANCED_MODE)
    changed = stored.with_distance(5, 1)
    assert changed.distances() == (5, 2, 3, 4, 5, 4, 3, 2)
    assert changed.mode == ADVANCED_MODE
    assert DEFAULT_ZONE.with_distance(5, 3).block_list == (0, 0, 0, 65531, 65531)
    assert DEFAULT_ZONE.with_distance(1, 8).distances() == (3, 3, 3, 3, 3, 3, 3, 1)


def test_the_body_lists_the_rows_then_the_mode() -> None:
    body = RadarZone((0, 0, 65535, 65535, 65535), 1).body()
    assert body == {"block_list": [0, 0, 65535, 65535, 65535], "model": 1}
    assert list(body) == ["block_list", "model"]


@pytest.mark.parametrize("angle", [0, 9, -1])
def test_an_angle_outside_a_to_h_is_refused(angle: int) -> None:
    with pytest.raises(ValueError, match="angle"):
        DEFAULT_ZONE.with_distance(3, angle)
    with pytest.raises(ValueError, match="angle"):
        zone_distance(None, angle)


@pytest.mark.parametrize("distance", [0, 6, -1])
def test_a_distance_outside_one_to_five_is_not_written(distance: int) -> None:
    with pytest.raises(ValueError, match="distance"):
        DEFAULT_ZONE.with_distance(distance, None)


def test_the_standard_distance_is_the_fourth_angle_s() -> None:
    """The Standard read shows angle D's distance, as the eufy app's screen does."""
    raw = _text(list(encode_rows((2, 2, 2, 4, 2, 2, 2, 2))), STANDARD_MODE)
    assert zone_distance(raw, None) == 4
    assert zone_distance(raw, 4) == 4
    assert zone_distance(raw, 1) == 2
    assert zone_distance(None, None) == 3
    assert radar_zones.STANDARD_SHOWN_ANGLE == 4
