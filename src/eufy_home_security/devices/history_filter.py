"""Stations whose history query applies a camera filter, where a user measured it.

The eufy app's camera screens ask a station's history for every device's rows and pick the
camera's from the answer; only its sensor screens name a device in ``device_info``. Where a
user measured that a station applies ``device_info`` to a camera's rows as well, the library
names the camera there. That is the library's own choice, not the app's: it is recorded here
per station product code as data, graded :attr:`~.support.Support.REPORTED`. The client still
picks the camera's rows from each answer, and drops the filter for that station once an
answer carries another device's row (see docs/protocol/commands.md § Event database).
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from .support import Evidence, Support

NATIVE_CAMERA_HISTORY_FILTER: Final[Mapping[str, Evidence]] = MappingProxyType(
    {
        "T8010": Evidence(
            Support.REPORTED,
            "a user's benchmark on a HomeBase 2 (T8010), firmware not stated, with seven"
            " cameras, verb 10017: one camera's seven-day listing took 2-7 queries and"
            " 1.3-4.4 s with the camera named, against 12-72 queries and 8.5-53.4 s station-wide,"
            " with the same recordings; every returned row was the named camera's (PR #336)",
            "the eufy app's camera screens ask station-wide; a HomeBase 3 (T8030) fw 3.8.9.4"
            " ignores the filter on 10011 and does not answer 10017",
        ),
    }
)
"""The stations whose history query names a camera, by station product code."""


def native_camera_history_filter(station_sn: str) -> Evidence | None:
    """The recorded camera-filter evidence of the station ``station_sn``; None for every
    other station."""
    return NATIVE_CAMERA_HISTORY_FILTER.get(station_sn[:5].upper())
