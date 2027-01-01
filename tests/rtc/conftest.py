"""Fixtures the WebRTC tests share."""

from __future__ import annotations

from functools import partial

import pytest

from eufy_home_security.rtc import signaling as signaling_mod
from eufy_home_security.rtc import station_live as station_live_mod
from eufy_home_security.rtc.live_call import start_live


@pytest.fixture
def quick_copies(monkeypatch: pytest.MonkeyPatch) -> None:
    """The re-send schedule of a private CALL twenty times faster."""
    for name in (
        "CALL_RESEND_FAST",
        "CALL_RESEND_FAST_UNTIL",
        "CALL_RESEND_SLOW",
        "CALL_RESEND_UNTIL",
        "WIFI_RESEND_FROM",
        "WIFI_RESEND",
    ):
        monkeypatch.setattr(signaling_mod, name, getattr(signaling_mod, name, 0) / 20, False)


@pytest.fixture
def quick_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    """A station's live view waits 0.3 s, not 5 s, for the answer to its stop: a view whose
    connection is lost gets none."""
    monkeypatch.setattr(station_live_mod, "start_live", partial(start_live, stop_timeout=0.3))
