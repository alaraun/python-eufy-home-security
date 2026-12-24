"""Fixtures the WebRTC tests share."""

from __future__ import annotations

import pytest

from eufy_home_security.rtc import signaling as signaling_mod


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
