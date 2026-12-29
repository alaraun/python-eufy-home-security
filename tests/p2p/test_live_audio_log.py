"""``p2p/live_audio_log.py``: the log lines about a live view's audio, for both transports."""

from __future__ import annotations

import logging

import pytest

from eufy_home_security.p2p.live_audio_log import MAX_AUDIO_LINES, LiveAudioLog
from eufy_home_security.p2p.media import LiveAudio

_LOGGER = logging.getLogger("eufy_home_security.test_live_audio_log")
_SILENT = "not delivered, the view stays silent while the camera sends it"


@pytest.fixture
def audio(caplog: pytest.LogCaptureFixture) -> LiveAudioLog:
    caplog.set_level(logging.DEBUG, logger=_LOGGER.name)
    return LiveAudioLog(_LOGGER, "view")


def _take(audio: LiveAudioLog, kind: LiveAudio, *, delivered: bool = True, count: int = 1) -> None:
    for _ in range(count):
        audio.came()
        audio.read(kind, delivered=delivered)


@pytest.mark.parametrize(
    ("kind", "delivered", "detail", "line"),
    [
        (LiveAudio.AAC_LC, True, "", "view audio is AAC-LC: delivered"),
        (LiveAudio.AAC_LC, False, "8000 Hz x2", f"view audio is AAC-LC (8000 Hz x2): {_SILENT}"),
        (LiveAudio.AAC_ELD, False, "", f"view audio is AAC-ELD: {_SILENT}"),
        (LiveAudio.OTHER, False, "g711", f"view audio is other (g711): {_SILENT}"),
        (
            LiveAudio.OTHER,
            True,
            "",
            "view audio is other: delivered as it came, a player may not play it",
        ),
    ],
)
def test_the_first_record_names_the_kind_and_whether_it_is_delivered(
    audio: LiveAudioLog,
    caplog: pytest.LogCaptureFixture,
    *,
    kind: LiveAudio,
    delivered: bool,
    detail: str,
    line: str,
) -> None:
    audio.came()
    audio.read(kind, delivered=delivered, detail=detail)
    assert [(r.levelno, r.getMessage()) for r in caplog.records] == [(logging.DEBUG, line)]


def test_only_a_change_is_logged_again(
    audio: LiveAudioLog, caplog: pytest.LogCaptureFixture
) -> None:
    """A change of the kind, and of whether the same kind is delivered."""
    _take(audio, LiveAudio.AAC_LC, count=3)
    _take(audio, LiveAudio.AAC_ELD, delivered=False, count=3)
    _take(audio, LiveAudio.AAC_LC, count=3)
    _take(audio, LiveAudio.AAC_LC, delivered=False, count=3)
    assert caplog.messages == [
        "view audio is AAC-LC: delivered",
        f"view audio is AAC-ELD: {_SILENT}",
        "view audio is AAC-LC: delivered",
        f"view audio is AAC-LC: {_SILENT}",
    ]


def test_a_stream_that_flips_between_kinds_logs_a_bounded_number_of_lines(
    audio: LiveAudioLog, caplog: pytest.LogCaptureFixture
) -> None:
    for _ in range(100):
        _take(audio, LiveAudio.AAC_LC)
        _take(audio, LiveAudio.AAC_ELD, delivered=False)
    assert len(caplog.messages) == MAX_AUDIO_LINES == 8
    told = [m.endswith("; further changes are not logged") for m in caplog.messages]
    assert told == [False] * (MAX_AUDIO_LINES - 1) + [True]
    assert audio.summary() == "audio: 100 AAC-LC, 100 AAC-ELD (not delivered)"


def test_the_summary_tells_no_audio_from_audio_dropped_and_not_delivered(
    audio: LiveAudioLog,
) -> None:
    assert audio.summary() == "audio: none"
    audio.came()
    assert audio.summary() == "audio: 1 dropped"
    _take(audio, LiveAudio.OTHER, delivered=False, count=2)
    _take(audio, LiveAudio.OTHER, count=3)
    assert audio.summary() == "audio: 2 other (not delivered), 3 other, 1 dropped"
