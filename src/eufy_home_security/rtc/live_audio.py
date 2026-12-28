"""A live call's audio: which packets are playable frames, and their time on the video's clock.

:func:`playable_frame` takes the ADTS AAC-LC frame out of an opened payload, 16 kHz mono as the
eufy app plays every device's; :class:`AudioClock` turns its RTP time (48 kHz, whatever the
AAC's rate) into the time of the call's video frames. The two streams have clocks of their own.
As in the eufy app the sender reports of both, once there, say which times belong together, and
audio is taken as it arrives until then; reports that put it far from there are not used. Pure:
no I/O, no clock read. Declared (eufy app); see ``docs/protocol/rtc-signaling.md`` § Receiving.
"""

from __future__ import annotations

from typing import Final

from ..p2p.media import ADTS_HEADER_LEN, LiveAudio, is_aac_lc

AUDIO_CLOCK_HZ: Final = 48_000
AUDIO_TICKS_PER_MS: Final = AUDIO_CLOCK_HZ // 1000
FRAME_TICKS: Final = 3072
"""One frame, 1024 samples at 16 kHz, on the RTP clock."""
MAX_DRIFT: Final = 500 * AUDIO_TICKS_PER_MS
"""Without sender reports, how far the audio may run from the video packets it arrives with
before it is put back (library choice)."""
MAX_REPORT_OFFSET: Final = 1000 * AUDIO_TICKS_PER_MS
"""Sender reports that put the audio further than this from where it arrives are not taken into
use (library choice; the eufy app's bound is 10 s): a consumer holds the picture for audio that
is behind it."""
MAX_REPORT_KEPT: Final = 1500 * AUDIO_TICKS_PER_MS
"""Sender reports in use are left once they put the audio further than this (library choice),
so that the packets' uneven arrival does not move it to and fro."""
REPORT_STEP: Final = 50 * AUDIO_TICKS_PER_MS
"""A smaller change by the sender reports leaves the audio's even steps alone (library
choice)."""
MAX_STEPS: Final = 8
"""Different RTP steps between audio packets that are counted."""

_RATES: Final = (
    96_000,
    88_200,
    64_000,
    48_000,
    44_100,
    32_000,
    24_000,
    22_050,
    16_000,
    12_000,
    11_025,
    8_000,
    7_350,
)
"""ADTS sampling rates by index."""
_PLAYED: Final = (16_000, 1)
_TS_MOD: Final = 1 << 32
_TS_HALF: Final = 1 << 31


def rtp_ticks(earlier: int, later: int) -> int:
    """RTP ticks from ``earlier`` to ``later`` (32-bit timestamps, wrapping; signed)."""
    delta = (later - earlier) % _TS_MOD
    return delta - _TS_MOD if delta >= _TS_HALF else delta


def audio_framing(payload: bytes) -> LiveAudio | None:
    """What an opened audio payload of a live call carries, as the eufy app tells it: AAC-LC
    behind an ADTS syncword, else AAC-ELD; None for one too short to tell."""
    if len(payload) < ADTS_HEADER_LEN:
        return None
    adts = payload[0] == 0xFF and payload[1] >= 0xF0
    return LiveAudio.AAC_LC if adts else LiveAudio.AAC_ELD


def _format(payload: bytes) -> tuple[int | None, int]:
    """The sampling rate (None: a reserved index) and channel configuration of an ADTS header."""
    index = payload[2] >> 2 & 0x0F
    rate = _RATES[index] if index < len(_RATES) else None
    return rate, (payload[2] & 1) << 2 | payload[3] >> 6


def format_text(payload: bytes) -> str:
    """The format an ADTS header names, for the counts (``"16000 Hz x1"``)."""
    rate, channels = _format(payload)
    return f"{'unknown rate' if rate is None else f'{rate} Hz'} x{channels}"


def playable_frame(payload: bytes) -> bytes | None:
    """The first ADTS frame of ``payload``; None when it is not AAC-LC at 16 kHz mono, or is
    empty or cut short."""
    if not is_aac_lc(payload) or _format(payload) != _PLAYED:
        return None
    length = (payload[3] & 3) << 11 | payload[4] << 3 | payload[5] >> 5
    return payload[:length] if ADTS_HEADER_LEN < length <= len(payload) else None


class AudioClock:
    """Audio RTP times on the video's clock, in ticks of :data:`AUDIO_CLOCK_HZ` from the
    call's first picture."""

    def __init__(self) -> None:
        self.restarts = 0
        """Times the audio was moved: its clock jumped, another SSRC, or sender reports."""
        self._ssrc: int | None = None
        self._from: tuple[int, int] | None = None
        """An RTP time and its place."""
        self._reported = False
        """Whether the sender reports of ``_ssrc`` are in use."""

    def place(
        self, ssrc: int, timestamp: int, *, video: int | None, reported: int | None
    ) -> int | None:
        """Where ``timestamp`` belongs; None while nothing tells.

        ``video`` is the time of the newest video packet (None: none came lately),
        ``reported`` the time the sender reports give ``timestamp`` (None without them)."""
        at = None
        if self._from is not None and ssrc == self._ssrc:
            at = self._from[1] + rtp_ticks(self._from[0], timestamp)
        if video is not None:
            target, slack = video, MAX_DRIFT
            in_use = self._reported and ssrc == self._ssrc
            bound = MAX_REPORT_KEPT if in_use else MAX_REPORT_OFFSET
            self._reported = False
            if reported is not None and abs(reported - video) <= bound:
                target, slack, self._reported = reported, REPORT_STEP, True
            if at is None or abs(at - target) > slack:
                self.restarts += self._from is not None
                at = target
        if at is not None:
            self._ssrc, self._from = ssrc, (timestamp, at)
        return at


__all__ = [
    "AUDIO_CLOCK_HZ",
    "AUDIO_TICKS_PER_MS",
    "FRAME_TICKS",
    "MAX_REPORT_KEPT",
    "MAX_STEPS",
    "AudioClock",
    "audio_framing",
    "format_text",
    "playable_frame",
    "rtp_ticks",
]
