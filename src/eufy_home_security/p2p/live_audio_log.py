"""What the debug log says of a live view's audio, for either transport.

The receiver of the audio reports each record (over WebRTC: packet), its kind once that is
read, and whether the library handed it on. :class:`LiveAudioLog` words that: a DEBUG line
when the kind is first known and at each change, and the count for the view's closing line.
It decides nothing about the audio itself.
"""

from __future__ import annotations

import logging
from typing import Final

from .media import LiveAudio

MAX_AUDIO_LINES: Final = 8
"""Lines about the kind of a view's audio at most: a stream that flips between two kinds
stays countable in the closing line without flooding the log."""

_NAMES: Final = {
    LiveAudio.AAC_LC: "AAC-LC",
    LiveAudio.AAC_ELD: "AAC-ELD",
    LiveAudio.OTHER: "other",
}


class LiveAudioLog:
    """The audio lines of one live view, logged to ``logger`` and led by :attr:`view`."""

    def __init__(self, logger: logging.Logger, view: str) -> None:
        self.view = view
        """Names the view (the redacted station and the stream)."""
        self._logger = logger
        self._records = 0
        self._kinds: dict[tuple[LiveAudio, bool], int] = {}
        """Records by kind and whether they were delivered, in order of appearance."""
        self._latest: tuple[LiveAudio, bool] | None = None
        self._lines = 0

    def came(self) -> None:
        """Count an audio record of the view's camera, whatever becomes of it."""
        self._records += 1

    def read(self, kind: LiveAudio, *, delivered: bool, detail: str = "") -> None:
        """Take the ``kind`` of a counted record and whether it is one the library delivers;
        ``detail`` says more of the format when a line is logged for it."""
        latest = (kind, delivered)
        self._kinds[latest] = self._kinds.get(latest, 0) + 1
        if latest == self._latest:
            return
        self._latest = latest
        if self._lines >= MAX_AUDIO_LINES:
            return
        self._lines += 1
        if not delivered:
            outcome = "not delivered, the view stays silent while the camera sends it"
        elif kind is LiveAudio.AAC_LC:
            outcome = "delivered"
        else:
            outcome = "delivered as it came, a player may not play it"
        self._logger.debug(
            "%s audio is %s%s: %s%s",
            self.view,
            _NAMES[kind],
            f" ({detail})" if detail else "",
            outcome,
            "; further changes are not logged" if self._lines == MAX_AUDIO_LINES else "",
        )

    def summary(self) -> str:
        """The records counted, by kind, for the view's closing line; those dropped
        without a kind (:meth:`read` not called) apart."""
        if not self._records:
            return "audio: none"
        parts = [
            f"{count} {_NAMES[kind]}{'' if delivered else ' (not delivered)'}"
            for (kind, delivered), count in self._kinds.items()
        ]
        if unread := self._records - sum(self._kinds.values()):
            parts.append(f"{unread} dropped")
        return f"audio: {', '.join(parts)}"


__all__ = ["MAX_AUDIO_LINES", "LiveAudioLog"]
