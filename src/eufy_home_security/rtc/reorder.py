"""A live call's RTP packets put back in sequence order before depacketizing.

As the eufy app's media receiver does, the packets of one SSRC go out in the order of their
extended index (the 16-bit sequence number carried on past its wraps:
:meth:`RtpReorderBuffer.extend`); a duplicate or a packet behind the last one released is
dropped, and a packet ahead of a missing one is held until the gap fills. The app has a
missing packet sent again (RTCP NACK); the client does not (it asks for a keyframe:
:mod:`.media_feedback`), so only reordering on the path fills a gap: a gap is given up when
the first packet held behind it has waited :data:`REORDER_WINDOW`, when more than
:data:`REORDER_DEPTH` packets are held, or at once when a complete keyframe is held behind
it (the frames before a keyframe are of no use without the lost one); the packet after it
goes out marked as following a loss.

A packet far from the others (more than :data:`MAX_DROPOUT` ahead or :data:`MAX_MISORDER`
behind) does not move the order by itself, as nothing tells a stray one from a sender that
restarted its numbering: it is kept aside, and the order restarts at it only when the next
packet carries the number after it (library rule, after RFC 3550 appendix A.1).

The first packets of an SSRC are held until the lowest one opens an access unit, so a
packet that arrives behind the first one is still taken; when none does within the
window (or the depth), or a complete keyframe is held, the order starts at the lowest one,
marked as following a loss only when it continues a NAL unit (a fragment's middle or end:
its frame's head is missing). Declared (eufy app).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final, NamedTuple, Protocol

MAX_SSRCS: Final = 16
"""SSRCs one receiver keeps in order; the least recently used is dropped."""
REORDER_DEPTH: Final = 512
"""The most packets held behind a gap (library bound; the app's packet buffer starts at
512)."""
REORDER_WINDOW: Final = 0.1
"""Seconds a packet waits for a gap before it to fill (library choice: no packet is sent
again, so only reordering on the path fills one)."""
MAX_DROPOUT: Final = 3000
"""The furthest a packet may be ahead of the highest one taken to follow it (RFC 3550's
value: about 15 s of video at 200 packets a second, more than a live view outlasts)."""
MAX_MISORDER: Final = 256
"""The furthest a packet may be behind the next one due to count as late (library choice):
more than the packets of a 4K keyframe (about 200), and few enough that a stray packet just
ahead of the others costs a slow stream (50 packets a second) about 5 s."""

_SEQ_MOD: Final = 1 << 16
_HALF_SEQ: Final = 1 << 15


@dataclass(slots=True)
class ReorderStats:
    """Counts of the video packets a :class:`RtpReorderBuffer` dropped, held and gave up."""

    late: int = 0
    """Video packets dropped: at or behind the last one released (duplicates included), or
    far from the others with no packet following."""
    reordered: int = 0
    """Video packets that arrived after a later one and were put back in place."""
    lost: int = 0
    """Missing video packets given up."""
    order_restarts: int = 0
    """Times the order went on at packets far from those before them."""


class FrameRules[T](Protocol):
    """A codec's frame bounds, read from single packets."""

    def opens(self, packet: T, /) -> bool:
        """Whether ``packet`` opens an access unit."""

    def begins(self, packet: T, /) -> bool:
        """Whether ``packet`` begins a NAL unit (it is no fragment's middle or end)."""

    def ends(self, packet: T, /) -> bool:
        """Whether ``packet`` ends a frame (the RTP marker bit)."""

    def keyframe(self, packet: T, /) -> bool:
        """Whether ``packet`` carries a keyframe slice."""


class _NoFrameRules:
    """Frame bounds unknown: every packet opens, none ends a keyframe."""

    def opens(self, packet: Any, /) -> bool:
        return True

    def begins(self, packet: Any, /) -> bool:
        return True

    def ends(self, packet: Any, /) -> bool:
        return False

    def keyframe(self, packet: Any, /) -> bool:
        return False


class Released[T](NamedTuple):
    """A packet going out in sequence order."""

    packet: T
    after_loss: bool
    """Whether packets before it are missing: a gap given up, or the start of an SSRC at a
    packet that continues a NAL unit."""


class RtpReorderBuffer[T]:
    """One SSRC's packets in sequence order (not thread-safe; one caller)."""

    def __init__(
        self,
        *,
        window: float = REORDER_WINDOW,
        depth: int = REORDER_DEPTH,
        clock: Callable[[], float] = time.monotonic,
        stats: ReorderStats | None = None,
        frames: FrameRules[T] | None = None,
    ) -> None:
        """``stats`` is counted into (a fresh one when None). Without ``frames`` every
        packet opens an access unit (the first one starts the order) and no keyframe is
        known."""
        self._window = window
        self._depth = depth
        self._clock = clock
        self.stats = ReorderStats() if stats is None else stats
        self._frames: FrameRules[T] = _NoFrameRules() if frames is None else frames
        self._next = -1  # the index released next; -1 before the start
        self._highest = -1
        self._stray: tuple[int, T, float] | None = None  # a far packet's index and arrival
        # index -> (packet, arrival); insertion order is arrival order
        self._held: dict[int, tuple[T, float]] = {}

    @property
    def held(self) -> int:
        """Packets waiting for a gap before them to fill."""
        return len(self._held)

    def extend(self, sequence: int) -> int:
        """The extended index of a packet with the 16-bit ``sequence``: the one nearest to
        the highest index taken (behind it at exactly half the range). The first packet's
        leaves room for a wrap's worth of packets before it."""
        if self._highest < 0:
            return _SEQ_MOD + sequence
        ahead = (sequence - self._highest) % _SEQ_MOD
        return self._highest + (ahead if ahead < _HALF_SEQ else ahead - _SEQ_MOD)

    def push(self, index: int, packet: T) -> list[Released[T]]:
        """Take the packet with extended ``index``; returns the packets it releases, in
        sequence order."""
        now = self._clock()
        if self._stray is not None:
            if (index - self._stray[0]) % _SEQ_MOD == 1:
                return self._restart(self._stray, index + _SEQ_MOD, packet, now)
            self._stray = None
            self.stats.late += 1
        if self._next >= 0 and not (
            self._next - MAX_MISORDER <= index <= self._highest + MAX_DROPOUT
        ):
            self._stray = (index, packet, now)
            return []
        if index < self._next or index in self._held:
            self.stats.late += 1
            return []
        if index < self._highest:
            self.stats.reordered += 1
        self._highest = max(self._highest, index)
        self._held[index] = (packet, now)
        key = None if index == self._next else self._keyframe_from(index)
        if self._next < 0:
            first = min(self._held)
            lowest = self._held[first][0]
            if not (self._frames.opens(lowest) or key is not None or self._overdue(now)):
                return []
            self._next = first
            out = self._release(after_loss=not self._frames.begins(lowest))
        else:
            out = self._release(after_loss=False)
        while self._held and (self._overdue(now) or key in self._held):
            first = min(self._held)
            self.stats.lost += first - self._next
            self._next = first
            out += self._release(after_loss=True)
        return out

    def _restart(
        self, stray: tuple[int, T, float], index: int, packet: T, now: float
    ) -> list[Released[T]]:
        """Go on from the far packet kept aside and ``packet``, which follows it. ``index`` is
        a wrap's worth up: room below, however often the numbering restarts lower."""
        self._stray = None
        self.stats.order_restarts += 1
        self._held = {index - 1: stray[1:], index: (packet, now)}
        self._next, self._highest = index - 1, index
        return self._release(after_loss=True)

    def _overdue(self, now: float) -> bool:
        """Whether too many packets are held, or the first held one waited the window."""
        return (
            len(self._held) > self._depth
            or now - next(iter(self._held.values()))[1] >= self._window
        )

    def _keyframe_from(self, index: int) -> int | None:
        """The first index of a complete keyframe held with ``index`` in it: from a packet
        that opens an access unit, contiguous through a frame's end."""
        held, frames = self._held, self._frames
        end = index
        while not frames.ends(held[end][0]):
            end += 1
            if end not in held:
                return None
        at, key = end, False
        while True:
            packet = held[at][0]
            key = key or frames.keyframe(packet)
            if frames.opens(packet):
                return at if key else None
            at -= 1
            if at not in held or frames.ends(held[at][0]):
                return None

    def _release(self, *, after_loss: bool) -> list[Released[T]]:
        """The held packets from the next index on, up to the first gap."""
        out: list[Released[T]] = []
        while (entry := self._held.pop(self._next, None)) is not None:
            out.append(Released(entry[0], after_loss and not out))
            self._next += 1
        return out
