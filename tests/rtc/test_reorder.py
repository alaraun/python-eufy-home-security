"""``rtc/reorder.py``: a live call's RTP packets put back in sequence order."""

from __future__ import annotations

import itertools
from collections.abc import Collection
from typing import Any

import pytest

from eufy_home_security.rtc.reorder import (
    MAX_DROPOUT,
    MAX_MISORDER,
    REORDER_DEPTH,
    REORDER_WINDOW,
    Released,
    ReorderStats,
    RtpReorderBuffer,
)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def buffer(clock: Clock | None = None, **kwargs: Any) -> RtpReorderBuffer[int]:
    return RtpReorderBuffer(clock=clock or Clock(), **kwargs)


def push_all(buf: RtpReorderBuffer[int], indices: list[int]) -> list[Released[int]]:
    return [out for i in indices for out in buf.push(i, i)]


class Rules:
    """Frame bounds of int packets: the indices that open an access unit, end a frame,
    carry a keyframe slice and continue a NAL unit (``inner``: a fragment's middle or end;
    every other packet begins one)."""

    def __init__(
        self,
        opens: Collection[int],
        ends: Collection[int] = (),
        keys: Collection[int] = (),
        inner: Collection[int] = (),
    ) -> None:
        self._opens, self._ends, self._keys, self._inner = opens, ends, keys, inner

    def opens(self, packet: int) -> bool:
        return packet in self._opens

    def begins(self, packet: int) -> bool:
        return packet not in self._inner

    def ends(self, packet: int) -> bool:
        return packet in self._ends

    def keyframe(self, packet: int) -> bool:
        return packet in self._keys


def test_the_bounds_hold_the_apps_packet_buffer_and_a_short_wait() -> None:
    """At most 512 packets held (the app's packet buffer starts at that size), a gap waited
    for 0.1 s; a packet more than 3000 ahead or 256 behind is far from the others."""
    assert REORDER_DEPTH == 512
    assert REORDER_WINDOW == 0.1
    assert (MAX_DROPOUT, MAX_MISORDER) == (3000, 256)


def test_packets_in_order_pass_at_once() -> None:
    buf = buffer()
    for index in range(100, 110):
        assert buf.push(index, index) == [Released(index, after_loss=False)]
    assert buf.held == 0
    assert buf.stats == ReorderStats()


@pytest.mark.parametrize("order", list(itertools.permutations(range(1, 5))))
def test_reordered_packets_go_out_in_sequence_order(order: tuple[int, ...]) -> None:
    buf = buffer()
    out = push_all(buf, [0, *order, 5])
    assert [r.packet for r in out] == [0, 1, 2, 3, 4, 5]
    assert not any(r.after_loss for r in out)
    assert buf.held == 0
    assert buf.stats.late == 0
    assert buf.stats.lost == 0
    # Each packet that arrived after a later one was put back in place.
    expected = sum(1 for k, i in enumerate(order) if any(j > i for j in order[:k]))
    assert buf.stats.reordered == expected


def test_a_packet_is_held_only_until_the_gap_before_it_fills() -> None:
    buf = buffer()
    assert push_all(buf, [0, 2, 3]) == [Released(0, after_loss=False)]
    assert buf.held == 2
    assert [r.packet for r in buf.push(1, 1)] == [1, 2, 3]
    assert buf.held == 0


def test_duplicates_and_packets_behind_the_last_released_are_dropped() -> None:
    buf = buffer()
    out = push_all(buf, [10, 11, 11, 13, 13, 9, 12, 10])
    assert [r.packet for r in out] == [10, 11, 12, 13]
    assert buf.stats.late == 4  # 11 again, 13 again while held, 9 before the first, 10 again


def test_a_gap_is_given_up_once_its_oldest_held_packet_waited_the_window() -> None:
    clock = Clock()
    buf = buffer(clock, window=0.5)  # binary fractions: the sums below are exact
    assert push_all(buf, [0, 1, 4]) == [Released(0, False), Released(1, False)]
    clock.now += 0.25
    assert buf.push(5, 5) == []
    clock.now += 0.1875
    assert buf.push(6, 6) == []  # 4 waited under the window
    clock.now += 0.0625
    out = buf.push(7, 7)  # 4 waited the window: 2 and 3 are lost
    assert out == [Released(4, True), Released(5, False), Released(6, False), Released(7, False)]
    assert (buf.stats.lost, buf.held) == (2, 0)
    assert buf.push(2, 2) == []  # arrives after its gap was given up
    assert buf.stats.late == 1


def test_the_window_runs_from_the_first_packet_held_not_the_last() -> None:
    clock = Clock()
    buf = buffer(clock, window=0.1)
    push_all(buf, [0, 2])
    held = []
    for index in range(3, 7):
        clock.now += 0.03
        held.append([r.packet for r in buf.push(index, index)])
    # 2's wait runs from its own arrival, whatever arrives behind it.
    assert held == [[], [], [], [2, 3, 4, 5, 6]]
    assert buf.stats.lost == 1


def test_a_gap_is_given_up_when_more_than_depth_packets_are_held() -> None:
    buf = buffer(depth=4)
    assert push_all(buf, [0, 2, 3, 4, 5]) == [Released(0, False)]
    assert buf.held == 4
    out = buf.push(6, 6)
    assert out == [Released(i, i == 2) for i in range(2, 7)]
    assert (buf.stats.lost, buf.held) == (1, 0)


def test_after_a_lost_gap_the_next_gap_is_waited_for_again() -> None:
    clock = Clock()
    buf = buffer(clock, window=0.1)
    push_all(buf, [0, 2])
    clock.now += 0.1
    assert [(r.packet, r.after_loss) for r in buf.push(4, 4)] == [(2, True)]
    assert buf.held == 1  # 4 waits for 3, from its own arrival
    clock.now += 0.05
    assert [(r.packet, r.after_loss) for r in buf.push(3, 3)] == [(3, False), (4, False)]
    assert buf.stats.lost == 1


def test_given_up_gaps_release_only_up_to_the_next_gap() -> None:
    clock = Clock()
    buf = buffer(clock, window=0.1)
    push_all(buf, [0, 2, 5])
    clock.now += 0.1
    out = buf.push(6, 6)  # 2 and 5 both waited the window: two gaps given up
    assert out == [Released(2, True), Released(5, True), Released(6, False)]
    assert buf.stats.lost == 3


def test_the_order_is_by_extended_index_across_a_sequence_wrap() -> None:
    buf = buffer()
    wrap = 1 << 16
    out = push_all(buf, [wrap - 2, wrap, wrap - 1, wrap + 1])
    assert [r.packet for r in out] == [wrap - 2, wrap - 1, wrap, wrap + 1]
    assert buf.stats.reordered == 1


def test_a_sequence_number_extends_to_the_index_nearest_the_highest_taken() -> None:
    buf = buffer()
    wrap = 1 << 16
    assert buf.extend(5) == wrap + 5  # room for packets before the first
    buf.push(buf.extend(5), 5)
    assert buf.extend(0xFFFE) == wrap - 2
    assert buf.extend(5 + 0x7FFF) == wrap + 5 + 0x7FFF
    assert buf.extend(5 + 0x8000) == 5 + 0x8000  # half the range away: behind
    for sequence in range(5, 0xFFFF, MAX_DROPOUT):
        buf.push(buf.extend(sequence), 0)
    assert buf.extend(3) == 2 * wrap + 3
    buf.push(buf.extend(3), 0)
    buf.push(buf.extend(0xFFFF), 0)  # late, from before the wrap
    assert buf.extend(4) == 2 * wrap + 4


def test_a_packet_from_before_a_wrap_behind_the_first_one_is_put_in_front() -> None:
    buf = buffer(frames=Rules(opens={0xFFFF}))
    assert buf.push(buf.extend(0), 0) == []
    assert buf.push(buf.extend(0xFFFF), 0xFFFF) == [Released(0xFFFF, False), Released(0, False)]


def test_a_given_up_gap_releases_from_the_lowest_held_packet_not_the_oldest() -> None:
    clock = Clock()
    buf = buffer(clock, window=0.5)
    assert push_all(buf, [0, 5, 3]) == [Released(0, False)]
    clock.now += 0.5
    out = buf.push(6, 6)
    assert out == [Released(3, True), Released(5, True), Released(6, False)]
    assert (buf.stats.lost, buf.held) == (3, 0)


# ── packets far from the others ──────────────────────────────────────────────

AT = 100_000  # the last index taken before a far packet


@pytest.mark.parametrize(
    ("index", "far"),
    [
        (AT + MAX_DROPOUT, False),
        (AT + MAX_DROPOUT + 1, True),
        (AT + 1 - MAX_MISORDER, False),
        (AT - MAX_MISORDER, True),
    ],
    ids=["ahead", "far-ahead", "behind", "far-behind"],
)
def test_the_order_restarts_only_at_packets_far_from_the_others(index: int, far: bool) -> None:
    """A near packet ahead is held behind its gap, a near one behind is late, and the next
    one changes neither; two far ones in a row restart the order at the first."""
    buf = buffer()
    buf.push(AT, AT)
    out = push_all(buf, [index, index + 1])
    assert out == ([Released(index, True), Released(index + 1, False)] if far else [])
    assert buf.stats.order_restarts == int(far)
    behind = not far and index < AT
    assert (buf.stats.late, buf.held) == (2 * behind, 2 * (not far and not behind))


def test_the_dropout_is_counted_from_the_highest_packet_held() -> None:
    buf = buffer()
    push_all(buf, [AT, AT + MAX_DROPOUT, AT + 2 * MAX_DROPOUT])
    assert (buf.held, buf.stats.late) == (2, 0)


@pytest.mark.parametrize("far", [AT + 30_000, AT - 30_000], ids=["ahead", "behind"])
def test_one_far_packet_is_dropped_and_the_order_goes_on(far: int) -> None:
    """Also when its follower comes after a packet in order: it no longer counts."""
    buf = buffer()
    buf.push(AT, AT)
    assert push_all(buf, [far, AT + 1, far + 1, AT + 2]) == [
        Released(AT + 1, False),
        Released(AT + 2, False),
    ]
    assert buf.stats == ReorderStats(late=2)


def test_a_late_packet_after_a_far_one_drops_it_too() -> None:
    """Any packet between a far one and its follower cancels the restart, a duplicate too."""
    buf = buffer()
    far = AT + 30_000
    buf.push(AT, AT)
    assert push_all(buf, [far, AT, far + 1, AT + 1]) == [Released(AT + 1, False)]
    assert buf.stats == ReorderStats(late=3)


def test_far_packets_that_do_not_follow_each_other_do_not_restart_the_order() -> None:
    """A duplicate, a skipped number and the number before: each takes the place of the one
    kept aside."""
    buf = buffer()
    far = AT + 30_000
    buf.push(AT, AT)
    assert push_all(buf, [far, far, far + 2, far + 1]) == []
    assert buf.stats == ReorderStats(late=3)
    assert buf.push(far + 2, far + 2) == [Released(far + 1, True), Released(far + 2, False)]
    assert buf.stats == ReorderStats(late=3, order_restarts=1)


def test_a_restarted_order_drops_the_packets_held_and_goes_on_in_its_new_numbers() -> None:
    """The old numbers are far from the new ones, and so may restart the order again."""
    buf = buffer()
    buf.push(buf.extend(40_000), 0)
    assert buf.push(buf.extend(40_002), 2) == []
    assert buf.push(buf.extend(100), 10) == []
    assert buf.push(buf.extend(101), 11) == [Released(10, True), Released(11, False)]
    assert buf.held == 0
    assert buf.push(buf.extend(102), 12) == [Released(12, False)]
    assert buf.push(buf.extend(40_003), 3) == []
    assert buf.push(buf.extend(40_004), 4) == [Released(3, True), Released(4, False)]
    assert buf.stats == ReorderStats(order_restarts=2)


def test_an_order_restarted_lower_again_and_again_goes_on() -> None:
    buf = buffer()
    sequence = 0
    buf.push(buf.extend(sequence), 0)
    for restarts in range(1, 9):
        sequence = (sequence - 30_000) % (1 << 16)
        for step in range(2):
            out = buf.push(buf.extend(sequence + step), step)
        assert out == [Released(0, True), Released(1, False)]
        assert buf.stats == ReorderStats(order_restarts=restarts)


def test_a_far_packet_at_the_edge_of_the_range_is_followed_past_it() -> None:
    """The follower of a packet half the range ahead extends to an index behind."""
    buf = buffer()
    buf.push(buf.extend(0), 0)
    assert buf.push(buf.extend(0x7FFF), 1) == []
    assert buf.push(buf.extend(0x8000), 2) == [Released(1, True), Released(2, False)]


# ── the start of an SSRC's packets ───────────────────────────────────────────


def test_a_first_packet_that_opens_an_access_unit_starts_the_order_at_once() -> None:
    buf = buffer(frames=Rules(opens={10}))
    assert buf.push(10, 10) == [Released(10, False)]
    assert buf.push(9, 9) == []  # a packet of an earlier frame
    assert buf.stats.late == 1


def test_a_packet_behind_a_first_one_that_does_not_open_is_taken() -> None:
    """The first two packets swapped: the order starts at the one that opens."""
    buf = buffer(frames=Rules(opens={10}))
    assert buf.push(11, 11) == []
    assert buf.push(10, 10) == [Released(10, False), Released(11, False)]
    assert buf.push(12, 12) == [Released(12, False)]
    assert (buf.stats.late, buf.stats.lost, buf.stats.reordered) == (0, 0, 1)


def test_an_opener_above_the_lowest_packet_held_does_not_start_the_order() -> None:
    """A packet below the lowest one may still arrive and open its access unit."""
    buf = buffer(frames=Rules(opens={10, 12}))
    assert push_all(buf, [11, 12]) == []
    assert buf.push(10, 10) == [Released(i, False) for i in (10, 11, 12)]
    assert buf.stats.late == 0


@pytest.mark.parametrize("cut", [False, True], ids=["begins", "fragment"])
def test_a_start_without_an_opener_waits_the_window(cut: bool) -> None:
    """No packet that opens an access unit within the window: the order starts at the
    lowest packet held, marked as following a loss only when it continues a NAL unit (a
    fragment's middle or end: its head was lost)."""
    clock = Clock()
    buf = buffer(clock, window=0.5, frames=Rules(opens=set(), inner={11} if cut else ()))
    assert push_all(buf, [12, 11]) == []
    clock.now += 0.25
    assert buf.push(13, 13) == []  # 12 waited under the window
    clock.now += 0.25
    out = buf.push(14, 14)
    assert out == [Released(i, cut and i == 11) for i in range(11, 15)]
    assert (buf.stats.lost, buf.stats.late, buf.held) == (0, 0, 0)


@pytest.mark.parametrize("cut", [False, True], ids=["begins", "fragment"])
def test_a_start_without_an_opener_ends_when_more_than_depth_are_held(cut: bool) -> None:
    buf = buffer(depth=2, frames=Rules(opens=set(), inner={5} if cut else ()))
    assert push_all(buf, [5, 7]) == []
    assert buf.push(8, 8) == [Released(5, cut)]
    assert buf.held == 2
    assert buf.stats.lost == 0


def test_a_start_ended_by_a_complete_keyframe_starts_at_the_lowest_packet() -> None:
    """A call that starts mid-frame: the complete keyframe ends the hold, and the order
    starts at the lowest packet held, not at the keyframe."""
    clock = Clock()
    buf = buffer(clock, frames=Rules(opens={12, 15}, ends={11, 14, 16}, keys={13}, inner={10}))
    out = push_all(buf, [10, 11, 12, 13, 14])
    clock.now += 1.0
    out += push_all(buf, [15, 16])
    assert out == [Released(i, i == 10) for i in range(10, 17)]
    assert (buf.stats.lost, buf.held) == (0, 0)


# ── a complete keyframe behind a gap ─────────────────────────────────────────

KEY_RUN = Rules(opens={0, 4}, ends={1, 6}, keys={4, 5, 6})  # frame 0-1, keyframe 4-6


@pytest.mark.parametrize("order", list(itertools.permutations([4, 5, 6])))
def test_a_complete_keyframe_behind_a_gap_goes_out_at_once(order: tuple[int, ...]) -> None:
    """From a packet that opens an access unit, contiguous through a frame's end, with a
    keyframe slice: the gap before it is given up without waiting the window."""
    buf = buffer(frames=KEY_RUN)
    assert push_all(buf, [0, 1]) == [Released(0, False), Released(1, False)]
    out = push_all(buf, list(order))
    assert out == [Released(4, True), Released(5, False), Released(6, False)]
    assert (buf.stats.lost, buf.held) == (2, 0)


def test_a_complete_keyframe_gives_up_only_the_gap_in_front_of_it() -> None:
    """A packet held behind a further gap after the keyframe still waits for it."""
    buf = buffer(frames=Rules(opens={0, 2}, ends={4}, keys={3}))
    out = push_all(buf, [0, 7, 2, 3, 4])
    assert out == [Released(0, False), Released(2, True), Released(3, False), Released(4, False)]
    assert (buf.held, buf.stats.lost) == (1, 1)


def test_a_gap_window_runs_from_the_first_arrival_not_the_lowest_packet() -> None:
    clock = Clock()
    buf = buffer(clock, window=0.1)
    assert push_all(buf, [0, 5]) == [Released(0, False)]
    clock.now += 0.0625
    assert buf.push(3, 3) == []
    clock.now += 0.0625  # 0.125 after 5 arrived, 0.0625 after 3
    assert buf.push(6, 6) == [Released(3, True), Released(5, True), Released(6, False)]
    assert buf.stats.lost == 3


@pytest.mark.parametrize(
    ("frames", "held"),
    [
        (Rules(opens={0, 4}, ends={1, 6}), [4, 5, 6]),  # a complete frame, not a keyframe
        (KEY_RUN, [4, 5]),  # no end yet
        (KEY_RUN, [5, 6]),  # its opener missing
        (Rules(opens={0, 4}, ends={1, 4, 6}, keys={5, 6}), [4, 5, 6]),  # 5-6 opens nothing
    ],
    ids=["not-key", "no-end", "no-opener", "other-frame-end"],
)
def test_a_frame_behind_a_gap_that_is_not_a_complete_keyframe_waits(
    frames: Rules, held: list[int]
) -> None:
    clock = Clock()
    buf = buffer(clock, window=0.5, frames=frames)
    push_all(buf, [0, 1])
    assert push_all(buf, held) == []
    assert buf.held == len(held)
    clock.now += 0.5
    assert [r.packet for r in buf.push(9, 9)] == held


def test_without_frame_rules_the_first_packet_starts_and_no_frame_jumps_a_gap() -> None:
    buf = buffer()
    assert buf.push(5, 5) == [Released(5, False)]
    assert push_all(buf, [7, 8, 9]) == []
    assert buf.held == 3
