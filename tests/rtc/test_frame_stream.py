"""``rtc/frame_stream.py``: frames read across a message type's payloads. The bytes are
written out here, not made by the library's encoder."""

from __future__ import annotations

import struct

import pytest

from eufy_home_security.p2p.xzyh import MAX_FRAME_LEN
from eufy_home_security.rtc.frame_stream import FRAME_TIMEOUT, FrameStream


def _frame(body: bytes, kind: int = 0x0547, version: int = 1) -> bytes:
    head = b"XZYH" + struct.pack("<HI", kind, len(body)) + bytes([version, 0, 0xFF, 0, 0, 0])
    return head + body


class _Reader:
    """A stream with a clock and what it gave: frame bodies and drops."""

    def __init__(self) -> None:
        self.now = 100.0
        self.drops: list[str] = []
        self.stream = FrameStream(self.drops.append)

    def feed(self, *payloads: bytes) -> list[bytes]:
        return [f.payload for p in payloads for f in self.stream.feed(p, self.now)]


FIRST, SECOND = _frame(b"first body", version=10), _frame(b"second")


@pytest.mark.parametrize("cut", range(len(FIRST) + 1))
def test_a_frame_cut_at_any_byte_is_read_whole(cut: int) -> None:
    reader = _Reader()
    (frame,) = [f for p in (FIRST[:cut], FIRST[cut:]) for f in reader.stream.feed(p, 0.0)]
    assert (frame.type, frame.subheader, frame.payload) == (
        0x0547,
        bytes([10, 0, 0xFF, 0, 0, 0]),
        b"first body",
    )
    assert reader.drops == []


@pytest.mark.parametrize("size", [1, 3, 15, 17, 1000])
def test_frames_are_read_whatever_the_messages_hold(size: int) -> None:
    """Parts of one byte up to every frame in one message: the same frames, in order."""
    data = FIRST + _frame(b"") + SECOND
    reader = _Reader()
    bodies = reader.feed(*(data[i : i + size] for i in range(0, len(data), size)))
    assert (bodies, reader.drops) == ([b"first body", b"", b"second"], [])


@pytest.mark.parametrize("held", [2, 9, 20], ids=["magic", "header", "body"])
def test_a_frame_that_is_never_finished_is_dropped_after_its_time(held: int) -> None:
    reader = _Reader()
    assert reader.feed(_frame(bytes(900))[:held]) == []
    reader.now += FRAME_TIMEOUT
    assert reader.feed(SECOND, FIRST) == [b"second", b"first body"]
    assert reader.drops == ["a frame was not finished within 20s"]


def test_a_frame_is_waited_for_from_its_start_not_from_its_last_part() -> None:
    reader = _Reader()
    frame = _frame(bytes(30))
    assert reader.feed(frame[:20]) == []
    reader.now += FRAME_TIMEOUT - 1
    assert reader.feed(frame[20:25]) == []
    reader.now += 0.5
    assert reader.feed(frame[25:]) == [bytes(30)]  # in time
    assert reader.drops == []
    reader.feed(frame[:20])
    reader.now += FRAME_TIMEOUT - 1
    reader.feed(frame[20:25])
    reader.now += 1
    assert reader.feed(SECOND) == [b"second"]
    assert len(reader.drops) == 1


@pytest.mark.parametrize("before", [SECOND, b"XZYjunk"], ids=["frame", "junk"])
def test_the_next_frame_gets_its_own_time(before: bytes) -> None:
    """The time of an unfinished frame starts with it, not with the one before it."""
    reader = _Reader()
    reader.feed(before[:3])
    reader.now += FRAME_TIMEOUT - 1
    reader.feed(before[3:] + FIRST[:20])
    drops = len(reader.drops)
    reader.now += FRAME_TIMEOUT - 1
    assert reader.feed(FIRST[20:]) == [b"first body"]
    assert len(reader.drops) == drops


def test_a_finished_frame_leaves_no_time_running() -> None:
    reader = _Reader()
    reader.feed(FIRST[:20], FIRST[20:])
    reader.now += 10 * FRAME_TIMEOUT
    assert reader.feed(SECOND[:9], SECOND[9:]) == [b"second"]
    assert reader.drops == []


@pytest.mark.parametrize("junk", [b"j", b"not a frame", b"XZYZ" + bytes(40)])
def test_a_message_that_is_no_frame_is_one_drop_and_harms_no_other(junk: bytes) -> None:
    reader = _Reader()
    assert reader.feed(SECOND, junk, junk, FIRST) == [b"second", b"first body"]
    assert reader.drops == [f"{len(junk)} bytes are no XZYH frame"] * 2


def test_a_half_frame_takes_the_next_ones_bytes_and_the_stream_recovers() -> None:
    """A station that breaks a frame off and goes on: the bytes of the next frame are read
    as the rest of it, as the eufy app reads them; the one after is whole again."""
    reader = _Reader()
    assert reader.feed(_frame(b"12345")[:-3]) == []
    assert reader.feed(SECOND) == [b"12XZY"]
    assert reader.feed(FIRST) == [b"first body"]
    assert reader.drops == [f"{len(SECOND) - 3} bytes are no XZYH frame"]


def test_a_declared_length_over_the_bound_is_not_waited_for() -> None:
    reader = _Reader()
    huge = b"XZYH" + struct.pack("<HI", 1, MAX_FRAME_LEN + 1) + bytes(6)
    assert reader.feed(huge, SECOND) == [b"second"]
    assert len(reader.drops) == 1


def test_a_stream_reads_past_its_16_bit_message_count() -> None:
    reader = _Reader()
    empty = _frame(b"")
    for _ in range(0x10000 - 1):
        assert reader.stream.feed(empty, 0.0)
    assert reader.feed(FIRST[:5], FIRST[5:], SECOND) == [b"first body", b"second"]
