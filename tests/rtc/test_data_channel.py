"""``rtc/data_channel.py``: the data channel's framing and its KCP channel.

Header bytes are synthetic, laid out like the device's: the bytes the client leaves
zero carry other values there, which the decoder ignores.
"""

from __future__ import annotations

import asyncio
import gc
import logging
import struct
import time
import zlib

import pytest

from eufy_home_security.exceptions import CommunicationError, ProtocolError, UnsupportedError
from eufy_home_security.rtc import _ikcp
from eufy_home_security.rtc.data_channel import (
    FIRST_MESSAGE_TIMEOUT,
    HEARTBEAT_FRAME,
    HEARTBEAT_INTERVAL,
    KCP_CONV_DATA,
    LINK_HEADER_LEN,
    LINK_HEADER_LEN_OLD,
    MAX_FRAME_LEN,
    MAX_QUEUED_MESSAGES,
    OUTER_HEAD_MAGIC,
    SILENT_AFTER,
    DataMsgType,
    KcpDataChannel,
    LinkMessage,
    decode_link_frame,
    encode_kcp_prefix,
    encode_link_frame,
    strip_kcp_prefix,
    strip_outer_head,
)


def test_new_header_round_trips() -> None:
    payload = bytes(range(80))
    frame = encode_link_frame(payload, msg_type=DataMsgType.COMMAND, seq=7, now=0x6AD77131)
    assert len(frame) == LINK_HEADER_LEN + len(payload)
    msg = decode_link_frame(frame)
    assert (msg.msg_type, msg.seq, msg.payload) == (DataMsgType.COMMAND, 7, payload)
    assert msg.header_len == LINK_HEADER_LEN


def test_old_header_round_trips() -> None:
    payload = b"\xaa" * 40
    frame = encode_link_frame(payload, msg_type=DataMsgType.NOTIFY, seq=3, old=True, now=0x6AD77131)
    assert len(frame) == LINK_HEADER_LEN_OLD + len(payload)
    msg = decode_link_frame(frame)
    assert (msg.msg_type, msg.seq, msg.payload) == (DataMsgType.NOTIFY, 3, payload)
    assert msg.header_len == LINK_HEADER_LEN_OLD


def test_new_header_bytes() -> None:
    # version 9, header_len 24, payload_len, const 1 @8, time @12, type @16, seq @20.
    frame = encode_link_frame(b"\x00" * 148, msg_type=1, seq=0, now=0x6AD77131)
    head = frame[:LINK_HEADER_LEN]
    assert struct.unpack_from("<H", head, 0) == (9,)
    assert struct.unpack_from("<H", head, 2) == (24,)
    assert struct.unpack_from("<I", head, 4) == (148,)
    assert head[8] == 1
    assert struct.unpack_from("<I", head, 12) == (0x6AD77131,)
    assert head[16] == 1
    assert struct.unpack_from("<I", head, 20) == (0,)


# A current link header with the device's extra bytes set: payload 148, type 1, seq 0.
DEVICE_HEAD = bytes.fromhex("090018009400000001a1b2003344556601c1d2e300000000")


def test_decodes_a_device_header() -> None:
    head = DEVICE_HEAD
    assert len(head) == LINK_HEADER_LEN
    msg = decode_link_frame(head + b"\x11" * 148)
    assert msg.msg_type == 1
    assert msg.seq == 0
    assert len(msg.payload) == 148


@pytest.mark.parametrize(
    "buf",
    [
        b"\x00\x00",  # too short for the version
        struct.pack("<HH", 8, 24) + b"\x00" * 24,  # wrong version
        struct.pack("<HH", 9, 22) + b"\x00" * 24,  # unknown header length
        struct.pack("<HHI", 9, 24, 10) + b"\x00" * 10,  # header truncated (needs 24)
        struct.pack("<HHI", 9, 24, 50) + b"\x00" * 20,  # payload truncated
    ],
)
def test_decode_rejects_malformed(buf: bytes) -> None:
    with pytest.raises(ProtocolError):
        decode_link_frame(buf)


def test_strip_outer_head_strips_a_wrapped_reply() -> None:
    body = encode_link_frame(b"XZYH-payload", msg_type=1, seq=1, now=0)
    head = struct.pack(
        "<IIIII", OUTER_HEAD_MAGIC, 0x01000001, len(body), zlib.crc32(body) & 0xFFFFFFFF, 0
    )
    assert strip_outer_head(head + body) == body
    assert strip_outer_head(head + body, verify_crc=True) == body


def test_strip_outer_head_passes_through_unwrapped() -> None:
    frame = encode_link_frame(b"direct", msg_type=1, seq=0, now=0)
    assert strip_outer_head(frame) == frame  # the client's own messages carry none


def test_strip_outer_head_of_a_device_message() -> None:
    body = DEVICE_HEAD + b"\x22" * (0xAC - LINK_HEADER_LEN)
    outer = bytes.fromhex("48595a5801000001ac000000") + struct.pack("<II", zlib.crc32(body), 0)
    assert strip_outer_head(outer + body, verify_crc=True) == body
    stripped = strip_outer_head(outer + body)
    assert len(stripped) == 0xAC
    assert decode_link_frame(stripped).msg_type == 1


def test_strip_outer_head_crc_mismatch_raises() -> None:
    body = b"abcdef"
    head = struct.pack("<IIIII", OUTER_HEAD_MAGIC, 0, len(body), 0xDEADBEEF, 0)
    with pytest.raises(ProtocolError):
        strip_outer_head(head + body, verify_crc=True)


def test_strip_outer_head_truncated_body_raises() -> None:
    head = struct.pack("<IIII", OUTER_HEAD_MAGIC, 0, 100, 0) + b"\x00\x00\x00\x00"
    with pytest.raises(ProtocolError):
        strip_outer_head(head + b"short")


def test_kcp_prefix_round_trips() -> None:
    seg = b"kcp-segment-bytes"
    datagram = encode_kcp_prefix(seg, conv=1)
    assert len(datagram) == 32 + len(seg)
    conv, out = strip_kcp_prefix(datagram)
    assert conv == 1
    assert out == seg


def test_kcp_prefix_names_the_second_stream() -> None:
    assert (
        encode_kcp_prefix(b"s", conv=KCP_CONV_DATA).hex() == "0300000001000000" + "00" * 24 + "73"
    )
    assert strip_kcp_prefix(encode_kcp_prefix(b"x" * 40, conv=3)) == (3, b"x" * 40)


def test_kcp_strip_short_datagram_is_bare() -> None:
    conv, out = strip_kcp_prefix(b"short-bare")
    assert conv == 0
    assert out == b"short-bare"
    assert strip_kcp_prefix(bytes(32)) == (0, bytes(32))
    assert strip_kcp_prefix(encode_kcp_prefix(b"x", conv=5)) == (5, b"x")


def test_kcp_prefix_layout() -> None:
    assert encode_kcp_prefix(b"s").hex() == "0100000001000000" + "00" * 24 + "73"


def test_old_header_bytes() -> None:
    frame = encode_link_frame(b"\x00" * 40, msg_type=3, seq=5, old=True, now=0x11223344)
    assert frame[:20].hex() == "0900140028000100443322110300000005000000"
    assert decode_link_frame(frame) == LinkMessage(3, 5, b"\x00" * 40, LINK_HEADER_LEN_OLD)


def test_the_timestamp_defaults_to_the_clock() -> None:
    before = int(time.time())
    stamp = struct.unpack_from("<I", encode_link_frame(b"", msg_type=1, seq=0), 12)[0]
    assert before <= stamp <= int(time.time())


class _Pipe:
    """One end of an in-memory packet link (a :class:`PacketTransport`)."""

    def __init__(self, outbound: asyncio.Queue[bytes], inbound: asyncio.Queue[bytes]) -> None:
        self._out = outbound
        self._in = inbound

    async def send(self, data: bytes) -> None:
        self._out.put_nowait(data)

    async def recv(self) -> bytes:
        return await self._in.get()

    async def close(self) -> None:
        return None


async def test_kcp_data_channel_round_trips_messages_both_ways() -> None:
    a2b: asyncio.Queue[bytes] = asyncio.Queue()
    b2a: asyncio.Queue[bytes] = asyncio.Queue()
    left = KcpDataChannel(_Pipe(a2b, b2a))
    right = KcpDataChannel(_Pipe(b2a, a2b))
    try:
        await left.send_message(b'{"cmd":1307}', msg_type=DataMsgType.COMMAND)
        msg = await asyncio.wait_for(right.recv_message(), 2)
        assert (msg.msg_type, msg.payload) == (DataMsgType.COMMAND, b'{"cmd":1307}')
        await right.send_message(b"\x00" * 16, msg_type=DataMsgType.HEARTBEAT)
        back = await asyncio.wait_for(left.recv_message(), 2)
        assert (back.msg_type, back.payload) == (DataMsgType.HEARTBEAT, b"\x00" * 16)
    finally:
        await left.close()
        await right.close()


async def test_kcp_data_channel_strips_an_inbound_outer_head() -> None:
    chan_in: asyncio.Queue[bytes] = asyncio.Queue()
    chan_out: asyncio.Queue[bytes] = asyncio.Queue()
    chan = KcpDataChannel(_Pipe(chan_out, chan_in))
    # A bare KCP peer sends a reply behind an outer head, as the device may.
    peer = _ikcp.KCP(1)
    peer.set_performance_options(True, 2, 2, True)
    peer.set_window_size(512, 512)
    peer.set_maximum_transmission(1200)
    segments: list[bytes] = []
    peer.include_outbound_handler(
        lambda _k, d: segments.append(encode_kcp_prefix(bytes(d), conv=1))
    )
    inner = encode_link_frame(b'{"reply":1}', msg_type=DataMsgType.COMMAND, seq=0, now=0)
    head = struct.pack(
        "<IIIII", OUTER_HEAD_MAGIC, 0x01000001, len(inner), zlib.crc32(inner) & 0xFFFFFFFF, 0
    )
    peer.enqueue(head + inner)
    peer.flush(0)
    try:
        for seg in segments:
            chan_in.put_nowait(seg)
        msg = await asyncio.wait_for(chan.recv_message(), 2)
        assert msg.payload == b'{"reply":1}'
        assert msg.msg_type == DataMsgType.COMMAND
    finally:
        await chan.close()


async def test_an_unprefixed_kcp_data_channel_sends_and_reads_bare_segments() -> None:
    a2b: asyncio.Queue[bytes] = asyncio.Queue()
    b2a: asyncio.Queue[bytes] = asyncio.Queue()
    sent: list[bytes] = []

    class Recording(_Pipe):
        async def send(self, data: bytes) -> None:
            sent.append(data)
            await super().send(data)

    left = KcpDataChannel(Recording(a2b, b2a), prefixed=False)
    right = KcpDataChannel(_Pipe(b2a, a2b), prefixed=False)
    try:
        payload = b"x" * 64  # longer than the prefix, so a stray strip would corrupt it
        await left.send_message(payload)
        datagram = sent[0]
        assert struct.unpack_from("<I", datagram, 0)[0] == 1  # the KCP conv, no prefix
        assert len(datagram) == 24 + 20 + len(payload)  # KCP header + link header + payload
        msg = await asyncio.wait_for(right.recv_message(), 2)
        assert msg.payload == payload
    finally:
        await left.close()
        await right.close()


class _Failing(_Pipe):
    """A pipe whose receive fails once its queue is told to."""

    async def recv(self) -> bytes:
        data = await super().recv()
        if data == b"fail":
            raise OSError("ice gone")
        return data


async def test_a_failed_transport_ends_the_channel() -> None:
    inbound: asyncio.Queue[bytes] = asyncio.Queue()
    chan = KcpDataChannel(_Failing(asyncio.Queue(), inbound))
    try:
        inbound.put_nowait(b"fail")
        with pytest.raises(CommunicationError, match="closed") as info:
            await asyncio.wait_for(chan.recv_message(), 2)
        assert isinstance(info.value.__cause__, OSError)
        with pytest.raises(CommunicationError):  # every later reader too
            await asyncio.wait_for(chan.recv_message(), 2)
        with pytest.raises(CommunicationError):
            await chan.send_message(b"x")
    finally:
        await chan.close()


@pytest.mark.parametrize("steps", range(6))
async def test_a_cancelled_close_still_closes_the_transport(steps: int) -> None:
    """``steps``: the loop steps the close has made when it is cancelled."""
    closes: list[bool] = []

    class Transport(_Pipe):
        async def close(self) -> None:
            closes.append(True)

    chan = KcpDataChannel(Transport(asyncio.Queue(), asyncio.Queue()))
    await asyncio.sleep(0.01)  # its tasks run
    closing = asyncio.create_task(chan.close())
    for _ in range(steps):
        await asyncio.sleep(0)
    closing.cancel()
    await asyncio.wait({closing})
    await chan.close()
    assert closes == [True]
    assert asyncio.all_tasks() == {asyncio.current_task()}


async def test_a_closed_channel_refuses_reads_and_sends() -> None:
    chan = KcpDataChannel(_Pipe(asyncio.Queue(), asyncio.Queue()))
    reader = asyncio.ensure_future(chan.recv_message())
    await asyncio.sleep(0)
    await chan.close()
    with pytest.raises(CommunicationError):
        await asyncio.wait_for(reader, 2)
    with pytest.raises(CommunicationError):
        await chan.send_message(b"x")
    await chan.close()  # a second close is a no-op


async def test_a_failing_send_ends_the_channel() -> None:
    class SendFails(_Pipe):
        async def send(self, data: bytes) -> None:
            raise OSError("no route")

    chan = KcpDataChannel(SendFails(asyncio.Queue(), asyncio.Queue()))
    try:
        with pytest.raises(CommunicationError, match="send failed"):
            await chan.send_message(b"x")
        with pytest.raises(CommunicationError):
            await asyncio.wait_for(chan.recv_message(), 2)
    finally:
        await chan.close()


async def test_a_bad_message_inside_kcp_is_dropped() -> None:
    chan_in: asyncio.Queue[bytes] = asyncio.Queue()
    chan = KcpDataChannel(_Pipe(asyncio.Queue(), chan_in), prefixed=False)
    peer = _ikcp.KCP(1)
    peer.set_performance_options(True, 2, 2, True)
    segments: list[bytes] = []
    peer.include_outbound_handler(lambda _k, d: segments.append(bytes(d)))
    peer.enqueue(b"not a link frame")
    peer.enqueue(encode_link_frame(b"ok", msg_type=DataMsgType.NOTIFY, seq=1, now=0))
    peer.flush(0)
    try:
        for seg in segments:
            chan_in.put_nowait(seg)
        msg = await asyncio.wait_for(chan.recv_message(), 2)
        assert (msg.msg_type, msg.payload) == (DataMsgType.NOTIFY, b"ok")
    finally:
        await chan.close()


async def test_a_kcp_type_1_channel_speaks_the_older_link_header() -> None:
    """The heartbeat and a command as they leave, a notification as a station writes it:
    bare KCP segments, the 20-byte link header."""
    sent: asyncio.Queue[bytes] = asyncio.Queue()
    received: asyncio.Queue[bytes] = asyncio.Queue()
    chan = KcpDataChannel(_Pipe(sent, received), prefixed=False, heartbeat=10)
    try:
        await chan.send_message(b"command")
        link = struct.pack("<HHHBBI4BI", 9, 20, 7, 1, 0, 0, 1, 0, 0, 0, 1) + b"command"
        segments: list[tuple[int, bytes]] = []
        while len(segments) < 2:
            async with asyncio.timeout(2):
                data = await sent.get()
            while data:  # a datagram may hold both
                conv, size = data[0], struct.unpack_from("<I", data, 20)[0]
                segments.append((conv, data[24 : 24 + size]))
                data = data[24 + size :]
        ((_, beat), (conv, command)) = segments
        assert conv == 1
        assert command[:8] + bytes(4) + command[12:] == link
        assert struct.unpack_from("<HHHB", beat) == (9, 20, 16, 1)
        assert (beat[12], beat[16:]) == (1, bytes(4) + b"XZYH\x73\x04" + bytes(10))

        note = struct.pack("<HHHBBI4BI", 9, 20, 4, 1, 0, 0x6AD77131, 3, 7, 7, 7, 5) + b"note"
        received.put_nowait(struct.pack("<IBBHIIII", 1, 81, 0, 128, 0, 0, 0, len(note)) + note)
        async with asyncio.timeout(2):
            message = await chan.recv_message()
        assert message == LinkMessage(DataMsgType.NOTIFY, 5, b"note", LINK_HEADER_LEN_OLD)
    finally:
        await chan.close()


def test_the_message_bound_is_127_kcp_segments() -> None:
    assert MAX_FRAME_LEN == 127 * (1200 - 24) == 149_352


@pytest.mark.parametrize(
    ("old", "bound"), [(False, MAX_FRAME_LEN - LINK_HEADER_LEN), (True, 0xFFFF)]
)
async def test_an_oversize_message_is_refused_before_it_takes_a_seq(old: bool, bound: int) -> None:
    a2b: asyncio.Queue[bytes] = asyncio.Queue()
    b2a: asyncio.Queue[bytes] = asyncio.Queue()
    left = KcpDataChannel(_Pipe(a2b, b2a), prefixed=not old)
    right = KcpDataChannel(_Pipe(b2a, a2b), prefixed=not old)
    try:
        with pytest.raises(UnsupportedError, match=f"exceeds {bound}"):
            await left.send_message(bytes(bound + 1))
        await left.send_message(bytes(bound))  # at the bound
        await left.send_message(b"next")
        big = await asyncio.wait_for(right.recv_message(), 5)
        small = await asyncio.wait_for(right.recv_message(), 5)
        assert (len(big.payload), big.seq) == (bound, 0)
        assert (small.payload, small.seq) == (b"next", 1)
    finally:
        await left.close()
        await right.close()


def test_the_older_header_refuses_a_payload_its_u16_cannot_count() -> None:
    assert len(encode_link_frame(bytes(0xFFFF), msg_type=1, seq=0, old=True)) == 20 + 0xFFFF
    with pytest.raises(ValueError, match="65536"):
        encode_link_frame(bytes(0x10000), msg_type=1, seq=0, old=True)


async def test_wait_closed_returns_the_failure_or_none_after_close() -> None:
    inbound: asyncio.Queue[bytes] = asyncio.Queue()
    failing = KcpDataChannel(_Failing(asyncio.Queue(), inbound))
    closed = KcpDataChannel(_Pipe(asyncio.Queue(), asyncio.Queue()))
    try:
        inbound.put_nowait(b"fail")
        async with asyncio.timeout(2):
            assert isinstance(await failing.wait_closed(), OSError)
        waiter = asyncio.ensure_future(closed.wait_closed())
        await asyncio.sleep(0)
        assert not waiter.done()
        await closed.close()
        async with asyncio.timeout(2):
            assert await waiter is None
    finally:
        await failing.close()
        await closed.close()


async def test_a_peer_that_stops_acknowledging_ends_the_channel() -> None:
    """KCP's dead link (a segment sent ``dead_link`` times unacknowledged)."""
    chan = KcpDataChannel(_Pipe(asyncio.Queue(), asyncio.Queue()))  # nothing comes back
    chan._kcp.dead_link = 2
    chan._kcp.rx_minrto = 10
    chan._kcp.rx_rto = 10
    try:
        await chan.send_message(b"hello")
        async with asyncio.timeout(5):
            failure = await chan.wait_closed()
        assert isinstance(failure, CommunicationError)
        with pytest.raises(CommunicationError):
            await chan.recv_message()
        with pytest.raises(CommunicationError):
            await chan.send_message(b"x")
    finally:
        await chan.close()


async def test_the_shortest_resend_wait_of_each_stream() -> None:
    chan = KcpDataChannel(_Pipe(asyncio.Queue(), asyncio.Queue()), prefixed=True)
    try:
        assert [(kcp.conv, kcp.rx_minrto) for kcp in chan._streams()] == [(1, 2), (3, 1)]
    finally:
        await chan.close()


async def test_a_peer_that_acknowledges_keeps_the_channel() -> None:
    a2b: asyncio.Queue[bytes] = asyncio.Queue()
    b2a: asyncio.Queue[bytes] = asyncio.Queue()
    left = KcpDataChannel(_Pipe(a2b, b2a))
    right = KcpDataChannel(_Pipe(b2a, a2b))
    left._kcp.dead_link = 2
    left._kcp.rx_minrto = 30  # an acknowledgement one tick late is no second transmission
    try:
        for n in range(5):
            await left.send_message(bytes([n]))
            await asyncio.wait_for(right.recv_message(), 2)
        await asyncio.sleep(0.1)
        waiter = asyncio.ensure_future(left.wait_closed())
        await asyncio.sleep(0.05)
        assert not waiter.done()
        waiter.cancel()
    finally:
        await left.close()
        await right.close()


async def test_unread_messages_are_capped(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.rtc.data_channel")
    a2b: asyncio.Queue[bytes] = asyncio.Queue()
    b2a: asyncio.Queue[bytes] = asyncio.Queue()
    left = KcpDataChannel(_Pipe(a2b, b2a))
    right = KcpDataChannel(_Pipe(b2a, a2b))
    try:
        for n in range(MAX_QUEUED_MESSAGES + 5):
            await left.send_message(n.to_bytes(2, "big"))
        async with asyncio.timeout(5):
            while right._received.qsize() < MAX_QUEUED_MESSAGES:
                await asyncio.sleep(0.01)
        await asyncio.sleep(0.2)
        assert right._received.qsize() == MAX_QUEUED_MESSAGES
        first = await right.recv_message()
        assert first.payload == (0).to_bytes(2, "big")
    finally:
        await left.close()
        await right.close()
    drops = [
        r
        for r in caplog.records
        if r.name == "eufy_home_security.rtc.data_channel" and "unread" in r.getMessage()
    ]
    assert len(drops) == 1


async def test_send_nowait_tokens_are_acknowledged_in_order() -> None:
    a2b: asyncio.Queue[bytes] = asyncio.Queue()
    b2a: asyncio.Queue[bytes] = asyncio.Queue()
    left = KcpDataChannel(_Pipe(a2b, b2a))
    right = KcpDataChannel(_Pipe(b2a, a2b))
    try:
        small = left.send_nowait(b"one", msg_type=DataMsgType.COMMAND)
        big = left.send_nowait(bytes(3000), msg_type=DataMsgType.COMMAND)  # three segments
        assert (small, big) == (0, 3)
        assert not left.delivered(small)
        first = await asyncio.wait_for(right.recv_message(), 2)
        second = await asyncio.wait_for(right.recv_message(), 2)
        assert (first.payload, len(second.payload)) == (b"one", 3000)
        async with asyncio.timeout(2):
            while not left.delivered(big):
                await asyncio.sleep(0.01)
        assert left.delivered(small)
        assert not left.delivered(big + 1)  # nothing sent yet under that number
    finally:
        await left.close()
        await right.close()


async def test_send_nowait_refuses_like_send_message() -> None:
    a2b: asyncio.Queue[bytes] = asyncio.Queue()
    b2a: asyncio.Queue[bytes] = asyncio.Queue()
    channel = KcpDataChannel(_Pipe(a2b, b2a))
    with pytest.raises(UnsupportedError):
        channel.send_nowait(bytes(MAX_FRAME_LEN))
    await channel.close()
    with pytest.raises(CommunicationError):
        channel.send_nowait(b"late")


# ── the client's heartbeat ───────────────────────────────────────────────────

BEAT = 0.02
"""A heartbeat interval for tests: two of the channel's ticks."""


class _Ends:
    """A client channel with a heartbeat and the station's end of it."""

    def __init__(self, *, heartbeat: float | None = BEAT, old: bool = False) -> None:
        self._a2b: asyncio.Queue[bytes] = asyncio.Queue()
        self._b2a: asyncio.Queue[bytes] = asyncio.Queue()
        self._prefixed = not old
        self.client = KcpDataChannel(
            _Pipe(self._a2b, self._b2a), heartbeat=heartbeat, prefixed=self._prefixed
        )
        self._station: KcpDataChannel | None = None

    @property
    def station(self) -> KcpDataChannel:
        """The station's end, reading from its first use on."""
        if self._station is None:
            self._station = KcpDataChannel(_Pipe(self._b2a, self._a2b), prefixed=self._prefixed)
        return self._station

    async def next(self) -> LinkMessage:
        async with asyncio.timeout(2):
            return await self.station.recv_message()

    async def close(self) -> None:
        await self.client.close()
        await self.station.close()


def test_the_heartbeat_is_an_empty_frame_sent_twice_a_second() -> None:
    assert HEARTBEAT_FRAME.hex() == "585a5948" + "7304" + "00" * 10
    assert HEARTBEAT_INTERVAL == 0.5


@pytest.mark.parametrize("old", [False, True])
async def test_heartbeats_go_out_as_command_messages(old: bool) -> None:
    ends = _Ends(old=old)
    try:
        beats = [await ends.next() for _ in range(4)]
    finally:
        await ends.close()
    assert [(b.msg_type, b.payload) for b in beats] == [(DataMsgType.COMMAND, HEARTBEAT_FRAME)] * 4
    assert [b.seq for b in beats] == [0, 1, 2, 3]
    assert {b.header_len for b in beats} == {LINK_HEADER_LEN_OLD if old else LINK_HEADER_LEN}


async def test_the_first_heartbeat_goes_before_any_command() -> None:
    """Also before one sent in the same turn of the loop as the channel came up; both take
    their number from the one sequence."""
    ends = _Ends(heartbeat=60.0)
    try:
        ends.client.send_nowait(b"command")
        first, second = await ends.next(), await ends.next()
    finally:
        await ends.close()
    assert [(m.seq, m.payload) for m in (first, second)] == [(0, HEARTBEAT_FRAME), (1, b"command")]


async def test_heartbeats_keep_their_interval() -> None:
    """Neither faster than the interval nor in a burst after the loop was held."""
    ends = _Ends(heartbeat=0.4)
    try:
        await ends.next()
        await asyncio.sleep(0.05)
        time.sleep(1.0)  # noqa: ASYNC251 - a held event loop
        await asyncio.sleep(0.1)
        assert ends.station._received.qsize() == 1
        async with asyncio.timeout(2):
            while ends.station._received.qsize() < 2:
                await asyncio.sleep(0.01)
    finally:
        await ends.close()


async def test_a_command_replaces_no_heartbeat() -> None:
    ends = _Ends()
    try:
        async with asyncio.timeout(3):
            beats = 0
            while beats < 4:  # a command every tick, more often than a heartbeat
                ends.client.send_nowait(b"command")
                await asyncio.sleep(0.01)
                while ends.station._received.qsize():
                    beats += (await ends.next()).payload == HEARTBEAT_FRAME
    finally:
        await ends.close()


async def test_no_heartbeat_joins_a_queue_of_unsent_messages() -> None:
    """While KCP's window holds a message back, no heartbeat queues behind it; they go on once
    the station took the messages."""
    ends = _Ends()
    big = bytes(MAX_FRAME_LEN - LINK_HEADER_LEN)
    try:
        for _ in range(3):  # the station does not read yet: 128 segments are out, the rest waits
            ends.client.send_nowait(big)
        waiting = len(ends.client._kcp.snd_queue)
        assert waiting > 0
        await asyncio.sleep(5 * BEAT)
        assert len(ends.client._kcp.snd_queue) == waiting
        got = [await ends.next() for _ in range(5)]
    finally:
        await ends.close()
    assert [m.payload == HEARTBEAT_FRAME for m in got] == [True, False, False, False, True]


async def test_a_channel_without_the_option_sends_nothing_by_itself() -> None:
    ends = _Ends(heartbeat=None)
    try:
        ends.station  # noqa: B018 - reads from here on
        await asyncio.sleep(5 * BEAT)
        assert ends._a2b.empty()
        assert ends.station._received.empty()
    finally:
        await ends.close()


class _Counting(_Pipe):
    """A pipe that counts its sends and fails from the ``good``-th on."""

    sent = 0
    good = 10**9
    fail: asyncio.Event

    async def send(self, data: bytes) -> None:
        self.sent += 1
        if self.sent > self.good:
            raise CommunicationError("the link went away")
        await super().send(data)

    async def recv(self) -> bytes:
        await self.fail.wait()
        raise CommunicationError("the link went away")


def _counting(good: int = 10**9) -> _Counting:
    pipe = _Counting(asyncio.Queue(), asyncio.Queue())
    pipe.good, pipe.fail = good, asyncio.Event()
    return pipe


async def test_a_heartbeat_that_cannot_be_sent_ends_the_channel_as_a_loss() -> None:
    """The loss reaches :meth:`wait_closed` and the readers; no task fails unread."""
    errors: list[object] = []
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(lambda _loop, context: errors.append(context))
    pipe = _counting(good=1)
    channel = KcpDataChannel(pipe, heartbeat=BEAT)
    try:
        async with asyncio.timeout(2):
            failure = await channel.wait_closed()
        with pytest.raises(CommunicationError):
            await channel.recv_message()
        await channel.close()
        gc.collect()
        await asyncio.sleep(0)
    finally:
        loop.set_exception_handler(None)
    assert str(failure) == "the link went away"
    assert errors == []


@pytest.mark.parametrize("end", ["closed", "failed"])
async def test_no_heartbeat_follows_the_channels_end(end: str) -> None:
    pipe = _counting()
    before = asyncio.all_tasks()
    channel = KcpDataChannel(pipe, heartbeat=BEAT)
    await asyncio.sleep(0.01)
    if end == "closed":
        await channel.close()
        assert asyncio.all_tasks() <= before
    else:
        pipe.fail.set()
        await channel.wait_closed()
    seq = channel._seq
    assert seq >= 1
    await asyncio.sleep(5 * BEAT)
    assert channel._seq == seq
    await channel.close()
    assert asyncio.all_tasks() <= before


class _Outage(_Pipe):
    """A pipe that loses what is sent while ``down``."""

    down = False

    async def send(self, data: bytes) -> None:
        if not self.down:
            await super().send(data)


async def test_a_command_after_an_outage_does_not_wait_for_the_lost_heartbeats() -> None:
    """The heartbeats lost while the link was out are sent again as soon as the peer
    acknowledges newer segments, whatever their own resend timers grew to."""
    a2b: asyncio.Queue[bytes] = asyncio.Queue()
    b2a: asyncio.Queue[bytes] = asyncio.Queue()
    pipe = _Outage(a2b, b2a)
    client = KcpDataChannel(pipe, heartbeat=BEAT)
    peer = KcpDataChannel(_Pipe(b2a, a2b))
    try:
        await asyncio.sleep(0.1)
        pipe.down = True
        await asyncio.sleep(1.6)
        pipe.down = False
        client.send_nowait(b"command")
        async with asyncio.timeout(0.4):
            while (await peer.recv_message()).payload != b"command":
                pass
    finally:
        await client.close()
        await peer.close()


# ── the station's two KCP streams ────────────────────────────────────────────


class _TwoStreams:
    """A kcp_type-2 station built from bare KCP: its receipts leave on conv 1, everything
    else on conv 3, each datagram behind its stream's prefix."""

    def __init__(self, *, heartbeat: float | None = None, prefixed: bool = True) -> None:
        self.to_client: asyncio.Queue[bytes] = asyncio.Queue()
        self.from_client: asyncio.Queue[bytes] = asyncio.Queue()
        self.prefixed = prefixed
        self.out: list[bytes] = []
        self.kcp = {conv: self._stream(conv) for conv in (1, 3)}
        self.client = KcpDataChannel(
            _Pipe(self.from_client, self.to_client), prefixed=prefixed, heartbeat=heartbeat
        )

    def _stream(self, conv: int) -> _ikcp.KCP:
        kcp = _ikcp.KCP(conv)
        kcp.set_performance_options(True, 10, 2, True)
        kcp.set_window_size(2048, 2048)
        kcp.rmt_wnd = 2048
        kcp.set_maximum_transmission(1200)
        head = struct.pack("<II", conv, 1) + bytes(24) if self.prefixed else b""
        kcp.include_outbound_handler(lambda _kcp, data: self.out.append(head + bytes(data)))
        return kcp

    def queue(self, conv: int, msg_type: int, payload: bytes) -> None:
        self.kcp[conv].enqueue(encode_link_frame(payload, msg_type=msg_type, seq=0, now=0))

    def flush(self, *, reverse: bool = False) -> int:
        """Send what is queued; returns the datagram count."""
        for kcp in self.kcp.values():
            kcp.flush()
        sent, self.out = self.out, []
        for datagram in reversed(sent) if reverse else sent:
            self.to_client.put_nowait(datagram)
        return len(sent)

    async def settle(self) -> None:
        """Take the client's datagrams until it acknowledged both streams."""
        async with asyncio.timeout(2):
            while any(kcp.snd_buf for kcp in self.kcp.values()):
                datagram = await self.from_client.get()
                conv, segment = struct.unpack_from("<I", datagram)[0], datagram[32:]
                assert self.kcp[conv].receive(segment) == 0

    async def read(self) -> tuple[int, bytes]:
        async with asyncio.timeout(2):
            message = await self.client.recv_message()
        return message.msg_type, message.payload


async def test_both_streams_of_the_station_are_read_and_acknowledged() -> None:
    """A receipt on stream 1, a parameter dump of 43 segments and a heartbeat on stream 3."""
    station = _TwoStreams()
    dump = bytes(range(256)) * 190
    try:
        station.queue(1, DataMsgType.COMMAND, b"receipt")
        station.flush()
        assert await station.read() == (DataMsgType.COMMAND, b"receipt")
        station.queue(3, DataMsgType.NOTIFY, dump)
        station.queue(3, DataMsgType.HEARTBEAT, b"beat")
        assert station.flush() > 40
        assert await station.read() == (DataMsgType.NOTIFY, dump)
        assert await station.read() == (DataMsgType.HEARTBEAT, b"beat")
        await station.settle()
        counts = station.client.counts()
    finally:
        await station.client.close()
    assert counts.refused == 0
    assert counts.messages == {"command": 1, "notify": 1, "heartbeat": 1}


async def test_the_second_stream_takes_2048_segments_out_of_order() -> None:
    station = _TwoStreams()
    size = 126 * 1176
    try:
        for n in range(16):
            station.queue(3, DataMsgType.NOTIFY, bytes([n]) * size)
        assert station.flush(reverse=True) > 2000
        got = [await station.read() for _ in range(16)]
    finally:
        await station.client.close()
    assert got == [(DataMsgType.NOTIFY, bytes([n]) * size) for n in range(16)]


async def test_the_client_sends_its_commands_on_the_first_stream_only() -> None:
    station = _TwoStreams(heartbeat=0.02)
    try:
        await station.client.send_message(b"command")
        await asyncio.sleep(0.1)
        sent = [station.from_client.get_nowait() for _ in range(station.from_client.qsize())]
    finally:
        await station.client.close()
    assert len(sent) >= 3
    assert {struct.unpack_from("<II", datagram) for datagram in sent} == {(1, 1)}


async def test_a_bare_channel_has_one_stream_and_counts_what_it_refuses(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """kcp_type 1: a segment of conv 3 belongs to no stream; one log line says so."""
    caplog.set_level(logging.DEBUG, logger="eufy_home_security.rtc.data_channel")
    station = _TwoStreams(prefixed=False)
    try:
        for n in range(4):
            station.queue(3, DataMsgType.NOTIFY, bytes([n]) * 1100)
        assert station.flush() == 4
        station.queue(1, DataMsgType.COMMAND, b"receipt")
        station.flush()
        assert await station.read() == (DataMsgType.COMMAND, b"receipt")
        counts = station.client.counts()
    finally:
        await station.client.close()
    assert (counts.refused, counts.messages) == (4, {"command": 1})
    assert len([r for r in caplog.records if "not taken by KCP" in r.getMessage()]) == 1


async def test_a_message_of_an_unknown_type_counts_as_other() -> None:
    station = _TwoStreams()
    try:
        station.queue(3, 200, b"x")
        station.queue(3, 201, b"x")
        station.queue(3, DataMsgType.FILE_DATA, b"x")
        station.flush()
        for _ in range(3):
            await station.read()
        assert station.client.counts().messages == {"other": 2, "file_data": 1}
    finally:
        await station.client.close()


@pytest.mark.parametrize("stream", ["_kcp", "_data_kcp"])
async def test_either_stream_left_unacknowledged_ends_the_channel(stream: str) -> None:
    chan = KcpDataChannel(_Pipe(asyncio.Queue(), asyncio.Queue()))
    try:
        getattr(chan, stream).state = 0xFFFFFFFF
        async with asyncio.timeout(2):
            assert isinstance(await chan.wait_closed(), CommunicationError)
    finally:
        await chan.close()


async def test_a_station_end_sends_like_a_station() -> None:
    """The fakes run this class as the station: receipts on stream 1, the rest on stream 3."""
    out: asyncio.Queue[bytes] = asyncio.Queue()
    chan = KcpDataChannel(_Pipe(out, asyncio.Queue()))
    try:
        for msg_type in (DataMsgType.COMMAND, DataMsgType.NOTIFY, DataMsgType.HEARTBEAT):
            await chan.send_message(b"x", msg_type=msg_type)
            assert strip_kcp_prefix(out.get_nowait())[0] == (
                1 if msg_type == DataMsgType.COMMAND else 3
            )
            while not out.empty():
                out.get_nowait()
    finally:
        await chan.close()


@pytest.mark.parametrize(("prefix", "conv"), [(1, 3), (3, 1)])
async def test_the_prefix_selects_the_stream_not_the_segment(prefix: int, conv: int) -> None:
    """A segment behind the other stream's prefix belongs to neither."""
    frame = encode_link_frame(b"x", msg_type=DataMsgType.NOTIFY, seq=0, now=0)
    segment = struct.pack("<IBBHIIII", conv, 81, 0, 128, 0, 0, 0, len(frame)) + frame
    chan = KcpDataChannel(_Pipe(asyncio.Queue(), asyncio.Queue()))
    try:
        chan._feed(encode_kcp_prefix(segment, conv=prefix))
        counts = chan.counts()
    finally:
        await chan.close()
    assert (counts.refused, counts.messages) == (1, {})


@pytest.mark.parametrize("prefixed", [True, False])
async def test_datagrams_too_short_for_a_segment_are_ignored(prefixed: bool) -> None:
    """A HomeBase 3 sends five of under 8 bytes on every data channel: no sign of a fault."""
    chan = KcpDataChannel(_Pipe(asyncio.Queue(), asyncio.Queue()), prefixed=prefixed)
    try:
        for size in (0, 1, 4, 7, 23):
            chan._feed(bytes(size))
        assert chan.counts().refused == 0
    finally:
        await chan.close()


# ── a silent station ─────────────────────────────────────────────────────────


class _Clock:
    """The event loop's clock as the channel reads it, moved on by the test."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        loop = asyncio.get_running_loop()
        real, self.ahead = loop.time, 0.0
        monkeypatch.setattr(loop, "time", lambda: real() + self.ahead)


def silent(chan: KcpDataChannel) -> bool:
    """:attr:`station_silent`, read afresh (not narrowed by an earlier assert)."""
    return chan.station_silent


def _silent_channel(heartbeat: float | None = 0.5) -> KcpDataChannel:
    return KcpDataChannel(_Pipe(asyncio.Queue(), asyncio.Queue()), heartbeat=heartbeat)


def _pass(chan: KcpDataChannel, clock: _Clock, seconds: float) -> None:
    """``seconds`` go by in steps of half a second, the channel's tick on time."""
    for _ in range(round(seconds * 2)):
        clock.ahead += 0.5
        chan._check_silence()


def _message(msg_type: int = DataMsgType.HEARTBEAT, sn: int = 0) -> bytes:
    """A station message as bare bytes: prefix, one KCP segment, link header."""
    frame = encode_link_frame(b"heatbeat", msg_type=msg_type, seq=sn, now=0)
    head = struct.pack("<II24x", 3, 1) + struct.pack("<IBBHIIII", 3, 81, 0, 128, 0, sn, 0, 32)
    assert len(frame) == 32
    return head + frame


async def test_a_station_without_a_first_message_ends_the_channel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Acknowledgements are no message; the wait for one ends with the channel."""
    clock, chan = _Clock(monkeypatch), _silent_channel()
    ack = struct.pack("<II24x", 1, 1) + struct.pack("<IBBHIIII", 1, 82, 0, 128, 0, 0, 1, 0)
    try:
        waiting = asyncio.create_task(chan.wait_first_message())
        _pass(chan, clock, 7.5)
        chan._feed(ack)
        assert not silent(chan)
        _pass(chan, clock, 0.5)
        assert silent(chan)
        with pytest.raises(CommunicationError):
            await waiting
    finally:
        await chan.close()


async def test_a_message_opens_the_channel_and_stays_queued(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock, chan = _Clock(monkeypatch), _silent_channel()
    try:
        _pass(chan, clock, 7.5)
        chan._feed(_message())
        await chan.wait_first_message()
        assert (await chan.recv_message()).payload == b"heatbeat"
        _pass(chan, clock, 10.5)
        assert not silent(chan)
        _pass(chan, clock, 0.5)
        assert silent(chan)
        with pytest.raises(CommunicationError):
            await chan.recv_message()
    finally:
        await chan.close()


@pytest.mark.parametrize(
    ("datagram", "counts"),
    [
        (struct.pack("<II24x", 1, 1) + struct.pack("<IBBHIIII", 1, 82, 0, 128, 0, 0, 1, 0), True),
        (_message(sn=1), True),
        (struct.pack("<II24x", 1, 1) + struct.pack("<IBBHIIII", 9, 82, 0, 128, 0, 0, 1, 0), False),
        (bytes(4), False),
    ],
    ids=["an_acknowledgement", "a_message", "a_foreign_segment", "too_short"],
)
async def test_which_datagrams_are_a_sign_of_the_station(
    monkeypatch: pytest.MonkeyPatch, datagram: bytes, counts: bool
) -> None:
    clock, chan = _Clock(monkeypatch), _silent_channel()
    try:
        chan._feed(_message())
        _pass(chan, clock, 6)
        chan._feed(datagram)
        _pass(chan, clock, 6)
        assert silent(chan) is not counts
    finally:
        await chan.close()


async def test_a_held_event_loop_is_no_silence(monkeypatch: pytest.MonkeyPatch) -> None:
    """Datagrams wait unread while the loop is held."""
    clock, chan = _Clock(monkeypatch), _silent_channel()
    try:
        clock.ahead += 60
        chan._check_silence()
        assert not silent(chan)
        chan._feed(_message())
        clock.ahead += 60
        chan._check_silence()
        assert not silent(chan)
        _pass(chan, clock, 11.5)
        assert silent(chan)
    finally:
        await chan.close()


async def test_a_channel_without_a_heartbeat_has_no_silence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Nothing is sent on it, so a quiet peer says nothing."""
    clock, chan = _Clock(monkeypatch), _silent_channel(heartbeat=None)
    try:
        _pass(chan, clock, 60)
        assert not silent(chan)
    finally:
        await chan.close()


def test_a_silent_station_is_noticed_long_before_the_consent_checks_end_the_link() -> None:
    """At the real values: several heartbeats fit into each wait."""
    assert FIRST_MESSAGE_TIMEOUT < SILENT_AFTER < 25
    assert HEARTBEAT_INTERVAL * 8 < FIRST_MESSAGE_TIMEOUT


@pytest.mark.parametrize(("tick", "ends"), [(0.9, True), (1.1, False)])
async def test_only_a_tick_over_a_second_late_is_a_held_loop(
    monkeypatch: pytest.MonkeyPatch, tick: float, ends: bool
) -> None:
    clock, chan = _Clock(monkeypatch), _silent_channel()
    try:
        chan._feed(_message())
        for _ in range(13):
            clock.ahead += tick
            chan._check_silence()
        assert silent(chan) is ends
    finally:
        await chan.close()


async def test_a_datagram_read_right_after_a_hold_counts_from_then(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock, chan = _Clock(monkeypatch), _silent_channel()
    try:
        chan._feed(_message())
        chan._check_silence()
        clock.ahead += 60
        chan._feed(_message(sn=1))  # it waited unread; the loop reads before the tick
        chan._check_silence()
        _pass(chan, clock, 10.5)
        assert not silent(chan)
        _pass(chan, clock, 0.5)
        assert silent(chan)
    finally:
        await chan.close()
