"""The RTC data channel: its message framing and the KCP channel that carries it.

The data channel is the media of a kind-5 (``priv1``) call: KCP over its own ICE
connection, on which the device is the ICE-controlling side. Inside KCP every
application message is::

    [outer head (20 B, device -> client only)] + link header + XZYH frame

- The **link header** (:func:`encode_link_frame` / :func:`decode_link_frame`) carries the
  message type (:class:`DataMsgType`), the payload length, a timestamp and a sequence
  counter; 24 bytes, or the older 20 bytes for a kcp_type-1 peer.
- The device wraps its messages in a 20-byte **outer head** with a length and a CRC32
  (:func:`strip_outer_head`); the client sends none. The eufy app drops a message without
  it or with a wrong CRC32; this channel takes both.
- For a kcp_type-2 peer (:func:`~.config.data_channel_kcp_type`) every KCP datagram
  carries a 32-byte prefix selecting the KCP stream (:func:`encode_kcp_prefix` /
  :func:`strip_kcp_prefix`): one for commands and their receipts, one for everything else
  the station sends. A kcp_type-1 peer sends bare segments of one stream, and takes them.

The eufy app can also run this channel over QUIC, chosen per call from the device's
answer; only KCP is implemented. Verified on a HomeBase 3 (both KCP streams, the 24-byte
link header both ways, the outer head), a kcp_type-1 peer declared (eufy app); see
``docs/protocol/rtc-signaling.md`` § Data channel.
"""

from __future__ import annotations

import asyncio
import logging
import struct
import time
import zlib
from collections import Counter, deque
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Final, Protocol, runtime_checkable

from .._logging import LogThrottle
from ..exceptions import CommunicationError, ProtocolError, UnsupportedError
from ..p2p.xzyh import FrameType, encode_frame
from . import _ikcp

_LOGGER = logging.getLogger(__name__)

#: Link-header version, in the first two bytes of every message.
LINK_VERSION: Final = 9
#: Length of the current link header.
LINK_HEADER_LEN: Final = 24
#: Length of the older link header (a kcp_type-1 peer).
LINK_HEADER_LEN_OLD: Final = 20
#: Constant at link-header byte 8 (current) / 6 (older).
_LINK_CONST: Final = 1

#: Outer-head magic: the first u32 of a wrapped device message.
OUTER_HEAD_MAGIC: Final = 0x585A5948
#: Outer-head length: magic, flags, body length, CRC32, offset, then the body.
OUTER_HEAD_LEN: Final = 20

#: The frame type of the client's heartbeat, and of a station's answer to it: that one
#: acknowledges no command, as the client sends none of this type on the channel.
HEARTBEAT_TYPE: Final = FrameType.DEV_STATUS
#: The client's heartbeat, the payload of a COMMAND message: an empty frame, its subheader
#: zero, never sealed.
HEARTBEAT_FRAME: Final = encode_frame(HEARTBEAT_TYPE, b"", bytes(6))
#: Its magic and frame type.
_HEARTBEAT_HEAD: Final = HEARTBEAT_FRAME[:6]
#: How often the client sends its heartbeat, in seconds (the eufy app's interval).
HEARTBEAT_INTERVAL: Final = 0.5

#: How long a channel with a heartbeat waits for the station's first message, and how long an
#: open one goes on without a KCP datagram from it, in seconds (the eufy app's bounds).
FIRST_MESSAGE_TIMEOUT: Final = 8.0
SILENT_AFTER: Final = 11.0
#: A channel tick later than this, in seconds, means the event loop was held: datagrams may
#: wait unread, so that time is no silence of the station.
_LOOP_HELD: Final = 1.0

#: The KCP datagram prefix of a kcp_type-2 peer.
KCP_PREFIX_LEN: Final = 32
#: The first u32 of the command stream's prefix (the KCP conv).
KCP_CONV_COMMAND: Final = 1
#: The first u32 of the data stream's prefix (its KCP conv): the station's notifications, its
#: heartbeat and file data. Only a kcp_type-2 peer has this stream.
KCP_CONV_DATA: Final = 3


class DataMsgType(IntEnum):
    """The link header's message type. The eufy app also reads types 7 and 0x62 and sends
    type 6, their use unknown; none is handled here."""

    COMMAND = 1
    """A command, a command reply or receipt (an XZYH frame)."""
    FILE_DATA = 2
    """A chunk of a file transfer."""
    NOTIFY = 3
    """An asynchronous notification."""
    PLAYBACK = 4
    """Playback stream data."""
    HEARTBEAT = 0x63
    """The station's keep-alive. The client's is a COMMAND message (:data:`HEARTBEAT_FRAME`)."""


@dataclass(frozen=True, slots=True)
class LinkMessage:
    """A decoded data-channel message: its type, sequence and payload."""

    msg_type: int
    seq: int
    payload: bytes
    header_len: int = LINK_HEADER_LEN
    """The link header's length: :data:`LINK_HEADER_LEN`, or the older 20 bytes."""

    @property
    def heartbeat_answer(self) -> bool:
        """Whether a station's message answers (or returns) the client's heartbeat: a COMMAND
        message that starts with a frame of :data:`HEARTBEAT_TYPE`."""
        return self.msg_type == DataMsgType.COMMAND and self.payload.startswith(_HEARTBEAT_HEAD)


def encode_link_frame(
    payload: bytes, *, msg_type: int, seq: int, old: bool = False, now: int | None = None
) -> bytes:
    """``payload`` behind a link header.

    ``msg_type`` is a :class:`DataMsgType`, ``seq`` the channel's sequence counter.
    ``old`` selects the 20-byte older header; the default is the 24-byte one. ``now``
    sets the timestamp (default: the wall clock, in seconds). The bytes the client does
    not use stay zero; the device accepts that. Raises :class:`ValueError` for an older
    header and a payload over 65,535 bytes.
    """
    stamp = int(time.time()) if now is None else now
    if old:
        if len(payload) > 0xFFFF:
            raise ValueError(f"older link header cannot carry {len(payload)} payload bytes")
        head = bytearray(LINK_HEADER_LEN_OLD)
        struct.pack_into("<HHH", head, 0, LINK_VERSION, LINK_HEADER_LEN_OLD, len(payload))
        head[6] = _LINK_CONST
        struct.pack_into("<I", head, 8, stamp & 0xFFFFFFFF)
        head[12] = msg_type & 0xFF
        struct.pack_into("<I", head, 16, seq & 0xFFFFFFFF)
        return bytes(head) + payload
    head = bytearray(LINK_HEADER_LEN)
    struct.pack_into("<HHI", head, 0, LINK_VERSION, LINK_HEADER_LEN, len(payload))
    head[8] = _LINK_CONST
    struct.pack_into("<I", head, 12, stamp & 0xFFFFFFFF)
    head[16] = msg_type & 0xFF
    struct.pack_into("<I", head, 20, seq & 0xFFFFFFFF)
    return bytes(head) + payload


def decode_link_frame(buf: bytes) -> LinkMessage:
    """Decode a message behind either link header.

    Raises :class:`~.exceptions.ProtocolError` when the version is not
    :data:`LINK_VERSION`, the header length is neither known size, or the buffer is
    shorter than the header plus the declared payload.
    """
    if len(buf) < 4 or struct.unpack_from("<H", buf, 0)[0] != LINK_VERSION:
        raise ProtocolError("not an RTC data-channel message")
    header_len = struct.unpack_from("<H", buf, 2)[0]
    if header_len not in (LINK_HEADER_LEN, LINK_HEADER_LEN_OLD):
        raise ProtocolError(f"RTC data-channel header length {header_len} is unknown")
    if len(buf) < header_len:
        raise ProtocolError("RTC data-channel message is shorter than its header")
    if header_len == LINK_HEADER_LEN:
        payload_len = struct.unpack_from("<I", buf, 4)[0]
        msg_type, seq = buf[16], struct.unpack_from("<I", buf, 20)[0]
    else:
        payload_len = struct.unpack_from("<H", buf, 4)[0]
        msg_type, seq = buf[12], struct.unpack_from("<I", buf, 16)[0]
    if len(buf) < header_len + payload_len:
        raise ProtocolError("RTC data-channel payload is truncated")
    return LinkMessage(msg_type, seq, buf[header_len : header_len + payload_len], header_len)


def strip_outer_head(buf: bytes, *, verify_crc: bool = False) -> bytes:
    """``buf`` without its outer head, when it has one.

    The outer head is 20 bytes: :data:`OUTER_HEAD_MAGIC`, flags, a u32 body length at
    offset 8 and the body's CRC32 at offset 12. A buffer without the magic is returned
    unchanged. Raises :class:`~.exceptions.ProtocolError` for a body shorter than its
    length, and with ``verify_crc`` for a CRC mismatch.
    """
    if len(buf) < OUTER_HEAD_LEN or struct.unpack_from("<I", buf, 0)[0] != OUTER_HEAD_MAGIC:
        return buf
    data_len = struct.unpack_from("<I", buf, 8)[0]
    body = buf[OUTER_HEAD_LEN : OUTER_HEAD_LEN + data_len]
    if len(body) < data_len:
        raise ProtocolError("RTC data-channel outer head body is truncated")
    if verify_crc and zlib.crc32(body) != struct.unpack_from("<I", buf, 12)[0]:
        raise ProtocolError("RTC data-channel outer head CRC32 mismatch")
    return body


def encode_kcp_prefix(segment: bytes, *, conv: int = KCP_CONV_COMMAND) -> bytes:
    """A KCP ``segment`` behind the kcp_type-2 prefix ``u32 conv | u32 1 | 24 zero
    bytes``; ``conv`` is :data:`KCP_CONV_COMMAND` or :data:`KCP_CONV_DATA`."""
    return struct.pack("<II", conv & 0xFFFFFFFF, 1) + bytes(KCP_PREFIX_LEN - 8) + segment


def strip_kcp_prefix(datagram: bytes) -> tuple[int, bytes]:
    """A received kcp_type-2 datagram as ``(conv, segment)``.

    A datagram longer than the prefix loses it, and its first u32 is the stream
    selector; a shorter one is a bare segment, returned whole with ``conv`` 0.
    """
    if len(datagram) > KCP_PREFIX_LEN:
        return struct.unpack_from("<I", datagram, 0)[0], datagram[KCP_PREFIX_LEN:]
    return 0, datagram


@runtime_checkable
class PacketTransport(Protocol):
    """The datagram pipe the KCP channel runs over (an ICE connection)."""

    async def recv(self) -> bytes: ...

    async def send(self, data: bytes) -> None: ...

    async def close(self) -> None: ...


#: KCP settings of both streams: nodelay, a 2 ms interval (ikcp raises it to its 10 ms
#: floor), fast resend after 2 skips, no congestion window, MTU 1200, and windows of 512
#: segments for commands and 2048 for data.
_KCP_INTERVAL_MS: Final = 2
_KCP_RESEND: Final = 2
_KCP_WINDOW: Final = 512
_KCP_DATA_WINDOW: Final = 2048
#: The shortest wait before a segment is sent again, in ms, for commands and for data (the
#: eufy app's; a tick is 10 ms).
_KCP_MIN_RTO: Final = 2
_KCP_DATA_MIN_RTO: Final = 1
_KCP_MTU: Final = 1200
#: How often the channel drives KCP's timers, in seconds.
KCP_TICK: Final = 0.01
#: The longest message (link header + payload) the channel carries: KCP sends one
#: message in at most 127 segments of MTU - 24 bytes, 149,352 bytes at MTU 1200.
MAX_FRAME_LEN: Final = (_ikcp.IKCP_WND_RCV - 1) * (_KCP_MTU - _ikcp.IKCP_OVERHEAD)
#: The older link header counts the payload in a u16.
MAX_PAYLOAD_LEN_OLD: Final = 0xFFFF
#: Inbound messages kept for :meth:`KcpDataChannel.recv_message`; newer ones are dropped
#: while that many wait.
MAX_QUEUED_MESSAGES: Final = 256
#: KCP's state after a segment went unacknowledged ``dead_link`` times.
_KCP_DEAD: Final = 0xFFFFFFFF


@dataclass(frozen=True, slots=True, kw_only=True)
class ChannelCounts:
    """What a :class:`KcpDataChannel` received so far, for diagnostics."""

    messages: Mapping[str, int] = field(default_factory=dict)
    """Messages by type: the :class:`DataMsgType` names in lower case, ``other`` for the
    rest."""
    refused: int = 0
    """Datagrams KCP did not take: of no stream of this channel, or malformed."""


def _type_name(msg_type: int) -> str:
    try:
        return DataMsgType(msg_type).name.lower()
    except ValueError:
        return "other"


class KcpDataChannel:
    """The data channel over a :class:`PacketTransport`.

    An outbound message gets a link header and travels as reliable KCP segments.
    ``prefixed`` is the peer's kcp_type: True for 2 (each segment behind the 32-byte
    prefix, the 24-byte link header), False for 1 (bare segments both ways, the older
    20-byte link header). Inbound datagrams lose their prefix and any outer head and come
    out of :meth:`recv_message` as :class:`LinkMessage`, read by the length their link header
    names. A task drives KCP's timers. Construct it inside a running event loop.

    A prefixed channel runs two KCP streams: COMMAND messages on :data:`KCP_CONV_COMMAND`,
    all others on :data:`KCP_CONV_DATA`. Both are read and acknowledged, and
    :meth:`recv_message` returns the messages of both; their order holds within a stream.

    With ``heartbeat`` (seconds) the channel sends :data:`HEARTBEAT_FRAME` as a COMMAND
    message: the first before any other message, then one per ``heartbeat`` until the channel
    ends, none while an earlier message still waits for KCP's window. Nothing waits for an
    answer to it. A channel to a HomeBase 3 is lost when the client sends nothing on it.
    Such a channel also stops when the station falls silent: no message within
    :data:`FIRST_MESSAGE_TIMEOUT`, or later no KCP datagram (an acknowledgement of a
    heartbeat is one) for :data:`SILENT_AFTER`; :attr:`station_silent` tells it.

    When the transport fails, or KCP gives up on a segment the peer never acknowledges
    (a dead link: 20 transmissions, fast resends not counted), the channel stops:
    :meth:`recv_message` and :meth:`send_message` raise
    :class:`~.exceptions.CommunicationError`, as they do after :meth:`close`;
    :meth:`wait_closed` returns. At most
    :data:`MAX_QUEUED_MESSAGES` inbound messages wait to be read.
    """

    def __init__(
        self,
        transport: PacketTransport,
        *,
        prefixed: bool = True,
        heartbeat: float | None = None,
    ) -> None:
        self._transport = transport
        self._prefixed = prefixed
        self._kcp = self._stream(KCP_CONV_COMMAND, _KCP_WINDOW, _KCP_MIN_RTO)
        self._data_kcp = (
            self._stream(KCP_CONV_DATA, _KCP_DATA_WINDOW, _KCP_DATA_MIN_RTO) if prefixed else None
        )
        self._messages: Counter[str] = Counter()
        self._refused = 0
        self._outbound: deque[bytes] = deque()
        self._received: asyncio.Queue[LinkMessage | None] = asyncio.Queue()
        self._seq = 0
        self._failure: BaseException | None = None
        self._closed = False
        self._throttle = LogThrottle()
        loop = asyncio.get_running_loop()
        self._ended: asyncio.Future[BaseException | None] = loop.create_future()
        self._kicker: asyncio.Task[None] | None = None
        self._heartbeat = heartbeat
        self._heartbeat_due = self._ticked = self._began = self._heard = loop.time()
        self._first: asyncio.Future[None] = loop.create_future()
        self._silent = False
        self._beat()
        self._tasks = [loop.create_task(self._read_loop()), loop.create_task(self._tick())]

    def _stream(self, conv: int, window: int, min_rto: int) -> _ikcp.KCP:
        kcp = _ikcp.KCP(conv)
        kcp.set_performance_options(True, _KCP_INTERVAL_MS, _KCP_RESEND, True)
        kcp.rx_minrto = min_rto
        kcp.set_window_size(window, window)
        kcp.set_maximum_transmission(_KCP_MTU)
        # Fast resend without a limit (the eufy app keeps KCP's 5): heartbeats lost in an outage
        # would else hold up the next command until their own timers, which grow with every resend.
        kcp.fastlimit = 0
        kcp.include_outbound_handler(self._on_segment)
        return kcp

    def _streams(self) -> tuple[_ikcp.KCP, ...]:
        return (self._kcp,) if self._data_kcp is None else (self._kcp, self._data_kcp)

    def _on_segment(self, kcp: _ikcp.KCP, data: bytes) -> None:
        segment = bytes(data)
        self._outbound.append(
            encode_kcp_prefix(segment, conv=kcp.conv) if self._prefixed else segment
        )

    async def _drain(self) -> None:
        while self._outbound:
            await self._transport.send(self._outbound.popleft())

    def _check_open(self) -> None:
        if self._closed or self._failure is not None:
            raise CommunicationError("RTC data channel is closed") from self._failure

    async def send_message(self, payload: bytes, *, msg_type: int = DataMsgType.COMMAND) -> None:
        """Send one ``payload`` as a reliable message. Raises
        :class:`~.exceptions.CommunicationError` on a closed or failed channel and
        :class:`~.exceptions.UnsupportedError` for a payload that does not fit: with its
        link header at most :data:`MAX_FRAME_LEN`, and at most 65,535 bytes behind the
        older header (nothing is sent, no sequence number is used)."""
        self._queue(payload, msg_type)
        try:
            await self._drain()
        except Exception as exc:
            self._fail(exc)
            raise CommunicationError("RTC data channel send failed") from exc

    def send_nowait(self, payload: bytes, *, msg_type: int = DataMsgType.COMMAND) -> int:
        """Queue one ``payload`` as :meth:`send_message` does, without waiting for the
        datagrams to leave (the channel's tick sends them); raises the same errors.
        Returns the message's token for :meth:`delivered`."""
        token = self._queue(payload, msg_type)
        self._kick()
        return token

    def delivered(self, token: int) -> bool:
        """Whether the peer acknowledged every KCP segment of the COMMAND message ``token``
        (:meth:`send_nowait`) names; a transport acknowledgement, not an answer."""
        return _ikcp._itimediff(self._kcp.snd_una, token) > 0

    @property
    def peer_dead(self) -> bool:
        """Whether KCP gave up on a segment the peer never acknowledged."""
        return any(kcp.state == _KCP_DEAD for kcp in self._streams())

    @property
    def station_silent(self) -> bool:
        """Whether the channel stopped because nothing came from the station any more."""
        return self._silent

    async def wait_first_message(self) -> None:
        """Wait until the station sent a first message (it stays queued for
        :meth:`recv_message`). Raises :class:`~.exceptions.CommunicationError` when the channel
        stops before one."""
        either: set[asyncio.Future[Any]] = {self._first, self._ended}
        await asyncio.wait(either, return_when=asyncio.FIRST_COMPLETED)
        if not self._first.done():
            if self._silent:
                raise CommunicationError(str(self._failure)) from self._failure
            self._check_open()

    def counts(self) -> ChannelCounts:
        """What the channel received so far."""
        return ChannelCounts(messages=dict(self._messages), refused=self._refused)

    def _queue(self, payload: bytes, msg_type: int) -> int:
        """Frame ``payload`` into its type's KCP stream; returns the KCP sequence number of its
        last segment there (segments are numbered in the order they are queued)."""
        self._check_open()
        old = not self._prefixed
        limit = MAX_FRAME_LEN - (LINK_HEADER_LEN_OLD if old else LINK_HEADER_LEN)
        if old:
            limit = min(limit, MAX_PAYLOAD_LEN_OLD)
        if len(payload) > limit:
            raise UnsupportedError(
                f"RTC data-channel payload of {len(payload)} bytes exceeds {limit}"
            )
        frame = encode_link_frame(payload, msg_type=msg_type, seq=self._seq, old=old)
        self._seq = (self._seq + 1) & 0xFFFFFFFF
        data = self._data_kcp if msg_type != DataMsgType.COMMAND else None
        kcp = data or self._kcp
        kcp.enqueue(frame)
        token = (kcp.snd_nxt + len(kcp.snd_queue) - 1) & 0xFFFFFFFF
        kcp.flush()
        return token

    def _beat(self) -> None:
        """Queue a heartbeat when one is due (the tick sends it)."""
        now = asyncio.get_running_loop().time()
        if self._heartbeat is None or now < self._heartbeat_due:
            return
        self._heartbeat_due = now + self._heartbeat
        if not self._kcp.snd_queue:
            self._queue(HEARTBEAT_FRAME, DataMsgType.COMMAND)

    def _kick(self) -> None:
        """Send what KCP queued now rather than on the next tick."""
        if self._outbound and self._kicker is None:
            self._kicker = asyncio.get_running_loop().create_task(self._kicked())

    async def _kicked(self) -> None:
        try:
            await self._drain()
        except Exception as exc:  # the transport's own errors end the channel
            self._fail(exc)
        finally:
            self._kicker = None

    async def recv_message(self) -> LinkMessage:
        """The next message the device sent. Raises
        :class:`~.exceptions.CommunicationError` once the channel is closed or failed and
        no message is left."""
        message = await self._received.get()
        if message is None:
            self._received.put_nowait(None)  # wake every later reader too
            raise CommunicationError("RTC data channel is closed") from self._failure
        return message

    async def wait_closed(self) -> BaseException | None:
        """Wait until the channel stops; returns the failure that stopped it, None after
        :meth:`close`."""
        await asyncio.wait({self._ended})
        return self._ended.result()

    def _end(self, failure: BaseException | None) -> None:
        if not self._ended.done():
            self._ended.set_result(failure)

    def _fail(self, exc: BaseException) -> None:
        if self._failure is None and not self._closed:
            _LOGGER.debug("RTC data channel failed: %s", exc)
            self._failure = exc
            self._received.put_nowait(None)
            self._end(exc)

    def _feed(self, datagram: bytes) -> None:
        kcp, segment = self._kcp, datagram
        if self._data_kcp is not None:
            conv, segment = strip_kcp_prefix(datagram)
            if conv == KCP_CONV_DATA:
                kcp = self._data_kcp
        if (code := kcp.receive(segment)) < 0:
            self._refused += 1
            if self._throttle.should_log("refused"):
                _LOGGER.debug("RTC data-channel datagram not taken by KCP (%d)", code)
        elif len(segment) >= _ikcp.IKCP_OVERHEAD:
            self._heard = asyncio.get_running_loop().time()
        while kcp.next_packet_available:
            raw = bytes(kcp.get_received())
            try:
                message = decode_link_frame(strip_outer_head(raw))
            except ProtocolError as exc:
                _LOGGER.debug("RTC data-channel message dropped: %s", exc)
                continue
            self._messages[_type_name(message.msg_type)] += 1
            if not self._first.done():
                self._first.set_result(None)
            if self._received.qsize() >= MAX_QUEUED_MESSAGES:
                if self._throttle.should_log("full"):
                    _LOGGER.debug(
                        "RTC data-channel message dropped: %d unread", MAX_QUEUED_MESSAGES
                    )
                continue
            self._received.put_nowait(message)

    async def _read_loop(self) -> None:
        try:
            while True:
                self._feed(await self._transport.recv())
                await self._drain()  # KCP may owe an ack
        except Exception as exc:  # the transport's own errors end the channel
            self._fail(exc)

    def _check_silence(self) -> None:
        """End a channel whose station fell silent (only one with a heartbeat)."""
        now = asyncio.get_running_loop().time()
        if (held := now - self._ticked) > _LOOP_HELD:
            self._began += held
            self._heard = min(now, self._heard + held)  # one read since then counts from now
        self._ticked = now
        if self._heartbeat is None:
            return
        if not self._first.done() and now - self._began >= FIRST_MESSAGE_TIMEOUT:
            reason = f"no message from the station within {FIRST_MESSAGE_TIMEOUT:g} s"
        elif now - self._heard >= SILENT_AFTER:
            reason = f"nothing from the station for {SILENT_AFTER:g} s"
        else:
            return
        self._silent = True
        self._fail(CommunicationError(f"RTC data channel: {reason}"))

    async def _tick(self) -> None:
        try:
            while True:
                self._check_silence()
                if self._failure is not None:
                    return
                self._beat()
                for kcp in self._streams():
                    kcp.update()
                if self.peer_dead:
                    self._fail(CommunicationError("RTC data channel peer stopped acknowledging"))
                    return
                await self._drain()
                await asyncio.sleep(KCP_TICK)
        except Exception as exc:
            self._fail(exc)

    async def close(self) -> None:
        """Stop the channel's tasks and close the transport, also when cancelled meanwhile."""
        if self._closed:
            return
        self._closed = True
        self._received.put_nowait(None)
        self._end(None)
        tasks = [*self._tasks, *([self._kicker] if self._kicker is not None else [])]
        for task in tasks:
            task.cancel()
        try:
            await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            await self._transport.close()
