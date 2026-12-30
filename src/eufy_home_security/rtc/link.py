"""The WebRTC link of a station session: commands over the RTC data channel.

:class:`RtcLink` is the :class:`~..p2p.session.link.StationLink` of a station the eufy app
reaches only over WebRTC. It runs one :class:`~.session.RtcSession` (signaling, the data
channel's ICE and KCP, and its reconnects), seals each command the session sends as an
XZYH frame under the call's media key (:class:`~.command.CommandCipher`) and sends it as
a COMMAND message on the data channel. The frames of the station's COMMAND and NOTIFY
messages (read across messages, :class:`~.frame_stream.FrameStream`) are handed to the
session's dispatcher carrying their plaintext, so the session's requests, replies,
parameters and events work as over P2P: a COMMAND frame (the station's acknowledgement of
a command, never read as JSON or state) as it came, never decrypted; a NOTIFY frame opened
when its header marks it sealed.

Whether commands are sealed is decided by the station's firmware until its first NOTIFY
frame (:func:`~.config.commands_encrypted`), then as that frame was. Once a frame
authenticated under the media key, sealing stays on for the link, across reconnects, and a
clear NOTIFY frame is dropped. A command without a body is
sent clear. The link carries no media and not the RTCP route (commands carried on the media
call): a camera's live view has a live call of its own on the session's login
(:class:`~.station_live.StationLiveOpener`). Declared (eufy app); parameters and storage
verified on a HomeBase 3. See ``docs/protocol/rtc-signaling.md`` § Station link.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import struct
from collections import Counter
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from typing import Any, Final, cast

from .._logging import HexDump, LogThrottle, Payload, wire_logger
from ..exceptions import (
    CommunicationError,
    DeviceTimeoutError,
    ProtocolError,
    StationUnreachableError,
    UnsupportedError,
)
from ..models import FrameCipher
from ..p2p.crypto import FRAME_PLAIN
from ..p2p.messages import decode_json_payload
from ..p2p.session import _DATA_ANSWER_TYPES, CommandIdentity
from ..p2p.session.core import FRAME_READ_ERRORS, Inbound, _receipt_error
from ..p2p.session.keys import SessionKeys
from ..p2p.session.link import CommandRoute, LinkHost, LinkStats
from ..p2p.session.stats import count_capped
from ..p2p.xzyh import HEADER_LEN as FRAME_HEADER_LEN
from ..p2p.xzyh import Frame, FrameType, encode_frame
from ._tasks import log_failure
from .answers import AnswerOrder, Sent
from .command import VERSION_GCM, CommandCipher
from .config import RtcConfig, commands_encrypted
from .data_channel import HEARTBEAT_TYPE, DataMsgType, KcpDataChannel, LinkMessage
from .frame_stream import FrameStream
from .ice import IceAgent
from .session import RtcSession

_LOGGER = logging.getLogger(__name__)
_WIRE = wire_logger("rtc")

#: The session channel a station's COMMAND message (a command's acknowledgement) arrives
#: on: the request channel, as P2P's DRW channel 0.
COMMAND_CHANNEL: Final = 0
#: The session channel a station's NOTIFY message (station state) arrives on, as P2P's
#: DRW channel 2.
NOTIFY_CHANNEL: Final = 2
#: The message types the link reads, and the session channel each one's frames go to.
_CHANNELS: Final[Mapping[int, int]] = {
    DataMsgType.COMMAND: COMMAND_CHANNEL,
    DataMsgType.NOTIFY: NOTIFY_CHANNEL,
}
#: How long :meth:`RtcLink.connect` waits for a session that is reconnecting by itself
#: (a library bound; the session keeps trying after it).
RECONNECT_WAIT: Final = 60.0
#: The connect path :class:`~..p2p.session.stats.SessionStats` counts a link under.
CONNECT_PATH: Final = "webrtc"
#: Frame types whose last sealed command, and as many whose last clear one, the link keeps to
#: know a command that comes back as it was sent (a library bound; the oldest type is dropped).
MAX_SENT_TAGS: Final = 32
#: The GCM tag that leads a sealed command's body.
_TAG_LEN: Final = 16


def decode_ack(payload: bytes) -> int | None:
    """The result code of a station's acknowledgement (a COMMAND message's body, read in
    clear): 0 for an empty body, else the ``int32le`` at ``payload[0:4]`` whatever
    follows; None for a body of 1 to 3 bytes. Declared (eufy app)."""
    if not payload:
        return 0
    if len(payload) < 4:
        return None
    return int(struct.unpack_from("<i", payload, 0)[0])


def seal_mark(body: bytes) -> bytes:
    """What tells a command's ``body`` from any other: its first 16 bytes (a sealed one's GCM
    tag) and its length."""
    return body[:_TAG_LEN] + len(body).to_bytes(4, "little")


def command_result(payload: bytes, sent: bytes | None) -> int | None:
    """The result an acknowledgement (:func:`decode_ack`) means for its command: a negative
    code as it is, any other 0, success, as the eufy app takes it over WebRTC (over P2P it
    does not). ``sent`` is the :func:`seal_mark` of the command: a body that is that command
    itself came back unread, and keeps its code, a failure (a library rule)."""
    code = decode_ack(payload)
    if code is None or code <= 0 or seal_mark(payload) == sent:
        return code
    return 0


type IdentityProvider = Callable[[], Awaitable[CommandIdentity]]
"""Who the station's commands name: the owner's account id and the user name."""


@dataclass(eq=False)
class _Connection:
    """One data-channel connection of the link, as the session sees it."""

    generation: int
    channel: KcpDataChannel
    cipher: CommandCipher
    streams: Mapping[int, FrameStream]
    """The frames of each message type of :data:`_CHANNELS`."""
    sealed: bool | None = None
    """Whether the station's NOTIFY frames are sealed; None before its first one."""
    reader: asyncio.Task[None] | None = field(default=None, repr=False)
    order: AnswerOrder = field(default_factory=AnswerOrder, repr=False)
    """The commands of the connection that may still be answered."""
    answered: Sent | None = field(default=None, repr=False)
    """The live command whose answer is being dispatched."""


class RtcLink:
    """The :class:`~..p2p.session.link.StationLink` of a station reached over WebRTC.

    ``config`` is the station's :class:`~.config.RtcConfig`, ``identity`` loads who its
    commands name (asked on every connect; a failure ends the connect before any
    socket). ``firmware`` reads the station's current firmware number, which an update
    changes (default: the one of ``config``). ``ice_factory`` and ``signaling_port`` are
    passed to the :class:`~.session.RtcSession` (tests).
    """

    def __init__(
        self,
        session: LinkHost,
        config: RtcConfig,
        identity: IdentityProvider,
        *,
        firmware: Callable[[], int | None] | None = None,
        ice_factory: Callable[[], IceAgent] | None = None,
        signaling_port: int | None = None,
    ) -> None:
        self._session = session
        self._config = config
        self._firmware = firmware or (lambda: config.firmware)
        self._identity = identity
        self._log_name = session._log_name
        self._health = session._health
        self._keys = SessionKeys(config.station_sn)
        self._throttle = LogThrottle()
        self._rtc = RtcSession(
            config,
            ice_factory=ice_factory,
            signaling_port=signaling_port,
            on_connection=self._on_connection,
        )
        self._running = False
        """Whether :attr:`_rtc` was started and not closed since (it reconnects itself)."""
        self._up = asyncio.Event()
        self._identified = False
        """Whether the newest :meth:`connect` got past its identity."""
        self._conn: _Connection | None = None
        self._connecting = False
        self._live_held: Callable[[], bool] = lambda: False
        """Whether a live call holds the login (:meth:`share_login`)."""
        self._closing: asyncio.Task[None] | None = None
        self._closed = False
        self._sealed_seen = False
        """Whether a frame of the station authenticated under a media key (sticky)."""
        self._cipher: CommandCipher | None = None
        """The newest connection's; its key opens what the next call's does not."""
        self._sent_tags: dict[int, bytes] = {}
        """Frame type -> the sealed body of its last sealed command (length and tag)."""
        self._sent_clear: dict[int, bytes] = {}
        """The same for a type whose last command went clear."""
        self._last_sent: Sent | None = None
        """The newest command that went out."""
        self._returned_unopened = 0
        self._answered_positive: Counter[str] = Counter()
        """Positive acknowledgements by ``"<frame type>:<code>"``."""

    # ── state ────────────────────────────────────────────────────────────────

    @property
    def connected(self) -> bool:
        """Whether this link's connection is the RTC session's current one."""
        conn = self._conn
        return (
            conn is not None
            and self._rtc.connected
            and self._rtc.link_generation == conn.generation
        )

    @property
    def up(self) -> bool:
        """Whether the RTC session has a connection, adopted (:attr:`connected`) or not yet:
        after a loss it places its data call again by itself, and nothing adopts that one
        before the next :meth:`connect`."""
        return self._rtc.connected

    async def ready(self) -> RtcLink:
        """This link once its session is connected
        (:meth:`~..p2p.session.StationSession.async_connect`, which raises)."""
        await self._session.async_connect()
        return self

    @property
    def link_generation(self) -> int:
        """Connections the RTC session brought up, the current one included."""
        return self._rtc.link_generation

    @property
    def rtc(self) -> RtcSession:
        """The RTC session, whose login a live call shares
        (:class:`~.station_live.StationLiveOpener`)."""
        return self._rtc

    @property
    def live_call(self) -> bool:
        """Whether a live call, placed or up, uses the login (:meth:`share_login`)."""
        return self._live_held()

    def share_login(self, held: Callable[[], bool]) -> None:
        """Let live calls run on the login: ``held`` says whether one does now. While it does,
        a session reached on demand keeps the login when its data connection is lost; the
        caller runs :meth:`live_call_ended` each time one ends."""
        self._live_held = held

    def live_call_ended(self) -> None:
        """Stop an on-demand login the ended live call was the last to use."""
        self._stop_unused("its live call ended")

    @property
    def keys(self) -> SessionKeys:
        """No P2P keys: every frame arrives opened (:attr:`plain_frames`)."""
        return self._keys

    @property
    def plain_frames(self) -> bool:
        """True: the link opens every frame itself."""
        return True

    def stats(self) -> LinkStats:
        """The RTC session's connect record plus ``commands_returned_unopened``
        (acknowledgements that were a sealed command's own body: the command came back as
        it was sent, no station acted on it) and ``commands_answered_positive``
        (acknowledgements with a positive code, which reads as success, by ``"<frame
        type>:<code>"``); the P2P counters stay at their defaults."""
        record = dataclasses.asdict(self._rtc.stats())
        record["commands_returned_unopened"] = self._returned_unopened
        record["commands_answered_positive"] = dict(self._answered_positive)
        steps = record["last_steps"] if self._identified else ("identity",)
        return LinkStats(rtc=record, step=steps[-1] if steps else None)

    # ── lifecycle ────────────────────────────────────────────────────────────

    async def connect(self) -> CommandIdentity:
        """Load the identity, then start the RTC session, or wait (at most
        :data:`RECONNECT_WAIT`) for the one that is reconnecting by itself; adopt its
        connection. Raises what :meth:`~.session.RtcSession.start` raises,
        :class:`~..exceptions.StationUnreachableError` when the reconnecting session is
        not back in time or the connection ends before it is adopted, and the identity's
        own errors. After :meth:`close` (also while it waited) it raises
        :class:`~..exceptions.StationUnreachableError`."""
        self._connecting = True
        try:
            return await self._connect()
        finally:
            self._connecting = False
            self._stop_unused("the connect failed")

    async def _connect(self) -> CommandIdentity:
        self._raise_if_closed()
        self._identified = False
        identity = await self._identity()
        self._identified = True
        self._raise_if_closed()
        if self._closing is not None:
            await asyncio.wait({self._closing})
            self._raise_if_closed()
        if not self._running:
            await self._rtc.start()
            if self._is_closed():  # closed while it started: nothing may stay up
                await self._rtc.close()
                self._raise_if_closed()
            self._running = True
        elif not self._rtc.connected:
            try:
                async with asyncio.timeout(RECONNECT_WAIT):
                    await self._up.wait()
            except TimeoutError as exc:
                raise StationUnreachableError(
                    f"the WebRTC session did not reconnect within {RECONNECT_WAIT:.0f}s: "
                    f"{self._rtc.last_error}"
                ) from exc
            self._raise_if_closed()
        self._adopt()
        self._health.connects += 1
        self._health.connects_by_path[CONNECT_PATH] += 1
        self._session._link_up(identity)
        _LOGGER.info("%s: WebRTC session established", self._log_name)
        return identity

    def _is_closed(self) -> bool:
        return self._closed

    def _raise_if_closed(self) -> None:
        if self._closed:
            raise StationUnreachableError("the WebRTC link is closed")

    def _adopt(self) -> None:
        channel, answer = self._rtc.data_channel, self._rtc.answer
        if channel is None or answer is None:
            raise StationUnreachableError("the WebRTC connection ended while it was adopted")
        last, key = self._cipher, answer.call_key
        self._cipher = CommandCipher(key) if last is None else last.next_call(key)
        conn = _Connection(
            self._rtc.link_generation,
            channel,
            self._cipher,
            {kind: FrameStream(partial(self._dropped, ch)) for kind, ch in _CHANNELS.items()},
            sealed=True if self._sealed_seen else None,
        )
        conn.reader = asyncio.get_running_loop().create_task(
            self._read(conn), name=f"eufy-rtc-{self._log_name}"
        )
        self._conn = conn

    def drop(self, reason: str) -> None:
        """Close an adopted connection: the RTC session stops whole and the next
        :meth:`connect` starts it again. A session reconnecting by itself (nothing
        adopted) keeps running."""
        if self._forget() is not None:
            self._stop(reason)

    def _stop(self, reason: str) -> None:
        """Stop the running RTC session (the next :meth:`connect` starts it again)."""
        if not self._running:
            return
        _LOGGER.debug("%s: closing the WebRTC session: %s", self._log_name, reason)
        self._running = False
        self._closing = asyncio.get_running_loop().create_task(self._rtc.close())
        self._closing.add_done_callback(
            log_failure(_LOGGER, f"{self._log_name}: closing the WebRTC session")
        )

    def lost(self) -> None:
        """Forget the connection that went down. The RTC session reconnects by itself,
        except on a session reached on demand (:attr:`LinkHost.on_demand`), which holds
        nothing: there it stops until the next :meth:`connect`, once no live call uses its
        login (:attr:`live_call`)."""
        self._forget()
        self._stop_unused("lost on an on-demand session")

    def _stop_unused(self, reason: str) -> None:
        """Stop the RTC session of an on-demand session that nothing uses: no connection
        adopted or being connected, no live call."""
        if (
            self._session.on_demand
            and self._conn is None
            and not self._connecting
            and not self.live_call
        ):
            self._stop(reason)

    def _forget(self) -> _Connection | None:
        conn, self._conn = self._conn, None
        if conn is not None and conn.reader is not None:
            conn.reader.cancel()
        return conn

    async def close(self) -> None:
        """Stop the RTC session and every task of the link. A :meth:`connect` waiting for the
        session to reconnect ends."""
        self._closed = True
        conn = self._forget()
        if conn is not None and conn.reader is not None:
            await asyncio.wait({conn.reader})
        if self._closing is not None:
            await asyncio.wait({self._closing})
        self._running = False
        self._up.set()  # after _running: the connect it wakes stops no session of its own
        await self._rtc.close()

    def _on_connection(self, cause: Exception | None) -> None:
        """The RTC session's connection came up (None) or was lost (its cause)."""
        if cause is None:
            self._up.set()
            return
        self._up.clear()
        if self._conn is not None:  # a loss already reported has forgotten its connection
            self._session._on_lost(cause)

    # ── commands ─────────────────────────────────────────────────────────────

    def send_command(
        self,
        plaintext: bytes,
        *,
        frame_type: int = FrameType.CMD_TRANSFER,
        dev_type: int = 0,
        flag: int = 0,
        route: CommandRoute = CommandRoute.DATA,
    ) -> int:
        """Send ``plaintext`` as an XZYH frame on the data channel (subheader
        ``01 00 <dev_type> 00 <flag> 00``), sealed as the station's NOTIFY frames on this
        connection are, before the first one by its firmware
        (:func:`~.config.commands_encrypted`), and never with an empty body; returns the KCP
        token for :meth:`acked`. Raises :class:`~..exceptions.UnsupportedError` for the RTCP route
        (it rides the media call) and an oversized frame,
        :class:`~..exceptions.StationUnreachableError` without a connection and
        :class:`~..exceptions.ProtocolError` for a command to be sealed under an empty call
        key (nothing sent)."""
        if route is not CommandRoute.DATA:
            raise UnsupportedError("the RTCP command route rides the WebRTC media call")
        conn = self._conn
        if conn is None or not self.connected:
            raise StationUnreachableError("no WebRTC session")
        # Byte 1 stays 0 (the counter rides in the sealed wrapper); sealing sets the
        # version and encrypted bytes. An empty body is never sealed.
        subheader = bytes([FrameCipher.ECB, 0, dev_type & 0xFF, FRAME_PLAIN, flag & 0xFF, 0])
        frame = encode_frame(frame_type, plaintext, subheader)
        sealed = bool(plaintext) and self._seals(conn)
        data = conn.cipher.encrypt(frame) if sealed else frame
        if plaintext:
            self._keep_sent(frame_type, data[FRAME_HEADER_LEN:], sealed=sealed)
        if _WIRE.isEnabledFor(logging.DEBUG):
            obj = decode_json_payload(plaintext)
            _WIRE.debug(
                "%s: tx %s RTC frame 0x%04x dev_type %d: %s",
                self._log_name,
                "sealed" if sealed else "clear",
                frame_type,
                dev_type,
                HexDump(plaintext) if obj is None else Payload(obj),
            )
        try:
            token = conn.channel.send_nowait(data, msg_type=DataMsgType.COMMAND)
        except CommunicationError as exc:
            raise StationUnreachableError(f"WebRTC data channel: {exc}") from exc
        self._last_sent = conn.order.add(frame_type)
        return token

    async def request(
        self,
        frame_type: int,
        plaintext: bytes,
        *,
        channel: int,
        timeout: float,
        flag: int = 0,
        own_answer: bool = False,
    ) -> None:
        """Send one live command on the data channel (:meth:`send_command`; ``flag``: its
        header byte 0x0e) and wait for the station's acknowledgement of that frame type
        (``own_answer``: never an earlier command's late one, :class:`~.answers.AnswerOrder`),
        all within ``timeout``. A connection the RTC session brought up by itself (:attr:`up`)
        is adopted first; a session without one is not waited for. Raises
        :class:`~..exceptions.CommandRejectedError` (or a subclass) for a refusal,
        :class:`~..exceptions.DeviceTimeoutError` when no answer comes within ``timeout`` and
        :class:`~..exceptions.StationUnreachableError` without a connection or when it is
        lost meanwhile."""

        sent: Sent | None = None

        def send() -> None:
            nonlocal sent
            self.send_command(plaintext, frame_type=frame_type, dev_type=channel, flag=flag)
            sent = self._last_sent
            if sent is not None:
                sent.waiting, sent.own = True, own_answer

        def match(inbound: Inbound) -> int | None:
            conn = self._conn
            if sent is None or conn is None or conn.answered is not sent:
                return None
            return inbound.receipt()

        clock = asyncio.get_running_loop().time
        deadline = clock() + timeout
        if self.up and not self.connected:
            try:
                async with asyncio.timeout_at(deadline):
                    await self._session.async_connect()
            except TimeoutError as exc:
                raise DeviceTimeoutError(
                    f"the WebRTC data connection was not adopted within {timeout:g}s"
                ) from exc
        try:
            code = await self._session._request(
                send, match, timeout=deadline - clock(), label=f"live command {frame_type}"
            )
        finally:
            if sent is not None:
                sent.waiting = False
        if code:
            raise _receipt_error(frame_type, cast(int, code))

    def _seals(self, conn: _Connection) -> bool:
        """Whether a command with a body is sealed on ``conn`` now."""
        if conn.sealed is not None:
            return conn.sealed
        return commands_encrypted(self._config.station_sn[:5], self._firmware())

    def acked(self, indices: Sequence[int], channel: int = 0) -> bool:
        """Whether KCP delivered any of the sends ``indices`` on this connection."""
        conn = self._conn
        return conn is not None and any(conn.channel.delivered(i) for i in indices)

    # ── inbound ──────────────────────────────────────────────────────────────

    async def _read(self, conn: _Connection) -> None:
        try:
            while True:
                self._on_message(conn, await conn.channel.recv_message())
        except CommunicationError as exc:
            lost: CommunicationError = exc
        except Exception as exc:
            _LOGGER.exception("%s: the WebRTC reader failed", self._log_name)
            lost = CommunicationError(f"the WebRTC reader failed: {exc!r}")
        if self._conn is conn:
            self._session._on_lost(lost)

    def _on_message(self, conn: _Connection, message: LinkMessage) -> None:
        channel = _CHANNELS.get(message.msg_type)
        if channel is None:
            if message.msg_type != DataMsgType.HEARTBEAT and self._throttle.should_log(
                ("type", message.msg_type)
            ):
                _LOGGER.debug(
                    "%s: WebRTC message type %d not handled", self._log_name, message.msg_type
                )
            return
        now = asyncio.get_running_loop().time()
        for raw in conn.streams[message.msg_type].feed(message.payload, now):
            try:
                self._on_frame(conn, channel, raw)
            except FRAME_READ_ERRORS:  # the connection and the frames behind it go on
                self._health.dropped_undecodable += 1
                if self._throttle.should_log(("unread-frame", raw.type)):
                    _LOGGER.exception("%s: WebRTC frame 0x%04x dropped", self._log_name, raw.type)

    def _on_frame(self, conn: _Connection, channel: int, raw: Frame) -> None:
        if channel == COMMAND_CHANNEL and raw.type == HEARTBEAT_TYPE:
            return
        try:
            if channel == COMMAND_CHANNEL:
                frame = _ack(raw)
                self._check_returned(frame)
                if (
                    frame.type not in _DATA_ANSWER_TYPES
                    and (code := self._positive_code(frame)) is not None
                ):
                    self._note_positive(frame.type, code)
                conn.answered = conn.order.take(frame.type)
            else:
                frame = self._open_notify(conn, raw)
        except ProtocolError as exc:
            self._dropped(channel, exc)
            return
        try:
            self._session._dispatch(Inbound(channel, frame, self._session))
        finally:
            conn.answered = None

    def _dropped(self, channel: int, reason: object) -> None:
        self._health.dropped_undecodable += 1
        if self._throttle.should_log(("undecodable", channel)):
            _LOGGER.debug("%s: WebRTC frame dropped: %s", self._log_name, reason)

    def _keep_sent(self, frame_type: int, body: bytes, *, sealed: bool) -> None:
        kept, other = self._sent_tags, self._sent_clear
        if not sealed:
            kept, other = other, kept
        other.pop(frame_type, None)
        kept.pop(frame_type, None)
        if len(kept) >= MAX_SENT_TAGS:
            del kept[next(iter(kept))]
        kept[frame_type] = seal_mark(body)

    def _check_returned(self, frame: Frame) -> None:
        """Count an acknowledgement whose body has the length of the last sealed command
        of its type and starts with that command's tag: the command came back unopened."""
        kept = self._sent_tags.get(frame.type)
        body = frame.payload
        if kept is None or len(body) < _TAG_LEN:
            return
        if seal_mark(body) != kept:
            return
        self._returned_unopened += 1
        if self._throttle.should_log("returned unopened"):
            _LOGGER.debug(
                "%s: a sealed command came back unopened (returned as it was sent)",
                self._log_name,
            )

    def _note_positive(self, frame_type: int, code: int) -> None:
        """Count an acknowledgement with the positive ``code`` and log it: at INFO, for the
        next ones of its command type within the throttle's interval at DEBUG."""
        count_capped(self._answered_positive, f"{frame_type}:{code}")
        level = (
            logging.INFO if self._throttle.should_log(("positive", frame_type)) else logging.DEBUG
        )
        _LOGGER.log(level, "%s: command %d acknowledged with %d", self._log_name, frame_type, code)

    def _open_notify(self, conn: _Connection, raw: Frame) -> Frame:
        """A NOTIFY frame with its plaintext: a sealed one opened (GCM-tagged, the tag
        authenticated it), a clear one as it came (nothing authenticates it). The first
        one decides whether commands are sealed; once one authenticated, sealing stays
        on and a clear frame raises :class:`~..exceptions.ProtocolError`."""
        if raw.cipher == VERSION_GCM:
            plain = conn.cipher.decrypt_notification(raw.payload)
            if conn.sealed is not True:
                self._decided(conn, sealed=True)
            self._sealed_seen = True
            return Frame(raw.type, bytes([FrameCipher.GCM, *raw.subheader[1:]]), plain)
        if conn.sealed:
            raise ProtocolError("a clear frame on a sealed WebRTC connection")
        if conn.sealed is None:
            self._decided(conn, sealed=False)
        return _clear(raw)

    def _decided(self, conn: _Connection, *, sealed: bool) -> None:
        conn.sealed = sealed
        _LOGGER.debug(
            "%s: the station's frames are %s; commands follow",
            self._log_name,
            "sealed" if sealed else "clear",
        )

    def decode_receipt(self, channel: int, frame: Frame) -> tuple[int, int | None] | None:
        """A command's acknowledgement on the request channel (:func:`command_result`);
        never a result slot. Frames on any other channel are no receipts."""
        if channel != COMMAND_CHANNEL:
            return None
        code = self._result(frame)
        return None if code is None else (code, None)

    def _result(self, frame: Frame) -> int | None:
        sent = self._sent_tags.get(frame.type) or self._sent_clear.get(frame.type)
        return command_result(frame.payload, sent)

    def unproven_code(self, frame: Frame) -> int | None:
        """A positive code (:meth:`_positive_code`), or 0 for a clear command that came back as
        it was sent and starts with a 0, as the scalar arm for Away does."""
        if decode_ack(frame.payload) == 0:
            sent = self._sent_clear.get(frame.type)
            return 0 if seal_mark(frame.payload) == sent else None
        return self._positive_code(frame)

    def _positive_code(self, frame: Frame) -> int | None:
        """The positive code of the acknowledgement ``frame``, which :meth:`decode_receipt`
        reads as 0; None for any other code, also that of a command that came back as it was
        sent."""
        code = decode_ack(frame.payload)
        return code if code is not None and code > 0 and self._result(frame) == 0 else None

    def decode_json(self, frame: Frame) -> dict[str, Any] | None:
        """The JSON object of an opened frame; one that has none counts as undecodable."""
        obj = decode_json_payload(frame.payload)
        if obj is None:
            self._health.dropped_undecodable += 1
        return obj


def _ack(raw: Frame) -> Frame:
    """A COMMAND frame as an acknowledgement (:func:`_clear`); a body that is not one
    (1 to 3 bytes, :func:`decode_ack`) raises :class:`~..exceptions.ProtocolError`. The
    request channel carries nothing else on this link."""
    if decode_ack(raw.payload) is None:
        raise ProtocolError(f"a {len(raw.payload)}-byte COMMAND frame is no acknowledgement")
    return _clear(raw)


def _clear(raw: Frame) -> Frame:
    """``raw`` tagged as a clear frame (ECB, encryption type 0): its payload as it came."""
    sub = raw.subheader
    return Frame(
        raw.type, bytes([FrameCipher.ECB, sub[1], sub[2], FRAME_PLAIN, *sub[4:]]), raw.payload
    )
