"""The WebRTC link of a station session: commands over the RTC data channel.

:class:`RtcLink` is the :class:`~..p2p.session.link.StationLink` of a station the eufy app
reaches only over WebRTC. It runs one :class:`~.session.RtcSession` (signaling, the data
channel's ICE and KCP, and its reconnects), seals each command the session sends as an
XZYH frame under the call's media key (:class:`~.command.CommandCipher`) and sends it as
a COMMAND message on the data channel. The station's COMMAND and NOTIFY messages are
opened and handed to the session's dispatcher as frames carrying their plaintext, so the
session's requests, replies, parameters and events work as over P2P.

Whether commands are sealed is decided per connection from the station's own frames:
sealed until the first frame the station sends, then as that frame was (the eufy app
decides it from a per-model list the library does not copy). Media and the RTCP route
(commands carried on the media call) are not implemented. Declared (eufy app); not
verified on hardware. See ``docs/protocol/rtc-signaling.md`` § Station link.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from .._logging import HexDump, LogThrottle, Payload, wire_logger
from ..exceptions import (
    CommunicationError,
    ProtocolError,
    StationUnreachableError,
    UnsupportedError,
)
from ..models import FrameCipher
from ..p2p.crypto import FRAME_PLAIN
from ..p2p.messages import decode_command_receipt, decode_json_payload
from ..p2p.session import CommandIdentity
from ..p2p.session.core import Inbound
from ..p2p.session.keys import SessionKeys
from ..p2p.session.link import CommandRoute, LinkHost, LinkStats
from ..p2p.xzyh import Frame, FrameType, decode_frame, encode_frame
from .command import CommandCipher, is_sealed
from .config import RtcConfig
from .data_channel import DataMsgType, KcpDataChannel, LinkMessage
from .ice import IceAgent
from .session import RtcSession

_LOGGER = logging.getLogger(__name__)
_WIRE = wire_logger("rtc")

#: The session channel a station's COMMAND message (a reply, a receipt) arrives on: the
#: request channel, as P2P's DRW channel 0.
COMMAND_CHANNEL: Final = 0
#: The session channel a station's NOTIFY message (station state) arrives on, as P2P's
#: DRW channel 2.
NOTIFY_CHANNEL: Final = 2
#: How long :meth:`RtcLink.connect` waits for a session that is reconnecting by itself
#: (a library bound; the session keeps trying after it).
RECONNECT_WAIT: Final = 60.0
#: The connect path :class:`~..p2p.session.stats.SessionStats` counts a link under.
CONNECT_PATH: Final = "webrtc"

type IdentityProvider = Callable[[], Awaitable[CommandIdentity]]
"""Who the station's commands name: the owner's account id and the user name."""


@dataclass(eq=False)
class _Connection:
    """One data-channel connection of the link, as the session sees it."""

    generation: int
    channel: KcpDataChannel
    cipher: CommandCipher
    sealed: bool | None = None
    """Whether the station's frames are sealed; None before its first frame."""
    seq: int = 0
    reader: asyncio.Task[None] | None = field(default=None, repr=False)


class RtcLink:
    """The :class:`~..p2p.session.link.StationLink` of a station reached over WebRTC.

    ``config`` is the station's :class:`~.config.RtcConfig`, ``identity`` loads who its
    commands name (asked on every connect; a failure ends the connect before any
    socket). ``ice_factory``, ``signaling_port`` and ``tcp_ports`` are passed to the
    :class:`~.session.RtcSession` (tests).
    """

    def __init__(
        self,
        session: LinkHost,
        config: RtcConfig,
        identity: IdentityProvider,
        *,
        ice_factory: Callable[[], IceAgent] | None = None,
        signaling_port: int | None = None,
        tcp_ports: tuple[int, ...] | None = None,
    ) -> None:
        self._session = session
        self._config = config
        self._identity = identity
        self._log_name = session._log_name
        self._health = session._health
        self._keys = SessionKeys(config.station_sn)
        self._throttle = LogThrottle()
        self._rtc = RtcSession(
            config,
            ice_factory=ice_factory,
            signaling_port=signaling_port,
            tcp_ports=tcp_ports,
            on_connection=self._on_connection,
        )
        self._running = False
        """Whether :attr:`_rtc` was started and not closed since (it reconnects itself)."""
        self._up = asyncio.Event()
        self._conn: _Connection | None = None
        self._closing: asyncio.Task[None] | None = None
        self._closed = False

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
    def link_generation(self) -> int:
        """Connections the RTC session brought up, the current one included."""
        return self._rtc.link_generation

    @property
    def keys(self) -> SessionKeys:
        """No P2P keys: every frame arrives opened (:attr:`plain_frames`)."""
        return self._keys

    @property
    def plain_frames(self) -> bool:
        """True: the link opens every frame itself."""
        return True

    def stats(self) -> LinkStats:
        """The P2P counters do not apply: all at their defaults."""
        return LinkStats()

    # ── lifecycle ────────────────────────────────────────────────────────────

    async def connect(self) -> CommandIdentity:
        """Load the identity, then start the RTC session, or wait (at most
        :data:`RECONNECT_WAIT`) for the one that is reconnecting by itself; adopt its
        connection. Raises what :meth:`~.session.RtcSession.start` raises,
        :class:`~..exceptions.StationUnreachableError` when the reconnecting session is
        not back in time or the connection ends before it is adopted, and the identity's
        own errors."""
        if self._closed:
            raise StationUnreachableError("the WebRTC link is closed")
        identity = await self._identity()
        if self._closing is not None:
            await asyncio.wait({self._closing})
        if not self._running:
            await self._rtc.start()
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
        self._adopt()
        self._health.connects += 1
        self._health.connects_by_path[CONNECT_PATH] += 1
        _LOGGER.info("%s: WebRTC session established", self._log_name)
        return identity

    def _adopt(self) -> None:
        channel, answer = self._rtc.data_channel, self._rtc.answer
        if channel is None or answer is None:
            raise StationUnreachableError("the WebRTC connection ended while it was adopted")
        conn = _Connection(
            self._rtc.link_generation, channel, CommandCipher(answer.sdp_info.content_key)
        )
        conn.reader = asyncio.get_running_loop().create_task(
            self._read(conn), name=f"eufy-rtc-{self._log_name}"
        )
        self._conn = conn

    def drop(self, reason: str) -> None:
        """Close an adopted connection: the RTC session stops whole and the next
        :meth:`connect` starts it again. A session reconnecting by itself (nothing
        adopted) keeps running."""
        conn = self._forget()
        if conn is None or not self._running:
            return
        _LOGGER.debug("%s: closing the WebRTC session: %s", self._log_name, reason)
        self._running = False
        self._closing = asyncio.get_running_loop().create_task(self._rtc.close())

    def lost(self) -> None:
        """Forget the connection that went down; the RTC session reconnects by itself."""
        self._forget()

    def _forget(self) -> _Connection | None:
        conn, self._conn = self._conn, None
        if conn is not None and conn.reader is not None:
            conn.reader.cancel()
        return conn

    async def close(self) -> None:
        """Stop the RTC session and every task of the link."""
        self._closed = True
        conn = self._forget()
        if conn is not None and conn.reader is not None:
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.wait({conn.reader})
        if self._closing is not None:
            await asyncio.wait({self._closing})
        self._running = False
        await self._rtc.close()

    def _on_connection(self, cause: Exception | None) -> None:
        """The RTC session's connection came up (None) or was lost (its cause)."""
        if cause is None:
            self._up.set()
            return
        self._up.clear()
        conn = self._conn
        if conn is not None and conn.generation == self._rtc.link_generation:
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
        """Send ``plaintext`` as an XZYH frame on the data channel, sealed unless the
        station's frames on this connection are clear; returns the KCP token for
        :meth:`acked`. Raises :class:`~..exceptions.UnsupportedError` for the RTCP route
        (it rides the media call) and an oversized frame,
        :class:`~..exceptions.StationUnreachableError` without a connection."""
        if route is not CommandRoute.DATA:
            raise UnsupportedError("the RTCP command route rides the WebRTC media call")
        conn = self._conn
        if conn is None or not self.connected:
            raise StationUnreachableError("no WebRTC session")
        seq = conn.seq
        conn.seq = (seq + 1) & 0xFF
        # The P2P clear frame's subheader; sealing sets the version and encrypted bytes.
        subheader = bytes([FrameCipher.ECB, seq, dev_type & 0xFF, FRAME_PLAIN, flag & 0xFF, 0])
        frame = encode_frame(frame_type, plaintext, subheader)
        sealed = conn.sealed is not False
        data = conn.cipher.encrypt(frame) if sealed else frame
        if _WIRE.isEnabledFor(logging.DEBUG):
            obj = decode_json_payload(plaintext)
            _WIRE.debug(
                "%s: tx %s RTC frame 0x%04x seq %d: %s",
                self._log_name,
                "sealed" if sealed else "clear",
                frame_type,
                seq,
                HexDump(plaintext) if obj is None else Payload(obj),
            )
        try:
            return conn.channel.send_nowait(data, msg_type=DataMsgType.COMMAND)
        except CommunicationError as exc:
            raise StationUnreachableError(f"WebRTC data channel: {exc}") from exc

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
            if self._conn is conn:
                self._session._on_lost(exc)

    def _on_message(self, conn: _Connection, message: LinkMessage) -> None:
        if message.msg_type == DataMsgType.COMMAND:
            channel = COMMAND_CHANNEL
        elif message.msg_type == DataMsgType.NOTIFY:
            channel = NOTIFY_CHANNEL
        else:
            if message.msg_type != DataMsgType.HEARTBEAT and self._throttle.should_log(
                ("type", message.msg_type)
            ):
                _LOGGER.debug(
                    "%s: WebRTC message type %d not handled", self._log_name, message.msg_type
                )
            return
        try:
            frame = self._open(conn, message.payload, reply=channel == COMMAND_CHANNEL)
        except ProtocolError as exc:
            self._health.dropped_undecodable += 1
            if self._throttle.should_log(("undecodable", channel)):
                _LOGGER.debug("%s: WebRTC frame dropped: %s", self._log_name, exc)
            return
        self._session._dispatch(Inbound(channel, frame, self._session))

    def _open(self, conn: _Connection, data: bytes, *, reply: bool) -> Frame:
        """The station's frame with its plaintext: a sealed one opened (GCM-tagged, the
        tag authenticated it), a clear one as it came (ECB-tagged, encryption type 0:
        nothing authenticates it). The first frame of a connection decides whether its
        commands are sealed."""
        raw = decode_frame(data)
        sealed = is_sealed(data)
        if conn.sealed is None:
            conn.sealed = sealed
            _LOGGER.debug(
                "%s: the station's frames are %s; commands follow",
                self._log_name,
                "sealed" if sealed else "clear",
            )
        sub = raw.subheader
        if not sealed:
            return Frame(
                raw.type,
                bytes([FrameCipher.ECB, sub[1], sub[2], FRAME_PLAIN, *sub[4:]]),
                raw.payload,
            )
        plain = (
            conn.cipher.decrypt_reply(raw.payload)
            if reply
            else conn.cipher.decrypt_notification(raw.payload)
        )
        return Frame(raw.type, bytes([FrameCipher.GCM, *sub[1:]]), plain)

    def decode_receipt(self, channel: int, frame: Frame) -> tuple[int, int | None] | None:
        """A command receipt on the request channel: an ``int32le`` code and zeros (the
        P2P receipt's layout, read from the opened frame); never a result slot."""
        if channel != COMMAND_CHANNEL:
            return None
        tagged = Frame(frame.type, bytes([FrameCipher.GCM, *frame.subheader[1:]]), frame.payload)
        code = decode_command_receipt(tagged)
        return None if code is None else (code, None)

    def decode_json(self, frame: Frame) -> dict[str, Any] | None:
        """The JSON object of an opened frame; one that has none counts as undecodable."""
        obj = decode_json_payload(frame.payload)
        if obj is None:
            self._health.dropped_undecodable += 1
        return obj
