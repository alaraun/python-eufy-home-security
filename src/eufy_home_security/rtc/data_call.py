"""A station's data call beside its live calls: the commands that ride the data channel.

Behind a station the eufy app reaches over WebRTC while its own link is P2P, some live
commands go on the data channel of a private data call (kind 5, ``priv1``) to the station
rather than on the camera's live call (:mod:`..devices.rtc_routes` decides which).
:func:`open_data_call` places that CALL on the station's logged-in signaling client
(channel 0, the station) through the station's server failover, reads the device's answer
(its ``sdp_info``: ICE credentials, data-channel framing), exchanges the
``file_candidate`` INFOs (:class:`~.session.FileCandidates`), runs ICE as the controlled
side and the KCP data channel over it (:class:`~.data_channel.KcpDataChannel`; the client
offers KCP only), as :class:`~.session.RtcSession` does for a station reached over WebRTC
only.

:meth:`DataCall.request` sends one command as a COMMAND message: an XZYH frame whose
subheader is ``01 00 <channel> 00 <flag> 00``, sealed under the call's key
(:attr:`~.session.CallAnswer.call_key`) where the station seals commands
(:class:`~.command.CommandCipher`, :func:`~..devices.rtc_routes.seals_commands`; a command
without a body goes clear), and waits for the station's acknowledgement on the COMMAND
channel: an XZYH frame of the command's type whose body starts with the ``int32le`` result
(an empty body: 0), read in clear. A failure before the call is up hangs it up and closes
the connection. Declared (eufy app); users report the live view of a T8223 behind a
HomeBase 3, which places this call first (``docs/reference/hardware-verification.md``).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
from dataclasses import dataclass, field
from functools import partial

from .._logging import LogThrottle
from ..exceptions import (
    CommunicationError,
    DeviceTimeoutError,
    EufySecurityError,
    SignalingError,
)
from ..p2p.session.core import _receipt_error
from ..p2p.xzyh import HEADER_LEN, Frame
from ._tasks import cancel_and_reap
from .answers import AnswerOrder, Sent
from .client import Call
from .command import CommandCipher
from .data_channel import HEARTBEAT_TYPE, DataMsgType, KcpDataChannel
from .failover import CallFailover
from .frame_stream import FrameStream
from .ice import IceAgent
from .link import command_result, decode_ack, seal_mark
from .media_command import command_frame
from .session import (
    DATA_CALL_KIND,
    CallAnswer,
    DataCallParts,
    DataCallSignaling,
    connect_data_call,
)

_LOGGER = logging.getLogger(__name__)


@dataclass(eq=False)
class DataCall:
    """An answered, ICE-connected data call and its command channel. Create it inside
    the running loop; :meth:`close` ends it."""

    signaling: DataCallSignaling
    call: Call
    channel: KcpDataChannel
    answer: CallAnswer
    relay: asyncio.Task[None]
    sealed: bool = True
    """Whether a command with a body is sealed (:func:`~..devices.rtc_routes.seals_commands`)."""
    log_name: str = ""
    _cipher: CommandCipher = field(init=False, repr=False)
    _order: AnswerOrder = field(default_factory=AnswerOrder, init=False, repr=False)
    _waiting: dict[Sent, asyncio.Future[bytes]] = field(
        default_factory=dict, init=False, repr=False
    )
    """The requests that wait for the body of their acknowledgement."""
    _reader: asyncio.Task[None] = field(init=False, repr=False)
    _closed: bool = field(default=False, init=False)
    _throttle: LogThrottle = field(default_factory=LogThrottle, init=False, repr=False)

    def __post_init__(self) -> None:
        self._cipher = CommandCipher(self.answer.call_key)
        self._reader = asyncio.get_running_loop().create_task(self._read())

    @property
    def usable(self) -> bool:
        """Whether the call still carries commands: not closed, not ended by the
        station, its data channel and reader up."""
        return not (self._closed or self.call.ended or self._reader.done())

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
        """Send one command (``flag``: its header byte 0x0e) and wait for the station's
        acknowledgement (``own_answer``: never an earlier command's late one,
        :class:`~.answers.AnswerOrder`); a positive code is success
        (:func:`~.link.command_result`), logged at INFO once per command type. Raises
        :class:`~..exceptions.CommandRejectedError` (or a subclass) for a refusal,
        :class:`~..exceptions.DeviceTimeoutError` when none comes within
        ``timeout``, :class:`~..exceptions.CommunicationError` when the call is no
        longer :attr:`usable` or ends meanwhile, and :class:`~..exceptions.ProtocolError`
        for a command to be sealed under an empty call key (nothing sent)."""
        if not self.usable:
            raise CommunicationError("the RTC data call is not up")
        frame = command_frame(frame_type, plaintext, channel, flag)
        data = self._cipher.encrypt(frame) if plaintext and self.sealed else frame
        answer: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()
        sent = self._order.add(frame_type)
        sent.waiting, sent.own = True, own_answer
        self._waiting[sent] = answer
        try:
            try:
                await self.channel.send_message(data, msg_type=DataMsgType.COMMAND)
            except EufySecurityError:
                self._order.remove(frame_type, sent)
                raise
            async with asyncio.timeout(timeout):
                body = await answer
        except TimeoutError as err:
            raise DeviceTimeoutError(
                f"no answer to command {frame_type} on the RTC data call within {timeout:g}s"
            ) from err
        finally:
            sent.waiting = False
            del self._waiting[sent]
            answer.cancel()
        code = command_result(body, seal_mark(data[HEADER_LEN:]))
        if code:
            raise _receipt_error(frame_type, code)
        if (answered := decode_ack(body)) and self._throttle.should_log(frame_type):
            _LOGGER.info(
                "%s: command %d acknowledged with %d on the RTC data call",
                self.log_name,
                frame_type,
                answered,
            )

    async def _read(self) -> None:
        loop = asyncio.get_running_loop()
        stream = FrameStream(partial(_LOGGER.debug, "RTC data-call answer dropped: %s"))
        try:
            while True:
                message = await self.channel.recv_message()
                if message.msg_type != DataMsgType.COMMAND:
                    continue
                for frame in stream.feed(message.payload, loop.time()):
                    if frame.type != HEARTBEAT_TYPE:
                        self._answer(frame)
        except CommunicationError:
            pass
        finally:
            self._fail_waiting("the RTC data call ended")

    def _answer(self, frame: Frame) -> None:
        if decode_ack(frame.payload) is None:  # read in clear, whatever the header says
            _LOGGER.debug(
                "RTC data-call answer dropped: a %d-byte answer to command %d",
                len(frame.payload),
                frame.type,
            )
            return
        sent = self._order.take(frame.type)
        if sent is not None and not (waiter := self._waiting[sent]).done():
            waiter.set_result(frame.payload)
            return
        _LOGGER.debug("RTC data-call answer to command %d without a request", frame.type)

    def _fail_waiting(self, reason: str) -> None:
        for waiter in self._waiting.values():
            if not waiter.done():
                waiter.set_exception(CommunicationError(reason))

    async def close(self) -> None:
        """Hang the call up and close its data channel and connection (idempotent)."""
        if self._closed:
            return
        self._closed = True
        try:
            await cancel_and_reap(
                [self._reader, self.relay], _LOGGER, f"{self.log_name}: an RTC data call task"
            )
        finally:
            self._fail_waiting("the RTC data call closed")
            with contextlib.suppress(SignalingError, OSError):
                self.signaling.hangup(self.call)
            await self.channel.close()  # closes the ICE connection too


async def open_data_call(
    signaling: DataCallSignaling,
    failover: CallFailover,
    *,
    ice: IceAgent,
    content_key: str,
    content_iv: str,
    kcp_type: int,
    sealed: bool = True,
    rng: random.Random | None = None,
    answer_timeout: float | None = None,
    ice_timeout: float | None = None,
    log_name: str = "",
) -> DataCall:
    """Place the station's data call through ``failover`` and connect it
    (:func:`~.session.connect_data_call`).

    ``content_key``/``content_iv`` are the client's own call secrets (16 and 12
    characters), ``kcp_type`` the station's data-channel kind
    (:func:`~.config.data_channel_kcp_type`), ``sealed`` whether the station seals
    commands (:func:`~..devices.rtc_routes.seals_commands`). Raises what
    :func:`~.session.connect_data_call` raises (``answer_timeout`` and ``ice_timeout``
    are its bounds); on that or any error building the call it is hung up, its candidate
    relay ended and its data channel and ``ice`` closed.
    """
    parts = DataCallParts()
    relays: list[asyncio.Task[None]] = []
    try:
        call, answer, channel = await connect_data_call(
            parts,
            signaling,
            failover,
            kcp_type=kcp_type,
            content_key=content_key,
            content_iv=content_iv,
            ice_factory=lambda: ice,
            relay=lambda exchange: relays.append(asyncio.get_running_loop().create_task(exchange)),
            rng=rng,
            answer_timeout=answer_timeout,
            ice_timeout=ice_timeout,
            log_name=log_name,
        )
        return DataCall(
            signaling, call, channel, answer, relays[0], sealed=sealed, log_name=log_name
        )
    except BaseException:  # the connect or the build: nothing of the call stays up
        try:
            await cancel_and_reap(relays, _LOGGER, f"{log_name}: an RTC data call task")
        finally:
            if parts.call is not None:  # the failover hung up every earlier CALL
                with contextlib.suppress(SignalingError, OSError):
                    signaling.hangup(parts.call)
            if parts.channel is not None:
                await parts.channel.close()  # closes the ICE connection too
            else:
                await ice.close()
        raise


__all__ = ["DATA_CALL_KIND", "DataCall", "open_data_call"]
