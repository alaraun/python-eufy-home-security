"""Commands on a live call: the RTCP command route of a camera streamed over WebRTC.

A live view's open and stop ride the live call itself, not a data channel: each command is
an XZYH frame (subheader ``01 00 <channel> 00 00 00``) sealed under the call's media key
(:class:`~.command.CommandCipher` of :attr:`~.session.CallAnswer.call_key`; a command
without a body goes clear), sent as one DATA frame of the command channel
(:class:`~.rtcp_channel.RtcpChannel`) inside an RTCP APP packet ``ANKE``/30 with the client's
audio SSRC, raw over the call's ICE. The device acknowledges the DATA frame and answers with
a DATA frame of its own: an XZYH frame of the command's type whose body starts with the
``int32le`` result (an empty body: 0), read in clear whatever its header says, as the eufy
app reads it. Only that answer completes a command, the command channel's acknowledgement
does not; a live open (:meth:`MediaCommands.open`) also succeeds on the call's first picture
and is sent again while neither came. Declared (eufy app); a HomeBase 3 acknowledges the
client's DATA and answers a live open as DATA (verified), and users report opens that
succeed. See ``docs/protocol/rtc-signaling.md`` § Live view.
"""

from __future__ import annotations

import asyncio
import logging
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Final

from ..exceptions import CommunicationError, DeviceTimeoutError, ProtocolError
from ..p2p.session.core import _receipt_error
from ..p2p.xzyh import HEADER_LEN, decode_frame, encode_frame
from ._tasks import cancel_and_wait
from .answers import LATE_ANSWER, pass_time_on
from .command import CommandCipher
from .ice import IceAgent
from .link import decode_ack
from .media import RtcpApp
from .rtcp_channel import (
    CLIENT_APP_NAME,
    CLIENT_APP_SUBTYPE,
    HEARTBEAT_INTERVAL,
    STATION_APP_NAME,
    STATION_APP_SUBTYPE,
    RtcpChannel,
)

_LOGGER = logging.getLogger(__name__)

#: Subheader byte 0 of a command before sealing (sealing sets the version and flag).
_SUBHEADER_VERSION: Final = 1

ANSWER_WINDOW: Final = 10.0
"""How long the answer to one send of a command is looked for (the eufy app: once a second,
ten times)."""
RESEND_PAUSE: Final = 1.0
"""The wait after an unanswered live open's window before it is sent again (the eufy app's)."""
OPEN_TIMEOUT: Final = 20.0
"""How long a live open on the live call may take, its second send included. The eufy app
sends one again only within 20 s of the request; it counts them from before the call
connects, the library from the first send."""


def command_frame(frame_type: int, plaintext: bytes, channel: int, flag: int = 0) -> bytes:
    """The XZYH frame of a command on a WebRTC call, before sealing: subheader
    ``01 00 <channel> 00 <flag> 00``."""
    subheader = bytes([_SUBHEADER_VERSION, 0, channel & 0xFF, 0, flag & 0xFF, 0])
    return encode_frame(frame_type, plaintext, subheader)


@dataclass(eq=False, slots=True)
class _Sent:
    """One send of a command: the future its answer settles, and until when (the loop's
    clock) an answer is still taken for this send once that future is done."""

    answer: asyncio.Future[int]
    until: float


class MediaCommands:
    """The command route of one live call over its ICE connection ``ice``.

    ``content_key`` is the call's key (:attr:`~.session.CallAnswer.call_key`), ``ssrc``
    the client's audio SSRC from its offer, ``sealed`` whether a command with a body is sealed
    (:func:`~..devices.rtc_routes.seals_commands`). :meth:`feed` takes every RTCP packet the
    call receives (:class:`~.live_stream.RtcLiveStream`'s ``on_rtcp``). Create it inside the
    running loop; :meth:`close` stops its tasks.
    """

    def __init__(
        self,
        ice: IceAgent,
        *,
        content_key: str,
        ssrc: int,
        heartbeat_interval: float = HEARTBEAT_INTERVAL,
        sealed: bool = True,
    ) -> None:
        self._ice = ice
        self._cipher = CommandCipher(content_key)
        self._sealed = sealed
        self._ssrc = ssrc
        self._channel = RtcpChannel(self._send_frame, heartbeat_interval=heartbeat_interval)
        self._waiting: dict[int, deque[_Sent]] = {}
        """The unanswered sends of each command type, oldest first."""
        self._reader = asyncio.get_running_loop().create_task(self._read())
        self._channel.start()

    async def _send_frame(self, frame: bytes) -> None:
        await self._ice.send(
            RtcpApp(CLIENT_APP_SUBTYPE, self._ssrc, CLIENT_APP_NAME, frame).encode()
        )

    def feed(self, packet: bytes) -> None:
        """Hand one inbound RTCP packet to the command channel; packets other than a
        station's (``AZWC``/0) are ignored."""
        try:
            app = RtcpApp.parse(packet)
        except ProtocolError:
            return
        if app.name == STATION_APP_NAME and app.subtype == STATION_APP_SUBTYPE:
            self._channel.feed(app.data)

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
        """Send one command (``flag``: its header byte 0x0e) and wait for the device's
        answer to it (``own_answer``: its late answer is told from a later command's for
        :data:`~.answers.LATE_ANSWER`, not only :data:`ANSWER_WINDOW`). Raises
        :class:`~..exceptions.CommandRejectedError` (or a subclass) for a non-zero
        result, :class:`~..exceptions.DeviceTimeoutError` when no answer comes within
        ``timeout``, :class:`~..exceptions.CommunicationError` when the channel is
        closed or the connection fails, and :class:`~..exceptions.ProtocolError` for a
        command to be sealed under an empty call key (nothing sent)."""
        answer: asyncio.Future[int] = asyncio.get_running_loop().create_future()
        try:
            frame = command_frame(frame_type, plaintext, channel, flag)
            await self._send(
                frame_type, frame, answer, window=LATE_ANSWER if own_answer else ANSWER_WINDOW
            )
            async with asyncio.timeout(timeout):
                code = await answer
        except TimeoutError as err:
            raise DeviceTimeoutError(
                f"no answer to command {frame_type} on the live call within {timeout:g}s"
            ) from err
        finally:
            answer.cancel()
        if code != 0:
            raise _receipt_error(frame_type, code)

    async def open(
        self,
        frame_type: int,
        plaintext: bytes,
        *,
        channel: int,
        shown: Callable[[], Awaitable[None]],
        flag: Callable[[], int] = lambda: 0,
        timeout: float = OPEN_TIMEOUT,
    ) -> None:
        """Send a live open and return once it succeeded: the device answered 0, or
        ``shown()`` returned, the wait for the call's first picture (its answer, a refusal
        too, then no longer counts). With neither, the open is sent again
        :data:`ANSWER_WINDOW` + :data:`RESEND_PAUSE` after the last send, unless
        ``timeout`` passed by then; an answer to any send counts. ``flag()`` is each send's
        header byte 0x0e. Raises what :meth:`request` raises, and what ``shown()`` raises
        (the connection ended)."""
        loop = asyncio.get_running_loop()
        ends = loop.time() + timeout
        answer: asyncio.Future[int] = loop.create_future()
        picture = asyncio.ensure_future(shown())
        either: set[asyncio.Future[Any]] = {answer, picture}
        try:
            while not answer.done() and not picture.done():
                frame = command_frame(frame_type, plaintext, channel, flag())
                again = loop.time() + ANSWER_WINDOW + RESEND_PAUSE
                await self._send(frame_type, frame, answer, window=ANSWER_WINDOW)
                done, _ = await asyncio.wait(
                    either,
                    timeout=min(again, ends) - loop.time(),
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not done and again >= ends:
                    raise DeviceTimeoutError(
                        f"no answer to command {frame_type} and no picture on the live call "
                        f"within {timeout:g}s"
                    )
            if picture.done() and (picture.exception() is None or not answer.done()):
                picture.result()
                return
            code = answer.result()
        finally:
            answer.cancel()
            if not picture.cancel() and not picture.cancelled():
                picture.exception()  # read: the answer or this call's own error counts
        if code != 0:
            raise _receipt_error(frame_type, code)

    async def _send(
        self, frame_type: int, frame: bytes, answer: asyncio.Future[int], *, window: float
    ) -> None:
        """Send the command ``frame`` of ``frame_type``, sealed as the call seals it;
        ``answer`` gets the code of the device's answer to it. An answer within ``window``
        seconds is taken as this send's although nobody waits for it."""
        plain = len(frame) == HEADER_LEN or not self._sealed
        data = frame if plain else self._cipher.encrypt(frame)
        queue = self._waiting.setdefault(frame_type, deque())
        sent = _Sent(answer, asyncio.get_running_loop().time() + window)
        queue.append(sent)
        try:
            await self._channel.send_data(data)
        except BaseException:
            queue.remove(sent)
            raise

    async def _read(self) -> None:
        while True:
            body = await self._channel.recv_data()
            try:
                self._answer(body)
            except ProtocolError as err:
                _LOGGER.debug("RTC live-call answer dropped: %s", err)

    def _answer(self, body: bytes) -> None:
        frame = decode_frame(body)
        code = decode_ack(frame.payload)  # clear, whatever the header says
        if code is None:
            raise ProtocolError(f"a {len(frame.payload)}-byte answer to command {frame.type}")
        queue = self._waiting.get(frame.type)
        now = asyncio.get_running_loop().time()
        while queue:
            sent = queue.popleft()
            if not sent.answer.done():
                sent.answer.set_result(code)
                return
            if now < sent.until:  # answers name no send: the oldest one's, not a later command's
                pass_time_on(sent.until, queue)
                break
        _LOGGER.debug("RTC live-call answer %d to command %d without a request", code, frame.type)

    async def close(self) -> None:
        """Stop the reader and the command channel; waiting requests fail."""
        try:
            await cancel_and_wait(self._reader)
        finally:
            await self._channel.close()
            for queue in self._waiting.values():
                for sent in queue:
                    if not sent.answer.done():
                        sent.answer.set_exception(
                            CommunicationError("the live call's commands closed")
                        )


__all__ = ["OPEN_TIMEOUT", "MediaCommands", "command_frame"]
