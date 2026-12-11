"""Commands on a live call: the RTCP command route of a camera streamed over WebRTC.

A live view's open and stop ride the live call itself, not a data channel: each command is
an XZYH frame (subheader ``01 00 <channel> 00 00 00``) sealed under the call's media key
(:class:`~.command.CommandCipher` of the answer's :attr:`~.session.CallAnswer.call_key`; a
command without a body goes clear), sent as one DATA frame of the command channel
(:class:`~.rtcp_channel.RtcpChannel`) inside an RTCP APP packet ``AZWC``/0 with the client's
audio SSRC, raw over the call's ICE. The device acknowledges the DATA frame and answers with
a DATA frame of its own: an XZYH frame of the command's type whose body starts with the
``int32le`` result (an empty body: 0), read in clear whatever its header says, as the eufy
app reads it. Only that answer completes a command; the command channel's acknowledgement
does not. Declared (eufy app); a HomeBase 3 acknowledges the client's DATA and answers a
live open as DATA (verified), a live open that succeeds has not been seen. See
``docs/protocol/rtc-signaling.md`` § Live view.
"""

from __future__ import annotations

import asyncio
import logging
from collections import deque
from typing import Final

from ..exceptions import CommunicationError, DeviceTimeoutError, ProtocolError
from ..p2p.session.core import _receipt_error
from ..p2p.xzyh import decode_frame, encode_frame
from ._tasks import cancel_and_wait
from .command import CommandCipher
from .ice import IceAgent
from .link import decode_ack
from .media import RtcpApp
from .rtcp_channel import APP_NAME, APP_SUBTYPE, HEARTBEAT_INTERVAL, RtcpChannel

_LOGGER = logging.getLogger(__name__)

#: Subheader byte 0 of a command before sealing (sealing sets the version and flag).
_SUBHEADER_VERSION: Final = 1


def command_frame(frame_type: int, plaintext: bytes, channel: int, flag: int = 0) -> bytes:
    """The XZYH frame of a command on a WebRTC call, before sealing: subheader
    ``01 00 <channel> 00 <flag> 00``."""
    subheader = bytes([_SUBHEADER_VERSION, 0, channel & 0xFF, 0, flag & 0xFF, 0])
    return encode_frame(frame_type, plaintext, subheader)


class MediaCommands:
    """The command route of one live call over its ICE connection ``ice``.

    ``content_key`` is the answer's call key (:attr:`~.session.CallAnswer.call_key`), ``ssrc``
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
        self._waiting: dict[int, deque[asyncio.Future[int]]] = {}
        self._reader = asyncio.get_running_loop().create_task(self._read())
        self._channel.start()

    async def _send_frame(self, frame: bytes) -> None:
        await self._ice.send(RtcpApp(APP_SUBTYPE, self._ssrc, APP_NAME, frame).encode())

    def feed(self, packet: bytes) -> None:
        """Hand one inbound RTCP packet to the command channel; packets other than
        ``AZWC``/0 are ignored."""
        try:
            app = RtcpApp.parse(packet)
        except ProtocolError:
            return
        if app.name == APP_NAME and app.subtype == APP_SUBTYPE:
            self._channel.feed(app.data)

    async def request(
        self, frame_type: int, plaintext: bytes, *, channel: int, timeout: float, flag: int = 0
    ) -> None:
        """Send one command (``flag``: its header byte 0x0e) and wait for the device's
        answer to it. Raises
        :class:`~..exceptions.CommandRejectedError` (or a subclass) for a non-zero
        result, :class:`~..exceptions.DeviceTimeoutError` when no answer comes within
        ``timeout``, :class:`~..exceptions.CommunicationError` when the channel is
        closed or the connection fails, and :class:`~..exceptions.ProtocolError` for a
        command to be sealed under an empty call key (nothing sent)."""
        frame = command_frame(frame_type, plaintext, channel, flag)
        data = self._cipher.encrypt(frame) if plaintext and self._sealed else frame
        answer: asyncio.Future[int] = asyncio.get_running_loop().create_future()
        queue = self._waiting.setdefault(frame_type, deque())
        queue.append(answer)
        try:
            await self._channel.send_data(data)
            async with asyncio.timeout(timeout):
                code = await answer
        except TimeoutError as err:
            raise DeviceTimeoutError(
                f"no answer to command {frame_type} on the live call within {timeout:g}s"
            ) from err
        finally:
            if answer in queue:
                queue.remove(answer)
            answer.cancel()
        if code != 0:
            raise _receipt_error(frame_type, code)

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
        while queue:
            waiter = queue.popleft()
            if not waiter.done():
                waiter.set_result(code)
                return
        _LOGGER.debug("RTC live-call answer to command %d without a request", frame.type)

    async def close(self) -> None:
        """Stop the reader and the command channel; waiting requests fail."""
        try:
            await cancel_and_wait(self._reader)
        finally:
            await self._channel.close()
            for queue in self._waiting.values():
                for waiter in queue:
                    if not waiter.done():
                        waiter.set_exception(CommunicationError("the live call's commands closed"))


__all__ = ["MediaCommands", "command_frame"]
