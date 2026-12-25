"""A live call: the kind-6 CALL that carries a camera's live media.

:func:`open_media_call` places the private media CALL on a logged-in signaling client
(channel = the camera's channel), reads the device's answer (the ICE credentials of its
``sdp_info``), runs ICE as the controlled side with the candidates
exchanged as INFO ``{"candidate": ...}`` (the client's relay candidate only when no direct
path answers, :mod:`.ice`), and returns a :class:`MediaCall` whose
:meth:`MediaCall.stream` is the live view (:class:`~.live_stream.RtcLiveStream`): plain RTP,
the in-frame layer under the call's key and IV, the client's own unless the answer replaces
them (:attr:`~.session.CallAnswer.call_key`, :attr:`~.session.CallAnswer.call_iv`; a device
INFO changes neither) when the station encrypts, each frame's trailer checked and taken off
because the client's own ``sdp_info`` asks for it (:attr:`~.sdp.SdpInfo.frame_trailer`; the
answer's flag is not read). Closing the stream runs the caller's stop and
hangs the call up. A failure before the call is up hangs it up and closes the connection.
Declared (eufy app); users report a picture behind a HomeBase 3
(``docs/reference/hardware-verification.md``).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final, Protocol

from ..exceptions import (
    DeviceTimeoutError,
    EufySecurityError,
    ProtocolError,
    SignalingError,
)
from ._tasks import cancel_and_wait
from .client import ANSWER_TIMEOUT, Call
from .codec import CallKind
from .failover import CallFailover, FailoverSignaling
from .frame_crypto import MediaCipher
from .ice import IceAgent, hold_relay
from .live_media import RtcMediaReceiver
from .live_stream import FIRST_FRAME_TIMEOUT, IDLE_TIMEOUT, RtcLiveStream
from .media import TurnServer
from .sdp import SdpInfo
from .session import ICE_TIMEOUT, MAX_DEVICE_CANDIDATES, CallAnswer, log_answer, note_info_fields
from .signaling import CallEventKind

_LOGGER = logging.getLogger(__name__)

MEDIA_CANDIDATE: Final = "candidate"
"""The INFO key of a candidate on a media call (both directions)."""


class MediaSignaling(FailoverSignaling, Protocol):
    """What a live call needs of the signaling client (:class:`~.client.SignalingClient`)."""

    def send_info(self, call: Call, payload: Mapping[str, Any]) -> None: ...


@dataclass(eq=False)
class MediaCall:
    """An answered, ICE-connected live call."""

    signaling: MediaSignaling
    call: Call
    ice: IceAgent
    answer: CallAnswer
    cipher: MediaCipher | None
    relay: asyncio.Task[None]
    offer: SdpInfo
    """The client's own ``sdp_info`` of the CALL (its audio SSRC sends the commands, its
    ``frame_trailer`` says whether the frames end with a trailer)."""
    channel: int
    """The channel of the camera the call serves."""
    log_name: str = "RTC"
    """Leads the call's log lines (the station's redacted serial)."""
    _closed: bool = field(default=False, init=False)

    def stream(
        self,
        *,
        trailer_channel: int,
        stop: Callable[[], Awaitable[None]] | None = None,
        on_rtcp: Callable[[bytes], None] | None = None,
        first_frame_timeout: float = FIRST_FRAME_TIMEOUT,
        idle_timeout: float = IDLE_TIMEOUT,
    ) -> RtcLiveStream:
        """The live view on this call; closing it runs ``stop`` (the live stop command),
        then :meth:`close`. ``trailer_channel`` is the channel the trailers of the live
        open's frames name."""

        async def stop_and_hang_up() -> None:
            try:
                if stop is not None:
                    await stop()
            finally:
                await self.close()

        receiver = RtcMediaReceiver(
            self.cipher, trailer_channel=trailer_channel if self.offer.frame_trailer else None
        )
        return RtcLiveStream(
            self.ice,
            receiver,
            stop=stop_and_hang_up,
            on_rtcp=on_rtcp,
            first_frame_timeout=first_frame_timeout,
            idle_timeout=idle_timeout,
            log_name=self.log_name,
            channel=self.channel,
        )

    async def close(self) -> None:
        """Hang the call up and close its connection (idempotent)."""
        if self._closed:
            return
        self._closed = True
        try:
            await cancel_and_wait(self.relay)
        finally:
            with contextlib.suppress(SignalingError, OSError):
                self.signaling.hangup(self.call)
            await self.ice.close()


def media_cipher(answer: CallAnswer, *, encrypted: bool) -> MediaCipher | None:
    """The in-frame cipher of the call's key and IV, None for a clear call.
    Raises :class:`~..exceptions.ProtocolError` for a key shorter than 16 bytes or an IV
    shorter than 8 (:meth:`~.frame_crypto.MediaCipher.from_text`)."""
    if not encrypted:
        return None
    try:
        return MediaCipher.from_text(answer.call_key, answer.call_iv)
    except ValueError as err:
        raise ProtocolError(f"the call's media key does not fit: {err}") from err


async def _relay(signaling: MediaSignaling, call: Call, ice: IceAgent, log_name: str) -> None:
    """Feed the device's candidates to ICE (an INFO's answer fields are only noted:
    :func:`~.session.note_info_fields`); the station's hang-up or error code closes the
    connection. A call that ends locally leaves it as it is: the media needs no signaling."""
    seen = 0
    fields: set[str] = set()
    while (event := await call.next_event()) is not None:
        if event.kind in (CallEventKind.HANGUP, CallEventKind.REFUSED):
            await ice.close()
            return
        if event.kind is not CallEventKind.INFO or event.header.is_response:
            continue  # a response repeats the client's own INFO
        note_info_fields(fields, event.payload, log_name=log_name, call="live call")
        line = event.payload.get(MEDIA_CANDIDATE)
        if not isinstance(line, str) or not line or seen >= MAX_DEVICE_CANDIDATES:
            continue
        seen += 1
        try:
            ice.add_remote_candidate(line)
        except ProtocolError as err:
            _LOGGER.debug("RTC media candidate ignored: %s", err)


async def open_media_call(
    signaling: MediaSignaling,
    failover: CallFailover,
    *,
    channel: int,
    ice: IceAgent,
    content_key: str,
    content_iv: str,
    encrypted: bool,
    rng: random.Random | None = None,
    answer_timeout: float = ANSWER_TIMEOUT,
    ice_timeout: float = ICE_TIMEOUT,
) -> MediaCall:
    """Place the live call for the camera on ``channel`` through ``failover`` (the
    station's signaling servers, :meth:`~.failover.CallFailover.call`) and connect it.

    ``content_key``/``content_iv`` are the client's own call secrets (16 and 12 characters),
    the call's key and IV unless the answer replaces them; ``encrypted`` says whether the
    station seals the frames. Raises the answer's errors
    (:class:`~..exceptions.CallRefusedError`, :class:`~..exceptions.DeviceTimeoutError`),
    :class:`~..exceptions.ProtocolError` for an answer that does not decode or for a key or IV
    the in-frame cipher cannot take (before ICE gathers, :func:`media_cipher`), and
    :class:`~..exceptions.DeviceTimeoutError` when ICE does not connect within ``ice_timeout``;
    the call is then hung up and ``ice`` closed, as after an :class:`OSError` or a cancel.
    ``answer_timeout`` bounds the CALL step from the first CALL to the device's answer.
    """
    info = SdpInfo.generate(
        content_key=content_key, content_iv=content_iv, data_channel=False, rng=rng
    )
    deadline = asyncio.get_running_loop().time() + answer_timeout
    placed: list[Call] = []
    relay: asyncio.Task[None] | None = None
    try:
        call = await failover.call(
            signaling,
            CallKind.PRIV_MEDIA,
            channel=channel,
            sdp_info=info,
            deadline=deadline,
            on_call=placed.append,
        )
        answer = CallAnswer.parse(await failover.answer(call, deadline), offer=info)
        log_answer(answer, log_name=failover.log_name, call="live call")
        cipher = media_cipher(answer, encrypted=encrypted)  # before ICE: the call's key

        def send(lines: list[str]) -> None:
            for line in lines:
                signaling.send_info(call, {MEDIA_CANDIDATE: line})

        hold_relay(ice, send)
        lines = await ice.gather(
            local_ufrag=info.ice_ufrag, local_pwd=info.ice_pwd, turn=TurnServer.from_json(call.turn)
        )
        relay = asyncio.get_running_loop().create_task(
            _relay(signaling, call, ice, failover.log_name)
        )
        send(lines)
        try:
            async with asyncio.timeout(ice_timeout):
                await ice.connect(
                    remote_ufrag=answer.sdp_info.ice_ufrag, remote_pwd=answer.sdp_info.ice_pwd
                )
        except TimeoutError as err:
            raise DeviceTimeoutError("the RTC media call's ICE did not connect in time") from err
    except (EufySecurityError, OSError, asyncio.CancelledError):
        try:
            if relay is not None:
                await cancel_and_wait(relay)
        finally:
            for abandoned in placed:  # hung up once: the failover hung up all but the last
                with contextlib.suppress(SignalingError, OSError):
                    signaling.hangup(abandoned)
            await ice.close()
        raise
    return MediaCall(signaling, call, ice, answer, cipher, relay, info, channel, failover.log_name)


__all__ = ["MediaCall", "MediaSignaling", "media_cipher", "open_media_call"]
