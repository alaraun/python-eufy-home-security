"""The live view of a camera the eufy app streams over WebRTC behind a P2P station.

:class:`RtcLiveOpener` holds one station's signaling identity (its device-list entry,
:class:`~.config.RtcConfig`): the first open logs in a :class:`~.client.SignalingClient`
(quick login when the record is still good, else DISCOVER first), later opens share it,
and it closes with the last stream. A live CALL refused with 480 ends the other streams
on that client (their calls are hung up, no live stop) and keeps the client for
:data:`RELOGIN_IDLE`, and the next open logs it in again before its CALL
(:meth:`~.failover.CallFailover.relogin`, with at most one reset), as the eufy app does.
Each open places the camera's live call (:func:`~.media_call.open_media_call`) over the
station's signaling servers with their failover (:class:`~.failover.CallFailover`, kept
for the opener's life), sends the device's own live open on the call's command route
(:class:`~.media_command.MediaCommands`) and returns the stream once the device answered
it with success; closing the stream sends the device's live stop the same way, then
hangs the call up. The open names the station's next message id, 1 to 255, then 1 again
(per station, as the eufy app counts it). Declared (eufy app); not run against a device
yet.
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Final, cast

from .._logging import redact_serial
from ..devices.live_open import NVR_OPENS, LiveOpen, LiveStop
from ..devices.live_view import LiveView, rtc_player_input
from ..devices.recipes import (
    LIVE_OPEN_TIMEOUT,
    close_live_stream,
    close_live_stream_station,
    open_live_stream_nvr,
)
from ..exceptions import CallRefusedError, CommunicationError, UnsupportedError
from ..p2p.messages import device_msg
from ..p2p.session import CommandIdentity
from ..p2p.xzyh import FrameType
from .client import SignalingClient
from .codec import ResponseCode
from .config import QuickLogin, RtcConfig
from .crypto import RtcSignalingCrypto
from .failover import RELOGIN_INTERVAL, CallFailover
from .ice import IceAgent, IceTransport, require_aioice
from .live_stream import FIRST_FRAME_TIMEOUT, RtcLiveStream
from .media_call import MediaCall, open_media_call
from .media_command import MediaCommands
from .sdp import CONTENT_IV_LEN, CONTENT_KEY_LEN

_LOGGER = logging.getLogger(__name__)

STOP_TIMEOUT: Final = 5.0
"""How long closing a stream waits for the device's answer to the live stop (library
bound; the call is hung up either way)."""
MAX_MSG_ID: Final = 255
"""The largest message id of a live open; the next one is 1."""
RELOGIN_HANGUP: Final = "RTC live call hung up: the station refused a call on its login with 480"
"""The error a stream ends with when a CALL on its client was refused with 480."""
RELOGIN_IDLE: Final = RELOGIN_INTERVAL
"""How long a client marked by a 480 stays open with no stream on it, for an open to log
it in again, before it closes (library bound; no shorter than the re-login interval, so a
sign-in after the close keeps the re-login pace)."""
ENCRYPTING_STATIONS: Final = frozenset({"T8030", "T8025", "T8223", "T8224"})
"""Station product codes whose live calls carry the in-frame encryption whatever the
firmware, as the eufy app's player decides it (declared, eufy app)."""


@dataclass(frozen=True, slots=True)
class LiveCommand:
    """One command of a live view: its XZYH frame type and plaintext body."""

    frame_type: int
    body: bytes


def rtc_open_command(
    mode: LiveOpen, channel: int, account_id: str, view: LiveView, msg_id: int
) -> LiveCommand:
    """The live open ``mode`` (a multi-camera open, the form the handlers send on a live
    call) for the camera on ``channel``: the handler's command object built from the
    WebRTC player's input (:func:`~..devices.live_view.rtc_player_input`), as a 1350
    frame. Raises :class:`~..exceptions.UnsupportedError` for another open."""
    if mode not in NVR_OPENS:
        raise UnsupportedError(f"the {mode.value} live open is not sent on a live call")
    recipe = open_live_stream_nvr(
        channel=channel,
        player=rtc_player_input(account_id=account_id, view=view, msg_id=msg_id),
        camera_type_from_lens=mode is LiveOpen.NVR_LENS,
    )
    body = json.dumps(dict(recipe.params or {}), separators=(",", ":")).encode()
    return LiveCommand(FrameType.CMD_TRANSFER, body)


def rtc_stop_command(stop: LiveStop, channel: int, account_id: str) -> LiveCommand:
    """The live stop ``stop`` for the camera on ``channel``, as the handler builds it: a
    bare 1004 naming the channel, or a 1350 command object of cmd 1004 naming it."""
    if stop is LiveStop.BARE:
        recipe = close_live_stream()
        return LiveCommand(recipe.cmd, recipe.plaintext(channel))
    recipe = close_live_stream_station(channel)
    body = device_msg(
        account_id, cast(int, recipe.sub_cmd), dict(recipe.params or {}), channel=channel
    )
    return LiveCommand(recipe.cmd, body)


async def start_live(
    call: MediaCall,
    *,
    channel: int,
    open_command: LiveCommand,
    stop_command: LiveCommand,
    open_timeout: float = LIVE_OPEN_TIMEOUT,
    stop_timeout: float = STOP_TIMEOUT,
    first_frame_timeout: float = FIRST_FRAME_TIMEOUT,
    heartbeat_interval: float | None = None,
    on_closed: Callable[[], None] | None = None,
    skip_stop: Callable[[], bool] | None = None,
) -> RtcLiveStream:
    """Open the live view on an answered, connected ``call``: send ``open_command`` on
    the call's command route and return the stream once the device answered it with
    success. Closing the stream sends ``stop_command`` (waiting at most
    ``stop_timeout`` for its answer) unless ``skip_stop`` says so at the close, then hangs
    the call up and runs ``on_closed``.
    Raises what :meth:`~.media_command.MediaCommands.request` raises for the open, and
    :class:`~..exceptions.ProtocolError` for a media key the command route cannot take;
    the call is then hung up (no stop is sent) and ``on_closed`` runs.
    """
    options: dict[str, Any] = {}
    if heartbeat_interval is not None:
        options["heartbeat_interval"] = heartbeat_interval
    try:
        commands = MediaCommands(
            call.ice,
            content_key=call.answer.sdp_info.content_key,
            ssrc=call.offer.audio_ssrc,
            **options,
        )
    except BaseException:
        try:
            await call.close()
        finally:
            if on_closed is not None:
                on_closed()
        raise
    opened = False

    async def stop() -> None:
        try:
            if opened and not (skip_stop is not None and skip_stop()):
                await commands.request(
                    stop_command.frame_type,
                    stop_command.body,
                    channel=channel,
                    timeout=stop_timeout,
                )
        finally:
            await commands.close()
            if on_closed is not None:
                on_closed()

    stream = call.stream(stop=stop, on_rtcp=commands.feed, first_frame_timeout=first_frame_timeout)
    try:
        await commands.request(
            open_command.frame_type, open_command.body, channel=channel, timeout=open_timeout
        )
    except BaseException:
        await stream.aclose()
        raise
    opened = True
    return stream


class RtcLiveOpener:
    """Live calls to the cameras behind one station, over the station's WebRTC identity.

    ``identity`` loads who the station's commands name (its owner's account id goes into
    the open and stop). ``ice_factory``, ``signaling_port``, ``tcp_ports``, ``crypto``,
    ``rng`` and ``heartbeat_interval`` exist for tests. ``on_login`` receives every
    login record.

    :meth:`close` (run by the station's close) cancels the opens under way, ends the open
    streams without the live stop (their calls are hung up) and closes the signaling
    client; those opens and every later one raise :class:`~..exceptions.CommunicationError`.

    A live CALL refused with 480 raises :class:`~..exceptions.CallRefusedError` to its
    open and ends every other open stream on the same client with
    :class:`~..exceptions.CommunicationError` (:data:`RELOGIN_HANGUP`; no live stop). The
    client stays open; the next open ends the streams opened on it since, then logs it
    in again before its CALL: at once, or with one reset at most
    :data:`~.failover.RELOGIN_WAIT` later, whose failure that open raises (the client is
    dropped, the open after it signs in). With no stream on it and no open for
    :data:`RELOGIN_IDLE`, the client closes.
    """

    def __init__(
        self,
        config: RtcConfig,
        identity: Callable[[], Awaitable[CommandIdentity]],
        *,
        ice_factory: Callable[[], IceAgent] | None = None,
        signaling_port: int | None = None,
        tcp_ports: tuple[int, ...] | None = None,
        crypto: RtcSignalingCrypto | None = None,
        rng: random.Random | None = None,
        heartbeat_interval: float | None = None,
        on_login: Callable[[QuickLogin], None] | None = None,
    ) -> None:
        self._config = config
        self._identity = identity
        self._ice_factory = ice_factory
        self._port = signaling_port
        self._tcp_ports = tcp_ports
        self._rng = rng or random.SystemRandom()
        self._crypto = crypto or RtcSignalingCrypto(self._rng)
        self._heartbeat = heartbeat_interval
        self._on_login = on_login
        self._quick_login = config.quick_login
        self._lock = asyncio.Lock()
        self._client: SignalingClient | None = None
        self._lost = False
        self._relogin = False
        """A CALL on the client was refused with 480: log it in again before the next."""
        self._users = 0
        self._idle: asyncio.TimerHandle | None = None
        """Closes a client marked by a 480 that no stream uses (:data:`RELOGIN_IDLE`)."""
        self._msg_id = 0
        self._log_name = redact_serial(config.station_sn)
        self._failover = CallFailover(config.signaling_host, log_name=self._log_name)
        self._streams: dict[RtcLiveStream, SignalingClient] = {}
        self._closing: set[asyncio.Task[None]] = set()
        self._opening: set[asyncio.Task[RtcLiveStream]] = set()
        self._closed = False

    async def account_id(self) -> str:
        """The station owner's account id the open and stop name (asked on every call;
        raises what the identity provider raises)."""
        return (await self._identity()).account_id

    def next_msg_id(self) -> int:
        """The next message id of a live open (1 to :data:`MAX_MSG_ID`, then 1)."""
        self._msg_id = self._msg_id + 1 if self._msg_id < MAX_MSG_ID else 1
        return self._msg_id

    async def open(
        self,
        *,
        channel: int,
        open_command: Callable[[int], LiveCommand],
        stop_command: LiveCommand,
        encrypted: bool,
        first_frame_timeout: float = FIRST_FRAME_TIMEOUT,
    ) -> RtcLiveStream:
        """Open the live view of the camera on ``channel``; ``open_command`` builds the
        open for a message id (:meth:`next_msg_id`), ``encrypted`` says whether the
        station seals the frames. Raises what the login or the re-login after a 480
        (:class:`~..exceptions.SignalingError`, :class:`~..exceptions.DeviceTimeoutError`,
        :class:`~..exceptions.ProtocolError`, :class:`OSError` for a socket),
        :func:`~.media_call.open_media_call` and :func:`start_live` raise;
        :class:`~..exceptions.MissingDependencyError` without the ``rtc`` extra;
        :class:`~..exceptions.CommunicationError` once :meth:`close` ran.
        """
        if self._ice_factory is None:
            require_aioice()
        if self._closed:
            raise CommunicationError("the RTC live opener is closed")
        task = asyncio.get_running_loop().create_task(
            self._open(channel, open_command, stop_command, encrypted, first_frame_timeout)
        )
        self._opening.add(task)
        task.add_done_callback(self._opening.discard)
        try:
            await asyncio.wait({task})
        except asyncio.CancelledError:
            task.cancel()
            await asyncio.wait({task})
            if not task.cancelled() and task.exception() is None:
                await task.result().aclose()
            raise
        if task.cancelled() or self._closed:
            if not task.cancelled() and task.exception() is None:
                await task.result().aclose()
            raise CommunicationError("the RTC live opener closed while the live view opened")
        return task.result()

    async def _open(
        self,
        channel: int,
        open_command: Callable[[int], LiveCommand],
        stop_command: LiveCommand,
        encrypted: bool,
        first_frame_timeout: float,
    ) -> RtcLiveStream:
        client = await self._acquire()
        released = False
        opened: list[RtcLiveStream] = []

        def release() -> None:
            nonlocal released
            for stream in opened:
                self._streams.pop(stream, None)
            if not released:
                released = True
                self._release(client)

        try:
            command = open_command(self.next_msg_id())
            ice = self._ice_factory() if self._ice_factory else IceTransport()
            call = await open_media_call(
                client,
                self._failover,
                channel=channel,
                ice=ice,
                content_key=self._crypto.new_media_secret(CONTENT_KEY_LEN),
                content_iv=self._crypto.new_media_secret(CONTENT_IV_LEN),
                encrypted=encrypted,
                rng=self._rng,
            )
            stream = await start_live(
                call,
                channel=channel,
                open_command=command,
                stop_command=stop_command,
                first_frame_timeout=first_frame_timeout,
                heartbeat_interval=self._heartbeat,
                on_closed=release,
                skip_stop=lambda: self._closed or any(s.aborted for s in opened),
            )
        except BaseException as exc:
            try:
                if (
                    isinstance(exc, CallRefusedError)
                    and exc.code == ResponseCode.UNAVAILABLE
                    and client is self._client
                ):
                    self._relogin = True
                    await self._hang_up(client)
            finally:
                release()
            raise
        opened.append(stream)
        self._streams[stream] = client
        return stream

    async def _acquire(self) -> SignalingClient:
        async with self._lock:
            client = self._client
            if client is None or self._lost:
                # Streams on a lost client release nothing: the count starts again.
                self._client, self._users = None, 0
                if client is not None:
                    await client.close()
                client = await self._login()
                self._client, self._lost, self._relogin = client, False, False
            elif self._relogin:
                client = await self._log_in_again(client)
            self._users += 1
            return client

    async def _log_in_again(self, client: SignalingClient) -> SignalingClient:
        """End the streams still on ``client``, then log it in again after a 480 at the
        eufy app's pace with at most one reset; returns the client that logged in. A
        failure (raised) or a cancel closes the client: the next open signs in anew. The
        mark stays set until then, so a stream released meanwhile does not close the
        client."""

        async def renew() -> SignalingClient:
            old, self._client, self._users = self._client, None, 0
            if old is not None:
                await old.close()
            fresh = self._signaling()
            self._client = fresh
            await fresh.open()
            return fresh

        try:
            await self._hang_up(client)
            client = await self._failover.relogin(client, renew, resets=1)
        except BaseException:
            self._relogin = False
            dropped, self._client, self._users = self._client, None, 0
            if dropped is not None:
                await dropped.close()
            raise
        self._relogin = False
        client.start_ping()
        return client

    async def _hang_up(self, client: SignalingClient) -> None:
        """End the open streams on ``client`` with :data:`RELOGIN_HANGUP`, without the
        live stop (their calls are hung up)."""
        streams = [stream for stream, on in self._streams.items() if on is client]
        if streams:
            _LOGGER.debug(
                "%s: RTC live call refused with 480: %d other stream(s) end",
                self._log_name,
                len(streams),
            )
            await asyncio.gather(
                *(stream.abort(CommunicationError(RELOGIN_HANGUP)) for stream in streams)
            )

    def _signaling(self) -> SignalingClient:
        extra: dict[str, Any] = {}
        if self._port is not None:
            extra["port"] = self._port
        if self._tcp_ports is not None:
            extra["tcp_ports"] = self._tcp_ports
        return SignalingClient(
            self._config,
            crypto=self._crypto,
            rng=self._rng,
            on_login=self._logged_in,
            on_server_info=self._failover.server_used,
            on_lost=self._signaling_lost,
            **extra,
        )

    async def _login(self) -> SignalingClient:
        client = self._signaling()
        try:
            await client.open()
            record = self._quick_login
            if record is None or not record.usable(time.time()):
                await client.discover()
                self._failover.add_discovered(client)
            await client.login(record)
            client.start_ping()
        except BaseException:
            await client.close()
            raise
        return client

    def _logged_in(self, record: QuickLogin) -> None:
        self._quick_login = record
        if self._on_login is not None:
            try:
                self._on_login(record)
            except Exception:  # the consumer's code: any failure
                _LOGGER.debug("%s: RTC login callback failed", self._log_name, exc_info=True)

    def _signaling_lost(self, exc: Exception) -> None:
        _LOGGER.debug("%s: RTC live signaling lost: %s", self._log_name, exc)
        self._lost = True

    def _release(self, client: SignalingClient) -> None:
        if self._client is not client:
            return
        self._users -= 1
        if self._users > 0:
            return
        self._users = 0
        if self._relogin and not self._closed:  # a client to log in again stays, for a while
            if self._idle is not None:
                self._idle.cancel()
            loop = asyncio.get_running_loop()
            self._idle = loop.call_later(RELOGIN_IDLE, self._idle_close, client)
            return
        self._drop(client)

    def _idle_close(self, client: SignalingClient) -> None:
        """Close ``client``, marked by a 480, unless an open uses it or is logging it in
        (the open then keeps or drops it)."""
        self._idle = None
        if client is self._client and self._users == 0 and not self._lock.locked():
            self._relogin = False
            self._drop(client)

    def _drop(self, client: SignalingClient) -> None:
        """Let ``client`` go and close it in a task (:meth:`close` waits for it)."""
        self._client = None
        task = asyncio.get_running_loop().create_task(client.close())
        self._closing.add(task)
        task.add_done_callback(self._closing.discard)
        task.add_done_callback(_closed)

    async def close(self) -> None:
        """Cancel the opens under way, end the open streams (no live stop; their calls
        are hung up) and close the signaling client, waiting for every close
        (idempotent)."""
        self._closed = True
        if self._idle is not None:
            self._idle.cancel()
            self._idle = None
        opening = list(self._opening)
        for task in opening:
            task.cancel()
        if opening:
            await asyncio.wait(opening)
        streams = list(self._streams)
        if streams:
            await asyncio.gather(*(stream.aclose() for stream in streams))
        if self._closing:  # the last release closes the signaling client
            await asyncio.wait(self._closing)
        client, self._client, self._users = self._client, None, 0
        if client is not None:  # a client no stream released
            await client.close()


def _closed(task: asyncio.Task[None]) -> None:
    if not task.cancelled() and (exc := task.exception()) is not None:
        _LOGGER.debug("closing the RTC live signaling client failed: %r", exc)


__all__ = [
    "ENCRYPTING_STATIONS",
    "RELOGIN_HANGUP",
    "LiveCommand",
    "RtcLiveOpener",
    "rtc_open_command",
    "rtc_stop_command",
    "start_live",
]
