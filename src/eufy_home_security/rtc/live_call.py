"""The live view of a camera the eufy app streams over WebRTC behind a P2P station.

:class:`RtcLiveOpener` holds one station's signaling identity (its device-list entry,
:class:`~.config.RtcConfig`): the first open logs in a :class:`~.client.SignalingClient`
(quick login when the record is still good, else DISCOVER first), later opens share it,
and it closes with the last stream. Each open places the camera's live call
(:func:`~.media_call.open_media_call`), sends the device's own live open on the call's
command route (:class:`~.media_command.MediaCommands`) and returns the stream once the
device answered it with success; closing the stream sends the device's live stop the
same way, then hangs the call up. The open names the station's next message id, 1 to
255, then 1 again (per station, as the eufy app counts it). Declared (eufy app); not
run against a device yet.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final

from .._logging import redact_serial
from ..devices.recipes import LIVE_OPEN_TIMEOUT
from ..exceptions import SignalingError
from .client import SignalingClient
from .config import QuickLogin, RtcConfig
from .crypto import RtcSignalingCrypto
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


@dataclass(frozen=True, slots=True)
class LiveCommand:
    """One command of a live view: its XZYH frame type and plaintext body."""

    frame_type: int
    body: bytes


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
) -> RtcLiveStream:
    """Open the live view on an answered, connected ``call``: send ``open_command`` on
    the call's command route and return the stream once the device answered it with
    success. Closing the stream sends ``stop_command`` (waiting at most
    ``stop_timeout`` for its answer), then hangs the call up and runs ``on_closed``.
    Raises what :meth:`~.media_command.MediaCommands.request` raises for the open; the
    call is then hung up (no stop is sent) and ``on_closed`` runs.
    """
    options: dict[str, Any] = {}
    if heartbeat_interval is not None:
        options["heartbeat_interval"] = heartbeat_interval
    commands = MediaCommands(
        call.ice,
        content_key=call.answer.sdp_info.content_key,
        ssrc=call.offer.audio_ssrc,
        **options,
    )
    opened = False

    async def stop() -> None:
        try:
            if opened:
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

    ``ice_factory``, ``signaling_port``, ``tcp_ports``, ``crypto``, ``rng`` and
    ``heartbeat_interval`` exist for tests. ``on_login`` receives every login record.
    """

    def __init__(
        self,
        config: RtcConfig,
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
        self._users = 0
        self._msg_id = 0
        self._log_name = redact_serial(config.station_sn)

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
        station seals the frames. Raises what the login
        (:class:`~..exceptions.SignalingError`, :class:`~..exceptions.DeviceTimeoutError`),
        :func:`~.media_call.open_media_call` and :func:`start_live` raise;
        :class:`~..exceptions.MissingDependencyError` without the ``rtc`` extra.
        """
        if self._ice_factory is None:
            require_aioice()
        client = await self._acquire()
        released = False

        def release() -> None:
            nonlocal released
            if not released:
                released = True
                self._release(client)

        try:
            ice = self._ice_factory() if self._ice_factory else IceTransport()
            call = await open_media_call(
                client,
                channel=channel,
                ice=ice,
                content_key=self._crypto.new_media_secret(CONTENT_KEY_LEN),
                content_iv=self._crypto.new_media_secret(CONTENT_IV_LEN),
                encrypted=encrypted,
                rng=self._rng,
            )
            return await start_live(
                call,
                channel=channel,
                open_command=open_command(self.next_msg_id()),
                stop_command=stop_command,
                first_frame_timeout=first_frame_timeout,
                heartbeat_interval=self._heartbeat,
                on_closed=release,
            )
        except BaseException:
            release()
            raise

    async def _acquire(self) -> SignalingClient:
        async with self._lock:
            client = self._client
            if client is None or self._lost:
                if client is not None:
                    await client.close()
                client = await self._login()
                self._client, self._lost = client, False
            self._users += 1
            return client

    async def _login(self) -> SignalingClient:
        extra: dict[str, Any] = {}
        if self._port is not None:
            extra["port"] = self._port
        if self._tcp_ports is not None:
            extra["tcp_ports"] = self._tcp_ports
        client = SignalingClient(
            self._config,
            crypto=self._crypto,
            rng=self._rng,
            on_login=self._logged_in,
            on_lost=self._signaling_lost,
            **extra,
        )
        try:
            await client.open()
            record = self._quick_login
            if record is None or not record.usable(time.time()):
                await client.discover()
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
        if self._users <= 0:
            self._users = 0
            self._client = None
            task = asyncio.get_running_loop().create_task(client.close())
            task.add_done_callback(_closed)

    async def close(self) -> None:
        """Close the signaling client (open streams keep their calls until closed)."""
        async with self._lock:
            client, self._client = self._client, None
            self._users = 0
        if client is not None:
            with contextlib.suppress(SignalingError, OSError):
                await client.close()


def _closed(task: asyncio.Task[None]) -> None:
    if not task.cancelled() and (exc := task.exception()) is not None:
        _LOGGER.debug("closing the RTC live signaling client failed: %r", exc)


__all__ = ["LiveCommand", "RtcLiveOpener", "start_live"]
