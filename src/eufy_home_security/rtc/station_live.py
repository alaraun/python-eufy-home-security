"""The live view of a camera behind a station the eufy app reaches only over WebRTC, or of a
device that is its own such station.

:class:`StationLiveOpener` places a camera's live call on the login of the station's own
session (:class:`~.session.RtcSession`), beside its data call: one signaling client carries
both, as in the eufy app, and there is no second login. A live command of route 0 goes on the
session's data link (:meth:`~.link.RtcLink.request`).

That login carries one live call at a time (:class:`LiveSlot`), as the eufy app's does. A
further live view goes on a login and an app id of its own (:class:`ExtraConnection`, a library
choice), when the station takes it: its busy answer (486) decides. What ends one call and what
ends both on the session's login, as in the eufy app:

- a 480 to either call, placed or up, ends both; the client logs in again and the session
  places its data call anew (:meth:`~.session.RtcSession.call_refused`);
- a server move of the live CALL whose login fails or takes longer than
  :data:`~.failover.RELOGIN_WAIT` ends both, and the session signs in on a new socket
  (:meth:`~.session.RtcSession.login_lost`);
- the end of the login (its socket failed, the session closed) ends the live call;
- any other end of the live call, a cancel included, leaves the data call up, and a data call
  that ends by itself leaves the live call up.

From before its open to its end, a live call keeps the login of a session reached on demand
(:meth:`~.link.RtcLink.share_login`): the idle close counts from the call's end.

Declared (eufy app); users report a picture behind a T9000 and a T8N00, none yet from a device
that is its own station. See ``docs/protocol/rtc-signaling.md`` § Live view.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import random
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Any, Final, NoReturn

from .._logging import redact_serial
from ..devices.rtc_routes import seals_commands
from ..exceptions import (
    CallRefusedError,
    CommunicationError,
    LiveCallBusyError,
    SignalingError,
)
from ..p2p.session import CommandIdentity
from ._tasks import cancel_and_reap, cancel_reaped, log_failure
from .client import Call, SignalingClient
from .codec import CallKind, ResponseCode
from .config import RtcConfig, firmware_number
from .crypto import RtcSignalingCrypto
from .failover import RELOGIN_WAIT, CallFailover
from .ice import IceAgent, IceTransport, require_aioice
from .link import RtcLink
from .live_call import (
    ENCRYPTING_STATIONS,
    MAX_MSG_ID,
    LiveCommand,
    RtcLiveOpener,
    next_stream_number,
    start_live,
)
from .live_media import ReceiverStats
from .live_stream import FIRST_FRAME_TIMEOUT, RtcLiveStream
from .media_call import MediaCall, open_media_call
from .sdp import CONTENT_IV_LEN, CONTENT_KEY_LEN, SdpInfo
from .talkback import Speakers, talks_freed

_LOGGER = logging.getLogger(__name__)

BUSY_TEXT: Final = (
    "the station carries one live view at a time and one is open; close it, then ask again"
)

FULL_TEXT: Final = "the station takes no further live view now; close one, then ask again"

EXTRA_CONNECTIONS: Final = 2
"""Live views beside the one on the session's login, each on a login of its own (library
choice: a T8N00 took four at once and answered 486 to a fifth, reported by a user, and the eufy
app and a change of camera need a place too)."""
EXTRA_LOGIN_KEPT: Final = 60.0
"""Seconds a further login stays after its view (library choice: a T8N00 counted an ended live
call for about 15 s against other app ids, but took the next one of the same app id at once,
reported by a user)."""


CLOSED_TEXT: Final = "the RTC live opener closed while the live view opened"
LIVE_480_TEXT: Final = "the RTC live call was refused with 480"
LIVE_ENDED_TEXT: Final = "the RTC live call ended while its open waited for the data call"
LOGIN_ENDED_TEXT: Final = "the RTC login of the live call ended"


FRAME_FIRMWARE: Final[Mapping[str, int]] = MappingProxyType({"T8172": 1021})
"""Stations that encrypt frames from another firmware number than they seal commands from."""


def seals_frames(station_sn: str, firmware: str | None) -> bool:
    """Whether the frames of a live call through ``station_sn`` at ``firmware`` carry the
    in-frame encryption: on :data:`~.live_call.ENCRYPTING_STATIONS` always, from
    :data:`FRAME_FIRMWARE` where it lists the station, elsewhere where the station seals
    commands (declared, eufy app)."""
    if (since := FRAME_FIRMWARE.get(station_sn[:5])) is not None:
        return (firmware_number(firmware) or 0) >= since
    return station_sn[:5] in ENCRYPTING_STATIONS or seals_commands(station_sn, firmware)


@contextlib.contextmanager
def busy_answers() -> Iterator[None]:
    """Turn the station's busy answer (486) to a live CALL placed in the body into
    :class:`~..exceptions.LiveCallBusyError`; every other refusal passes unchanged."""
    try:
        yield
    except CallRefusedError as exc:
        if exc.code != ResponseCode.BUSY:
            raise
        raise LiveCallBusyError(FULL_TEXT) from exc


@dataclass(eq=False)
class LiveHold:
    """One holder of a :class:`LiveSlot`, from before its open to the end of its call."""

    slot: LiveSlot
    channel: int
    image: bool
    """Whether a live image holds it for its own call; else a live view."""
    stream: RtcLiveStream | None = None
    failed: bool = False
    """Whether the holder's call, or its connect of the station's session, failed before it
    had a stream."""
    connecting: asyncio.Task[Any] | None = None
    """The holder's task while it connects the station's session."""

    @property
    def ending(self) -> bool:
        """Whether the holder's call failed or its stream was closed: the call is being
        torn down."""
        return self.failed or (self.stream is not None and self.stream.closed)

    def fail(self) -> None:
        """The holder's call failed (:attr:`failed`)."""
        self.failed = True

    def release(self) -> None:
        """Free the slot, once."""
        if self.slot.holder is self:
            self.slot.holder = None
            self.slot.freed()


@dataclass(eq=False)
class LiveSlot:
    """The one live call a station carries at a time."""

    holder: LiveHold | None = None
    on_freed: Callable[[], None] | None = None
    """Runs each time the slot is freed, before a waiter goes on."""
    _waiters: list[asyncio.Future[None]] = field(default_factory=list, init=False)

    def take(self, channel: int, *, image: bool) -> LiveHold:
        """Hold the slot for the camera on ``channel``; raises
        :class:`~..exceptions.LiveCallBusyError` while it is held."""
        if self.holder is not None:
            self.refuse()
        self.holder = LiveHold(self, channel, image)
        return self.holder

    @property
    def viewing(self) -> bool:
        """Whether a live view holds the slot and is not being closed."""
        return self.holder is not None and not (self.holder.image or self.holder.ending)

    def refuse(self) -> NoReturn:
        """Raise :class:`~..exceptions.LiveCallBusyError`."""
        raise LiveCallBusyError(BUSY_TEXT)

    async def wait_freed(self) -> None:
        """Wait until the holder of now frees the slot (at once when nobody holds it). The
        waiters go on in the order they came."""
        if self.holder is None:
            return
        waiter = asyncio.get_running_loop().create_future()
        self._waiters.append(waiter)
        try:
            await waiter
        finally:
            with contextlib.suppress(ValueError):
                self._waiters.remove(waiter)

    def freed(self) -> None:
        """Run :attr:`on_freed` and wake every waiter, the longest waiting one first."""
        if self.on_freed is not None:
            self.on_freed()
        waiters, self._waiters = self._waiters, []
        for waiter in waiters:
            if not waiter.done():
                waiter.set_result(None)


@dataclass(eq=False)
class _SharedClient:
    """The session's signaling client as a live call uses it."""

    client: SignalingClient
    move: Callable[[SignalingClient, str], Awaitable[None]]
    """Logs the client in at another server (:meth:`StationLiveOpener._move`)."""
    placed: Call | None = None
    """The newest CALL."""

    @property
    def discovered(self) -> tuple[str, ...]:
        return self.client.discovered

    @discovered.setter
    def discovered(self, servers: tuple[str, ...]) -> None:
        self.client.discovered = servers

    @property
    def server(self) -> str:
        return self.client.server

    async def call(
        self, kind: CallKind, *, channel: int = 0, sdp_info: SdpInfo | None = None
    ) -> Call:
        self.placed = await self.client.call(kind, channel=channel, sdp_info=sdp_info)
        return self.placed

    def hangup(self, call: Call) -> None:
        self.client.hangup(call)

    async def discover(self) -> str:
        return await self.client.discover()

    async def switch_server(self, address: str) -> None:
        await self.move(self.client, address)

    def send_info(self, call: Call, payload: Mapping[str, Any]) -> int:
        return self.client.send_info(call, payload)

    def report_connected(self, call: Call) -> None:
        self.client.report_connected(call)


@dataclass(eq=False)
class _Live:
    """The station's live call once it is connected."""

    client: SignalingClient
    call: MediaCall
    hold: LiveHold
    stream: RtcLiveStream | None = None

    def end(self) -> None:
        """Hang the call up and free the slot, at once and any number of times; the
        connection is closed by the stream."""
        with contextlib.suppress(SignalingError, OSError):
            self.client.hangup(self.call.call)
        self.hold.release()


def extra_app_id(app_id: str, number: int) -> str:
    """The app id of further login ``number``, derived from the install's own ``app_id`` and as
    long: each phone has one of its own too."""
    return hashlib.sha256(f"{app_id}:{number}".encode()).hexdigest()[: len(app_id)]


@dataclass(eq=False)
class ExtraConnection:
    """One more login of the client to the station, for one live view at a time."""

    opener: RtcLiveOpener
    reserved: bool = False
    """Taken by a view that did not reach the opener yet."""
    accepted: int = 0
    """Order of its last accepted view among all; 0 when the station refused its last."""

    @property
    def free(self) -> bool:
        """Whether no view is open or opening on it."""
        return not (self.reserved or self.opener.in_use)


class StationLiveOpener:
    """Live calls to the cameras behind one WebRTC-only station (or to the station's own
    camera), on its session's login.

    ``link`` is the station session's link, ``identity`` loads who the station's commands
    name. ``ice_factory``, ``crypto``, ``rng`` and ``heartbeat_interval`` exist for tests.
    The link must be up when a live view opens; the caller connects it. ``extra`` builds the
    opener of a further login (:data:`EXTRA_CONNECTIONS` of them); without it a second live view
    is refused.
    """

    def __init__(
        self,
        config: RtcConfig,
        link: RtcLink,
        identity: Callable[[], Awaitable[CommandIdentity]],
        *,
        ice_factory: Callable[[], IceAgent] | None = None,
        crypto: RtcSignalingCrypto | None = None,
        rng: random.Random | None = None,
        heartbeat_interval: float | None = None,
        extra: Callable[[RtcConfig], RtcLiveOpener] | None = None,
    ) -> None:
        self._link = link
        self._extras = (
            []
            if extra is None
            else [
                ExtraConnection(extra(replace(config, app_id=extra_app_id(config.app_id, number))))
                for number in range(1, EXTRA_CONNECTIONS + 1)
            ]
        )
        self._accepted = 0
        self._identity = identity
        self._ice_factory = ice_factory
        self._rng = rng or random.SystemRandom()
        self._crypto = crypto or RtcSignalingCrypto(self._rng)
        self._heartbeat = heartbeat_interval
        self.slot = LiveSlot(on_freed=link.live_call_ended)
        link.share_login(lambda: self.slot.holder is not None)
        self._station_sn = config.station_sn
        self._speakers: Speakers = {}
        """The camera talked to: a talk can outlast its live view's hold of the slot."""
        self._log_name = redact_serial(config.station_sn)
        self._msg_id = 0
        self._stream_number: tuple[SignalingClient | None, int] = (None, 0)
        self._opening: asyncio.Task[RtcLiveStream] | None = None
        self._live: _Live | None = None
        self._ended: Exception | None = None
        """What ended the open under way: the login's end, or the live call's while the open
        waited for the data call."""
        self._closing: set[asyncio.Task[None]] = set()
        self._moving: asyncio.Task[None] | None = None
        """The login of a server move, which outlives a cancel of its open."""
        self._closed = False
        self._last_call: tuple[int, ReceiverStats] | None = None
        link.rtc.on_calls_end = self.end_calls
        link.rtc.on_start_failed = self._start_failed

    def _start_failed(self, task: asyncio.Task[Any] | None) -> None:
        """The session's connect failed in ``task``: the open that connects there fails with
        it; one that waits behind another command's connect goes on."""
        holder = self.slot.holder
        if holder is not None and holder.connecting is task:
            holder.fail()

    def last_call_stats(self) -> dict[str, Any] | None:
        """As :meth:`~.live_call.RtcLiveOpener.last_call_stats`."""
        if self._last_call is None:
            return None
        channel, received = self._last_call
        return {"channel": channel, **received.as_dict()}

    @contextlib.asynccontextmanager
    async def extra_connection(self) -> AsyncIterator[RtcLiveOpener]:
        """A free further login for one live view, reserved while the body opens it: the one
        whose view the station accepted last, as its place there can still be counted. Raises
        :class:`~..exceptions.LiveCallBusyError` when none is free or the station answers
        busy (486)."""
        if not self._extras or self._closed:
            self.slot.refuse()
        free = [connection for connection in self._extras if connection.free]
        if not free:
            raise LiveCallBusyError(FULL_TEXT)
        connection = max(free, key=lambda one: one.accepted)
        connection.reserved = True
        try:
            with busy_answers():
                yield connection.opener
        except LiveCallBusyError:
            connection.accepted = 0
            raise
        else:
            self._accepted += 1
            connection.accepted = self._accepted
        finally:
            connection.reserved = False

    async def account_id(self) -> str:
        """The station owner's account id the open and stop name."""
        return (await self._identity()).account_id

    def next_msg_id(self) -> int:
        """The next message id of a live open (1 to :data:`~.live_call.MAX_MSG_ID`, then 1)."""
        self._msg_id = self._msg_id + 1 if self._msg_id < MAX_MSG_ID else 1
        return self._msg_id

    async def open(
        self,
        *,
        channel: int,
        open_command: Callable[[int], LiveCommand],
        stop_command: LiveCommand,
        encrypted: bool,
        sealed: bool = True,
        first_frame_timeout: float = FIRST_FRAME_TIMEOUT,
        hold: LiveHold,
    ) -> RtcLiveStream:
        """Open the live view of the camera on ``channel`` under ``hold``, the slot taken for
        it; the arguments are those of :meth:`~.live_call.RtcLiveOpener.open`. The hold is
        released when the call ends; the caller releases it when this raises. Raises
        :class:`~..exceptions.StationUnreachableError` while the station's link is down, what
        :func:`~.media_call.open_media_call` and :func:`~.live_call.start_live` raise,
        :class:`~..exceptions.MissingDependencyError` without the ``rtc`` extra, and
        :class:`~..exceptions.CommunicationError` when the login ends meanwhile or once
        :meth:`close` ran."""
        if self._ice_factory is None:
            require_aioice()
        if self._closed:
            raise CommunicationError("the RTC live opener is closed")
        self._ended = None
        self._opening = task = asyncio.get_running_loop().create_task(
            self._open(
                channel,
                open_command=open_command,
                stop_command=stop_command,
                encrypted=encrypted,
                sealed=sealed,
                first_frame_timeout=first_frame_timeout,
                hold=hold,
            )
        )
        try:
            await asyncio.wait({task})
        except asyncio.CancelledError:
            await cancel_and_reap([task], _LOGGER, self._opening_what)
            await self._discard(task)
            raise
        finally:
            if self._opening is task:  # else the next open took the slot, freed at the hang-up
                self._opening = None
        if (ended := self._ended_by()) is not None or task.cancelled():
            await self._discard(task)
            raise ended or CommunicationError(CLOSED_TEXT)
        return task.result()

    def _ended_by(self) -> Exception | None:
        """What ended the open under way: :attr:`_ended`, or :meth:`close`."""
        return CommunicationError(CLOSED_TEXT) if self._closed else self._ended

    @property
    def _opening_what(self) -> str:
        return f"{self._log_name}: opening the RTC live view"

    @staticmethod
    async def _discard(task: asyncio.Task[RtcLiveStream]) -> None:
        """Close the stream of an open that completed although it was ended."""
        if not task.cancelled() and task.exception() is None:
            await task.result().aclose()

    async def _open(
        self,
        channel: int,
        *,
        open_command: Callable[[int], LiveCommand],
        stop_command: LiveCommand,
        encrypted: bool,
        sealed: bool,
        first_frame_timeout: float,
        hold: LiveHold,
    ) -> RtcLiveStream:
        if self._moving is not None:  # of an open that was cancelled
            await asyncio.wait({self._moving})
        client, failover = self._link.rtc.shared_login()
        command = open_command(self.next_msg_id())
        shared = _SharedClient(client, self._move)
        try:
            call = await self._place(shared, failover, channel, encrypted, hold.fail)
        except BaseException:
            if self._ended is None:
                self._report_480(client, shared.placed)
            raise
        live = self._live = _Live(client, call, hold)

        def signaling_ended(_relay: asyncio.Task[None]) -> None:
            if self._live is live:
                self._report_480(client, call.call)

        call.relay.add_done_callback(signaling_ended)

        def on_stream(stream: RtcLiveStream) -> None:
            live.stream = hold.stream = stream
            self._last_call = (channel, stream.receive_stats)
            stream.on_connection_end(live.end)

        async def link_ready() -> RtcLink:
            await talks_freed(self._speakers)
            return await self._link.ready()

        async def data_link() -> RtcLink:
            """The session's link once it is up and the talk a lost live view left was
            stopped; the live call's end ends the wait, and the open with it
            (:attr:`_ended`)."""
            ready = asyncio.ensure_future(link_ready())

            def live_ended() -> None:
                if not ready.done():
                    self._ended = self._ended or CommunicationError(LIVE_ENDED_TEXT)
                    cancel_reaped(ready, _LOGGER, self._opening_what)

            if live.stream is not None:
                live.stream.on_connection_end(live_ended)
            try:
                await asyncio.wait({ready})
            finally:
                if not ready.done():
                    await cancel_and_reap([ready], _LOGGER, self._opening_what)
            return ready.result()

        return await start_live(
            call,
            channel=channel,
            open_command=command,
            stop_command=stop_command,
            first_frame_timeout=first_frame_timeout,
            heartbeat_interval=self._heartbeat,
            on_closed=live.end,
            skip_stop=lambda: self._closed or (live.stream is not None and live.stream.aborted),
            data_call=data_link,
            data_call_up=lambda: self._link if self._link.up else None,
            number=lambda command: self._number(command, client),
            sealed=sealed,
            on_stream=on_stream,
            station_sn=self._station_sn,
            talk_data_call=self._link.ready,
            speakers=self._speakers,
        )

    def _report_480(self, client: SignalingClient, call: Call | None) -> None:
        """Tell the session of a 480 to the live ``call``, whether it refused the CALL or came
        after its answer."""
        if call is not None and ResponseCode.UNAVAILABLE in call.codes:
            self._link.rtc.call_refused(
                client, CallRefusedError(LIVE_480_TEXT, code=ResponseCode.UNAVAILABLE)
            )

    async def _move(self, client: SignalingClient, address: str) -> None:
        """Log ``client`` in at ``address``. The data call needs that login too, so a cancel of
        the live open leaves it to finish; :meth:`end_calls` and :meth:`close` end it."""
        task = self._moving = asyncio.get_running_loop().create_task(self._log_in(client, address))
        task.add_done_callback(self._moved)
        await asyncio.wait({task})
        if task.cancelled():
            raise SignalingError(LOGIN_ENDED_TEXT)
        task.result()

    async def _log_in(self, client: SignalingClient, address: str) -> None:
        """Log in at ``address`` within :data:`~.failover.RELOGIN_WAIT`; a failure that leaves
        ``client`` without a login is reported to the session, whose login it was."""
        try:
            async with asyncio.timeout(RELOGIN_WAIT):
                await client.switch_server(address)
        except Exception as exc:
            if not client.logged_in:
                self._link.rtc.login_lost(client, exc)
            raise

    def _moved(self, task: asyncio.Task[None]) -> None:
        if self._moving is task:
            self._moving = None
        log_failure(_LOGGER, f"{self._log_name}: moving the RTC login of a live call")(task)

    async def _place(
        self,
        signaling: _SharedClient,
        failover: CallFailover,
        channel: int,
        encrypted: bool,
        on_failed: Callable[[], None],
    ) -> MediaCall:
        """The live CALL through the session's servers, with the shorter window of a call a
        user waits for."""
        servers = failover.servers
        servers.user_waits = True
        try:
            return await open_media_call(
                signaling,
                failover,
                channel=channel,
                ice=self._ice_factory() if self._ice_factory else IceTransport(),
                content_key=self._crypto.new_media_secret(CONTENT_KEY_LEN),
                content_iv=self._crypto.new_media_secret(CONTENT_IV_LEN),
                encrypted=encrypted,
                rng=self._rng,
                on_failed=on_failed,
            )
        finally:
            servers.user_waits = False

    def _number(self, command: LiveCommand, client: SignalingClient) -> LiveCommand:
        """``command`` with ``client``'s next stream number, when it is numbered."""
        if not command.numbered:
            return command
        owner, previous = self._stream_number
        number = next_stream_number(previous if owner is client else 0)
        self._stream_number = (client, number)
        return replace(command, flag=number)

    def end_calls(self, cause: Exception) -> None:
        """End the open under way and the live call with ``cause``, without the live stop:
        the call is hung up at once, its connection closes in a task. A server move still
        logging in ends first: the session logs in next."""
        if self._moving is not None:
            self._moving.cancel()
        if self._opening is not None:
            self._ended = self._ended or cause  # the live call's end can end the login too
            cancel_reaped(self._opening, _LOGGER, self._opening_what)
        live, self._live = self._live, None
        if live is None:
            return
        live.end()
        if live.stream is not None:
            error = (
                cause if isinstance(cause, CommunicationError) else CommunicationError(str(cause))
            )
            task = asyncio.get_running_loop().create_task(live.stream.abort(error))
            self._closing.add(task)
            task.add_done_callback(self._closing.discard)
            task.add_done_callback(log_failure(_LOGGER, "closing the RTC live call"))

    async def close(self) -> None:
        """End the opens under way and the live calls, no live stop, and wait for their
        connections to close (idempotent). The session's login stays; the further ones close
        with their calls, beside this one's."""
        self._closed = True
        await asyncio.gather(
            self._close_own(), *(connection.opener.close() for connection in self._extras)
        )

    async def _close_own(self) -> None:
        """:meth:`close` of the open and the live call on the session's login."""
        if self._moving is not None:
            self._moving.cancel()
            await asyncio.wait({self._moving})
        if self._opening is not None:
            await cancel_and_reap([self._opening], _LOGGER, self._opening_what)
        live, self._live = self._live, None
        if live is not None:
            live.end()
            if live.stream is not None:
                await live.stream.aclose()
        if self._closing:
            await asyncio.wait(self._closing)


__all__ = [
    "ExtraConnection",
    "LiveHold",
    "LiveSlot",
    "StationLiveOpener",
    "busy_answers",
    "seals_frames",
]
