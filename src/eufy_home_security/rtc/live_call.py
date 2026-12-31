"""The live view of a camera the eufy app streams over WebRTC behind a P2P station.

:class:`RtcLiveOpener` holds one station's signaling identity (its device-list entry,
:class:`~.config.RtcConfig`): the first open logs in a :class:`~.client.SignalingClient`
(:meth:`~.failover.CallFailover.sign_in`), later opens share it,
and it closes with the last stream. A live CALL refused with 480 ends the other streams
on that client (their calls are hung up, no live stop) and keeps the client for
:data:`RELOGIN_IDLE`, and the next open logs it in again before its CALL
(:meth:`~.failover.CallFailover.relogin`, with at most one reset), as the eufy app does.
Each open places the camera's live call (:func:`~.media_call.open_media_call`) over the
station's signaling servers with their failover (:class:`~.failover.CallFailover`, kept
for the opener's life; a CALL the station leaves unanswered is placed anew after
:data:`~.servers.USER_CALL_WINDOW`), sends the device's own live open on the call each
command names (:attr:`LiveCommand.route`, from :func:`~..devices.rtc_routes.command_route`) and
returns the stream once the open succeeded (:func:`start_live`); closing the stream sends
the device's live stop the same way, then hangs the call up. A command on the live call
rides its command route (:class:`~.media_command.MediaCommands`); one on the data call
rides the station's data call (:func:`~.data_call.open_data_call`) on the same signaling
client, placed before the live call when a stream's open or stop needs it, shared by the
streams that need it and hung up when the last of them closed. A data call that ended
meanwhile (the station hung up, its data channel or ICE failed) is placed again by the
next open that needs it; a stop whose data call is not up is not sent (the close never
places a data call). The open names the station's next message id, 1 to 255, then 1
again (per station, as the eufy app counts it). Declared (eufy app); users report a
picture behind a HomeBase 3 (``docs/reference/hardware-verification.md``).
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from typing import Any, Final, cast

from .._logging import redact_serial
from ..devices.live_open import RTC_PLAYER_OPENS, LiveOpen, LiveStop, rtc_player_open
from ..devices.live_view import LiveView, rtc_player_input
from ..devices.recipes import (
    LIVE_OPEN_TIMEOUT,
    Recipe,
    close_live_stream,
    close_live_stream_station,
    open_live_stream_single,
)
from ..devices.rtc_routes import RtcCommandRoute
from ..exceptions import (
    CallRefusedError,
    CommunicationError,
    DeviceTimeoutError,
    SignalingError,
    UnsupportedError,
)
from ..p2p.messages import device_msg
from ..p2p.session import CommandIdentity
from ..p2p.xzyh import FrameType
from . import media_command
from ._tasks import cancel_and_reap, log_failure
from .client import ANSWER_TIMEOUT, SignalingClient
from .codec import ResponseCode
from .config import RtcConfig, data_channel_kcp_type
from .crypto import RtcSignalingCrypto
from .data_call import DataCall, open_data_call
from .failover import RELOGIN_INTERVAL, CallFailover
from .ice import IceAgent, IceTransport, require_aioice
from .live_media import ReceiverStats
from .live_stream import FIRST_FRAME_TIMEOUT, RtcLiveStream
from .media_call import MediaCall, open_media_call
from .media_command import MediaCommands
from .sdp import CONTENT_IV_LEN, CONTENT_KEY_LEN
from .talkback import CommandSender, RtcAudioSender, RtcTalkback, Speakers

_LOGGER = logging.getLogger(__name__)

SIGN_IN_TIMEOUT: Final = 60.0
"""How long an open waits for a signaling client that is logged in: its own sign-in or
re-login, and before it those of the opens ahead (library bound). It covers one lost packet
in each step of a sign-in: DISCOVER's whole wait and the longest first wait of LOGIN's two
requests. The CALL, and so the wake-up of a battery camera, comes after it. Not counted is
the end of the streams the open's own re-login hangs up first (:data:`RELOGIN_HANGUP`)."""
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
firmware, as the eufy app's player decides it (declared, eufy app). Its rule for every other
station is :func:`~.station_live.seals_frames`."""


@dataclass(frozen=True, slots=True)
class LiveCommand:
    """One command of a live view: its XZYH frame type, plaintext body, the call it rides
    and its header byte 0x0e (``flag``). A ``numbered`` command takes the signaling
    client's next stream number there (:func:`next_stream_number`; the opener fills
    ``flag`` as it sends the open). ``trailer_channel``, of an open: the channel the
    trailers of its frames name; None: the open's header channel."""

    frame_type: int
    body: bytes
    route: RtcCommandRoute = RtcCommandRoute.LIVE_CALL
    flag: int = 0
    numbered: bool = False
    trailer_channel: int | None = None


STREAM_NUMBER_FIRST: Final = 10
"""The first stream number of a signaling client."""
STREAM_NUMBER_LAST: Final = 251
"""The last stream number before the count starts again at :data:`STREAM_NUMBER_FIRST`."""


def next_stream_number(previous: int) -> int:
    """The stream number after ``previous`` (0 before the first): one more, or
    :data:`STREAM_NUMBER_FIRST` after :data:`STREAM_NUMBER_LAST` or outside the range."""
    if STREAM_NUMBER_FIRST <= previous < STREAM_NUMBER_LAST:
        return previous + 1
    return STREAM_NUMBER_FIRST


type RouteOf = Callable[[Recipe], RtcCommandRoute]
"""The call a live command's recipe rides (the station's command rule with the
handler's mark, :func:`~..devices.rtc_routes.command_route`)."""


def _live_call(_recipe: Recipe) -> RtcCommandRoute:
    return RtcCommandRoute.LIVE_CALL


RTC_SINGLE_STREAM_TYPE: Final = 2
"""The stream type of the WebRTC live player's 1700 open."""


def rtc_open_command(
    mode: LiveOpen,
    channel: int,
    account_id: str,
    view: LiveView,
    msg_id: int,
    *,
    route_of: RouteOf = _live_call,
    solo: bool = False,
) -> LiveCommand:
    """The live open ``mode`` for the camera on ``channel``, as the handlers build it for
    the WebRTC live player: one of ``RTC_PLAYER_OPENS`` (the command object built from the
    player's input, :func:`~..devices.live_view.rtc_player_input`) as a 1350 frame, or
    the 1700/1000 open of :attr:`~..devices.live_open.LiveOpen.SINGLE_RTC` (``numbered``:
    its header byte 0x0e names the stream); on the call ``route_of`` picks. ``solo``: the
    station is its own camera (:func:`~..devices.rtc_routes.is_solo`), and the frames of a
    1350 open end with channel 0 there whatever ``channel`` the open names. A 1350 body
    repeats its payload's ``msg_id``, when not 0, as its last field, as the eufy app sends
    it. Raises :class:`~..exceptions.UnsupportedError` for another open."""
    if mode is LiveOpen.SINGLE_RTC:
        single = open_live_stream_single(
            channel=channel,
            account_id=account_id,
            key_hex=None,
            stream_type=RTC_SINGLE_STREAM_TYPE,
        )
        return LiveCommand(single.cmd, single.plaintext(channel), route_of(single), numbered=True)
    if mode not in RTC_PLAYER_OPENS:
        raise UnsupportedError(f"the {mode.value} live open is not sent over WebRTC")
    recipe = rtc_player_open(
        mode,
        channel=channel,
        player=rtc_player_input(account_id=account_id, view=view, msg_id=msg_id),
    )
    params = dict(recipe.params or {})
    if numbered := params["payload"].get("msg_id"):
        params["msg_id"] = numbered
    body = json.dumps(params, separators=(",", ":")).encode()
    return LiveCommand(
        FrameType.CMD_TRANSFER, body, route_of(recipe), trailer_channel=0 if solo else None
    )


def rtc_stop_command(
    stop: LiveStop, channel: int, account_id: str, *, route_of: RouteOf = _live_call
) -> LiveCommand:
    """The live stop ``stop`` for the camera on ``channel``, as the handler builds it: a
    bare 1004 naming the channel, or a 1350 command object of cmd 1004 naming it; on the
    call ``route_of`` picks."""
    if stop is LiveStop.BARE:
        recipe = close_live_stream()
        return LiveCommand(recipe.cmd, recipe.plaintext(channel), route_of(recipe))
    recipe = close_live_stream_station(channel)
    body = device_msg(
        account_id, cast(int, recipe.sub_cmd), dict(recipe.params or {}), channel=channel
    )
    return LiveCommand(recipe.cmd, body, route_of(recipe))


async def start_live(
    call: MediaCall,
    *,
    channel: int,
    open_command: LiveCommand,
    stop_command: LiveCommand,
    open_timeout: float | None = None,
    stop_timeout: float = STOP_TIMEOUT,
    first_frame_timeout: float = FIRST_FRAME_TIMEOUT,
    heartbeat_interval: float | None = None,
    on_closed: Callable[[], None] | None = None,
    skip_stop: Callable[[], bool] | None = None,
    data_call: Callable[[], Awaitable[CommandSender]] | None = None,
    data_call_up: Callable[[], CommandSender | None] | None = None,
    number: Callable[[LiveCommand], LiveCommand] | None = None,
    sealed: bool = True,
    on_stream: Callable[[RtcLiveStream], None] | None = None,
    station_sn: str = "",
    talk_data_call: Callable[[], Awaitable[CommandSender]] | None = None,
    speakers: Speakers | None = None,
) -> RtcLiveStream:
    """Open the live view on an answered, connected ``call``: send ``open_command`` on
    the call it names (:attr:`LiveCommand.route`: the call's command route, or the data
    call ``data_call`` returns), numbered by ``number`` right before it goes out, and
    return the stream once the open succeeded. On the call's command route that is the
    device's answer or the call's first picture, whichever comes first, and an open with
    neither is sent again (:meth:`~.media_command.MediaCommands.open`; ``open_timeout``,
    :data:`~.media_command.OPEN_TIMEOUT` when None, bounds it all); on the data call it is the
    answer (within ``open_timeout``, :data:`~..devices.recipes.LIVE_OPEN_TIMEOUT` when None).
    Frames that arrive before the return are kept for the reader. Closing the stream sends
    ``stop_command`` the same way (waiting at most ``stop_timeout`` for its answer) unless
    ``skip_stop`` says so at the close, then hangs the call up and runs ``on_closed``; a
    stop on the data call goes on the one ``data_call_up`` returns, and none is sent (a
    DEBUG line) when it returns None: the close never places a data call. ``sealed``:
    whether a command with a body is sealed on the call's command route
    (:func:`~..devices.rtc_routes.seals_commands`). The frames' trailers are checked against
    ``channel``, or the open's own :attr:`LiveCommand.trailer_channel`. ``on_stream`` gets
    the stream before the open goes out (a failed open, or an ``on_stream`` that raises,
    closes it). The stream offers the camera's speaker (:class:`~.talkback.RtcTalkback`) to
    the descriptor of ``station_sn`` and ``channel``; ``talk_data_call`` returns the data
    call for a talk whose commands ride it (its stop goes on the one ``data_call_up`` returns,
    when there is one). ``speakers`` is shared by the live views of the station: one talk per
    camera at a time. A talk under way ends before the live stop goes out, and at once when
    the connection is lost.
    Raises what the route's ``request`` raises for the open (and ``data_call``
    for its call), :class:`~..exceptions.UnsupportedError` for an open on the data call
    without ``data_call`` or a stop there without ``data_call_up``, and
    :class:`~..exceptions.ProtocolError` for a media key the command route cannot take;
    the call is then hung up (no stop is sent) and ``on_closed`` runs.
    """
    options: dict[str, Any] = {}
    if heartbeat_interval is not None:
        options["heartbeat_interval"] = heartbeat_interval
    try:
        if (open_command.route is RtcCommandRoute.DATA_CALL and data_call is None) or (
            stop_command.route is RtcCommandRoute.DATA_CALL and data_call_up is None
        ):
            raise UnsupportedError("a live command on the data call, and no data call")
        commands = MediaCommands(
            call.ice,
            content_key=call.answer.call_key,
            ssrc=call.offer.audio_ssrc,
            sealed=sealed,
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

    async def send(command: LiveCommand, sender: CommandSender, timeout: float) -> None:
        await sender.request(
            command.frame_type, command.body, channel=channel, timeout=timeout, flag=command.flag
        )

    def numbered() -> LiveCommand:
        return open_command if number is None else number(open_command)

    async def send_open() -> None:
        if open_command.route is RtcCommandRoute.DATA_CALL and data_call is not None:
            sender = await data_call()
            wait = LIVE_OPEN_TIMEOUT if open_timeout is None else open_timeout
            await send(numbered(), sender, wait)
            return
        await commands.open(
            open_command.frame_type,
            open_command.body,
            channel=channel,
            shown=stream.wait_shown,
            flag=lambda: numbered().flag,
            timeout=media_command.OPEN_TIMEOUT if open_timeout is None else open_timeout,
        )

    async def send_stop() -> None:
        sender: CommandSender | None = commands
        if stop_command.route is RtcCommandRoute.DATA_CALL and data_call_up is not None:
            sender = data_call_up()
        if sender is None:
            _LOGGER.debug("RTC live stop on channel %d not sent: the data call is not up", channel)
            return
        await send(stop_command, sender, stop_timeout)

    async def stop() -> None:
        try:
            if opened and not (skip_stop is not None and skip_stop()):
                await talk.end()
                await send_stop()
            else:
                talk.abandon()
        finally:
            await commands.close()
            if on_closed is not None:
                on_closed()

    def on_rtcp(packet: bytes) -> None:
        commands.feed(packet)
        if stream.talk is not None:
            stream.talk.rtcp(packet)

    named = open_command.trailer_channel
    stream = call.stream(
        trailer_channel=channel if named is None else named,
        stop=stop,
        on_rtcp=on_rtcp,
        first_frame_timeout=first_frame_timeout,
    )
    stream.talk = talk = RtcTalkback(
        stream,
        RtcAudioSender(call.ice.send, ssrc=call.offer.audio_ssrc, cipher=call.cipher),
        target=(station_sn, channel),
        commands=commands,
        data_call=talk_data_call,
        data_call_up=data_call_up,
        speakers=speakers,
        log_name=call.log_name,
    )
    stream.on_connection_end(talk.connection_lost)
    try:
        if on_stream is not None:
            on_stream(stream)
        await send_open()
    except BaseException:
        await stream.aclose()
        raise
    opened = True
    stream.opened()
    return stream


class RtcLiveOpener:
    """Live calls to the cameras behind one station, over the station's WebRTC identity.

    ``identity`` loads who the station's commands name (its owner's account id goes into
    the open and stop). ``ice_factory``, ``signaling_port``, ``crypto``, ``rng`` and
    ``heartbeat_interval`` exist for tests. ``keep_login``: how many seconds the signaling
    client stays logged in after its last stream (None: it closes with it).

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

    An open that still waits for its calls when another one replaces the client, or logs it
    in again as the first one's next CALL is due, starts again once on the client the opener
    then has, within the answer timeout it had left.

    A stream whose open or stop rides the data call (:attr:`LiveCommand.route`) holds the
    station's data call on the same client: the open places it first when none is up
    (its failure, a 480 included, fails the open as the live call's would), the streams
    holding it share it, and it is hung up when the last of them closed, with the client,
    or at :meth:`close`. A stop whose data call is not up at the close is not sent.
    A stream holds it too from its first talk whose start or stop rides it; the talk waits
    :data:`~.talkback.TALK_DATA_CALL_TIMEOUT` for a new one, and a 480 to that CALL ends the
    streams on the client, the talk's own included, as one to a live open does.
    """

    def __init__(
        self,
        config: RtcConfig,
        identity: Callable[[], Awaitable[CommandIdentity]],
        *,
        ice_factory: Callable[[], IceAgent] | None = None,
        signaling_port: int | None = None,
        crypto: RtcSignalingCrypto | None = None,
        rng: random.Random | None = None,
        heartbeat_interval: float | None = None,
        keep_login: float | None = None,
    ) -> None:
        self._config = config
        self._keep_login = keep_login
        self._identity = identity
        self._ice_factory = ice_factory
        self._port = signaling_port
        self._rng = rng or random.SystemRandom()
        self._crypto = crypto or RtcSignalingCrypto(self._rng)
        self._heartbeat = heartbeat_interval
        self._lock = asyncio.Lock()
        self._client: SignalingClient | None = None
        self._lost = False
        self._relogin = False
        """A CALL on the client was refused with 480: log it in again before the next."""
        self._users = 0
        self._idle: asyncio.TimerHandle | None = None
        """Closes a client marked by a 480 that no stream uses (:data:`RELOGIN_IDLE`)."""
        self._msg_id = 0
        self._stream_number: tuple[SignalingClient | None, int] = (None, 0)
        """The client the last stream number went out on, and that number."""
        self._log_name = redact_serial(config.station_sn)
        # Library choice: somebody waits for every live open, so all its CALLs get the
        # shorter window (the eufy app shortens one during which the user acted).
        self._failover = CallFailover(
            config.signaling_host, log_name=self._log_name, user_waits=True
        )
        self._streams: dict[RtcLiveStream, SignalingClient] = {}
        self._data: DataCall | None = None
        """The station's data call, on the client it was placed on."""
        self._data_lock = asyncio.Lock()
        self._data_users = 0
        """Open streams (and opens under way) whose open or stop rides the data call, or
        whose talk used it."""
        self._speakers: Speakers = {}
        """The cameras talked to, over all live views."""
        self._closing: set[asyncio.Task[None]] = set()
        self._opening: set[asyncio.Task[RtcLiveStream]] = set()
        self._closed = False
        self._last_call: tuple[int, ReceiverStats] | None = None

    @property
    def in_use(self) -> bool:
        """Whether a live view is open or opening on it."""
        return bool(self._opening or self._streams)

    def last_call_stats(self) -> dict[str, Any] | None:
        """What the newest live call whose connection came up received (its open answered
        or not; open or ended), as a JSON-safe dict: ``channel`` (its camera's) and the
        counts (:meth:`~.live_media.ReceiverStats.as_dict`); None before the first."""
        if self._last_call is None:
            return None
        channel, received = self._last_call
        return {"channel": channel, **received.as_dict()}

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
        sealed: bool = True,
        first_frame_timeout: float = FIRST_FRAME_TIMEOUT,
    ) -> RtcLiveStream:
        """Open the live view of the camera on ``channel``; ``open_command`` builds the open for a
        message id (:meth:`next_msg_id`; a :attr:`LiveCommand.numbered` open gets the client's next
        stream number, :func:`next_stream_number`, from 10 on each new signaling client),
        ``encrypted`` says whether the station seals the frames, ``sealed`` whether it seals
        commands with a body (:func:`~..devices.rtc_routes.seals_commands`). Raises what the login
        or the re-login after a 480 (:class:`~..exceptions.SignalingError`,
        :class:`~..exceptions.DeviceTimeoutError`, also after :data:`SIGN_IN_TIMEOUT` with the
        wait for another open's, :class:`~..exceptions.ProtocolError`,
        :class:`OSError` for a socket), :func:`~.media_call.open_media_call` and :func:`start_live`
        raise; :class:`~..exceptions.MissingDependencyError` without the ``rtc`` extra;
        :class:`~..exceptions.CommunicationError` once :meth:`close` ran.
        """
        if self._ice_factory is None:
            require_aioice()
        if self._closed:
            raise CommunicationError("the RTC live opener is closed")
        task = asyncio.get_running_loop().create_task(
            self._open(
                channel,
                open_command=open_command,
                stop_command=stop_command,
                encrypted=encrypted,
                sealed=sealed,
                first_frame_timeout=first_frame_timeout,
            )
        )
        self._opening.add(task)
        task.add_done_callback(self._opening.discard)
        try:
            await asyncio.wait({task})
        except asyncio.CancelledError:
            await cancel_and_reap([task], _LOGGER, self._opening_what)
            if not task.cancelled() and task.exception() is None:
                await task.result().aclose()
            raise
        if task.cancelled() or self._closed:
            if not task.cancelled() and task.exception() is None:
                await task.result().aclose()
            raise CommunicationError("the RTC live opener closed while the live view opened")
        return task.result()

    @property
    def _opening_what(self) -> str:
        return f"{self._log_name}: opening the RTC live view"

    async def _open(
        self,
        channel: int,
        *,
        open_command: Callable[[int], LiveCommand],
        stop_command: LiveCommand,
        encrypted: bool,
        sealed: bool,
        first_frame_timeout: float,
        answer_by: float | None = None,
    ) -> RtcLiveStream:
        """One open. When another open replaced the client or logs it in again before this
        one's calls were up, it runs once more on the client the opener then has:
        ``answer_by`` (the loop's clock), the end of the answer timeout that was running,
        then bounds the wait for that client, in place of :data:`SIGN_IN_TIMEOUT`, and
        every CALL."""
        loop = asyncio.get_running_loop()
        sign_in_by = loop.time() + SIGN_IN_TIMEOUT if answer_by is None else answer_by
        try:
            async with asyncio.timeout_at(sign_in_by) as bound:
                client = await self._acquire(bound if answer_by is None else None)
        except TimeoutError as exc:
            if isinstance(exc, CommunicationError):
                raise  # the login's own
            raise DeviceTimeoutError("the RTC live signaling did not log in in time") from exc
        call_ends: float | None = None

        def answer_timeout() -> float:
            """What the CALL placed now may wait for its answer."""
            nonlocal call_ends
            call_ends = loop.time() + ANSWER_TIMEOUT if answer_by is None else answer_by
            return max(0.0, call_ends - loop.time())

        released = False
        holds_data = False
        opened: list[RtcLiveStream] = []

        def release() -> None:
            nonlocal released, holds_data
            for stream in opened:
                self._streams.pop(stream, None)
            if holds_data:
                holds_data = False
                self._release_data()
            if not released:
                released = True
                self._release(client)

        async def talk_data_call() -> CommandSender:
            nonlocal holds_data
            if not holds_data:  # from the view's first talk until the view closes
                holds_data = True
                self._data_users += 1
            return await self._talk_data_call(client, sealed)

        try:
            command = open_command(self.next_msg_id())
            if RtcCommandRoute.DATA_CALL in (command.route, stop_command.route):
                self._data_users += 1
                holds_data = True
                await self._data_call(client, sealed, answer_timeout)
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
                answer_timeout=answer_timeout(),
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
                data_call=lambda: self._data_call(client, sealed, answer_timeout),
                data_call_up=lambda: self._data_up(client),
                number=lambda command: self._number(command, client),
                sealed=sealed,
                on_stream=lambda stream: self._note_call(channel, stream),
                station_sn=self._config.station_sn,
                talk_data_call=talk_data_call,
                speakers=self._speakers,
            )
        except BaseException as exc:
            # Before the release, which lets go of a client no other open uses.
            again = answer_by is None and self._client_changed(client, exc)
            try:
                await self._end_on_480(client, exc)
            finally:
                release()
            if not again:
                raise
            _LOGGER.debug("%s: RTC live open starts again: %s", self._log_name, exc)
        else:
            opened.append(stream)
            self._streams[stream] = client
            return stream
        return await self._open(
            channel,
            open_command=open_command,
            stop_command=stop_command,
            encrypted=encrypted,
            sealed=sealed,
            first_frame_timeout=first_frame_timeout,
            answer_by=loop.time() + ANSWER_TIMEOUT if call_ends is None else call_ends,
        )

    def _client_changed(self, client: SignalingClient, exc: BaseException) -> bool:
        """Whether ``exc`` ended an open because another one closed ``client`` or is
        logging it in again; the station's refusal never is."""
        return (
            isinstance(exc, SignalingError)
            and not isinstance(exc, CallRefusedError)
            and (client is not self._client or self._relogin)
        )

    def _note_call(self, channel: int, stream: RtcLiveStream) -> None:
        self._last_call = (channel, stream.receive_stats)

    def _number(self, command: LiveCommand, client: SignalingClient) -> LiveCommand:
        """``command`` with ``client``'s next stream number in its header byte 0x0e when
        it is :attr:`~LiveCommand.numbered` (a new client counts from the start)."""
        if not command.numbered:
            return command
        owner, previous = self._stream_number
        number = next_stream_number(previous if owner is client else 0)
        self._stream_number = (client, number)
        return replace(command, flag=number)

    async def _data_call(
        self, client: SignalingClient, sealed: bool, answer_timeout: Callable[[], float]
    ) -> DataCall:
        """The station's data call on ``client``: the one up, else a new one (placed
        once, sealing commands when ``sealed``; a call that ended or sits on another
        client is hung up first), its answer waited for ``answer_timeout()``. Raises what
        :func:`~.data_call.open_data_call` raises, and :class:`~..exceptions.SignalingError`
        once ``client`` is not the opener's or :meth:`close` ran (the data call up is then
        left as it is)."""
        async with self._data_lock:
            if self._closed or client is not self._client:
                raise SignalingError("the RTC live signaling client is gone")
            data = self._data_up(client)
            if data is not None:
                return data
            data, self._data = self._data, None
            if data is not None:
                await data.close()
            ice = self._ice_factory() if self._ice_factory else IceTransport()
            data = await open_data_call(
                client,
                self._failover,
                ice=ice,
                content_key=self._crypto.new_media_secret(CONTENT_KEY_LEN),
                content_iv=self._crypto.new_media_secret(CONTENT_IV_LEN),
                kcp_type=data_channel_kcp_type(
                    self._config.station_sn[:5], self._config.sdk_version
                ),
                sealed=sealed,
                rng=self._rng,
                answer_timeout=answer_timeout(),
                log_name=self._log_name,
            )
            if self._is_closed() or self._data_users == 0:  # nothing holds it any more
                await data.close()
                raise CommunicationError("the RTC live opener closed while the data call opened")
            self._data = data
            return data

    async def _talk_data_call(self, client: SignalingClient, sealed: bool) -> DataCall:
        """:meth:`_data_call` for a talk, which bounds the wait
        (:data:`~.talkback.TALK_DATA_CALL_TIMEOUT`); a 480 to it counts as one to a live
        open's."""
        try:
            return await self._data_call(client, sealed, lambda: ANSWER_TIMEOUT)
        except CallRefusedError as exc:
            await self._end_on_480(client, exc)
            raise

    async def _end_on_480(self, client: SignalingClient, exc: BaseException) -> None:
        """When ``exc`` is a 480 to a CALL on the opener's ``client``: mark the client to log in
        again and end its open streams."""
        if (
            isinstance(exc, CallRefusedError)
            and exc.code == ResponseCode.UNAVAILABLE
            and client is self._client
        ):
            self._relogin = True
            await self._hang_up(client)

    def _data_up(self, client: SignalingClient) -> DataCall | None:
        """The station's data call when it is up on ``client``, else None."""
        data = self._data
        if data is not None and data.usable and data.signaling is client:
            return data
        return None

    def _is_closed(self) -> bool:
        return self._closed

    def _release_data(self) -> None:
        self._data_users -= 1
        if self._data_users == 0:
            self._drop_data()

    def _drop_data(self) -> None:
        """Hang the data call up in a task (:meth:`close` waits for it)."""
        data, self._data = self._data, None
        if data is not None:
            self._track(data.close(), "closing the RTC data call")

    def _track(self, coro: Any, what: str) -> None:
        task = asyncio.get_running_loop().create_task(coro)
        self._closing.add(task)
        task.add_done_callback(self._closing.discard)
        task.add_done_callback(log_failure(_LOGGER, what))

    async def _acquire(self, bound: asyncio.Timeout | None = None) -> SignalingClient:
        """The client, logged in. ``bound`` stands still while the streams a re-login hangs
        up first end."""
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
                client = await self._log_in_again(client, bound)
            self._users += 1
            return client

    async def _log_in_again(
        self, client: SignalingClient, bound: asyncio.Timeout | None
    ) -> SignalingClient:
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
            if bound is None or (ends := bound.when()) is None:
                await self._hang_up(client)
            else:
                clock = asyncio.get_running_loop().time
                left = ends - clock()
                bound.reschedule(None)
                await self._hang_up(client)
                bound.reschedule(clock() + left)
            client = await self._failover.relogin(client, renew)
        except BaseException:
            self._relogin = False
            dropped, self._client, self._users = self._client, None, 0
            if dropped is not None:
                await dropped.close()
            raise
        self._relogin = False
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
        return SignalingClient(
            self._config,
            crypto=self._crypto,
            rng=self._rng,
            on_server_info=self._failover.server_used,
            on_lost=self._signaling_lost,
            **extra,
        )

    async def _login(self) -> SignalingClient:
        client = self._signaling()
        try:
            await client.open()
            await self._failover.sign_in(client)
        except BaseException:
            await client.close()
            raise
        return client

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
        keep = RELOGIN_IDLE if self._relogin else self._keep_login
        if keep is not None and not self._closed:  # it stays for a while
            if self._idle is not None:
                self._idle.cancel()
            loop = asyncio.get_running_loop()
            self._idle = loop.call_later(keep, self._idle_close, client)
            return
        self._drop(client)

    def _idle_close(self, client: SignalingClient) -> None:
        """Close ``client``, marked by a 480 or kept logged in, unless an open uses it or is
        logging it in (the open then keeps or drops it)."""
        self._idle = None
        if client is self._client and self._users == 0 and not self._lock.locked():
            self._relogin = False
            self._drop(client)

    def _drop(self, client: SignalingClient) -> None:
        """Let ``client`` go and close it in a task, with the data call on it
        (:meth:`close` waits for them)."""
        self._client = None
        if self._data is not None and self._data.signaling is client:
            self._drop_data()
        self._track(client.close(), "closing the RTC live signaling client")

    async def close(self) -> None:
        """Cancel the opens under way, end the open streams (no live stop; their calls
        are hung up), hang the data call up and close the signaling client, waiting for
        every close (idempotent)."""
        self._closed = True
        if self._idle is not None:
            self._idle.cancel()
            self._idle = None
        await cancel_and_reap(list(self._opening), _LOGGER, self._opening_what)
        streams = list(self._streams)
        if streams:
            await asyncio.gather(*(stream.aclose() for stream in streams))
        self._drop_data()
        if self._closing:  # the last release closes the signaling client and the data call
            await asyncio.wait(self._closing)
        client, self._client, self._users = self._client, None, 0
        if client is not None:  # a client no stream released
            await client.close()


__all__ = [
    "ENCRYPTING_STATIONS",
    "RELOGIN_HANGUP",
    "SIGN_IN_TIMEOUT",
    "STREAM_NUMBER_FIRST",
    "STREAM_NUMBER_LAST",
    "LiveCommand",
    "RtcLiveOpener",
    "next_stream_number",
    "rtc_open_command",
    "rtc_stop_command",
    "start_live",
]
