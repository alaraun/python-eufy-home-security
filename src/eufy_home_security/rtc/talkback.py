"""Talkback on a WebRTC live call: the start and stop commands and the client's audio.

The audio goes out on the live call itself, as plain RTP beside the media it receives: payload
type 111 on the client's audio SSRC, a 12-byte header without extensions, a 16 kHz clock, the
marker on the call's first packet only. Each packet carries one AAC-LC frame behind an ADTS
header (:data:`~..devices.talkback.RTC_FORMAT`), sealed whole under the call's key and IV when
the call's own frames are sealed (:meth:`~.frame_crypto.MediaCipher.seal_audio`); no trailer
follows it. A frame's time is that of the 10 ms block that completed it, and the clock goes on
over a pause. No audio leaves outside a talk.

The start and the stop are the handler's, each on the call the station's command rule names
(:attr:`~..devices.talkback.Talkback.start_call`). The speaker opens once the device answered
the start; a transport acknowledgement does not count, nor does the late answer to an earlier
start (library rule: on the live call the eufy app speaks without waiting for the answer).
Nothing answers the audio: the end of a talk logs what was sent and whether an RTCP report of
the device named a packet of it.

Declared (eufy app), not verified on hardware. See docs/protocol/rtc-signaling.md § Talkback.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
import struct
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Protocol

from .._logging import LogThrottle
from ..devices.rtc_routes import RtcCommandRoute
from ..exceptions import (
    CommandRejectedError,
    DeviceBusyError,
    DeviceTimeoutError,
    EufySecurityError,
    TalkbackBusyError,
    UnsupportedError,
)
from ..p2p.media import LiveAudio, adts_frame
from ..p2p.messages import RESULT_DEV_BUSY
from ..p2p.talk_lease import TALK_ENDED, TalkLease
from ..p2p.talkback import _LIVE_AAC_ELD, _OPEN_LIVE_VIEW, drops_frame
from ._tasks import cancel_and_reap
from .media import RTP_VERSION, PayloadType

if TYPE_CHECKING:
    from ..devices.recipes import Recipe
    from ..devices.talkback import Talkback, TalkbackFormat
    from .frame_crypto import MediaCipher

_LOGGER = logging.getLogger(__name__)

REPLY_TIMEOUT: Final = 4.0
"""Seconds to wait for the device's answer to a talkback command (library bound, as on P2P)."""
TALK_DATA_CALL_TIMEOUT: Final = 20.0
"""Seconds a talk waits for the data call its commands ride (declared, eufy app: how long a
command waits for a station's data call)."""
BLOCK_SAMPLES: Final = 160
"""Samples of the 10 ms blocks the RTP clock counts in."""
_PLACING: Final = "placing the RTC data call for talkback"
VIEW_CLOSED: Final = "The live view was closed"
VIEW_LOST: Final = "The live view's connection was lost"

_RTCP_REPORTS: Final = {200: 28, 201: 8}
"""Where the report blocks of an RTCP sender and receiver report begin."""
_REPORT_BLOCK: Final = 24


def reported_sequence(packet: bytes, ssrc: int) -> int | None:
    """The highest sequence number (with its wrap count) a compound RTCP ``packet`` of the
    device reports as received from ``ssrc``; None when it reports nothing of it."""
    offset = 0
    while offset + 8 <= len(packet):
        first, kind, words = struct.unpack_from("!BBH", packet, offset)
        end = min(offset + 4 * (words + 1), len(packet))
        if (blocks := _RTCP_REPORTS.get(kind)) is not None:
            for number in range(first & 0x1F):
                at = offset + blocks + number * _REPORT_BLOCK
                if at + _REPORT_BLOCK > end:
                    break
                source, _lost, highest = struct.unpack_from("!III", packet, at)
                if source == ssrc:
                    return int(highest)
        offset += 4 * (words + 1)
    return None


class CommandSender(Protocol):
    """A call's command route."""

    async def request(
        self,
        frame_type: int,
        plaintext: bytes,
        *,
        channel: int,
        timeout: float,
        flag: int = 0,
        own_answer: bool = False,
    ) -> None: ...


class TalkView(Protocol):
    """The live view a talk belongs to."""

    @property
    def showing(self) -> bool:
        """Whether the view is open and received a picture."""

    @property
    def live_audio(self) -> LiveAudio | None: ...


class RtcAudioSender:
    """The client's audio on one live call: ``send`` puts a datagram on the call, ``cipher``
    seals the payloads (None: a call whose frames are clear). One per call: its sequence and
    clock go on from talk to talk."""

    def __init__(
        self,
        send: Callable[[bytes], Awaitable[None]],
        *,
        ssrc: int,
        cipher: MediaCipher | None,
        rng: random.Random | None = None,
    ) -> None:
        rand = rng or random.SystemRandom()
        self._send = send
        self.ssrc = ssrc
        self._cipher = cipher
        self._sequence = rand.getrandbits(15)
        self._clock = rand.getrandbits(32)
        """The RTP time of the first block, moved on by every pause."""
        self._due: float | None = None
        """When the next frame goes out (the loop's clock)."""
        self.packets = 0
        self.payload_bytes = 0

    @property
    def next_sequence(self) -> int:
        """The sequence number of the next packet."""
        return self._sequence & 0xFFFF

    async def send(
        self, aac: bytes, audio_format: TalkbackFormat, check: Callable[[], None]
    ) -> None:
        """Send one access unit when it is due, at the format's frame rate; ``check`` raises
        when the speaker closed meanwhile (nothing is sent then)."""
        frame = adts_frame(aac, audio_format)
        interval = audio_format.samples_per_frame / audio_format.sample_rate
        now = asyncio.get_running_loop().time()
        due = now if self._due is None else self._due
        if now - due >= interval:
            blocks = int((now - due) * audio_format.sample_rate) // BLOCK_SAMPLES
            self._clock += blocks * BLOCK_SAMPLES
            due = now
        elif due > now:
            await asyncio.sleep(due - now)
        check()
        payload = frame if self._cipher is None else self._cipher.seal_audio(frame)
        packet = self._header(audio_format.samples_per_frame) + payload
        self._due = due + interval
        self._sequence += 1
        self.packets += 1
        self.payload_bytes += len(payload)
        await self._send(packet)

    def _header(self, samples: int) -> bytes:
        """The next packet's RTP header. Its time is that of the block with which the frame's
        last sample came in."""
        blocks = -(-(self.packets + 1) * samples // BLOCK_SAMPLES)
        time = self._clock + (blocks - 1) * BLOCK_SAMPLES
        marker = 0 if self.packets else 0x80
        return struct.pack(
            "!BBHII",
            RTP_VERSION << 6,
            marker | PayloadType.AUDIO,
            self.next_sequence,
            time & 0xFFFFFFFF,
            self.ssrc,
        )


class RtcTalkbackSpeaker:
    """Send raw AAC-LC access units in a descriptor's format on a live call: the members of
    :class:`~..p2p.talkback.TalkbackSpeaker`."""

    def __init__(
        self,
        sender: RtcAudioSender,
        audio_format: TalkbackFormat,
        unready: Callable[[], str | None],
    ) -> None:
        self._sender = sender
        self._format = audio_format
        self._unready = unready
        self._lock = asyncio.Lock()
        self._throttle = LogThrottle()
        self._closed: str | None = None
        self.freed = asyncio.Event()
        """Set once the talk no longer holds its camera: its stop was answered or failed, or
        cannot be sent."""

    @property
    def closed_reason(self) -> str | None:
        """The first :meth:`close`'s reason, or None while not closed."""
        return self._closed

    @property
    def active(self) -> bool:
        """Whether the talk is open, within its talk limit, and its live view still suits
        the descriptor."""
        return self._closed is None and self._unready() is None

    @property
    def format(self) -> TalkbackFormat:
        """The encoder settings the caller uses to produce one access unit per send."""
        return self._format

    async def send(self, aac: bytes) -> None:
        """Send one raw AAC-LC access unit at the format's frame rate.

        Drop an access unit whose frame (ADTS header included) is over the format's size
        limit. An empty access unit raises ValueError; a speaker no longer :attr:`active`
        raises ``UnsupportedError``, a lost connection ``CommunicationError``. A return says
        the packet left, not that the device played it."""
        async with self._lock:
            self._check_active()
            if drops_frame(aac, self._format, self._throttle):
                return
            await self._sender.send(aac, self._format, self._check_active)

    def close(self, reason: str = TALK_ENDED) -> None:
        """Stop accepting frames; a later :meth:`send` raises ``UnsupportedError`` with the
        first close's ``reason``."""
        if self._closed is None:
            self._closed = reason

    def _check_active(self) -> None:
        reason = self._closed if self._closed is not None else self._unready()
        if reason is not None:
            raise UnsupportedError(reason)


type Speakers = dict[tuple[str, int], RtcTalkbackSpeaker]
"""The speaker in use per camera (station serial, channel), shared by a station's live views."""


async def talks_freed(speakers: Speakers) -> None:
    """Wait, at most :data:`REPLY_TIMEOUT`, until the talks in ``speakers`` were stopped. For
    a live open on the connection their stops ride, once the views they ran on ended: an
    answer names no send, so a stop still waiting would take the open's."""
    with contextlib.suppress(TimeoutError):
        async with asyncio.timeout(REPLY_TIMEOUT):
            for speaker in list(speakers.values()):
                await speaker.freed.wait()


@dataclass(eq=False)
class _Talk:
    """One talk: its speaker, and where the call's sender stood when it began."""

    speaker: RtcTalkbackSpeaker
    first: int
    """The sequence number of its first packet."""
    packets_before: int
    bytes_before: int
    lease: TalkLease[RtcTalkbackSpeaker] | None = None
    """None while the talk waits for the data call."""
    placing: asyncio.Task[CommandSender] | None = None
    """The data call the talk waits for."""
    heard: bool = False
    """Whether a report named a packet of the talk."""


class RtcTalkback:
    """The speaker of a camera on one live call.

    A camera takes one talk at a time over all live views that share ``speakers``: from the
    call of :meth:`open` until its stop was answered or failed, or can no longer be sent. A
    talk that ended so holds nothing, however long its context stays open.

    ``target`` is the station serial and camera channel the call serves, ``commands`` the
    live call's command route, ``data_call`` returns the station's data call, placing it when
    none is up (None: there is none); it stays up until the live view closes.
    ``data_call_up`` returns the one that is up, or None: a stop goes there, as the one the
    talk began on may have ended since."""

    def __init__(
        self,
        view: TalkView,
        sender: RtcAudioSender,
        *,
        target: tuple[str, int],
        commands: CommandSender,
        data_call: Callable[[], Awaitable[CommandSender]] | None,
        data_call_up: Callable[[], CommandSender | None] | None = None,
        speakers: Speakers | None = None,
        log_name: str,
    ) -> None:
        self._view = view
        self._sender = sender
        self._target = target
        self._commands = commands
        self._data_call = data_call
        self._data_call_up = data_call_up
        self._log_name = log_name
        self._speakers: Speakers = {} if speakers is None else speakers
        self._talk: _Talk | None = None
        """The talk of this view that holds the camera's speaker."""
        self._ended = False
        self._last_report = 0
        """The highest sequence number in the newest report on the client's audio (0: none)."""

    def unready_reason(self) -> str | None:
        """Why a talk cannot start on the live view now, or None. Both modes need a view that
        received a picture and refuse live AAC-ELD, which the eufy app answers in AAC-ELD;
        neither needs live audio."""
        if self._ended or not self._view.showing:
            return _OPEN_LIVE_VIEW
        return _LIVE_AAC_ELD if self._view.live_audio is LiveAudio.AAC_ELD else None

    @contextlib.asynccontextmanager
    async def open(self, talkback: Talkback) -> AsyncIterator[RtcTalkbackSpeaker]:
        """Lease the speaker for one talk (a press, in half duplex) with the camera's
        descriptor from Station.talkback, as
        :meth:`~..p2p.session.StationSession.async_talkback` does on P2P: the start on entry,
        the stop on exit, its errors the same. While a talk to the camera is under way, on
        this view or another, raises :class:`~..exceptions.DeviceBusyError`, nothing sent."""
        if (unready := self.unready_reason()) is not None:
            raise UnsupportedError(unready)
        audio_format = talkback.supported_rtc_format
        start, stop = talkback.start, talkback.stop
        start_call, stop_call = talkback.start_call, talkback.stop_call
        if (
            audio_format is None
            or start is None
            or stop is None
            or start_call is None
            or stop_call is None
        ):
            raise UnsupportedError("This camera has no supported WebRTC talkback format")
        if talkback.target != self._target:
            raise UnsupportedError("Talkback needs the descriptor for this live camera")
        if self._target in self._speakers:
            raise DeviceBusyError("Talkback is already in use on this camera")
        speaker = RtcTalkbackSpeaker(self._sender, audio_format, self.unready_reason)
        sender = self._sender
        talk = _Talk(speaker, sender.next_sequence, sender.packets, sender.payload_bytes)
        self._talk = talk
        self._speakers[self._target] = speaker
        try:
            senders = await self._senders(talk, {start_call, stop_call})

            async def send_start(sent: Callable[[], None]) -> None:
                if not speaker.active:
                    raise UnsupportedError(TALK_ENDED)
                sent()
                await self._command(start, senders[start_call], starting=True)

            async def send_stop() -> None:
                sender = senders[stop_call]
                if stop_call is RtcCommandRoute.DATA_CALL and self._data_call_up is not None:
                    up = self._data_call_up()
                    sender = sender if up is None else up
                try:
                    await self._command(stop, sender, starting=False)
                finally:
                    self._release(talk)

            lease = talk.lease = TalkLease(
                speaker,
                send_start=send_start,
                send_stop=send_stop,
                limit=talkback.talk_limit,
                log_name=self._log_name,
            )
            async with lease.hold():
                yield speaker
        finally:
            self._release(talk)

    def _release(self, talk: _Talk) -> None:
        """Free the camera's speaker of ``talk`` and log its end, once; a newer talk keeps
        its own."""
        if self._speakers.get(self._target) is not talk.speaker:
            return
        del self._speakers[self._target]
        talk.speaker.freed.set()
        self._talk = None
        self._log_end(talk)

    async def _senders(
        self, talk: _Talk, calls: set[RtcCommandRoute]
    ) -> dict[RtcCommandRoute, CommandSender]:
        """The command route of each of ``calls``; a data call not up within
        :data:`TALK_DATA_CALL_TIMEOUT` raises :class:`~..exceptions.DeviceTimeoutError`, a
        view that ends meanwhile :class:`~..exceptions.UnsupportedError`."""
        senders: dict[RtcCommandRoute, CommandSender] = {RtcCommandRoute.LIVE_CALL: self._commands}
        if RtcCommandRoute.DATA_CALL in calls:
            if self._data_call is None:
                raise UnsupportedError("a talkback command on the data call, and no data call")
            placing = asyncio.ensure_future(self._data_call())
            talk.placing = placing
            try:
                done, _ = await asyncio.wait({placing}, timeout=TALK_DATA_CALL_TIMEOUT)
            finally:
                if not placing.done():
                    await cancel_and_reap([placing], _LOGGER, f"{self._log_name}: {_PLACING}")
            if not done:
                raise DeviceTimeoutError(
                    f"the RTC data call for talkback was not up within {TALK_DATA_CALL_TIMEOUT:g}s"
                )
            if placing.cancelled():
                raise UnsupportedError(talk.speaker.closed_reason or TALK_ENDED)
            senders[RtcCommandRoute.DATA_CALL] = placing.result()
        return senders

    async def _command(self, recipe: Recipe, sender: CommandSender, *, starting: bool) -> None:
        """Send ``recipe`` and wait for the device's answer to it; a start refused with -114
        raises :class:`~..exceptions.TalkbackBusyError`."""
        channel = self._target[1]
        try:
            await sender.request(
                recipe.cmd,
                recipe.plaintext(channel),
                channel=channel,
                timeout=REPLY_TIMEOUT,
                own_answer=True,
            )
        except CommandRejectedError as err:
            if starting and err.code == RESULT_DEV_BUSY:
                raise TalkbackBusyError(
                    recipe.sub_cmd or recipe.cmd,
                    err.code,
                    "another client is talking",
                    from_result=True,
                ) from err
            raise

    def _packets(self, talk: _Talk) -> int:
        """The packets ``talk`` sent so far."""
        return self._sender.packets - talk.packets_before

    def _log_end(self, talk: _Talk) -> None:
        _LOGGER.info(
            "%s: talkback on channel %d ended: %d audio packets sent (%d bytes), %s",
            self._log_name,
            self._target[1],
            self._packets(talk),
            self._sender.payload_bytes - talk.bytes_before,
            "the device reported receiving the client's audio"
            if talk.heard
            else "the device had reported none of them yet",
        )

    def rtcp(self, packet: bytes) -> None:
        """Take one inbound RTCP packet. A report on the client's audio shows the talk
        heard when its sequence number moved on since the last one and is that of a packet the
        talk sent; 0 is what a device that received nothing reports."""
        highest = reported_sequence(packet, self._sender.ssrc)
        if not highest or highest == self._last_report:
            return
        self._last_report = highest
        talk = self._talk
        if talk is not None and (highest - talk.first) & 0xFFFF < self._packets(talk):
            talk.heard = True

    def _end_talk(self, reason: str) -> asyncio.Task[None] | None:
        """Close the speaker of the talk under way with ``reason`` and send its stop; the
        task that sends it. None without a talk, and for one that sent no start yet: it
        sends none any more."""
        talk = self._talk
        if talk is None:
            return None
        if talk.lease is None:
            talk.speaker.close(reason)
            if talk.placing is not None:
                talk.placing.cancel()
            self._release(talk)
            return None
        return talk.lease.end(reason)

    def connection_lost(self) -> None:
        """The live call's connection ended: end the talk now, before another view can start
        one."""
        self._end_talk(VIEW_LOST)

    async def end(self) -> None:
        """End the talk under way before the live view stops: the speaker closes and the
        stop goes out (its failure is logged; the talk's own exit raises it)."""
        self._ended = True
        stopping = self._end_talk(VIEW_CLOSED)
        if stopping is None:
            return
        await asyncio.wait({stopping})
        if not stopping.cancelled() and isinstance(err := stopping.exception(), EufySecurityError):
            _LOGGER.debug("%s: talkback stop failed: %s", self._log_name, err)

    def abandon(self) -> None:
        """Close the speaker of a view that ends without its live stop; no talkback stop is
        sent. A data call being placed for the talk goes on: a 480 to it is what may end the
        view, and the talk raises it."""
        self._ended = True
        talk = self._talk
        if talk is None:
            return
        if talk.lease is not None:
            talk.lease.abandon(VIEW_CLOSED)
        talk.speaker.close(VIEW_CLOSED)
        self._release(talk)


__all__ = [
    "REPLY_TIMEOUT",
    "TALK_DATA_CALL_TIMEOUT",
    "RtcAudioSender",
    "RtcTalkback",
    "RtcTalkbackSpeaker",
    "reported_sequence",
    "talks_freed",
]
