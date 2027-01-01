"""The RTCP feedback of a live call: key frame requests and receiver reports.

:class:`MediaFeedback` watches the video a :class:`~.live_media.RtcMediaReceiver` takes and
sends what the eufy app's player sends for it, each time one compound RTCP packet, plain over
the call's ICE as all of a live call's packets (so with no SRTCP index to keep):

- a receiver report (RFC 3550 section 6.4.2) with one block per video SSRC heard in the last
  :data:`REPORT_STALE` (fraction and total lost, highest sequence number, jitter, the last
  sender report and its age), about every :data:`REPORT_INTERVAL`;
- in front of the next part, when the picture cannot go on, a picture loss indication (PLI,
  RFC 4585 section 6.3.1) for the video's SSRC: the request for a new keyframe;
- a receiver estimated maximum bitrate (REMB): :data:`REMB_BITRATE` for the SSRCs of the
  report, halved when packets were lost, down to :data:`REMB_FLOOR`. The first one goes out at once and is repeated every :data:`EARLY_INTERVAL` until
  video comes, so the sender knows it before it paces the first keyframe;
- a receiver reference time (RFC 3611 section 4.4).

A keyframe is asked for at once when the receiver begins to wait for one (packets lost, a
keyframe without its parameter sets or one that does not open), again every
:data:`KEYFRAME_WAIT` while it waits, and after :data:`FRAME_WAIT` without a frame while it does
not; never twice within :data:`KEYFRAME_WAIT`, and on the timers only while video packets
arrive and no keyframe is arriving. The app has lost packets sent again first (NACK) and asks for
a keyframe when that fails; the client sends no NACK, so it asks as soon as the packets are given
up. NACK and transport-wide congestion feedback are not sent, nor reports on the audio.
The REMB names no measured bitrate (library choice), so a path that cannot carry the first one
loses packets until it is lowered; after :data:`REMB_RISE` without a loss it doubles again, up to
:data:`REMB_BITRATE`. Without any, an NVR S4 Max
(T8N00) paces a keyframe over 0.6 s or more, and a large one does not come whole at the start of a
view; with one that comes only after the first video packet, the first two still do not (reported).
Declared (eufy app); see ``docs/protocol/rtc-signaling.md`` § Feedback.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
import struct
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Iterator
from typing import Final

from ..exceptions import EufySecurityError
from .live_media import VIDEO_CLOCK_HZ, RtcMediaReceiver
from .media import RtpPacket
from .reorder import MAX_SSRCS

_LOGGER = logging.getLogger(__name__)

FEEDBACK_SSRC: Final = 1
"""The sender SSRC of the feedback: the eufy app's for a client that sends no video."""
REPORT_INTERVAL: Final = 1.0
"""The mean time between two receiver reports once video came; each wait is 0.5 to 1.5 of it."""
EARLY_INTERVAL: Final = 0.1
"""The time between two reports before the first video packet (library choice)."""
EARLY_PERIOD: Final = 20.0
"""How long from the connection on the reports go out every :data:`EARLY_INTERVAL` without video;
then they wait as they do once video came."""
REPORT_STALE: Final = 8.0
"""An SSRC silent this long is left out of the reports."""
KEYFRAME_WAIT: Final = 0.2
"""How often a keyframe is asked for while the receiver waits for one."""
FRAME_WAIT: Final = 3.0
"""How long no frame may come before a keyframe is asked for."""
VIDEO_ACTIVE: Final = 5.0
"""Without a video packet for this long no keyframe is asked for."""
MAX_SEQUENCE_JUMP: Final = 450
"""A sequence number further than this from the highest counts as a stray packet, or, when the
next one follows it, as a sender that restarted its numbering."""
_MAX_JITTER_TICKS: Final = 5 * VIDEO_CLOCK_HZ
"""A larger transit difference (a clock that jumped) is left out of the jitter."""

RTCP_SR: Final = 200
RTCP_RR: Final = 201
RTCP_PSFB: Final = 206
RTCP_XR: Final = 207
_PLI: Final = 1
_REMB: Final = 15
REMB_BITRATE: Final = 20_000_000
"""The bandwidth, in bits per second, the client says it can take (library choice, not measured:
above what a 4K camera sends; the eufy app measures it, at most 30 Mbit/s)."""
REMB_FLOOR: Final = 1_250_000
"""The lowest bandwidth the client names (library choice): about what an NVR S4 Max spreads a
keyframe over without a REMB (0.6 s for one of 100 packets)."""
REMB_HOLD: Final = 0.5
"""The least time between two halvings: packets lost before the sender knew the last one do not
lower it again."""
REMB_RISE: Final = 10.0
"""The time without a loss after which the bandwidth doubles again, up to :data:`REMB_BITRATE`."""
_REMB_MANTISSA_BITS: Final = 18
_NTP_EPOCH: Final = 2_208_988_800
"""Seconds from the NTP epoch (1900) to the Unix one."""


class Reception:
    """What arrived of one video SSRC, for its report blocks (RFC 3550 appendix A.3, A.8)."""

    def __init__(self) -> None:
        self._first = True
        self._highest = 0
        self._reported_highest = 0
        self._lost = 0
        self._reported_lost = 0
        self._stray: int | None = None
        self._jitter_q4 = 0
        self._last_rtp = 0
        self._last_at = 0.0
        self.heard = 0.0
        """When its last packet came."""

    def packet(self, sequence: int, timestamp: int, now: float) -> None:
        """Count a packet with the 16-bit ``sequence`` and the 90 kHz ``timestamp``."""
        self.heard = now
        self._lost -= 1
        if self._first:
            self._highest = self._reported_highest = sequence - 1
        index = self._highest + (sequence - self._highest + 0x8000) % 0x10000 - 0x8000
        if self._stray is not None:
            follows = sequence == (self._stray + 1) & 0xFFFF
            self._stray = None
            self._lost -= 1
            if follows:  # restarted at the stray packet: both came
                self._highest = self._reported_highest = index - 2
        if abs(index - self._highest) > MAX_SEQUENCE_JUMP:
            self._stray = sequence
            self._lost += 1
            return
        if index <= self._highest:  # late or a duplicate
            return
        self._lost += index - self._highest
        self._highest = index
        if not self._first and timestamp != self._last_rtp:
            transit = round((now - self._last_at) * VIDEO_CLOCK_HZ)
            step = (timestamp - self._last_rtp + 0x80000000) % 0x100000000 - 0x80000000
            if (off := abs(transit - step)) < _MAX_JITTER_TICKS:
                self._jitter_q4 += ((off << 4) - self._jitter_q4 + 8) >> 4
        self._first = False
        self._last_rtp = timestamp
        self._last_at = now

    def block(self, ssrc: int, sender_report: tuple[int, float] | None, now: float) -> bytes:
        """The report block on ``ssrc``; its fraction lost counts from the last block.
        ``sender_report``: the middle 32 bits of the last one's NTP time and when it came."""
        expected = self._highest - self._reported_highest
        lost = self._lost - self._reported_lost
        # A restart of the numbers keeps losses not reported yet: more than are expected.
        fraction = min(255, 255 * lost // expected) if expected > 0 and lost > 0 else 0
        self._reported_highest = self._highest
        self._reported_lost = self._lost
        ntp, came = (0, now) if sender_report is None else sender_report
        return struct.pack(
            "!IIIIII",
            ssrc,
            fraction << 24 | min(max(self._lost, 0), 0x7FFFFF),
            self._highest & 0xFFFFFFFF,
            self._jitter_q4 >> 4,
            ntp,
            round((now - came) * 0x10000) & 0xFFFFFFFF,
        )


def receiver_report(blocks: list[bytes]) -> bytes:
    """An RTCP receiver report with ``blocks`` (:meth:`Reception.block`)."""
    return (
        struct.pack("!BBHI", 0x80 | len(blocks), RTCP_RR, 1 + 6 * len(blocks), FEEDBACK_SSRC)
    ) + b"".join(blocks)


def picture_loss(ssrc: int) -> bytes:
    """A picture loss indication: the request for a keyframe of the video ``ssrc``."""
    return struct.pack("!BBHII", 0x80 | _PLI, RTCP_PSFB, 2, FEEDBACK_SSRC, ssrc)


def bandwidth_estimate(ssrcs: list[int], bitrate: int) -> bytes:
    """A receiver estimated maximum bitrate (REMB, draft-alvestrand-rmcat-remb-03): the
    ``bitrate`` the client can take over all of ``ssrcs``."""
    exponent = max(0, bitrate.bit_length() - _REMB_MANTISSA_BITS)
    return struct.pack(
        f"!BBHII4sI{len(ssrcs)}I",
        0x80 | _REMB,
        RTCP_PSFB,
        4 + len(ssrcs),
        FEEDBACK_SSRC,
        0,
        b"REMB",
        len(ssrcs) << 24 | exponent << _REMB_MANTISSA_BITS | bitrate >> exponent,
        *ssrcs,
    )


def reference_time(unix_time: float) -> bytes:
    """An extended report with the receiver reference time ``unix_time`` (seconds)."""
    ntp = int((unix_time + _NTP_EPOCH) * 0x100000000) & 0xFFFFFFFFFFFFFFFF
    return struct.pack("!BBHIBBHQ", 0x80, RTCP_XR, 4, FEEDBACK_SSRC, 4, 0, 2, ntp)


def sender_reports(datagram: bytes) -> Iterator[tuple[int, int]]:
    """The SSRC and the middle 32 bits of the NTP time of each sender report in a compound
    RTCP ``datagram``, up to its first malformed packet."""
    at = 0
    while at + 4 <= len(datagram) and datagram[at] >> 6 == 2:
        end = at + 4 * (int.from_bytes(datagram[at + 2 : at + 4]) + 1)
        if end > len(datagram):
            return
        if datagram[at + 1] == RTCP_SR and end - at >= 28:
            ssrc, ntp = struct.unpack_from("!IQ", datagram, at + 4)
            yield ssrc, ntp >> 16 & 0xFFFFFFFF
        at = end


class MediaFeedback:
    """The feedback on the video ``receiver`` takes, sent through ``send`` by :meth:`run`.

    The stream hands it every RTCP datagram (:meth:`rtcp`) and tells it after every other one
    whether frames came out (:meth:`fed`); the receiver reports each video packet itself.
    """

    def __init__(
        self,
        send: Callable[[bytes], Awaitable[None]],
        receiver: RtcMediaReceiver,
        *,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
        rng: random.Random | None = None,
    ) -> None:
        self._send = send
        self._receiver = receiver
        self._clock = clock
        self._wall_clock = wall_clock
        self._rng = rng or random.Random()  # spreads the reports only
        self._reception: OrderedDict[int, Reception] = OrderedDict()
        self._sender_reports: OrderedDict[int, tuple[int, float]] = OrderedDict()
        now = clock()
        self._report_at = now
        self._early_until = now + EARLY_PERIOD
        self._frame_at = now
        """When the wait for a frame began: the last frame, request or elapsed wait."""
        self._asked_at: float | None = None
        self._video: tuple[int, float] | None = None
        """The SSRC and time of the last video packet."""
        self._keyframe_at: float | None = None
        """When the last packet of a keyframe came."""
        self._breaks = 0
        self._broken = False
        self._bitrate = REMB_BITRATE
        self._lost = 0
        self._lowered_at: float | None = None
        self._steady_since = now
        self._wake = asyncio.Event()
        receiver.on_video = self.video

    def video(self, packet: RtpPacket, keyframe: bool) -> None:
        """Take note of a video packet; ``keyframe``: it carries part of one."""
        now = self._clock()
        self._video = (packet.ssrc, now)
        if keyframe:
            self._keyframe_at = now
        reception = self._reception.pop(packet.ssrc, None) or Reception()
        self._reception[packet.ssrc] = reception
        if len(self._reception) > MAX_SSRCS:
            self._reception.popitem(last=False)
        reception.packet(packet.sequence, packet.timestamp, now)

    def rtcp(self, datagram: bytes) -> None:
        """Take the sender reports of an inbound RTCP datagram."""
        for ssrc, ntp in sender_reports(datagram):
            self._receiver.stats.sender_reports += 1
            self._sender_reports.pop(ssrc, None)
            self._sender_reports[ssrc] = (ntp, self._clock())
            if len(self._sender_reports) > MAX_SSRCS:
                self._sender_reports.popitem(last=False)

    def fed(self, *, frames: bool) -> None:
        """The receiver took a datagram; ``frames``: it completed some."""
        if frames:
            self._frame_at = self._clock()
        if self._receiver.breaks != self._breaks:
            self._breaks = self._receiver.breaks
            if self._receiver.waiting:
                self._broken = True
                self._wake.set()

    def _wait(self) -> float:
        return KEYFRAME_WAIT if self._receiver.waiting else FRAME_WAIT

    def take_request(self, now: float) -> int | None:
        """The video SSRC to ask a keyframe of at ``now``; None: ask for none."""
        broken, self._broken = self._broken, False
        elapsed = now >= self._frame_at + self._wait()
        if elapsed:
            self._frame_at = now
        if self._video is None:
            return None
        ssrc, heard = self._video
        arriving = self._keyframe_at is not None and now - self._keyframe_at < KEYFRAME_WAIT
        due = elapsed and now - heard < VIDEO_ACTIVE and not arriving
        if not (broken or due):
            return None
        if self._asked_at is not None and now - self._asked_at < KEYFRAME_WAIT:
            return None
        self._asked_at = self._frame_at = now
        return ssrc

    def estimate(self, now: float) -> int:
        """The bitrate to name at ``now``: half the last one when packets were lost since."""
        lost, self._lost = self._receiver.stats.lost > self._lost, self._receiver.stats.lost
        held = self._lowered_at is not None and now - self._lowered_at < REMB_HOLD
        if lost and not held:
            self._bitrate = max(REMB_FLOOR, self._bitrate // 2)
            self._lowered_at = now
        if lost:
            self._steady_since = now
        elif now - self._steady_since >= REMB_RISE:
            self._bitrate = min(REMB_BITRATE, self._bitrate * 2)
            self._steady_since = now
        return self._bitrate

    def compound(self, now: float, ask: int | None) -> bytes:
        """The compound packet at ``now``, with a keyframe request to SSRC ``ask``."""
        heard = [
            ssrc
            for ssrc, reception in self._reception.items()
            if now - reception.heard < REPORT_STALE
        ]
        blocks = [
            self._reception[ssrc].block(ssrc, self._sender_reports.get(ssrc), now) for ssrc in heard
        ]
        request = b"" if ask is None else picture_loss(ask)
        estimate = bandwidth_estimate(heard, self.estimate(now))
        return receiver_report(blocks) + request + estimate + reference_time(self._wall_clock())

    async def run(self) -> None:
        """Send the feedback until cancelled; a send that fails is logged at DEBUG."""
        while True:
            self._wake.clear()
            now = self._clock()
            ask = self.take_request(now)
            if ask is not None or now >= self._report_at:
                self._report_at = now + (
                    EARLY_INTERVAL
                    if self._video is None and now < self._early_until
                    else REPORT_INTERVAL * self._rng.uniform(0.5, 1.5)
                )
                try:
                    await self._send(self.compound(now, ask))
                except (EufySecurityError, OSError) as err:
                    _LOGGER.debug("RTC media feedback not sent: %s", err)
                else:
                    self._receiver.stats.reports_sent += 1
                    self._receiver.stats.keyframes_requested += ask is not None
            due = min(self._report_at, self._frame_at + self._wait()) - self._clock()
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(max(0.0, due)):
                    await self._wake.wait()


__all__ = ["MediaFeedback"]
