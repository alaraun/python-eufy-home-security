"""How many live views of different cameras a station carries at once: what
`eufy-security diagnose live-views` measures.

:func:`async_test_live_views` opens live views of a station's cameras one after the other, each
on a signaling login of its own (:class:`~.live_call.RtcLiveOpener`, an app id per place:
:func:`view_app_id`), and keeps them open together. A step asks for one camera, then watches
every open view for a while: pictures, lost packets, the longest gap (:class:`ViewMeasure`).
The number grows until the cameras or :attr:`ViewLimits.max_views` are used up, a running view
ends, or a second ask fails: the first failed ask of a run is followed by one more, for the same
camera when the station was busy (486; a call that just ended elsewhere can still count there,
so at least :data:`BUSY_PAUSE` later), else for the next camera. Then the views stay open for
:attr:`ViewLimits.app_seconds`, in which the user opens a camera in the eufy app, and all of
them close.

The views show the fixed lens and are opened and stopped as any live view of the library
(:meth:`~..station.Station.rtc_live_request`). Pictures and sound are counted and dropped. No
setting is changed, and no cloud request is made: a signaling login proves the station's own
identity from the device list. However the run ends, a cancel included, every view gets its live
stop where a close sends one, and every call and login is closed before it returns.

The report (:meth:`LiveViewsReport.as_dict`) names models, firmware versions and redacted
serials (:func:`~.._logging.redact_serial`), an error by its class and code; no address, account,
app id or device name. See ``docs/how-to/diagnose-rtc.md``.
"""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import logging
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
from functools import partial
from typing import TYPE_CHECKING, Any, Final

from .._logging import error_fields, redact_serial
from ..devices.live_open import LiveRoute
from ..devices.live_view import LensView
from ..devices.webrtc import app_webrtc_only, route_device
from ..exceptions import (
    CallRefusedError,
    CommunicationError,
    EufySecurityError,
    UnsupportedError,
)
from ..p2p.media import MediaKind
from ..p2p.session import CommandIdentity
from ._tasks import log_failure
from .client import Call
from .codec import ResponseCode
from .config import RtcConfig
from .failover import notable_answers
from .ice import IceAgent, require_aioice
from .live_call import LiveRequest, RtcLiveOpener
from .live_stream import RtcLiveStream
from .session import _finish
from .signaling import CallEventKind

if TYPE_CHECKING:
    from ..station import Station

_LOGGER = logging.getLogger(__name__)

DEFAULT_VIEWS: Final = 5
"""Views opened together by default."""
MAX_VIEWS: Final = 6
"""The most views one run opens together."""
DEFAULT_SECONDS: Final = 30.0
MAX_SECONDS: Final = 120.0
DEFAULT_APP_SECONDS: Final = 60.0
MAX_APP_SECONDS: Final = 300.0
VIEW_OPEN_LIMIT: Final = 45.0
"""Seconds a view may take from its signaling login to its first picture."""
BUSY_PAUSE: Final = 20.0
"""The least time between a busy answer and the second ask (library choice)."""
_USUAL_OPEN: Final = 5.0
_CLOSE_TIME: Final = 30.0
_MAX_ANSWERS: Final = 8
"""Answers kept of one call."""
_CLOSING: Final = "closing a live view of the test"


class ViewAnswer(StrEnum):
    """What came of asking for one camera."""

    PICTURE = "picture"
    BUSY = "busy"
    """The station refused the call with 486."""
    REFUSED = "refused"
    """It refused the call with another code, or hung up before it answered (no code)."""
    NOT_CONNECTED = "not_connected"
    """No connection within the time a view gets, whether the station answered the call or
    not (:attr:`StepReport.answers`)."""
    NO_PICTURE = "no_picture"
    """The call connected and brought no picture."""
    ERROR = "error"
    """Anything else, before the call connected."""


class ViewEnd(StrEnum):
    """What a view ended with."""

    CLOSED = "closed"
    """The test closed it."""
    HUNG_UP = "hung_up"
    """The station hung up."""
    UNAVAILABLE = "unavailable"
    """The station ended the running call with 480."""
    SILENT = "silent"
    """No picture came any more (:data:`~.live_stream.IDLE_TIMEOUT`)."""
    LOST = "lost"
    """The connection broke off without a word from the station."""
    ERROR = "error"


class StopReason(StrEnum):
    """Why no further view was opened."""

    MAXIMUM = "maximum"
    NO_MORE_CAMERAS = "no_more_cameras"
    NOT_OPENED = "not_opened"
    """The camera asked last did not open."""
    VIEW_ENDED = "view_ended"
    """An open view ended by itself."""


@dataclass(frozen=True, slots=True, kw_only=True)
class ViewLimits:
    """How far a run goes."""

    max_views: int = DEFAULT_VIEWS
    seconds: float = DEFAULT_SECONDS
    """How long each step watches the open views."""
    app_seconds: float = DEFAULT_APP_SECONDS
    """How long the views stay open for a try in the eufy app; 0: no such try."""

    @property
    def usual_time(self) -> float:
        """Seconds a run on one station takes when each camera opens fast."""
        return (self.max_views + 1) * (_USUAL_OPEN + self.seconds) + self.app_seconds

    @property
    def longest_time(self) -> float:
        """Seconds it takes at most: every ask, the two that may fail included, uses its whole
        time."""
        asks = (self.max_views + 1) * (VIEW_OPEN_LIMIT + self.seconds)
        return asks + max(0.0, BUSY_PAUSE - self.seconds) + self.app_seconds + _CLOSE_TIME


@dataclass(frozen=True, slots=True)
class CameraReport:
    """A camera of the run; ``number`` names it in the rest of the report."""

    number: int
    serial: str
    product_code: str | None
    firmware: str | None
    battery: bool | None
    """Whether the model has a battery (:meth:`~..station.Station.has_battery`); None:
    unknown."""


@dataclass(frozen=True, slots=True)
class ViewCamera:
    """A camera to open, with its serial (which no report holds)."""

    report: CameraReport
    device_sn: str = dataclasses.field(repr=False)


@dataclass(frozen=True, slots=True)
class ViewMeasure:
    """One view over one step: from the step's beginning (a new view: from its first picture)
    to its end, or to the view's last picture when it ended meanwhile."""

    camera: int
    seconds: float
    pictures: int
    pictures_per_s: float
    packets: int
    lost_packets: int
    longest_gap_s: float
    ended: ViewEnd | None = None
    """What it ended with during the step; None: it is still open."""


@dataclass(frozen=True, slots=True)
class AnswerReport:
    """An answer to a call of one ask."""

    call: int
    """Which call, from 1: an unanswered one is placed again."""
    code: int
    """100: the signaling server took the call; 200: the station did; else a refusal."""
    after_s: float
    """Seconds after that call."""


@dataclass(frozen=True, slots=True)
class StepReport:
    """One step: a camera was asked for (``camera``; None: the time for the eufy app), then
    the open views were watched."""

    camera: int | None
    answer: ViewAnswer | None
    code: int | None = None
    """The code the station refused with."""
    error: str | None = None
    """The error's class."""
    answers: tuple[AnswerReport, ...] = ()
    """What came back for the call, in order; empty: nothing did."""
    asked_ended: ViewEnd | None = None
    """What the station ended the asked call with when it brought no picture."""
    picture_after_s: float | None = None
    relayed: bool | None = None
    """Whether the view's connection runs over eufy's relay; None: unknown."""
    second_ask: bool = False
    """Whether it follows a failed ask."""
    views: tuple[ViewMeasure, ...] = ()
    still_open: int = 0


@dataclass(frozen=True, slots=True)
class ViewEnding:
    """How a view that showed a picture ended, and the seconds from its first picture to its
    last."""

    camera: int
    ended: ViewEnd
    after_s: float
    error: str | None = None


@dataclass(frozen=True, slots=True)
class LiveViewsReport:
    """The whole run on one station."""

    station: str
    product_code: str | None
    firmware: str | None
    cameras: tuple[CameraReport, ...]
    steps: tuple[StepReport, ...]
    app_try: StepReport | None
    """The time for the eufy app; None when it was left out or no view was open."""
    endings: tuple[ViewEnding, ...]
    most_together: int
    """The most views open together at the end of a step."""
    stopped_by: StopReason

    def as_dict(self) -> dict[str, Any]:
        """The report as JSON-safe data."""
        return dataclasses.asdict(self)


@dataclass(frozen=True, slots=True)
class Asking:
    """Progress: the run asks for a camera."""

    camera: CameraReport
    open_views: int
    second_ask: bool


@dataclass(frozen=True, slots=True)
class AppTry:
    """Progress: the time for the eufy app begins."""

    seconds: float
    open_views: int


type Progress = Callable[[Asking | StepReport | AppTry], None]


def view_app_id(install_id: str, place: int) -> str:
    """The app id of the signaling login of view ``place``: derived from this install's id and
    as long, the same in every run, another one per place (a station ends one live call for the
    next of the same app id)."""
    digest = hashlib.sha256(f"live view {place} of {install_id}".encode()).hexdigest()
    return digest[: len(install_id)]


def view_stations(stations: Iterable[Station]) -> list[Station]:
    """The stations a run without a named one tests: reached by the eufy app only over WebRTC,
    with cameras behind them it streams that way."""
    return [s for s in stations if app_webrtc_only(route_device(s.device)) and view_cameras(s)]


def view_cameras(station: Station, wanted: Sequence[str] = ()) -> tuple[ViewCamera, ...]:
    """The cameras behind ``station`` whose live view runs on a WebRTC live call, each once:
    those with a battery last, or only the serials ``wanted`` in that order."""
    found = {
        d.device_sn: d
        for d in station.sub_devices
        if d.channel is not None and station.live_route(d.device_sn) is LiveRoute.RTC_CALL
    }
    battery = {serial: station.has_battery(serial) for serial in found}
    if wanted:
        order = [serial for serial in dict.fromkeys(wanted) if serial in found]
    else:
        order = sorted(found, key=lambda serial: (battery[serial] is True, battery[serial] is None))
    return tuple(
        ViewCamera(
            CameraReport(
                number=number,
                serial=redact_serial(serial),
                product_code=found[serial].product_code,
                firmware=found[serial].main_sw_version,
                battery=battery[serial],
            ),
            serial,
        )
        for number, serial in enumerate(order, 1)
    )


class _View:
    """One live view on its own signaling login."""

    def __init__(
        self, camera: int, opener: Callable[[Callable[[Call], None]], RtcLiveOpener]
    ) -> None:
        self.camera = camera
        self._calls: list[Call] = []
        self._opener = opener(self._calls.append)
        self._loop = asyncio.get_running_loop()
        self._stream: RtcLiveStream | None = None
        self._reader: asyncio.Task[None] | None = None
        self._shown = asyncio.Event()
        """Set at the first picture, or when the stream ended before it."""
        self._ended: ViewEnd | None = None
        self._error: Exception | None = None
        self._first = self._last = self._since = 0.0
        self._pictures = 0
        self._gap = 0.0
        self._packets = self._lost = 0
        self.has_shown = False

    @property
    def open(self) -> bool:
        return self.has_shown and self._stream is not None and not self._stream.closed

    @property
    def reader(self) -> asyncio.Task[None] | None:
        return self._reader

    async def show(self, request: LiveRequest) -> StepReport:
        """Open the view and wait for its first picture."""
        asked = self._loop.time()
        error: Exception | None = None
        try:
            async with asyncio.timeout(VIEW_OPEN_LIMIT):
                self._stream = await self._opener.open(
                    channel=request.channel,
                    open_command=request.open_command,
                    stop_command=request.stop_command,
                    encrypted=request.encrypted,
                    sealed=request.sealed,
                )
                self._reader = self._loop.create_task(self._read(self._stream))
                await self._shown.wait()
        except Exception as exc:  # whatever it is, the other views and the report go on
            error = exc
        if self.has_shown:
            after = round(self._first - asked, 1)
            pair = None if self._stream is None else self._stream.selected_pair
            return StepReport(
                self.camera,
                ViewAnswer.PICTURE,
                answers=self._answers(),
                picture_after_s=after,
                relayed=None if pair is None else "relay" in pair,
            )
        error = error or self._error
        name, code = (None, None) if error is None else error_fields(error)
        answer = self._failure(error)
        ended = self._station_end() if answer is ViewAnswer.NO_PICTURE else None
        return StepReport(
            self.camera, answer, code, name, answers=self._answers(), asked_ended=ended
        )

    def _answers(self) -> tuple[AnswerReport, ...]:
        return tuple(
            AnswerReport(number, code, round(after / 1000, 2))
            for number, call in enumerate(self._calls, 1)
            for code, after in notable_answers(call.answers, _MAX_ANSWERS)
        )

    def _failure(self, error: Exception | None) -> ViewAnswer:
        if isinstance(error, CallRefusedError):
            busy = error.code == ResponseCode.BUSY
            return ViewAnswer.BUSY if busy else ViewAnswer.REFUSED
        if self._opener.last_call_stats() is not None:
            return ViewAnswer.NO_PICTURE
        return ViewAnswer.NOT_CONNECTED if isinstance(error, TimeoutError) else ViewAnswer.ERROR

    def _station_end(self) -> ViewEnd | None:
        """What the station ended the call with; None when it did not."""
        by = self._calls[-1].ended_by if self._calls else None
        if by is None:
            return None
        return ViewEnd.HUNG_UP if by is CallEventKind.HANGUP else ViewEnd.UNAVAILABLE

    async def _read(self, stream: RtcLiveStream) -> None:
        """Count the pictures until the stream ends, and note why it did."""
        try:
            async for frame in stream:
                if frame.kind is MediaKind.VIDEO:
                    self._picture()
            self._ended = ViewEnd.SILENT if stream.ended else ViewEnd.CLOSED
        except EufySecurityError as exc:
            self._error = exc
            broken = ViewEnd.LOST if isinstance(exc, CommunicationError) else ViewEnd.ERROR
            self._ended = self._station_end() or broken
        except Exception as exc:
            self._error, self._ended = exc, ViewEnd.ERROR
        finally:
            self._shown.set()

    def _picture(self) -> None:
        now = self._loop.time()
        if not self.has_shown:
            self.has_shown = True
            self._first = self._last = now
            self.begin(now)
            self._shown.set()
        self._pictures += 1
        self._gap = max(self._gap, now - self._last)
        self._last = now

    def begin(self, now: float) -> None:
        """Measure from ``now`` on."""
        self._since, self._pictures, self._gap = now, 0, 0.0
        if self._stream is not None:
            stats = self._stream.receive_stats
            self._packets, self._lost = stats.media_packets, stats.lost

    async def measure(self, now: float) -> ViewMeasure:
        """The view from :meth:`begin` to ``now``. Waits until a view that ended meanwhile
        has closed."""
        is_open = self.open
        until = now if is_open else max(self._last, self._since)
        gap = max(self._gap, now - self._last) if is_open else self._gap
        seconds, pictures = until - self._since, self._pictures
        stats = None if self._stream is None else self._stream.receive_stats
        packets = 0 if stats is None else stats.media_packets - self._packets
        lost = 0 if stats is None else stats.lost - self._lost
        if not is_open and self._reader is not None:
            await asyncio.wait({self._reader})
        return ViewMeasure(
            camera=self.camera,
            seconds=round(seconds, 1),
            pictures=pictures,
            pictures_per_s=round(pictures / seconds, 1) if seconds > 0 else 0.0,
            packets=packets,
            lost_packets=lost,
            longest_gap_s=round(gap, 1),
            ended=None if is_open else self._ended,
        )

    def ending(self) -> ViewEnding:
        """How the view ended, once :meth:`close` ran."""
        error = None if self._error is None else error_fields(self._error)[0]
        after = round(self._last - self._first, 1)
        return ViewEnding(self.camera, self._ended or ViewEnd.CLOSED, after, error)

    async def close(self) -> None:
        """Stop and close the view (with its live stop while it is up), then its login."""
        try:
            if self._stream is not None:
                await self._stream.aclose()
            if self._reader is not None:  # it ends with the stream
                await asyncio.wait({self._reader})
        finally:
            await self._opener.close()


class _Run:
    """The state of one station's run."""

    def __init__(
        self,
        station: Station,
        cameras: Sequence[ViewCamera],
        limits: ViewLimits,
        *,
        account_id: str,
        opener: Callable[[int, Callable[[Call], None]], RtcLiveOpener],
        progress: Progress,
    ) -> None:
        self._station = station
        self._cameras = cameras
        self._limits = limits
        self._account_id = account_id
        self._opener = opener
        self._progress = progress
        self._loop = asyncio.get_running_loop()
        self._views: list[_View] = []
        self._steps: list[StepReport] = []
        self._app_try: StepReport | None = None
        self._stopped_by = StopReason.NO_MORE_CAMERAS

    def _open_views(self) -> list[_View]:
        return [view for view in self._views if view.open]

    async def grow(self) -> None:
        """Open view after view until one of the reasons to stop (:class:`StopReason`)."""
        waiting = list(self._cameras)
        second = False
        while True:
            before = self._open_views()
            if len(before) >= self._limits.max_views:
                self._stopped_by = StopReason.MAXIMUM
                return
            if not waiting:
                self._stopped_by = StopReason.NO_MORE_CAMERAS
                return
            camera = waiting.pop(0)
            failed_before = second and self._steps[-1].answer is not ViewAnswer.PICTURE
            step = await self._ask(camera, before, second_ask=failed_before, last=second)
            if len(self._open_views()) < len(self._views):
                self._stopped_by = StopReason.VIEW_ENDED
                return
            if step.answer is ViewAnswer.PICTURE:
                continue
            if step.answer is ViewAnswer.BUSY:
                waiting.insert(0, camera)
            if second or not waiting:
                self._stopped_by = StopReason.NOT_OPENED
                return
            second = True

    async def _ask(
        self, camera: ViewCamera, before: list[_View], *, second_ask: bool, last: bool
    ) -> StepReport:
        """One step: ask for ``camera`` and watch it with the views open ``before``.
        ``last``: no ask follows a failure of this one."""
        self._progress(Asking(camera.report, len(before), second_ask))
        for running in before:
            running.begin(self._loop.time())
        view = _View(camera.report.number, partial(self._opener, len(before) + 1))
        self._views.append(view)
        try:
            request = self._station.rtc_live_request(
                camera.device_sn, self._account_id, lens_view=LensView.MAIN
            )
        except Exception as exc:  # as above
            name = type(exc).__name__
            asked = StepReport(camera.report.number, ViewAnswer.ERROR, error=name)
        else:
            asked = await view.show(request)
        watched = [*before, view]
        if asked.answer is not ViewAnswer.PICTURE:
            try:
                await view.close()
            except Exception as exc:
                _LOGGER.debug("%s failed: %r", _CLOSING, exc)
            self._views.remove(view)
            watched = before
        paused = asked.answer is ViewAnswer.BUSY and not last
        await self._watch(watched, self._limits.seconds, BUSY_PAUSE if paused else 0.0)
        step = await self._measured(replace(asked, second_ask=second_ask), watched)
        self._steps.append(step)
        self._progress(step)
        return step

    async def _watch(self, views: list[_View], seconds: float, at_least: float) -> None:
        """Let ``views`` run for ``seconds``, or until all of them ended; ``at_least`` that
        long either way."""
        began = self._loop.time()
        readers = {view.reader for view in views if view.open and view.reader is not None}
        if readers:
            await asyncio.wait(readers, timeout=max(seconds, at_least))
        await asyncio.sleep(max(0.0, began + at_least - self._loop.time()))

    async def _measured(self, step: StepReport, views: list[_View]) -> StepReport:
        now = self._loop.time()
        measures = await asyncio.gather(*(view.measure(now) for view in views))
        still_open = sum(measure.ended is None for measure in measures)
        return replace(step, views=tuple(measures), still_open=still_open)

    async def app_try(self) -> None:
        """Keep the open views for a try in the eufy app."""
        views = self._open_views()
        if not views or self._limits.app_seconds <= 0:
            return
        self._progress(AppTry(self._limits.app_seconds, len(views)))
        for view in views:
            view.begin(self._loop.time())
        await self._watch(views, self._limits.app_seconds, 0.0)
        self._app_try = await self._measured(StepReport(None, None), views)
        self._progress(self._app_try)

    async def close(self) -> None:
        """Close every view and login; a failing close is logged at DEBUG."""
        tasks = [self._loop.create_task(view.close()) for view in self._views]
        for task in tasks:
            task.add_done_callback(log_failure(_LOGGER, _CLOSING))
        if tasks:
            await asyncio.wait(tasks)

    def report(self) -> LiveViewsReport:
        return LiveViewsReport(
            station=redact_serial(self._station.serial),
            product_code=self._station.device.product_code,
            firmware=self._station.device.main_sw_version,
            cameras=tuple(camera.report for camera in self._cameras),
            steps=tuple(self._steps),
            app_try=self._app_try,
            endings=tuple(view.ending() for view in self._views),
            most_together=max((step.still_open for step in self._steps), default=0),
            stopped_by=self._stopped_by,
        )


async def async_test_live_views(
    station: Station,
    cameras: Sequence[ViewCamera],
    *,
    user_id: str,
    install_id: str,
    account_id: str,
    limits: ViewLimits,
    progress: Progress,
    ice_factory: Callable[[], IceAgent] | None = None,
    signaling_port: int | None = None,
) -> LiveViewsReport:
    """Test how many live views of ``cameras`` (:func:`view_cameras`) ``station`` carries at
    once (see module) and return the report; what the station answers is recorded, never raised.

    ``user_id`` is the account's user id, ``install_id`` this install's id, ``account_id`` the
    station owner's. ``progress`` receives each step as it begins and ends. Raises
    :class:`~..exceptions.MissingDependencyError` without the ``rtc`` extra and
    :class:`~..exceptions.UnsupportedError` for a station whose device-list entry lacks its
    WebRTC inputs, both before anything is sent. ``ice_factory`` and ``signaling_port`` exist
    for tests.
    """
    if ice_factory is None:
        require_aioice()
    config = RtcConfig.from_device(station.device.raw, user_id=user_id, app_id=install_id)
    if config is None:
        raise UnsupportedError(
            f"{redact_serial(station.serial)}: the device list names no WebRTC inputs",
            device_sn=station.serial,
        )

    async def identity() -> CommandIdentity:
        return CommandIdentity(account_id=account_id, user_name="")

    def opener(place: int, on_call: Callable[[Call], None]) -> RtcLiveOpener:
        return RtcLiveOpener(
            replace(config, app_id=view_app_id(install_id, place)),
            identity,
            on_call=on_call,
            ice_factory=ice_factory,
            signaling_port=signaling_port,
        )

    run = _Run(station, cameras, limits, account_id=account_id, opener=opener, progress=progress)
    try:
        await run.grow()
        await run.app_try()
    finally:
        await _finish(asyncio.get_running_loop().create_task(run.close()))
    return run.report()


__all__ = [
    "DEFAULT_APP_SECONDS",
    "DEFAULT_SECONDS",
    "DEFAULT_VIEWS",
    "MAX_APP_SECONDS",
    "MAX_SECONDS",
    "MAX_VIEWS",
    "AnswerReport",
    "AppTry",
    "Asking",
    "CameraReport",
    "LiveViewsReport",
    "StepReport",
    "StopReason",
    "ViewAnswer",
    "ViewCamera",
    "ViewEnd",
    "ViewEnding",
    "ViewLimits",
    "ViewMeasure",
    "async_test_live_views",
    "view_app_id",
    "view_cameras",
    "view_stations",
]
