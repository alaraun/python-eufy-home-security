"""What ``diagnose live-views`` prints: the question before the start, each step and the result
(:mod:`~..rtc.live_views`). Pure: library data in, text out; no serial but a redacted one."""

from __future__ import annotations

import math
from collections.abc import Iterable, Sequence
from dataclasses import replace
from typing import Final

from ..rtc.live_views import (
    AppTry,
    Asking,
    CameraReport,
    LiveViewsReport,
    StepReport,
    StopReason,
    ViewAnswer,
    ViewEnd,
    ViewLimits,
    ViewMeasure,
)
from .render import _table

SLOWER_SHARE: Final = 0.7
"""A view got slower when its pictures per second fall below this share of its first step's."""
STOOD_STILL: Final = 5.0
"""A view stood still when it got no picture for this many seconds."""

ASK: Final = "Start the test? [y/N] "
NOT_STARTED: Final = "Not started. Nothing was sent."

_ENDS: Final = {
    ViewEnd.CLOSED: "closed by the test",
    ViewEnd.HUNG_UP: "the station hung up",
    ViewEnd.UNAVAILABLE: "the station ended it (480)",
    ViewEnd.SILENT: "no more pictures came",
    ViewEnd.LOST: "the connection broke off",
    ViewEnd.ERROR: "an error",
}


def _minutes(seconds: float) -> int:
    return max(1, math.ceil(seconds / 60))


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def _ordinal(number: int) -> str:
    return f"{number}{ {1: 'st', 2: 'nd', 3: 'rd'}.get(number, 'th') }"


def _time(limits: ViewLimits) -> str:
    usual, longest = _minutes(limits.usual_time), _minutes(limits.longest_time)
    return f"about {_count(usual, 'minute')}, at most {longest}"


def introduction(limits: ViewLimits) -> str:
    """What the test does, printed before anything is sent."""
    app = (
        "\n- Then it asks you to open a camera in the eufy app. Have your phone at hand."
        if limits.app_seconds > 0
        else ""
    )
    return (
        "This test opens live views of several cameras of your station at the same time, to\n"
        "find out how many the station can carry.\n"
        "\n"
        f"- It opens up to {_count(limits.max_views, 'camera')}, one after the other, and counts "
        f"the pictures for\n  {limits.seconds:g} seconds each time.{app}\n"
        f"- It takes {_time(limits)}, for each station.\n"
        "- It wakes the cameras. Battery cameras lose a little charge.\n"
        "- It changes no setting and records nothing. No picture or sound is stored.\n"
        "- Close all other live views of this station first: in Home Assistant and in the eufy\n"
        "  app, on every phone.\n"
        "- If the tool has to sign in to eufy again, with an account Home Assistant uses too,\n"
        "  Home Assistant has to sign in again. An account the owner shared the station with\n"
        "  avoids that.\n"
        "- Ctrl+C stops the test and closes every view.\n"
    )


def _named(camera: CameraReport) -> str:
    battery = ", battery" if camera.battery else ""
    return f"camera {camera.number} ({camera.product_code or 'unknown model'}{battery})"


def _station(serial: str, code: str | None, firmware: str | None) -> str:
    return f"{serial} ({code or 'unknown model'}, firmware {firmware or 'unknown'})"


def station_header(
    serial: str,
    code: str | None,
    firmware: str | None,
    cameras: Sequence[CameraReport],
    limits: ViewLimits,
) -> str:
    """The station (``serial`` redacted), its cameras in the order they are asked, and the
    time the run takes with that many."""
    lines = [f"Station {_station(serial, code, firmware)}, cameras in this order:"]
    lines += [f"  {_named(camera)}: {camera.serial}" for camera in cameras]
    if len(cameras) < limits.max_views:
        lines.append(
            f"This test can open {_count(len(cameras), 'camera')} of this station, so no more "
            "views run together."
        )
    fitting = replace(limits, max_views=min(limits.max_views, len(cameras)))
    lines.append(f"It takes {_time(fitting)}.")
    return "\n".join(lines)


def _answer(step: StepReport) -> str:
    """What came of an ask, as said of the view."""
    match step.answer:
        case ViewAnswer.PICTURE:
            path = {None: "", True: " (over eufy's relay)", False: " (direct connection)"}
            return f"showed a picture after {step.picture_after_s:g} s{path[step.relayed]}"
        case ViewAnswer.BUSY:
            return "was refused as busy (486)"
        case ViewAnswer.REFUSED if step.code is None:
            return "was hung up by the station before it began"
        case ViewAnswer.REFUSED:
            return f"was refused with code {step.code}"
        case ViewAnswer.NOT_CONNECTED:
            return "did not connect in time"
        case ViewAnswer.NO_PICTURE:
            why = "" if step.asked_ended is None else f" ({_ENDS[step.asked_ended]})"
            return f"showed no picture{why}"
    return f"failed ({step.error})"


def _measures(views: Iterable[ViewMeasure], cameras: Sequence[CameraReport]) -> list[str]:
    rows = [["camera", "pictures/s", "lost packets", "longest gap", ""]]
    rows += [
        [
            _named(cameras[view.camera - 1]).removeprefix("camera "),
            f"{view.pictures_per_s:.1f}",
            f"{view.lost_packets} of {view.packets + view.lost_packets}",
            f"{view.longest_gap_s:.1f} s",
            "" if view.ended is None else f"ended after {view.seconds:g} s: {_ENDS[view.ended]}",
        ]
        for view in views
    ]
    return _table(rows)


def progress(event: Asking | StepReport | AppTry, cameras: Sequence[CameraReport]) -> str:
    """One step of the run as it begins or ends."""
    if isinstance(event, Asking):
        beside = f" beside {_count(event.open_views, 'open view')}" if event.open_views else ""
        tried = "Second try: opening" if event.second_ask else "Opening"
        return f"\n{tried} {_named(event.camera)}{beside} ..."
    if isinstance(event, AppTry):
        return (
            "\n>>> Now open a camera of this station in the eufy app. "
            f"You have {event.seconds:g} seconds.\n"
            "    Take a camera this test has not opened, if there is one.\n"
            "    Look whether its picture appears and whether it runs smoothly.\n"
            f"    Meanwhile {_count(event.open_views, 'view')} of this test "
            f"{'stays' if event.open_views == 1 else 'stay'} open."
        )
    if event.camera is None:
        said = "The time for the eufy app is over."
    else:
        said = f"Camera {event.camera} {_answer(event)}."
    lines = [f"{said} {_count(event.still_open, 'view')} open."]
    if event.views:
        lines += _measures(event.views, cameras)
    return "\n".join(lines)


def _failed_asks(report: LiveViewsReport) -> list[str]:
    said: list[str] = []
    for step in report.steps:
        if step.camera is None or step.answer is ViewAnswer.PICTURE:
            continue
        place = _ordinal(len(step.views) + 1)
        text = f"the {place}, {_named(report.cameras[step.camera - 1])}, {_answer(step)}"
        if said and said[-1] == text:
            said[-1] = f"{text}, twice"
        else:
            said.append(text)
    return said


def _troubles(report: LiveViewsReport, steps: Iterable[StepReport]) -> list[str]:
    """What happened to open views during ``steps``: an end, a slower or a halted picture."""
    first: dict[int, float] = {}
    for step in report.steps:
        for view in step.views:
            first.setdefault(view.camera, view.pictures_per_s)
    said: dict[tuple[int, str], str] = {}
    for step in steps:
        for view in step.views:
            name = _named(report.cameras[view.camera - 1])
            if view.ended is not None:
                said[view.camera, "ended"] = f"{name} ended ({_ENDS[view.ended]})"
            elif view.longest_gap_s >= STOOD_STILL:
                said[view.camera, "still"] = f"{name} stood still for {view.longest_gap_s:g} s"
            elif view.pictures_per_s < SLOWER_SHARE * first[view.camera]:
                said[view.camera, "slower"] = (
                    f"{name} got slower ({first[view.camera]:.1f} to {view.pictures_per_s:.1f} "
                    f"pictures a second)"
                )
    return list(said.values())


def closing(out: str, reports: Iterable[LiveViewsReport]) -> str:
    """What to do with the report file ``out``."""
    app = (
        "\n- Did the eufy app show a picture, and did it run smoothly?"
        if any(report.app_try is not None for report in reports)
        else ""
    )
    return (
        f"\nReport written to {out}\n"
        "Attach it to the GitHub issue, with the result above, and please answer there:\n"
        f"- Was Home Assistant running with this station during the test?{app}"
    )


def _rates(report: LiveViewsReport) -> str:
    """The pictures a second of each view in the last step with the most views open."""
    full = [step for step in report.steps if step.still_open == report.most_together][-1]
    return ", ".join(f"{v.pictures_per_s:.1f}" for v in full.views if v.ended is None)


def result(report: LiveViewsReport) -> str:
    """The whole run in one line to paste."""
    most = report.most_together
    shown = any(step.answer is ViewAnswer.PICTURE for step in report.steps)
    none = "no view stayed open" if shown else "no view opened"
    said = [none if not most else "1 view ran" if most == 1 else ""]
    said[0] = said[0] or f"{most} views ran together"
    if most:
        said[0] += f" ({_rates(report)} pictures a second)"
    said += _failed_asks(report)
    if report.stopped_by is StopReason.MAXIMUM:
        said.append("the test was not asked to open more")
    elif report.stopped_by is StopReason.NO_MORE_CAMERAS:
        said.append("no camera was left to open")
    troubles = _troubles(report, report.steps)
    if len(report.steps) > 1 and most:
        said += troubles or [f"the running {'one' if most == 1 else 'ones'} went on"]
    else:
        said += troubles
    if report.app_try is None:
        said.append("no app test")
    else:
        during = _troubles(report, [report.app_try])
        count = len(report.app_try.views)
        went_on = "the view went on" if count == 1 else f"all {count} went on"
        said.append(f"in the app test {', '.join(during) or went_on}")
    where = _station(report.station, report.product_code, report.firmware)
    return f"Result for {where}: {'; '.join(said)}."
