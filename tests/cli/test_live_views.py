"""``diagnose live-views``: the question before the start, the run against a fake station, the
printed text and the report file."""

from __future__ import annotations

import asyncio
import builtins
import functools
import json
import re
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from eufy_home_security.cli import app, commands, live_views
from eufy_home_security.cli.config import EXIT_ERROR, EXIT_INTERRUPTED, EXIT_USAGE, parse_args
from eufy_home_security.client import EufySecurity
from eufy_home_security.exceptions import MissingDependencyError
from eufy_home_security.push import fcm as fcm_module
from eufy_home_security.rtc import ice as ice_module
from eufy_home_security.rtc import live_views as views_mod
from eufy_home_security.rtc.live_views import (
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
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.cloud import FakeCloud, build_eufy_security, warm_store
from eufy_home_security.testing.rtc import LICENSE

from ..rtc.several_logins import (
    BATTERY,
    CAMERAS,
    MAINS,
    STATION,
    SeveralLogins,
    cameras_of,
    pro_station,
)

OTHER, HOME = "T8N00P4000000021", "T8030P4000000022"
OTHER_CAMERA = "T8410P4000000023"
FAST = ("--seconds", "0.2", "--app-seconds", "0")


@pytest.fixture
async def station(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[SeveralLogins]:
    fake = await SeveralLogins(STATION).start()
    test = functools.partial(
        views_mod.async_test_live_views, ice_factory=fake.ice_factory, signaling_port=fake.port
    )
    monkeypatch.setattr(views_mod, "async_test_live_views", test)
    monkeypatch.setattr(views_mod, "BUSY_PAUSE", 0.05)
    yield fake
    await fake.close()


@pytest.fixture
def cloud(monkeypatch: pytest.MonkeyPatch) -> FakeCloud:
    devices = [pro_station(), *cameras_of(*CAMERAS)]
    devices += [pro_station(HOME)]
    owners = {d["device_sn"]: SYNTHETIC.account_id for d in devices}
    fake = FakeCloud(devices=devices, owner_ids=owners)
    store = warm_store(email=SYNTHETIC.email, cloud=fake)

    async def open_account(_ctx: commands.Context, **kwargs: Any) -> Any:
        return build_eufy_security(email=SYNTHETIC.email, store=store, cloud=fake, **kwargs)

    monkeypatch.setattr(commands, "open_account", open_account)
    return fake


@pytest.fixture(autouse=True)
def no_push(monkeypatch: pytest.MonkeyPatch) -> None:
    class Refused:
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            raise AssertionError("diagnose must not start the push listener")

    monkeypatch.setattr(fcm_module, "PushListener", Refused)


async def run(*argv: str) -> int:
    return await app.run(parse_args(["diagnose", "live-views", "--yes", *argv]), env={})


def secret_values() -> list[str]:
    known = [STATION, *CAMERAS, HOME, LICENSE, "127.0.0.1", "Pro", "Front"]
    return [*known, SYNTHETIC.account_id, SYNTHETIC.did, SYNTHETIC.email]


# ── a run ────────────────────────────────────────────────────────────────────


async def test_a_run_prints_each_step_and_writes_the_report(
    station: SeveralLogins,
    cloud: FakeCloud,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    station.limit = 3
    out = tmp_path / "views.json"
    assert await run("--seconds", "0.4", "--app-seconds", "0.3", "--out", str(out)) == 0
    printed = capsys.readouterr()
    lines = printed.out.splitlines()
    assert lines[0] == ("Station T9000***0001 (T9000, firmware 4.1.0.0), cameras in this order:")
    assert lines[1] == "  camera 1 (T8410): T8410***0003"
    assert lines[5] == "  camera 5 (T8160, battery): T8160***0002"
    assert "Opening camera 3 (T8416) beside 2 open views ..." in lines
    assert "Camera 4 was refused as busy (486). 3 views open." in lines
    assert "Second try: opening camera 4 (T8600) beside 3 open views ..." in lines
    assert ">>> Now open a camera of this station in the eufy app. You have 0.3 seconds." in lines
    lines = [re.sub(r"\([\d., ]+ pictures a second\)", "(RATES)", line) for line in lines]
    assert (
        "Result for T9000***0001 (T9000, firmware 4.1.0.0): 3 views ran together (RATES); "
        "the 4th, camera 4 (T8600), was refused as busy (486), twice; the running ones went on; "
        "in the app test all 3 went on."
    ) in lines
    assert lines[-4:] == [
        f"Report written to {out}",
        "Attach it to the GitHub issue, with the result above, and please answer there:",
        "- Was Home Assistant running with this station during the test?",
        "- Did the eufy app show a picture, and did it run smoothly?",
    ]
    text = out.read_text()
    data = json.loads(text)
    assert data["kind"] == "live-views"
    assert data["options"] == {
        "max_views": 5,
        "seconds": 0.4,
        "app_seconds": 0.3,
        "serial": None,
        "cameras": [],
    }
    (entry,) = data["stations"]  # the HomeBase 3 is left out
    assert (entry["station"], entry["most_together"]) == ("T9000***0001", 3)
    assert [v for v in secret_values() if v in text + printed.out + printed.err] == []


async def test_a_view_costs_no_cloud_request(
    station: SeveralLogins, cloud: FakeCloud, tmp_path: Path
) -> None:
    asked = []
    for count in ("1", "4"):
        before = len(cloud.calls)
        assert await run(*FAST, "--max-views", count, "--out", str(tmp_path / "r.json")) == 0
        asked.append(cloud.calls[before:])
    assert len(station.logins) == 5
    assert asked[0] == asked[1]
    assert [call for call in asked[0] if call.startswith("login")] == []


async def test_the_named_station_and_cameras_are_opened(
    station: SeveralLogins, cloud: FakeCloud, tmp_path: Path
) -> None:
    out = tmp_path / "r.json"
    named = ("--camera", BATTERY.lower(), "--camera", MAINS[2])
    assert await run(STATION.lower(), *FAST, *named, "--out", str(out)) == 0
    assert [login.channel for login in station.logins] == [0, 3]
    data = json.loads(out.read_text())
    assert data["options"]["serial"] == "T9000***0001"
    assert data["options"]["cameras"] == ["T8160***0002", "T8416***0005"]


@pytest.mark.parametrize(
    ("argv", "said"),
    [
        (["T9000P4000000099"], "no station T9000***0099 on this account"),
        ([HOME], "this station has no camera the eufy app streams over WebRTC"),
        (["--camera", "T8410P4000000099"], "no camera this test can open: T8410***0099"),
        (
            ["--camera", MAINS[0], "--camera", "T8410P4000000098"],
            "no camera this test can open: T8410***0098",
        ),
    ],
)
async def test_an_unknown_station_or_camera_ends_the_run_before_any_view(
    station: SeveralLogins,
    cloud: FakeCloud,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    *,
    argv: list[str],
    said: str,
) -> None:
    out = tmp_path / "r.json"
    assert await run(*argv, *FAST, "--out", str(out)) == EXIT_USAGE
    assert said in capsys.readouterr().err
    assert (station.logins, out.exists()) == ([], False)


async def test_an_account_without_such_a_station_is_told(
    station: SeveralLogins, cloud: FakeCloud, capsys: pytest.CaptureFixture[str]
) -> None:
    cloud.devices = [pro_station(HOME)]
    assert await run(*FAST) == EXIT_USAGE
    assert "no station on this account is reached only over WebRTC" in capsys.readouterr().err


async def test_two_stations_are_tested_one_after_the_other(
    station: SeveralLogins,
    cloud: FakeCloud,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    more = [pro_station(OTHER), *cameras_of(OTHER_CAMERA, station_sn=OTHER)]
    cloud.devices = [*cloud.devices, *more]
    cloud.owner_ids = {**cloud.owner_ids, OTHER: SYNTHETIC.account_id}
    tested: list[str] = []
    running: set[str] = set()

    async def test(station: Any, cameras: Any, **_kwargs: Any) -> LiveViewsReport:
        assert not running
        running.add(station.serial)
        await asyncio.sleep(0)
        running.clear()
        tested.append(station.serial)
        return report()

    monkeypatch.setattr(views_mod, "async_test_live_views", test)
    out = tmp_path / "r.json"
    assert await run(*FAST, "--out", str(out)) == 0
    assert sorted(tested) == sorted([STATION, OTHER])
    assert len(json.loads(out.read_text())["stations"]) == 2


async def test_a_cancelled_run_closes_its_views_and_writes_no_report(
    station: SeveralLogins, cloud: FakeCloud, tmp_path: Path
) -> None:
    out = tmp_path / "r.json"
    task = asyncio.create_task(run("--seconds", "0.3", "--out", str(out)))
    async with asyncio.timeout(10):
        while len(station.logins) < 2:  # the first view is up
            await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert (station.running, station.logins[0].stops, out.exists()) == ([], 1, False)


# ── before the start ─────────────────────────────────────────────────────────


@pytest.fixture
def started(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The commands that ran."""
    ran: list[str] = []

    async def diagnose(ctx: commands.Context) -> int:
        ran.append(ctx.args.kind)
        return 0

    monkeypatch.setitem(commands.COMMANDS, "diagnose", diagnose)
    return ran


@pytest.mark.parametrize(
    ("answer", "starts"),
    [("y", True), (" YES ", True), ("", False), ("n", False), ("maybe", False)],
)
def test_only_a_yes_starts_the_run(
    started: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    answer: str,
    starts: bool,
) -> None:
    asked: list[str] = []

    def reply(question: str) -> str:
        asked.append(question)
        return answer

    monkeypatch.setattr(builtins, "input", reply)
    assert app.main_parsed(parse_args(["diagnose", "live-views"])) == 0
    assert asked == ["Start the test? [y/N] "]
    assert started == (["live-views"] if starts else [])
    assert ("Not started. Nothing was sent." in capsys.readouterr().out) is not starts


@pytest.mark.parametrize("error", [KeyboardInterrupt, EOFError])
def test_the_question_without_an_answer_starts_nothing(
    started: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    error: type[BaseException],
) -> None:
    def reply(_question: str) -> str:
        raise error

    monkeypatch.setattr(builtins, "input", reply)
    code = app.main_parsed(parse_args(["diagnose", "live-views"]))
    interrupted = error is KeyboardInterrupt
    assert code == (EXIT_INTERRUPTED if interrupted else EXIT_USAGE)
    assert ("interrupted" if interrupted else "--yes starts") in capsys.readouterr().err
    assert started == []


def test_yes_skips_the_question_and_still_says_what_happens(
    started: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(builtins, "input", lambda _question: pytest.fail("asked"))
    assert app.main_parsed(parse_args(["diagnose", "live-views", "--yes"])) == 0
    assert started == ["live-views"]
    assert capsys.readouterr().out == live_views.introduction(ViewLimits()) + "\n"


async def test_the_command_without_a_yes_sends_nothing(
    station: SeveralLogins, cloud: FakeCloud
) -> None:
    assert await app.run(parse_args(["diagnose", "live-views"]), env={}) == EXIT_USAGE
    assert (cloud.calls, station.logins) == ([], [])


@pytest.mark.parametrize(
    ("argv", "said"),
    [
        (["--max-views", "0"], "--max-views must be 1-6"),
        (["--max-views", "7"], "--max-views must be 1-6"),
        (["--seconds", "121"], "--seconds must be at most 120"),
        (["--app-seconds", "-1"], "--app-seconds must be 0-300"),
        (["--app-seconds", "301"], "--app-seconds must be 0-300"),
    ],
)
def test_an_option_out_of_range_is_refused_before_the_question(
    started: list[str], capsys: pytest.CaptureFixture[str], argv: list[str], said: str
) -> None:
    code = app.main_parsed(parse_args(["diagnose", "live-views", *argv]))
    printed = capsys.readouterr()
    assert (code, printed.out, started) == (EXIT_USAGE, "", [])
    assert said in printed.err


def test_the_highest_values_are_taken(started: list[str]) -> None:
    argv = ["--max-views", "6", "--seconds", "120", "--app-seconds", "300", "--yes"]
    assert app.main_parsed(parse_args(["diagnose", "live-views", *argv])) == 0
    assert started == ["live-views"]


def test_without_the_extra_it_stops_before_the_question(
    started: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def missing() -> None:
        raise MissingDependencyError("the WebRTC transport", extra="rtc")

    monkeypatch.setattr(ice_module, "require_aioice", missing)
    code = app.main_parsed(parse_args(["diagnose", "live-views"]))
    printed = capsys.readouterr()
    assert (code, printed.out, started) == (EXIT_USAGE, "", [])
    assert "pip install 'eufy-home-security[rtc]'" in printed.err


@pytest.mark.parametrize(
    "argv",
    [
        ["live-views", "--probe-kinds"],
        ["rtc", "--max-views", "2"],
        ["rtc", "--camera", MAINS[0]],
        ["rtc", "--app-seconds", "0"],
        ["rtc", "--yes"],
    ],
)
def test_one_kinds_option_is_refused_for_the_other(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        parse_args(["diagnose", *argv])
    assert caught.value.code == EXIT_USAGE


# ── the text ─────────────────────────────────────────────────────────────────

REPORTED = (
    CameraReport(1, "T8410***0003", "T8410", "1.0", battery=False),
    CameraReport(2, "T8160***0002", "T8160", "1.0", battery=True),
    CameraReport(3, "T8416***0005", None, None, battery=None),
)


def view(camera: int, rate: float = 15.0, **changes: Any) -> ViewMeasure:
    values: dict[str, Any] = {
        "camera": camera,
        "seconds": 30.0,
        "pictures": round(rate * 30),
        "pictures_per_s": rate,
        "packets": 990,
        "lost_packets": 10,
        "longest_gap_s": 0.2,
    }
    return ViewMeasure(**(values | changes))


def step(camera: int | None, *views: ViewMeasure, **changes: Any) -> StepReport:
    answer = None if camera is None else ViewAnswer.PICTURE
    after = 2.5 if camera is not None else None
    values: dict[str, Any] = {"answer": answer, "picture_after_s": after, "views": views}
    values["still_open"] = sum(v.ended is None for v in views)
    return StepReport(camera, **(values | changes))


def report(
    *steps: StepReport,
    app_try: StepReport | None = None,
    stopped_by: StopReason = StopReason.NOT_OPENED,
) -> LiveViewsReport:
    return LiveViewsReport(
        station="T9000***0001",
        product_code="T9000",
        firmware="4.1.0.0",
        cameras=REPORTED,
        steps=steps,
        app_try=app_try,
        endings=(),
        most_together=max((s.still_open for s in steps), default=0),
        stopped_by=stopped_by,
    )


def said(result: LiveViewsReport) -> str:
    return live_views.result(result).split("): ", 1)[1]


ONE, TWO = step(1, view(1)), step(2, view(1), view(2))
FAILED: dict[str, Any] = {"picture_after_s": None}
BUSY = {**FAILED, "answer": ViewAnswer.BUSY, "code": 486}


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        (
            report(ONE, TWO, stopped_by=StopReason.MAXIMUM),
            "2 views ran together (15.0, 15.0 pictures a second); the test was not asked to open more; the running ones went "
            "on; no app test.",
        ),
        (
            report(ONE, stopped_by=StopReason.NO_MORE_CAMERAS),
            "1 view ran (15.0 pictures a second); no camera was left to open; no app test.",
        ),
        (
            report(step(1, **BUSY), step(1, second_ask=True, **BUSY)),
            "no view opened; the 1st, camera 1 (T8410), was refused as busy (486), twice; "
            "no app test.",
        ),
        (
            report(
                ONE,
                step(2, view(1), **FAILED, answer=ViewAnswer.REFUSED, code=480),
                step(3, view(1), **FAILED, answer=ViewAnswer.NOT_CONNECTED),
            ),
            "1 view ran (15.0 pictures a second); the 2nd, camera 2 (T8160, battery), was refused with code 480; "
            "the 2nd, camera 3 (unknown model), did not connect in time; the running one went on; "
            "no app test.",
        ),
        (
            report(
                ONE,
                TWO,
                step(3, view(1, 9.0), view(2, ended=ViewEnd.HUNG_UP), **BUSY),
                stopped_by=StopReason.VIEW_ENDED,
            ),
            "2 views ran together (15.0, 15.0 pictures a second); the 3rd, camera 3 (unknown model), was refused as busy "
            "(486); camera 1 (T8410) got slower (15.0 to 9.0 pictures a second); camera 2 "
            "(T8160, battery) ended (the station hung up); no app test.",
        ),
        (
            report(ONE, app_try=step(None, view(1, longest_gap_s=6.0))),
            "1 view ran (15.0 pictures a second); in the app test camera 1 (T8410) stood still for 6 s.",
        ),
        (
            report(ONE, app_try=step(None, view(1))),
            "1 view ran (15.0 pictures a second); in the app test the view went on.",
        ),
    ],
)
def test_the_result_is_one_plain_sentence(result: LiveViewsReport, expected: str) -> None:
    assert said(result) == expected


@pytest.mark.parametrize(("rate", "slower"), [(10.5, False), (10.4, True)])
def test_a_view_is_slower_below_seven_tenths_of_its_first_step(rate: float, slower: bool) -> None:
    assert ("got slower" in said(report(ONE, step(2, view(1, rate), view(2))))) is slower


@pytest.mark.parametrize(
    ("event", "expected"),
    [
        (Asking(REPORTED[0], 0, second_ask=False), "\nOpening camera 1 (T8410) ..."),
        (
            Asking(REPORTED[1], 1, second_ask=True),
            "\nSecond try: opening camera 2 (T8160, battery) beside 1 open view ...",
        ),
        (
            step(1, **FAILED, answer=ViewAnswer.REFUSED),
            "Camera 1 was hung up by the station before it began. 0 views open.",
        ),
        (
            step(1, **FAILED, answer=ViewAnswer.NO_PICTURE, asked_ended=ViewEnd.HUNG_UP),
            "Camera 1 showed no picture (the station hung up). 0 views open.",
        ),
        (
            step(1, **FAILED, answer=ViewAnswer.NO_PICTURE),
            "Camera 1 showed no picture. 0 views open.",
        ),
        (
            step(1, **FAILED, answer=ViewAnswer.ERROR, error="RtcLinkError"),
            "Camera 1 failed (RtcLinkError). 0 views open.",
        ),
    ],
)
def test_each_step_is_named_in_plain_words(event: Any, expected: str) -> None:
    assert live_views.progress(event, REPORTED) == expected


def test_the_table_names_the_measures_and_an_end() -> None:
    shown = step(2, view(1), view(2, seconds=12.5, ended=ViewEnd.SILENT))
    lines = live_views.progress(shown, REPORTED).splitlines()
    assert lines[0] == "Camera 2 showed a picture after 2.5 s. 1 view open."
    assert lines[1].split() == ["camera", "pictures/s", "lost", "packets", "longest", "gap"]
    assert lines[2].split() == ["1", "(T8410)", "15.0", "10", "of", "1000", "0.2", "s"]
    assert lines[3].endswith("ended after 12.5 s: no more pictures came")


def test_the_app_prompt_names_the_time_and_the_open_views() -> None:
    text = live_views.progress(AppTry(60, 1), REPORTED)
    assert "You have 60 seconds." in text
    assert "Meanwhile 1 view of this test stays open." in text


def test_a_station_with_fewer_cameras_than_views_is_told() -> None:
    texts = [
        live_views.station_header("T9000***0001", "T9000", None, REPORTED, ViewLimits(max_views=n))
        for n in (3, 4)
    ]
    note = "This test can open 3 cameras of this station, so no more views run together."
    assert [note in text for text in texts] == [False, True]
    assert texts[0].splitlines()[-1] == texts[1].splitlines()[-1]  # the time of 3 views


def test_the_introduction_names_the_time_and_leaves_out_an_app_try_that_is_off() -> None:
    text = live_views.introduction(ViewLimits(max_views=1, seconds=5, app_seconds=0))
    assert "It opens up to 1 camera, one after the other" in text
    assert "about 1 minute, at most 3" in text
    assert "asks you to open" not in text
    assert "asks you to open" in live_views.introduction(ViewLimits())


async def test_a_list_from_the_cache_opens_no_view(
    station: SeveralLogins,
    cloud: FakeCloud,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(EufySecurity, "device_list_source", "cached")
    assert await run(*FAST) == EXIT_ERROR
    assert "did not send the device list" in capsys.readouterr().err
    assert station.logins == []


def test_the_result_names_a_view_that_was_slow_from_its_start() -> None:
    slow = step(3, view(1), view(2), view(3, 0.8))
    text = said(report(ONE, TWO, slow, stopped_by=StopReason.MAXIMUM))
    assert text.startswith("3 views ran together (15.0, 15.0, 0.8 pictures a second); ")


def test_the_result_stays_one_line_with_six_views() -> None:
    six = step(6, *(view(n, 15.0 - n) for n in (1, 2, 3, 1, 2, 3)))
    text = said(report(six, stopped_by=StopReason.MAXIMUM))
    assert text.startswith(
        "6 views ran together (14.0, 13.0, 12.0, 14.0, 13.0, 12.0 pictures a second); "
    )


def test_the_rates_leave_out_a_view_that_ended_in_that_step() -> None:
    last = step(3, view(1), view(2, 3.0, ended=ViewEnd.LOST), view(3, 9.0))
    text = said(report(ONE, TWO, last, stopped_by=StopReason.VIEW_ENDED))
    assert text.startswith("2 views ran together (15.0, 9.0 pictures a second); ")


@pytest.mark.parametrize(
    ("relayed", "path"),
    [(True, " (over eufy's relay)"), (False, " (direct connection)"), (None, "")],
)
def test_the_connection_of_a_new_view_is_named(relayed: bool | None, path: str) -> None:
    text = live_views.progress(step(1, view(1), relayed=relayed), REPORTED)
    assert text.splitlines()[0] == f"Camera 1 showed a picture after 2.5 s{path}. 1 view open."


def test_the_closing_asks_about_home_assistant_and_about_an_app_try_that_ran() -> None:
    without = live_views.closing("r.json", [report(ONE)])
    tried = live_views.closing("r.json", [report(ONE), report(ONE, app_try=step(None, view(1)))])
    question = "- Was Home Assistant running with this station during the test?"
    assert without.endswith(question)
    assert tried == f"{without}\n- Did the eufy app show a picture, and did it run smoothly?"


async def test_an_error_at_a_later_station_keeps_the_report_of_the_first(
    station: SeveralLogins,
    cloud: FakeCloud,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    more = [pro_station(OTHER), *cameras_of(OTHER_CAMERA, station_sn=OTHER)]
    cloud.devices = [*cloud.devices, *more]
    cloud.owner_ids = {**cloud.owner_ids, OTHER: SYNTHETIC.account_id}
    tested: list[str] = []

    async def test(station: Any, _cameras: Any, **_kwargs: Any) -> LiveViewsReport:
        tested.append(station.serial)
        if len(tested) == 2:
            raise ValueError("unexpected")
        return report(ONE)

    monkeypatch.setattr(views_mod, "async_test_live_views", test)
    out = tmp_path / "r.json"
    with pytest.raises(ValueError, match="unexpected"):
        await run(*FAST, "--out", str(out))
    assert len(json.loads(out.read_text())["stations"]) == 1


@pytest.mark.parametrize("answer", ["n", "y"])
def test_the_check_of_the_report_file_leaves_no_trace(
    started: list[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path, answer: str
) -> None:
    monkeypatch.setattr(builtins, "input", lambda _question: answer)
    new, old = tmp_path / "new.json", tmp_path / "old.json"
    old.write_text("kept")
    for out in (new, old):
        assert app.main_parsed(parse_args(["diagnose", "live-views", "--out", str(out)])) == 0
    assert (new.exists(), old.read_text()) == (False, "kept")


@pytest.mark.parametrize("name", ["missing/r.json", "."])
def test_a_report_file_that_cannot_be_written_is_refused_before_the_question(
    started: list[str], capsys: pytest.CaptureFixture[str], tmp_path: Path, name: str
) -> None:
    out = str(tmp_path / name)
    assert app.main_parsed(parse_args(["diagnose", "live-views", "--out", out])) == EXIT_USAGE
    printed = capsys.readouterr()
    assert (printed.out, started) == ("", [])
    assert "cannot write the report to" in printed.err


def test_the_default_report_file_is_named_before_the_question(
    started: list[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)
    args = parse_args(["diagnose", "live-views", "--yes"])
    assert app.main_parsed(args) == 0
    assert args.out.name.startswith("eufy-live-views-")
    assert list(tmp_path.iterdir()) == []


def test_the_result_of_a_first_view_that_ended_at_once_says_it_opened() -> None:
    ended = step(1, view(1, ended=ViewEnd.HUNG_UP))
    text = said(report(ended, stopped_by=StopReason.VIEW_ENDED))
    assert text.startswith("no view stayed open; camera 1 ")
