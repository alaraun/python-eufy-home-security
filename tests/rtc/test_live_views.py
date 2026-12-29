"""``rtc/live_views.py``: live views of several cameras at once, each on a login of its own,
against a station that carries a limited number of live calls."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import threading
from collections.abc import AsyncIterator, Callable
from functools import partial
from typing import Any

import pytest

from eufy_home_security.client import EufySecurity
from eufy_home_security.devices.live_view import LensView
from eufy_home_security.exceptions import MissingDependencyError, UnsupportedError
from eufy_home_security.rtc import live_call as live_call_mod
from eufy_home_security.rtc import live_views as views_mod
from eufy_home_security.rtc import media_command as media_command_mod
from eufy_home_security.rtc.live_call import RtcLiveOpener, start_live
from eufy_home_security.rtc.live_stream import (
    FIRST_FRAME_TIMEOUT,
    IDLE_TIMEOUT,
    RtcLiveStream,
)
from eufy_home_security.rtc.live_views import (
    AppTry,
    Asking,
    LiveViewsReport,
    StepReport,
    StopReason,
    ViewAnswer,
    ViewEnd,
    ViewLimits,
    async_test_live_views,
    view_app_id,
    view_cameras,
    view_stations,
)
from eufy_home_security.rtc.media_call import MediaCall
from eufy_home_security.station import Station
from eufy_home_security.testing import SYNTHETIC, FakeCloud, build_eufy_security, warm_store
from eufy_home_security.testing.cloud import camera_device
from eufy_home_security.testing.rtc import LICENSE, LIVE_CALL_KIND, PipeIce

from .several_logins import (
    BATTERY,
    CAMERAS,
    MAINS,
    STATION,
    SeveralLogins,
    cameras_of,
    pro_station,
)

INSTALL = "00112233aabbccdd"
BUSY_PAUSE = views_mod.BUSY_PAUSE
STEP = 0.25
PICTURE, BUSY = ViewAnswer.PICTURE, ViewAnswer.BUSY


async def client(*devices: dict[str, Any]) -> EufySecurity:
    owners = {d["device_sn"]: SYNTHETIC.account_id for d in devices}
    cloud = FakeCloud(devices=list(devices), owner_ids=owners)
    store = warm_store(email=SYNTHETIC.email, cloud=cloud)
    eufy = build_eufy_security(email=SYNTHETIC.email, store=store, cloud=cloud, rtc=True)
    await eufy.async_login()
    await eufy.async_discover(refresh=True)
    return eufy


@pytest.fixture
async def station() -> AsyncIterator[Station]:
    eufy = await client(pro_station(), *cameras_of(*CAMERAS))
    yield eufy.stations[STATION]
    await eufy.async_close()


@pytest.fixture
async def fake() -> AsyncIterator[SeveralLogins]:
    several = await SeveralLogins(STATION).start()
    yield several
    await several.close()
    assert [r for login in several.logins for r in login.refused] == []
    assert [r for login in several.logins for r in login.device.refused] == []


@pytest.fixture(autouse=True)
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(views_mod, "BUSY_PAUSE", 0.05)
    # the stop of a view whose connection is lost gets no answer
    monkeypatch.setattr(live_call_mod, "start_live", partial(start_live, stop_timeout=0.3))


async def run(
    station: Station,
    fake: SeveralLogins,
    *,
    seconds: float = STEP,
    app_seconds: float = 0,
    max_views: int = 5,
    progress: Callable[[Any], None] = lambda _event: None,
    wanted: tuple[str, ...] = (),
) -> LiveViewsReport:
    async with asyncio.timeout(20):
        return await async_test_live_views(
            station,
            view_cameras(station, wanted),
            user_id=SYNTHETIC.account_id,
            install_id=INSTALL,
            account_id=SYNTHETIC.account_id,
            limits=ViewLimits(max_views=max_views, seconds=seconds, app_seconds=app_seconds),
            progress=progress,
            ice_factory=fake.ice_factory,
            signaling_port=fake.port,
        )


def answers(report: LiveViewsReport) -> list[tuple[int | None, ViewAnswer | None]]:
    return [(step.camera, step.answer) for step in report.steps]


async def nothing_left(fake: SeveralLogins, before: set[asyncio.Task[Any]]) -> None:
    """No socket and no task of the client is left."""
    for _ in range(5):
        await asyncio.sleep(0)
    assert fake.client_ports() == []
    assert asyncio.all_tasks() - before - fake.tasks() == set()
    assert not [t for t in threading.enumerate() if "asyncio" not in t.name and t.daemon]


# ── which cameras and stations ───────────────────────────────────────────────


async def test_cameras_with_a_battery_come_last_and_keep_the_list_order(station: Station) -> None:
    cameras = view_cameras(station)
    assert [c.device_sn for c in cameras] == [*MAINS, BATTERY]
    assert [c.report.number for c in cameras] == [1, 2, 3, 4, 5]
    assert [c.report.battery for c in cameras] == [False] * 4 + [True]


async def test_the_named_cameras_come_in_their_order_each_once(station: Station) -> None:
    cameras = view_cameras(station, (BATTERY, MAINS[1], BATTERY, "T8410P4000000099"))
    assert [c.device_sn for c in cameras] == [BATTERY, MAINS[1]]
    assert [c.report.number for c in cameras] == [1, 2]


async def test_an_unknown_power_source_comes_between(
    station: Station, monkeypatch: pytest.MonkeyPatch
) -> None:
    powers = dict(zip(CAMERAS, (True, None, False, None, False), strict=True))
    monkeypatch.setattr(station, "has_battery", powers.get)
    order = [c.device_sn for c in view_cameras(station)]
    assert order == [CAMERAS[i] for i in (2, 4, 1, 3, 0)]


async def test_only_stations_reached_over_webrtc_alone_with_cameras_are_chosen() -> None:
    empty, home = "T9000P4000000011", "T8030P4000000012"
    sensor = camera_device("T8900P4000000013", station_sn=empty)
    eufy = await client(
        pro_station(),
        *cameras_of(*MAINS),
        pro_station(empty),
        sensor,
        pro_station(home),
        *cameras_of("T8223P4000000014", station_sn=home),  # streamed over WebRTC there
    )
    try:
        assert set(eufy.stations) == {STATION, empty, home}
        assert view_cameras(eufy.stations[home])
        assert [s.serial for s in view_stations(eufy.stations.values())] == [STATION]
    finally:
        await eufy.async_close()


def test_app_ids_differ_per_view_and_stay_the_same_per_install() -> None:
    ids = [view_app_id(INSTALL, place) for place in range(1, 7)]
    assert len({*ids, INSTALL}) == 7
    assert {len(one) for one in ids} == {len(INSTALL)}
    assert ids == [view_app_id(INSTALL, place) for place in range(1, 7)]
    assert view_app_id("ffeeddcc00112233", 1) != ids[0]


# ── growing ──────────────────────────────────────────────────────────────────


async def test_the_number_grows_until_the_station_is_busy_twice(
    station: Station, fake: SeveralLogins
) -> None:
    fake.limit = 3
    before = asyncio.all_tasks()
    report = await run(station, fake)
    assert answers(report) == [(1, PICTURE), (2, PICTURE), (3, PICTURE), (4, BUSY), (4, BUSY)]
    assert [step.code for step in report.steps] == [None, None, None, 486, 486]
    assert [step.second_ask for step in report.steps] == [False] * 4 + [True]
    assert [step.still_open for step in report.steps] == [1, 2, 3, 3, 3]
    assert (report.most_together, report.stopped_by) == (3, StopReason.NOT_OPENED)
    assert [(e.camera, e.ended) for e in report.endings] == [(n, ViewEnd.CLOSED) for n in (1, 2, 3)]
    # each view on a login and app id of its own; the second ask has its place's again
    ids = [view_app_id(INSTALL, place) for place in (1, 2, 3, 4, 4)]
    assert [login.app_id for login in fake.logins] == ids
    assert fake.most == 3
    assert [login.stops for login in fake.logins] == [1, 1, 1, 0, 0]
    await nothing_left(fake, before)


async def test_each_step_measures_every_open_view(station: Station, fake: SeveralLogins) -> None:
    fake.device_options = {0: {"lose": lambda frame, place: frame == 4 and place == 0}}
    report = await run(station, fake, max_views=2, seconds=0.6)
    first, second = report.steps
    assert [view.camera for view in first.views] == [1]
    assert [view.camera for view in second.views] == [1, 2]
    for view in (*first.views, *second.views):
        assert view.seconds >= 0.6
        assert view.pictures > 5
        assert view.pictures_per_s == pytest.approx(view.pictures / view.seconds, rel=0.2)
        assert view.packets >= view.pictures
        assert view.longest_gap_s < 0.6
        assert view.ended is None
    assert [v.lost_packets for v in (*first.views, *second.views)] == [1, 0, 0]
    assert first.picture_after_s is not None


async def test_sound_is_not_counted_as_pictures(station: Station, fake: SeveralLogins) -> None:
    fake.device_options = {0: {"audio": True}}
    report = await run(station, fake, max_views=1, seconds=0.6)
    device = fake.logins[0].device
    assert device.audio_sent > 3
    assert 5 < report.steps[0].views[0].pictures <= device.frames_sent


async def test_the_opens_name_each_camera_once_and_its_fixed_lens(
    station: Station, fake: SeveralLogins, monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[Any] = []
    real = station.rtc_live_request

    def note(device_sn: str, account_id: str, **kwargs: Any) -> Any:
        asked.append(kwargs["lens_view"])
        return real(device_sn, account_id, **kwargs)

    monkeypatch.setattr(station, "rtc_live_request", note)
    report = await run(station, fake)
    assert asked == [LensView.MAIN] * 5
    assert (report.most_together, report.stopped_by) == (5, StopReason.MAXIMUM)
    assert [login.channel for login in fake.logins] == [1, 2, 3, 4, 0]
    opened = [json.loads(login.device.commands[0][2]) for login in fake.logins]
    assert {body["account_id"] for body in opened} == {SYNTHETIC.account_id}
    lenses = [body["payload"]["chn_list"] for body in opened if "chn_list" in body["payload"]]
    assert lenses
    assert all([lens["sensor"] for lens in shown] == [0] for shown in lenses)


async def test_it_ends_when_the_cameras_run_out(station: Station, fake: SeveralLogins) -> None:
    report = await run(station, fake, wanted=MAINS[:2])
    assert answers(report) == [(1, PICTURE), (2, PICTURE)]
    assert (report.most_together, report.stopped_by) == (2, StopReason.NO_MORE_CAMERAS)
    assert len(fake.logins) == 2


async def test_it_opens_no_more_than_the_maximum(station: Station, fake: SeveralLogins) -> None:
    report = await run(station, fake, max_views=2)
    assert (report.most_together, report.stopped_by) == (2, StopReason.MAXIMUM)
    assert len(fake.logins) == 2


async def test_a_busy_answer_that_passes_does_not_end_the_run(
    station: Station, fake: SeveralLogins, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same camera is asked again after the pause, also with no view open; a later refusal
    gets no third ask."""
    monkeypatch.setattr(views_mod, "BUSY_PAUSE", 0.5)
    fake.scripts = ["busy", "answer", "answer", "busy"]
    asked: list[float] = []

    def note(event: Any) -> None:
        if isinstance(event, Asking):
            asked.append(asyncio.get_running_loop().time())

    report = await run(station, fake, progress=note)
    assert answers(report) == [(1, BUSY), (1, PICTURE), (2, PICTURE), (3, BUSY)]
    assert [step.second_ask for step in report.steps] == [False, True, False, False]
    assert report.stopped_by is StopReason.NOT_OPENED
    assert asked[1] - asked[0] >= 0.5
    assert asked[2] - asked[1] < 0.5
    assert report.steps[-1].views[0].seconds < 0.5  # no pause when no ask follows


@pytest.mark.parametrize(
    ("script", "answer", "code"),
    [
        ("unavailable", ViewAnswer.REFUSED, 480),
        ("declined", ViewAnswer.REFUSED, 480),
        ("hangup", ViewAnswer.REFUSED, None),
        ("trying", ViewAnswer.NOT_CONNECTED, None),
    ],
)
async def test_another_failure_tries_the_next_camera_once(
    station: Station,
    fake: SeveralLogins,
    monkeypatch: pytest.MonkeyPatch,
    *,
    script: str,
    answer: ViewAnswer,
    code: int | None,
) -> None:
    monkeypatch.setattr(views_mod, "VIEW_OPEN_LIMIT", 1.5)
    fake.scripts = ["answer", script, "answer", script]
    before = asyncio.all_tasks()
    report = await run(station, fake)
    assert answers(report) == [(1, PICTURE), (2, answer), (3, PICTURE), (4, answer)]
    assert [step.code for step in report.steps] == [None, code, None, code]
    assert [step.asked_ended for step in report.steps] == [None] * 4
    assert [step.second_ask for step in report.steps] == [False, False, True, False]
    assert report.stopped_by is StopReason.NOT_OPENED
    assert [step.still_open for step in report.steps] == [1, 1, 2, 2]
    await nothing_left(fake, before)


async def test_a_failure_of_the_last_camera_ends_the_run(
    station: Station, fake: SeveralLogins
) -> None:
    fake.scripts = ["answer", "declined"]
    report = await run(station, fake, wanted=MAINS[:2])
    assert answers(report) == [(1, PICTURE), (2, ViewAnswer.REFUSED)]
    assert report.stopped_by is StopReason.NOT_OPENED


async def test_a_call_without_a_picture_is_told_from_one_without_an_answer(
    station: Station, fake: SeveralLogins, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(views_mod, "VIEW_OPEN_LIMIT", 1.0)
    fake.device_options = {0: {"video": False}, 1: {"video": False}}
    report = await run(station, fake)
    assert answers(report) == [(1, ViewAnswer.NO_PICTURE), (2, ViewAnswer.NO_PICTURE)]
    assert [step.asked_ended for step in report.steps] == [None, None]
    assert (report.most_together, report.endings) == (0, ())


async def test_a_station_that_hangs_up_before_the_picture_is_named(
    station: Station, fake: SeveralLogins
) -> None:
    fake.device_options = {0: {"video": False}}

    async def hang_up() -> None:
        while not (fake.logins and fake.logins[0].device.opened.is_set()):
            await asyncio.sleep(0.01)
        fake.logins[0].hang_up(LIVE_CALL_KIND)

    task = asyncio.create_task(hang_up())
    report = await run(station, fake, wanted=MAINS[:1])
    await task
    (step,) = report.steps
    assert (step.answer, step.asked_ended) == (ViewAnswer.NO_PICTURE, ViewEnd.HUNG_UP)


async def test_a_camera_the_library_cannot_open_is_an_error_of_that_camera(
    station: Station, fake: SeveralLogins, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = station.rtc_live_request

    def refused(device_sn: str, account_id: str, **kwargs: Any) -> Any:
        if device_sn == MAINS[0]:
            raise UnsupportedError("no live view", device_sn=device_sn)
        return real(device_sn, account_id, **kwargs)

    monkeypatch.setattr(station, "rtc_live_request", refused)
    report = await run(station, fake, wanted=MAINS[:2])
    assert answers(report) == [(1, ViewAnswer.ERROR), (2, PICTURE)]
    assert report.steps[0].error == "UnsupportedError"
    assert len(fake.logins) == 1


# ── what ends a running view ─────────────────────────────────────────────────


async def test_a_refusal_that_ends_a_running_view_shows_both(
    station: Station, fake: SeveralLogins
) -> None:
    fake.limit = 2
    fake.on_refusal = lambda several: several.logins[0].hang_up(LIVE_CALL_KIND)
    report = await run(station, fake)
    assert answers(report) == [(1, PICTURE), (2, PICTURE), (3, BUSY)]
    refused = report.steps[-1]
    assert [(v.camera, v.ended) for v in refused.views] == [(1, ViewEnd.HUNG_UP), (2, None)]
    assert (refused.still_open, report.stopped_by) == (1, StopReason.VIEW_ENDED)
    assert report.most_together == 2
    ends = [(e.camera, e.ended) for e in report.endings]
    assert ends == [(1, ViewEnd.HUNG_UP), (2, ViewEnd.CLOSED)]


async def end_hang_up(fake: SeveralLogins) -> None:
    fake.logins[0].hang_up(LIVE_CALL_KIND)


async def end_480(fake: SeveralLogins) -> None:
    fake.logins[0].refuse(LIVE_CALL_KIND)


async def end_break(fake: SeveralLogins) -> None:
    await fake.logins[0].break_link(LIVE_CALL_KIND)


async def end_silence(fake: SeveralLogins) -> None:
    video = fake.logins[0].device._video
    assert video is not None
    video.cancel()


@pytest.mark.parametrize(
    ("end", "ended"),
    [
        (end_hang_up, ViewEnd.HUNG_UP),
        (end_480, ViewEnd.UNAVAILABLE),
        (end_break, ViewEnd.LOST),
        (end_silence, ViewEnd.SILENT),
    ],
)
async def test_a_view_that_ends_by_itself_ends_the_growing_and_says_why(
    station: Station,
    fake: SeveralLogins,
    monkeypatch: pytest.MonkeyPatch,
    end: Callable[[SeveralLogins], Any],
    ended: ViewEnd,
) -> None:
    """The others go on, and the views left stay open for the eufy app."""
    monkeypatch.setitem(MediaCall.stream.__kwdefaults__ or {}, "idle_timeout", 0.4)
    ends: list[asyncio.Task[None]] = []

    def on_step(event: Any) -> None:
        if isinstance(event, Asking) and event.open_views == 1:
            ends.append(asyncio.create_task(end(fake)))

    before = asyncio.all_tasks()
    report = await run(station, fake, seconds=1.0, app_seconds=0.1, progress=on_step)
    assert answers(report) == [(1, PICTURE), (2, PICTURE)]
    first, second = report.steps[1].views
    assert (first.ended, second.ended) == (ended, None)
    assert first.seconds < 0.9
    assert (report.stopped_by, report.most_together) == (StopReason.VIEW_ENDED, 1)
    assert report.app_try is not None
    assert [view.camera for view in report.app_try.views] == [2]
    assert [e.ended for e in report.endings] == [ended, ViewEnd.CLOSED]
    await asyncio.gather(*ends)
    await nothing_left(fake, before)


async def test_a_view_that_ends_between_two_steps_ends_the_growing(
    station: Station, fake: SeveralLogins, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One that is no longer open when the next camera is due, although its step saw it open."""

    streams: list[RtcLiveStream] = []
    real = RtcLiveOpener.open

    async def open_and_note(self: RtcLiveOpener, **kwargs: Any) -> RtcLiveStream:
        streams.append(await real(self, **kwargs))
        return streams[-1]

    monkeypatch.setattr(RtcLiveOpener, "open", open_and_note)

    def on_step(event: Any) -> None:
        if isinstance(event, StepReport):
            streams[0]._fail(UnsupportedError("ended"))

    report = await run(station, fake, progress=on_step)
    assert answers(report) == [(1, PICTURE)]
    assert report.stopped_by is StopReason.VIEW_ENDED
    assert [(e.ended, e.error) for e in report.endings] == [(ViewEnd.ERROR, "UnsupportedError")]


# ── the time for the eufy app ────────────────────────────────────────────────


async def test_the_app_time_measures_the_open_views_and_names_one_that_ends(
    station: Station, fake: SeveralLogins
) -> None:
    fake.limit = 2
    seen: list[Any] = []

    def on_step(event: Any) -> None:
        seen.append(event)
        if isinstance(event, AppTry):
            fake.logins[1].hang_up(LIVE_CALL_KIND)

    report = await run(station, fake, seconds=0.6, app_seconds=0.5, progress=on_step)
    assert AppTry(0.5, 2) in seen
    assert report.app_try is seen[-1]
    assert report.app_try is not None
    assert (report.app_try.camera, report.app_try.answer) == (None, None)
    first, second = report.app_try.views
    assert (first.ended, second.ended) == (None, ViewEnd.HUNG_UP)
    assert 0.5 <= first.seconds < 1.0
    assert report.stopped_by is StopReason.NOT_OPENED


async def test_no_app_time_without_an_open_view_or_when_switched_off(
    station: Station, fake: SeveralLogins
) -> None:
    fake.scripts = ["declined", "declined"]
    assert (await run(station, fake, app_seconds=0.1)).app_try is None
    assert (await run(station, fake, app_seconds=0, max_views=1)).app_try is None


# ── closing ──────────────────────────────────────────────────────────────────


class StoppedError(Exception):
    """Raised by a progress callback."""


STAGES: dict[str, Callable[[Any], bool]] = {
    "first-ask": lambda e: isinstance(e, Asking) and e.open_views == 0,
    "third-ask": lambda e: isinstance(e, Asking) and e.open_views == 2,
    "busy-pause": lambda e: isinstance(e, Asking) and e.open_views == 3,
    "app": lambda e: isinstance(e, AppTry),
}


@pytest.mark.parametrize("delay", [0.0, 0.03, 0.4], ids=["at-once", "signing-in", "watching"])
@pytest.mark.parametrize("stage", list(STAGES))
async def test_a_cancel_closes_every_view_and_login(
    station: Station, fake: SeveralLogins, stage: str, delay: float
) -> None:
    fake.limit = 3
    before = asyncio.all_tasks()
    reached = asyncio.Event()
    showing = 0

    def on_step(event: Any) -> None:
        nonlocal showing
        if STAGES[stage](event):
            showing = event.open_views
            reached.set()

    task = asyncio.create_task(run(station, fake, seconds=0.6, app_seconds=5, progress=on_step))
    await reached.wait()
    await asyncio.sleep(delay)
    # a view cancelled while it opens is hung up without a live stop
    up = fake.running if delay == 0.4 else fake.running[:showing]
    task.cancel()
    await asyncio.sleep(0)
    task.cancel()  # a second one does not cut the closing short
    with pytest.raises(asyncio.CancelledError):
        await task
    assert [login.stops for login in up] == [1] * len(up)
    assert fake.running == []
    await nothing_left(fake, before)


async def test_an_error_on_the_way_closes_every_view_and_login(
    station: Station, fake: SeveralLogins
) -> None:
    def on_step(event: Any) -> None:
        if isinstance(event, StepReport) and event.still_open == 2:
            raise StoppedError

    before = asyncio.all_tasks()
    with pytest.raises(StoppedError):
        await run(station, fake, progress=on_step)
    assert [login.stops for login in fake.logins] == [1, 1]
    await nothing_left(fake, before)


async def test_one_failing_close_leaves_the_others_closed(
    station: Station,
    fake: SeveralLogins,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG, "eufy_home_security.rtc.live_views")
    real = views_mod._View.close

    async def close(view: Any) -> None:
        await real(view)
        if view.camera == 1:
            raise StoppedError

    monkeypatch.setattr(views_mod._View, "close", close)
    before = asyncio.all_tasks()
    report = await run(station, fake, max_views=3)
    assert report.most_together == 3
    assert "closing a live view of the test failed" in caplog.text
    await nothing_left(fake, before)


# ── before the start, the limits and the report ──────────────────────────────


async def test_without_the_extra_or_the_webrtc_inputs_nothing_is_sent(
    station: Station, fake: SeveralLogins, monkeypatch: pytest.MonkeyPatch
) -> None:
    def missing() -> None:
        raise MissingDependencyError("the WebRTC transport", extra="rtc")

    options: dict[str, Any] = {
        "user_id": SYNTHETIC.account_id,
        "install_id": INSTALL,
        "account_id": SYNTHETIC.account_id,
        "limits": ViewLimits(),
        "progress": lambda _event: None,
        "signaling_port": fake.port,
    }
    cameras = view_cameras(station)
    monkeypatch.setattr(views_mod, "require_aioice", missing)
    with pytest.raises(MissingDependencyError):
        await async_test_live_views(station, cameras, **options)
    monkeypatch.setattr(
        station, "device", dataclasses.replace(station.device, raw={"device_sn": STATION})
    )
    with pytest.raises(UnsupportedError) as caught:
        await async_test_live_views(station, cameras, ice_factory=fake.ice_factory, **options)
    assert STATION not in str(caught.value)
    assert fake.logins == []


def test_the_times_name_every_part_of_a_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(views_mod, "BUSY_PAUSE", BUSY_PAUSE)
    limits = ViewLimits(max_views=5, seconds=30, app_seconds=60)
    assert limits.usual_time == 6 * 35 + 60
    assert limits.longest_time == 6 * (views_mod.VIEW_OPEN_LIMIT + 30) + 60 + 30
    short = ViewLimits(max_views=1, seconds=5, app_seconds=0)
    assert short.longest_time == 2 * (views_mod.VIEW_OPEN_LIMIT + 5) + BUSY_PAUSE - 5 + 30
    assert ViewLimits().max_views < views_mod.MAX_VIEWS <= 6


def test_a_view_gets_time_for_the_waits_of_its_open() -> None:
    """The live open and the first keyframe fit in what a view gets, and a view that went
    silent is noticed within a step of the default length."""
    assert media_command_mod.OPEN_TIMEOUT + FIRST_FRAME_TIMEOUT < views_mod.VIEW_OPEN_LIMIT
    assert views_mod.DEFAULT_SECONDS > IDLE_TIMEOUT


async def test_the_report_is_json_without_an_identifier(
    station: Station, fake: SeveralLogins
) -> None:
    fake.limit = 2
    report = await run(station, fake, app_seconds=0.1)
    text = json.dumps(report.as_dict())
    ids = [view_app_id(INSTALL, place) for place in range(1, 7)]
    secret = [STATION, *CAMERAS, *ids, INSTALL, LICENSE, "127.0.0.1", "Pro", "Front"]
    secret += [SYNTHETIC.account_id, SYNTHETIC.did, SYNTHETIC.email]
    assert [value for value in secret if value in text + repr(view_cameras(station))] == []
    data = json.loads(text)
    assert data["station"] == "T9000***0001"
    assert (data["product_code"], data["firmware"]) == ("T9000", "4.1.0.0")
    assert data["cameras"][0]["serial"] == "T8410***0003"
    assert data["steps"][-1]["answer"] == "busy"
    assert data["stopped_by"] == "not_opened"


async def test_an_unexpected_error_of_one_view_keeps_the_run_and_the_report(
    station: Station, fake: SeveralLogins, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = RtcLiveOpener.open
    opened: list[RtcLiveOpener] = []

    async def failing(self: RtcLiveOpener, **kwargs: Any) -> RtcLiveStream:
        opened.append(self)
        if len(opened) == 2:
            raise ValueError("private text")
        return await real(self, **kwargs)

    monkeypatch.setattr(RtcLiveOpener, "open", failing)
    report = await run(station, fake, wanted=MAINS[:3])
    assert answers(report) == [(1, PICTURE), (2, ViewAnswer.ERROR), (3, PICTURE)]
    assert (report.steps[1].error, report.most_together) == ("ValueError", 2)
    assert "private text" not in json.dumps(report.as_dict())
    assert [step.relayed for step in report.steps] == [False, None, False]


async def test_a_gap_belongs_to_its_step_only(station: Station, fake: SeveralLogins) -> None:
    """The first view sends a picture every half second, from the second step on a steady one."""

    def on_step(event: Any) -> None:
        if isinstance(event, StepReport) and event.camera == 1:
            fake.logins[0].device.frame_interval = 0.02

    fake.device_options = {0: {"frame_interval": 0.5}}
    report = await run(station, fake, seconds=0.9, max_views=3, progress=on_step)
    first, _, third = (step.views[0].longest_gap_s for step in report.steps)
    assert first >= 0.4
    assert third <= 0.3


async def test_a_stall_that_lasts_to_the_end_of_the_step_is_in_its_gap(
    station: Station, fake: SeveralLogins
) -> None:
    fake.device_options = {0: {"frame_interval": 3.0}}
    report = await run(station, fake, seconds=0.6, max_views=1)
    (shown,) = report.steps[0].views
    assert shown.pictures == 1
    assert shown.longest_gap_s >= 0.5


async def test_the_answers_to_each_ask_are_in_the_report(
    station: Station, fake: SeveralLogins
) -> None:
    fake.scripts = ["answer", "busy", "declined"]
    report = await run(station, fake)
    codes = [[answer.code for answer in step.answers] for step in report.steps]
    assert codes == [[100, 200], [486], [100, 480]]
    answers = [answer for step in report.steps for answer in step.answers]
    assert {answer.call for answer in answers} == {1}
    assert all(0 <= answer.after_s < 5 for answer in answers)


async def test_a_call_only_the_server_took_shows_that_for_each_call(
    station: Station, fake: SeveralLogins, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(views_mod, "VIEW_OPEN_LIMIT", 1.0)
    fake.scripts = ["trying"]
    report = await run(station, fake, wanted=MAINS[:1])
    (step,) = report.steps
    assert step.answer is ViewAnswer.NOT_CONNECTED
    assert [(answer.call, answer.code) for answer in step.answers] == [(1, 100)]


async def test_a_call_the_station_answered_that_does_not_connect_is_no_missing_answer(
    station: Station, fake: SeveralLogins, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def never(_self: Any, **_kwargs: Any) -> None:
        await asyncio.Event().wait()

    monkeypatch.setattr(PipeIce, "connect", never)
    monkeypatch.setattr(views_mod, "VIEW_OPEN_LIMIT", 1.0)
    report = await run(station, fake, wanted=MAINS[:1])
    (step,) = report.steps
    assert step.answer is ViewAnswer.NOT_CONNECTED
    assert [answer.code for answer in step.answers] == [100, 200]


@pytest.mark.parametrize(
    ("pair", "relayed"),
    [
        (("host", "srflx"), False),
        (("host", "relay"), True),
        (("relay", "host"), True),
        (None, None),
    ],
)
async def test_a_view_tells_a_relayed_connection_from_a_direct_one(
    station: Station,
    fake: SeveralLogins,
    monkeypatch: pytest.MonkeyPatch,
    pair: tuple[str, str] | None,
    relayed: bool | None,
) -> None:
    monkeypatch.setattr(PipeIce, "selected_pair", lambda _self: pair)
    report = await run(station, fake, max_views=1)
    assert report.steps[0].relayed is relayed


async def test_a_refused_view_that_fails_to_close_keeps_the_run(
    station: Station, fake: SeveralLogins, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = views_mod._View.close

    async def close(view: Any) -> None:
        await real(view)
        if view.camera == 2:
            raise StoppedError

    monkeypatch.setattr(views_mod._View, "close", close)
    fake.scripts = ["answer", "declined"]
    report = await run(station, fake, wanted=MAINS[:3])
    assert answers(report) == [(1, PICTURE), (2, ViewAnswer.REFUSED), (3, PICTURE)]
