"""The record of a session's last connects and commands (``SessionStats.last_connects``,
``last_commands``): what each entry says, which entries stay, and that recording changes
nothing for the call it observes."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import inspect
import json
import logging
import re
from collections.abc import AsyncIterator, Callable, Coroutine, Iterator
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, NoReturn, cast

import pytest

import eufy_home_security.p2p.session as session_module
import eufy_home_security.p2p.session.recorder as recorder_module
from eufy_home_security._logging import error_fields
from eufy_home_security.devices.recipes import (
    PanTilt,
    Recipe,
    RecipeCommand,
    pan_tilt,
    query_preset_positions,
)
from eufy_home_security.events import DisconnectCause
from eufy_home_security.exceptions import (
    CloudApiError,
    CommandNotAppliedError,
    CommandRejectedError,
    CommandUnsupportedError,
    DeviceTimeoutError,
    EufySecurityError,
    LiveStreamLimitError,
    NoCachedSessionError,
    ProtocolError,
    StationUnreachableError,
    UnsupportedError,
)
from eufy_home_security.models import GuardMode
from eufy_home_security.p2p.messages import CMD_DATABASE, DB_QUERY_HISTORY
from eufy_home_security.p2p.mode_actions import ModeTable
from eufy_home_security.p2p.session import CommandOutcome, P2PCredentials, StationSession
from eufy_home_security.p2p.session.history import HistoryQueries
from eufy_home_security.p2p.session.link import LinkStats
from eufy_home_security.p2p.session.media_stream import MediaStream
from eufy_home_security.p2p.session.recorder import (
    RECORD_LIMIT,
    CommandForm,
    CommandId,
    CommandRecord,
    CommandResult,
    ConnectRecord,
    ConnectResult,
    LinkKind,
    LinkStep,
    Purpose,
    SessionRecorder,
    recorded,
)
from eufy_home_security.p2p.transport import SilentLinkError
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.station import FakeStation
from tests.p2p.test_session import Provider, make_session, wait_until

SECRETS = {
    "account": SYNTHETIC.account_id,
    "serial": SYNTHETIC.station_sn,
    "did": SYNTHETIC.did,
    "camera": SYNTHETIC.camera_sn,
    "text": "s3cret-free-text",
    "path": "/zx/hdd_data0/Camera00/20260102030405.zxvideo",
    "address": "198.51.100.77",
}
LEAK = " ".join(SECRETS.values())


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class Rig:
    """A recorder on a hand-moved clock, driven as the session drives it."""

    def __init__(self) -> None:
        self.clock = Clock()
        self.link = LinkStats()
        self._recorder = SessionRecorder(LinkKind.LOCAL, lambda: self.link, clock=self.clock)

    @recorded(lambda _rig, wanted, *_: wanted)
    async def run(self, wanted: CommandId, *steps: object) -> object:
        answer: object = None
        for step in steps:
            if isinstance(step, float):
                self.clock.now += step
            elif step == "sent":
                self._recorder.sent()
            elif step == "taken":
                self._recorder.taken()
            elif isinstance(step, BaseException):
                raise step
            else:
                answer = step
        return answer

    async def fails(self, wanted: CommandId, *steps: object) -> None:
        with pytest.raises(BaseException):  # noqa: B017, PT011 - whichever the step names
            await self.run(wanted, *steps)

    def connect(self, *, step: str | None = None, error: BaseException | None = None) -> None:
        self.link = replace(self.link, step=step)
        raised: BaseException | None = None
        try:
            with self._recorder.connecting():
                self.clock.now += 2.0
                if error is not None:
                    raise error
        except BaseException as err:
            raised = err
        assert raised is error  # the observed error itself goes on

    @property
    def commands(self) -> tuple[CommandRecord, ...]:
        return self._recorder.last_commands()

    @property
    def connects(self) -> tuple[ConnectRecord, ...]:
        return self._recorder.last_connects()


@pytest.fixture(autouse=True)
def nothing_dropped(
    request: pytest.FixtureRequest, caplog: pytest.LogCaptureFixture
) -> Iterator[None]:
    """A record the recorder could not make is only logged: no test but the one that breaks
    it may see that."""
    caplog.set_level(logging.DEBUG, logger=recorder_module.__name__)
    yield
    dropped = any("record was dropped" in r.getMessage() for r in caplog.get_records("call"))
    assert dropped is ("broken_recorder" in request.node.name)


@pytest.fixture
async def rig() -> Rig:
    return Rig()


def write(command: int = 1224, channel: int | None = 255) -> CommandId:
    return CommandId(Purpose.COMMAND, CommandForm.PAYLOAD, command, channel=channel)


def read(command: int = 1103, channel: int | None = None) -> CommandId:
    return CommandId(Purpose.READ, CommandForm.BARE, command, channel=channel)


REFUSED = CommandUnsupportedError(1224, -108, LEAK)
LOST = StationUnreachableError(LEAK)


# ── one command ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("steps", "result", "code", "error"),
    [
        (("sent", "applied"), CommandResult.APPLIED, None, None),
        (("sent", "taken", "delivered"), CommandResult.DELIVERED, None, None),
        (("sent", "delivered"), CommandResult.NO_ANSWER, None, None),  # a transport ACK at most
        (
            ("sent", "taken", DeviceTimeoutError(LEAK)),
            CommandResult.DELIVERED,
            None,
            "DeviceTimeoutError",
        ),
        (("sent", "taken", LOST), CommandResult.DELIVERED, None, "StationUnreachableError"),
        (("sent", "taken", ProtocolError(LEAK)), CommandResult.FAILED, None, "ProtocolError"),
        (("sent", "taken", REFUSED), CommandResult.REFUSED, -108, "CommandUnsupportedError"),
        (("sent", False), CommandResult.NO_ANSWER, None, None),
        (("sent", True), CommandResult.DELIVERED, None, None),
        (("sent", REFUSED), CommandResult.REFUSED, -108, "CommandUnsupportedError"),
        (
            ("sent", CommandNotAppliedError(1224, LEAK)),
            CommandResult.NOT_APPLIED,
            None,
            "CommandNotAppliedError",
        ),
        (
            ("sent", DeviceTimeoutError(LEAK)),
            CommandResult.NO_ANSWER,
            None,
            "DeviceTimeoutError",
        ),
        (("sent", LOST), CommandResult.LINK_LOST, None, "StationUnreachableError"),
        (("sent", ProtocolError(LEAK)), CommandResult.FAILED, None, "ProtocolError"),
        (("sent", asyncio.CancelledError(LEAK)), CommandResult.CANCELLED, None, None),
        ((LOST,), CommandResult.NOT_SENT, None, "StationUnreachableError"),
        ((DeviceTimeoutError(LEAK),), CommandResult.NOT_SENT, None, "DeviceTimeoutError"),
        ((ValueError(LEAK),), CommandResult.NOT_SENT, None, "ValueError"),
        ((asyncio.CancelledError(),), CommandResult.CANCELLED, None, None),
    ],
)
async def test_a_write_is_recorded_with_how_it_ended(
    rig: Rig, steps: tuple[Any, ...], result: CommandResult, code: int | None, error: str | None
) -> None:
    run = rig.fails if isinstance(steps[-1], BaseException) else rig.run
    await run(write(), 0.25, *steps[:-1], 1.0, steps[-1])
    rig.clock.now += 60.9
    [entry] = rig.commands
    assert entry == CommandRecord(
        link=LinkKind.LOCAL,
        kind=Purpose.COMMAND,
        form=CommandForm.PAYLOAD,
        command=1224,
        command_name="SET_ARMING",
        channel=255,
        result=result,
        code=code,
        error=error,
        sent_after_ms=250 if "sent" in steps else None,
        ms=1250,
        age_s=62,  # since it began
    )


async def test_a_command_sent_again_counts_its_first_send(rig: Rig) -> None:
    await rig.run(write(), 0.5, "sent", 1.0, "sent", "applied")
    assert [(c.sent_after_ms, c.ms) for c in rig.commands] == [(500, 1500)]


async def test_a_command_without_a_name_keeps_its_number(rig: Rig) -> None:
    await rig.run(write(6030, 2), "sent", "applied")
    assert [(c.command, c.command_name, c.channel) for c in rig.commands] == [(6030, None, 2)]


async def test_a_read_is_recorded_only_when_it_did_not_work(rig: Rig) -> None:
    await rig.run(read(), "sent", "dump")
    assert list(rig.commands) == []
    await rig.fails(read(), "sent", DeviceTimeoutError())
    await rig.fails(replace(read(1025), kind=Purpose.RECORDING), LOST)
    assert [(c.command, c.result) for c in rig.commands] == [
        (1103, CommandResult.NO_ANSWER),
        (1025, CommandResult.NOT_SENT),
    ]


async def test_a_running_write_shows_as_pending_and_a_running_read_does_not(rig: Rig) -> None:
    gate = asyncio.Event()

    @recorded(lambda _rig, wanted: wanted)
    async def hold(self: Rig, _wanted: CommandId) -> None:
        self._recorder.sent()
        await gate.wait()

    await rig.run(write(1), "sent", 1.0, "applied")
    tasks = [asyncio.create_task(hold(rig, wanted)) for wanted in (write(), read())]
    await asyncio.sleep(0)
    rig.clock.now += 7.0
    [_before, entry] = rig.commands
    assert (entry.result, entry.ms, entry.age_s, entry.command) == (
        CommandResult.PENDING,
        7000,
        7,
        1224,
    )
    gate.set()
    await asyncio.gather(*tasks)
    assert [c.result for c in rig.commands] == [CommandResult.APPLIED] * 2


async def test_a_step_of_a_command_is_no_entry_of_its_own(rig: Rig) -> None:
    @recorded(lambda _rig: write(1255))
    async def table(self: Rig) -> None:
        await self.run(write(1255), "sent", "applied")
        await self.fails(read(), "sent", DeviceTimeoutError())  # its read-back
        raise CommandNotAppliedError(1255, LEAK)

    with pytest.raises(CommandNotAppliedError):
        await table(rig)
    assert [(c.command, c.result) for c in rig.commands] == [(1255, CommandResult.NOT_APPLIED)]


async def test_a_task_a_command_starts_is_observed_on_its_own(rig: Rig) -> None:
    @recorded(lambda _rig: write(1255))
    async def outer(self: Rig) -> None:
        await asyncio.create_task(cast(Coroutine[Any, Any, Any], self.run(write(1), "sent", True)))

    await outer(rig)
    assert [(c.command, c.sent_after_ms) for c in rig.commands] == [(1, 0), (1255, None)]


# ── which entries stay ───────────────────────────────────────────────────────


async def test_a_refused_write_outlasts_a_day_of_failed_polls_and_other_writes(rig: Rig) -> None:
    await rig.fails(write(), "sent", REFUSED)
    for poll in range(1920):  # one per 45 s
        rig.clock.now += 45.0
        await rig.fails(read(), "sent", DeviceTimeoutError())
        if poll % 3 == 0:
            await rig.fails(read(1307), LOST)
        if poll % 40 == 0:
            await rig.run(write(1400, poll % 12), "sent", "taken", "delivered")
    assert len(rig.commands) == RECORD_LIMIT
    first = rig.commands[0]
    assert (first.result, first.code, first.count) == (CommandResult.REFUSED, -108, 1)
    assert first.age_s == 1920 * 45
    polls = [c for c in rig.commands if c.command == 1103]
    assert sum(c.count for c in polls) == 1920
    assert polls[0].first_age_s == 1919 * 45


async def test_the_newest_alike_stay_apart_and_the_oldest_are_joined(rig: Rig) -> None:
    for _ in range(RECORD_LIMIT + 5):
        await rig.fails(read(), "sent", 1.0, DeviceTimeoutError())
        rig.clock.now += 9.0
    assert [c.count for c in rig.commands] == [6] + [1] * (RECORD_LIMIT - 1)
    joined, newest = rig.commands[0], rig.commands[-1]
    assert (joined.age_s, joined.first_age_s) == (200, 250)  # its newest, its oldest
    assert (newest.age_s, newest.first_age_s) == (10, None)


async def test_entries_alike_but_for_their_times_are_joined(rig: Rig) -> None:
    for turn in range(RECORD_LIMIT + 2):
        await rig.fails(write(), 0.1 * turn, "sent", 1.0 * turn, REFUSED)
        rig.connect()
        rig.clock.now += 10.0 * turn
        rig._recorder.link_ended(DisconnectCause.LINK_SILENT, LOST)
    assert sum(c.count for c in rig.commands) == RECORD_LIMIT + 2
    assert sum(c.count for c in rig.connects) == RECORD_LIMIT + 2


async def test_a_running_command_takes_its_place_by_its_begin(rig: Rig) -> None:
    @recorded(lambda _rig: write(1))
    async def slow(self: Rig) -> None:
        self.clock.now += 1.0
        for command in range(2, RECORD_LIMIT + 1):
            await asyncio.create_task(
                cast(Coroutine[Any, Any, Any], self.run(write(command), "sent", 1.0, "applied"))
            )
        assert [c.command for c in self.commands] == list(range(1, RECORD_LIMIT + 1))
        await asyncio.create_task(
            cast(Coroutine[Any, Any, Any], self.run(write(100), "sent", "applied"))
        )
        assert [c.command for c in self.commands] == [*range(2, RECORD_LIMIT + 1), 100]

    await slow(rig)


async def test_alike_entries_closest_together_are_joined_first(rig: Rig) -> None:
    await rig.run(write(1), "sent", "applied")
    for command in range(2, 10):
        await rig.run(write(command), "sent", "applied")
    await rig.run(write(1), "sent", "applied")  # nine places after the first
    for command in range(10, 18):
        await rig.run(write(command), "sent", "applied")
    for _ in range(3):
        await rig.run(write(18), "sent", "applied")
    assert [c.count for c in rig.commands if c.command == 1] == [1, 1]
    assert [c.count for c in rig.commands if c.command == 18] == [2, 1]


async def test_what_worked_goes_before_a_failed_read_and_that_before_a_failed_write(
    rig: Rig,
) -> None:
    await rig.fails(write(1), "sent", REFUSED)
    await rig.fails(read(2), "sent", DeviceTimeoutError())
    for command in range(3, RECORD_LIMIT + 1):
        await rig.run(write(command), "sent", "applied")
    await rig.fails(write(100), "sent", REFUSED)
    assert [c.command for c in rig.commands[:3]] == [1, 2, 4]  # 3, the oldest that worked, went
    for command in range(101, 100 + RECORD_LIMIT - 2):
        await rig.fails(write(command), "sent", REFUSED)
    assert [c.command for c in rig.commands[:3]] == [1, 2, 100]
    await rig.fails(write(200), "sent", REFUSED)
    assert [c.command for c in rig.commands[:3]] == [1, 100, 101]
    await rig.fails(write(201), "sent", REFUSED)
    assert [c.command for c in rig.commands[:2]] == [100, 101]
    assert len(rig.commands) == RECORD_LIMIT


async def test_without_two_alike_a_connect_that_worked_goes_first(rig: Rig) -> None:
    rig.connect(error=CloudApiError(1, LEAK))
    rig.connect()
    rig._recorder.link_ended(DisconnectCause.CLOSED)
    for code in range(2, RECORD_LIMIT + 1):
        rig.connect(error=CloudApiError(code, LEAK))
    assert [c.error_code for c in rig.connects] == list(range(1, RECORD_LIMIT + 1))


async def test_a_connect_that_worked_outlasts_a_night_of_failed_ones(rig: Rig) -> None:
    rig.link = LinkStats(connect_path="lan")
    with rig._recorder.purpose(Purpose.START):
        rig.connect()
    rig.clock.now += 3600.0
    rig._recorder.link_ended(DisconnectCause.LINK_SILENT, SilentLinkError(LEAK))
    for attempt in range(1000):
        purpose = Purpose.RECONNECT if attempt % 5 == 0 else Purpose.READ
        with rig._recorder.purpose(purpose):
            rig.connect(step=LinkStep.LAN_SEARCH, error=LOST)
        rig.clock.now += 45.0
    assert len(rig.connects) == RECORD_LIMIT
    first = rig.connects[0]
    assert (first.result, first.up_s, first.ended) == (
        ConnectResult.CONNECTED,
        3600,
        DisconnectCause.LINK_SILENT,
    )
    assert sum(c.count for c in rig.connects) == 1001


# ── one connect ──────────────────────────────────────────────────────────────


async def test_a_connect_is_followed_to_its_end(rig: Rig) -> None:
    rig.link = LinkStats(connect_path="rendezvous")
    with rig._recorder.purpose(Purpose.START):
        rig.connect()
    rig.clock.now += 30.0
    up = ConnectRecord(
        link=LinkKind.LOCAL,
        trigger=Purpose.START,
        result=ConnectResult.CONNECTED,
        path="rendezvous",
        ms=2000,
        up_s=30,
        age_s=32,
    )
    assert rig.connects == (up,)
    rig._recorder.link_ended(DisconnectCause.STATION_CLOSED, CommandRejectedError(1, 7, LEAK))
    rig._recorder.link_ended(DisconnectCause.CLOSED)  # the first end counts
    rig.clock.now += 10.0
    assert rig.connects == (
        replace(
            up,
            age_s=42,
            ended=DisconnectCause.STATION_CLOSED,
            ended_error="CommandRejectedError",
            ended_code=7,
        ),
    )


async def test_a_link_replaced_without_a_cause_ended_unknown(rig: Rig) -> None:
    rig.connect()
    rig._recorder.link_ended(None)
    [entry] = rig.connects
    assert (entry.ended, entry.ended_error) == ("unknown", None)


@pytest.mark.parametrize(
    ("step", "path"),
    [
        (LinkStep.LAN_SEARCH, None),
        (LinkStep.RENDEZVOUS, None),
        (LinkStep.HANDSHAKE, "lan"),
        (LinkStep.KEY, "lan"),
        ("call", None),
        (None, None),
    ],
)
async def test_a_failed_connect_names_its_step_and_only_its_own_path(
    rig: Rig, step: str | None, path: str | None
) -> None:
    """Before a link stands, the link's path is still the one of the link before."""
    rig.link = LinkStats(connect_path="lan")
    rig.connect(step=step, error=CloudApiError(10013, LEAK))
    [entry] = rig.connects
    assert (entry.result, entry.step, entry.path) == (ConnectResult.FAILED, step, path)
    assert (entry.error, entry.error_code) == ("CloudApiError", 10013)
    assert (entry.trigger, entry.up_s, entry.ended) == (Purpose.UNKNOWN, None, None)


async def test_a_loss_during_a_connect_is_named(rig: Rig) -> None:
    rig.link = LinkStats(step=LinkStep.KEY)

    def lose() -> NoReturn:
        rig._recorder.link_ended(None)  # the old link dropped before the new one
        rig._recorder.link_ended(DisconnectCause.STATION_CLOSED, LOST)
        raise StationUnreachableError(LEAK)

    with pytest.raises(StationUnreachableError), rig._recorder.connecting():
        lose()
    [entry] = rig.connects
    assert (entry.result, entry.ended, entry.ended_error) == (
        ConnectResult.FAILED,
        DisconnectCause.STATION_CLOSED,
        "StationUnreachableError",
    )


async def test_a_running_connect_shows_its_step_so_far(rig: Rig) -> None:
    with rig._recorder.connecting():
        rig.link = LinkStats(step=LinkStep.RENDEZVOUS)
        rig.clock.now += 5.0
        [entry] = rig.connects
    assert (entry.result, entry.step, entry.ms) == (
        ConnectResult.CONNECTING,
        LinkStep.RENDEZVOUS,
        5000,
    )
    assert [c.result for c in rig.connects] == [ConnectResult.CONNECTED]


async def test_a_cancelled_connect_is_no_failure(rig: Rig) -> None:
    rig.connect(step=LinkStep.LAN_SEARCH, error=asyncio.CancelledError())
    [entry] = rig.connects
    assert (entry.result, entry.error) == (ConnectResult.CANCELLED, None)


async def test_the_command_that_needed_the_link_is_the_trigger(rig: Rig) -> None:
    @recorded(lambda _rig, wanted: wanted)
    async def needs_link(self: Rig, _wanted: CommandId) -> None:
        self.connect()

    await needs_link(rig, read())
    await needs_link(rig, write())
    with rig._recorder.purpose(Purpose.RECONNECT):
        rig.connect()
    rig.connect()
    assert [c.trigger for c in rig.connects] == [
        Purpose.READ,
        Purpose.COMMAND,
        Purpose.RECONNECT,
        Purpose.UNKNOWN,
    ]


async def test_an_extra_session_adds_only_its_failed_connects(rig: Rig) -> None:
    extra = Rig()
    extra._recorder.record_into(rig._recorder)
    extra.connect()
    assert list(rig.connects) == []

    @recorded(lambda _rig: CommandId(Purpose.LIVE_VIEW, None, 1003, channel=3))
    async def live(_self: Rig) -> None:
        extra.connect(error=LOST)
        raise LOST

    with pytest.raises(StationUnreachableError):
        await live(rig)
    [connect], [command] = rig.connects, rig.commands
    assert (connect.extra_session, connect.trigger) == (True, Purpose.LIVE_VIEW)
    assert (command.kind, command.result) == (Purpose.LIVE_VIEW, CommandResult.NOT_SENT)


# ── fixed words and numbers only ─────────────────────────────────────────────


def assert_clean(*records: object) -> None:
    for record in records:
        for text in (repr(record), json.dumps(asdict(cast(Any, record)))):
            for name, secret in SECRETS.items():
                assert secret not in text, name


async def test_no_text_of_an_error_or_a_link_reaches_a_record(rig: Rig) -> None:
    class CodedError(CloudApiError):
        """A library error whose code is a text."""

        def __init__(self) -> None:
            super().__init__(cast(Any, LEAK), LEAK, endpoint=LEAK, device_sn=SECRETS["serial"])

    for error in (REFUSED, LOST, CodedError(), CommandNotAppliedError(1, LEAK), OSError(LEAK)):
        await rig.fails(write(), "sent", error)
        await rig.fails(read(), error)
        rig.connect(step=LinkStep.KEY, error=error)
        rig.connect()
        rig._recorder.link_ended(DisconnectCause.UNREACHABLE, error)
    await rig.run(write(), "sent", LEAK)
    assert_clean(*rig.commands, *rig.connects)


@pytest.mark.parametrize("code", [2**31, -(2**31), 10**4000, True, "7", None])
def test_only_a_code_of_a_codes_size_is_kept(code: object) -> None:
    assert error_fields(CommandRejectedError(1, cast(Any, code))) == ("CommandRejectedError", None)
    assert error_fields(CommandRejectedError(1, 1 - 2**31)) == ("CommandRejectedError", 1 - 2**31)


# ── the observed call is never changed ───────────────────────────────────────


async def test_a_broken_recorder_changes_nothing_for_the_calls(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_: object) -> NoReturn:
        raise RuntimeError(LEAK)

    monkeypatch.setattr(rig._recorder, "_clock", broken)
    assert await rig.run(write(), "sent", "answer") == "answer"
    with pytest.raises(CommandUnsupportedError) as refused:
        await rig.run(write(), "sent", REFUSED)
    assert refused.value is REFUSED
    with rig._recorder.connecting():
        pass
    with pytest.raises(StationUnreachableError), rig._recorder.connecting():
        raise LOST
    rig._recorder.link_ended(None)
    assert (rig.commands, rig.connects) == ((), ())

    @recorded(cast(Any, broken))
    async def undescribed(_self: Rig) -> int:
        return 7

    assert await undescribed(rig) == 7


async def test_nothing_is_held_once_a_command_ended(rig: Rig) -> None:
    await rig.run(write(), "sent", True)
    await rig.fails(read(), LOST)
    with rig._recorder.purpose(Purpose.START), rig._recorder.purpose(Purpose.READ):
        rig.connect()
        assert rig._recorder._purposes
    assert not rig._recorder._purposes
    assert not rig._recorder._running


# ── the session ──────────────────────────────────────────────────────────────


@pytest.fixture
async def station() -> AsyncIterator[FakeStation]:
    fake = FakeStation()
    await fake.start()
    yield fake
    fake.stop()


@pytest.fixture
async def session(
    station: FakeStation, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[StationSession]:
    monkeypatch.setattr(session_module, "PARAM_SETTLE", 0.05)
    monkeypatch.setattr(session_module, "COMMAND_RESEND_AFTER", 0.1)
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.4)
    monkeypatch.setattr(session_module, "DISCOVERY_ATTEMPTS", 1)
    monkeypatch.setattr(session_module, "DISCOVERY_TIMEOUT", 0.3)
    monkeypatch.setattr(session_module, "HANDSHAKE_TIMEOUT", 0.3)
    session = make_session(station, Provider(station))
    yield session
    await session.async_close()


def commands(session: StationSession) -> list[tuple[Any, ...]]:
    return [
        (c.kind, c.form, c.command, c.sub_command, c.channel, c.result, c.code)
        for c in session.stats().last_commands
    ]


def connects(session: StationSession) -> list[tuple[Any, ...]]:
    return [(c.trigger, c.result, c.step, c.path, c.ended) for c in session.stats().last_connects]


type Send = Callable[[StationSession], Coroutine[Any, Any, object]]


@pytest.mark.parametrize(
    ("send", "form", "command", "channel"),
    [
        (lambda s: s.async_send_command(1400, channel=2), CommandForm.PAYLOAD, 1400, 2),
        (
            lambda s: s.async_send_alarm(1015, {"time_out": 1}, channel=2, on=True),
            CommandForm.PAYLOAD,
            1015,
            2,
        ),
        (lambda s: s.async_send_ecb_scalar(1250, 1, channel=2), CommandForm.SCALAR, 1250, 2),
        (lambda s: s.async_send_string_command(1216, "x"), CommandForm.STRING, 1216, 255),
        (
            lambda s: s.async_send_json_frame(1271, lambda _: b"{}", header_channel=2),
            CommandForm.JSON,
            1271,
            2,
        ),
        (
            lambda s: s.async_run_recipe(pan_tilt(PanTilt.LEFT), channel=2),
            CommandForm.DOORBELL,
            6030,
            2,
        ),
        (
            lambda s: s.async_run_recipe(
                Recipe(identifier="x", cmd=RecipeCommand.SET_PAYLOAD, sub_cmd=6030), channel=2
            ),
            CommandForm.PAYLOAD,
            6030,
            2,
        ),
        (lambda s: s.async_set_guard_mode(GuardMode.HOME), CommandForm.PAYLOAD, 1224, 255),
        (
            lambda s: s.async_set_guard_mode(GuardMode.HOME, scalar=True),
            CommandForm.SCALAR,
            1224,
            255,
        ),
        (lambda s: s.async_set_tone_file(3), CommandForm.PAYLOAD, 1201, 0),
    ],
)
async def test_every_write_path_leaves_one_entry(
    session: StationSession, send: Send, form: CommandForm, command: int, channel: int
) -> None:
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(session_module, "TONE_CONFIRM_TIMEOUT", 0.1)
        patch.setattr(session_module, "COMMAND_TIMEOUT", 0.2)
        with contextlib.suppress(CommandNotAppliedError, DeviceTimeoutError):
            await send(session)  # the fake does not answer every command: it left all the same
    [entry] = session.stats().last_commands
    assert (entry.kind, entry.form, entry.command) == (Purpose.COMMAND, form, command)
    assert (entry.channel, entry.link) == (channel, LinkKind.LOCAL)
    assert entry.sent_after_ms is not None
    assert entry.result is not CommandResult.PENDING
    assert connects(session)[0][:2] == (Purpose.COMMAND, ConnectResult.CONNECTED)


@pytest.mark.parametrize(
    ("ask", "command", "sub_command"),
    [
        (lambda s: s.async_get_params(timeout=0.1), 1103, None),
        (lambda s: s.async_get_storage(timeout=0.1), 1307, 11001),
        (lambda s: s.async_get_disk_list(timeout=0.1), 1307, 11020),
        (lambda s: s.async_get_hub_storage(timeout=0.1), 55000, None),
        (lambda s: s.async_get_sd_info(timeout=0.1), 1144, None),
        (
            lambda s: s.async_query_events(
                [SECRETS["camera"]], "20260101", "20260102", timeout=0.1
            ),
            CMD_DATABASE,
            10000,
        ),
        (lambda s: s.async_event_summaries(timeout=0.1), CMD_DATABASE, 10013),
        (
            lambda s: s.async_list_history("20260101", timeout=0.1),
            CMD_DATABASE,
            DB_QUERY_HISTORY,
        ),
        (lambda s: s.async_fetch_still(SECRETS["path"], timeout=0.1), 1308, None),
        (lambda s: s.async_run_recipe(query_preset_positions(), timeout=0.1), 6034, None),
    ],
)
async def test_every_read_leaves_an_entry_when_unanswered(
    station: FakeStation, session: StationSession, ask: Send, command: int, sub_command: int | None
) -> None:
    await session.async_connect()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(session._link, "decode_json", lambda _frame: None)
        patch.setattr(session._link, "decode_receipt", lambda *_: None)
        patch.setattr(session_module, "parse_sd_card_info", lambda *_a, **_k: None)
        with pytest.raises(DeviceTimeoutError):
            await ask(session)
    [entry] = session.stats().last_commands
    assert (entry.kind, entry.command, entry.sub_command) == (Purpose.READ, command, sub_command)
    assert (entry.result, entry.error) == (CommandResult.NO_ANSWER, "DeviceTimeoutError")
    assert_clean(entry)


async def test_reads_that_worked_leave_no_entry(session: StationSession) -> None:
    await session.async_get_params()
    await session.async_get_storage()
    assert session.stats().last_commands == ()
    assert connects(session) == [(Purpose.READ, ConnectResult.CONNECTED, None, "lan", None)]


async def test_a_refusal_a_receipt_and_silence_are_told_apart(
    station: FakeStation, session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "COMMAND_TIMEOUT", 0.2)
    station.unhandled_commands.add(1400)
    station.unanswered_commands.add(1402)
    with pytest.raises(CommandUnsupportedError):
        await session.async_send_command(1400, channel=1)
    await session.async_send_command(1401, channel=1)
    await session.async_send_command(1402, channel=1)
    assert [c[2:] for c in commands(session)] == [
        (1400, None, 1, CommandResult.REFUSED, -108),
        (1401, None, 1, CommandResult.DELIVERED, None),
        (1402, None, 1, CommandResult.NO_ANSWER, None),
    ]


async def test_an_arm_answered_with_another_mode_names_no_mode(
    station: FakeStation, session: StationSession
) -> None:
    """The error's code is the mode the station reported: a value, not a code."""
    station.unanswered_commands.add(1224)
    arm = asyncio.create_task(session.async_set_guard_mode(GuardMode.HOME))
    await wait_until(lambda: [c for c in session.stats().last_commands if c.sent_after_ms])
    station.send_alarm_mode(int(GuardMode.AWAY))
    with pytest.raises(CommandRejectedError):
        await arm
    [entry] = session.stats().last_commands
    assert (entry.result, entry.code) == (CommandResult.NOT_APPLIED, None)
    assert entry.error == "CommandRejectedError"


@pytest.mark.parametrize("verify", [True, False])
async def test_a_mode_table_is_only_as_applied_as_its_read_back(
    station: FakeStation, session: StationSession, monkeypatch: pytest.MonkeyPatch, verify: bool
) -> None:
    monkeypatch.setattr(session_module, "MODE_TABLE_READBACK_DELAY", 0.0)
    station.apply_settings = False
    table = ModeTable(mode=GuardMode.HOME, actions={0: 1})
    with pytest.raises(CommandNotAppliedError) if verify else contextlib.nullcontext():
        await session.async_set_mode_table(table, verify=verify)
    result = CommandResult.NOT_APPLIED if verify else CommandResult.DELIVERED
    assert commands(session) == [(Purpose.COMMAND, CommandForm.JSON, 1255, None, 255, result, None)]


async def test_a_station_out_of_reach_shows_the_search_that_failed(
    station: FakeStation, session: StationSession
) -> None:
    station.stop()
    with pytest.raises(StationUnreachableError):
        await session.async_set_guard_mode(GuardMode.HOME)
    [connect] = session.stats().last_connects
    assert connect.trigger is Purpose.COMMAND
    assert (connect.result, connect.step) == (ConnectResult.FAILED, LinkStep.LAN_SEARCH)
    assert (connect.error, connect.path) == ("StationUnreachableError", None)
    assert connect.ms >= 250
    assert commands(session)[0][5:] == (CommandResult.NOT_SENT, None)


async def test_a_handshake_and_a_key_failure_name_their_step(
    station: FakeStation, session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def refused(**_: object) -> P2PCredentials:
        raise NoCachedSessionError(LEAK)

    link = session._p2p
    monkeypatch.setattr(link, "_credentials", refused)
    with pytest.raises(NoCachedSessionError):
        await session.async_connect()
    monkeypatch.setattr(station, "_on_conn_init", lambda *_a, **_k: None, raising=False)
    monkeypatch.setattr(link, "_on_chunk", lambda _chunk: None)
    with pytest.raises(StationUnreachableError):
        await session.async_connect()
    assert [(c.step, c.path, c.error) for c in session.stats().last_connects] == [
        (LinkStep.KEY, "lan", "NoCachedSessionError"),
        (LinkStep.HANDSHAKE, "lan", "StationUnreachableError"),
    ]


async def test_the_supervisor_starts_loses_and_reconnects(
    station: FakeStation, session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "RECONNECT_BACKOFF", (0.05,))
    await session.async_start()
    station.send_close()
    await wait_until(lambda: session.stats().connects == 2 and session.announced)
    assert connects(session) == [
        (Purpose.START, ConnectResult.CONNECTED, None, "lan", DisconnectCause.STATION_CLOSED),
        (Purpose.RECONNECT, ConnectResult.CONNECTED, None, "lan", None),
    ]
    assert session.stats().last_connects[0].ended_error == "StationClosedLinkError"
    await session.async_close()
    assert connects(session)[-1][-1] == DisconnectCause.CLOSED


@pytest.mark.parametrize("ending", ["cancel", "timeout", "error"])
async def test_a_command_ends_as_it_would_without_the_record(
    station: FakeStation, session: StationSession, monkeypatch: pytest.MonkeyPatch, ending: str
) -> None:
    """Same exception, same time, nothing left behind."""
    await session.async_connect()
    monkeypatch.setattr(session._link, "acked", lambda *_: False)
    monkeypatch.setattr(session._link, "decode_json", lambda _frame: None)
    monkeypatch.setattr(session._link, "decode_receipt", lambda *_: None)
    unhandled: list[dict[str, Any]] = []
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(lambda _loop, context: unhandled.append(context))
    started = loop.time()
    before = asyncio.all_tasks()
    try:
        if ending == "cancel":
            task = asyncio.create_task(session.async_send_command(1400, timeout=0.2))
            await asyncio.sleep(0.05)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert loop.time() - started < 0.15
        elif ending == "timeout":
            with pytest.raises(TimeoutError):
                async with asyncio.timeout(0.05):
                    await session.async_send_command(1400, timeout=0.2)
            assert loop.time() - started < 0.15
        else:
            with pytest.raises(DeviceTimeoutError):
                await session.async_send_command(1400, timeout=0.2)
            assert 0.35 <= loop.time() - started < 0.8  # its own result wait
        gc.collect()
        await asyncio.sleep(0)
        assert asyncio.all_tasks() <= before
        assert unhandled == []
    finally:
        loop.set_exception_handler(None)
    expected = CommandResult.NO_ANSWER if ending == "error" else CommandResult.CANCELLED
    assert [c.result for c in session.stats().last_commands] == [expected]
    assert not session._recorder._running
    assert not session._op_lock.locked()


async def test_a_live_open_is_recorded_when_its_picture_comes(
    session: StationSession,
) -> None:
    async with await session.async_open_live(0) as stream:
        await anext(aiter(stream))
        async with await session.async_open_live(1) as second:  # on an extra session
            await anext(aiter(second))
    assert commands(session) == [
        (Purpose.LIVE_VIEW, CommandForm.PAYLOAD, 1003, None, 0, CommandResult.APPLIED, None),
        (Purpose.LIVE_VIEW, CommandForm.PAYLOAD, 1003, None, 1, CommandResult.APPLIED, None),
    ]
    assert connects(session) == [(Purpose.LIVE_VIEW, ConnectResult.CONNECTED, None, "lan", None)]


async def test_a_live_open_that_shows_no_picture_says_why(
    station: FakeStation, session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    station.live_open_receipt_code = -204
    async with await session.async_open_live(0) as stream:
        with pytest.raises(CommandRejectedError):
            await anext(aiter(stream))
    with pytest.raises(CommandRejectedError):  # refused by the library: the camera did not wake
        await session.async_open_live(0)
    station.live_open_receipt_code = 0
    monkeypatch.setattr(session._media_slot, "take_reply", lambda *_: True)
    monkeypatch.setattr(MediaStream, "_feed", lambda *_a, **_k: None)
    async with await session.async_open_live(1, first_frame_timeout=0.2) as stream:
        with pytest.raises((DeviceTimeoutError, CommandNotAppliedError)):
            await anext(aiter(stream))
    async with await session.async_open_live(2, first_frame_timeout=5):
        pass
    results = [(c.channel, c.result, c.code) for c in session.stats().last_commands]
    assert results[0] == (0, CommandResult.REFUSED, -204)
    assert results[1] == (0, CommandResult.NOT_SENT, -204)
    assert results[2][0:2] in {(1, CommandResult.NOT_APPLIED), (1, CommandResult.NO_ANSWER)}
    assert results[3:] == [(2, CommandResult.CANCELLED, None)]


async def test_a_live_view_the_station_ends_before_a_picture_failed(
    session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(MediaStream, "_feed", lambda *_a, **_k: None)
    async with await session.async_open_live(0) as stream:
        stream._finish()
    [entry] = session.stats().last_commands
    assert (entry.result, entry.error) == (CommandResult.FAILED, None)


async def test_a_live_open_past_the_budget_was_not_sent(session: StationSession) -> None:
    session.max_sessions = 2
    async with await session.async_open_live(0) as stream:
        await anext(aiter(stream))
        with pytest.raises(LiveStreamLimitError):
            await session.async_open_live(1)
    last = session.stats().last_commands[-1]
    assert (last.channel, last.result, last.error) == (
        1,
        CommandResult.NOT_SENT,
        "LiveStreamLimitError",
    )


async def test_a_recording_leaves_an_entry_only_when_it_fails(
    session: StationSession,
) -> None:
    path = SECRETS["path"]
    assert await session.async_trigger_frame(path, 0)
    assert session.stats().last_commands == ()
    assert session.stats().last_connects == ()  # it ran on a session of its own
    with pytest.raises(UnsupportedError):
        await session.async_trigger_frame(SECRETS["text"], 0)
    [entry] = session.stats().last_commands
    assert (entry.kind, entry.command, entry.result) == (
        Purpose.RECORDING,
        1025,
        CommandResult.NOT_SENT,
    )
    assert_clean(entry)


async def test_the_snapshot_is_json_and_holds_no_value_of_the_session(
    station: FakeStation, session: StationSession
) -> None:
    await session.async_start()
    station.unhandled_commands.add(1400)
    with pytest.raises(CommandUnsupportedError):
        await session.async_send_command(1400, payload={"value": SECRETS["text"]})
    await session.async_send_string_command(1216, SECRETS["text"])
    with pytest.raises(ValueError, match="holds 127"):
        await session.async_send_string_command(1216, SECRETS["text"] * 100)
    station.send_close()
    await wait_until(lambda: not session.connected)
    stats = session.stats()
    assert len(stats.last_commands) == 3
    assert_clean(*stats.last_commands, *stats.last_connects)
    assert json.loads(json.dumps(asdict(stats)))["last_connects"][0]["trigger"] == "start"


# ── what the words mean ──────────────────────────────────────────────────────


class _Asked(BaseException):
    """Ends a call where its command is named, before the method itself runs."""


class _Names:
    """A session's stand-in: keeps what a call says it sends, and goes no further."""

    def __init__(self) -> None:
        self._recorder = self
        self.named: list[CommandId] = []

    def begin(self, wanted: Callable[[], CommandId]) -> NoReturn:
        self.named.append(wanted())
        raise _Asked


def _recorded_methods() -> dict[str, Any]:
    code = Rig.run.__code__  # what recorded() makes of any method
    return {
        f"{owner.__name__}.{name}": method
        for owner in (StationSession, HistoryQueries)
        for name, method in vars(owner).items()
        if getattr(method, "__code__", None) is code
    }


ARGUMENTS: dict[str, Any] = {
    "command": 1400,
    "channel": 2,
    "header_channel": 2,
    "scalar": True,
    "verb": 10999,
    "recipe": pan_tilt(PanTilt.LEFT),
    "stream": SimpleNamespace(channel=2),
}


def test_every_recorded_method_is_in_the_walk() -> None:
    sources = Path(recorder_module.__file__).parents[2].rglob("*.py")
    marked = sum(len(re.findall(r"^ +@recorded", s.read_text(), re.MULTILINE)) for s in sources)
    assert len(_recorded_methods()) == marked


@pytest.mark.parametrize("name", _recorded_methods())
async def test_a_call_names_its_command_however_its_arguments_are_passed(name: str) -> None:
    method = _recorded_methods()[name]
    parameters = list(inspect.signature(method).parameters.values())[1:]
    values = {p.name: ARGUMENTS.get(p.name, object()) for p in parameters}
    positional = [p.name for p in parameters if p.kind is p.POSITIONAL_OR_KEYWORD]
    named = _Names()
    for by_position in (positional, []):
        keywords = {key: value for key, value in values.items() if key not in by_position}
        with pytest.raises(_Asked):
            await method(named, *(values[key] for key in by_position), **keywords)
    first, second = named.named
    assert first == second
    if "command" in values:
        assert first.command == 1400
    if values.keys() & {"channel", "header_channel", "stream"}:
        assert first.channel == 2
    if "scalar" in values:
        assert first.form is CommandForm.SCALAR
    if "verb" in values:
        assert first.sub_command == 10999


async def test_a_receipt_is_no_result_whatever_frame_it_answers(session: StationSession) -> None:
    await session.async_send_string_command(1216, "x")
    await session.async_send_json_frame(1271, lambda _: b"{}", header_channel=2)
    assert [c.result for c in session.stats().last_commands] == [CommandResult.DELIVERED] * 2


async def test_an_unverified_mode_table_without_a_receipt_got_no_answer(
    session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(FakeStation, "_on_mode_table", lambda *_: None)
    await session.async_set_mode_table(ModeTable(mode=GuardMode.HOME, actions={0: 1}), verify=False)
    assert commands(session)[0][5] == CommandResult.NO_ANSWER


async def test_a_mode_table_taken_whose_read_back_is_silent_was_delivered(
    station: FakeStation, session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "PARAM_QUERY_TIMEOUT", 0.3)
    station.answer_params = False
    with pytest.raises(DeviceTimeoutError):
        await session.async_set_mode_table(ModeTable(mode=GuardMode.HOME, actions={0: 1}))
    assert commands(session)[0][5] == CommandResult.DELIVERED


async def test_the_stop_of_an_abandoned_stream_is_no_send_of_the_next_open(
    station: FakeStation, session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = await session.async_open_live(0)
    await anext(aiter(first))
    monkeypatch.setattr(MediaStream, "_expired", lambda stream, _now: not stream._closed)
    monkeypatch.setattr(session._media_slot, "drain_wait", lambda _deadline: 0.05)
    opening = asyncio.create_task(session.async_open_live(1))
    await wait_until(lambda: session._media_slot.stream is None)
    station.send_close()
    await wait_until(lambda: not session.connected)
    monkeypatch.setattr(session._media_slot, "drain_wait", lambda _deadline: 0.0)
    with pytest.raises(StationUnreachableError):
        await opening
    last = session.stats().last_commands[-1]
    assert (last.channel, last.result, last.sent_after_ms) == (1, CommandResult.NOT_SENT, None)


async def test_a_stream_nobody_reads_is_recorded_when_it_is_reclaimed(
    session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(MediaStream, "_feed", lambda *_a, **_k: None)
    await session.async_open_live(0, first_frame_timeout=0.05)
    await asyncio.sleep(0.1)
    session._media_slot.close_abandoned()
    [entry] = session.stats().last_commands
    assert (entry.result, entry.error) == (CommandResult.NO_ANSWER, "DeviceTimeoutError")


async def test_a_station_that_went_to_sleep_names_no_error(
    session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    await session.async_connect()
    monkeypatch.setattr(session, "on_demand", True)
    transport = session._p2p._transport
    assert transport is not None
    transport._report_lost(SilentLinkError(LEAK))
    [entry] = session.stats().last_connects
    assert (entry.ended, entry.ended_error) == (DisconnectCause.IDLE, None)


async def test_a_purpose_inside_another_gives_way_to_it_again(rig: Rig) -> None:
    with rig._recorder.purpose(Purpose.START):
        with rig._recorder.purpose(Purpose.READ):
            rig.connect()
        rig.connect()
    assert [c.trigger for c in rig.connects] == [Purpose.READ, Purpose.START]


async def test_an_alarm_confirmed_after_the_commands_own_wait_was_applied(
    station: FakeStation, session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No receipt within the wait, then the siren's own frame."""
    monkeypatch.setattr(session_module, "COMMAND_TIMEOUT", 0.1)
    monkeypatch.setattr(session_module, "COMMAND_RESULT_TIMEOUT", 0.2)
    station.unanswered_commands.add(1202)
    send = session.async_send_alarm(1202, {"time_out": 9}, channel=2, on=True)
    ringing = asyncio.create_task(send)
    await wait_until(lambda: bool(session._siren_waiters))
    await wait_until(lambda: not session._op_lock.locked())
    assert not ringing.done()
    session._siren_waiters[0][3].set_result(None)
    assert await ringing is CommandOutcome.APPLIED
    assert commands(session)[0][5] == CommandResult.APPLIED


async def test_talkback_is_answered_by_a_receipt(
    session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    await session.async_connect()

    async def receipt(send: Callable[[], None], *_: object, **__: object) -> bool:
        send()
        return True

    monkeypatch.setattr(session, "_request", receipt)
    recipe = pan_tilt(PanTilt.LEFT)
    stream = cast(MediaStream, SimpleNamespace(channel=2))
    await session._send_talkback_command(recipe, stream, session._require_transport())
    assert commands(session)[0][5] == CommandResult.DELIVERED


async def test_a_scalar_is_answered_by_its_result(session: StationSession) -> None:
    await session.async_send_ecb_scalar(1250, 1, channel=2)
    assert commands(session)[0][5] == CommandResult.APPLIED


async def test_a_doorbell_command_is_answered_by_a_receipt(session: StationSession) -> None:
    await session.async_run_recipe(pan_tilt(PanTilt.LEFT), channel=2)
    assert commands(session)[0][5] == CommandResult.DELIVERED


async def test_an_arm_taken_whose_read_back_is_silent_was_delivered(
    station: FakeStation, session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(session_module, "PARAM_QUERY_TIMEOUT", 0.2)
    monkeypatch.setattr(session, "_arm_result", lambda *_a, **_k: None)
    monkeypatch.setattr(session, "_decode_alarm_mode", lambda _frame: None)
    station.answer_params = False
    with pytest.raises(DeviceTimeoutError):
        await session.async_set_guard_mode(GuardMode.HOME, timeout=0.2)
    [entry] = session.stats().last_commands
    assert (entry.result, entry.error) == (CommandResult.DELIVERED, "DeviceTimeoutError")


async def test_a_command_taken_and_then_cancelled_is_cancelled(rig: Rig) -> None:
    await rig.fails(write(), "sent", "taken", asyncio.CancelledError())
    assert [c.result for c in rig.commands] == [CommandResult.CANCELLED]


# ── a recording that breaks ──────────────────────────────────────────────────


async def test_a_recording_that_breaks_later_shows_as_the_end_of_the_sessions_link(
    station: FakeStation, session: StationSession
) -> None:
    async with await session.async_open_recording(SECRETS["path"], 0) as stream:
        await anext(aiter(stream))
        station.send_close()
        await wait_until(lambda: not session.connected)
    assert session.stats().last_commands == ()
    assert connects(session) == [
        (Purpose.RECORDING, ConnectResult.CONNECTED, None, "lan", DisconnectCause.STATION_CLOSED)
    ]


async def test_a_recording_that_breaks_on_an_extra_session_shows_nowhere(
    session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    streams: list[MediaStream] = []
    opened = MediaStream._opened

    def breaks(stream: MediaStream, error: BaseException | None) -> None:
        opened(stream, error)
        if error is None:
            streams.append(stream)
            transport = cast(StationSession, stream._session)._p2p._transport
            assert transport is not None
            transport._report_lost(SilentLinkError(LEAK))

    monkeypatch.setattr(MediaStream, "_opened", breaks)

    async def discard(_data: bytes) -> None: ...

    with contextlib.suppress(EufySecurityError):
        await session.async_play_recording(SECRETS["path"], 0, discard, realtime=False)
    assert streams
    assert session.stats().last_commands == ()
    assert session.stats().last_connects == ()


# ── entries that must stay, values that must not ─────────────────────────────


async def test_a_taken_write_that_ended_in_an_error_is_kept_as_a_failure(rig: Rig) -> None:
    await rig.fails(write(1), "sent", "taken", DeviceTimeoutError())
    for command in range(2, 2 * RECORD_LIMIT):
        await rig.run(write(command), "sent", "applied")
    assert rig.commands[0].command == 1


async def test_the_entry_of_the_link_that_is_up_is_never_dropped(rig: Rig) -> None:
    rig.connect()
    extra = Rig()
    extra._recorder.record_into(rig._recorder)
    for code in range(2 * RECORD_LIMIT):  # a second live view that fails, each time otherwise
        extra.connect(error=CloudApiError(code, LEAK))
    assert len(rig.connects) == RECORD_LIMIT
    assert rig.connects[0].result is ConnectResult.CONNECTED
    rig._recorder.link_ended(DisconnectCause.CLOSED)
    assert rig.connects[0].ended == DisconnectCause.CLOSED
    extra.connect(error=CloudApiError(-1, LEAK))
    assert all(c.result is ConnectResult.FAILED for c in rig.connects)


async def test_a_joined_entry_counts_from_the_first_to_begin(rig: Rig) -> None:
    """Of two alike commands that overlapped, the one that began first may end last."""

    @recorded(lambda _rig: write(1))
    async def outer(self: Rig) -> None:
        self.clock.now += 5.0
        inner = self.run(write(1), "sent", LOST)
        with contextlib.suppress(StationUnreachableError):
            await asyncio.create_task(cast(Coroutine[Any, Any, Any], inner))
        self._recorder.sent()
        raise LOST

    with pytest.raises(StationUnreachableError):
        await outer(rig)
    for command in range(2, RECORD_LIMIT + 1):
        await rig.run(write(command), "sent", "applied")
    [joined] = [c for c in rig.commands if c.command == 1]
    assert (joined.count, joined.age_s, joined.first_age_s) == (2, 5, 5)


@pytest.mark.parametrize("channel", [SECRETS["serial"], 2.5, object()])
async def test_a_channel_that_is_no_number_is_left_out(rig: Rig, channel: object) -> None:
    @recorded(lambda _rig: write(1400, cast(int, channel)))
    async def send(self: Rig) -> None:
        assert self.commands[0].channel is None  # while it runs, too
        raise TypeError(LEAK)

    with pytest.raises(TypeError):
        await send(rig)
    assert [(c.command, c.channel) for c in rig.commands] == [(1400, None)]
    assert_clean(*rig.commands)


async def test_an_arm_taken_whose_link_then_goes_was_delivered(
    station: FakeStation, session: StationSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(FakeStation, "_on_command", lambda *_: None)  # its receipt, no more
    await session.async_connect()
    arming = asyncio.create_task(session.async_set_guard_mode(GuardMode.HOME))
    await wait_until(lambda: any(obj.get("cmd") == 1224 for obj in station.received))
    await asyncio.sleep(0.05)
    station.send_close()
    with pytest.raises(StationUnreachableError):
        await arming
    [entry] = session.stats().last_commands
    assert (entry.result, entry.error) == (CommandResult.DELIVERED, "StationUnreachableError")


@pytest.mark.parametrize(
    ("send", "command"),
    [
        (lambda s: s.async_send_command(1400, channel=2), 1400),
        (lambda s: s.async_set_guard_mode(GuardMode.HOME), 1224),
    ],
    ids=["command", "arm"],
)
async def test_a_busy_answer_takes_the_receipt_before_it_back(
    station: FakeStation,
    session: StationSession,
    monkeypatch: pytest.MonkeyPatch,
    send: Send,
    command: int,
) -> None:
    """Receipt 0, then busy; the second send is lost with the link before any answer."""

    def busy(fake: FakeStation, obj: dict[str, Any], _subheader: bytes) -> None:
        fake.send_receipt(1350, 5)
        fake.unanswered_commands.add(obj["cmd"])

    monkeypatch.setattr(FakeStation, "_on_command", busy)
    await session.async_connect()
    sending = asyncio.create_task(send(session))
    await wait_until(lambda: [o.get("cmd") for o in station.received].count(command) == 2)
    station.send_close()
    with pytest.raises(StationUnreachableError):
        await sending
    [entry] = session.stats().last_commands
    assert (entry.result, entry.error) == (CommandResult.LINK_LOST, "StationUnreachableError")
