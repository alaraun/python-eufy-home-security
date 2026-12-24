"""The CALL step over a station's signaling servers, shared by every call kind."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any, cast

import pytest

from eufy_home_security.exceptions import DeviceTimeoutError, ProtocolError, SignalingError
from eufy_home_security.rtc import failover as failover_mod
from eufy_home_security.rtc import servers as servers_mod
from eufy_home_security.rtc.client import Call
from eufy_home_security.rtc.codec import CallKind
from eufy_home_security.rtc.failover import CallFailover, ConnectStep, note_answer, relogin_due
from eufy_home_security.rtc.sdp import SdpInfo

FIRST, SECOND = "192.0.2.1", "192.0.2.2"


@pytest.mark.parametrize(
    ("codes", "rounds", "alive"), [([100], 0, True), ([200], 0, False), ([480], 2, False)]
)
def test_a_100_shows_the_server_alive_and_a_200_only_restarts_the_wait(
    codes: list[int], rounds: int, alive: bool
) -> None:
    servers = servers_mod.ServerPool()
    servers.no_trying("192.0.2.1", "198.51.100.1", 0.0)
    servers.no_trying("192.0.2.1", "198.51.100.1", 10.0)
    note_answer(servers, cast(Any, SimpleNamespace(codes=codes)), 20.0)
    assert servers.rounds == rounds
    hold = 20.0 + servers_mod.ALIVE_WINDOW
    assert (servers.decide_at(20.0) == hold) is alive
    assert (servers._streak_since is None) is alive


class TwoServers:
    """A signaling client whose first server never answers a CALL; the second answers 100."""

    def __init__(self) -> None:
        self.server = FIRST
        self.discovered: tuple[str, ...] = (FIRST, SECOND)
        self.placed: list[tuple[str, CallKind, int, SdpInfo | None]] = []
        self.hung_up: list[Call] = []

    async def call(
        self, kind: CallKind, *, channel: int = 0, sdp_info: SdpInfo | None = None
    ) -> Call:
        self.placed.append((self.server, kind, channel, sdp_info))
        call = Call(kind=kind, channel=channel, uuid="u", sub_id=1, request_id=1, private=True)
        if self.server == SECOND:
            call.answers.append((100, 0))
            call.answered.set()
        return call

    def hangup(self, call: Call) -> None:
        self.hung_up.append(call)

    async def discover(self) -> str:
        raise AssertionError("no DISCOVER within the streak")

    async def switch_server(self, address: str) -> None:
        self.server = address


async def test_a_call_of_any_kind_moves_to_the_next_server_without_a_100(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(servers_mod, "NOREPLY_WAITS", (0.05, 0.1, 0.1))
    failover = CallFailover("198.51.100.1", log_name="station")
    signaling = TwoServers()
    failover.add_discovered(signaling)
    info = SdpInfo.generate(content_key="C" * 16, content_iv="V" * 12, data_channel=False)
    calls: list[Call] = []
    steps: list[ConnectStep] = []
    loop = asyncio.get_running_loop()
    async with asyncio.timeout(5):
        call = await failover.call(
            signaling,
            CallKind.PRIV_MEDIA,
            channel=3,
            sdp_info=info,
            deadline=loop.time() + 5,
            on_call=calls.append,
            on_step=steps.append,
        )
    assert [(s, k, c) for s, k, c, _ in signaling.placed] == [
        (FIRST, CallKind.PRIV_MEDIA, 3),
        (SECOND, CallKind.PRIV_MEDIA, 3),
    ]
    assert all(i is info for *_, i in signaling.placed)
    assert calls == [calls[0], call]
    assert signaling.hung_up == [calls[0]]
    assert steps == [ConnectStep.LOGIN, ConnectStep.CALL]
    assert failover.servers.failed == 1


@pytest.mark.parametrize(
    ("answers", "said"),
    [([(100, 21), (480, 140)], "100 after 21 ms, 480 after 140 ms"), ([], "nothing")],
)
async def test_the_answers_of_each_call_are_logged_with_their_times(
    caplog: pytest.LogCaptureFixture, answers: list[tuple[int, int]], said: str
) -> None:
    caplog.set_level(logging.DEBUG, logger=failover_mod.__name__)
    call = Call(kind=CallKind.PRIV_MEDIA, channel=3, uuid="u", sub_id=1, request_id=1, private=True)
    call.answers.extend(answers)
    failover = CallFailover("198.51.100.1", log_name="station")
    with pytest.raises(DeviceTimeoutError):
        await failover.answer(call, asyncio.get_running_loop().time())
    lines = [r.getMessage() for r in caplog.records]
    assert lines == [f"station: RTC CALL (kind 6) answered: {said}"]


async def test_a_server_the_client_heard_of_on_its_own_is_tried_without_a_100(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The client's DISCOVER on the server's request named it while a call was open."""
    monkeypatch.setattr(servers_mod, "NOREPLY_WAITS", (0.05, 0.1, 0.1))
    failover = CallFailover("198.51.100.1", log_name="station")
    failover.servers.add(FIRST)
    signaling = TwoServers()
    info = SdpInfo.generate(content_key="C" * 16, content_iv="V" * 12, data_channel=True)
    deadline = asyncio.get_running_loop().time() + 2
    await failover.call(signaling, CallKind.PRIV1, channel=0, sdp_info=info, deadline=deadline)
    assert signaling.server == SECOND


# ── re-login after a 480 ─────────────────────────────────────────────────────


def test_the_relogin_pace_is_the_apps() -> None:
    assert failover_mod.RELOGIN_INTERVAL == 9.0
    assert failover_mod.RELOGIN_WAIT == 9.0
    assert relogin_due(None, 0.0)
    assert relogin_due(100.0, 109.0)
    assert not relogin_due(100.0, 108.99)


class Relogins:
    """A signaling client that records each login (loop time, address, client number) and
    answers per ``outcomes`` (``ok``, ``refused``, ``silent``), then ``ok``."""

    def __init__(self, log: list[tuple[float, str, int]], number: int, outcomes: list[str]) -> None:
        self.server = FIRST if number == 0 else "198.51.100.1"
        self.discovered: tuple[str, ...] = ()
        self._log = log
        self.number = number
        self._outcomes = outcomes

    async def call(
        self, kind: CallKind, *, channel: int = 0, sdp_info: SdpInfo | None = None
    ) -> Call:
        raise AssertionError("no CALL in a re-login")

    def hangup(self, call: Call) -> None:
        raise AssertionError("no hang-up in a re-login")

    async def discover(self) -> str:
        raise AssertionError("no DISCOVER in a re-login")

    async def switch_server(self, address: str) -> None:
        self._log.append((asyncio.get_running_loop().time(), address, self.number))
        outcome = self._outcomes.pop(0) if self._outcomes else "ok"
        if outcome == "refused":
            raise SignalingError("refused")
        if outcome == "silent":
            await asyncio.sleep(60)
        self.server = address


@pytest.fixture
def short_relogin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(failover_mod, "RELOGIN_INTERVAL", 0.3)
    monkeypatch.setattr(failover_mod, "RELOGIN_WAIT", 0.2)


async def relogin_run(
    outcomes: list[str],
    *,
    twice: bool = False,
    on_failed: Callable[[Exception], None] | None = None,
) -> tuple[list[tuple[float, str, int]], list[float], list[Relogins]]:
    """Two 480s in a row when ``twice``: the second within the interval of the first."""
    log: list[tuple[float, str, int]] = []
    clients = [Relogins(log, 0, outcomes)]
    renewed: list[float] = []

    async def renew() -> Relogins:
        renewed.append(asyncio.get_running_loop().time())
        clients.append(Relogins(log, len(clients), outcomes))
        return clients[-1]

    failover = CallFailover("198.51.100.1", log_name="station")
    async with asyncio.timeout(5):
        got = await failover.relogin(clients[0], renew, on_failed=on_failed)
        if twice:
            got = await failover.relogin(got, renew, on_failed=on_failed)
    assert got is clients[-1]
    return log, renewed, clients


async def test_a_relogin_logs_in_again_at_once_on_the_same_client(short_relogin: None) -> None:
    began = asyncio.get_running_loop().time()
    log, renewed, _ = await relogin_run([])
    assert [(address, n) for _, address, n in log] == [(FIRST, 0)]
    assert log[0][0] - began < 0.1
    assert renewed == []


async def test_a_second_relogin_within_the_interval_resets_after_the_wait(
    short_relogin: None,
) -> None:
    log, renewed, _ = await relogin_run([], twice=True)
    assert [(address, n) for _, address, n in log] == [(FIRST, 0), (FIRST, 1)]
    assert len(renewed) == 1
    assert renewed[0] - log[0][0] >= failover_mod.RELOGIN_WAIT - 0.01  # skipped, then reset
    assert log[1][0] >= renewed[0]


async def test_a_resets_login_starts_the_interval(monkeypatch: pytest.MonkeyPatch) -> None:
    """A re-login refused at once is followed by a reset after the wait; a 480 right after
    the reset falls within the interval of the reset's login, not of the first re-login."""
    monkeypatch.setattr(failover_mod, "RELOGIN_INTERVAL", 0.3)
    monkeypatch.setattr(failover_mod, "RELOGIN_WAIT", 0.35)
    log, renewed, _ = await relogin_run(["refused"], twice=True)
    assert [(address, n) for _, address, n in log] == [(FIRST, 0), (FIRST, 1), (FIRST, 2)]
    assert len(renewed) == 2


@pytest.mark.parametrize("outcome", ["refused", "silent"])
async def test_a_failed_relogin_resets_and_a_failed_reset_repeats_at_the_wait(
    short_relogin: None, outcome: str
) -> None:
    log, renewed, clients = await relogin_run([outcome, outcome])
    assert [(address, n) for _, address, n in log] == [(FIRST, 0), (FIRST, 1), (FIRST, 2)]
    assert len(renewed) == 2
    wait = failover_mod.RELOGIN_WAIT - 0.01
    assert renewed[0] - log[0][0] >= wait
    assert renewed[1] - log[1][0] >= wait
    assert clients[-1].server == FIRST


async def test_a_relogin_that_times_out_resets_at_the_end_of_its_wait(short_relogin: None) -> None:
    log, renewed, _ = await relogin_run(["silent"])
    # the reset follows the unanswered re-login's own wait, not a second one
    wait = failover_mod.RELOGIN_WAIT
    assert wait - 0.01 <= renewed[0] - log[0][0] < 1.5 * wait


@pytest.mark.parametrize("exc", [ProtocolError("garbled"), OSError("unreachable")])
async def test_a_relogin_failing_on_the_wire_resets(
    short_relogin: None, monkeypatch: pytest.MonkeyPatch, exc: Exception
) -> None:
    real = Relogins.switch_server
    raised: list[Exception] = []

    async def failing_once(self: Relogins, address: str) -> None:
        if not raised:
            raised.append(exc)
            raise exc
        await real(self, address)

    monkeypatch.setattr(Relogins, "switch_server", failing_once)
    log, renewed, _ = await relogin_run([])
    assert raised == [exc]
    assert len(renewed) == 1
    assert [(address, n) for _, address, n in log] == [(FIRST, 1)]


async def test_each_failed_relogin_is_reported(short_relogin: None) -> None:
    failed: list[Exception] = []
    log, _, _ = await relogin_run(["refused", "silent"], on_failed=failed.append)
    assert len(log) == 3
    assert [type(e) for e in failed] == [SignalingError, DeviceTimeoutError]
    assert "no answer within" in str(failed[1])


async def test_a_failed_relogin_without_a_callback_logs_at_debug(
    short_relogin: None, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger=failover_mod.__name__)
    await relogin_run(["refused"])
    lines = [r for r in caplog.records if "RTC re-login after a 480 failed" in r.getMessage()]
    assert [r.levelno for r in lines] == [logging.DEBUG]


@pytest.mark.parametrize("resets", [1, 2])
async def test_a_bounded_relogin_raises_the_last_resets_failure(
    short_relogin: None, resets: int
) -> None:
    """With ``resets``, a re-login whose logins all fail raises the last reset's failure
    after that many resets; each failure before it is handed on."""
    log: list[tuple[float, str, int]] = []
    outcomes = ["refused"] * resets + ["silent"]
    clients = [Relogins(log, 0, outcomes)]

    async def renew() -> Relogins:
        clients.append(Relogins(log, len(clients), outcomes))
        return clients[-1]

    failed: list[Exception] = []
    failover = CallFailover("198.51.100.1", log_name="station")
    async with asyncio.timeout(5):
        with pytest.raises(DeviceTimeoutError, match="no answer within"):
            await failover.relogin(clients[0], renew, resets=resets, on_failed=failed.append)
    assert [n for _, _, n in log] == list(range(resets + 1))  # at once, then each reset
    assert [type(e) for e in failed] == [SignalingError] * resets
