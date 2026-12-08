"""The CALL step over a station's signaling servers, shared by every call kind."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any, cast

import pytest

from eufy_home_security.rtc import servers as servers_mod
from eufy_home_security.rtc.client import Call
from eufy_home_security.rtc.codec import CallKind
from eufy_home_security.rtc.config import QuickLogin
from eufy_home_security.rtc.failover import CallFailover, ConnectStep, note_answer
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
            call.codes.append(100)
            call.answered.set()
        return call

    def hangup(self, call: Call) -> None:
        self.hung_up.append(call)

    async def discover(self) -> str:
        raise AssertionError("no DISCOVER within the streak")

    async def switch_server(self, address: str) -> QuickLogin:
        self.server = address
        return QuickLogin("k" * 16, "c" * 32, address, 0.0)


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
