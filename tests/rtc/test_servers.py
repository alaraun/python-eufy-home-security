"""The station's signaling-server pool: the choice, the waits and the failover decision."""

from __future__ import annotations

import pytest

from eufy_home_security.rtc import servers as servers_mod
from eufy_home_security.rtc.codec import MAX_BACKUPS
from eufy_home_security.rtc.servers import Decision, ServerPool, rtt_score

A, B, C = "192.0.2.1", "192.0.2.2", "192.0.2.3"
HOST = "198.51.100.1"


def pool(*addresses: str) -> ServerPool:
    made = ServerPool()
    for address in addresses:
        made.add(address)
    return made


def test_the_failover_timings() -> None:
    assert servers_mod.NOREPLY_WAITS == (5.0, 10.0, 20.0)
    assert (servers_mod.ALIVE_WINDOW, servers_mod.CALL_WINDOW) == (8.0, 20.0)
    assert (servers_mod.SWITCH_GAP, servers_mod.REDISCOVER_STREAK) == (3.0, 30.0)
    assert servers_mod.FAIL_WINDOW == 60.0
    assert (servers_mod.FAIL_AGE_STEP, servers_mod.FAIL_AGE_MAX) == (10.0, 100.0)
    assert servers_mod.MAX_SERVERS >= 2 * (1 + MAX_BACKUPS)


@pytest.mark.parametrize(
    ("rtt", "score"),
    [
        (0, 20.0),
        (10, 20.0),
        (11, 19.0),
        (50, 16.0),
        (51, 15.0),
        (100, 15.0),
        (125, 13.5),
        (150, 12.0),
        (175, 11.0),
        (200, 10.0),
        (350, 7.5),
        (500, 5.0),
        (501, 0.0),
    ],
)
def test_the_round_trip_score(rtt: int, score: float) -> None:
    assert rtt_score(rtt) == pytest.approx(score)


def test_a_pool_keeps_each_server_once_up_to_its_bound() -> None:
    servers = pool(A, A)
    assert len(servers) == 1
    for n in range(servers_mod.MAX_SERVERS + 2):
        servers.add(f"203.0.113.{n}")
    assert len(servers) == servers_mod.MAX_SERVERS


def test_a_later_discover_adds_its_servers_to_a_pool_the_first_filled() -> None:
    servers = ServerPool()
    for batch in range(2):
        for n in range(1 + MAX_BACKUPS):
            servers.add(f"203.0.113.{batch * 100 + n}")
    assert len(servers) == 2 * (1 + MAX_BACKUPS)


def test_untouched_servers_go_in_the_order_they_came() -> None:
    servers = pool(A, B, C)
    assert servers.choose(0.0) == A
    assert servers.choose(0.0, exclude=A) == B
    assert pool().choose(0.0) is None
    assert pool(A).choose(0.0, exclude=A) is None


def test_a_recent_failure_ranks_behind_every_other_server() -> None:
    servers = pool(A, B)
    servers.logged_in(B, 0.0, rtt_ms=400)  # a slow round trip scores lower ...
    servers.mark_failed(A, 100.0)
    assert servers.choose(100.0 + servers_mod.FAIL_WINDOW - 1) == B  # ... still first


def test_among_recent_failures_the_oldest_failure_comes_first() -> None:
    servers = pool(A, B, C)
    servers.logged_in(C, 0.0, rtt_ms=600)  # the lowest score among them ...
    servers.mark_failed(C, 10.0)
    servers.mark_failed(A, 20.0)
    servers.mark_failed(B, 30.0)
    assert servers.choose(40.0) == C  # ... still first
    assert servers.choose(40.0, exclude=C) == A
    assert servers.all_failed(40.0)


def test_past_the_window_the_score_decides() -> None:
    servers = pool(A, B)
    servers.mark_failed(A, 0.0)
    servers.mark_failed(B, 50.0)
    now = 50.0 + servers_mod.FAIL_WINDOW
    assert not servers.all_failed(now)
    assert servers.choose(now) == A  # failed longer ago: the higher score
    servers.logged_in(A, now, rtt_ms=600)  # rtt 0 points: 11 + 0 against 6 + 5
    assert servers.choose(now) == A
    fresh = pool(A, B)
    fresh.logged_in(A, 0.0, rtt_ms=600)
    fresh.logged_in(B, 0.0, rtt_ms=5)
    assert fresh.choose(0.0) == B  # equal failure history: the faster round trip


def test_the_time_since_a_failure_counts_up_to_its_cap() -> None:
    servers = pool(A, B)
    servers.logged_in(A, 0.0, rtt_ms=600)
    servers.logged_in(B, 0.0, rtt_ms=5)
    servers.mark_failed(A, 0.0)
    # 2000 s after the failure A has the full 100 points, as B that never failed;
    # B's faster round trip decides
    assert servers.choose(2000.0) == B


def test_a_failure_again_within_the_window_is_reported() -> None:
    servers = pool(A)
    assert servers.mark_failed(A, 0.0) is False
    assert servers.mark_failed(A, servers_mod.FAIL_WINDOW - 1) is True
    assert servers.mark_failed(A, 2 * servers_mod.FAIL_WINDOW) is False
    assert servers.failed == 1


def test_all_failed_needs_every_server_and_at_least_one() -> None:
    servers = pool(A, B)
    assert not pool().all_failed(0.0)
    servers.mark_failed(A, 0.0)
    assert not servers.all_failed(1.0)
    servers.mark_failed(B, 1.0)
    assert servers.all_failed(2.0)
    assert not servers.all_failed(servers_mod.FAIL_WINDOW)  # A's failure aged out


def test_the_noreply_wait_grows_with_unanswered_calls_and_a_100_resets_it() -> None:
    servers = pool(A, B, C)
    waits = []
    for at in (0.0, 10.0, 20.0, 30.0):
        waits.append(servers.noreply_wait())
        servers.no_trying(servers.choose(at) or A, HOST, at)
    assert waits == [5.0, 10.0, 20.0, 20.0]
    servers.logged_in(A, 40.0)  # a login does not reset it
    assert servers.noreply_wait() == 20.0
    servers.trying(41.0)
    assert (servers.rounds, servers.noreply_wait()) == (0, 5.0)


def test_the_decision_waits_out_a_fresh_login_and_a_recent_switch() -> None:
    servers = pool(A, B)
    assert servers.decide_at(100.0) == 105.0
    servers.logged_in(A, 100.0)
    assert servers.decide_at(101.0) == 108.0  # the login showed the server alive
    assert servers.no_trying(A, HOST, 108.0) is Decision.SWITCH
    servers.logged_in(B, 108.0 - servers_mod.ALIVE_WINDOW)  # alive guard already over
    assert servers.decide_at(108.0) == 118.0  # rounds 1: 10 s
    assert servers.decide_at(91.0) == 111.0  # the switch gap ends 20 s after this CALL


def test_the_third_wait_can_still_switch() -> None:
    servers = pool(A, B)
    servers.rounds = 2
    assert servers.decide_at(100.0) == 100.0 + servers_mod.CALL_WINDOW


def test_the_wait_for_a_100_is_capped_at_the_call_window(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(servers_mod, "NOREPLY_WAITS", (5.0, 10.0, servers_mod.CALL_WINDOW + 5))
    servers = pool(A, B)
    servers.rounds = 2
    assert servers.decide_at(0.0) == servers_mod.CALL_WINDOW


def test_a_call_somebody_waits_for_has_the_shorter_window() -> None:
    """It caps the wait for the 100 as well."""
    assert (ServerPool().call_window, ServerPool(user_waits=True).call_window) == (20.0, 10.0)
    servers = ServerPool(user_waits=True)
    servers.rounds = 2
    assert servers.decide_at(100.0) == 110.0


def test_unanswered_calls_keep_switching_between_two_servers() -> None:
    servers = pool(A, B)
    current, sent, waits = A, 0.0, []
    for _ in range(5):
        at = servers.decide_at(sent)
        waits.append(at - sent)
        assert servers.no_trying(current, HOST, at) is Decision.SWITCH
        current = servers.next_server or ""
        servers.logged_in(current, at + 1.0)
        sent = at + 1.0
    assert waits == [5.0, 10.0, 20.0, 20.0, 20.0]
    assert (servers.switches, servers.rounds, current) == (5, 5, B)


def test_the_switch_gap_holds_the_next_decision() -> None:
    servers = pool(A, B)
    servers.no_trying(A, HOST, 50.0)
    servers.trying(40.0)  # rounds back to 0, alive long before
    assert servers.decide_at(46.0) == 50.0 + servers_mod.SWITCH_GAP  # not 46 + 5


def test_no_trying_marks_the_server_and_switches_to_the_next() -> None:
    servers = pool(A, B)
    assert servers.no_trying(A, HOST, 0.0) is Decision.SWITCH
    assert (servers.next_server, servers.failed, servers.switches) == (B, 1, 1)
    assert servers.no_trying(B, HOST, 10.0) is Decision.SWITCH
    assert servers.next_server == A  # all failed: the one that failed longest ago


def test_with_nothing_else_no_trying_keeps_the_server() -> None:
    servers = pool(A)
    assert servers.no_trying(A, HOST, 0.0) is Decision.NONE
    assert (servers.next_server, servers.failed, servers.switches) == (None, 1, 0)


def test_a_long_failure_streak_discovers_again_once_per_streak_window() -> None:
    servers = pool(A, B)
    streak = servers_mod.REDISCOVER_STREAK
    assert servers.no_trying(A, HOST, 0.0) is Decision.SWITCH
    assert servers.no_trying(B, HOST, streak - 1) is Decision.SWITCH
    assert servers.no_trying(A, HOST, streak) is Decision.REDISCOVER
    assert servers.no_trying(B, HOST, 2 * streak - 1) is Decision.SWITCH
    assert servers.no_trying(A, HOST, 2 * streak) is Decision.REDISCOVER


def test_a_streak_on_the_signaling_host_itself_switches_instead() -> None:
    servers = pool(A, B)
    servers.no_trying(A, A, 0.0)
    assert servers.no_trying(A, A, servers_mod.REDISCOVER_STREAK) is Decision.SWITCH


def test_a_lone_server_discovers_again_after_the_streak() -> None:
    servers = pool(A)
    streak = servers_mod.REDISCOVER_STREAK
    assert servers.no_trying(A, HOST, 0.0) is Decision.NONE
    assert servers.no_trying(A, HOST, streak - 1) is Decision.NONE
    assert servers.no_trying(A, HOST, streak) is Decision.REDISCOVER


def test_a_devices_answer_resets_the_wait_but_not_the_streak() -> None:
    servers = pool(A, B)
    servers.no_trying(A, HOST, 0.0)
    servers.no_trying(B, HOST, 10.0)
    servers.answered()
    assert (servers.rounds, servers.noreply_wait()) == (0, 5.0)
    assert servers.decide_at(20.0) == 25.0  # not alive: no 8 s hold
    assert servers.no_trying(A, HOST, servers_mod.REDISCOVER_STREAK) is Decision.REDISCOVER


@pytest.mark.parametrize("event", ["login", "trying"])
def test_a_login_or_a_100_ends_the_streak(event: str) -> None:
    servers = pool(A, B)
    servers.no_trying(A, HOST, 0.0)
    if event == "login":
        servers.logged_in(B, 1.0)
    else:
        servers.trying(1.0)
    assert servers.no_trying(B, HOST, servers_mod.REDISCOVER_STREAK) is Decision.SWITCH
    assert servers.tried == (1 if event == "login" else 0)


def test_the_last_logins_server_is_signed_in_to_once_and_for_23_hours() -> None:
    """Taken once: only the next login that succeeds names it again."""
    servers = pool(A, B)
    assert servers.take_last_login(0.0) is None  # known from DISCOVER, never logged in to
    servers.logged_in(A, 10.0)
    servers.logged_in(B, 20.0)
    assert servers.take_last_login(21.0) == B
    assert servers.take_last_login(21.0) is None
    assert servers_mod.LOGIN_LIFETIME == 23 * 3600
    servers.logged_in(A, 30.0)
    assert servers.take_last_login(30.0 + servers_mod.LOGIN_LIFETIME) == A
    servers.logged_in(A, 30.0)
    assert servers.take_last_login(30.0 + servers_mod.LOGIN_LIFETIME + 1) is None
