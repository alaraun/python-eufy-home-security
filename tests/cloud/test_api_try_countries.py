"""Login countries tried on a running client: what comes and goes, and that nothing in use
changes whatever eufy answers."""

from __future__ import annotations

import asyncio
import contextlib
import copy
import time
from collections.abc import AsyncIterator, Sequence
from typing import Any
from unittest.mock import AsyncMock

import pytest

from eufy_home_security import (
    CountryRefusal,
    CountryRefusedError,
    CountryTrial,
    EufySecurity,
    LoginChallengeError,
    LoginLimitedError,
)
from eufy_home_security.cloud import const
from eufy_home_security.events import CloudProblem
from eufy_home_security.exceptions import (
    AuthenticationError,
    CloudApiError,
    CommunicationError,
    EufySecurityError,
    LoginVerificationError,
    NoCachedSessionError,
    RateLimitedError,
    SessionReplacedError,
    StorageError,
)
from eufy_home_security.testing import SYNTHETIC

from .countries import (
    CODE,
    HOMES,
    REFUSED_AS,
    SERIALS,
    SHARED,
    Account,
    H,
    country_account,
    scopes_of,
    station,
)

_REFUSALS = {k: v for k, v in REFUSED_AS.items() if k not in ("code", "captcha")}


@pytest.fixture
async def account(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Account]:
    async with country_account(monkeypatch) as ready:
        yield ready


async def _running(account: Account, *countries: str) -> EufySecurity:
    """A client in use with ``countries``, its logins out of the budget window."""
    await account.set_up(*countries)
    eufy = (await account.start(*countries)).eufy
    account.mega.calls.clear()
    return eufy


def _in_use(eufy: EufySecurity) -> dict[str, Any]:
    """What the client uses: its countries, sessions, list and refusals."""
    cloud = eufy.cache.section("cloud")
    scopes = eufy.cloud.login_scopes()
    return copy.deepcopy(
        {
            "scopes": scopes,
            "country": cloud["country"],
            "sessions": {s: cloud["sessions"].get(s) for s in scopes},
            "listed": cloud["listed"],
            "refused": cloud.get("refused"),
            "devices": eufy.cache.cached_devices(),
            "password": eufy.cache.password,
            "openudid": eufy.cache.openudid,
            "status": eufy.cloud.cloud_status().countries_waiting,
            "replaced": eufy.session_replaced,
        }
    ) | {"shown": dict(eufy.listed_devices)}


def _serials(devices: Sequence[Any]) -> set[str]:
    return {d.device_sn for d in devices}


def _of(*codes: str) -> set[str]:
    return {SERIALS[code] for code in codes}


def _spend(account: Account, eufy: EufySecurity, logins: int, region: str = "eu") -> None:
    eufy.cache.section("throttle")["logins"] = {region: [time.time() - H] * logins}


# ── what comes and goes ──────────────────────────────────────────────────────


@pytest.mark.parametrize("codes", [False, True], ids=["no codes", "codes"])
@pytest.mark.parametrize(
    ("old", "new"),
    [
        (["EE"], ["CH"]),
        (["EE"], ["US"]),
        (["EE"], ["EE", "CH"]),
        (["EE"], ["CH", "EE"]),
        (["EE", "CH"], ["CH", "EE"]),
        (["EE", "US"], ["US", "EE"]),
        (["EE", "CH"], ["EE"]),
        (["EE", "CH"], ["CH"]),
        (["EE", "CH"], ["US", "CH"]),
        (["EE"], ["EE"]),
    ],
    ids="+".join,
)
async def test_a_try_tells_what_saving_the_countries_brings(
    account: Account, old: list[str], new: list[str], *, codes: bool
) -> None:
    """Saving them and starting again logs in to nothing and lists exactly that."""
    eufy = await _running(account, *old)
    fresh = [code for code in new if code not in old]
    account.mega.answer = dict.fromkeys(HOMES, "code") if codes else {}
    before = _in_use(eufy)
    events: list[object] = []
    eufy.subscribe(events.append)
    if codes and fresh:
        with pytest.raises(LoginChallengeError) as asked:
            await eufy.async_try_countries(new)
        assert (asked.value.region, asked.value.code_requested) == (
            f"{HOMES[fresh[0]]}:{fresh[0]}",
            True,
        )
        trial = await eufy.async_try_countries(new, verify_code=CODE)
    else:
        trial = await eufy.async_try_countries(new)
    assert isinstance(trial, CountryTrial)
    assert trial.countries == tuple(new)
    assert _serials(trial.added) == _of(*fresh)
    assert _serials(trial.removed) == _of(*{*old} - {*new})
    assert (_in_use(eufy), events) == (before, [])
    assert account.mega.abs == fresh * (2 if codes else 1)
    assert len(account.mega.code_requests) == (len(fresh) if codes else 0)
    await eufy.async_close()
    run = await account.start(*new, rescan=True)
    assert (run.error, run.waiting) == (None, {})
    assert (run.scopes, run.listed) == (scopes_of(new), {*new})
    assert account.mega.abs == fresh * (2 if codes else 1)
    regions = {d.device_sn: d.region for d in run.eufy.listed_devices.values()}
    assert {d.device_sn: d.region for d in trial.added}.items() <= regions.items()


async def test_a_try_that_is_not_saved_changes_no_later_start(account: Account) -> None:
    eufy = await _running(account, "EE")
    await eufy.async_try_countries(["CH", "DE"])
    await eufy.async_close()
    account.mega.calls.clear()
    run = await account.start("EE")
    assert (run.scopes, run.listed, run.waiting) == (["eu"], {"EE"}, {})
    assert not {name for name, _ in account.mega.calls} & {"login", "devices", "houses"}


@pytest.mark.parametrize("countries", [None, [], "", [" "]], ids=repr)
async def test_without_a_country_the_login_country_in_use_is_tried(
    account: Account, countries: list[str] | str | None
) -> None:
    eufy = await _running(account, "EE", "CH")
    trial = await eufy.async_try_countries(countries)
    assert (trial.countries, _serials(trial.removed)) == (("EE",), _of("CH"))
    assert account.mega.abs == []


async def test_a_code_given_twice_or_in_lower_case_is_one_country(account: Account) -> None:
    eufy = await _running(account, "EE")
    trial = await eufy.async_try_countries(["ee", "ch", "CH"])
    assert (trial.countries, account.mega.abs) == (("EE", "CH"), ["CH"])


async def test_what_is_no_country_code_is_an_error_before_anything_is_sent(
    account: Account,
) -> None:
    eufy = await _running(account, "EE")
    with pytest.raises(ValueError, match="two-letter"):
        await eufy.async_try_countries(["EE", "Estonia"])
    assert account.mega.calls == []


@pytest.mark.parametrize(
    ("old", "new", "gone"),
    [(["EE", "CH"], ["CH"], ["EE"]), (["EE", "CH"], ["EE"], ["CH"]), (["EE"], ["CH"], ["EE"])],
    ids=["first removed", "second removed", "changed"],
)
async def test_a_device_another_country_lists_too_is_not_removed(
    account: Account, old: list[str], new: list[str], gone: list[str]
) -> None:
    """It is cached under one of them only."""
    shared = {**station("EE"), "device_sn": SHARED}
    for code in ("EE", "CH"):
        account.mega.country_devices[code].append(shared)
    eufy = await _running(account, *old)
    trial = await eufy.async_try_countries(new)
    assert _serials(trial.removed) == _of(*gone)
    assert SHARED not in _serials(trial.added)


async def test_a_suspended_country_is_asked_again(account: Account) -> None:
    """A country that listed nothing is left out of the lists in use."""
    account.mega.country_devices["CH"] = []
    eufy = await _running(account, "EE", "CH")
    assert eufy.cloud.suspended_regions() == ["eu:CH"]
    account.mega.country_devices["CH"] = [station("EE"), station("CH")]
    trial = await eufy.async_try_countries(["CH"])
    assert (_serials(trial.added), trial.removed) == (_of("CH"), ())
    assert eufy.cloud.suspended_regions() == ["eu:CH"]
    await eufy.async_close()
    run = await account.start("CH", rescan=True)
    assert (run.error, {*run.eufy.listed_devices}) == (None, _of("CH", "EE"))


async def test_devices_the_client_does_not_serve_are_told_too(account: Account) -> None:
    """Also one that left the cached list since the last discovery, and one without a serial
    is none."""
    account.mega.country_devices["EE"] += [
        {"device_sn": SHARED, "device_type": 9999},
        {"device_type": 0},
    ]
    account.mega.country_devices["CH"].append({"device_type": 0})
    eufy = await _running(account, "EE")
    assert SHARED not in eufy.stations
    account.mega.country_devices["EE"] = [station("EE")]
    await eufy.async_refresh_cloud_state()
    trial = await eufy.async_try_countries(["CH"])
    assert _serials(trial.removed) == {SHARED, *_of("EE")}
    assert _serials(trial.added) == _of("CH")


async def test_before_a_discovery_the_cached_list_is_what_goes(account: Account) -> None:
    await account.set_up("EE")
    trial = await account.client(["EE"]).async_try_countries(["CH"])
    assert _serials(trial.removed) == _of("EE")


async def _refreshed_during_a_try(account: Account, eufy: EufySecurity) -> dict[str, Any]:
    """The state after a refresh of the device list that ends while CH is being listed."""
    asked, go_on = asyncio.Event(), asyncio.Event()

    def hold_first_list(endpoint: str) -> object:
        if endpoint != "devices" or asked.is_set():
            return None
        asked.set()
        return go_on.wait()

    account.mega.call_hook = hold_first_list
    trial = asyncio.create_task(eufy.async_try_countries(["CH"]))
    try:
        async with asyncio.timeout(5):
            await asked.wait()
            await eufy.async_refresh_cloud_state()
        scopes = eufy.cloud.device_list_scopes
        assert scopes is not None
        assert not trial.done()
        return {
            "waiting": eufy.cloud.cloud_status().countries_waiting,
            "answered": scopes.answered,
            "left_out": scopes.left_out,
        }
    finally:
        go_on.set()
        await trial


async def test_a_country_being_tried_is_not_a_waiting_one(account: Account) -> None:
    """Neither the status nor a device list taken meanwhile names it."""
    eufy = await _running(account, "EE")
    assert await _refreshed_during_a_try(account, eufy) == {
        "waiting": {},
        "answered": ("eu",),
        "left_out": (),
    }


async def test_a_waiting_country_stays_one_while_it_is_tried(account: Account) -> None:
    account.mega.answer["CH"] = "login"
    await account.set_up("EE")
    eufy = (await account.start("CH")).eufy
    before = eufy.cloud.cloud_status().countries_waiting
    assert [*before] == ["CH"]
    account.mega.answer.clear()
    eufy.cache.section("throttle").pop("logins", None)
    during = await _refreshed_during_a_try(account, eufy)
    assert during["waiting"]["CH"].scope == before["CH"].scope


# ── without a login ──────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (["EE", "CH"], ["EE"]),
        (["EE", "CH"], ["CH"]),
        (["EE", "CH"], ["CH", "EE"]),
        (["EE", "US"], ["US"]),
        (["EE", "CH"], []),
    ],
    ids="+".join,
)
async def test_without_a_login_a_try_on_stored_sessions_is_the_same(
    account: Account, old: list[str], new: list[str]
) -> None:
    eufy = await _running(account, *old)
    before = _in_use(eufy)
    trial = await eufy.async_try_countries(new, login=False)
    assert trial == await eufy.async_try_countries(new)
    assert _serials(trial.removed) == _of(*{*old} - {*(new or old[:1])})
    assert (_in_use(eufy), account.mega.abs) == (before, [])


@pytest.mark.parametrize("new", [["DE"], ["EE", "DE"], ["CH"]], ids="+".join)
async def test_without_a_login_a_country_without_a_session_ends_the_try(
    account: Account, new: list[str]
) -> None:
    """No list is asked for, as the answer could not be whole. CH's session lapsed."""
    eufy = await _running(account, "EE", "CH")
    eufy.cache.cloud_session("eu:CH")["expires_at"] = time.time() - 1
    before = _in_use(eufy)
    with pytest.raises(NoCachedSessionError):
        await eufy.async_try_countries(new, login=False)
    assert _in_use(eufy) == before
    assert not {name for name, _ in account.mega.calls} & {"login", "devices", "houses"}


@pytest.mark.parametrize("answer", ["", "login", "body", "password", "code", "captcha"])
@pytest.mark.parametrize("new", [["EE"], ["CH"], ["CH", "EE"]], ids="+".join)
async def test_without_a_login_a_session_eufy_ended_is_left_to_the_reload(
    account: Account, new: list[str], answer: str
) -> None:
    """The try sends no login, whatever one would answer, and stores nothing; the start after
    saving sends one."""
    eufy = await _running(account, "EE", "CH")
    account.end_session(new[-1], "ended")
    account.mega.answer[new[-1]] = answer
    before = _in_use(eufy)
    for _ in range(2):
        with pytest.raises(NoCachedSessionError):
            await eufy.async_try_countries(new, login=False)
    assert _in_use(eufy) == before
    assert (account.mega.abs, account.mega.code_requests) == ([], [])
    await eufy.async_close()
    with contextlib.suppress(EufySecurityError):
        await account.start(*new, rescan=True)
    region_after = ["eu"] if answer == "body" and len(new) == 1 else []  # the ab of last resort
    assert account.mega.abs == [new[-1], *region_after]
    assert len(account.mega.code_requests) == (answer == "code")


async def test_without_a_login_a_session_dropped_meanwhile_is_not_renewed(
    account: Account,
) -> None:
    """Another call finds CH's session ended while EE is being listed."""
    eufy = await _running(account, "EE", "CH")

    def drop(_endpoint: str) -> None:
        eufy.cache.cloud_session("eu:CH").pop("auth_token", None)
        eufy.cloud._identities.pop("eu:CH", None)

    account.mega.call_hook = drop
    with pytest.raises(NoCachedSessionError):
        await eufy.async_try_countries(["EE", "CH"], login=False)
    assert account.mega.abs == []


async def test_without_a_login_an_open_question_is_not_asked_again(account: Account) -> None:
    eufy = await _running(account, "EE")
    account.mega.answer["CH"] = "captcha"
    with pytest.raises(LoginChallengeError):
        await eufy.async_try_countries(["CH"])
    account.mega.calls.clear()
    for answer in ({}, {"captcha_id": "c", "captcha_answer": "x"}):
        with pytest.raises(NoCachedSessionError):
            await eufy.async_try_countries(["CH"], login=False, **answer)
    assert account.mega.calls == []


@pytest.mark.parametrize("answer", ["session", "taken over"])
async def test_without_a_login_a_refused_country_is_still_named(
    account: Account, answer: str
) -> None:
    """eufy refuses the session its last login gave: no login would help."""
    eufy = await _running(account, "EE")
    await eufy.async_try_countries(["CH"])
    eufy.cache.cloud_session("eu:CH")["untried_until"] = time.time() + H
    account.mega.answer["CH"] = answer
    account.mega.calls.clear()
    with pytest.raises(CountryRefusedError) as refused:
        await eufy.async_try_countries(["CH"], login=False)
    assert (refused.value.country, refused.value.reason) == ("CH", CountryRefusal.SESSION)
    assert account.mega.abs == []


# ── a country eufy refuses ───────────────────────────────────────────────────


@pytest.mark.parametrize("answer", _REFUSALS)
@pytest.mark.parametrize("new", [["CH"], ["EE", "CH"], ["DE", "CH"]], ids="+".join)
async def test_a_refused_country_is_named_and_leaves_nothing(
    account: Account, new: list[str], answer: str
) -> None:
    eufy = await _running(account, "EE")
    before = _in_use(eufy)
    account.mega.answer["CH"] = answer
    with pytest.raises(CountryRefusedError) as refused:
        await eufy.async_try_countries(new)
    assert (refused.value.country, refused.value.reason) == ("CH", _REFUSALS[answer])
    assert bool(refused.value.code) is (answer != "session")
    assert isinstance(refused.value.__cause__, EufySecurityError)
    assert _in_use(eufy) == before
    assert "eu:CH" not in account.cloud["sessions"]
    assert "refused" not in account.cloud
    assert account.doc["password"] == SYNTHETIC.password
    assert account.mega.abs == [code for code in new if code != "EE"]
    account.mega.answer.clear()
    account.mega.calls.clear()
    eufy.cache.section("throttle").pop("logins")
    assert _serials((await eufy.async_try_countries(new)).added) == _of(*{*new} - {"EE"})
    assert account.mega.abs == ["CH"]  # a country that passed is not logged in to again


@pytest.mark.parametrize("lapsed", [False, True], ids=["usable", "lapsed"])
@pytest.mark.parametrize("answer", ["session", "taken over"])
async def test_a_removed_country_still_in_use_costs_a_try_one_login(
    account: Account, answer: str, *, lapsed: bool
) -> None:
    """What eufy then refuses is no error of the account."""
    await account.set_up("EE", "US")
    account.mega.answer["CH"] = "login"
    eufy = (await account.start("EE", "CH")).eufy
    if lapsed:
        eufy.cache.cloud_session("us:US")["expires_at"] = time.time() - 1
    account.mega.answer["US"] = answer
    account.mega.calls.clear()
    with pytest.raises(CountryRefusedError) as refused:
        await eufy.async_try_countries(["EE", "US"])
    assert (refused.value.country, refused.value.reason) == ("US", CountryRefusal.SESSION)
    assert account.mega.abs == ["US"]
    assert not eufy.session_replaced


async def test_a_refused_password_is_told_as_such_and_can_be_changed(account: Account) -> None:
    """The one in use keeps its session; the user's new password then serves the try."""
    eufy = await _running(account, "EE")
    account.mega.answer["CH"] = "password"
    with pytest.raises(CountryRefusedError, match=r"CH \(password\)") as refused:
        await eufy.async_try_countries(["CH"])
    assert refused.value.reason is CountryRefusal.PASSWORD
    assert refused.value.code == const.CloudCode.EMAIL_OR_PASSWORD_ERROR
    assert account.doc["password"] == SYNTHETIC.password
    account.mega.answer.clear()
    eufy.cache.section("throttle").pop("logins")
    await eufy.async_reauthenticate("the new one")
    eufy.cache.section("throttle").pop("logins")
    assert _serials((await eufy.async_try_countries(["CH"])).added) == _of("CH")
    assert account.mega.login_passwords[-1] == "the new one"


@pytest.mark.parametrize("answer", _REFUSALS)
async def test_a_refused_country_changes_no_later_start(account: Account, answer: str) -> None:
    """Saved all the same, it is asked as if it had not been tried."""
    eufy = await _running(account, "EE")
    account.mega.answer["CH"] = answer
    with pytest.raises(CountryRefusedError):
        await eufy.async_try_countries(["CH"])
    await eufy.async_close()
    account.mega.answer.clear()
    account.forget_logins()
    run = await account.start("CH")
    assert (run.listed, run.waiting, account.mega.abs) == ({"CH"}, {}, ["CH"])


async def test_a_refusal_after_a_code_leaves_nothing(account: Account) -> None:
    eufy = await _running(account, "EE")
    account.mega.answer["CH"] = "code"
    with pytest.raises(LoginChallengeError):
        await eufy.async_try_countries(["CH"])
    before = _in_use(eufy)
    refuse = account.mega.answer
    account.mega.call_hook = lambda name: refuse.update(CH="session") if name == "devices" else None
    with pytest.raises(CountryRefusedError) as refused:
        await eufy.async_try_countries(["CH"], verify_code=CODE)
    assert refused.value.reason is CountryRefusal.SESSION
    assert _in_use(eufy) == before
    assert "eu:CH" not in account.cloud["sessions"]
    assert not account.cloud["challenges"]
    assert not account.cloud["pending_logins"]


async def test_a_country_without_a_cluster_is_refused_before_any_login(account: Account) -> None:
    eufy = await _running(account, "EE")
    for _ in range(2):
        with pytest.raises(CountryRefusedError) as refused:
            await eufy.async_try_countries(["EE", "CH", "AQ"])
        assert (refused.value.country, refused.value.reason) == ("AQ", CountryRefusal.NO_CLUSTER)
    assert account.mega.abs == []
    looked_up = [body for name, body in account.mega.calls if name == "estimate_domain"]
    assert len(looked_up) == 2  # neither again, and not the one in use


async def test_a_country_whose_cluster_is_not_told_raises(account: Account) -> None:
    eufy = await _running(account, "EE")
    account.mega.error_bodies["estimate_domain"] = [(500, {"code": 500})] * 2
    with pytest.raises(CommunicationError):
        await eufy.async_try_countries(["CH"])
    account.mega.error_bodies["estimate_domain"] = [(429, {})]
    with pytest.raises(RateLimitedError) as limited:
        await eufy.async_try_countries(["CH"])
    assert limited.value.retry_after
    assert account.mega.abs == []


@pytest.mark.parametrize("answer", ["login", "body", "password", "session", "taken over"])
async def test_a_refused_country_in_use_is_named_too(account: Account, answer: str) -> None:
    """Its session lapsed: a login refused leaves it as it was; a session refused is kept, as
    after any call, and one another client took over latches."""
    eufy = await _running(account, "EE", "CH")
    eufy.cache.cloud_session("eu:CH")["expires_at"] = time.time() - 1
    before = _in_use(eufy)
    account.mega.answer["CH"] = answer
    with pytest.raises(CountryRefusedError) as refused:
        await eufy.async_try_countries(["CH"])
    assert (refused.value.country, refused.value.reason) == ("CH", _REFUSALS[answer])
    assert eufy.session_replaced is (answer == "taken over")
    if refused.value.reason is CountryRefusal.LOGIN:
        after = _in_use(eufy)
        wait = {k: after["sessions"]["eu:CH"].pop(k, None) for k in ("login_wait", "untried_until")}
        assert after == before
        assert all(wait.values()) is (answer == "login")
    assert {d.device_sn for d in eufy.cloud.cached_devices()} == _of("EE", "CH")
    if refused.value.reason is CountryRefusal.SESSION:
        for _ in range(2):  # no call logs in again for a session eufy refused
            with pytest.raises(EufySecurityError):
                await eufy.cloud.async_list_houses("eu:CH")
        if answer == "session":  # nor does the next start
            await eufy.async_close()
            await account.start("EE", "CH")
        assert account.mega.abs == ["CH"]


@pytest.mark.parametrize("tried", [["CH"], ["EE", "CH"]], ids="+".join)
async def test_a_login_a_try_was_refused_is_not_sent_again_at_once(
    account: Account, tried: list[str]
) -> None:
    """The session of a country in use ended and its login is refused: the wait stays."""
    eufy = await _running(account, "EE", "CH")
    account.end_session("CH", "ended")
    account.mega.answer["CH"] = "login"
    with pytest.raises(CountryRefusedError) as refused:
        await eufy.async_try_countries(tried)
    assert (refused.value.country, refused.value.reason) == ("CH", CountryRefusal.LOGIN)
    assert account.mega.abs == ["CH"]
    account.mega.calls.clear()
    for _ in range(3):
        with contextlib.suppress(EufySecurityError):
            await eufy.async_refresh_cloud_state()
    assert account.mega.abs == []


@pytest.mark.parametrize("rescan", [False, True], ids=["start", "rescan"])
async def test_a_try_refused_with_a_body_code_costs_the_next_start_no_other_login(
    account: Account, *, rescan: bool
) -> None:
    """Such a refusal starts no wait: the ended session of the country in use stays stored."""
    eufy = await _running(account, "EE", "CH")
    account.end_session("CH", "ended")
    account.mega.answer["CH"] = "body"
    before = _in_use(eufy)
    with pytest.raises(CountryRefusedError):
        await eufy.async_try_countries(["CH"])
    assert _in_use(eufy) == before
    await eufy.async_close()
    account.forget_logins()
    await account.start("EE", "CH", rescan=rescan)
    assert account.mega.abs == ["CH"] * rescan


async def test_a_second_refused_try_waits_longer(account: Account) -> None:
    eufy = await _running(account, "EE", "CH")
    account.end_session("CH", "ended")
    account.mega.answer["CH"] = "login"
    waits = []
    for _ in range(2):
        with pytest.raises(CountryRefusedError):
            await eufy.async_try_countries(["CH"])
        waits.append(eufy.cache.cloud_session("eu:CH")["login_wait"])
        eufy.cache.section("throttle").pop("logins", None)
    assert waits[0] < waits[1]


async def test_a_country_refused_at_the_first_set_up_is_asked_again(account: Account) -> None:
    """The client skips it until a rescan; someone who tries it is not skipped."""
    account.mega.answer["CH"] = "body"
    eufy = await _running(account, "EE", "CH")
    assert eufy.cloud.refused_regions() == ["eu:CH"]
    before = _in_use(eufy)
    for answer in ("body", "taken over", "session"):
        account.mega.answer["CH"] = answer
        with pytest.raises(CountryRefusedError):
            await eufy.async_try_countries(["EE", "CH"])
        assert _in_use(eufy) == before
        eufy.cache.section("throttle").pop("logins")
    account.mega.answer.clear()
    assert _serials((await eufy.async_try_countries(["EE", "CH"])).added) == _of("CH")
    assert account.mega.abs == ["CH"] * 4


async def test_a_waiting_country_is_tried_and_its_refusal_stays(account: Account) -> None:
    await account.set_up("EE")
    account.mega.answer["CH"] = "body"
    eufy = (await account.start("CH")).eufy
    before = _in_use(eufy)
    assert before["status"]["CH"].refusal is CountryRefusal.LOGIN
    assert (await eufy.async_try_countries(None)).countries == ("EE",)
    assert account.mega.abs == ["CH"]
    with pytest.raises(CountryRefusedError):
        await eufy.async_try_countries(["CH"])
    assert _in_use(eufy) == before
    account.mega.answer.clear()
    eufy.cache.section("throttle").pop("logins")
    trial = await eufy.async_try_countries(["CH"])
    assert (_serials(trial.added), _serials(trial.removed)) == (_of("CH"), _of("EE"))
    assert eufy.cloud.login_scopes() == ["eu"]
    assert (await account.start("CH")).listed == {"CH"}
    assert account.mega.abs == ["CH"] * 3


# ── a list that did not come, and calls without a client in use ──────────────


async def test_a_list_that_fails_halfway_raises_and_costs_no_second_login(
    account: Account,
) -> None:
    account.mega.houses = [{"house_id": "h1"}]
    eufy = await _running(account, "EE")
    before = _in_use(eufy)
    account.mega.code_once["houses"] = 10000
    with pytest.raises(CloudApiError) as failed:
        await eufy.async_try_countries(["CH"])
    assert failed.value.code == 10000
    assert _in_use(eufy) == before
    assert _serials((await eufy.async_try_countries(["CH"])).added) == _of("CH")
    assert account.mega.abs == ["CH"]


async def test_offline_nothing_is_told(account: Account) -> None:
    eufy = await _running(account, "EE", "CH")
    before = _in_use(eufy)
    account.mega.offline = True
    with pytest.raises(CommunicationError):
        await eufy.async_try_countries(["CH"])
    assert _in_use(eufy) == before


async def test_a_session_eufy_ended_is_renewed_once(account: Account) -> None:
    eufy = await _running(account, "EE", "CH")
    account.mega.code_once["devices"] = 401
    trial = await eufy.async_try_countries(["CH"])
    assert (_serials(trial.removed), account.mega.abs) == (_of("EE"), ["CH"])


async def test_without_a_password_nothing_is_said_about_the_country(account: Account) -> None:
    eufy = await _running(account, "EE")
    eufy.cache.drop_password()
    with pytest.raises(AuthenticationError) as missing:
        await eufy.async_try_countries(["CH"])
    assert type(missing.value) is AuthenticationError
    assert account.mega.abs == []


async def test_nothing_is_tried_without_a_list_in_use(account: Account) -> None:
    with pytest.raises(NoCachedSessionError):
        await account.client(["EE"], SYNTHETIC.password).async_try_countries(["CH"])
    assert account.mega.calls == []


async def test_nothing_is_tried_while_another_client_holds_the_session(account: Account) -> None:
    eufy = await _running(account, "EE")
    eufy.cache.set_replaced()
    with pytest.raises(SessionReplacedError):
        await eufy.async_try_countries(["CH"])
    assert account.mega.calls == []


async def test_a_store_that_cannot_be_written_is_no_refusal(
    account: Account, monkeypatch: pytest.MonkeyPatch
) -> None:
    eufy = await _running(account, "EE")
    eufy.cache.section("cloud")["extra_countries"] = {"DE": "eu"}
    save, full = account.store.async_save, iter([True])

    async def once_full(data: Any) -> None:
        if next(full, False):
            raise StorageError("disk full")
        await save(data)

    monkeypatch.setattr(account.store, "async_save", once_full)
    with pytest.raises(StorageError):
        await eufy.async_try_countries(["DE"])


@pytest.mark.parametrize(
    ("in_use", "new", "refused"),
    [("EE", ["CH", "US"], "US"), ("US", ["EE", "US"], "US"), ("EE", ["US"], None)],
)
async def test_a_pinned_region_holds_no_extra_country_of_the_other(
    account: Account, in_use: str, new: list[str], refused: str | None
) -> None:
    """A login country is on the pinned cluster wherever it is homed."""

    def pinned(*countries: str, password: str | None = None) -> EufySecurity:
        return EufySecurity(
            account.http,
            SYNTHETIC.email,
            password,
            store=account.store,
            country=countries,
            region="eu",
        )

    eufy = pinned(in_use, password=SYNTHETIC.password)
    await eufy.async_login()
    await eufy.async_discover()
    account.forget_logins()
    eufy.cache.section("throttle").pop("logins")
    if refused is None:
        trial = await eufy.async_try_countries(new)
        assert {d.region for d in trial.added} == {"eu"}
        await eufy.async_close()
        again = pinned(*new)
        await again.async_login()
        await again.async_discover()
        assert {*again.listed_devices} == _of(*new)
        assert account.mega.abs == new
        return
    with pytest.raises(CountryRefusedError) as error:
        await eufy.async_try_countries(new)
    assert (error.value.country, error.value.reason) == (refused, CountryRefusal.NO_CLUSTER)
    assert account.mega.abs == []


# ── codes and captchas ───────────────────────────────────────────────────────


async def test_a_question_is_asked_again_without_a_second_mail(account: Account) -> None:
    """The dialog closed and opened again, also after a restart."""
    eufy = await _running(account, "EE")
    account.mega.answer["CH"] = "code"
    for start in range(3):
        with pytest.raises(LoginChallengeError) as asked:
            await eufy.async_try_countries(["EE", "CH"])
        assert (asked.value.kind, asked.value.region) == ("verify_code", "eu:CH")
        assert asked.value.code_requested is (start == 0)
        if start == 1:
            await eufy.async_close()
            eufy = (await account.start("EE")).eufy
    trial = await eufy.async_try_countries(["EE", "CH"], verify_code=CODE)
    assert _serials(trial.added) == _of("CH")
    assert account.mega.abs == ["CH", "CH"]
    assert len(account.mega.code_requests) == 1


async def test_a_refused_code_is_told_and_the_next_try_asks_anew(account: Account) -> None:
    eufy = await _running(account, "EE")
    before = _in_use(eufy)
    account.mega.answer["CH"] = "code"
    with pytest.raises(LoginChallengeError):
        await eufy.async_try_countries(["CH"])
    account.mega.answer_error = (401, {"code": 401, "msg": "no"})
    with pytest.raises(LoginVerificationError):
        await eufy.async_try_countries(["CH"], verify_code="000000")
    assert _in_use(eufy) == before
    account.mega.answer_error = None
    eufy.cache.section("throttle").pop("logins")
    with pytest.raises(LoginChallengeError) as asked:
        await eufy.async_try_countries(["CH"], verify_code=CODE)  # no login waits for it
    assert asked.value.code_requested
    assert len(account.mega.code_requests) == 2


async def test_a_late_code_is_answered_by_a_login_of_its_own(account: Account) -> None:
    """What the question kept has lapsed: its answer still goes there, on the last login."""
    eufy = await _running(account, "EE")
    _spend(account, eufy, 1)
    account.mega.answer["CH"] = "code"
    with pytest.raises(LoginChallengeError):
        await eufy.async_try_countries(["CH"])
    eufy.cache.section("cloud")["pending_logins"]["eu:CH"]["expires_at"] = time.time() - 1
    trial = await eufy.async_try_countries(["CH"], verify_code=CODE, login_id="L1")
    assert _serials(trial.added) == _of("CH")
    assert len(account.mega.code_requests) == 1
    logins = [body for name, body in account.mega.calls if name == "login"]
    assert [(body["ab"], body.get("login_id")) for body in logins][1] == ("CH", "L1")


async def test_an_answer_goes_to_the_country_that_asked(account: Account) -> None:
    """Not to an older question of another flow, and that flow's next answer not to it."""
    eufy = await _running(account, "EE")
    account.mega.answer = {"EE": "code", "CH": "code"}
    with pytest.raises(LoginChallengeError):
        await eufy.async_login(force=True)
    with pytest.raises(LoginChallengeError):
        await eufy.async_try_countries(["CH"])
    eufy.cache.section("throttle").pop("logins")
    await eufy.async_login(verify_code=CODE)
    assert account.mega.abs == ["EE", "CH", "EE"]
    trial = await eufy.async_try_countries(["CH"], verify_code=CODE)
    assert _serials(trial.added) == _of("CH")
    assert account.mega.abs == ["EE", "CH", "EE", "CH"]


@pytest.mark.parametrize("scope", [None, "eu:CH"])
async def test_a_captcha_gets_a_new_picture_and_is_answered(
    account: Account, scope: str | None
) -> None:
    eufy = await _running(account, "EE")
    before = _in_use(eufy)
    account.mega.answer["CH"] = "captcha"
    with pytest.raises(LoginChallengeError) as asked:
        await eufy.async_try_countries(["CH"])
    assert (asked.value.kind, asked.value.region) == ("captcha", "eu:CH")
    picture = await eufy.async_new_captcha(scope=scope)
    assert picture.region == "eu:CH"
    with pytest.raises(LoginChallengeError) as again:
        await eufy.async_try_countries(["CH"])  # opened again: a picture, no login
    assert (again.value.kind, again.value.captcha_image) == ("captcha", picture.captcha_image)
    assert (await eufy.async_new_captcha(scope=scope)).region == "eu:CH"
    assert account.mega.abs == ["CH"]
    assert _in_use(eufy) == before
    account.mega.answer.clear()
    trial = await eufy.async_try_countries(
        ["CH"], captcha_id=picture.captcha_id, captcha_answer="abcd"
    )
    assert (_serials(trial.added), account.mega.abs) == (_of("CH"), ["CH", "CH"])


async def test_a_new_picture_goes_to_the_login_that_asked_last(account: Account) -> None:
    eufy = await _running(account, "EE")
    account.mega.answer = {"CH": "captcha", "EE": "captcha"}
    with pytest.raises(LoginChallengeError):
        await eufy.async_try_countries(["CH"])
    with pytest.raises(LoginChallengeError):
        await eufy.async_login(force=True)
    assert (await eufy.async_new_captcha()).region == "eu"


# ── the login budget ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("new", "spent", "sent"),
    [
        (["CH"], 1, ["CH"]),
        (["CH"], 2, None),
        (["CH"], 3, None),
        (["CH", "DE"], 0, ["CH", "DE"]),
        (["CH", "DE"], 1, None),
        (["EE", "US"], 3, ["US"]),
        (["CH", "US"], 1, ["CH", "US"]),
        (["EE"], 3, []),
    ],
)
async def test_too_few_logins_for_an_answer_are_told_before_any_login(
    account: Account, new: list[str], spent: int, sent: list[str] | None
) -> None:
    eufy = await _running(account, "EE")
    _spend(account, eufy, spent)
    if sent is not None:
        await eufy.async_try_countries(new)
        assert account.mega.abs == sent
        return
    with pytest.raises(LoginLimitedError) as limited:
        await eufy.async_try_countries(new)
    assert limited.value.retry_after == pytest.approx(5 * H, abs=60)
    assert limited.value.origin == "budget"
    assert account.mega.abs == []
    assert "devices" not in [name for name, _ in account.mega.calls]


async def test_the_wait_is_until_enough_logins_have_left_the_window(account: Account) -> None:
    eufy = await _running(account, "EE")
    now = time.time()
    eufy.cache.section("throttle")["logins"] = {"eu": [now - 5 * H, now - 2 * H]}
    for new, hours in ((["CH"], 1), (["CH", "DE"], 4)):
        with pytest.raises(LoginLimitedError) as limited:
            await eufy.async_try_countries(new)
        assert limited.value.retry_after == pytest.approx(hours * H, abs=60)


async def test_no_code_is_mailed_whose_answer_the_budget_would_refuse(account: Account) -> None:
    """The country that passed is kept, so the next try needs the other one alone."""
    eufy = await _running(account, "EE")
    account.mega.answer = dict.fromkeys(HOMES, "code")
    with pytest.raises(LoginChallengeError):
        await eufy.async_try_countries(["CH", "DE"])
    with pytest.raises(LoginLimitedError):
        await eufy.async_try_countries(["CH", "DE"], verify_code=CODE)
    assert account.mega.abs == ["CH", "CH"]
    assert len(account.mega.code_requests) == 1
    eufy.cache.section("throttle").pop("logins")
    with pytest.raises(LoginChallengeError) as asked:
        await eufy.async_try_countries(["CH", "DE"])
    assert asked.value.region == "eu:DE"


async def test_a_session_eufy_ended_is_not_renewed_on_the_last_login(account: Account) -> None:
    eufy = await _running(account, "EE", "CH")
    _spend(account, eufy, 2)
    account.mega.code_once["devices"] = 401
    with pytest.raises(LoginLimitedError):
        await eufy.async_try_countries(["CH"])
    assert account.mega.abs == []


async def test_a_try_leaves_a_login_for_a_lapsed_country_in_use(account: Account) -> None:
    eufy = await _running(account, "EE")
    eufy.cache.cloud_session("eu")["expires_at"] = time.time() - 1
    _spend(account, eufy, 1)
    with pytest.raises(LoginLimitedError):
        await eufy.async_try_countries(["CH"])
    assert account.mega.abs == []


async def test_more_countries_than_the_budget_holds_are_tried_in_steps(account: Account) -> None:
    account.mega.country_regions |= {"FI": "eu"}
    account.mega.country_devices["FI"] = []
    eufy = await _running(account, "EE")
    with pytest.raises(LoginLimitedError):
        await eufy.async_try_countries(["CH", "DE", "FI"])
    assert account.mega.abs == ["CH", "DE"]
    eufy.cache.section("throttle").pop("logins")
    trial = await eufy.async_try_countries(["CH", "DE", "FI"])
    assert (_serials(trial.added), account.mega.abs) == (_of("CH", "DE"), ["CH", "DE", "FI"])


async def test_a_hold_off_is_told_before_any_login(account: Account) -> None:
    eufy = await _running(account, "EE")
    eufy.cache.hold_off("login", 2 * H, region="us")
    with pytest.raises(LoginLimitedError) as limited:
        await eufy.async_try_countries(["CH", "US"])
    assert limited.value.origin == "hold_off"
    assert account.mega.abs == []


# ── beside other calls ───────────────────────────────────────────────────────


@pytest.mark.parametrize("endpoint", ["estimate_domain", "exchange", "login", "devices", "houses"])
async def test_a_cancelled_try_changes_nothing_in_use(account: Account, endpoint: str) -> None:
    eufy = await _running(account, "EE")
    before = _in_use(eufy)
    reached = asyncio.Event()
    account.mega.slow[endpoint] = 5.0
    account.mega.call_hook = lambda name: reached.set() if name == endpoint else None
    call = asyncio.create_task(eufy.async_try_countries(["CH"]))
    async with asyncio.timeout(4):
        await reached.wait()
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call
    account.mega.slow.clear()
    assert _in_use(eufy) == before
    assert _serials((await eufy.async_try_countries(["CH"])).added) == _of("CH")
    assert len(account.mega.abs) <= 1  # one the cancel stopped on its way never arrived


@pytest.mark.parametrize("endpoint", ["login", "devices"])
async def test_a_closed_client_stops_a_try_and_writes_nothing_after(
    account: Account, endpoint: str
) -> None:
    eufy = await _running(account, "EE")
    reached = asyncio.Event()
    account.mega.slow[endpoint] = 0.05
    account.mega.call_hook = lambda name: reached.set() if name == endpoint else None
    calls = [asyncio.create_task(eufy.async_try_countries(["CH"])) for _ in range(2)]
    await reached.wait()
    await eufy.async_close()
    stored = copy.deepcopy(account.store.data)
    for call in calls:
        with pytest.raises(NoCachedSessionError):
            await call
    await asyncio.sleep(0.1)
    assert account.store.data == stored
    with pytest.raises(NoCachedSessionError):
        await eufy.async_try_countries(["CH"])
    assert (await account.start("EE")).listed == {"EE"}


@pytest.mark.parametrize("answer", ["", "code"])
async def test_two_tries_share_one_login_and_one_mail(account: Account, answer: str) -> None:
    eufy = await _running(account, "EE")
    account.mega.answer["CH"] = answer
    results = await asyncio.gather(
        *(eufy.async_try_countries(["CH"]) for _ in range(2)), return_exceptions=True
    )
    kind = LoginChallengeError if answer else CountryTrial
    assert [type(result) for result in results] == [kind, kind]
    assert account.mega.abs == ["CH"]
    assert len(account.mega.code_requests) == bool(answer)


async def test_a_refresh_beside_a_try_keeps_the_list_in_use(account: Account) -> None:
    eufy = await _running(account, "EE")
    account.mega.slow["devices"] = 0.02
    problems: list[CloudProblem] = []
    eufy.subscribe(lambda e: problems.append(e) if isinstance(e, CloudProblem) else None)
    account.mega.answer["CH"] = "taken over"
    results = await asyncio.gather(
        eufy.async_try_countries(["CH"]), eufy.async_refresh_cloud_state(), return_exceptions=True
    )
    assert isinstance(results[0], CountryRefusedError)
    assert not isinstance(results[1], BaseException)
    assert (_serials(eufy.cloud.cached_devices()), problems) == (_of("EE"), [])
    assert not eufy.session_replaced


async def test_a_session_renewed_beside_a_try_is_used_by_it(account: Account) -> None:
    """Both calls meet the ended session; one login serves them."""
    eufy = await _running(account, "EE", "CH")
    account.mega.slow["devices"] = 0.02
    account.mega._install_token.clear()  # eufy ended every session
    results = await asyncio.gather(
        eufy.async_refresh_cloud_state(), eufy.async_try_countries(["CH", "EE"])
    )
    assert results[1].removed == ()
    assert sorted(account.mega.abs) == ["CH", "EE"]


async def test_a_login_beside_a_try_is_no_refusal(account: Account) -> None:
    """The new session ended the one the list was asked on."""
    eufy = await _running(account, "EE", "CH")
    reached = asyncio.Event()
    account.mega.slow["devices"] = 0.05
    account.mega.call_hook = lambda name: reached.set() if name == "devices" else None
    call = asyncio.create_task(eufy.async_try_countries(["CH"]))
    await reached.wait()
    await eufy.async_login(force=True, scope="eu:CH")
    assert _serials((await call).removed) == _of("EE")
    assert account.mega.abs == ["CH"]


async def test_no_country_is_put_in_use_while_a_try_runs(account: Account) -> None:
    """The client waits for DE; its scopes keep their names until the try is over."""
    await account.set_up("EE")
    account.mega.offline = True
    account.mega.error_bodies["estimate_domain"] = [(503, {})] * 9
    eufy = (await account.start("DE")).eufy
    account.mega.offline = False
    account.mega.error_bodies.clear()
    await eufy.async_try_countries(["DE"])
    account.mega.slow["devices"] = 0.05
    call = asyncio.create_task(eufy.async_try_countries(["EE", "CH"]))
    await asyncio.sleep(0.02)
    await eufy.async_login()
    assert not call.done()
    country = eufy.cache.section("cloud")["country"]
    assert country["code"] == "EE"
    assert _serials((await call).added) == _of("CH")
    await eufy.async_login()
    assert eufy.cache.section("cloud")["country"]["code"] == "DE"


async def test_a_country_put_in_use_just_before_a_try_is_the_one_in_use(account: Account) -> None:
    """The try waits for the login lock behind the call that changes the countries."""
    await account.set_up("EE")
    account.mega.offline = True
    account.mega.error_bodies["estimate_domain"] = [(503, {})] * 9
    eufy = (await account.start("CH")).eufy
    account.mega.offline = False
    account.mega.error_bodies.clear()
    await eufy.async_try_countries(["CH"])
    served = await eufy.cloud._try_country("eu:CH", ())
    assert served is not None
    eufy.cloud._tried["eu:CH"] = served

    async def take() -> None:
        async with eufy.cloud._login_lock:
            await eufy.cloud._take_countries()

    async with eufy.cloud._login_lock:
        taking = asyncio.create_task(take())
        await asyncio.sleep(0)
        calls = [asyncio.create_task(eufy.async_try_countries(new)) for new in (None, ["EE"])]
        await asyncio.sleep(0.01)
    await taking
    same, back = await asyncio.gather(*calls)
    assert (same.countries, _serials(same.added)) == (("CH",), set())
    # The client shows EE's station until its next discovery.
    assert (_serials(back.added), _serials(back.removed)) == (set(), _of("CH"))


@pytest.mark.parametrize("new", [["CH"], ["EE", "CH"], ["CH", "EE"]], ids="+".join)
async def test_a_process_that_ends_at_any_write_leaves_a_store_that_starts(
    account: Account, monkeypatch: pytest.MonkeyPatch, new: list[str]
) -> None:
    """Whatever is stored then, the countries in use start without a login."""
    eufy = await _running(account, "EE")
    written: list[dict[str, Any]] = []
    save = account.store.async_save

    async def keep(data: dict[str, Any]) -> None:
        await save(data)
        written.append(copy.deepcopy(data))

    monkeypatch.setattr(account.store, "async_save", keep)
    for answer in ("session", "code", ""):
        account.mega.answer["CH"] = answer
        eufy.cache.section("throttle").pop("logins", None)
        with contextlib.suppress(CountryRefusedError, LoginChallengeError):
            await eufy.async_try_countries(new)
        if answer == "code":
            await eufy.async_try_countries(new, verify_code=CODE)
            eufy.cache.section("cloud")["sessions"].pop("eu:CH")
            eufy.cloud._identities.pop("eu:CH")
    monkeypatch.undo()
    assert len(written) > 8
    account.mega.answer.clear()
    account.mega.calls.clear()
    for doc in written:
        account.store.data = copy.deepcopy(doc)
        run = await account.start("EE")
        assert (run.error, run.listed, run.waiting) == (None, {"EE"}, {})
        assert account.mega.abs == []


@pytest.mark.parametrize("noted", ["session", "older version"])
async def test_a_passed_try_ends_the_refusal_on_record(account: Account, noted: str) -> None:
    """A start with the country saved then puts it in use."""
    if noted == "session":
        await account.set_up("EE")
        account.mega.answer["CH"] = "session"
        eufy = (await account.start("CH")).eufy
        account.mega.answer.clear()
    else:
        eufy = await _running(account, "EE")
        eufy.cache.cloud_session("eu")["ab_wanted"] = "CH"
    assert _serials((await eufy.async_try_countries(["CH"])).added) == _of("CH")
    await eufy.async_close()
    run = await account.start("CH", rescan=True)
    assert (run.listed, run.waiting, account.mega.abs) == ({"CH"}, {}, ["CH"])


async def test_a_session_in_use_taken_over_is_no_refusal_of_the_tried_country(
    account: Account,
) -> None:
    eufy = await _running(account, "EE")
    account.mega.call_hook = lambda name: eufy.cache.set_replaced() if name == "devices" else None
    with pytest.raises(SessionReplacedError):
        await eufy.async_try_countries(["CH"])
    assert account.sessions["eu:CH"] == "CH"


async def test_a_session_in_use_taken_over_stops_the_try(account: Account) -> None:
    """No login goes to the next country."""
    eufy = await _running(account, "EE")
    account.mega.call_hook = lambda name: eufy.cache.set_replaced() if name == "houses" else None
    with pytest.raises(SessionReplacedError):
        await eufy.async_try_countries(["CH", "DE"])
    assert account.mega.abs == ["CH"]


async def test_a_country_whose_new_session_ends_too_is_refused(account: Account) -> None:
    """Its list is not taken for an empty one."""
    eufy = await _running(account, "EE", "CH")
    answer = account.mega.answer
    account.mega.call_hook = lambda name: answer.update(CH="session" if name == "houses" else "")
    with pytest.raises(CountryRefusedError) as refused:
        await eufy.async_try_countries(["CH"])
    assert (refused.value.country, refused.value.reason) == ("CH", CountryRefusal.SESSION)
    assert account.mega.abs == ["CH"]


async def test_a_session_another_call_dropped_is_no_refusal(account: Account) -> None:
    eufy = await _running(account, "EE")
    api = eufy.cloud
    dropped: list[str] = []

    async def drop_once(region: str, *, login: bool) -> Any:
        if not dropped:
            dropped.append(region)
            await api._drop_session_if_current(api._identities[region])
        return await entries(region, login=login)

    entries, api._account_entries = api._account_entries, drop_once  # type: ignore[method-assign]
    assert _serials((await eufy.async_try_countries(["CH"])).added) == _of("CH")
    assert (dropped, account.mega.abs) == (["eu:CH"], ["CH", "CH"])


async def test_an_added_device_two_countries_list_names_the_first(account: Account) -> None:
    for code in ("CH", "DE"):
        account.mega.country_devices[code].append({**station("EE"), "device_sn": SHARED})
    eufy = await _running(account, "EE")
    trial = await eufy.async_try_countries(["DE", "CH"])
    assert {d.device_sn: d.region for d in trial.added}[SHARED] == "eu"


# ── a password callable that closes the client ───────────────────────────────


@pytest.mark.parametrize("asked_by", ["refresh", "trial"])
async def test_a_client_closed_in_its_password_callable_ends(
    account: Account, asked_by: str
) -> None:
    """The user gives up at the prompt a login of the client opened."""
    await account.set_up("EE")
    account.doc.pop("password")
    asked = closed = False

    async def ask() -> str:
        nonlocal asked, closed
        asked = True
        await eufy.async_close()
        closed = True  # not reached in a task the close cancels
        return SYNTHETIC.password

    async def nothing(*_: Any) -> None:
        return None

    eufy = EufySecurity(
        account.http,
        SYNTHETIC.email,
        ask,
        store=account.store,
        country=["EE"],
        cloud_state_refresh=0.05,
    )
    await eufy.async_login()
    await eufy.async_discover()
    (served,) = eufy.stations.values()
    ended = AsyncMock()
    served.async_start, served.async_close = nothing, ended  # type: ignore[method-assign]
    async with asyncio.timeout(5):
        if asked_by == "trial":
            with pytest.raises(NoCachedSessionError, match="the client was closed"):
                await eufy.async_try_countries(["CH"])
        else:
            await eufy.async_start(push=False)
            account.mega.answer["EE"] = "session"  # the next refresh logs in
            task = eufy._cloud_state_task
            assert task is not None
            await asyncio.wait({task})
            assert task.cancelled()
    assert asked
    assert not closed
    ended.assert_awaited_once()
    assert eufy.stations == {}
    assert account.mega.abs == []  # no login after the close
    assert asyncio.all_tasks() == {asyncio.current_task()}
