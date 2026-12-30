"""Changed login countries: stored sessions are reused under their new scope names, and a
country eufy does not serve leaves the ones before the change in use and is reported."""

from __future__ import annotations

import asyncio
import copy
import json
import time
from collections.abc import AsyncIterator
from typing import Any

import pytest

from eufy_home_security import (
    CountryRefusal,
    CountryRefusedError,
    CountryStatus,
    EufySecurity,
    LoginChallengeError,
)
from eufy_home_security.cloud import const
from eufy_home_security.cloud.models import DeviceListScopes
from eufy_home_security.exceptions import (
    AuthenticationError,
    CloudApiError,
    CommunicationError,
    EufySecurityError,
    LoginRefusedError,
    LoginVerificationError,
    NoCachedSessionError,
    RateLimitedError,
    SessionRejectedError,
    SessionReplacedError,
    StorageError,
)
from eufy_home_security.storage import MemoryStore
from eufy_home_security.testing import SYNTHETIC

from .countries import (
    CODE,
    HOMES,
    REFUSED_AS,
    SERIALS,
    SHARED,
    WAITS,
    Account,
    H,
    country_account,
    scopes_of,
    station,
)


@pytest.fixture
async def account(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Account]:
    async with country_account(monkeypatch) as ready:
        yield ready


_CHANGES = {
    "main": (["EE"], ["CH"]),
    "main on the other cluster": (["EE"], ["US"]),
    "new main, old one extra": (["EE"], ["CH", "EE"]),
    "new main on the other cluster, old one extra": (["EE"], ["US", "EE"]),
    "extra added": (["EE"], ["EE", "CH"]),
    "extra replaced": (["EE", "CH"], ["EE", "DE"]),
    "main replaced, extra kept": (["EE", "CH"], ["US", "CH"]),
}
_KNOWN = {
    "order": (["EE", "CH"], ["CH", "EE"]),
    "order over two clusters": (["EE", "US"], ["US", "EE"]),
    "extra removed": (["EE", "CH"], ["EE"]),
    "main removed": (["EE", "CH"], ["CH"]),
    "main removed over two clusters": (["EE", "US"], ["US"]),
}


@pytest.mark.parametrize("rescan", [False, True], ids=["cached", "rescan"])
@pytest.mark.parametrize("change", [*_CHANGES, *_KNOWN])
async def test_a_changed_country_costs_one_login_the_first_time_only(
    account: Account, change: str, *, rescan: bool
) -> None:
    """Also on an account eufy asks for a code whenever it logs in again."""
    old, new = (_CHANGES | _KNOWN)[change]
    fresh = [code for code in new if code not in old]
    await account.set_up(*old)
    account.mega.answer = {code: "code" for code in HOMES if code not in fresh}
    openudid = account.doc["openudid"]
    for countries in (new, old, new):
        run = await account.start(*countries, rescan=rescan)
        assert run.error is None
        assert (run.scopes, run.listed, run.waiting) == (scopes_of(countries), {*countries}, {})
        assert account.mega.abs == fresh
        assert {s: account.sessions[s] for s in run.scopes} == dict(
            zip(run.scopes, countries, strict=True)
        )
        assert run.eufy.cloud.login_country is not None
        assert run.eufy.cloud.login_country.code == countries[0]
        assert {d.region for d in run.eufy.listed_devices.values()} == set(run.scopes)
        await run.eufy.async_refresh_cloud_state()  # every session answers under its name
        assert account.mega.refused == []
        assert run.listed == {*countries}
    lookups = [payload["ab"] for name, payload in account.mega.calls if name == "estimate_domain"]
    assert lookups == fresh
    assert account.mega.code_requests == []
    assert account.doc["openudid"] == openudid
    assert "refused" not in account.cloud


@pytest.mark.parametrize("change", _CHANGES)
@pytest.mark.parametrize("answer", REFUSED_AS)
async def test_a_refused_country_leaves_the_ones_before_in_use_and_is_reported(
    account: Account, change: str, answer: str
) -> None:
    old, new = _CHANGES[change]
    (fresh,) = [code for code in new if code not in old]
    await account.set_up(*old)
    before = copy.deepcopy({s: account.cloud["sessions"][s] for s in scopes_of(old)})
    account.mega.answer[fresh] = answer
    for start in range(3):
        run = await account.start(*new, rescan=start == 0)
        assert run.error is None
        assert (run.scopes, run.listed) == (scopes_of(old), {*old})
        status = run.waiting[fresh]
        assert [*run.waiting] == [fresh]
        assert (status.scope, status.refusal) == (f"{HOMES[fresh]}:{fresh}", REFUSED_AS[answer])
        assert status.next_login_in == (
            pytest.approx(WAITS[answer], abs=60) if answer in WAITS else None
        )
        assert account.mega.abs == [fresh]  # one login, not repeated by a rescan or a restart
        await run.eufy.async_refresh_cloud_state()
        assert account.mega.abs == [fresh]
        assert run.eufy.device_list_source == "fetched"
        assert run.eufy.device_list_scopes == DeviceListScopes(
            answered=tuple(scopes_of(old)), refused=(f"{HOMES[fresh]}:{fresh}",)
        )
        assert not run.eufy.session_replaced
    assert not account.mega.code_requests
    assert not account.mega.captcha_bodies
    assert {s: account.cloud["sessions"][s] for s in scopes_of(old)} == before
    assert account.doc["password"] == SYNTHETIC.password
    account.mega.answer.clear()
    back = await account.start(*old)
    assert (back.scopes, back.listed, back.waiting) == (scopes_of(old), {*old}, {})
    assert account.mega.abs == [fresh]
    assert "refused" not in account.cloud


# ── a device two countries list ───────────────────────────────────────────────


def _share(account: Account, *codes: str) -> None:
    """A station each of ``codes`` lists, as one of a home shared with the account."""
    for code in codes:
        shared = {**station(code), "device_sn": SHARED}
        account.mega.country_devices[code] = [station(code), shared]


@pytest.mark.parametrize("offline", [False, True], ids=["online", "offline"])
@pytest.mark.parametrize("rescan", [False, True], ids=["cached", "rescan"])
@pytest.mark.parametrize(
    ("old", "new"),
    [
        (["EE", "CH"], ["CH"]),
        (["EE", "US"], ["US"]),
        (["EE", "CH", "DE"], ["CH", "DE"]),
        (["EE", "CH"], ["DE", "CH"]),
        (["DE", "EE", "CH"], ["DE", "CH"]),
        (["DE", "EE", "CH"], ["CH", "DE"]),
    ],
    ids="+".join,
)
async def test_a_shared_device_stays_when_the_country_it_is_cached_under_leaves(
    account: Account, old: list[str], new: list[str], *, rescan: bool, offline: bool
) -> None:
    _share(account, "EE", "CH", "US")
    await account.set_up(*old)
    account.mega.offline = offline
    run = await account.start(*new, rescan=rescan)
    assert SHARED in run.eufy.listed_devices
    assert run.listed >= {*new} & {*old}
    account.mega.offline = False
    run = await account.start(*new, rescan=rescan)
    assert (run.listed, SHARED in run.eufy.listed_devices) == ({*new}, True)
    assert account.mega.abs == [code for code in new if code not in old]


async def test_a_shared_device_stays_when_an_added_country_replaces_the_one_it_is_under(
    account: Account,
) -> None:
    """The login country does not change: the list is asked for, not taken from the cache."""
    _share(account, "EE", "DE")
    await account.set_up("US", "EE", "DE")
    run = await account.start("US", "DE", "CH")
    assert (run.listed, SHARED in run.eufy.listed_devices) == ({"US", "DE", "CH"}, True)
    assert account.mega.abs == ["CH"]


async def test_a_shared_device_stays_in_a_list_a_country_gave_no_answer_to(
    account: Account,
) -> None:
    """A list asked for without a login leaves out a country without a session."""
    _share(account, "EE", "DE")
    await account.set_up("US", "EE", "DE")
    account.cloud["sessions"]["eu:DE"]["expires_at"] = time.time() - 1
    eufy = account.client(["US", "DE"])
    await eufy.cache.async_load()
    assert SHARED in {d.device_sn for d in await eufy.cloud.async_fetch_devices(login=False)}
    run = await account.start("US", "DE")
    assert (run.listed, SHARED in run.eufy.listed_devices) == ({"US", "DE"}, True)
    assert "eu:EE" not in {d.region for d in run.eufy.listed_devices.values()}


@pytest.mark.parametrize("kind", ["shared", "twice", "no serial"])
async def test_a_start_without_a_change_asks_no_list_whatever_a_list_holds(
    account: Account, kind: str
) -> None:
    """Fewer devices are cached under a country than its list had entries."""
    if kind == "shared":
        _share(account, "EE", "CH")
    else:
        entry = station("CH") if kind == "twice" else {"device_type": 0}
        account.mega.country_devices["CH"] = [station("CH"), entry, entry]
    await account.set_up("EE", "CH")

    def asked() -> list[str]:
        return [name for name, _ in account.mega.calls if name in ("login", "devices", "houses")]

    for _ in range(2):
        run = await account.start("EE", "CH")
        assert (run.listed, asked()) == ({"EE", "CH"}, [])
    for countries in (["CH", "EE"], ["CH"], ["EE", "CH"]):
        run = await account.start(*countries)
        assert (run.scopes, run.listed) == (scopes_of(countries), {*countries})
        account.mega.calls.clear()
        run = await account.start(*countries)
        assert (run.listed, asked()) == ({*countries}, [])


async def test_a_country_that_left_does_not_come_back_with_the_next_change(
    account: Account,
) -> None:
    """Its devices stay cached until the next list, as one of them may be another's."""
    _share(account, "EE", "DE")
    await account.set_up("US", "EE", "DE")
    await account.client(["US", "DE", "CH"]).async_login()
    account.mega.answer["EE"] = "session"
    run = await account.start("EE")
    assert (run.scopes, run.listed) == (["us", "eu:DE", "eu:CH"], {"US", "DE", "CH"})
    assert SHARED in run.eufy.listed_devices
    assert run.waiting["EE"].refusal is CountryRefusal.SESSION


async def test_a_shared_device_does_not_put_a_country_in_use_whose_session_ended(
    account: Account,
) -> None:
    """The country left is asked for its list first; what stops it is reported, not raised."""
    _share(account, "EE", "CH")
    await account.set_up("EE", "CH")
    token = account.cloud["sessions"]["eu"]["auth_token"]
    account.mega._install_token = {("eu", account.doc["openudid"]): token}
    account.mega.answer["CH"] = "code"
    for _ in range(2):
        run = await account.start("CH")
        assert (run.error, run.listed) == (None, {"EE", "CH"})
        assert SHARED in run.eufy.listed_devices
        assert run.waiting["CH"].refusal is CountryRefusal.VERIFY_CODE
    assert (account.mega.abs, account.mega.code_requests) == (["CH"], [])


# ── a code or captcha question ────────────────────────────────────────────────


@pytest.mark.parametrize("scope", ["eu:CH", None], ids=["scope", "no scope"])
@pytest.mark.parametrize("reauthenticate", [False, True])
async def test_the_user_answers_the_code_of_a_waiting_country(
    account: Account, scope: str | None, *, reauthenticate: bool
) -> None:
    """The start sends one login and has no code e-mailed; the user's login does, and the
    answer, from a new client, puts the country in use: three logins, one code."""
    await account.set_up("EE")
    account.mega.answer = {"CH": "code", "EE": "code"}
    await account.start("CH")
    assert (account.mega.abs, account.mega.code_requests) == (["CH"], [])

    async def login(**answer: Any) -> EufySecurity:
        eufy = account.client(["CH"])
        if reauthenticate:
            await eufy.async_reauthenticate(SYNTHETIC.password, scope=scope, **answer)
        else:
            await eufy.async_login(force=not answer, scope=scope, **answer)
        return eufy

    with pytest.raises(LoginChallengeError) as asked:
        await login()
    assert (asked.value.kind, asked.value.region) == ("verify_code", "eu:CH")
    eufy = await login(verify_code=CODE)
    assert eufy.cloud.login_scopes() == ["eu"]
    assert eufy.cloud.cloud_status().countries_waiting == {}
    run = await account.start("CH")
    assert (run.scopes, run.listed, account.sessions["eu"]) == (["eu"], {"CH"}, "CH")
    assert (account.mega.abs, len(account.mega.code_requests)) == (["CH"] * 3, 1)
    assert "challenges" not in account.cloud or account.cloud["challenges"] == {}


async def test_a_wrong_code_leaves_the_country_waiting(account: Account) -> None:
    await account.set_up("EE")
    account.mega.answer["CH"] = "code"
    eufy = account.client(["CH"])
    with pytest.raises(LoginChallengeError):
        await eufy.async_login(force=True)
    account.mega.answer_error = (200, {"code": int(const.CloudCode.EMAIL_OR_PASSWORD_ERROR)})
    with pytest.raises(LoginVerificationError):
        await eufy.async_login(verify_code="000000")
    run = await account.start("CH")
    assert (run.listed, run.waiting["CH"].refusal) == ({"EE"}, CountryRefusal.VERIFY_CODE)
    assert account.mega.abs == ["CH", "CH"]


async def test_a_session_refused_after_the_code_is_told_to_the_login(account: Account) -> None:
    """No login of the library follows, which would e-mail another code."""
    await account.set_up("EE")
    account.mega.answer["CH"] = "code"
    eufy = account.client(["CH"])
    with pytest.raises(LoginChallengeError):
        await eufy.async_login(force=True, scope="eu:CH")
    account.mega.answer["CH"] = "session"
    with pytest.raises(SessionRejectedError) as refused:
        await eufy.async_login(verify_code=CODE, scope="eu:CH")
    assert (refused.value.scope, refused.value.next_login_in) == ("eu:CH", None)
    run = await account.start("CH")
    assert (run.scopes, run.listed) == (["eu"], {"EE"})
    assert run.waiting["CH"] == CountryStatus(
        scope="eu:CH", refusal=CountryRefusal.SESSION, next_login_in=None
    )
    assert account.mega.abs == ["CH", "CH"]


@pytest.mark.parametrize(
    ("answer", "sent"), [("code", "CH"), ("captcha", "CH"), ("login", "EE"), ("body", "EE")]
)
async def test_a_forced_login_without_a_scope_goes_where_it_can_help(
    account: Account, answer: str, sent: str
) -> None:
    """To the waiting country when eufy asked a question, to the one in use when eufy
    refused the waiting one."""
    await account.set_up("EE")
    account.mega.answer["CH"] = answer
    run = await account.start("CH")
    account.forget_logins()
    account.mega.answer.clear()
    await run.eufy.async_login(force=True)
    assert account.mega.abs == [sent]
    assert run.eufy.cloud.login_scopes() == ["eu"]
    assert account.sessions["eu"] == sent


async def test_a_login_to_a_scope_in_use_tries_no_waiting_country(account: Account) -> None:
    await account.set_up("EE")
    eufy = account.client(["CH"])
    await eufy.async_login(scope="eu")
    assert (account.mega.abs, account.sessions) == ([], {"eu": "EE"})


async def test_a_login_the_user_asks_for_tells_its_refusal(account: Account) -> None:
    await account.set_up("EE")
    account.mega.answer["CH"] = "login"
    eufy = account.client(["CH"])
    with pytest.raises(LoginRefusedError) as refused:
        await eufy.async_login(force=True, scope="eu:CH")
    assert refused.value.scope == "eu:CH"
    run = await account.start("CH")
    assert (run.listed, run.waiting["CH"].refusal) == ({"EE"}, CountryRefusal.LOGIN)
    assert account.mega.abs == ["CH"]
    with pytest.raises(LoginRefusedError):  # without force, too, the user's login is sent
        await run.eufy.async_login(scope="eu:CH")
    assert account.mega.abs == ["CH", "CH"]


async def test_a_login_refused_to_the_user_keeps_the_removed_country_too(
    account: Account,
) -> None:
    await account.set_up("EE", "DE")
    account.mega.answer["CH"] = "body"
    with pytest.raises(CloudApiError):
        await account.client(["EE", "CH"]).async_login(force=True, scope="eu:CH")
    run = await account.start("EE", "CH")
    assert (run.scopes, run.listed) == (["eu", "eu:DE"], {"EE", "DE"})
    assert run.waiting["CH"].refusal is CountryRefusal.LOGIN


async def test_a_list_names_each_scope_once(account: Account) -> None:
    """A country in use as an extra one that becomes the login country answers as before."""
    await account.set_up("EE", "CH")
    account.mega.answer["DE"] = "body"
    run = await account.start("CH", "DE", rescan=True)
    assert run.eufy.device_list_scopes == DeviceListScopes(
        answered=("eu", "eu:CH"), refused=("eu:DE",)
    )


# ── not tried yet ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("new", [["CH"], ["EE", "CH"], ["CH", "EE"]], ids=" ".join)
@pytest.mark.parametrize("why", ["budget", "login hold-off", "request hold-off", "offline"])
async def test_a_country_that_cannot_be_tried_now_waits_and_nothing_is_lost(
    account: Account, new: list[str], why: str
) -> None:
    await account.set_up("EE")
    throttle = account.doc["throttle"]
    if why == "budget":
        throttle["logins"] = {"eu": [time.time() - H] * const.LOGIN_BUDGET}
    elif why == "login hold-off":
        throttle["login"] = {"eu": time.time() + 5 * H}
    elif why == "request hold-off":
        throttle["requests"] = time.time() + 5 * H
    else:
        account.mega.offline = True
        account.mega.error_bodies["estimate_domain"] = [(503, {})] * 9
    session = copy.deepcopy(account.cloud["sessions"]["eu"])
    run = await account.start(*new, rescan=why in ("budget", "login hold-off"))
    assert (run.error, run.scopes, run.listed) == (None, ["eu"], {"EE"})
    assert account.mega.abs == []
    assert account.cloud["sessions"]["eu"] == session
    if run.eufy.device_list_source == "fetched":  # never called whole without CH
        assert run.eufy.device_list_scopes == DeviceListScopes(
            answered=("eu",), not_asked=("eu:CH",)
        )
    assert [*run.waiting] == ["CH"]
    assert run.waiting["CH"].refusal is None
    assert run.waiting["CH"].next_login_in == pytest.approx(5 * H * (why != "offline"), abs=60)
    account.doc["throttle"] = {}
    account.mega.offline = False
    account.mega.error_bodies.clear()
    run = await account.start(*new)
    assert (run.scopes, run.listed, run.waiting) == (scopes_of(new), {*new}, {})
    assert account.mega.abs == ["CH"]


async def test_a_login_eufy_throttles_is_tried_again_after_the_hold_off(
    account: Account,
) -> None:
    await account.set_up("EE")
    account.mega.code_once["login"] = int(const.CloudCode.MAX_LOGIN_LIMIT)
    run = await account.start("CH")
    assert (run.error, run.listed, account.mega.abs) == (None, {"EE"}, ["CH"])
    assert run.waiting["CH"].refusal is None
    assert (run.waiting["CH"].next_login_in or 0) > 0
    account.doc["throttle"] = {}
    assert (await account.start("CH")).listed == {"CH"}


async def test_a_running_client_takes_an_added_country_with_a_later_list(
    account: Account,
) -> None:
    await account.set_up("EE")
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H] * const.LOGIN_BUDGET}
    run = await account.start("EE", "CH")
    run.eufy.cache.section("throttle").pop("logins")
    await run.eufy.async_discover(refresh=True)
    assert (run.scopes, run.listed) == (["eu", "eu:CH"], {"EE", "CH"})
    assert account.mega.abs == ["CH"]


async def test_a_running_client_leaves_a_changed_login_country_to_the_next_login(
    account: Account,
) -> None:
    """Every station would get another scope under it."""
    await account.set_up("EE")
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H] * const.LOGIN_BUDGET}
    run = await account.start("CH")
    run.eufy.cache.section("throttle").pop("logins")
    await run.eufy.async_discover(refresh=True)
    assert (run.scopes, run.listed, account.mega.abs) == (["eu"], {"EE"}, [])
    assert run.waiting["CH"].next_login_in == 0.0
    await run.eufy.async_login()
    await run.eufy.async_discover()
    assert (run.listed, account.mega.abs) == ({"CH"}, ["CH"])


async def test_a_client_that_only_lists_takes_a_changed_country(account: Account) -> None:
    await account.set_up("EE")
    eufy = account.client(["CH"])
    await eufy.async_discover(refresh=True)
    assert [*eufy.listed_devices] == [SERIALS["CH"]]


@pytest.mark.parametrize("new", [["CH"], ["EE", "CH"]], ids=" ".join)
@pytest.mark.parametrize("answer", ["login", "session"])
async def test_a_refused_country_is_tried_again_after_a_growing_wait(
    account: Account, new: list[str], answer: str
) -> None:
    await account.set_up("EE")
    account.mega.answer["CH"] = answer
    await account.start(*new)
    for hours in (12, 24, 24):
        account.forget_logins()
        account.cloud["refused"]["eu:CH"]["until"] = time.time() - 1
        account.cloud["sessions"]["eu:CH"]["untried_until"] = time.time() - 1
        run = await account.start(*new)
        assert (run.listed, account.mega.abs) == ({"EE"}, ["CH"])
        assert run.waiting["CH"].next_login_in == pytest.approx(hours * H, abs=60)
    account.forget_logins()
    account.mega.answer.clear()
    account.cloud["refused"]["eu:CH"]["until"] = time.time() - 1
    assert (await account.start(*new)).listed == {*new}


@pytest.mark.parametrize("answer", REFUSED_AS)
async def test_a_later_rescan_repeats_only_a_login_eufy_refused_for_good(
    account: Account, answer: str
) -> None:
    """Not one that needs the user's answer, nor one whose wait still runs."""
    await account.set_up("EE")
    account.mega.answer["CH"] = answer
    await account.start("CH")
    run = await account.start("CH", rescan=True)
    assert run.listed == {"EE"}
    assert account.mega.abs == ["CH"] * (2 if answer == "body" else 1)


async def test_without_a_password_only_a_stored_session_is_tried(account: Account) -> None:
    await account.set_up("EE", "CH")
    await account.start("EE")
    account.doc.pop("password")
    account.cloud["extra_countries"]["DE"] = "eu"
    run = await account.start("DE")
    assert (run.error, run.listed) == (None, {"EE"})
    assert run.waiting["DE"].refusal is None  # eufy was not asked
    assert (await account.start("CH")).listed == {"CH"}
    assert account.mega.abs == []


async def test_the_old_countries_stay_while_the_cluster_of_a_new_one_is_not_known(
    account: Account,
) -> None:
    await account.set_up("CH", "US")
    for new in (["US", "EE"], ["CH", "EE"]):
        account.mega.error_bodies["estimate_domain"] = [(500, {"code": 500})] * 2
        account.mega.offline = True
        run = await account.start(*new)
        account.mega.offline = False
        assert (run.scopes, run.listed) == (["eu", "us:US"], {"CH", "US"})
        assert run.waiting == {"EE": CountryStatus(scope=None, refusal=None, next_login_in=0.0)}
    account.mega.error_bodies.clear()
    run = await account.start("US", "EE")
    assert (run.listed, run.waiting) == ({"US", "EE"}, {})


async def test_an_extra_country_without_a_cluster_holds_no_change_back(account: Account) -> None:
    await account.set_up("EE", "CH")
    run = await account.start("CH", "AQ")
    assert (run.scopes, run.listed) == (["eu"], {"CH"})
    assert run.waiting["AQ"].refusal is CountryRefusal.NO_CLUSTER


@pytest.mark.parametrize(("spent", "tried"), [(0, ["CH", "DE"]), (1, ["CH"]), (2, [])])
async def test_the_lapsed_country_in_use_keeps_a_login_of_the_budget(
    account: Account, spent: int, tried: list[str]
) -> None:
    await account.set_up("EE")
    account.cloud["sessions"]["eu"]["expires_at"] = time.time() - 1
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H] * spent}
    account.mega.answer = dict.fromkeys(("CH", "DE"), "body")
    run = await account.start("CH", "DE", "EE")
    assert (run.error, account.mega.abs, run.listed) == (None, [*tried, "EE"], {"EE"})
    assert [code for code, status in run.waiting.items() if status.refusal] == tried


async def test_a_lapsed_extra_country_in_use_keeps_a_login_of_the_budget(
    account: Account,
) -> None:
    """It waits to be renamed, and is in use all the same."""
    await account.set_up("EE", "DE")
    for scope in ("eu", "eu:DE"):
        account.cloud["sessions"][scope]["expires_at"] = time.time() - 1
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H]}
    account.mega.answer["CH"] = "login"
    run = await account.start("CH", "EE", "DE")
    assert (run.error, run.listed) == (None, {"EE", "DE"})
    assert sorted(account.mega.abs) == ["DE", "EE"]
    assert [*run.waiting] == ["CH"]


async def test_lapsed_extra_countries_in_use_do_not_hold_each_other_back(
    account: Account,
) -> None:
    """The budget's logins left are used for countries in use, though they are too few."""
    await account.set_up("EE", "DE", "CH")
    for scope in ("eu", "eu:DE", "eu:CH"):
        account.cloud["sessions"][scope]["expires_at"] = time.time() - 1
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H]}
    await account.start("DE", "EE", "CH")
    assert sorted(account.mega.abs) == ["DE", "EE"]


async def test_a_country_no_login_goes_to_reserves_none(account: Account) -> None:
    """A suspended country in use gets no login by itself: a new country need not leave it one."""
    await account.set_up("EE", "DE")
    listed, sessions = account.cloud["listed"], account.cloud["sessions"]
    listed["eu:DE"]["devices"] = 0
    account.doc["devices"] = [d for d in account.doc["devices"] if d["cloud_region"] == "eu"]
    for scope in ("eu", "eu:DE"):
        sessions[scope]["expires_at"] = time.time() - 1
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H]}
    await account.start("EE", "DE", "CH")
    assert sorted(account.mega.abs) == ["CH", "EE"]


async def test_a_refused_country_in_use_reserves_no_login(account: Account) -> None:
    await account.set_up("EE", "DE")
    account.mega.answer["DE"] = "login"
    for tried in (["DE", "EE"], ["CH", "EE"]):  # the second start: DE's refusal is on record
        for scope in ("eu", "eu:DE"):
            account.cloud["sessions"][scope]["expires_at"] = time.time() - 1
        account.forget_logins()
        account.doc["throttle"]["logins"] = {"eu": [time.time() - H]}
        await account.start("CH", "EE", "DE")
        assert sorted(account.mega.abs) == tried


async def test_a_lapsed_session_holds_back_no_login_it_does_not_need(account: Account) -> None:
    """One on another cluster has a budget of its own; a login the user asks for is sent."""
    await account.set_up("US")
    account.cloud["sessions"]["us"]["expires_at"] = time.time() - 1
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H] * (const.LOGIN_BUDGET - 1)}
    assert (await account.start("CH")).listed == {"CH"}
    account.cloud["sessions"]["eu"]["expires_at"] = time.time() - 1
    account.forget_logins()
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H] * (const.LOGIN_BUDGET - 1)}
    await account.client(["DE"]).async_login(scope="eu:DE")
    assert account.mega.abs == ["DE"]


async def test_a_take_over_goes_to_the_session_in_use(account: Account) -> None:
    """Not to the changed country that waits for a code: the latch is the session in use's."""
    await account.set_up("EE")
    account.mega.answer = {"CH": "code"}
    run = await account.start("CH", "EE")
    account.mega.answer["EE"] = "taken over"
    with pytest.raises(SessionReplacedError):
        await run.eufy.async_discover(refresh=True)
    del account.mega.answer["EE"]
    account.forget_logins()
    await run.eufy.async_login(force=True)
    assert (account.mega.abs, account.mega.code_requests) == (["EE"], [])
    assert not run.eufy.session_replaced
    assert run.waiting["CH"].refusal is CountryRefusal.VERIFY_CODE


async def test_a_list_that_fails_is_no_refusal_of_the_country(account: Account) -> None:
    """Its login is done: the wait shown is none, also with the budget spent."""
    await account.set_up("EE")
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H] * (const.LOGIN_BUDGET - 1)}
    eufy = account.client(["CH"])
    account.mega.code_once["houses"] = 10000
    await eufy.async_login()
    assert account.mega.code_once == {}
    assert "refused" not in account.cloud
    status = eufy.cloud.cloud_status().countries_waiting["CH"]
    assert (status.refusal, status.next_login_in) == (None, 0.0)
    run = await account.start("CH")
    assert (run.listed, run.waiting, account.mega.abs) == ({"CH"}, {}, ["CH"])


async def test_a_store_that_cannot_be_written_is_told_and_refuses_no_country(
    account: Account, monkeypatch: pytest.MonkeyPatch
) -> None:
    await account.set_up("EE")
    account.cloud["extra_countries"] = {"CH": "eu"}
    eufy = account.client(["CH"])
    await eufy.cache.async_load()

    async def full(_data: Any) -> None:
        raise StorageError("disk full")

    monkeypatch.setattr(account.store, "async_save", full)
    with pytest.raises(StorageError):
        await eufy.async_login()
    assert "refused" not in eufy.cache.section("cloud")


@pytest.mark.parametrize("reason", ["no such reason", 7, None])
async def test_a_refusal_record_with_an_unknown_reason_is_asked_again(
    account: Account, reason: object
) -> None:
    await account.set_up("EE")
    account.cloud["refused"] = {"eu:CH": {"code": 0, "at": 0, "countries": [], "reason": reason}}
    run = await account.start("CH")
    assert (run.listed, run.waiting, account.mega.abs) == ({"CH"}, {}, ["CH"])


# ── a country in use as an extra one becomes the login country ────────────────


@pytest.mark.parametrize("answer", REFUSED_AS)
@pytest.mark.parametrize("new", [["CH"], ["CH", "EE"], ["DE", "CH"]], ids="+".join)
async def test_an_extra_country_with_a_lapsed_session_waits_like_a_new_one(
    account: Account, new: list[str], answer: str
) -> None:
    """Its stored list does not put it in use, and no call logs in to it again."""
    await account.set_up("EE", "CH")
    account.cloud["sessions"]["eu:CH"]["expires_at"] = time.time() - 1
    account.mega.answer["CH"] = answer
    for start in range(3):
        run = await account.start(*new, rescan=start == 0)
        assert run.error is None
        assert (run.scopes, run.listed) == (["eu", "eu:CH"], {"EE", "CH"})
        assert run.waiting["CH"].refusal is REFUSED_AS[answer]
        assert run.eufy.device_list_source == ("fetched" if start == 0 else "cache")
        if start == 0:
            scopes = run.eufy.device_list_scopes
            assert scopes is not None
            assert (scopes.answered, "eu:CH" in scopes.refused) == (("eu",), True)
        for _ in range(2):  # a call for one of its stations
            with pytest.raises(EufySecurityError):
                await run.eufy.cloud.async_list_houses("eu:CH")
        assert run.waiting["CH"].refusal is REFUSED_AS[answer]
    assert account.mega.abs.count("CH") == 1
    assert not account.mega.code_requests
    account.mega.answer.clear()
    account.forget_logins()
    run = await account.start(*new)
    await run.eufy.async_login(force=True, scope="eu:CH")
    run = await account.start(*new)
    assert (run.listed, run.waiting) == ({*new}, {})


# ── a removed country whose session ended ─────────────────────────────────────


def _end(account: Account, code: str, how: str) -> None:
    """End the stored session of ``code``: past its expiry, or by eufy unknown to the store."""
    scope = next(s for s, ab in account.sessions.items() if ab == code)
    session = account.cloud["sessions"][scope]
    if how == "lapsed":
        session["expires_at"] = time.time() - 1
        return
    tokens = account.mega._install_token
    for key in [k for k, token in tokens.items() if token == session["auth_token"]]:
        del tokens[key]


_REMOVED = {
    "extra": (["EE", "US"], ["EE", "CH"]),
    "extra on the new one's cluster": (["EE", "DE"], ["EE", "CH"]),
    "main": (["EE"], ["CH"]),
    "main on the other cluster": (["EE"], ["US"]),
    "main, extra kept": (["EE", "US"], ["CH", "US"]),
    "one per cluster": (["EE", "US", "DE"], ["EE", "CH"]),
    "two on one cluster": (["US", "EE", "DE"], ["US", "CH"]),
    "all": (["EE", "US"], ["CH"]),
}


@pytest.mark.parametrize("ended", ["lapsed", "ended"])
@pytest.mark.parametrize("answer", ["", *REFUSED_AS])
@pytest.mark.parametrize("change", _REMOVED)
async def test_a_removed_country_gets_no_login_and_stops_no_change(
    account: Account, change: str, answer: str, ended: str
) -> None:
    """Whatever eufy would answer it: the new country is tried and takes its place."""
    old, new = _REMOVED[change]
    await account.set_up(*old)
    gone = [code for code in old if code not in new]
    for code in gone:
        _end(account, code, ended)
    account.mega.answer = dict.fromkeys(gone, answer)
    for _ in range(2):
        run = await account.start(*new)
        assert (run.error, run.listed, run.waiting) == (None, {*new}, {})
        assert not run.eufy.session_replaced
    assert account.mega.abs == [code for code in new if code not in old]
    assert not account.mega.code_requests


@pytest.mark.parametrize("ended", ["lapsed", "ended"])
@pytest.mark.parametrize("answer", ["", *REFUSED_AS])
@pytest.mark.parametrize("change", _REMOVED)
async def test_a_removed_country_stays_listed_without_a_login_while_a_new_one_is_refused(
    account: Account, change: str, answer: str, ended: str
) -> None:
    old, new = _REMOVED[change]
    await account.set_up(*old)
    gone = [code for code in old if code not in new]
    (fresh,) = [code for code in new if code not in old]
    for code in gone:
        _end(account, code, ended)
    account.mega.answer = {**dict.fromkeys(gone, answer), fresh: "login"}
    for rescan in (False, True):
        run = await account.start(*new, rescan=rescan)
        assert (run.error, run.listed) == (None, {*old})
        assert run.waiting[fresh].refusal is CountryRefusal.LOGIN
        await run.eufy.async_refresh_cloud_state()
        await run.eufy.cloud.async_register_push_token("token")
        assert await run.eufy.cloud.async_refused_sessions() == []
        for region in {str(d.region) for d in run.eufy.listed_devices.values()}:
            if account.cloud["sessions"][region]["ab"] in gone:  # a call for one of its devices
                with pytest.raises(NoCachedSessionError):
                    await run.eufy.cloud.async_list_house_devices(region)
        assert (run.listed, run.eufy.session_replaced) == ({*old}, False)
    assert account.mega.abs == [fresh]
    assert not account.mega.code_requests


async def test_a_removed_country_s_usable_session_goes_on_serving(account: Account) -> None:
    await account.set_up("EE", "US")
    account.mega.answer = {"CH": "login", "US": "code"}
    added = {**station("US"), "device_sn": SHARED}
    account.mega.country_devices["US"].append(added)
    run = await account.start("EE", "CH", rescan=True)
    assert (run.error, run.listed) == (None, {"EE", "US"})
    assert SHARED in run.eufy.listed_devices
    assert await run.eufy.cloud.async_list_houses("us:US") == []
    await run.eufy.cloud.async_register_push_token("token")
    pushed = [region for name, region in account.mega.region_calls if name == "push"]
    assert pushed == ["eu", "us"]
    assert run.eufy.device_list_scopes == DeviceListScopes(
        answered=("eu", "us:US"), refused=("eu:CH",)
    )


@pytest.mark.parametrize("ended", ["lapsed", "ended"])
async def test_a_list_names_the_removed_country_it_did_not_ask(
    account: Account, ended: str
) -> None:
    await account.set_up("EE", "US")
    _end(account, "US", ended)
    account.mega.answer["CH"] = "login"
    run = await account.start("EE", "CH", rescan=True)
    scopes = run.eufy.device_list_scopes
    assert scopes is not None
    left = (scopes.failed, scopes.not_asked)
    assert left == (((), ("us:US",)) if ended == "lapsed" else (("us:US",), ()))
    assert (scopes.answered, scopes.refused, scopes.suspended) == (("eu",), ("eu:CH",), ())
    if ended == "lapsed":
        invites = await run.eufy.async_read_pending_invites()
        assert (invites.not_asked, invites.suspended) == (("us:US",), ())
    status = run.eufy.cloud.cloud_status()
    assert (status.login_need, status.regions["us:US"].in_use) == ("none", False)


async def test_a_removed_country_s_failing_list_is_none_of_the_account(account: Account) -> None:
    """An answer that is no refusal of its session either; the cached list serves."""
    await account.set_up("EE")
    account.mega.answer["CH"] = "login"
    await account.start("CH")
    account.mega.code_once["devices"] = 10000
    run = await account.start("CH", rescan=True)
    assert (run.error, run.listed) == (None, {"EE"})
    assert run.eufy.device_list_source == "fallback"
    account.mega.offline = True
    run = await account.start("CH", rescan=True)
    assert (run.error, run.listed) == (None, {"EE"})
    assert run.eufy.device_list_source == "fallback"
    with pytest.raises(CommunicationError):
        await run.eufy.async_probe_cloud_session()
    account.mega.offline = False
    account.mega.error_bodies["devices"] = [(429, {})]
    with pytest.raises(RateLimitedError):  # a throttle is the account's
        await run.eufy.async_probe_cloud_session()


async def test_a_removed_country_s_untried_session_wants_no_login(account: Account) -> None:
    await account.set_up("EE", "US")
    for scope in ("eu", "us:US"):
        account.cloud["sessions"][scope]["untried_until"] = time.time() + H
    account.mega.answer = {"CH": "login", "US": "session", "EE": "session"}
    run = await account.start("EE", "CH")
    refused = await run.eufy.cloud.async_refused_sessions()
    assert [err.scope for err in refused] == ["eu"]


async def test_a_removed_country_s_session_not_accepted_yet_is_asked(account: Account) -> None:
    await account.set_up("EE", "US")
    account.cloud["sessions"]["us:US"]["untried_until"] = time.time() + H
    account.mega.answer["CH"] = "login"
    run = await account.start("EE", "CH", rescan=True)
    assert run.eufy.device_list_scopes == DeviceListScopes(
        answered=("eu", "us:US"), refused=("eu:CH",)
    )


@pytest.mark.parametrize("new", [["EE", "CH"], ["CH", "EE"]], ids="+".join)
async def test_a_removed_country_takes_no_login_of_the_budget(
    account: Account, new: list[str]
) -> None:
    await account.set_up("EE", "DE")
    _end(account, "DE", "lapsed")
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H] * (const.LOGIN_BUDGET - 1)}
    run = await account.start(*new)
    assert (run.error, run.listed, account.mega.abs) == (None, {*new}, ["CH"])


async def test_a_spent_budget_stops_no_start_with_a_removed_login_country(
    account: Account,
) -> None:
    await account.set_up("EE")
    _end(account, "EE", "lapsed")
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H] * const.LOGIN_BUDGET}
    run = await account.start("CH")
    assert (run.error, run.listed, account.mega.abs) == (None, {"EE"}, [])
    assert run.waiting["CH"].refusal is None
    assert run.eufy.device_list_source == "cache"


async def test_a_removed_country_s_spent_budget_stops_no_change_to_the_other_cluster(
    account: Account,
) -> None:
    """Which cluster serves the new country is asked first."""
    await account.set_up("EE")
    _end(account, "EE", "lapsed")
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H] * const.LOGIN_BUDGET}
    run = await account.start("US")
    assert (run.error, run.listed, account.mega.abs) == (None, {"US"}, ["US"])


async def test_a_spent_budget_asks_for_no_cluster_without_a_change(account: Account) -> None:
    await account.set_up("EE", "AQ")
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H] * const.LOGIN_BUDGET}
    await account.start("EE", "AQ")
    assert "estimate_domain" not in [name for name, _ in account.mega.calls]


async def test_a_removed_country_s_session_is_not_made_anew(account: Account) -> None:
    """One made with another country logs in again once: not for a removed one."""
    await account.set_up("EE", "US")
    account.cloud["sessions"]["us:US"] |= {"ab": "us", "ab_wanted": "us"}
    account.mega.answer["CH"] = "login"
    run = await account.start("EE", "CH")
    assert (run.error, run.listed, account.mega.abs) == (None, {"EE", "US"}, ["CH"])
    await account.start("EE", "US")
    assert account.mega.abs == ["CH", "US"]


async def test_a_login_to_a_removed_country_is_the_user_s_to_ask_for(account: Account) -> None:
    await account.set_up("EE", "US")
    _end(account, "US", "lapsed")
    account.mega.answer = {"CH": "login", "US": "code"}
    run = await account.start("EE", "CH")
    await run.eufy.async_login(force=True)  # the login country, and no other one
    assert account.mega.abs == ["CH", "EE"]
    with pytest.raises(LoginChallengeError):
        await run.eufy.async_login(scope="us:US")
    await run.eufy.async_login(verify_code=CODE, scope="us:US")
    assert account.mega.abs == ["CH", "EE", "US", "US"]
    assert (await account.start("EE", "CH", rescan=True)).listed == {"EE", "US"}


@pytest.mark.parametrize("how", ["usable", "lapsed", "ended"])
@pytest.mark.parametrize("new", [["CH"], ["US"], ["CH", "EE"]], ids="+".join)
async def test_a_password_refused_for_a_new_country_is_reported_and_kept(
    account: Account, new: list[str], how: str
) -> None:
    """It can be right: the account starts, and only the user's sign-in sends one again."""
    await account.set_up("EE")
    if how != "usable":
        _end(account, "EE", how)
    account.mega.answer[new[0]] = "password"
    scope = f"{HOMES[new[0]]}:{new[0]}"
    for start in range(4):
        account.mega.calls.clear()
        run = await account.start(*new, rescan=start > 1)
        assert (run.error, run.listed) == (None, {"EE"})
        assert run.waiting[new[0]] == CountryStatus(
            scope=scope, refusal=CountryRefusal.PASSWORD, next_login_in=None
        )
        assert account.mega.abs.count(new[0]) == (start == 0)
        assert account.doc["password"] == SYNTHETIC.password
    with pytest.raises(AuthenticationError):
        await run.eufy.async_reauthenticate("still wrong", scope=scope)
    run = await account.start(*new)
    assert (run.error, run.listed) == (None, {"EE"})
    assert run.waiting[new[0]].refusal is CountryRefusal.PASSWORD
    assert account.doc["password"] == SYNTHETIC.password
    account.mega.answer.clear()
    run.eufy.cache.section("throttle").pop("logins", None)
    await run.eufy.async_reauthenticate("the new one", scope=scope)
    run = await account.start(*new)
    assert (run.error, run.listed, run.waiting) == (None, {*new}, {})
    assert account.doc["password"] == "the new one"


async def test_another_password_that_works_ends_the_refusal_of_the_old_one(
    account: Account,
) -> None:
    await account.set_up("EE")
    account.mega.answer = {"CH": "password", "DE": "body"}
    run = await account.start("EE", "CH", "DE")
    await run.eufy.async_reauthenticate(SYNTHETIC.password, scope="eu")
    assert (await account.start("EE", "CH", "DE")).waiting["CH"].refusal is CountryRefusal.PASSWORD
    account.mega.answer.clear()
    account.forget_logins()
    await account.client(["EE", "CH", "DE"]).async_reauthenticate("the new one", scope="eu")
    run = await account.start("EE", "CH", "DE")
    assert (run.listed, account.mega.abs) == ({"EE", "CH"}, ["EE", "CH"])
    assert run.waiting["DE"].refusal is CountryRefusal.LOGIN


async def test_a_wrong_password_given_for_a_question_leaves_the_question(
    account: Account,
) -> None:
    """The stored password was not refused."""
    await account.set_up("EE")
    account.mega.answer["CH"] = "code"
    run = await account.start("CH")
    account.mega.answer["CH"] = "password"
    with pytest.raises(AuthenticationError):
        await run.eufy.async_reauthenticate("wrong", scope="eu:CH")
    assert run.waiting["CH"].refusal is CountryRefusal.VERIFY_CODE


@pytest.mark.parametrize("known", [True, False], ids=["cluster known", "cluster not known"])
async def test_a_missing_password_is_told_with_a_removed_login_country_without_a_session(
    account: Account, *, known: bool
) -> None:
    """As for any account; a stored session of the new country needs none."""
    await account.set_up("EE")
    _end(account, "EE", "lapsed")
    account.doc["password"] = None
    if known:
        account.cloud["extra_countries"] = {"CH": "eu"}
    for force in (False, True):
        eufy = account.client(["CH"])
        with pytest.raises(AuthenticationError):
            await eufy.async_login(force=force)
        assert eufy.cloud.cloud_status().countries_waiting["CH"].refusal is None
    assert account.mega.abs == []
    await account.client(["CH"]).async_reauthenticate(SYNTHETIC.password)
    run = await account.start("CH")
    assert (run.error, run.listed, account.mega.abs) == (None, {"CH"}, ["CH"])


async def test_a_stored_session_of_the_new_country_needs_no_password(account: Account) -> None:
    await account.set_up("EE", "CH")
    await account.start("EE")
    _end(account, "EE", "lapsed")
    account.doc["password"] = None
    run = await account.start("CH")
    assert (run.error, run.listed, account.mega.abs) == (None, {"CH"}, [])


@pytest.mark.parametrize("answer", ["login", "body", "password", "session"])
@pytest.mark.parametrize("new", ["CH", "US"])
async def test_a_password_only_the_new_country_refuses_can_still_be_given(
    account: Account, new: str, answer: str
) -> None:
    """The first reauth goes to the new country, the next one to the one in use."""
    await account.set_up("EE")
    _end(account, "EE", "lapsed")
    account.doc["password"] = None
    account.mega.answer[new] = answer
    with pytest.raises(EufySecurityError):
        await account.client([new]).async_reauthenticate(SYNTHETIC.password)
    if answer != "session":  # its login passed: the password is stored
        with pytest.raises(AuthenticationError):
            await account.client([new]).async_login()
        await account.client([new]).async_reauthenticate(SYNTHETIC.password)
        assert account.mega.abs == [new, "EE"]
    account.forget_logins()
    for _ in range(2):
        run = await account.start(new)
        assert (run.error, run.listed) == (None, {"EE"})
        assert run.waiting[new].refusal is REFUSED_AS[answer]
    assert account.doc["password"] == SYNTHETIC.password
    assert account.mega.abs == []


async def test_a_waiting_country_gets_no_password_it_refused_by_itself(account: Account) -> None:
    """Two refused ones, one of them right for the country in use; then a third one."""
    await account.set_up("EE")
    _end(account, "EE", "lapsed")
    account.doc["password"] = None
    account.mega.answer = {"CH": "password", "EE": "password"}
    for password in (SYNTHETIC.password, "typo"):
        with pytest.raises(AuthenticationError):
            await account.client(["CH"]).async_reauthenticate(password, scope="eu:CH")
    account.mega.answer["EE"] = ""
    account.forget_logins()
    await account.client(["CH"]).async_reauthenticate(SYNTHETIC.password)
    assert account.mega.abs == ["EE"]
    assert (await account.start("CH")).waiting["CH"].refusal is CountryRefusal.PASSWORD
    assert account.mega.abs == ["EE"]

    account.mega.answer["CH"] = "password"
    with pytest.raises(AuthenticationError):
        await account.client(["CH"]).async_reauthenticate("second typo", scope="eu:CH")
    account.forget_logins()
    await account.client(["CH"]).async_reauthenticate("second typo", scope="eu")
    assert (await account.start("CH")).waiting["CH"].refusal is CountryRefusal.PASSWORD
    assert account.mega.abs == ["EE"]

    account.mega.answer["CH"] = ""
    account.forget_logins()
    await account.client(["CH"]).async_reauthenticate("third", scope="eu")
    assert (await account.start("CH")).listed == {"CH"}
    assert account.mega.abs == ["EE", "CH"]


@pytest.mark.parametrize("after", [["CH", "DE"], ["CH", "EE"], ["EE", "CH"]], ids="+".join)
async def test_a_refused_password_is_not_sent_again_for_another_list_of_countries(
    account: Account, after: list[str]
) -> None:
    await account.set_up("EE")
    account.mega.answer["CH"] = "password"
    assert (await account.start("CH")).waiting["CH"].refusal is CountryRefusal.PASSWORD
    account.forget_logins()
    for countries in (after, ["EE"], ["CH"], after):
        run = await account.start(*countries)
        assert "CH" not in account.mega.abs
        assert "CH" not in countries or run.waiting["CH"].refusal is CountryRefusal.PASSWORD


async def test_a_try_sends_a_refused_password_again(account: Account) -> None:
    """It is asked for; what the country refused before stays known after it."""
    await account.set_up("EE")
    account.mega.answer["CH"] = "password"
    await account.start("CH")
    with pytest.raises(CountryRefusedError):
        await account.client(["EE"]).async_try_countries(["CH"])
    assert account.mega.abs == ["CH", "CH"]
    account.forget_logins()
    assert (await account.start("CH", "EE")).waiting["CH"].refusal is CountryRefusal.PASSWORD
    assert account.mega.abs == []


async def test_a_refused_password_is_not_sent_again_in_place_of_a_lapsed_session(
    account: Account,
) -> None:
    """The changed country goes first then, as a first login does; nobody asked for it."""
    await account.set_up("EE")
    account.mega.answer["CH"] = "password"
    await account.start("CH")
    _end(account, "EE", "lapsed")
    account.forget_logins()
    run = await account.start("CH", "EE")
    assert (run.error, account.mega.abs) == (None, ["EE"])


async def test_a_refused_password_is_not_sent_to_the_country_back_as_an_extra_one(
    account: Account,
) -> None:
    """It waited to become the login country; as an extra one it is in use, its session over."""
    await account.set_up("EE", "CH")
    _end(account, "CH", "lapsed")
    account.mega.answer["CH"] = "password"
    await account.start("CH", "EE")
    account.forget_logins()
    run = await account.start("EE", "CH")
    assert isinstance(run.error, AuthenticationError)
    assert account.mega.abs == []
    assert account.doc["password"] == SYNTHETIC.password


async def test_a_typed_password_is_not_sent_where_it_was_refused_before(account: Account) -> None:
    """From a client that prompts for it, for the login of the country in use."""
    await account.set_up("EE")
    account.mega.answer["CH"] = "password"
    await account.start("CH")
    _end(account, "EE", "lapsed")
    account.doc["password"] = None
    account.forget_logins()

    async def typed() -> str:
        return SYNTHETIC.password

    eufy = EufySecurity(
        account.http, SYNTHETIC.email, typed, store=account.store, country=["CH", "EE"]
    )
    await eufy.async_login()
    assert account.mega.abs == ["EE"]


@pytest.mark.parametrize("countries", [["CH"], ["EE", "CH"]], ids="+".join)
async def test_a_login_with_a_scope_sends_a_refused_password_again(
    account: Account, countries: list[str]
) -> None:
    await account.set_up("EE", "CH")
    _end(account, "CH", "lapsed")
    account.mega.answer["CH"] = "password"
    await account.start("CH", "EE")
    account.forget_logins()
    with pytest.raises(AuthenticationError):
        await account.client(countries).async_login(scope="eu:CH")
    assert account.mega.abs == ["CH"]


async def test_another_password_given_is_sent_to_a_waiting_country(account: Account) -> None:
    """Also while the refused one is cached, and the refused one when a person asks for it."""
    await account.set_up("EE")
    account.mega.answer["CH"] = "password"
    await account.start("CH")
    account.forget_logins()
    for number, (password, by_user) in enumerate(
        [(SYNTHETIC.password, False), (SYNTHETIC.password, True), ("another", False)]
    ):
        account.cloud.pop("refused", None)
        eufy = account.client(["CH"], password)
        eufy.cloud.by_user = by_user
        await eufy.async_login()
        assert account.mega.abs == ["CH"] * number


async def test_a_password_the_country_takes_after_all_is_no_longer_refused(
    account: Account,
) -> None:
    await account.set_up("EE")
    account.mega.answer["CH"] = "password"
    await account.start("CH")
    account.mega.answer.clear()
    await account.client(["CH"]).async_reauthenticate(SYNTHETIC.password, scope="eu:CH")
    await account.start("EE")
    del account.cloud["sessions"]["eu:CH"]
    account.forget_logins()
    assert (await account.start("CH")).listed == {"CH"}
    assert account.mega.abs == ["CH"]


async def test_a_refusal_about_the_account_is_asked_again_for_another_list(
    account: Account,
) -> None:
    """Eufy did not say that the password is wrong."""
    await account.set_up("EE")
    account.mega.error_bodies["login"] = [(200, {"code": int(const.CloudCode.ACCOUNT_INACTIVATED)})]
    assert (await account.start("CH")).waiting["CH"].refusal is CountryRefusal.PASSWORD
    account.forget_logins()
    await account.start("CH", "EE")
    assert account.mega.abs == ["CH"]


async def test_a_login_refused_for_another_reason_is_sent_again_for_another_list(
    account: Account,
) -> None:
    await account.set_up("EE")
    account.mega.answer["CH"] = "body"
    await account.start("CH")
    account.forget_logins()
    await account.start("CH")
    assert account.mega.abs == []
    await account.start("CH", "EE")
    assert account.mega.abs == ["CH"]


async def test_a_refused_password_stays_known_when_the_turn_passes_back(account: Account) -> None:
    """A typo the country in use refuses, between two logins with the same password."""
    await account.set_up("EE")
    _end(account, "EE", "lapsed")
    account.doc["password"] = None
    account.mega.answer = {"CH": "password", "EE": "password"}
    for password, scope in ((SYNTHETIC.password, "eu:CH"), ("typo", "eu")):
        with pytest.raises(AuthenticationError):
            await account.client(["CH"]).async_reauthenticate(password, scope=scope)
    account.mega.answer["EE"] = ""
    account.forget_logins()
    await account.client(["CH"]).async_reauthenticate(SYNTHETIC.password, scope="eu")
    assert (await account.start("CH")).waiting["CH"].refusal is CountryRefusal.PASSWORD
    assert account.mega.abs == ["EE"]


@pytest.mark.parametrize("answer", ["captcha", "login", "body"])
async def test_a_refused_password_stays_known_after_another_refusal(
    account: Account, answer: str
) -> None:
    """The login with another password is stopped for another reason, which ends later."""
    await account.set_up("EE")
    account.mega.answer["CH"] = "password"
    await account.start("CH")
    account.mega.answer["CH"] = answer
    with pytest.raises(EufySecurityError):
        await account.client(["CH"]).async_reauthenticate("another", scope="eu:CH")
    assert (await account.start("CH")).waiting["CH"].refusal is REFUSED_AS[answer]
    account.forget_logins()
    account.cloud["refused"]["eu:CH"].pop("until", None)
    await account.start("CH", rescan=True)
    run = await account.start("CH", "EE")
    assert run.waiting["CH"].refusal is CountryRefusal.PASSWORD
    assert account.mega.abs == []


@pytest.mark.parametrize("answer", ["login", "password"])
async def test_a_typed_password_goes_to_both_countries_in_turn(
    account: Account, answer: str
) -> None:
    """After a wrong one, a refusal of the removed country leads back to the new one."""
    await account.set_up("EE")
    _end(account, "EE", "lapsed")
    account.doc["password"] = None
    account.mega.answer = {"CH": "password", "EE": answer}
    for password in ("wrong", SYNTHETIC.password):
        with pytest.raises(EufySecurityError):
            await account.client(["CH"]).async_reauthenticate(password)
        account.mega.answer["CH"] = ""
    account.doc["throttle"].pop("logins")
    await account.client(["CH"]).async_reauthenticate(SYNTHETIC.password)
    assert account.mega.abs == ["CH", "EE", "CH"]
    assert (await account.start("CH")).listed == {"CH"}


@pytest.mark.parametrize("answer", ["code", "offline"])
async def test_only_a_refusal_passes_the_turn(account: Account, answer: str) -> None:
    """After a question, or no answer, the next password goes to the same country."""
    await account.set_up("EE")
    _end(account, "EE", "lapsed")
    account.doc["password"] = None
    account.mega.answer = {"CH": "login", "EE": answer}
    with pytest.raises(LoginRefusedError):
        await account.client(["CH"]).async_reauthenticate(SYNTHETIC.password)
    account.mega.offline = answer == "offline"
    with pytest.raises((LoginChallengeError, CommunicationError)):
        await account.client(["CH"]).async_reauthenticate(SYNTHETIC.password)
    assert "eu:CH" in account.cloud["refused"]


async def test_with_a_stored_password_a_refusal_whose_wait_is_over_changes_nothing(
    account: Account,
) -> None:
    await account.set_up("EE")
    _end(account, "EE", "lapsed")
    account.mega.answer["CH"] = "login"
    await account.start("CH")
    account.mega.answer.clear()
    account.cloud["refused"]["eu:CH"]["until"] = time.time() - 1
    account.forget_logins()
    await account.client(["CH"]).async_reauthenticate(SYNTHETIC.password)
    assert account.mega.abs == ["CH"]


async def test_an_added_country_is_looked_up_with_a_password_only_the_user_can_give(
    account: Account,
) -> None:
    """Its scope is known after the login then, so that a password can be sent to it."""
    await account.set_up("EE")
    account.doc["password"] = None

    async def ask() -> str:
        pytest.fail("nobody is asked for a password")

    eufy = EufySecurity(
        account.http, SYNTHETIC.email, ask, store=account.store, country=["EE", "CH"]
    )
    await eufy.async_login()
    assert eufy.cloud.cloud_status().countries_waiting["CH"].scope == "eu:CH"
    assert account.mega.abs == []


async def test_a_refusal_whose_wait_is_over_still_passes_the_turn(account: Account) -> None:
    await account.set_up("EE")
    _end(account, "EE", "lapsed")
    account.doc["password"] = None
    account.mega.answer["CH"] = "login"
    with pytest.raises(LoginRefusedError):
        await account.client(["CH"]).async_reauthenticate(SYNTHETIC.password)
    account.cloud["refused"]["eu:CH"]["until"] = time.time() - 1
    account.doc["throttle"].pop("logins")
    await account.client(["CH"]).async_reauthenticate(SYNTHETIC.password)
    assert account.mega.abs == ["CH", "EE"]
    assert (await account.start("CH")).error is None


@pytest.mark.parametrize("how", ["usable", "lapsed", "ended"])
async def test_the_account_id_of_a_removed_country_is_known_from_the_login_on(
    account: Account, how: str
) -> None:
    """A lock command and a WebRTC station need it before any cloud call."""
    await account.set_up("EE")
    account.mega.answer["CH"] = "login"
    await (await account.start("CH")).eufy.async_close()
    if how != "usable":
        _end(account, "EE", how)
        await (await account.start("CH", rescan=True)).eufy.async_close()
    eufy = account.client(["CH"])
    await eufy.async_login()
    assert eufy.cloud.user_id == account.cloud["sessions"]["eu"]["user_id"]


async def test_a_write_from_the_cloud_copy_of_a_removed_country_s_station_needs_its_session(
    account: Account,
) -> None:
    await account.set_up("EE", "US")
    _end(account, "US", "lapsed")
    account.mega.answer["CH"] = "login"
    run = await account.start("EE", "CH")
    account.mega.calls.clear()
    with pytest.raises(NoCachedSessionError):
        await run.eufy._read_station_record(SERIALS["US"])
    assert account.mega.calls == []


async def test_an_ended_session_of_a_removed_country_is_asked_once(account: Account) -> None:
    await account.set_up("EE")
    _end(account, "EE", "ended")
    account.mega.answer["CH"] = "login"
    await account.start("CH", rescan=True)
    account.mega.calls.clear()
    run = await account.start("CH", rescan=True)
    assert "devices" not in [name for name, _ in account.mega.calls]
    assert run.eufy.device_list_source == "unsent"
    assert run.eufy.cloud.cloud_status().regions["eu"].session_state == "ended"


async def test_a_removed_country_s_session_another_client_took_over_is_told(
    account: Account,
) -> None:
    await account.set_up("EE")
    account.mega.answer = {"EE": "taken over", "CH": "login"}
    for _ in range(2):
        account.mega.calls.clear()
        run = await account.start("CH", rescan=True)
        assert (run.error, run.listed, run.eufy.session_replaced) == (None, {"EE"}, False)
        assert run.eufy.cloud.cloud_status().regions["eu"].session_state == "replaced"
    assert "devices" not in [name for name, _ in account.mega.calls]


@pytest.mark.parametrize(
    ("answer", "told"), [("session", SessionRejectedError), ("taken over", SessionReplacedError)]
)
async def test_a_refused_new_session_of_a_removed_country_keeps_its_wait(
    account: Account, answer: str, told: type[EufySecurityError]
) -> None:
    """Chosen again, the country gets no other login before the wait ends."""
    await account.set_up("EE", "US")
    account.cloud["sessions"]["us:US"]["untried_until"] = time.time() + H
    account.mega.answer = {"US": answer, "CH": "login"}
    run = await account.start("EE", "CH", rescan=True)
    with pytest.raises(NoCachedSessionError):
        await run.eufy.cloud.async_list_house_devices("us:US")
    eufy = account.client(["EE", "US"])
    await eufy.async_login()
    with pytest.raises(told):
        await eufy.async_discover(rescan_regions=True)
    assert account.mega.abs == ["CH"]


async def test_a_country_chosen_again_logs_in_again(account: Account) -> None:
    await account.set_up("EE", "US")
    _end(account, "US", "lapsed")
    account.mega.answer["CH"] = "login"
    await account.start("EE", "CH")
    run = await account.start("EE", "US", rescan=True)
    assert (run.error, run.listed, account.mega.abs) == (None, {"EE", "US"}, ["CH", "US"])


@pytest.mark.parametrize("ended", ["lapsed", "ended"])
async def test_a_shared_device_stays_when_the_removed_country_s_session_ended(
    account: Account, ended: str
) -> None:
    """It is cached under the removed country."""
    _share(account, "EE", "DE")
    await account.set_up("US", "EE", "DE")
    _end(account, "EE", ended)
    account.mega.answer = {"EE": "code", "CH": "login"}
    for _ in range(2):
        run = await account.start("US", "DE", "CH")
        assert (run.error, run.listed) == (None, {"US", "EE", "DE"})
        assert SHARED in run.eufy.listed_devices
    account.mega.answer["CH"] = ""
    account.cloud.pop("refused")
    run = await account.start("US", "DE", "CH")
    assert (run.listed, SHARED in run.eufy.listed_devices) == ({"US", "DE", "CH"}, True)
    assert account.mega.abs == ["CH", "CH"]


async def test_a_shared_device_stays_while_the_other_country_that_lists_it_is_not_asked(
    account: Account,
) -> None:
    """No country changed; it goes once that one answers without it."""
    _share(account, "EE", "DE")
    await account.set_up("EE", "DE")
    _end(account, "DE", "lapsed")
    account.mega.country_devices["EE"].clear()  # its own one goes with the shared one
    account.mega.answer["DE"] = "body"
    for _ in range(2):
        run = await account.start("EE", "DE", rescan=True)
        assert (run.listed, SHARED in run.eufy.listed_devices) == ({"EE", "DE"}, True)
        assert run.eufy.device_list_scopes is not None
        assert run.eufy.device_list_scopes.left_out == ("eu:DE",)
        account.forget_logins()
    account.mega.answer.clear()
    account.mega.country_devices["DE"].pop()
    run = await account.start("EE", "DE", rescan=True)
    assert (run.listed, SHARED in run.eufy.listed_devices) == ({"DE"}, False)


# ── one change after another ──────────────────────────────────────────────────


@pytest.mark.parametrize("answer", REFUSED_AS)
async def test_a_second_change_before_the_first_is_settled(account: Account, answer: str) -> None:
    await account.set_up("EE")
    account.mega.answer = {"CH": answer, "EE": "code"}
    await account.start("CH")
    run = await account.start("DE")
    assert (run.scopes, run.listed, run.waiting) == (["eu"], {"DE"}, {})
    assert account.mega.abs == ["CH", "DE"]
    assert "refused" not in account.cloud
    assert (await account.start("EE")).listed == {"EE"}
    assert account.mega.abs == ["CH", "DE"]


async def test_a_country_chosen_again_after_going_back_is_tried_again(account: Account) -> None:
    await account.set_up("EE")
    account.mega.answer["CH"] = "code"
    await account.start("CH")
    await account.start("EE")
    account.mega.answer.clear()
    assert (await account.start("CH")).listed == {"CH"}
    assert account.mega.abs == ["CH", "CH"]


async def test_two_new_countries_are_taken_together(account: Account) -> None:
    """The one eufy serves waits for the other and costs no second login."""
    await account.set_up("EE")
    account.mega.answer["DE"] = "body"
    run = await account.start("CH", "DE")
    assert (run.scopes, run.listed, [*run.waiting]) == (["eu"], {"EE"}, ["DE"])
    await run.eufy.async_discover(refresh=True)
    assert run.eufy.device_list_scopes == DeviceListScopes(
        answered=("eu",), not_asked=("eu:CH",), refused=("eu:DE",)
    )
    run = await account.start("CH")
    assert (run.scopes, run.listed) == (["eu"], {"CH"})
    assert account.mega.abs == ["CH", "DE"]


async def test_an_added_country_does_not_wait_for_another_one(account: Account) -> None:
    """With the login country unchanged; a country dropped at the same time stays with the
    refused one that may stand for it."""
    await account.set_up("EE", "US")
    account.mega.answer["DE"] = "body"
    run = await account.start("EE", "CH", "DE")
    assert (run.scopes, run.listed) == (["eu", "eu:CH", "us:US"], {"EE", "CH", "US"})
    assert [*run.waiting] == ["DE"]
    assert (await account.start("EE", "CH")).listed == {"EE", "CH"}
    assert account.mega.abs == ["CH", "DE"]


@pytest.mark.parametrize("ip", ["CH", "US", ""])
async def test_without_the_option_the_login_country_in_use_stays(account: Account, ip: str) -> None:
    """The IP country is a guess for an account without a device list: not asked for here."""
    await account.set_up("EE", "DE")
    account.mega.client_country = ip
    for _ in range(3):
        run = await account.start()
        assert (run.scopes, run.listed, run.waiting) == (["eu"], {"EE"}, {})
    sent = [name for name, _ in account.mega.calls]
    assert not {"login", "client_country", "estimate_domain"} & {*sent}
    assert (await account.start("EE", "DE")).listed == {"EE", "DE"}
    assert account.mega.abs == []


@pytest.mark.parametrize("new", [["AQ"], ["EE", "AQ"]], ids=" ".join)
async def test_a_country_without_a_cluster_is_reported(account: Account, new: list[str]) -> None:
    await account.set_up("EE")
    run = await account.start(*new)
    assert (run.scopes, run.listed, account.mega.abs) == (["eu"], {"EE"}, [])
    assert run.waiting == {
        "AQ": CountryStatus(scope=None, refusal=CountryRefusal.NO_CLUSTER, next_login_in=None)
    }


async def test_a_refused_extra_country_of_the_first_login_holds_back_no_removal(
    account: Account,
) -> None:
    """It was not in use before either, so the country removed beside it leaves at once."""
    account.mega.answer["CH"] = "body"
    await account.set_up("EE", "CH", "DE")
    run = await account.start("EE", "CH")
    assert (run.scopes, run.listed) == (["eu", "eu:CH"], {"EE"})
    assert run.waiting["CH"].refusal is CountryRefusal.LOGIN
    assert run.eufy.cloud.refused_regions() == ["eu:CH"]


# ── the session in use ────────────────────────────────────────────────────────


@pytest.mark.parametrize("extra", [[], ["EE"]], ids=["old one removed", "old one kept"])
@pytest.mark.parametrize("answer", ["code", "captcha"])
async def test_with_no_usable_session_a_changed_country_asks_only_when_the_old_one_stays(
    account: Account, answer: str, extra: list[str]
) -> None:
    """With the old login country removed every start goes on from the cached list, and nothing
    is e-mailed before the user asks."""
    await account.set_up("EE")
    _end(account, "EE", "lapsed")
    account.mega.answer = {"CH": answer, "EE": answer}
    for start in range(3):
        account.forget_logins()
        account.mega.captcha_bodies.clear()
        run = await account.start("CH", *extra)
        assert getattr(run.error, "region", None) == ("eu:CH" if extra else None)
        assert run.listed == {"EE"}
        assert run.waiting["CH"].refusal is REFUSED_AS[answer]
        if not extra:
            assert account.mega.abs == (["CH"] if start == 0 else [])
            assert not account.mega.code_requests
            assert not account.mega.captcha_bodies
    if answer == "captcha":
        return
    run.eufy.cache.section("throttle").pop("logins", None)
    account.mega.answer["EE"] = ""
    with pytest.raises(LoginChallengeError) as asked:
        await run.eufy.async_login(force=True)  # the sign-in the report offers
    assert asked.value.region == "eu:CH"
    await run.eufy.async_login(verify_code=CODE)
    await run.eufy.async_close()
    account.forget_logins()
    assert (await account.start("CH", *extra)).listed == {"CH", *extra}


async def test_with_no_usable_session_an_added_country_asks_nothing(account: Account) -> None:
    """Only the changed login country's question is raised."""
    await account.set_up("EE")
    _end(account, "EE", "lapsed")
    account.mega.answer = {"DE": "code", "CH": "login"}
    run = await account.start("CH", "EE", "DE")
    assert (run.error, run.listed) == (None, {"EE"})
    assert run.waiting["DE"].refusal is CountryRefusal.VERIFY_CODE
    assert not account.mega.code_requests


async def test_with_no_usable_session_a_refused_country_renews_the_one_in_use(
    account: Account,
) -> None:
    await account.set_up("EE")
    account.cloud["sessions"]["eu"]["expires_at"] = time.time() - 1
    account.mega.answer["CH"] = "login"
    run = await account.start("CH", "EE")
    assert (run.error, run.listed, account.mega.abs) == (None, {"EE"}, ["CH", "EE"])


async def test_an_added_country_takes_no_login_from_the_one_in_use(account: Account) -> None:
    """One login is left in the budget: it renews the session in use."""
    await account.set_up("EE")
    account.cloud["sessions"]["eu"]["expires_at"] = time.time() - 1
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H] * (const.LOGIN_BUDGET - 1)}
    run = await account.start("EE", "CH")
    assert (run.error, run.listed, account.mega.abs) == (None, {"EE"}, ["EE"])
    assert run.waiting["CH"].refusal is None


async def test_the_country_in_use_asks_its_code_before_an_added_one_is_tried(
    account: Account,
) -> None:
    """Two logins are left in the budget: the question and its answer take both."""
    await account.set_up("EE")
    account.cloud["sessions"]["eu"]["expires_at"] = time.time() - 1
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H]}
    account.mega.answer["EE"] = "code"
    eufy = account.client(["EE", "CH"])
    with pytest.raises(LoginChallengeError):
        await eufy.async_login()
    await eufy.async_login(verify_code=CODE)
    assert account.mega.abs == ["EE", "EE"]


async def test_a_rescan_keeps_the_way_of_a_country_refused_at_the_first_login(
    account: Account,
) -> None:
    """It is no change: the list asks it after the countries in use, as before."""
    account.mega.answer["CH"] = "body"
    await account.set_up("EE", "CH")
    run = await account.start("EE", "CH", rescan=True)
    assert (run.scopes, run.listed, account.mega.abs) == (["eu", "eu:CH"], {"EE"}, ["CH"])
    assert run.eufy.cloud.refused_regions() == ["eu:CH"]


async def test_a_stored_session_eufy_ended_is_renewed_once(account: Account) -> None:
    await account.set_up("EE", "CH")
    await account.start("EE")
    account.mega._install_token.clear()  # eufy ended every session
    account.mega._install_token[("eu", account.doc["openudid"])] = account.cloud["sessions"]["eu"][
        "auth_token"
    ]
    run = await account.start("CH")
    assert (run.listed, account.mega.abs) == ({"CH"}, ["CH"])


async def test_a_running_client_renews_a_session_under_its_new_name(account: Account) -> None:
    await account.set_up("EE")
    run = await account.start("CH")
    account.mega._install_token.clear()  # eufy ended it
    await run.eufy.async_discover(refresh=True)
    assert (run.listed, account.mega.abs) == ({"CH"}, ["CH", "CH"])
    assert account.sessions == {"eu": "CH", "eu:EE": "EE"}


async def test_a_session_taken_over_after_the_change_is_told_to_the_user(
    account: Account,
) -> None:
    await account.set_up("EE")
    eufy = account.client(["CH"])
    await eufy.async_login(force=True, scope="eu:CH")
    account.mega.answer["CH"] = "taken over"
    with pytest.raises(SessionReplacedError):
        await eufy.async_discover(refresh=True)
    assert eufy.session_replaced
    assert "eu" not in account.sessions


async def test_everything_kept_by_scope_follows_the_new_name(account: Account) -> None:
    await account.set_up("EE", "CH")
    cloud = account.cloud
    for key in ("mqtt", "challenges", "pending_logins"):
        cloud[key] = {"eu": {"of": "EE"}, "eu:CH": {"of": "CH"}, "us": {"of": "us"}}
    for scope, code in {"eu": "EE", "eu:CH": "CH"}.items():
        cloud["sessions"][scope] |= {"nick_name": code, "login_wait": 1.0}
    ids = {"EE": account.doc["openudid"], "CH": cloud["install_ids"]["eu:CH"]}
    before = copy.deepcopy(account.doc)
    await account.start("CH", "EE")
    names = {"eu": "eu:EE", "eu:CH": "eu"}
    after = account.doc
    for key in ("mqtt", "challenges", "pending_logins", "listed"):
        assert after["cloud"][key] == {
            names.get(scope, scope): entry for scope, entry in before["cloud"][key].items()
        }
    for old, new in names.items():
        session = before["cloud"]["sessions"][old]
        assert after["cloud"]["sessions"][new] == session | {"install_id": ids[session["ab"]]}
    assert {d["device_sn"]: d["cloud_region"] for d in after["devices"]} == {
        SERIALS["EE"]: "eu:EE",
        SERIALS["CH"]: "eu",
    }
    for key in ("openudid", "password", "throttle", "stations"):
        assert after.get(key) == before.get(key)
    assert after["cloud"]["install_ids"] == before["cloud"]["install_ids"]


async def test_nothing_of_a_name_s_earlier_scope_is_left_under_it(account: Account) -> None:
    await account.set_up("EE")
    account.cloud["mqtt"] = {"eu:EE": {"certificate": {"certificate_pem": "old"}, "devices": []}}
    assert (await account.start("CH")).listed == {"CH"}
    assert account.cloud["mqtt"] == {}


async def test_a_running_client_reads_each_list_under_its_new_name(account: Account) -> None:
    await account.set_up("EE", "CH")
    account.doc["throttle"]["logins"] = {"eu": [time.time() - H] * const.LOGIN_BUDGET}
    run = await account.start("CH", "DE", rescan=True)
    assert run.listed == {"EE", "CH"}
    run.eufy.cache.section("throttle").pop("logins")
    before = run.eufy.cloud.device_list_order
    await run.eufy.async_login()
    await run.eufy.async_discover()
    assert run.eufy.cloud.device_list_order > before
    assert (run.scopes, run.listed) == (["eu", "eu:DE"], {"CH", "DE"})
    assert {d.region for d in run.eufy.listed_devices.values()} == {"eu", "eu:DE"}
    ages = [region.listed_age for region in run.eufy.cloud.cloud_status().regions.values()]
    assert all(age is not None and age < 60 for age in ages)


async def test_a_running_client_answers_a_question_under_the_scope_s_new_name(
    account: Account,
) -> None:
    await account.set_up("EE")
    eufy = account.client(["CH", "EE"])
    account.mega.answer["EE"] = "code"
    account.mega.offline = True
    account.mega.error_bodies["estimate_domain"] = [(503, {})] * 9
    await eufy.async_login()
    account.mega.offline = False
    with pytest.raises(LoginChallengeError):
        await eufy.async_login(force=True, scope="eu")
    account.mega.error_bodies.clear()
    account.cloud["challenges"] = {}
    await eufy.async_login(scope="eu:CH")
    assert eufy.cloud.login_scopes() == ["eu", "eu:EE"]
    await eufy.async_login(verify_code=CODE)
    assert account.mega.abs == ["EE", "CH", "EE"]
    assert account.sessions == {"eu": "CH", "eu:EE": "EE"}


async def test_a_new_client_answers_a_question_under_the_scope_s_new_name(
    account: Account,
) -> None:
    await account.set_up("EE", "CH")
    account.mega.answer["EE"] = "code"
    with pytest.raises(LoginChallengeError):
        await account.client(["EE", "CH"]).async_login(force=True)
    run = await account.start("CH", "EE")
    await run.eufy.async_login(verify_code=CODE)
    assert account.mega.abs == ["EE", "EE"]
    assert account.sessions == {"eu": "CH", "eu:EE": "EE"}


async def test_a_login_after_the_change_keeps_the_install_id(account: Account) -> None:
    """Under the id of the other scope it would end that one's session."""
    await account.set_up("EE", "CH")
    run = await account.start("CH", "EE")
    for scope in ("eu", "eu:EE"):
        await run.eufy.async_login(force=True, scope=scope)
        await run.eufy.async_refresh_cloud_state()
    assert account.mega.abs == ["CH", "EE"]
    assert (await account.start("CH", "EE")).listed == {"CH", "EE"}
    assert account.mega.abs == ["CH", "EE"]


async def test_two_scopes_never_share_an_install_id_after_an_older_version_logged_in(
    account: Account,
) -> None:
    """It logs in to the region scope with ``openudid`` and keeps no ``install_id`` there."""
    await account.set_up("EE")
    await account.start("CH", "EE")
    account.cloud["sessions"]["eu"].pop("install_id")
    account.cloud["sessions"]["eu"]["expires_at"] = time.time() - 1
    account.forget_logins()
    for _ in range(3):
        run = await account.start("CH", "EE", rescan=True)
        assert (run.error, run.listed) == (None, {"CH", "EE"})
    assert sorted(account.mega.abs) == ["CH", "EE"]
    account.forget_logins()
    for new in (["DE", "EE"], ["EE", "CH"], ["CH", "EE"]):
        for _ in range(2):
            run = await account.start(*new, rescan=True)
            assert (run.error, run.listed) == (None, {*new})
    assert account.mega.abs == ["DE"]


async def test_a_region_override_keeps_its_cluster(account: Account) -> None:
    account.mega.country_regions["CH"] = "us"  # homed elsewhere than the pinned region
    kwargs: dict[str, Any] = {"store": account.store, "region": "eu"}
    first = EufySecurity(
        account.http, SYNTHETIC.email, SYNTHETIC.password, country=["EE", "DE"], **kwargs
    )
    await first.async_login()
    await first.async_discover()
    account.forget_logins()
    for countries, sent in ((["DE", "EE"], []), (["CH"], ["CH"]), (["DE"], ["CH"])):
        eufy = EufySecurity(account.http, SYNTHETIC.email, None, country=countries, **kwargs)
        await eufy.async_login()
        await eufy.async_discover()
        assert eufy.cloud.login_scopes()[0] == "eu"
        assert {*eufy.listed_devices} == {SERIALS[code] for code in countries}
        assert account.mega.abs == sent


# ── the store ─────────────────────────────────────────────────────────────────


class _EverySave(MemoryStore):
    """Keeps every document saved: what a crash after that save leaves."""

    def __init__(self) -> None:
        super().__init__()
        self.saved: list[dict[str, Any]] = []

    async def async_save(self, data: dict[str, Any]) -> None:
        await super().async_save(data)
        self.saved.append(copy.deepcopy(self.data or {}))


@pytest.mark.parametrize("change", [*_CHANGES, *_KNOWN])
async def test_a_crash_at_any_save_loses_no_session(account: Account, change: str) -> None:
    old, new = (_CHANGES | _KNOWN)[change]
    store = account.store = _EverySave()
    await account.set_up(*old)
    store.saved.clear()
    await account.start(*new)
    assert store.saved
    tokens = dict(account.mega._install_token)
    for document in store.saved:
        cloud = document["cloud"]
        main = cloud["country"]
        assert cloud["sessions"][main["home_region"]]["ab"] == main["code"]
        fresh = {s["ab"] for s in cloud["sessions"].values() if s.get("auth_token")}
        account.store = MemoryStore(copy.deepcopy(document))
        account.mega._install_token = dict(tokens)
        account.forget_logins()
        run = await account.start(*new)
        assert (run.error, run.scopes, run.listed) == (None, scopes_of(new), {*new})
        assert account.mega.abs == [code for code in new if code not in fresh]


async def test_a_running_client_that_saves_its_older_document_costs_one_login(
    account: Account,
) -> None:
    await account.set_up("EE")
    running = await account.start("EE")
    await account.start("CH")
    await running.eufy.cache.async_save()
    assert account.sessions == {"eu": "EE"}
    run = await account.start("CH")
    assert (run.listed, account.mega.abs) == ({"CH"}, ["CH", "CH"])


async def test_two_logins_at_once_try_a_country_once(account: Account) -> None:
    await account.set_up("EE")
    eufy = account.client(["CH"])
    account.mega.latency = 0.01
    await asyncio.gather(eufy.async_login(), eufy.async_login())
    assert (account.mega.abs, eufy.cloud.login_scopes()) == (["CH"], ["eu"])


@pytest.mark.parametrize("settled", [True, False], ids=["refused", "not tried"])
async def test_a_store_that_notes_the_new_country_before_its_login(
    account: Account, *, settled: bool
) -> None:
    """As earlier versions left it: the session in use is the old country's. A refusal they
    recorded is reported and not tried again until the user logs in to it."""
    await account.set_up("EE")
    account.cloud["country"]["code"] = "CH"
    account.cloud["sessions"]["eu"]["ab_wanted"] = "CH" if settled else "EE"
    stored = copy.deepcopy(account.doc)
    run = await account.start("CH")
    assert (run.listed, account.mega.abs) == (({"EE"}, []) if settled else ({"CH"}, ["CH"]))
    if settled:
        assert run.waiting["CH"] == CountryStatus(
            scope="eu:CH", refusal=CountryRefusal.LOGIN, next_login_in=None
        )
        await run.eufy.async_login(force=True, scope="eu:CH")
        assert (await account.start("CH")).listed == {"CH"}
        assert account.mega.abs == ["CH"]
    account.store = MemoryStore(stored)
    account.forget_logins()
    assert (await account.start("EE")).listed == {"EE"}
    assert account.mega.abs == []
    assert (await account.start("CH")).listed == {"CH"}  # chosen again: asked again
    assert account.mega.abs == ["CH"]


async def test_a_listing_left_by_a_removed_country_is_not_its_device_list(
    account: Account,
) -> None:
    """Earlier versions kept the count of a removed extra country's list, not its devices."""
    await account.set_up("EE", "CH")
    account.doc["devices"] = [d for d in account.doc["devices"] if d["cloud_region"] == "eu"]
    run = await account.start("CH")
    assert (run.listed, account.mega.abs) == ({"CH"}, [])


async def test_a_summary_for_diagnostics_names_the_waiting_country(account: Account) -> None:
    await account.set_up("EE")
    account.mega.answer["CH"] = "code"
    run = await account.start("CH")
    summary = await run.eufy.async_cache_summary()
    assert json.loads(json.dumps(summary["cloud_status"]["countries_waiting"])) == {
        "CH": {"scope": "eu:CH", "refusal": "verify_code", "next_login_in": None}
    }
