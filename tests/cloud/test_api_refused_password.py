"""A password eufy refused is sent again only when a person asks for it."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import threading
import time
from collections.abc import AsyncIterator
from typing import Any

import pytest

from eufy_home_security import EufySecurity, LoginNeed, storage
from eufy_home_security import client as client_module
from eufy_home_security.cli import commands
from eufy_home_security.cli.config import parse_args
from eufy_home_security.cloud import const
from eufy_home_security.cloud.api import PasswordSource
from eufy_home_security.exceptions import (
    AuthenticationError,
    CountryRefusedError,
    EufySecurityError,
    LoginChallengeError,
    LoginRefusedError,
    StorageError,
)
from eufy_home_security.storage import async_forget_account
from eufy_home_security.testing import SYNTHETIC

from .countries import CODE, Account, country_account

OLD, NEW = SYNTHETIC.password, "the-new-one"
REFUSED = "rejected the credentials"
UNSENT = "refused this password before"


@pytest.fixture
async def account(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Account]:
    """[EE] in use, its session past its end, and the password changed at eufy."""
    monkeypatch.setattr(storage, "HASH_ROUNDS", 1)
    async with country_account(monkeypatch) as account:
        await account.set_up("EE")
        account.mega.account_password = NEW
        _lapse(account)
        yield account


def _lapse(account: Account) -> None:
    for session in account.cloud["sessions"].values():
        session["expires_at"] = time.time() - 1


def _client(account: Account, password: PasswordSource | None, *countries: str) -> EufySecurity:
    return EufySecurity(
        account.http,
        SYNTHETIC.email,
        password,
        store=account.store,
        country=countries or ("EE",),
    )


def _callable(password: str) -> PasswordSource:
    async def ask() -> str:
        return password

    return ask


async def _refuse(account: Account, password: PasswordSource | None = OLD) -> EufySecurity:
    """A client whose login with ``password`` eufy refused; the login has left the budget."""
    eufy = _client(account, password)
    with pytest.raises(AuthenticationError, match=REFUSED):
        await eufy.async_login()
    eufy.cache.section("throttle").pop("logins")
    account.forget_logins()
    return eufy


async def _refuse_without_lookup(account: Account, *countries: str) -> None:
    """The password refused for ``countries`` while eufy names no cluster of a new one."""
    account.mega.error_bodies["estimate_domain"] = [(500, {})] * 9
    with pytest.raises(AuthenticationError, match=REFUSED):
        await _client(account, OLD, *countries).async_login(force=True)
    account.mega.error_bodies.clear()
    account.forget_logins()


@pytest.mark.parametrize("source", [OLD, _callable(OLD)], ids=["string", "callable"])
async def test_a_refused_password_is_not_sent_again_unattended(
    account: Account, source: PasswordSource
) -> None:
    """Not by the client it was given to, and not by the next one on the store."""
    first = await _refuse(account, source)
    for eufy in (first, _client(account, source)):
        for call in (eufy.async_login, eufy.cloud.async_fetch_devices, eufy.async_login):
            with pytest.raises(AuthenticationError, match=UNSENT):
                await call()
    assert account.mega.calls == []


@pytest.mark.parametrize("source", [OLD, _callable(OLD)], ids=["string", "callable"])
@pytest.mark.parametrize(
    "code", ["EMAIL_NOT_REGISTERED", "ACCOUNT_INACTIVATED", "EMAIL_UNACTIVATED"]
)
@pytest.mark.parametrize("request_name", ["validate_email", "login"])
async def test_a_refusal_of_the_account_marks_no_password(
    account: Account, source: PasswordSource, code: str, request_name: str
) -> None:
    """The stored copy goes; the same password signs in by itself once the account is ready."""
    account.mega.account_password = OLD
    account.mega.error_bodies[request_name] = [(200, {"code": int(const.CloudCode[code])})]
    await _refuse(account, source)
    assert "password" not in account.doc
    await _client(account, source).async_login()
    assert account.doc["password"] == OLD


async def test_an_account_check_that_fails_marks_no_password(account: Account) -> None:
    """It sends none, whatever code it answers; the login after it does."""
    refused = (200, {"code": int(const.CloudCode.EMAIL_OR_PASSWORD_ERROR)})
    account.mega.error_bodies["validate_email"] = [refused]
    await _refuse(account)
    assert "refused_passwords" not in account.doc
    rekey = (200, {"code": int(const.CloudCode.NEED_NEGOTIATE_KEY)})
    checked = (200, {"code": 0})
    account.mega.error_bodies |= {"login": [rekey], "validate_email": [checked, refused]}
    await _refuse(account)
    assert "refused_passwords" not in account.doc


@pytest.mark.parametrize("code", [26006, 26055, 26108])
async def test_each_refusal_of_the_password_marks_it(account: Account, code: int) -> None:
    account.mega.account_password = OLD
    account.mega.error_bodies["login"] = [(200, {"code": code})]
    await _refuse(account)
    with pytest.raises(AuthenticationError, match=UNSENT):
        await _client(account, OLD).async_login()


@pytest.mark.parametrize("source", [OLD, _callable(OLD)], ids=["string", "callable"])
async def test_a_refused_password_is_sent_for_other_countries(
    account: Account, source: PasswordSource
) -> None:
    """The first country chosen refuses it, the one chosen next takes it."""
    account.store.data = None
    account.mega.account_password, account.mega.answer["US"] = OLD, "password"
    with pytest.raises(AuthenticationError, match=REFUSED):
        await _client(account, source, "US").async_login()
    with pytest.raises(AuthenticationError, match=UNSENT):
        await _client(account, source, "US").async_login()
    await _client(account, source, "EE").async_login()
    assert account.mega.abs == ["US", "EE"]


async def test_a_refused_password_is_sent_once_for_each_list_of_countries(
    account: Account,
) -> None:
    """Going back to a list sends nothing; the case of a code and the order of the extra
    countries make no other list, another first country does."""
    await _refuse(account)
    lists = (("CH", "EE", "US"), ("ch", " us", "EE", "US"), ("EE",), ("EE", "CH", "US"))
    sent = []
    for _ in range(3):
        for countries in lists:
            account.forget_logins()
            with pytest.raises(AuthenticationError):
                await _client(account, OLD, *countries).async_login()
            sent.append(len(account.mega.abs))
    assert [bool(n) for n in sent] == [True, False, False, True] + [False] * 8


async def test_no_country_and_a_country_are_two_lists(account: Account) -> None:
    await _refuse(account)
    for ends in (REFUSED, UNSENT):
        eufy = EufySecurity(account.http, SYNTHETIC.email, OLD, store=account.store)
        with pytest.raises(AuthenticationError, match=ends):
            await eufy.async_login()
    assert account.mega.abs == ["EE"]


async def test_a_changed_region_option_sends_a_refused_password_once_more(
    account: Account,
) -> None:
    await _refuse(account)
    for ends in (REFUSED, UNSENT):
        eufy = EufySecurity(
            account.http,
            SYNTHETIC.email,
            OLD,
            store=account.store,
            country=("EE",),
            region="us",
        )
        with pytest.raises(AuthenticationError, match=ends):
            await eufy.async_login()


@pytest.mark.parametrize("changed", [("CH",), ("CH", "EE")])
async def test_a_refused_password_asks_eufy_nothing_for_a_country_not_looked_up(
    account: Account, changed: tuple[str, ...]
) -> None:
    """Not even its cluster, when the lookup had no answer; the start tells it."""
    await _refuse_without_lookup(account, *changed)
    eufy = _client(account, OLD, *changed)
    with pytest.raises(AuthenticationError, match=UNSENT):
        await eufy.async_login()
    assert account.mega.calls == []
    status = await eufy.async_cloud_status()
    assert status.countries_waiting["CH"].next_login_in is None


async def test_a_try_does_not_change_the_countries_a_refusal_counts_for(account: Account) -> None:
    """The client's own list stays, whether the try succeeds or fails."""
    account.mega.account_password = OLD
    eufy = _client(account, OLD)
    await eufy.async_login()
    account.mega.answer["US"] = "password"
    for tried, ends in (
        (["CH"], contextlib.nullcontext()),
        (["US"], pytest.raises(CountryRefusedError)),
    ):
        account.forget_logins()
        eufy.cache.section("throttle").pop("logins")
        with ends:
            await eufy.async_try_countries(tried)
    account.mega.account_password = NEW
    eufy.cache.section("throttle").pop("logins")
    with pytest.raises(AuthenticationError, match=REFUSED):
        await eufy.async_login(force=True)
    for client in (eufy, _client(account, OLD)):
        if client.cache.loaded:
            client.cache.cloud_session("eu")["expires_at"] = 1.0
        _lapse(account)
        account.forget_logins()
        with pytest.raises(AuthenticationError, match=UNSENT):
            await client.async_login()
        assert account.mega.abs == []


async def test_no_password_is_hashed_on_the_event_loop(
    account: Account, monkeypatch: pytest.MonkeyPatch
) -> None:
    threads: list[int] = []

    def slow(_name: str, password: bytes, *_: object) -> bytes:
        threads.append(threading.get_ident())
        return password

    monkeypatch.setattr(hashlib, "pbkdf2_hmac", slow)
    await _refuse(account)
    for source in ("another", _callable("a-third")):
        eufy = _client(account, source)
        await eufy.async_cloud_status()
        with pytest.raises(AuthenticationError, match=REFUSED):
            await eufy.async_login()
    assert len(threads) == 3
    assert threading.get_ident() not in threads


async def test_a_refused_stored_password_is_not_sent_again_when_given(account: Account) -> None:
    eufy = await _refuse(account, None)
    assert eufy.cache.password is None
    with pytest.raises(AuthenticationError, match=UNSENT):
        await _client(account, OLD).async_login()
    assert account.mega.abs == []


@pytest.mark.parametrize("source", [OLD, _callable(OLD)], ids=["string", "callable"])
@pytest.mark.parametrize("way", ["force", "reauthenticate"])
async def test_a_person_sends_a_refused_password_again(
    account: Account, source: PasswordSource, way: str
) -> None:
    """Twice in a row too, and once eufy takes it nothing refused is remembered."""
    await _refuse(account, source)
    eufy = _client(account, source)

    async def sign_in() -> None:
        await (eufy.async_login(force=True) if way == "force" else eufy.async_reauthenticate(OLD))

    for _ in range(2):
        with pytest.raises(AuthenticationError, match=REFUSED):
            await sign_in()
    assert account.mega.abs == ["EE", "EE"]
    account.mega.account_password = OLD  # changed back
    await sign_in()
    assert "refused_passwords" not in account.doc
    _lapse(account)
    account.forget_logins()
    await _client(account, source).async_login()
    assert account.mega.abs == ["EE"]


async def test_the_answer_to_a_question_carries_a_refused_password(account: Account) -> None:
    await _refuse(account)
    account.mega.account_password, account.mega.answer = OLD, {"EE": "code"}
    with pytest.raises(LoginChallengeError):
        await _client(account, OLD).async_login(force=True)
    await _client(account, OLD).async_login(verify_code=CODE)
    assert account.sessions == {"eu": "EE"}


async def test_a_forced_login_that_reached_nobody_sends_nothing_later(account: Account) -> None:
    eufy = await _refuse(account)
    account.mega.offline = True
    with pytest.raises(EufySecurityError):
        await eufy.async_login(force=True)
    account.mega.offline = False
    account.forget_logins()
    with pytest.raises(AuthenticationError, match=UNSENT):
        await eufy.async_login()
    assert account.mega.calls == []


async def test_a_mistyped_password_does_not_send_the_refused_one_again(account: Account) -> None:
    """Each refused one is remembered, and another one is always sent."""
    eufy = await _refuse(account)
    with pytest.raises(AuthenticationError, match=REFUSED):
        await eufy.async_reauthenticate("a-typo")
    account.forget_logins()
    for password in (OLD, "a-typo"):
        with pytest.raises(AuthenticationError, match=UNSENT):
            await _client(account, password).async_login()
    assert account.mega.abs == []
    await _client(account, NEW).async_login()
    assert account.sessions == {"eu": "EE"}


async def test_a_forgotten_account_sends_the_same_password_again(account: Account) -> None:
    """As a dialog for a new account does between two submits."""
    account.store.data = None
    for submits in (1, 2):
        eufy = _client(account, OLD)
        with pytest.raises(AuthenticationError, match=REFUSED):
            await eufy.async_login()
        await eufy.async_close()
        await async_forget_account(account.store)
        assert len(account.mega.abs) == submits


@pytest.mark.parametrize("changed", [("CH",), ("EE", "CH")])
async def test_a_country_not_in_use_marks_no_password(
    account: Account, changed: tuple[str, ...]
) -> None:
    """Neither one that waits nor one that is tried."""
    account.mega.account_password, account.mega.answer = OLD, {"CH": "password"}
    eufy = _client(account, OLD)
    await eufy.async_login()
    account.forget_logins()
    eufy.cache.section("throttle").pop("logins")
    with pytest.raises(CountryRefusedError):
        await eufy.async_try_countries(["CH"])
    assert "refused_passwords" not in account.doc
    account.forget_logins()
    waiting = _client(account, OLD, *changed)
    await waiting.async_login()
    assert account.mega.abs == ["CH"]
    assert "refused_passwords" not in account.doc
    _lapse(account)
    await _client(account, OLD).async_login()
    assert account.mega.abs == ["CH", "EE"]


async def test_a_password_not_sent_is_no_refusal_of_a_new_country(account: Account) -> None:
    """Neither its record nor a try says that eufy refuses the country."""
    account.mega.error_bodies["login"] = [(500, {})]  # CH does not answer, EE refuses
    with pytest.raises(AuthenticationError, match=REFUSED):
        await _client(account, _callable(OLD), "CH", "EE").async_login()
    account.forget_logins()
    eufy = _client(account, _callable(OLD), "CH", "EE")
    with pytest.raises(AuthenticationError, match=UNSENT):
        await eufy.async_login()
    with pytest.raises(AuthenticationError, match=UNSENT) as raised:
        await eufy.async_try_countries(["CH"])
    assert not isinstance(raised.value, CountryRefusedError)
    assert eufy.cloud.cloud_status().countries_waiting["CH"].refusal is None
    assert account.mega.abs == []


@pytest.mark.parametrize(
    "answer",
    [
        (200, {"code": 100056}),
        (200, {"code": 100028}),
        (200, {"code": 26502}),
        (401, {"code": 401}),
        (500, {}),
        (200, {"code": int(const.CloudCode.LOGIN_NEED_CAPTCHA)}),
        (200, {"code": int(const.CloudCode.NEED_VERIFY_CODE)}),
    ],
)
async def test_an_answer_that_names_no_password_marks_none(
    account: Account, answer: tuple[int, dict[str, Any]]
) -> None:
    account.mega.error_bodies["login"] = [answer, answer]
    with pytest.raises(EufySecurityError):
        await _client(account, OLD).async_login()
    assert account.mega.abs
    assert "refused_passwords" not in account.doc
    assert account.doc["password"] == OLD


async def test_the_status_asks_for_a_password_and_promises_no_login(account: Account) -> None:
    await _refuse(account)
    changed = _client(account, OLD, "EE", "CH")
    assert (await changed.async_cloud_status()).login_need is LoginNeed.CACHED_PASSWORD
    with pytest.raises(AuthenticationError, match=REFUSED):
        await changed.async_login()
    status = await _client(account, OLD, "EE", "CH").async_cloud_status()
    assert status.login_need is LoginNeed.PASSWORD_REQUIRED
    assert status.countries_waiting["CH"].next_login_in is None
    status = await _client(account, NEW, "EE", "CH").async_cloud_status()
    assert status.login_need is LoginNeed.CACHED_PASSWORD
    assert status.countries_waiting["CH"].next_login_in == 0.0


async def test_a_waiting_country_with_a_session_is_asked_without_a_password(
    account: Account,
) -> None:
    with pytest.raises(AuthenticationError, match=REFUSED):
        await _client(account, OLD, "EE", "CH").async_login()
    account.cloud["sessions"]["eu:CH"] = {
        **account.cloud["sessions"]["eu"],
        "ab": "CH",
        "expires_at": time.time() + 1e6,
    }
    account.cloud["extra_countries"] = {"CH": "eu"}
    account.cloud["refused"] = {}
    status = await _client(account, OLD, "EE", "CH").async_cloud_status()
    assert status.countries_waiting["CH"].next_login_in == 0.0


async def test_no_retry_time_is_told_for_a_refused_password(account: Account) -> None:
    """Neither the login budget's nor the wait after a refused login."""
    eufy = await _refuse(account)
    eufy.cache.section("throttle")["logins"] = {"eu": [time.time() - 60] * const.LOGIN_BUDGET}
    eufy.cache.cloud_session("eu")["untried_until"] = time.time() + 3600
    for call in (eufy.async_login, eufy.cloud.async_fetch_devices):
        with pytest.raises(AuthenticationError, match=UNSENT) as raised:
            await call()
        assert not isinstance(raised.value, LoginRefusedError)


async def test_a_password_the_store_holds_as_the_accepted_one_is_sent(account: Account) -> None:
    """A version that keeps no refused ones accepted it and left the record."""
    await _refuse(account)
    account.doc["password"] = account.mega.account_password = OLD
    await _client(account, OLD).async_login()
    assert account.sessions == {"eu": "EE"}


async def test_a_store_that_fails_after_the_refusal_is_told(
    account: Account, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The client itself still remembers, and the next save that works stores it."""
    save, eufy = account.store.async_save, _client(account, OLD)

    async def full(data: dict[str, Any]) -> None:
        if account.mega.abs:
            raise StorageError("disk full")
        await save(data)

    monkeypatch.setattr(account.store, "async_save", full)
    with pytest.raises(StorageError):
        await eufy.async_login()
    with pytest.raises(AuthenticationError, match=UNSENT):
        await eufy.async_login()
    monkeypatch.setattr(account.store, "async_save", save)
    await eufy.cache.async_save()
    with pytest.raises(AuthenticationError, match=UNSENT):
        await _client(account, OLD).async_login()
    assert account.mega.abs == ["EE"]


async def test_a_login_beside_a_forced_one_does_not_send_it(account: Account) -> None:
    eufy = await _refuse(account)
    forced, plain = await asyncio.gather(
        eufy.async_login(force=True), eufy.async_login(), return_exceptions=True
    )
    assert REFUSED in str(forced)
    assert UNSENT in str(plain)
    assert account.mega.abs == ["EE"]


@pytest.mark.parametrize(
    ("command", "countries", "env", "sent"),
    [
        ("login", "EE", OLD, ["EE"]),
        ("login", "CH,EE", OLD, ["CH"]),
        ("login", "EE", "", ["EE"]),
        ("devices", "EE", OLD, []),
        ("devices", "EE", "", ["EE"]),
    ],
)
async def test_the_command_line_sends_what_a_person_gives(  # noqa: PLR0917
    account: Account,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    countries: str,
    env: str,
    sent: list[str],
) -> None:
    """``login``, and a password typed at the prompt; not that of the environment by another
    command."""
    await _refuse_without_lookup(account, *countries.split(","))
    account.mega.account_password = OLD

    async def no_probe(_self: EufySecurity, **_: object) -> list[object]:
        return []

    monkeypatch.setattr(client_module.EufySecurity, "async_probe_lan", no_probe)
    monkeypatch.setattr(commands, "JsonFileStore", lambda _path: account.store)
    args = parse_args(["--email", SYNTHETIC.email, "--country", countries, command])
    ctx = commands.Context(
        args, env={"EUFY_PASSWORD": env}, secret_prompt=lambda _q: OLD, http=account.http
    )
    with contextlib.nullcontext() if sent else pytest.raises(AuthenticationError, match=UNSENT):
        assert await commands.COMMANDS[command](ctx) == 0
    assert account.mega.abs[:1] == sent
