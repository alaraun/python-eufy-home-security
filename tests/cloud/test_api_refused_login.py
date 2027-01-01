"""A login the cloud refuses, a session it refuses after its login, and when the library
logs in again by itself."""

from __future__ import annotations

import json
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from functools import partial
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aioresponses import aioresponses

from eufy_home_security import EufySecurity
from eufy_home_security.cli import app
from eufy_home_security.cli.config import parse_args
from eufy_home_security.cloud import const
from eufy_home_security.cloud.api import EufyCloudApi
from eufy_home_security.exceptions import (
    CommunicationError,
    LoginChallengeError,
    LoginRefusedError,
    NoCachedSessionError,
    SessionRejectedError,
)
from eufy_home_security.storage import MemoryStore, SessionCache
from eufy_home_security.testing import SYNTHETIC

from .conftest import FAKE_AUTH_TOKEN, FAKE_OWNER_ID, FakeMega

_H = 3600.0
_STATION = {"device_sn": SYNTHETIC.station_sn, "device_type": 18}
_REFUSAL = (401, {"code": 401, "msg": "no"})


@pytest.fixture
def mega(fake_mega: FakeMega) -> Iterator[FakeMega]:
    fake_mega.devices = [_STATION]
    with aioresponses() as mock:
        fake_mega.install(mock)
        yield fake_mega


@pytest.fixture
async def http() -> AsyncIterator[aiohttp.ClientSession]:
    async with aiohttp.ClientSession() as session:
        yield session


class _Account:
    """One account's store; every :meth:`api` is a client after a restart."""

    def __init__(self, http: aiohttp.ClientSession) -> None:
        self._http = http
        self._store = MemoryStore()

    async def api(self) -> EufyCloudApi:
        cache = SessionCache(self._store, SYNTHETIC.email)
        await cache.async_load()
        return EufyCloudApi(self._http, cache, SYNTHETIC.email, SYNTHETIC.password, region="eu")

    def section(self) -> dict[str, Any]:
        """The stored session section of the region."""
        assert self._store.data is not None
        section: dict[str, Any] = self._store.data["cloud"]["sessions"]["eu"]
        return section

    def pass_time(self, seconds: float) -> None:
        """Let ``seconds`` of the wait and of the login budget go by."""
        self.section()["untried_until"] -= seconds
        assert self._store.data is not None
        logins = self._store.data["throttle"]["logins"]
        logins["eu"] = [at - seconds for at in logins["eu"]]


@pytest.fixture
def account(http: aiohttp.ClientSession) -> _Account:
    return _Account(http)


def _refuse_sessions(mega: FakeMega) -> None:
    """Every call on a session is answered HTTP 401; logins pass."""
    mega.gateway_id = FAKE_OWNER_ID


async def _refused(api: EufyCloudApi) -> SessionRejectedError:
    with pytest.raises(SessionRejectedError) as caught:
        await api.async_get_devices(refresh=True)
    return caught.value


def _free_budget(api: EufyCloudApi) -> None:
    """Forget the logins sent so far, which would use up the budget."""
    api._cache.section("throttle").pop("logins")


async def _login_with_code(api: EufyCloudApi, mega: FakeMega) -> None:
    mega.two_step = {"eu"}
    with pytest.raises(LoginChallengeError):
        await api.async_login()
    await api.async_login(verify_code="123456")


# ── the login itself is refused ──────────────────────────────────────────────


@pytest.mark.parametrize("answer", [_REFUSAL, (200, {"code": 401, "msg": "no"})])
@pytest.mark.parametrize("endpoint", ["login", "validate_email", "exchange"])
@pytest.mark.parametrize("how", ["login", "reauthenticate", "call"])
async def test_a_refused_login_has_an_error_of_its_own(
    mega: FakeMega, account: _Account, how: str, endpoint: str, answer: tuple[int, dict[str, Any]]
) -> None:
    """Whichever of its requests is refused, and whoever started it; no session is held."""
    mega.error_bodies[endpoint] = [answer] * 2  # the country lookup exchanges keys too
    api = await account.api()
    starts: dict[str, Callable[[], Awaitable[object]]] = {
        "login": api.async_login,
        "reauthenticate": partial(api.async_reauthenticate, SYNTHETIC.password),
        "call": api.async_get_devices,
    }
    with pytest.raises(LoginRefusedError) as caught:
        await starts[how]()
    assert isinstance(caught.value, SessionRejectedError)
    assert caught.value.code == 401
    assert caught.value.next_login_in == pytest.approx(6 * _H, abs=60)
    assert "login itself" in str(caught.value)
    assert api.regions_with_session() == []


async def test_a_session_refused_after_its_login_is_not_a_refused_login(
    mega: FakeMega, account: _Account
) -> None:
    _refuse_sessions(mega)
    api = await account.api()
    error = await _refused(api)
    assert type(error) is SessionRejectedError
    assert error.next_login_in == pytest.approx(6 * _H, abs=60)
    assert api.regions_with_session() == ["eu"]


async def test_a_refused_forced_login_leaves_the_earlier_session_in_use(
    mega: FakeMega, account: _Account
) -> None:
    """It works on, and a later end of it still costs one login at once."""
    api = await account.api()
    await api.async_get_devices()
    mega.error_bodies["login"] = [_REFUSAL]
    with pytest.raises(LoginRefusedError) as caught:
        await api.async_login(force=True)
    assert caught.value.next_login_in is None
    assert "untried_until" not in account.section()
    assert len(await api.async_get_devices(refresh=True)) == 1
    mega.error_bodies["devices"] = [_REFUSAL]
    assert len(await api.async_get_devices(refresh=True)) == 1
    assert mega.login_calls == 3


async def test_a_captcha_picture_refused_the_same_way_is_a_refused_login(
    mega: FakeMega, account: _Account
) -> None:
    mega.error_bodies["captcha"] = [_REFUSAL]
    api = await account.api()
    with pytest.raises(LoginRefusedError) as caught:
        await api.async_new_captcha()
    assert caught.value.next_login_in is None


async def test_a_session_ending_twice_within_one_call_is_kept(
    mega: FakeMega, account: _Account
) -> None:
    """Accepted by another call in between, so not refused right after its login."""
    api = await account.api()
    await api.async_get_devices()
    calls = 0

    async def operation(_identity: object) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            await api.async_get_nick_name("eu")
        mega.error_bodies["push"] = [_REFUSAL]
        await api._call(api._host("push", "eu"), const.PUSH_TOKEN_PATH, {}, api._identities["eu"])

    with pytest.raises(SessionRejectedError) as caught:
        await api._with_session(operation, "eu")
    assert type(caught.value) is SessionRejectedError
    assert (caught.value.next_login_in, caught.value.scope) == (0, "eu")
    assert api.regions_with_session() == ["eu"]
    assert mega.login_calls == 2


# ── the wait until the library logs in again ─────────────────────────────────


async def test_the_wait_grows_while_the_new_sessions_are_refused(
    mega: FakeMega, account: _Account
) -> None:
    """6, 12, 24 and 24 h between the library's own logins, each client a restart."""
    _refuse_sessions(mega)
    logins = 1
    for hours in (6, 12, 24, 24):
        error = await _refused(await account.api())
        assert error.next_login_in == pytest.approx(hours * _H, abs=60)
        account.pass_time(hours * _H - 120)
        error = await _refused(await account.api())
        assert error.next_login_in == pytest.approx(120, abs=60)
        assert mega.login_calls == logins
        account.pass_time(180)
        logins += 1


async def test_the_wait_grows_while_the_logins_are_refused(
    mega: FakeMega, account: _Account
) -> None:
    """A login refused itself leaves no session; the calls until the next one send none."""
    api = await account.api()
    await api.async_get_devices()
    mega.error_bodies["devices"] = [_REFUSAL]
    mega.error_bodies["login"] = [_REFUSAL] * 9
    for logins, hours in enumerate((6, 12, 24, 24), start=2):
        first = await _refused(await account.api())
        checks = mega.region_calls.count(("validate_email", "eu"))
        again = await _refused(await account.api())
        assert mega.region_calls.count(("validate_email", "eu")) == checks
        for error in (first, again):
            assert type(error) is LoginRefusedError
            assert error.next_login_in == pytest.approx(hours * _H, abs=60)
        assert mega.login_calls == logins
        account.pass_time(hours * _H + 60)


async def test_a_refused_login_does_not_hold_the_consumers_own(
    mega: FakeMega, account: _Account
) -> None:
    """``async_login`` sends one at any time, and its session serves the next call."""
    mega.error_bodies["login"] = [_REFUSAL]
    api = await account.api()
    with pytest.raises(LoginRefusedError):
        await api.async_login()
    await api.async_login()
    assert len(await api.async_get_devices()) == 1
    assert mega.login_calls == 2


async def test_a_login_that_did_not_reach_the_cloud_starts_no_wait(
    mega: FakeMega, account: _Account
) -> None:
    mega.status_once["login"] = (502, {})
    api = await account.api()
    with pytest.raises(CommunicationError):
        await api.async_get_devices()
    assert len(await api.async_get_devices()) == 1


@pytest.mark.parametrize("how", ["force", "reauthenticate", "accepted"])
async def test_the_wait_starts_over(mega: FakeMega, account: _Account, how: str) -> None:
    """After a login the caller asks for and after a call the cloud accepted."""
    _refuse_sessions(mega)
    await _refused(await account.api())
    account.pass_time(6 * _H + 60)
    api = await account.api()
    assert (await _refused(api)).next_login_in == pytest.approx(12 * _H, abs=60)
    if how == "force":
        await api.async_login(force=True)
    elif how == "reauthenticate":
        await api.async_reauthenticate(SYNTHETIC.password)
    else:
        mega.gateway_id = None
        await api.async_get_devices(refresh=True)
        assert account.section().keys().isdisjoint({"untried_until", "login_wait"})
        _refuse_sessions(mega)
    assert (await _refused(api)).next_login_in == pytest.approx(6 * _H, abs=60)
    assert mega.login_calls == 3


@pytest.mark.parametrize("wait", ["long", True, None, -5, 1e12])
async def test_an_odd_cached_wait_stays_within_the_bounds(
    mega: FakeMega, account: _Account, wait: object
) -> None:
    _refuse_sessions(mega)
    await _refused(await account.api())
    account.section()["login_wait"] = wait
    account.pass_time(6 * _H + 60)
    left = (await _refused(await account.api())).next_login_in
    assert left is not None
    assert 6 * _H - 60 < left <= 24 * _H


# ── an account whose login needs an e-mailed code ────────────────────────────


async def test_a_refused_session_of_a_login_with_a_code_is_never_replaced(
    mega: FakeMega, account: _Account
) -> None:
    """No code nobody asked for; the session is tried on, and used once it is accepted."""
    await _login_with_code(await account.api(), mega)
    _refuse_sessions(mega)
    for _ in range(3):
        error = await _refused(await account.api())
        assert type(error) is SessionRejectedError
        assert error.next_login_in is None
        account.pass_time(25 * _H)
    assert (mega.login_calls, len(mega.code_requests)) == (2, 1)
    assert account.section()["auth_token"] == FAKE_AUTH_TOKEN
    mega.gateway_id = None
    assert len(await (await account.api()).async_get_devices(refresh=True)) == 1


@pytest.mark.parametrize("how", ["ended", "expired"])
async def test_other_ends_of_a_session_of_a_login_with_a_code_are_renewed(
    mega: FakeMega, account: _Account, how: str
) -> None:
    """One the cloud had accepted, or whose token ran out: the library logs in, which has a
    code e-mailed, and an answer that refuses that login starts the wait."""
    api = await account.api()
    await _login_with_code(api, mega)
    if how == "ended":
        await api.async_get_devices()
        assert "code_login" not in api._cache.cloud_session("eu")
        mega.error_bodies["devices"] = [_REFUSAL]
    else:
        account.section()["expires_at"] = time.time()
        account.pass_time(6 * _H + 60)
        api = await account.api()
    _free_budget(api)
    with pytest.raises(LoginChallengeError) as caught:
        await api.async_get_devices(refresh=True)
    assert caught.value.code_requested
    assert (mega.login_calls, len(mega.code_requests)) == (3, 2)
    mega.error_bodies["login"] = [_REFUSAL]
    for _ in range(2):
        error = await _refused(api)
        assert type(error) is LoginRefusedError
        assert error.next_login_in is not None
    assert mega.login_calls == 4


async def test_a_call_without_login_keeps_its_own_error(mega: FakeMega, account: _Account) -> None:
    """Also while the wait after a refused login runs."""
    mega.error_bodies["login"] = [_REFUSAL]
    api = await account.api()
    with pytest.raises(LoginRefusedError):
        await api.async_login()
    with pytest.raises(NoCachedSessionError):
        await api.async_get_nick_name("eu", login=False)


async def test_a_login_without_a_code_ends_the_rule(mega: FakeMega, account: _Account) -> None:
    """Two-step verification switched off: a refused session is replaced after the wait."""
    api = await account.api()
    await _login_with_code(api, mega)
    mega.two_step = set()
    await api.async_login(force=True)
    _refuse_sessions(mega)
    assert (await _refused(api)).next_login_in == pytest.approx(6 * _H, abs=60)


def test_the_waits() -> None:
    assert const.UNTRIED_SESSION_SECONDS == 6 * _H
    assert const.UNTRIED_SESSION_MAX_SECONDS == 24 * _H


@pytest.mark.parametrize("used", [False, True])
async def test_whether_the_session_was_ever_accepted(
    mega: FakeMega, account: _Account, used: bool
) -> None:
    api = await account.api()
    assert not api.session_untried
    await api.async_login()
    if used:
        await api.async_get_devices()
    assert (await account.api()).session_untried is not used


@pytest.mark.parametrize("ahead", [_H, 19 * _H])
async def test_a_clock_set_back(mega: FakeMega, account: _Account, ahead: float) -> None:
    """The wait runs longer; a mark this clock cannot have set does not hold a login."""
    api = await account.api()
    await api.async_login()
    account.section()["untried_until"] = time.time() + 6 * _H + ahead
    mega.error_bodies["devices"] = [_REFUSAL]
    api = await account.api()
    if ahead == _H:
        await _refused(api)
    else:
        assert len(await api.async_get_devices()) == 1
    assert mega.login_calls == (1 if ahead == _H else 2)


async def test_a_code_answer_starts_the_wait_over(mega: FakeMega, account: _Account) -> None:
    mega.error_bodies["login"] = [_REFUSAL] * 2
    for _ in range(2):
        with pytest.raises(LoginRefusedError):
            await (await account.api()).async_login()
    assert account.section()["login_wait"] == 12 * _H
    api = await account.api()
    _free_budget(api)
    await _login_with_code(api, mega)
    assert account.section()["login_wait"] == 6 * _H


async def test_a_refused_login_leaves_no_session_to_replace(
    mega: FakeMega, account: _Account
) -> None:
    mega.error_bodies["login"] = [_REFUSAL]
    api = await account.api()
    with pytest.raises(LoginRefusedError):
        await api.async_login()
    assert not api.session_untried


async def test_a_forced_login_that_did_not_reach_the_cloud_keeps_the_wait(
    mega: FakeMega, account: _Account
) -> None:
    mega.error_bodies["login"] = [_REFUSAL]
    api = await account.api()
    with pytest.raises(LoginRefusedError):
        await api.async_login()
    mega.status_once["login"] = (502, {})
    with pytest.raises(CommunicationError):
        await api.async_login(force=True)
    assert type(await _refused(api)) is LoginRefusedError
    assert mega.login_calls == 2


async def test_each_login_scope_has_its_own_wait(
    mega: FakeMega, http: aiohttp.ClientSession
) -> None:
    """The home region's refused logins do not lengthen the extra country's first wait."""
    mega.country_regions = {"EE": "eu", "US": "us"}
    cache = SessionCache(MemoryStore(), SYNTHETIC.email)
    await cache.async_load()
    api = EufyCloudApi(http, cache, SYNTHETIC.email, SYNTHETIC.password, country=["EE", "US"])
    cache.cloud_session("eu")["login_wait"] = 12 * _H
    await api.async_login()
    waits = {scope: s["login_wait"] for scope, s in cache.cloud_sessions().items()}
    assert waits == {"eu": 24 * _H, "us:US": 6 * _H}


async def test_a_left_over_code_mark_does_not_stop_the_renewal(
    mega: FakeMega, account: _Account
) -> None:
    """A version without the mark accepted the session and left the mark in the cache."""
    api = await account.api()
    await _login_with_code(api, mega)
    await api.async_get_devices()
    await api._cache.async_save()
    assert "untried_until" not in account.section()
    account.section()["code_login"] = True
    mega.two_step = set()
    mega.error_bodies["devices"] = [_REFUSAL]
    api = await account.api()
    _free_budget(api)
    before = mega.login_calls
    await api.async_get_devices(refresh=True)
    assert mega.login_calls == before + 1


async def test_the_thing_descriptions_show_an_accepted_session(
    mega: FakeMega, account: _Account
) -> None:
    """With a cached device list they are the only call of a discovery."""
    api = await account.api()
    await api.async_login()
    assert api.session_untried
    await api.async_get_thing_descriptions(["T8030"])
    assert not api.session_untried


async def test_refused_thing_descriptions_leave_the_session_untried(
    mega: FakeMega, account: _Account
) -> None:
    mega.error_bodies["things"] = [_REFUSAL]
    api = await account.api()
    await api.async_login()
    with pytest.raises(NoCachedSessionError):
        await api.async_get_thing_descriptions(["T8030"])
    assert api.session_untried


@pytest.mark.parametrize("state", ["token_ran_out", "wait_over"])
async def test_the_login_command_sends_one_login_whatever_the_wait(
    mega: FakeMega, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    async def no_lan(_self: EufySecurity) -> list[object]:
        return []

    async def login() -> int:
        args = ["--email", SYNTHETIC.email, "--store", str(store), "--region", "eu", "login"]
        return await app.run(parse_args(args), env={"EUFY_PASSWORD": SYNTHETIC.password})

    monkeypatch.setattr(EufySecurity, "async_probe_lan", no_lan)
    store = tmp_path / "cache.json"
    assert await login() == 0
    stored = json.loads(store.read_text())
    session = stored["cloud"]["sessions"]["eu"]
    if state == "token_ran_out":
        session["expires_at"] = time.time()
        mega.error_bodies["login"] = [_REFUSAL]
    else:
        session |= {"untried_until": time.time() - 60, "login_wait": 6 * _H}
        _refuse_sessions(mega)
    store.write_text(json.dumps(stored))
    assert await login() == 1
    assert mega.login_calls == 2
    if state == "token_ran_out":
        assert await login() == 0
        assert mega.login_calls == 3
