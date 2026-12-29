"""When the session of a login counts as accepted (one whose login needed an e-mailed code:
after a whole device list), and a login to one login scope alone."""

from __future__ import annotations

import copy
import json
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from functools import partial
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aioresponses import CallbackResult, aioresponses

from eufy_home_security import CloudProblem, EufySecurity
from eufy_home_security.cli import app
from eufy_home_security.cli.config import parse_args
from eufy_home_security.cloud import const, crypto
from eufy_home_security.cloud.api import EufyCloudApi
from eufy_home_security.exceptions import (
    CloudApiError,
    KeyExchangeRefusedError,
    LoginChallengeError,
    LoginLimitedError,
    LoginRefusedError,
    NoCachedSessionError,
    SessionRejectedError,
    SessionReplacedError,
)
from eufy_home_security.storage import MemoryStore, SessionCache
from eufy_home_security.testing import SYNTHETIC
from eufy_home_security.testing.mqtt import make_mqtt_pki

from .conftest import FakeMega

_MAIN, _EXTRA = "eu", "eu:CH"
_COUNTRY = {_MAIN: "EE", _EXTRA: "CH"}
_CODE = "123456"
_HTTP_401 = (401, {"code": 401, "msg": "no"})
_BODY_401 = (200, {"code": 401, "msg": "no"})
_H = 3600.0
_US_DEVICE = {"device_sn": SYNTHETIC.station_sn[:-1] + "9", "device_type": 18}
_HOUSE = {"house_id": "house-1", "house_name": "Home"}


class _Mega(FakeMega):
    """Each login has a token of its own; ``refuse`` answers one endpoint of one login
    scope with an error until it is taken out again."""

    def __init__(self) -> None:
        super().__init__()
        self.one_session_per_install = True
        self.country_regions = {"EE": "eu", "CH": "eu"}
        self.devices = [{"device_sn": SYNTHETIC.station_sn, "device_type": 18}]
        self.refuse: dict[tuple[str, str], tuple[int, dict[str, Any]]] = {}
        self.login_ends_refusals = False

    def _device_list(self, url: str, *, region: str = "", **kwargs: Any) -> CallbackResult:
        house = self._decrypt_body(kwargs).get("house_id")
        if house and (refusal := self._refusal("house_list", kwargs["headers"])):
            return refusal
        return super()._device_list(url, region=region, **kwargs)

    def _refusal(self, endpoint: str, headers: Mapping[str, str]) -> CallbackResult | None:
        token = headers.get("x-auth-token", "")
        for (refused, scope), (status, body) in self.refuse.items():
            if refused == endpoint and f"-{_COUNTRY[scope]}-" in token:
                return CallbackResult(status=status, body=json.dumps(body))
        return None

    def _gtoken_refusal(self, endpoint: str, headers: Mapping[str, str]) -> CallbackResult | None:
        return self._refusal(endpoint, headers) or super()._gtoken_refusal(endpoint, headers)

    def _login(self, url: str, *, region: str = "", **kwargs: Any) -> CallbackResult:
        answer = super()._login(url, region=region, **kwargs)
        if self.login_ends_refusals:
            country = self.calls[-1][1]["ab"]
            self.refuse = {k: v for k, v in self.refuse.items() if _COUNTRY[k[1]] != country}
        return answer

    @property
    def spent(self) -> tuple[int, int]:
        """Logins received and codes e-mailed."""
        return self.login_calls, len(self.code_requests)


@pytest.fixture
def mega(monkeypatch: pytest.MonkeyPatch) -> _Mega:
    fake = _Mega()
    server = crypto.public_key_hex(fake.login_server_key)
    monkeypatch.setattr(crypto, "LOGIN_SERVER_PUBLIC_KEY", server)
    return fake


class _Account:
    """One account's store; every :meth:`api` is a client after a restart."""

    def __init__(self, http: aiohttp.ClientSession, mega: _Mega) -> None:
        self.http, self.mega, self.store = http, mega, MemoryStore()

    async def api(self, *countries: str) -> EufyCloudApi:
        cache = SessionCache(self.store, SYNTHETIC.email)
        await cache.async_load()
        return EufyCloudApi(
            self.http,
            cache,
            SYNTHETIC.email,
            SYNTHETIC.password,
            country=countries or ("EE", "CH"),
        )

    async def signed_in(self, *, code: bool) -> EufyCloudApi:
        """A client with a session in both scopes, no budget spent."""
        self.mega.two_step = {"eu"} if code else set()
        api = await self.api()
        answer: str | None = None
        for _ in range(3):
            try:
                await api.async_login(verify_code=answer)
            except LoginChallengeError:
                answer = _CODE
            _spend_budget(api, 0)
        assert api.regions_with_session() == [_MAIN, _EXTRA]
        return api

    def sections(self) -> dict[str, dict[str, Any]]:
        """The stored session section of each scope."""
        assert self.store.data is not None
        sections: dict[str, dict[str, Any]] = self.store.data["cloud"]["sessions"]
        return sections


@pytest.fixture
async def account(mega: _Mega) -> AsyncIterator[_Account]:
    with aioresponses() as mock:
        mega.install(mock)
        async with aiohttp.ClientSession() as http:
            yield _Account(http, mega)


def _spend_budget(api: EufyCloudApi, logins: int) -> None:
    """Make ``logins`` the number of logins in the budget window."""
    api._cache.section("throttle").pop("logins", None)
    for _ in range(logins):
        api._cache.note_login(const.LOGIN_BUDGET_WINDOW_SECONDS, "eu")


async def _sign_in_again(api: EufyCloudApi, scope: str) -> None:
    """The user's new sign-in to ``scope`` of an account with two-step verification."""
    with pytest.raises(LoginChallengeError) as caught:
        await api.async_login(force=True, scope=scope)
    assert caught.value.region == scope
    await api.async_login(verify_code=_CODE, scope=scope)


def _forget_session(api: EufyCloudApi, scope: str) -> None:
    del api._cache.section("cloud")["sessions"][scope]
    del api._identities[scope]


def _section(api: EufyCloudApi, scope: str) -> dict[str, Any]:
    return dict(api._cache.cloud_sessions()[scope])


# ── when a session counts as accepted ────────────────────────────────────────

_OTHER_CALLS: dict[str, Callable[[EufyCloudApi, str], Awaitable[object]]] = {
    "houses": lambda api, scope: api.async_list_houses(scope),
    "one_list": lambda api, scope: api.async_list_house_devices(scope),
    "invitations": lambda api, scope: api.async_list_invites(scope),
    "nickname": lambda api, scope: api.async_get_nick_name(scope),
    "last_login": lambda api, scope: api.async_last_login_code(scope),
}


def _on_main(
    call: Callable[[EufyCloudApi, str], Awaitable[object]], api: EufyCloudApi
) -> Awaitable[object]:
    return call(api, _MAIN)


_MAIN_CALLS: dict[str, Callable[[EufyCloudApi], Awaitable[object]]] = {
    **{name: partial(_on_main, call) for name, call in _OTHER_CALLS.items()},
    "descriptions": lambda api: api.async_get_thing_descriptions(["T8030"]),
    "mqtt": lambda api: api.async_register_iot(_MAIN),
    "push": lambda api: api.async_register_push_token("token"),
}


@pytest.mark.parametrize("answer", [_HTTP_401, _BODY_401], ids=["http", "body"])
@pytest.mark.parametrize("scope", [_MAIN, _EXTRA])
@pytest.mark.parametrize("budget_left", [True, False])
@pytest.mark.parametrize("accepted", ["never", "other", "list"])
@pytest.mark.parametrize("code", [True, False])
async def test_a_refused_device_list(
    mega: _Mega,
    account: _Account,
    *,
    code: bool,
    accepted: str,
    budget_left: bool,
    scope: str,
    answer: tuple[int, dict[str, Any]],
) -> None:
    """The logins sent and codes e-mailed for every state of the session: it is kept until
    it is accepted, then renewed within the budget."""
    api = await account.signed_in(code=code)
    if accepted == "other":
        for call in _OTHER_CALLS.values():
            await call(api, scope)
    elif accepted == "list":
        await api.async_fetch_devices()
    _spend_budget(api, 0 if budget_left else 3)
    logins, codes = mega.spent
    mega.refuse["devices", scope] = answer
    kept = accepted == "never" or (accepted == "other" and code)
    for _ in range(3):
        with pytest.raises(
            (SessionRejectedError, LoginChallengeError, LoginLimitedError)
        ) as caught:
            await api.async_fetch_devices()
        error = caught.value
        if kept:
            assert type(error) is SessionRejectedError
            assert error.scope == scope
            assert error.code == 401
            assert error.next_login_in == (None if code else pytest.approx(6 * _H, abs=60))
            assert mega.spent == (logins, codes)
            assert scope in api.regions_with_session()
            continue
        if not budget_left:
            assert isinstance(error, LoginLimitedError)
            assert error.scope == scope
            assert mega.spent == (logins, codes)
        elif code:
            assert isinstance(error, LoginChallengeError)
            assert (error.region, error.code_requested) == (scope, True)
            assert mega.spent == (logins + 1, codes + 1)
        else:
            # The new session is refused in turn, and waits.
            assert type(error) is SessionRejectedError
            assert error.scope == scope
            assert mega.spent == (logins + 1, codes)
        return


@pytest.mark.parametrize("name", list(_MAIN_CALLS))
@pytest.mark.parametrize("code", [True, False])
async def test_which_calls_accept_a_session(
    mega: _Mega, account: _Account, *, code: bool, name: str
) -> None:
    """Without a code any call does; with one none but the device list, also after a restart."""
    mega.mqtt_answer = make_mqtt_pki().register_answer()
    api = await account.signed_in(code=code)
    before = _section(api, _MAIN)
    await _MAIN_CALLS[name](api)
    assert api.session_untried is code
    assert (_section(api, _MAIN) == before) is code
    await api._cache.async_save()
    api = await account.api()
    assert api.session_untried is code
    await api.async_fetch_devices()
    assert not api.session_untried
    assert _section(api, _MAIN).keys().isdisjoint({"untried_until", "login_wait", "code_login"})


@pytest.mark.parametrize("refused", ["houses", "house_list"])
async def test_a_list_refused_half_way_accepts_nothing(
    mega: _Mega, account: _Account, refused: str
) -> None:
    """The account-wide list is served, the house list or a house's own list is refused."""
    mega.houses = [_HOUSE]
    api = await account.signed_in(code=True)
    spent = mega.spent
    mega.refuse[refused, _MAIN] = _HTTP_401
    for _ in range(2):
        with pytest.raises(SessionRejectedError) as caught:
            await api.async_fetch_devices()
        assert caught.value.next_login_in is None
    assert api.session_untried
    assert mega.spent == spent


async def test_a_list_two_logins_served_accepts_neither(mega: _Mega, account: _Account) -> None:
    """The user signs in again while a list is under way: its first part was the old
    session's, so the new one is accepted by the next list."""
    api = await account.signed_in(code=True)
    ask = api.async_list_houses

    async def sign_in_first(*args: Any, **kwargs: Any) -> Any:
        api.async_list_houses = ask  # type: ignore[method-assign]
        await _sign_in_again(api, _MAIN)
        return await ask(*args, **kwargs)

    api.async_list_houses = sign_in_first  # type: ignore[method-assign]
    await api.async_fetch_devices()
    assert api.session_untried
    await api.async_fetch_devices()
    assert not api.session_untried


async def test_a_late_answer_on_the_old_session_does_not_accept_the_new_one(
    mega: _Mega, account: _Account
) -> None:
    """A whole list of the replaced session ends after the new login."""
    api = await account.signed_in(code=True)
    served: list[Any] = []
    note = api._note_accepted

    def late(identity: Any, *, listed: bool = False) -> None:
        if listed:
            served.append(identity)
        else:
            note(identity)

    api._note_accepted = late  # type: ignore[method-assign]
    await api.async_fetch_devices()
    old = served[0]
    await _sign_in_again(api, _MAIN)
    note(old, listed=True)
    assert api.session_untried


async def test_a_key_exchange_within_a_list_does_not_hide_that_it_was_served(
    mega: _Mega, account: _Account
) -> None:
    api = await account.signed_in(code=True)
    mega.error_bodies["houses"] = [(463, {"code": 4404, "msg": "get identity error"})]
    await api.async_fetch_devices()
    assert mega.error_bodies["houses"] == []
    assert not api.session_untried


async def test_an_empty_list_accepts_the_session(mega: _Mega, account: _Account) -> None:
    mega.devices = []
    api = await account.signed_in(code=True)
    await api.async_fetch_devices(login=False)
    assert not api.session_untried


async def test_a_session_that_is_never_asked_for_a_list(mega: _Mega, account: _Account) -> None:
    """A consumer that lives on its cached list: other calls work, their refusal is told
    and costs no login, a later list accepts the session, and a token that ran out is
    renewed as ever."""
    api = await account.signed_in(code=True)
    spent = mega.spent
    await api.async_get_nick_name(_MAIN)
    mega.refuse["profile", _MAIN] = _HTTP_401
    with pytest.raises(SessionRejectedError) as caught:
        await api.async_get_nick_name(_MAIN)
    assert (caught.value.scope, caught.value.next_login_in) == (_MAIN, None)
    assert mega.spent == spent
    await api._cache.async_save()
    account.sections()[_MAIN]["expires_at"] = time.time()
    account.sections()[_MAIN]["untried_until"] = time.time() - _H
    with pytest.raises(LoginChallengeError):
        await (await account.api()).async_get_nick_name(_MAIN)
    assert mega.spent == (spent[0] + 1, spent[1] + 1)
    mega.refuse.clear()
    await api.async_fetch_devices()
    mega.refuse["profile", _MAIN] = _HTTP_401
    with pytest.raises(LoginChallengeError):
        await api.async_get_nick_name(_MAIN)


@pytest.mark.parametrize(
    ("stored", "renewed"),
    [
        ({"code_login": True}, False),
        ({"code_login": None}, False),
        ({"code_login": None, "untried_until": None}, True),
        ({"code_login": True, "untried_until": None}, True),
        ({"code_login": None, "untried_until": -_H}, True),
        ({"code_login": True, "untried_until": -_H}, False),
    ],
    ids=["kept", "no_mark", "accepted", "left_over_mark", "no_mark_wait_over", "kept_wait_over"],
)
async def test_a_session_an_earlier_version_cached(
    mega: _Mega, account: _Account, stored: dict[str, Any], *, renewed: bool
) -> None:
    """``code_login`` absent: the version did not record it, or a call was accepted. None
    removes a field, a number is when the wait ends from now."""
    api = await account.signed_in(code=True)
    await api._cache.async_save()
    section = account.sections()[_MAIN]
    for key, value in stored.items():
        if value is None:
            del section[key]
        else:
            section[key] = value if value is True else time.time() + value
    logins = mega.login_calls
    mega.refuse["devices", _MAIN] = _HTTP_401
    api = await account.api()
    with pytest.raises(LoginChallengeError if renewed else SessionRejectedError):
        await api.async_fetch_devices()
    assert mega.login_calls == logins + renewed


# ── a login to one scope ─────────────────────────────────────────────────────


@pytest.mark.parametrize("how", ["login", "reauthenticate"])
@pytest.mark.parametrize("scope", [_MAIN, _EXTRA])
async def test_a_refused_scope_is_renewed_alone(
    mega: _Mega, account: _Account, scope: str, how: str
) -> None:
    """With the error's ``scope``, the code answered by a new client: two logins and one
    code, and the other scope's session untouched and in use."""
    api = await account.signed_in(code=True)
    mega.refuse["devices", scope] = _HTTP_401
    with pytest.raises(SessionRejectedError) as caught:
        await api.async_fetch_devices()
    named = caught.value.scope
    assert named == scope
    await api._cache.async_save()
    before = copy.deepcopy(account.sections())
    spent = mega.spent

    async def sign_in(code: str | None = None) -> None:
        client = await account.api()
        if how == "login":
            await client.async_login(force=True, scope=named, verify_code=code)
        else:
            await client.async_reauthenticate(SYNTHETIC.password, scope=named, verify_code=code)

    with pytest.raises(LoginChallengeError) as challenge:
        await sign_in()
    assert (challenge.value.region, challenge.value.code_requested) == (scope, True)
    before[scope].pop("login_wait")  # a login the caller asks for starts the wait over
    assert account.sections() == before
    await sign_in(_CODE)
    assert mega.spent == (spent[0] + 2, spent[1] + 1)
    other = _EXTRA if scope == _MAIN else _MAIN
    after = account.sections()
    assert after[other] == before[other]
    assert after[scope]["auth_token"] != before[scope]["auth_token"]
    assert [body["ab"] for name, body in mega.calls if name == "login"][-2:] == [
        _COUNTRY[scope]
    ] * 2
    mega.refuse.clear()
    client = await account.api()
    await client.async_fetch_devices()
    assert mega.login_calls == spent[0] + 2
    assert client.device_list_scopes is not None
    assert client.device_list_scopes.complete


async def test_a_forced_login_without_a_scope_ignores_an_open_challenge(
    mega: _Mega, account: _Account
) -> None:
    """Another scope's unanswered challenge takes answers, not a new login."""
    api = await account.signed_in(code=True)
    with pytest.raises(LoginChallengeError):
        await api.async_login(force=True, scope=_EXTRA)
    with pytest.raises(LoginChallengeError) as caught:
        await api.async_login(force=True)
    assert caught.value.region == _MAIN
    assert mega.calls[-1][1]["ab"] == "EE"


async def test_a_login_without_a_scope_goes_to_the_main_one(mega: _Mega, account: _Account) -> None:
    api = await account.signed_in(code=False)
    extra = _section(api, _EXTRA)
    await api.async_login(force=True)
    assert _section(api, _EXTRA) == extra
    assert mega.calls[-1][1]["ab"] == "EE"


@pytest.mark.parametrize("scope", ["eu:FR", "us", "us:CH", "nowhere", ""])
@pytest.mark.parametrize("how", ["force", "plain", "answer", "reauthenticate", "captcha"])
async def test_a_scope_the_account_does_not_have(
    mega: _Mega, account: _Account, scope: str, how: str
) -> None:
    """Refused before a login is sent; no other scope is signed in to instead."""
    api = await account.signed_in(code=False)
    _forget_session(api, _EXTRA)
    logins, sections = mega.login_calls, copy.deepcopy(api._cache.cloud_sessions())
    calls: dict[str, Callable[[], Awaitable[object]]] = {
        "force": partial(api.async_login, force=True, scope=scope),
        "plain": partial(api.async_login, scope=scope),
        "answer": partial(api.async_login, verify_code=_CODE, scope=scope),
        "reauthenticate": partial(api.async_reauthenticate, SYNTHETIC.password, scope=scope),
        "captcha": partial(api.async_new_captcha, scope=scope),
    }
    with pytest.raises(NoCachedSessionError, match="no login scope of this account"):
        await calls[how]()
    assert mega.login_calls == logins
    assert api._cache.cloud_sessions() == sections


async def test_the_scope_of_a_removed_country(mega: _Mega, account: _Account) -> None:
    api = await account.signed_in(code=False)
    await api._cache.async_save()
    client = await account.api("EE")
    logins = mega.login_calls
    with pytest.raises(NoCachedSessionError, match="eu:CH is no login scope"):
        await client.async_login(force=True, scope=_EXTRA)
    assert mega.login_calls == logins


async def test_a_plain_login_to_a_scope_needs_no_session_elsewhere(
    mega: _Mega, account: _Account
) -> None:
    """It signs in to that scope only, and reuses the session it has."""
    api = await account.api()
    for _ in range(2):
        await api.async_login(scope=_EXTRA)
        assert api.regions_with_session() == [_EXTRA]
        assert mega.login_calls == 1


async def test_a_plain_login_answered_for_a_scope_leaves_the_others(
    mega: _Mega, account: _Account
) -> None:
    mega.two_step = {"eu"}
    api = await account.api()
    with pytest.raises(LoginChallengeError):
        await api.async_login(scope=_EXTRA)
    await api.async_login(verify_code=_CODE, scope=_EXTRA)
    assert api.regions_with_session() == [_EXTRA]
    assert mega.spent == (2, 1)


async def test_the_scope_picks_one_of_two_open_challenges(mega: _Mega, account: _Account) -> None:
    """Each answer goes inside its own scope's pending login, in any order."""
    mega.two_step = {"eu"}
    for scope in (_MAIN, _EXTRA):
        with pytest.raises(LoginChallengeError):
            await (await account.api()).async_login(scope=scope)
    for scope in (_MAIN, _EXTRA):
        api = await account.api()
        _spend_budget(api, 0)
        await api.async_login(verify_code=_CODE, scope=scope)
        assert mega.headers["login"][-1]["x-auth-token"]
        assert mega.calls[-1][1]["ab"] == _COUNTRY[scope]
    assert api.regions_with_session() == [_MAIN, _EXTRA]
    assert mega.spent == (4, 2)


async def test_a_captcha_of_one_scope(mega: _Mega, account: _Account) -> None:
    """A new picture and the answer go to the named scope, with two challenges open."""
    mega.login_code = int(const.CloudCode.LOGIN_NEED_CAPTCHA)
    for scope in (_MAIN, _EXTRA):
        with pytest.raises(LoginChallengeError) as caught:
            await (await account.api()).async_login(scope=scope)
        assert (caught.value.kind, caught.value.region) == ("captcha", scope)
    for scope in (_MAIN, _EXTRA):
        captcha = await (await account.api()).async_new_captcha(scope=scope)
        assert captcha.region == scope
        assert mega.headers["captcha"][-1]["openudid"] == ((await account.api())._install_id(scope))
    mega.login_code = 0
    api = await account.api()
    exchanges = mega.region_calls.count(("exchange", "eu"))
    await api.async_login(captcha_id="cap-123", captcha_answer="abcd", scope=_MAIN)
    assert mega.region_calls.count(("exchange", "eu")) == exchanges
    assert api.regions_with_session() == [_MAIN]


async def test_the_budget_of_a_scope(mega: _Mega, account: _Account) -> None:
    """Scopes of one cluster share it; a login over it is refused before it is sent."""
    api = await account.signed_in(code=False)
    for _ in range(3):
        await api.async_login(force=True, scope=_EXTRA)
    logins = mega.login_calls
    for scope in (_EXTRA, _MAIN):
        with pytest.raises(LoginLimitedError) as caught:
            await api.async_login(force=True, scope=scope)
        assert (caught.value.scope, caught.value.origin) == (scope, "budget")
    assert mega.login_calls == logins


async def test_a_code_the_budget_has_no_login_for(mega: _Mega, account: _Account) -> None:
    """With one login left the code is e-mailed and its answer refused locally."""
    api = await account.signed_in(code=True)
    _spend_budget(api, 2)
    logins, codes = mega.spent
    with pytest.raises(LoginChallengeError):
        await api.async_login(force=True, scope=_EXTRA)
    with pytest.raises(LoginLimitedError):
        await api.async_login(verify_code=_CODE, scope=_EXTRA)
    assert mega.spent == (logins + 1, codes + 1)
    _spend_budget(api, 0)
    await api.async_login(verify_code=_CODE, scope=_EXTRA)
    assert mega.spent == (logins + 2, codes + 1)


@pytest.mark.parametrize("held", [True, False])
async def test_a_login_to_a_scope_refused_like_a_session(
    mega: _Mega, account: _Account, *, held: bool
) -> None:
    """:class:`LoginRefusedError` names the scope, at once and while the wait runs."""
    api = await account.signed_in(code=False)
    if not held:
        _forget_session(api, _EXTRA)
    mega.error_bodies["login"] = [_HTTP_401]
    with pytest.raises(LoginRefusedError) as caught:
        await api.async_login(force=True, scope=_EXTRA)
    assert caught.value.scope == _EXTRA
    assert (caught.value.next_login_in is None) is held
    if not held:
        with pytest.raises(LoginRefusedError) as caught:
            await api.async_fetch_devices()
        assert caught.value.scope == _EXTRA
    await api.async_get_nick_name(_MAIN)


@pytest.mark.parametrize("endpoint", ["login", "validate_email"])
@pytest.mark.parametrize("state", ["none", "untried", "accepted"])
async def test_a_login_to_an_extra_scope_refused_with_a_body_code(
    mega: _Mega, account: _Account, state: str, endpoint: str
) -> None:
    """Raised, never passed over; the scope is set aside until a rescan unless it holds a
    session eufy accepted."""
    api = await account.signed_in(code=False)
    if state == "none":
        _forget_session(api, _EXTRA)
    elif state == "accepted":
        await api.async_fetch_devices()
    mega.error_bodies[endpoint] = [(200, {"code": 10000, "msg": "Failed to request"})]
    with pytest.raises(CloudApiError) as caught:
        await api.async_login(scope=_EXTRA, force=state != "none")
    assert caught.value.code == 10000
    assert mega.error_bodies[endpoint] == []
    assert api.refused_regions() == ([] if state == "accepted" else [_EXTRA])
    logins = mega.login_calls
    if state == "accepted":
        assert len(await api.async_fetch_devices()) == 1
        return
    with pytest.raises(CloudApiError, match="not asked again until a rescan"):
        await api.async_login(force=True, scope=_EXTRA)
    assert mega.login_calls == logins


@pytest.mark.parametrize("force", [True, False])
async def test_a_scope_while_another_client_holds_the_account(
    mega: _Mega, account: _Account, *, force: bool
) -> None:
    """Only a forced login takes the account back, which ends the latch for every scope."""
    api = await account.signed_in(code=False)
    mega.refuse["devices", _EXTRA] = (401, {"code": 26084, "msg": "kicked out"})
    with pytest.raises(SessionReplacedError):
        await api.async_fetch_devices()
    logins = mega.login_calls
    if force:
        await api.async_login(force=True, scope=_EXTRA)
    else:
        with pytest.raises(SessionReplacedError):
            await api.async_login(scope=_EXTRA)
    assert mega.login_calls == logins + force
    assert api.session_replaced is not force


# ── the client and the command line ──────────────────────────────────────────


async def test_the_client_hands_the_scope_on(mega: _Mega, account: _Account) -> None:
    """A ``CloudProblem`` names it, and each sign-in call takes it."""
    await (await account.signed_in(code=True))._cache.async_save()
    mega.refuse["devices", _EXTRA] = _HTTP_401
    problems: list[CloudProblem] = []
    async with EufySecurity(
        account.http,
        SYNTHETIC.email,
        SYNTHETIC.password,
        store=account.store,
        country=["EE", "CH"],
    ) as eufy:
        eufy.subscribe(lambda e: problems.append(e) if isinstance(e, CloudProblem) else None)
        with pytest.raises(SessionRejectedError):
            await eufy.async_probe_cloud_session()
        (problem,) = problems
        assert isinstance(problem.error, SessionRejectedError)
        scope = problem.error.scope
        assert scope == _EXTRA
        for call in (
            partial(eufy.async_login, force=True),
            eufy.async_new_captcha,
            partial(eufy.async_reauthenticate, SYNTHETIC.password),
        ):
            with pytest.raises(NoCachedSessionError, match="eu:FR is no login scope"):
                await call(scope="eu:FR")
        with pytest.raises(LoginChallengeError):
            await eufy.async_login(force=True, scope=scope)
        with pytest.raises(LoginChallengeError) as caught:
            await eufy.async_new_captcha(scope=scope)
        assert caught.value.region == scope
        await eufy.async_reauthenticate(SYNTHETIC.password, verify_code=_CODE, scope=scope)
        mega.refuse.clear()
        await eufy.async_probe_cloud_session()
    assert [body["ab"] for name, body in mega.calls if name == "login"][-2:] == ["CH", "CH"]


class _Cli:
    """The command line on a copy of the account's store."""

    def __init__(self, account: _Account, path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        self.account, self.path, self.capsys = account, path, capsys
        self.prompt: Callable[[str], str] = lambda _question: _CODE

    async def take_over(self, api: EufyCloudApi) -> None:
        """Start from ``api``'s sessions, no budget spent."""
        _spend_budget(api, 0)
        await api._cache.async_save()
        self.path.write_text(json.dumps(self.account.store.data))

    async def run(self, *command: str, country: str | None = "EE,CH") -> tuple[int, str, str]:
        """The exit code, stdout and stderr."""
        args = ["--email", SYNTHETIC.email, "--store", str(self.path)]
        if country is not None:
            args += ["--country", country]
        code = await app.run(
            parse_args([*args, *command]),
            env={"EUFY_PASSWORD": SYNTHETIC.password},
            prompt=self.prompt,
        )
        return code, *self.capsys.readouterr()

    def stored(self) -> dict[str, Any]:
        data: dict[str, Any] = json.loads(self.path.read_text())
        return data

    def six_hours_later(self) -> None:
        data = self.stored()
        data["throttle"].pop("logins", None)
        self.path.write_text(json.dumps(data))


@pytest.fixture
def cli(
    account: _Account,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> _Cli:
    async def no_lan(_self: EufySecurity) -> list[object]:
        return []

    monkeypatch.setattr(EufySecurity, "async_probe_lan", no_lan)
    return _Cli(account, tmp_path / "cache.json", capsys)


@pytest.mark.parametrize("scope", [_MAIN, _EXTRA])
@pytest.mark.parametrize("refused", ["devices", "houses", "house_list"])
async def test_the_login_command_replaces_a_refused_code_session(
    mega: _Mega, account: _Account, cli: _Cli, refused: str, scope: str
) -> None:
    """Whichever part of the list, in whichever country, although eufy serves the profile."""
    mega.houses = [_HOUSE]
    api = await account.signed_in(code=True)
    await api.async_get_nick_name(scope)
    await cli.take_over(api)
    mega.login_ends_refusals = True
    mega.refuse[refused, scope] = _HTTP_401
    logins, codes = mega.spent
    before = cli.stored()["cloud"]["sessions"]
    code, out, err = await cli.run("login")
    assert (code, err) == (0, "")
    assert out.startswith(
        f"eufy refuses the {scope} session; signing in to {scope} again\nSigned in to {scope}\nLogged"
    )
    assert mega.spent == (logins + 2, codes + 1)
    after = cli.stored()["cloud"]["sessions"]
    changed = {s for s in after if after[s]["auth_token"] != before[s]["auth_token"]}
    assert changed == {scope}
    assert all("code_login" not in section for section in after.values())
    # The next runs have nothing to do.
    assert (await cli.run("login"))[0] == (await cli.run("devices"))[0] == 0
    assert mega.spent == (logins + 2, codes + 1)


async def test_the_login_command_keeps_a_code_session_eufy_serves(
    mega: _Mega, account: _Account, cli: _Cli
) -> None:
    await cli.take_over(await account.signed_in(code=True))
    spent = mega.spent
    code, out, err = await cli.run("login")
    assert (code, err) == (0, "")
    assert out.startswith("Logged in")
    assert mega.spent == spent


async def test_the_login_command_with_two_refused_code_sessions(
    mega: _Mega, account: _Account, cli: _Cli
) -> None:
    """The budget covers one: the other is told before a code is e-mailed for it, and is
    replaced by the run it names."""
    await cli.take_over(await account.signed_in(code=True))
    mega.login_ends_refusals = True
    mega.refuse = {("devices", _MAIN): _HTTP_401, ("devices", _EXTRA): _HTTP_401}
    logins, codes = mega.spent
    code, out, err = await cli.run("login")
    assert code == 1
    assert out.splitlines()[-1] == "Signed in to eu"
    assert err == (
        "eufy-security: eu:CH: not signed in to: a sign-in with an e-mailed code takes 2 logins, "
        "and 1 of the 3 allowed in 6.0 h are left; run `eufy-security login` again in 6.0 h\n"
    )
    assert mega.spent == (logins + 2, codes + 1)
    asked = len(mega.region_calls)
    assert (await cli.run("login"))[0] == 1  # too early: the same answer, nothing spent
    lists = [region for name, region in mega.region_calls[asked:] if name == "devices"]
    assert len(lists) == 2  # the refused session, before and after; no discovery
    assert mega.spent == (logins + 2, codes + 1)
    cli.six_hours_later()
    code, out, err = await cli.run("login")
    assert (code, err) == (0, "")
    assert "Signed in to eu:CH\nLogged in" in out
    assert mega.spent == (logins + 4, codes + 2)


@pytest.mark.parametrize("left", [0, 1, 3])
async def test_the_login_command_with_two_refused_sessions_without_a_code(
    mega: _Mega, account: _Account, cli: _Cli, left: int
) -> None:
    """One login each; what the budget does not cover is told with its wait."""
    api = await account.signed_in(code=False)
    await cli.take_over(api)
    _spend_budget(api, 3 - left)
    await api._cache.async_save()
    cli.path.write_text(json.dumps(account.store.data))
    mega.login_ends_refusals = True
    mega.refuse = {("devices", _MAIN): _HTTP_401, ("devices", _EXTRA): _HTTP_401}
    logins = mega.login_calls
    code, out, err = await cli.run("login")
    assert code == (left < 3)
    assert mega.login_calls == logins + min(left, 2)
    assert out.count("Signed in to") == min(left, 2)
    told = [line for line in err.splitlines() if "run `eufy-security login` again in 6.0 h" in line]
    assert [line.split(": ")[1] for line in told] == [_MAIN, _EXTRA][min(left, 2) :]


async def test_the_login_command_when_eufy_refuses_the_new_session_too(
    mega: _Mega, account: _Account, cli: _Cli
) -> None:
    await cli.take_over(await account.signed_in(code=True))
    mega.refuse["devices", _EXTRA] = _HTTP_401
    logins = mega.login_calls
    code, out, err = await cli.run("login")
    assert code == 1
    assert "Logged in" not in out
    assert err.startswith("eufy-security: eu:CH: eufy refuses its session (")
    assert err.endswith("; run `eufy-security login` again later\n")
    assert mega.login_calls == logins + 2


async def test_the_login_command_when_eufy_refuses_a_login(
    mega: _Mega, account: _Account, cli: _Cli
) -> None:
    """One scope's refusal does not keep the command from the next; a country set aside
    comes back with the two commands named."""
    await cli.take_over(await account.signed_in(code=False))
    mega.refuse = {("devices", _MAIN): _HTTP_401, ("devices", _EXTRA): _HTTP_401}
    mega.error_bodies["login"] = [_HTTP_401, (200, {"code": 10000, "msg": "Failed to request"})]
    code, out, err = await cli.run("login")
    assert code == 1
    assert "Signed in to" not in out
    main, extra = err.splitlines()
    assert main.startswith("eufy-security: eu: eufy refused the login (")
    assert main.endswith("; run `eufy-security login` again later")
    assert extra.startswith("eufy-security: eu:CH: eufy refused the login (")
    assert extra.endswith(
        "; run `eufy-security devices --rescan-regions`, then `eufy-security login`"
    )
    del mega.refuse["devices", _MAIN]
    mega.login_ends_refusals = True
    cli.six_hours_later()
    assert (await cli.run("devices", "--rescan-regions"))[0] == 1
    sent = mega.login_calls
    code, out, _err = await cli.run("login")
    assert (code, mega.login_calls) == (0, sent + 1)
    assert "Signed in to eu:CH" in out


async def test_the_login_command_after_a_code_lockout_tells_its_wait(
    mega: _Mega, account: _Account, cli: _Cli
) -> None:
    """The hold-off after too many wrong codes outlasts the budget window."""
    await cli.take_over(await account.signed_in(code=True))
    mega.refuse["devices", _EXTRA] = _HTTP_401
    lockout = (200, {"code": const.CloudCode.VERIFY_CODE_MAX, "msg": "max"})

    def wrong_code(_question: str) -> str:
        mega.error_bodies["login"] = [lockout]
        return "000000"

    cli.prompt = wrong_code
    assert "run `eufy-security login` again in 24.0 h" in (await cli.run("login"))[2]
    logins = mega.login_calls
    code, _out, err = await cli.run("login")
    assert (code, mega.login_calls) == (1, logins)
    assert "allowed in 6.0 h are left; run `eufy-security login` again in 24.0 h" in err


async def test_the_login_command_when_a_login_ends_the_other_scope(
    mega: _Mega, cli: _Cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without a known country both clusters are login scopes; the first renewal learns the
    country, and the other scope needs no login any more."""
    mega.region_devices = {"us": [_US_DEVICE]}
    assert (await cli.run("login", country=None))[0] == 0
    data = cli.stored()
    sessions = data["cloud"]["sessions"]
    assert set(sessions) == {"eu", "us"}
    for section in sessions.values():
        section["untried_until"] = time.time() + _H
    data["throttle"].pop("logins")
    cli.path.write_text(json.dumps(data))
    ended = {section["auth_token"] for section in sessions.values()}

    def refusal(endpoint: str, headers: Mapping[str, str]) -> CallbackResult | None:
        if endpoint != "devices" or headers.get("x-auth-token") not in ended:
            return None
        return CallbackResult(status=401, body=json.dumps(_HTTP_401[1]))

    monkeypatch.setattr(mega, "_refusal", refusal)
    mega.client_country = "EE"
    logins = mega.login_calls
    code, out, err = await cli.run("login", country=None)
    assert (code, err, mega.login_calls) == (0, "", logins + 1)
    assert "Signed in to eu\nLogged in" in out


async def test_the_login_command_reads_the_budget_of_the_refused_scope(
    mega: _Mega, cli: _Cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An extra country on the other cluster has a budget of its own."""
    monkeypatch.setitem(_COUNTRY, "us:CH", "CH")
    mega.country_regions = {"EE": "eu", "CH": "us"}
    mega.region_devices = {"us": [_US_DEVICE]}
    mega.two_step = {"eu", "us"}
    assert (await cli.run("login"))[0] == 0
    data = cli.stored()
    data["cloud"]["sessions"]["us:CH"] |= {"untried_until": time.time(), "code_login": True}
    data["throttle"]["logins"] = {"eu": [time.time() - 60] * const.LOGIN_BUDGET}
    cli.path.write_text(json.dumps(data))
    mega.refuse["devices", "us:CH"] = _HTTP_401
    mega.login_ends_refusals = True
    code, out, err = await cli.run("login")
    assert (code, err) == (0, "")
    assert "Signed in to us:CH" in out


async def test_the_login_command_asks_each_new_session_for_its_list_once(
    mega: _Mega, cli: _Cli
) -> None:
    assert (await cli.run("login"))[0] == 0
    assert [name for name, _region in mega.region_calls].count("devices") == 2


async def test_the_login_command_fails_when_the_discovery_is_refused_a_login(
    mega: _Mega, cli: _Cli
) -> None:
    """The accepted session ended, and eufy refuses the login that renews it: no session is
    left to ask, and there is no whole device list."""
    assert (await cli.run("login"))[0] == 0
    data = cli.stored()
    data["cloud"]["listed"].pop(_EXTRA)  # as a country never listed: the list is fetched
    cli.path.write_text(json.dumps(data))
    mega.refuse["devices", _MAIN] = _HTTP_401
    mega.error_bodies["login"] = [_HTTP_401]
    logins = mega.login_calls
    code, out, err = await cli.run("login")
    assert (code, mega.login_calls) == (1, logins + 1)
    assert "Logged in" not in out
    assert "refused the login" in err


async def test_the_login_command_fetches_a_list_refused_once(mega: _Mega, cli: _Cli) -> None:
    mega.error_bodies["devices"] = [_HTTP_401]
    assert (await cli.run("login"))[0] == 0
    assert set(cli.stored()["cloud"]["listed"]) == {_MAIN, _EXTRA}


async def test_the_question_about_refused_sessions_has_no_side_effect(
    mega: _Mega, account: _Account
) -> None:
    """It takes no login and stores no list; an accepted session is not asked about, one eufy
    serves is accepted, a list refused for another reason is no refused session."""
    api = await account.signed_in(code=True)
    await api.async_fetch_devices()
    for scope in (_MAIN, _EXTRA):
        _spend_budget(api, 0)
        await _sign_in_again(api, scope)
    mega.devices = []
    mega.refuse["devices", _EXTRA] = _HTTP_401
    cloud = api._cache.section("cloud")

    def lists() -> tuple[object, ...]:
        held = copy.deepcopy((cloud.get("devices"), cloud["listed"], api._cache.cached_devices()))
        scopes = api.device_list_scopes
        return *held, api.device_list_source, api.device_list_order, scopes, dict(api._answers)

    before, spent = lists(), mega.spent
    (error,) = await api.async_refused_sessions()
    assert (error.scope, error.code, error.next_login_in) == (_EXTRA, 401, None)
    assert not api.session_untried
    asked = len(mega.region_calls)
    mega.refuse.clear()
    mega.error_bodies["devices"] = [(200, {"code": 10000, "msg": "Failed to request"})]
    assert await api.async_refused_sessions() == []
    assert "code_login" in _section(api, _EXTRA)
    assert len(mega.region_calls) == asked + 1  # the extra scope only
    assert await api.async_refused_sessions() == []
    assert "code_login" not in _section(api, _EXTRA)
    asked = len(mega.region_calls)
    assert await api.async_refused_sessions() == []
    assert len(mega.region_calls) == asked
    assert (lists(), mega.spent) == (before, spent)


async def test_the_question_covers_a_suspended_main_scope(mega: _Mega, account: _Account) -> None:
    """Calls other than the list use it too; a suspended extra scope serves none."""
    mega.devices = []
    api = await account.signed_in(code=True)
    await api.async_fetch_devices()
    assert api.regions_to_list() == []
    for scope in (_MAIN, _EXTRA):
        _spend_budget(api, 0)
        await _sign_in_again(api, scope)
        mega.refuse["devices", scope] = _HTTP_401
    assert [error.scope for error in await api.async_refused_sessions()] == [_MAIN]


async def test_the_question_about_a_session_without_a_code(mega: _Mega, account: _Account) -> None:
    """The error carries the wait, 0 when a part of the list was served already."""
    api = await account.signed_in(code=False)
    mega.refuse["devices", _MAIN] = _HTTP_401
    (error,) = await api.async_refused_sessions()
    assert error.next_login_in == pytest.approx(6 * _H, abs=60)
    mega.refuse = {("houses", _MAIN): _HTTP_401}
    (error,) = await api.async_refused_sessions()
    assert error.next_login_in == 0


async def test_the_question_passes_on_what_it_cannot_answer(mega: _Mega, account: _Account) -> None:
    api = await account.signed_in(code=True)
    rekey = (463, {"code": 4404, "msg": "get identity error"})
    mega.error_bodies["devices"] = [rekey, rekey]
    with pytest.raises(KeyExchangeRefusedError):
        await api.async_refused_sessions()
